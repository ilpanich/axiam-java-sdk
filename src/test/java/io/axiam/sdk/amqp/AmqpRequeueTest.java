package io.axiam.sdk.amqp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.rabbitmq.client.DeliverCallback;

import io.axiam.sdk.amqp.AmqpTestDoubles.AckNack;

import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static io.axiam.sdk.amqp.AmqpTestDoubles.delivery;
import static io.axiam.sdk.amqp.AmqpTestDoubles.recordingChannel;
import static io.axiam.sdk.amqp.AmqpTestDoubles.recordingLogger;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** CONTRACT.md &sect;8 "A nonce is spent by a message that was handled" (H-058). */
class AmqpRequeueTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final Instant NOW = Instant.parse("2026-07-10T12:00:00Z");

    private final List<AckNack> calls = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();
    private final AtomicInteger handled = new AtomicInteger();

    private DeliverCallback consumer(java.util.function.IntConsumer onCall) {
        return AmqpConsumer.deliverCallback(recordingChannel(calls), EventType.AUDIT_EVENT, "11111111-1111-1111-1111-111111111111", KEY,
                body -> onCall.accept(handled.incrementAndGet()), recordingLogger(warnings),
                Duration.ofSeconds(300), Clock.fixed(NOW, ZoneOffset.UTC), new NonceStore(Duration.ofSeconds(600)));
    }

    @Test
    void aRequeuedMessageIsHandledAgainAndOnlyThenIsItsNonceSpent() throws Exception {
        DeliverCallback consumer = consumer(n -> {
            if (n == 1) {
                throw new IllegalStateException("transient");
            }
        });
        byte[] body = message(NOW);
        consumer.handle("c", delivery(1, body));
        consumer.handle("c", delivery(2, body));
        consumer.handle("c", delivery(3, body));

        assertEquals(2, handled.get());
        assertEquals(List.of(new AckNack("nack", 1, false, true), new AckNack("ack", 2, false, false),
                new AckNack("nack", 3, false, false)), calls);
        assertEquals(1, warnings.size());
    }

    @Test
    void aDroppedMessageStaysSpent() throws Exception {
        DeliverCallback consumer = consumer(n -> {
            throw new ErrDrop("poison");
        });
        byte[] body = message(NOW);
        consumer.handle("c", delivery(1, body));
        consumer.handle("c", delivery(2, body));
        assertEquals(1, handled.get());
    }

    @Test
    void aStaleCopyDoesNotSpendTheNonceOfTheFreshOne() throws Exception {
        DeliverCallback consumer = consumer(n -> { });
        consumer.handle("c", delivery(1, message(NOW.minusSeconds(3600))));
        consumer.handle("c", delivery(2, message(NOW)));
        assertEquals(1, handled.get());
    }

    private static byte[] message(Instant issuedAt) throws Exception {
        ObjectNode node = MAPPER.createObjectNode();
        for (EventType.Member member : EventType.AUDIT_EVENT.members()) {
            if (member.name().equals("hmac_signature") || member.optional()) {
                continue;
            }
            switch (member.kind()) {
                case UUID -> node.put(member.name(), "11111111-1111-1111-1111-111111111111");
                case INT -> node.put(member.name(), 2);
                case OBJECT -> node.putObject(member.name());
                case TIMESTAMP -> node.put(member.name(), issuedAt.toString());
                default -> node.put(member.name(), member.name().equals("nonce") ? "n-1" : "x");
            }
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(KEY, "HmacSHA256"));
        node.put("hmac_signature", HexFormat.of().formatHex(mac.doFinal(MAPPER.writeValueAsBytes(node))));
        return MAPPER.writeValueAsBytes(node);
    }

    @Test
    void aFailedAcknowledgementKeepsTheNonceOfAHandledMessage() throws Exception {
        java.lang.reflect.InvocationHandler broken = (proxy, method, args) -> {
            if (method.getName().equals("basicAck")) {
                throw new java.io.IOException("channel closed");
            }
            if (method.getName().equals("basicNack")) {
                calls.add(new AckNack("nack", (long) args[0], (boolean) args[1], (boolean) args[2]));
            }
            return null;
        };
        com.rabbitmq.client.Channel channel = (com.rabbitmq.client.Channel) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {com.rabbitmq.client.Channel.class}, broken);
        DeliverCallback consumer = AmqpConsumer.deliverCallback(channel, EventType.AUDIT_EVENT, "11111111-1111-1111-1111-111111111111", KEY,
                body -> handled.incrementAndGet(), recordingLogger(warnings), Duration.ofSeconds(300),
                Clock.fixed(NOW, ZoneOffset.UTC), new NonceStore(Duration.ofSeconds(600)));
        byte[] body = message(NOW);

        consumer.handle("c", delivery(1, body));
        consumer.handle("c", delivery(2, body));

        assertEquals(1, handled.get(), "the handler must not run twice");
        assertEquals(List.of(new AckNack("nack", 2, false, false)), calls, "the redelivery is a replay");
    }
}
