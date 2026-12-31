package io.axiam.sdk.amqp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.rabbitmq.client.DeliverCallback;

import io.axiam.sdk.amqp.AmqpTestDoubles.AckNack;
import io.axiam.sdk.errors.ValidationError;

import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static io.axiam.sdk.amqp.AmqpTestDoubles.delivery;
import static io.axiam.sdk.amqp.AmqpTestDoubles.recordingChannel;
import static io.axiam.sdk.amqp.AmqpTestDoubles.recordingLogger;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;8 "The body names the consumer's tenant" (contract 1.76): every holder of a tenant's subkey
 * can sign, so a correctly signed body naming another tenant is refused as {@code malformed}, before its nonce
 * is recorded.
 */
class AmqpBodyTenantTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final byte[] KEY = new byte[32];
    /** Hex letters, so that upper and lower case differ. */
    private static final String TENANT = "abcdefab-cdef-4bcd-afab-cdefabcdefab";
    private static final Instant NOW = Instant.parse("2026-07-10T12:00:00Z");

    static {
        new SecureRandom().nextBytes(KEY);
    }

    private final List<AckNack> calls = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();
    private final AtomicInteger handled = new AtomicInteger();

    private DeliverCallback consumer(String configured) {
        return AmqpConsumer.deliverCallback(recordingChannel(calls), EventType.AUDIT_EVENT, configured, KEY,
                body -> handled.incrementAndGet(), recordingLogger(warnings), Duration.ofSeconds(300),
                Clock.fixed(NOW, ZoneOffset.UTC), new NonceStore(Duration.ofSeconds(600)));
    }

    @Test
    void aBodyOfAnotherTenantIsMalformedAndSpendsNoNonce() throws Exception {
        DeliverCallback consumer = consumer(TENANT);
        String nonce = UUID.randomUUID().toString();

        consumer.handle("c", delivery(1, message(UUID.randomUUID().toString(), nonce)));

        assertEquals(0, handled.get());
        assertEquals(List.of(new AckNack("nack", 1, false, false)), calls);
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("tenant_id=" + TENANT + ", reason=malformed"), warnings.get(0));

        consumer.handle("c", delivery(2, message(TENANT, nonce)));

        assertEquals(1, handled.get(), "the refused body left the nonce unspent");
        assertEquals(new AckNack("ack", 2, false, false), calls.get(1));
    }

    @Test
    void theTenantIsComparedAsAUuid() throws Exception {
        consumer(TENANT.toUpperCase(java.util.Locale.ROOT))
                .handle("c", delivery(1, message(TENANT, UUID.randomUUID().toString())));

        assertEquals(1, handled.get());
        assertTrue(warnings.isEmpty(), warnings.toString());
    }

    @Test
    void aConfiguredTenantThatIsNotAUuidIsRefusedBeforeAnythingIsRead() {
        for (String tenant : List.of("acme", "1-1-1-1-1", "")) {
            assertThrows(ValidationError.class, () -> AmqpConsumer.consume(recordingChannel(calls), "q",
                    EventType.AUDIT_EVENT, tenant, KEY, body -> { }, recordingLogger(warnings)), tenant);
            assertThrows(ValidationError.class, () -> consumer(tenant), tenant);
        }
    }

    private static byte[] message(String tenant, String nonce) throws Exception {
        ObjectNode node = MAPPER.createObjectNode();
        for (EventType.Member member : EventType.AUDIT_EVENT.members()) {
            if (member.name().equals("hmac_signature") || member.optional()) {
                continue;
            }
            switch (member.kind()) {
                case UUID -> node.put(member.name(),
                        member.name().equals("tenant_id") ? tenant
                                : member.name().equals("nonce") ? nonce : UUID.randomUUID().toString());
                case INT -> node.put(member.name(), 2);
                case OBJECT -> node.putObject(member.name());
                case TIMESTAMP -> node.put(member.name(), NOW.toString());
                default -> node.put(member.name(), member.name().equals("nonce") ? nonce : "x");
            }
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(KEY, "HmacSHA256"));
        node.put("hmac_signature", HexFormat.of().formatHex(mac.doFinal(MAPPER.writeValueAsBytes(node))));
        return MAPPER.writeValueAsBytes(node);
    }
}
