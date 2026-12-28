package io.axiam.sdk;

import com.rabbitmq.client.Channel;

import io.axiam.sdk.amqp.AmqpConsumer;
import io.axiam.sdk.amqp.EventType;
import io.axiam.sdk.amqp.Hmac;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.reactor.ReactorDecision;
import io.axiam.sdk.reactor.ReactorProtocol;
import io.axiam.sdk.reactor.ReactorServeOptions;
import io.axiam.sdk.webhook.AxiamWebhooks;
import io.axiam.sdk.webhook.WebhookVerificationException;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import javax.crypto.Mac;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;8 rule 1 and &sect;13.3 rule 8: an empty key or secret is refused, by the SDK's own types. */
class EmptyKeyTest {

    private static final byte[] NONE = new byte[0];

    private final List<String> channelCalls = new ArrayList<>();
    private final Channel channel = (Channel) Proxy.newProxyInstance(Channel.class.getClassLoader(),
            new Class<?>[] {Channel.class}, (p, method, a) -> {
                channelCalls.add(method.getName());
                return null;
            });

    @Test
    void theEventConsumerRefusesBeforeItSubscribes() {
        ValidationError e = assertThrows(ValidationError.class, () -> AmqpConsumer.consume(channel, "q",
                EventType.AUDIT_EVENT, "t", NONE, body -> { }, LoggerFactory.getLogger(EmptyKeyTest.class)));
        assertTrue(e.getMessage().contains("signingKey"), e.getMessage());
        assertTrue(e.getMessage().contains("empty"), e.getMessage());
        assertEquals(List.of(), channelCalls);
    }

    @Test
    void thePublicPrimitivesRefuse() {
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        assertThrows(ValidationError.class, () -> Hmac.verify(NONE, body, EventType.AUDIT_EVENT));
        assertThrows(ValidationError.class, () -> legacyVerify(NONE, body));
        assertThrows(ValidationError.class, () -> ReactorProtocol.verifyEvent(NONE, body));
        assertThrows(ValidationError.class, () -> ReactorProtocol.signedReply(NONE, UUID.randomUUID(),
                UUID.randomUUID(), "login.post_auth", ReactorDecision.allow(), UUID.randomUUID(), Instant.now()));
    }

    @SuppressWarnings("deprecation")
    private static boolean legacyVerify(byte[] key, byte[] body) {
        return Hmac.verify(key, body);
    }

    @Test
    void theReactorRefusesAtConstruction() {
        assertThrows(ValidationError.class, () -> ReactorServeOptions
                .builder(channel, UUID.randomUUID(), Sensitive.of(""))
                .queue("q").listener(event -> { }).build());
    }

    @Test
    void theWebhookHelperRefusesADeliveryCorrectlySignedWithTheEmptyKey() throws Exception {
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        long t = Instant.now().getEpochSecond();
        String header = "t=" + t + ",v1=" + emptyKeyMac((t + ".{}").getBytes(StandardCharsets.UTF_8));

        WebhookVerificationException e = assertThrows(WebhookVerificationException.class,
                () -> AxiamWebhooks.verify(Sensitive.of(""), header, body));
        assertEquals(WebhookVerificationException.Reason.SIGNATURE_MISMATCH, e.reason());
    }

    /** HMAC-SHA256 with a zero-length key: SecretKeySpec refuses one, 64 zero bytes are the same key. */
    private static String emptyKeyMac(byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(new byte[64], "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(data));
    }
}
