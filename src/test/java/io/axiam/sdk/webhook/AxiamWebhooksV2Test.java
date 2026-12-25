package io.axiam.sdk.webhook;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.Sensitive;
import io.axiam.sdk.webhook.WebhookVerificationException.Reason;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CONTRACT.md &sect;13 (contract 1.75): the {@code v2} webhook signature, driven by the shared
 * cross-SDK vectors in {@code webhook-signature-vectors.json}.
 */
class AxiamWebhooksV2Test {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final JsonNode VECTORS = load();
    private static final String DELIVERY = "0197f3a0-0000-7000-8000-000000000001";

    private static JsonNode load() {
        try (InputStream in = AxiamWebhooksV2Test.class.getResourceAsStream("/webhook-signature-vectors.json")) {
            return MAPPER.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static JsonNode vector(String name) {
        for (JsonNode c : VECTORS.get("cases")) {
            if (c.get("name").asText().equals(name)) {
                return c;
            }
        }
        throw new AssertionError("no vector " + name);
    }

    private static String text(JsonNode node) {
        return node.isNull() ? null : node.asText();
    }

    private static WebhookVerifyOptions.Builder options(JsonNode c) {
        return WebhookVerifyOptions.builder()
                .deliveryId(text(c.get("delivery_header")))
                .eventType(text(c.get("event_header")))
                .requireV2(c.get("require_v2").asBoolean())
                .tolerance(Duration.ofSeconds(VECTORS.get("tolerance_secs").asLong()))
                .clock(Clock.fixed(Instant.ofEpochSecond(c.get("now").asLong()), ZoneOffset.UTC));
    }

    private static void run(JsonNode c) throws IOException {
        String name = c.get("name").asText();
        byte[] body = HexFormat.of().parseHex(c.get("body_hex").asText());
        Sensitive secret = Sensitive.of(c.get("secret").asText());
        String header = c.get("signature_header").asText();

        if (!c.get("expect").asText().equals("accept")) {
            assertThrows(WebhookVerificationException.class,
                    () -> AxiamWebhooks.verify(secret, header, body, options(c).build()), name);
            return;
        }
        WebhookEvent event = assertDoesNotThrow(
                () -> AxiamWebhooks.verify(secret, header, body, options(c).build()), name);
        assertEquals(1785700000L, event.timestamp(), name);
        assertArrayEquals(body, event.body(), name);
        if (c.get("signed_by").asText().equals("v2")) {
            assertEquals(SignatureVersion.V2, event.signatureVersion(), name);
            assertEquals(c.get("delivery_header").asText(), event.deliveryId(), name);
            assertEquals(c.get("event_header").asText(), event.type(), name);
        } else {
            assertEquals(SignatureVersion.V1, event.signatureVersion(), name);
            assertNull(event.deliveryId(), name);
            JsonNode json = body.length == 0 ? null : MAPPER.readTree(body);
            assertEquals(json == null || json.get("event") == null ? null : json.get("event").asText(),
                    event.type(), name);
        }
    }

    @Test
    void v2Only() throws IOException {
        run(vector("v2_only"));
    }

    @Test
    void deliveryIdChanged() throws IOException {
        run(vector("delivery_id_changed"));
    }

    @Test
    void wrongV2GoodV1() throws IOException {
        run(vector("wrong_v2_good_v1"));
    }

    @Test
    void everySharedVector() throws IOException {
        assertEquals(17, VECTORS.get("cases").size());
        for (JsonNode c : VECTORS.get("cases")) {
            run(c);
        }
    }

    private static Reason reasonOf(String header, String delivery, String event) {
        JsonNode c = vector("mixed");
        String signature = header == null ? c.get("signature_header").asText() : header;
        WebhookVerificationException e = assertThrows(WebhookVerificationException.class,
                () -> AxiamWebhooks.verify(Sensitive.of(c.get("secret").asText()), signature,
                        HexFormat.of().parseHex(c.get("body_hex").asText()),
                        options(c).deliveryId(delivery).eventType(event).build()));
        String expected = c.get("signature_header").asText();
        assertFalse(e.getMessage().contains(expected.substring(expected.indexOf("v2=") + 3)));
        return e.reason();
    }

    @Test
    void deliveryValuesOutsideTheLimitsAreRefused() {
        for (String bad : new String[] {"", "a b", "a\u007f", "a\u00e9", "a".repeat(129)}) {
            assertEquals(Reason.MALFORMED_HEADER, reasonOf(null, bad, "user.created"), bad);
        }
        for (String bad : new String[] {"", "a\tb", "a".repeat(256)}) {
            assertEquals(Reason.MALFORMED_HEADER, reasonOf(null, DELIVERY, bad), bad);
        }
        // At the limits the values are signable, so only the MAC refuses them.
        assertEquals(Reason.SIGNATURE_MISMATCH, reasonOf(null, "a".repeat(128), "a".repeat(255)));
    }

    @Test
    void candidatesAndMissingValues() {
        JsonNode c = vector("mixed");
        String good = c.get("signature_header").asText();
        String v2 = good.substring(good.indexOf("v2="));
        String t = "t=1785700000,";
        assertDoesNotThrow(() -> AxiamWebhooks.verify(Sensitive.of(c.get("secret").asText()),
                t + "v2=zz,v2=" + "0".repeat(128) + "," + v2,
                HexFormat.of().parseHex(c.get("body_hex").asText()), options(c).build()));
        assertEquals(Reason.SIGNATURE_MISMATCH, reasonOf(t + "v2=" + "0".repeat(64), DELIVERY, "user.created"));
        // Only a v2, and nothing to check it with.
        assertEquals(Reason.MISSING_V1, reasonOf(t + v2, null, null));
        assertEquals(Reason.INVALID_TIMESTAMP, reasonOf("t=+1785700000," + v2, DELIVERY, "user.created"));
    }
}
