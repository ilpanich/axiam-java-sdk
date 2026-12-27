package io.axiam.sdk.webhook;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.Sensitive;
import io.axiam.sdk.webhook.WebhookVerificationException.Reason;

import org.jspecify.annotations.Nullable;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Webhook-signature verification for inbound AXIAM webhook deliveries
 * (CONTRACT.md &sect;13, T-145).
 *
 * <p>The header is
 * {@code t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]}, where
 * {@code v1 = HMAC-SHA256(secret, "<t>.<raw_body>")} and (contract 1.75)
 * {@code v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<delivery id>\n<event type>\n<raw_body>")}.
 * {@code v2} covers the delivery id and the event type; {@code v1} covers neither.
 *
 * <p>Pass the {@code X-Axiam-Delivery} and {@code X-Axiam-Event} headers through
 * {@link WebhookVerifyOptions}. When your server is AXIAM 1.8.0 or later, switch on
 * {@code requireV2}: without it, somebody who captured a delivery can strip the new
 * signature and replay the body for up to five minutes under another delivery id.
 *
 * <p><strong>Deduplication.</strong> The SDK ships no store. The key is the webhook plus
 * {@link WebhookEvent#deliveryId()}, only from a result verified with {@code v2}; keep it at
 * least as long as the webhook retries and never less than 24 hours; mark it done after the
 * work succeeded; answer a done key with {@code 2xx} and one still in progress with
 * {@code 503}; never key on the signature, {@code t} or the body.
 *
 * <p>Without this class every integrator hand-rolls the HMAC comparison (or
 * skips it) &mdash; this is the gap &sect;13 closes.
 *
 * <p><strong>{@code body} MUST be the exact raw bytes received off the
 * wire.</strong> Never re-serialize a parsed JSON body before calling
 * {@link #verify}: re-encoding changes key order and whitespace, which
 * produces different bytes than the server signed and breaks the MAC
 * (CONTRACT.md &sect;13.3 rule 1).
 */
public final class AxiamWebhooks {

    /**
     * Default two-sided freshness window applied to the signature header's
     * {@code t=} timestamp (CONTRACT.md &sect;13.2/&sect;13.3 rule 5): a
     * delivery is accepted only when {@code abs(now - t) <= DEFAULT_TOLERANCE},
     * unless a caller-supplied {@code tolerance} overrides it.
     */
    public static final Duration DEFAULT_TOLERANCE = Duration.ofSeconds(300);

    private static final String V1_ALGO = "HmacSHA256";
    private static final String V2_ALGO = "HmacSHA512";

    /** The longest delivery id and event type a {@code v2} signature may cover, in bytes. */
    private static final int MAX_DELIVERY_ID = 128;

    private static final int MAX_EVENT_TYPE = 255;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private AxiamWebhooks() {
    }

    /**
     * Verifies {@code signatureHeader} against {@code body}, keyed by
     * {@code secret}, using the default {@link #DEFAULT_TOLERANCE} freshness
     * window and the system UTC clock.
     *
     * @param secret          the webhook's plaintext secret
     * @param signatureHeader the raw {@code X-Axiam-Signature} header value
     * @param body            the exact raw request body bytes received off
     *                        the wire
     * @return the verified {@link WebhookEvent}
     * @throws WebhookVerificationException if verification fails for any
     *                                       reason (see {@link Reason})
     */
    public static WebhookEvent verify(Sensitive secret, String signatureHeader, byte[] body) {
        return verify(secret, signatureHeader, body, DEFAULT_TOLERANCE, Clock.systemUTC());
    }

    /**
     * Verifies {@code signatureHeader} against {@code body}, keyed by
     * {@code secret}, using {@code tolerance} as the freshness window and
     * the system UTC clock.
     *
     * @param secret          the webhook's plaintext secret
     * @param signatureHeader the raw {@code X-Axiam-Signature} header value
     * @param body            the exact raw request body bytes received off
     *                        the wire
     * @param tolerance       the two-sided freshness window applied to the
     *                        signature header's {@code t=} timestamp
     * @return the verified {@link WebhookEvent}
     * @throws WebhookVerificationException if verification fails for any
     *                                       reason (see {@link Reason})
     */
    public static WebhookEvent verify(Sensitive secret, String signatureHeader, byte[] body, Duration tolerance) {
        return verify(secret, signatureHeader, body, tolerance, Clock.systemUTC());
    }

    /**
     * As {@link #verify(Sensitive, String, byte[], WebhookVerifyOptions)} with no delivery
     * headers, so only {@code v1} can be checked: a header carrying only {@code v2} is refused.
     * {@code clock} is an injection seam for tests.
     *
     * @param secret          the webhook's plaintext secret
     * @param signatureHeader the raw {@code X-Axiam-Signature} header value
     * @param body            the exact raw request body bytes received off
     *                        the wire
     * @param tolerance       the two-sided freshness window applied to the
     *                        signature header's {@code t=} timestamp
     * @param clock           the clock used to evaluate freshness
     * @return the verified {@link WebhookEvent}
     * @throws WebhookVerificationException if verification fails for any
     *                                       reason (see {@link Reason})
     */
    public static WebhookEvent verify(Sensitive secret, String signatureHeader, byte[] body, Duration tolerance, Clock clock) {
        Objects.requireNonNull(tolerance, "tolerance");
        Objects.requireNonNull(clock, "clock");
        return verify(secret, signatureHeader, body,
                WebhookVerifyOptions.builder().tolerance(tolerance).clock(clock).build());
    }

    /**
     * Verifies {@code signatureHeader} against {@code body}, keyed by
     * {@code secret}, per CONTRACT.md &sect;13.
     *
     * <p>The verification algorithm, in order:
     * <ol>
     *   <li>Refuse an empty secret.</li>
     *   <li>Parse exactly one {@code t} and every {@code v1} and {@code v2}. Unknown keys
     *       are ignored; neither version present &rarr; {@link Reason#MISSING_V1}.
     *       {@code t} must be digits only.</li>
     *   <li>Freshness, in both directions.</li>
     *   <li>If there is a {@code v2} and both delivery values were given: they must be
     *       visible ASCII (0x21-0x7E), at most 128 and 255 bytes, and {@code v2} alone
     *       decides &mdash; a mismatch is a failure even where {@code v1} matches.</li>
     *   <li>Otherwise {@code v1}, unless {@code requireV2} is set.</li>
     * </ol>
     *
     * <p>Comparisons are constant-time over decoded bytes. A value that does not decode
     * does not match and does not stop the others. The separate
     * {@code X-Axiam-Timestamp} header is not read.
     *
     * @param secret          the webhook's plaintext secret
     * @param signatureHeader the raw {@code X-Axiam-Signature} header value
     * @param body            the exact raw request body bytes received off
     *                        the wire
     * @param options         delivery headers, {@code requireV2}, tolerance and clock
     * @return the verified {@link WebhookEvent}, carrying only signed data
     * @throws WebhookVerificationException if verification fails for any
     *                                       reason (see {@link Reason}).
     *                                       Its message never contains the
     *                                       expected/received signature or
     *                                       the secret.
     */
    public static WebhookEvent verify(Sensitive secret, String signatureHeader, byte[] body,
            WebhookVerifyOptions options) {
        Objects.requireNonNull(secret, "secret");
        Objects.requireNonNull(signatureHeader, "signatureHeader");
        Objects.requireNonNull(body, "body");
        Objects.requireNonNull(options, "options");

        // §13.3 rule 8: HMAC accepts an empty key, which anyone can sign with. Refused before any MAC.
        if (secret.expose().isEmpty()) {
            throw new WebhookVerificationException(Reason.SIGNATURE_MISMATCH, "the webhook secret is empty");
        }

        ParsedHeader parsed = parseHeader(signatureHeader);
        long t = parseTimestamp(parsed.timestamp());

        long age = options.clock().instant().getEpochSecond() - t;
        long toleranceSeconds = options.tolerance().getSeconds();
        if (age > toleranceSeconds) {
            throw new WebhookVerificationException(Reason.TIMESTAMP_TOO_OLD);
        }
        if (age < -toleranceSeconds) {
            throw new WebhookVerificationException(Reason.TIMESTAMP_TOO_NEW);
        }

        String deliveryId = options.deliveryId();
        String eventType = options.eventType();
        if (!parsed.v2().isEmpty() && deliveryId != null && eventType != null) {
            if (!isSignable(deliveryId, MAX_DELIVERY_ID) || !isSignable(eventType, MAX_EVENT_TYPE)) {
                throw new WebhookVerificationException(Reason.MALFORMED_HEADER);
            }
            // A wrong v2 is final: falling back to v1 would let a good old v1 carry a
            // changed delivery id or event type.
            String prefix = "axiam-webhook-v2\n" + parsed.timestamp() + "\n" + deliveryId + "\n"
                    + eventType + "\n";
            requireMatch(parsed.v2(), computeHmac(V2_ALGO, secret, prefix, body));
            return new WebhookEvent(eventType, t, body, deliveryId, SignatureVersion.V2);
        }

        if (options.requireV2()) {
            throw new WebhookVerificationException(Reason.SIGNATURE_MISMATCH, "a v2 signature is required");
        }
        if (parsed.v1().isEmpty()) {
            throw new WebhookVerificationException(Reason.MISSING_V1);
        }
        requireMatch(parsed.v1(), computeHmac(V1_ALGO, secret, parsed.timestamp() + ".", body));
        return new WebhookEvent(bestEffortEventType(body), t, body);
    }

    private static long parseTimestamp(String value) {
        // Digits only: Long.parseLong would also take a sign and non-ASCII digits.
        if (value.isEmpty() || !value.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new WebhookVerificationException(Reason.INVALID_TIMESTAMP);
        }
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            throw new WebhookVerificationException(Reason.INVALID_TIMESTAMP);
        }
    }

    /** 1 to {@code limit} bytes of visible ASCII. */
    private static boolean isSignable(String value, int limit) {
        return !value.isEmpty() && value.length() <= limit
                && value.chars().allMatch(c -> c >= 0x21 && c <= 0x7e);
    }

    /** Compares every candidate in constant time and throws when none matches. */
    private static void requireMatch(List<String> candidates, byte[] computed) {
        boolean matched = false;
        for (String candidate : candidates) {
            byte[] decoded;
            try {
                decoded = HexFormat.of().parseHex(candidate);
            } catch (IllegalArgumentException e) {
                // Fail closed for this candidate: never fall back to a raw
                // hex-string comparison. Keep checking the others.
                continue;
            }
            matched |= MessageDigest.isEqual(decoded, computed);
        }
        if (!matched) {
            throw new WebhookVerificationException(Reason.SIGNATURE_MISMATCH);
        }
    }

    /**
     * Computes the HMAC of {@code prefix} followed by {@code body}. The {@code t}
     * inside {@code prefix} is the exact header bytes (never a re-formatted
     * {@code long}).
     */
    private static byte[] computeHmac(String algorithm, Sensitive secret, String prefix, byte[] body) {
        try {
            Mac mac = Mac.getInstance(algorithm);
            mac.init(new SecretKeySpec(secret.expose().getBytes(StandardCharsets.UTF_8), algorithm));
            mac.update(prefix.getBytes(StandardCharsets.UTF_8));
            return mac.doFinal(body);
        } catch (GeneralSecurityException e) {
            // Both are mandatory or universally provided on standard JVMs and
            // SecretKeySpec never rejects a non-empty UTF-8 key for them, so
            // this is unreachable in practice.
            throw new IllegalStateException(algorithm + " is unavailable", e);
        }
    }

    /** {@code value} without the spaces and tabs around it. */
    private static String trimBlanks(String value) {
        int from = 0;
        int to = value.length();
        while (from < to && (value.charAt(from) == ' ' || value.charAt(from) == '\t')) {
            from++;
        }
        while (to > from && (value.charAt(to - 1) == ' ' || value.charAt(to - 1) == '\t')) {
            to--;
        }
        return value.substring(from, to);
    }

    /**
     * Splits {@code header} into comma-separated {@code key=value} pairs and
     * extracts exactly one {@code t} and every {@code v1} and {@code v2} (CONTRACT.md
     * &sect;13.3 rule 3). Unknown keys and malformed (non
     * {@code "key=value"}) pairs are ignored for forward compatibility.
     *
     * @throws WebhookVerificationException {@link Reason#MALFORMED_HEADER}
     *                                       for an empty header, a missing
     *                                       {@code t}, or more than one
     *                                       {@code t}; {@link Reason#MISSING_V1}
     *                                       for a header with a valid
     *                                       {@code t} but neither a
     *                                       {@code v1} nor a {@code v2}
     */
    private static ParsedHeader parseHeader(String header) {
        String timestamp = null;
        boolean haveTimestamp = false;
        List<String> v1 = new ArrayList<>();
        List<String> v2 = new ArrayList<>();

        for (String part : header.split(",", -1)) {
            // An element without "=" is a key with an empty value; spaces and tabs around a key
            // and a value are removed; unknown keys, the empty one included, are ignored.
            int eq = part.indexOf('=');
            String key = trimBlanks(eq < 0 ? part : part.substring(0, eq));
            String value = eq < 0 ? "" : trimBlanks(part.substring(eq + 1));
            if ("t".equals(key)) {
                if (haveTimestamp) {
                    // More than one t is ambiguous — fail closed rather
                    // than picking one arbitrarily.
                    throw new WebhookVerificationException(Reason.MALFORMED_HEADER);
                }
                timestamp = value;
                haveTimestamp = true;
            } else if ("v1".equals(key)) {
                v1.add(value);
            } else if ("v2".equals(key)) {
                v2.add(value);
            }
            // Unknown keys are ignored (forward compatibility).
        }

        if (!haveTimestamp) {
            throw new WebhookVerificationException(Reason.MALFORMED_HEADER);
        }
        if (v1.isEmpty() && v2.isEmpty()) {
            throw new WebhookVerificationException(Reason.MISSING_V1);
        }
        return new ParsedHeader(timestamp, List.copyOf(v1), List.copyOf(v2));
    }

    /**
     * Decodes {@code body}'s top-level {@code "event"} string field for
     * caller convenience. Any failure (non-JSON body, non-object body,
     * missing or non-string {@code "event"} field) yields {@code null}
     * rather than an exception: by the time this runs, {@link #verify} has
     * already accepted {@code body}'s raw bytes against the MAC, so a body
     * that fails this best-effort decode is still a verified delivery.
     */
    private static @Nullable String bestEffortEventType(byte[] body) {
        try {
            JsonNode root = MAPPER.readTree(body);
            JsonNode eventNode = root.get("event");
            return eventNode != null && eventNode.isTextual() ? eventNode.asText() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private record ParsedHeader(String timestamp, List<String> v1, List<String> v2) {
    }
}
