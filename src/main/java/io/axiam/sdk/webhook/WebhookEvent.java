package io.axiam.sdk.webhook;

import org.jspecify.annotations.Nullable;

/**
 * A webhook delivery whose {@code X-Axiam-Signature} has already been
 * verified by {@link AxiamWebhooks#verify}.
 *
 * <p>Note on equality: {@code equals()}/{@code hashCode()} on {@code byte[]}
 * fields are reference-based (standard Java record behavior) — this record
 * is not intended for content-based comparison of {@link #body()}; compare
 * {@code java.util.Arrays.equals(a.body(), b.body())} directly if needed.
 *
 * @param type      after {@code v2} the signed {@code X-Axiam-Event} value; after
 *                  {@code v1} the string member {@code "event"} of {@link #body()},
 *                  or {@code null} when it has none
 * @param timestamp the verified {@code t=} value from the signature header
 *                  (unix seconds). {@code X-Axiam-Timestamp} carries the
 *                  same value redundantly (CONTRACT.md &sect;13.3 rule 2);
 *                  {@link AxiamWebhooks#verify} does not read that header at
 *                  all, so if a caller also received it and wants to enforce
 *                  equality, compare it against {@code timestamp} themselves.
 * @param body      the exact raw bytes that were verified, unmodified
 * @param deliveryId       the signed {@code X-Axiam-Delivery} value after {@code v2}
 *                         (the deduplication key, with the webhook); {@code null}
 *                         after {@code v1}, where there is no safe key
 * @param signatureVersion which signature was checked
 */
public record WebhookEvent(@Nullable String type, long timestamp, byte[] body,
        @Nullable String deliveryId, SignatureVersion signatureVersion) {

    /**
     * An event verified with {@code v1}: no delivery id.
     *
     * @param type      the event type, or {@code null}
     * @param timestamp the {@code t=} value
     * @param body      the raw body
     */
    public WebhookEvent(@Nullable String type, long timestamp, byte[] body) {
        this(type, timestamp, body, null, SignatureVersion.V1);
    }
}
