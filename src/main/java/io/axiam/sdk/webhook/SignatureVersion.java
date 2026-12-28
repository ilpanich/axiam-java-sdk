package io.axiam.sdk.webhook;

/** Which signature of a delivery was verified (CONTRACT.md &sect;13.3 rule 9). */
public enum SignatureVersion {
    /** {@code v1}: covers the timestamp and the body only. */
    V1,
    /** {@code v2}: also covers the delivery id and the event type (contract 1.75). */
    V2
}
