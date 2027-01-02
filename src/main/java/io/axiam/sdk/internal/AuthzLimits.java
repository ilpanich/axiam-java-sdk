package io.axiam.sdk.internal;

import java.nio.charset.StandardCharsets;
import org.jspecify.annotations.Nullable;

/** What the server evaluates in one check (CONTRACT.md &sect;11.2 rule 15). */
public final class AuthzLimits {

    /** The most checks one request may carry. */
    public static final int MAX_BATCH = 100;

    private static final int MAX_NAME_BYTES = 256;

    private AuthzLimits() {
    }

    /**
     * Refuses an action or scope the server would not evaluate, before any request.
     *
     * @param operation the SDK operation
     * @param field     {@code action} or {@code scope}
     * @param value     the name, or {@code null} when there is none
     * @throws io.axiam.sdk.errors.ValidationError when it is longer than 256 bytes of UTF-8
     */
    public static void requireName(String operation, String field, @Nullable String value) {
        if (value != null && value.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
            throw LocalRefusal.of(operation, field,
                    "must be at most 256 bytes of UTF-8 (CONTRACT.md §11.2 rule 15)");
        }
    }
}
