package io.axiam.sdk.internal;

import org.jspecify.annotations.Nullable;

/**
 * CONTRACT.md &sect;10.1 "Time claims" (contract 1.75): the one range every {@code exp},
 * {@code nbf} and {@code iat} an SDK judges is held to, checked on the raw payload before any
 * conversion or arithmetic. Fractions are allowed (RFC 7519 {@code NumericDate}); a caller working
 * in whole seconds rounds {@code exp} down and {@code nbf}/{@code iat} up.
 */
public final class TimeClaims {

    /** The largest acceptable value, the end of the year 9999. */
    public static final long MAX_EPOCH_SECONDS = 253_402_300_799L;

    private TimeClaims() {
    }

    /**
     * Whether {@code value} is a number from 0 to {@link #MAX_EPOCH_SECONDS}.
     *
     * @param value the raw claim value
     * @return {@code false} for anything else: a string, {@code null}, NaN, an infinity, a number
     *         outside the range
     */
    public static boolean isNumericDate(@Nullable Object value) {
        // Two-sided, so NaN fails too.
        return value instanceof Number n && n.doubleValue() >= 0 && n.doubleValue() <= MAX_EPOCH_SECONDS;
    }
}
