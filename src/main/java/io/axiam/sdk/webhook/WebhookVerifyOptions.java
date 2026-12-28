package io.axiam.sdk.webhook;

import org.jspecify.annotations.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;

/**
 * Options of {@link AxiamWebhooks#verify(io.axiam.sdk.Sensitive, String, byte[], WebhookVerifyOptions)}.
 * Immutable; build with {@link #builder()}.
 *
 * <p>Pass the {@code X-Axiam-Delivery} and {@code X-Axiam-Event} headers. When your server is AXIAM
 * 1.8.0 or later, switch on {@link Builder#requireV2(boolean)}: without it, somebody who captured a
 * delivery can strip the new signature and replay the body for up to five minutes under another
 * delivery id.
 */
public final class WebhookVerifyOptions {

    private final @Nullable String deliveryId;
    private final @Nullable String eventType;
    private final boolean requireV2;
    private final Duration tolerance;
    private final Clock clock;

    private WebhookVerifyOptions(Builder builder) {
        this.deliveryId = builder.deliveryId;
        this.eventType = builder.eventType;
        this.requireV2 = builder.requireV2;
        this.tolerance = builder.tolerance;
        this.clock = builder.clock;
    }

    /**
     * Returns a builder holding the defaults: no delivery headers, {@code v1} accepted,
     * {@link AxiamWebhooks#DEFAULT_TOLERANCE} and the system UTC clock.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    @Nullable String deliveryId() {
        return deliveryId;
    }

    @Nullable String eventType() {
        return eventType;
    }

    boolean requireV2() {
        return requireV2;
    }

    Duration tolerance() {
        return tolerance;
    }

    Clock clock() {
        return clock;
    }

    /** Builder of {@link WebhookVerifyOptions}. */
    public static final class Builder {

        private @Nullable String deliveryId;
        private @Nullable String eventType;
        private boolean requireV2;
        private Duration tolerance = AxiamWebhooks.DEFAULT_TOLERANCE;
        private Clock clock = Clock.systemUTC();

        private Builder() {
        }

        /**
         * The {@code X-Axiam-Delivery} header exactly as received.
         *
         * @param value the header value, or {@code null} when not given
         * @return this builder
         */
        public Builder deliveryId(@Nullable String value) {
            this.deliveryId = value;
            return this;
        }

        /**
         * The {@code X-Axiam-Event} header exactly as received.
         *
         * @param value the header value, or {@code null} when not given
         * @return this builder
         */
        public Builder eventType(@Nullable String value) {
            this.eventType = value;
            return this;
        }

        /**
         * Refuses a delivery that cannot be checked with {@code v2}. Off by default.
         *
         * @param value whether {@code v2} is required
         * @return this builder
         */
        public Builder requireV2(boolean value) {
            this.requireV2 = value;
            return this;
        }

        /**
         * The two-sided freshness window applied to {@code t=}.
         *
         * @param value the window
         * @return this builder
         */
        public Builder tolerance(Duration value) {
            this.tolerance = Objects.requireNonNull(value, "tolerance");
            return this;
        }

        /**
         * The clock freshness is evaluated against (a test seam).
         *
         * @param value the clock
         * @return this builder
         */
        public Builder clock(Clock value) {
            this.clock = Objects.requireNonNull(value, "clock");
            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options
         */
        public WebhookVerifyOptions build() {
            return new WebhookVerifyOptions(this);
        }
    }
}
