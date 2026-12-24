package io.axiam.sdk.ssf;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The in-memory {@link ReplayStore}: one process, not shared, and empty again after a restart, so a
 * SET accepted before a restart is accepted again within the replay window. A receiver that cannot
 * accept that supplies a persistent, shared store. Entries expire after the duration given and are
 * purged as new ones are recorded.
 */
public final class MemoryReplayStore implements ReplayStore {

    /** {@code jti} &rarr; when it expires. */
    private final Map<String, Instant> seen = new HashMap<>();
    private final Clock clock;

    /** Creates an empty store on the system clock. */
    public MemoryReplayStore() {
        this(Clock.systemUTC());
    }

    /**
     * Creates an empty store expiring entries by {@code clock}.
     *
     * @param clock the clock
     */
    public MemoryReplayStore(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public synchronized boolean checkAndRecord(String jti, Duration window) {
        Instant now = clock.instant();
        seen.values().removeIf(expires -> !expires.isAfter(now));
        if (seen.containsKey(jti)) {
            return false;
        }
        Instant expires;
        try {
            expires = now.plus(window);
        } catch (ArithmeticException | DateTimeException e) {
            expires = Instant.MAX;
        }
        seen.put(jti, expires);
        return true;
    }
}
