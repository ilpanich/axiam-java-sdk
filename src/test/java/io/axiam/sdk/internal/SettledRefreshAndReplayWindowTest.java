package io.axiam.sdk.internal;

import io.axiam.sdk.amqp.NonceStore;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** CONTRACT.md &sect;9 rule 6(d), and replay stores that must outlast the acceptance window. */
class SettledRefreshAndReplayWindowTest {

    @Test
    void onlyAHolderOfTheReplacedTokenIsHandedTheSettledResult() {
        RefreshGuard guard = new RefreshGuard();
        AtomicInteger calls = new AtomicInteger();
        java.util.function.Supplier<TokenPair> refresh =
                () -> new TokenPair("access-" + calls.incrementAndGet(), "r", 0L);

        guard.refreshIfNeeded("access-0", refresh);
        assertEquals("access-1", guard.refreshIfNeeded("access-0", refresh).access());
        assertEquals(1, calls.get());

        assertEquals("access-2", guard.refreshIfNeeded("", refresh).access());
        assertEquals("access-3", guard.refreshIfNeeded("something-else", refresh).access());
    }

    @Test
    void aSettledRefreshStillAwaitingItsSlotIsNotJoined() {
        RefreshGuard guard = new RefreshGuard();
        AtomicInteger calls = new AtomicInteger();
        java.util.function.Supplier<TokenPair> refresh =
                () -> new TokenPair("access-" + calls.incrementAndGet(), "r", 0L);
        guard.afterPublishHook = () -> {
            guard.afterPublishHook = null;
            // a 401 that refused some other token than the one just replaced
            assertEquals("access-2", guard.refreshIfNeeded("refused", refresh).access());
        };

        guard.refreshIfNeeded("access-0", refresh);

        assertEquals(2, calls.get());
    }

    @Test
    void aNonceIsStillKnownAtTheLastInstantItsMessageIsAccepted() {
        NonceStore store = new NonceStore(Duration.ofSeconds(60));
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        store.observe("n", now);
        assertFalse(store.observe("n", now.plusSeconds(60)));
    }
}
