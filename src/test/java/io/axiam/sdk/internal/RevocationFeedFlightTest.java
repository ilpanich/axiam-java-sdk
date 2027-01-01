package io.axiam.sdk.internal;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.SocketPolicy;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;10.4 rules 2 and 3 (contract 1.77): one fetch, in the background, that ages out. */
class RevocationFeedFlightTest {

    private static final String SID = "99999999-9999-4999-8999-999999999999";

    private static MockResponse listing(String sid, int ttl) {
        return new MockResponse().setBody("{\"alg\":\"SHA-256\",\"ttl\":" + ttl + ",\"revoked\":[\""
                + RevocationFeed.entryFor(sid) + "\"]}");
    }

    private static RevocationFeed feed(MockWebServer server, AtomicLong clock) {
        return new RevocationFeed(new OkHttpClient(), server.url("/").toString(),
                RevocationFeed.DEFAULT_POLL_INTERVAL, clock::get);
    }

    @Test
    void revocationFeedVectors() throws Exception {
        JsonNode group;
        try (InputStream in = getClass().getResourceAsStream("/conformance-vectors.json")) {
            group = new ObjectMapper().readTree(in).path("groups").path("revocation_feed");
        }
        String heldSid = group.path("held_sid").asText();
        for (JsonNode c : group.path("cases")) {
            String set = c.path("set").asText();
            assertTrue(set.equals("replaced") || set.equals("kept"), "unknown set: " + set);
            try (MockWebServer server = new MockWebServer()) {
                server.enqueue(listing(heldSid, 900));
                server.enqueue(new MockResponse().setResponseCode(c.path("status").asInt())
                        .setBody(c.path("body").asText()));
                server.start();
                RevocationFeed feed = feed(server, new AtomicLong());
                feed.refresh();
                feed.refresh();
                String name = c.path("name").asText();
                c.path("revoked").forEach(sid -> assertTrue(feed.isRevoked(sid.asText()), name + " " + sid));
                c.path("admitted").forEach(sid -> assertFalse(feed.isRevoked(sid.asText()), name + " " + sid));
            }
        }
    }

    @Test
    void aStaleSetIsAnsweredWithoutWaitingAndOnceFetched() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(listing(SID, 900));
            server.enqueue(listing(SID, 900).setHeadersDelay(3, TimeUnit.SECONDS));
            server.start();
            AtomicLong clock = new AtomicLong();
            RevocationFeed feed = feed(server, clock);
            assertTrue(feed.isRevoked(SID));
            clock.addAndGet(60_000);
            long started = System.nanoTime();
            for (int i = 0; i < 20; i++) {
                assertTrue(feed.isRevoked(SID));
            }
            assertTrue(System.nanoTime() - started < Duration.ofSeconds(2).toNanos(), "no guard waited");
            server.takeRequest(2, TimeUnit.SECONDS);
            server.takeRequest(2, TimeUnit.SECONDS);
            assertEquals(2, server.getRequestCount());
        }
    }

    @Test
    void theFirstFetchIsSharedAndOutlivesACancelledCaller() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(listing(SID, 900).setHeadersDelay(1, TimeUnit.SECONDS));
            server.start();
            RevocationFeed feed = feed(server, new AtomicLong());
            Thread first = new Thread(() -> feed.isRevoked(SID));
            first.start();
            server.takeRequest(2, TimeUnit.SECONDS);
            first.interrupt();
            List<CompletableFuture<Boolean>> others = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                others.add(CompletableFuture.supplyAsync(() -> feed.isRevoked(SID)));
            }
            for (CompletableFuture<Boolean> other : others) {
                assertTrue(other.get(5, TimeUnit.SECONDS));
            }
            assertEquals(1, server.getRequestCount());
        }
    }

    @Test
    void aSilentFeedHoldsNoGuardPastTheTimeout() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
            server.start();
            long started = System.nanoTime();
            assertFalse(feed(server, new AtomicLong()).isRevoked(SID));
            assertTrue(System.nanoTime() - started < Duration.ofSeconds(8).toNanos());
        }
    }

    @Test
    void theHeldSetAgesOutAfterTtl() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(listing(SID, 60));
            server.enqueue(new MockResponse().setResponseCode(500));
            server.enqueue(new MockResponse().setResponseCode(500));
            server.start();
            AtomicLong clock = new AtomicLong();
            RevocationFeed feed = feed(server, clock);
            assertTrue(feed.isRevoked(SID));
            clock.addAndGet(59_000);
            assertTrue(feed.isRevoked(SID));
            clock.addAndGet(2_000);
            assertFalse(feed.isRevoked(SID));
        }
    }
}
