package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;9 rule 8 (contract 1.75): a late refresh does not bring a session back. */
class LateRefreshTest {

    private static final String UUID_TEXT = "33333333-3333-3333-3333-333333333333";

    private static String token(String name) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"u\",\"tenant_id\":\"" + UUID_TEXT + "\",\"org_id\":\"" + UUID_TEXT + "\",\"jti\":\"" + name
                + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + 900) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private static MockResponse session(String access, String csrf) {
        return new MockResponse()
                .addHeader("Set-Cookie", "axiam_access=" + access + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=r-" + csrf + "; Path=/")
                .addHeader("X-CSRF-Token", csrf)
                .setBody("{\"session_id\":\"s\",\"expires_in\":900}");
    }

    /** Holds the refresh response on the wire until {@code release}. */
    private static final class Server extends Dispatcher {
        final String first = token("first");
        final String second = token("second");
        final String stale = token("stale");
        final CountDownLatch refreshArrived = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        private final AtomicInteger logins = new AtomicInteger();

        @Override
        public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
            switch (request.getPath()) {
                case "/api/v1/auth/login":
                    return logins.incrementAndGet() == 1 ? session(first, "c1") : session(second, "c2");
                case "/api/v1/auth/refresh":
                    refreshArrived.countDown();
                    release.await(10, TimeUnit.SECONDS);
                    return session(stale, "c-stale");
                case "/api/v1/auth/logout":
                    return new MockResponse().setResponseCode(204)
                            .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                            .addHeader("Set-Cookie", "axiam_refresh=; Max-Age=0; Path=/");
                default:
                    return new MockResponse().setBody("{\"allowed\":true}");
            }
        }
    }

    private interface Scenario {
        void run(AxiamClient client, Server server, MockWebServer http, CompletableFuture<Void> late) throws Exception;
    }

    private static void withHeldRefresh(Scenario scenario) throws Exception {
        try (MockWebServer http = new MockWebServer()) {
            Server server = new Server();
            http.setDispatcher(server);
            http.start();
            try (AxiamClient client = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme").build()) {
                client.login("a@example.com", "pw");
                CompletableFuture<Void> late = client.refreshAsync();
                assertTrue(server.refreshArrived.await(10, TimeUnit.SECONDS));
                scenario.run(client, server, http, late);
            } finally {
                server.release.countDown();
            }
        }
    }

    private static void assertDiscarded(Server server, CompletableFuture<Void> late) {
        server.release.countDown();
        CompletionException e = assertThrows(CompletionException.class, late::join);
        assertInstanceOf(AuthError.class, e.getCause());
    }

    @Test
    void refreshInFlightThenLogin() throws Exception {
        withHeldRefresh((client, server, http, late) -> {
            client.login("b@example.com", "pw");
            assertDiscarded(server, late);
            assertEquals(server.second, client.session().cachedAccessToken());
            assertEquals("c2", client.session().csrfToken());
            assertNull(client.refreshGuard().cachedAccessToken());
            for (int i = 0; i < 3; i++) {
                http.takeRequest();
            }
            client.can("read", UUID_TEXT);
            RecordedRequest next = http.takeRequest();
            assertEquals("Bearer " + server.second, next.getHeader("Authorization"));
            assertTrue(next.getHeader("Cookie").contains(server.second));
            assertTrue(!next.getHeader("Cookie").contains(server.stale));
        });
    }

    @Test
    void refreshInFlightThenLogout() throws Exception {
        withHeldRefresh((client, server, http, late) -> {
            client.logout();
            assertDiscarded(server, late);
            assertNull(client.session().cachedAccessToken());
            assertNull(client.refreshGuard().cachedAccessToken());
            int before = http.getRequestCount();
            assertThrows(AuthError.class, client::refresh);
            assertEquals(before, http.getRequestCount());
        });
    }

    @Test
    void refreshInFlightThenClose() throws Exception {
        withHeldRefresh((client, server, http, late) -> {
            client.close();
            assertDiscarded(server, late);
            assertNull(client.session().cachedAccessToken());
        });
    }
}
