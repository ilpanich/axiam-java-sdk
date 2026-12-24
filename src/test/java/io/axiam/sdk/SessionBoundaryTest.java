package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;9 rules 8 and 9 (contract 1.75): late 401, logout/close, refresh after expiry. */
class SessionBoundaryTest {

    private static final String UUID_TEXT = "33333333-3333-3333-3333-333333333333";

    private static String token(String name) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"u\",\"tenant_id\":\"" + UUID_TEXT + "\",\"org_id\":\"" + UUID_TEXT + "\",\"jti\":\"" + name
                + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + 900) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private static MockResponse cookies(String access, String csrf, String maxAge) {
        return new MockResponse()
                .addHeader("Set-Cookie", "axiam_access=" + access + "; Path=/" + maxAge)
                .addHeader("Set-Cookie", "axiam_refresh=r-" + csrf + "; Path=/api/v1/auth/refresh")
                .addHeader("X-CSRF-Token", csrf)
                .setBody("{\"session_id\":\"s\",\"expires_in\":900}");
    }

    private static final class Server extends Dispatcher {
        final String first = token("first");
        final String second = token("second");
        final List<String> paths = new CopyOnWriteArrayList<>();
        final CountDownLatch checkArrived = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        private final AtomicInteger logins = new AtomicInteger();
        private final AtomicInteger checks = new AtomicInteger();
        volatile boolean holdFirstCheck;
        volatile boolean firstCheckUnauthorized;
        volatile String accessMaxAge = "";
        volatile MockResponse logout = new MockResponse().setResponseCode(204);

        @Override
        public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
            paths.add(request.getPath());
            switch (request.getPath()) {
                case "/api/v1/auth/login":
                    return logins.incrementAndGet() == 1 ? cookies(first, "c1", accessMaxAge) : cookies(second, "c2", "");
                case "/api/v1/auth/refresh":
                    return cookies(second, "c2", "");
                case "/api/v1/auth/logout":
                    return logout;
                default:
                    if (checks.incrementAndGet() == 1) {
                        if (holdFirstCheck) {
                            checkArrived.countDown();
                            release.await(10, TimeUnit.SECONDS);
                            return new MockResponse().setResponseCode(401);
                        }
                        if (firstCheckUnauthorized) {
                            return new MockResponse().setResponseCode(401);
                        }
                    }
                    return new MockResponse().setBody("{\"allowed\":true}");
            }
        }

        long count(String path) {
            return paths.stream().filter(path::equals).count();
        }
    }

    private static AxiamClient client(MockWebServer http) {
        return AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
                .readTimeout(Duration.ofSeconds(5)).retryDisabled().build();
    }

    private static MockWebServer start(Server server) throws Exception {
        MockWebServer http = new MockWebServer();
        http.setDispatcher(server);
        http.start();
        return http;
    }

    @Test
    void aLate401IsNeitherRefreshedNorReplayedUnderTheNextLogin() throws Exception {
        Server server = new Server();
        server.holdFirstCheck = true;
        try (MockWebServer http = start(server); AxiamClient client = client(http)) {
            client.login("a@example.com", "pw");
            CompletableFuture<Boolean> asA = CompletableFuture.supplyAsync(() -> client.can("read", UUID_TEXT));
            assertTrue(server.checkArrived.await(10, TimeUnit.SECONDS));
            client.login("b@example.com", "pw");
            server.release.countDown();

            CompletionException e = assertThrows(CompletionException.class, asA::join);
            assertInstanceOf(AuthError.class, e.getCause());
            assertEquals(1, server.count("/api/v1/authz/check"));
            assertEquals(0, server.count("/api/v1/auth/refresh"));
            assertEquals(server.second, client.session().cachedAccessToken());
            assertEquals("c2", client.session().csrfToken());
        }
    }

    @Test
    void logoutClearsEverythingWhateverTheServerAnswers() throws Exception {
        for (MockResponse answer : List.of(
                new MockResponse().setResponseCode(204),
                new MockResponse().setResponseCode(500),
                new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))) {
            Server server = new Server();
            server.logout = answer;
            try (MockWebServer http = start(server);
                 AxiamClient client = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
                         .readTimeout(Duration.ofMillis(500)).retryDisabled().build()) {
                client.login("a@example.com", "pw");
                try {
                    client.logout();
                } catch (RuntimeException expected) {
                    // a failed logout still surfaces its error
                }
                assertNothingLeft(client, http);
                int sent = server.paths.size();
                assertThrows(AuthError.class, () -> client.can("read", UUID_TEXT));
                assertThrows(AuthError.class, client::refresh);
                assertThrows(AuthError.class, client::logout);
                assertThrows(AuthError.class, () -> client.can("read", UUID_TEXT));
                assertEquals(sent, server.paths.size(), "an authenticated call after logout went to the wire");
            }
        }
    }

    @Test
    void logoutWithTheAccessCookieGoneRefreshesOnceAndEndsTheSession() throws Exception {
        Server server = new Server();
        server.accessMaxAge = "; Max-Age=3";
        try (MockWebServer http = start(server); AxiamClient client = client(http)) {
            client.login("a@example.com", "pw");
            Thread.sleep(3500);
            client.logout();
            assertEquals(List.of("/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout"),
                    List.copyOf(server.paths));
            assertNothingLeft(client, http);
        }
    }

    @Test
    void closeClearsTheCredentials() throws Exception {
        Server server = new Server();
        try (MockWebServer http = start(server)) {
            AxiamClient client = client(http);
            client.login("a@example.com", "pw");
            client.close();
            assertNothingLeft(client, http);
        }
    }

    private static void assertNothingLeft(AxiamClient client, MockWebServer http) throws Exception {
        java.lang.reflect.Field session = AxiamClient.class.getDeclaredField("session");
        session.setAccessible(true);
        io.axiam.sdk.internal.SessionState state = (io.axiam.sdk.internal.SessionState) session.get(client);
        java.lang.reflect.Field manager = io.axiam.sdk.internal.SessionState.class.getDeclaredField("cookieManager");
        manager.setAccessible(true);
        assertEquals(List.of(), ((java.net.CookieManager) manager.get(state)).getCookieStore().getCookies());
        assertEquals(null, state.csrfToken());
    }

    @Test
    void refreshStillWorksOnceTheAccessCookieHasExpired() throws Exception {
        Server server = new Server();
        server.accessMaxAge = "; Max-Age=3";
        server.firstCheckUnauthorized = true;
        try (MockWebServer http = start(server); AxiamClient client = client(http)) {
            client.login("a@example.com", "pw");
            client.session().cachedAccessToken();
            Thread.sleep(3500);
            assertTrue(client.can("read", UUID_TEXT));
            assertEquals(1, server.count("/api/v1/auth/refresh"));
            assertEquals(2, server.count("/api/v1/authz/check"));
        }
    }
}
