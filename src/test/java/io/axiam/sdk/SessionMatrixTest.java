package io.axiam.sdk;

import io.axiam.sdk.testutil.OidcTestSupport;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.management.ManagementManifest;
import io.axiam.sdk.opaque.OpaqueTestSupport;
import io.axiam.sdk.testutil.TestCerts;
import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The session test matrix of CONTRACT.md &sect;9 rules 8 and 9, &sect;17.1 rule 9 and &sect;18.1
 * rule 3: one client, users A then B, and a server the test holds and releases. Each test names its
 * row.
 */
@org.junit.jupiter.api.Timeout(value = 60, threadMode = org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD)
class SessionMatrixTest {

    private static final String TENANT = "33333333-3333-3333-3333-333333333333";
    private static final String ORG = "44444444-4444-4444-4444-444444444444";
    private static final String RESOURCE = "22222222-2222-2222-2222-222222222222";

    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REFRESH = "/api/v1/auth/refresh";
    private static final String LOGOUT = "/api/v1/auth/logout";
    private static final String CHECK = "/api/v1/authz/check";

    /** Every sign-in kind that establishes a session or a credential. */
    private enum Kind {
        PASSWORD(LOGIN, c -> c.login("u@example.com", "pw")),
        MFA_VERIFY("/api/v1/auth/mfa/verify", c -> c.verifyMfa(Sensitive.of("t"), "000000")),
        OPAQUE("/api/v1/auth/opaque/login/finish", c -> c.loginOpaque("u@example.com", "pw".toCharArray())),
        MFA_SETUP("/api/v1/auth/mfa/setup/confirm", c -> c.mfaSetupConfirm(Sensitive.of("t"), "000000")),
        PASSKEY_SETUP("/api/v1/auth/webauthn/setup/register/finish",
                c -> c.webauthnSetupRegisterFinish(Sensitive.of("s"), Sensitive.of("t"), "key", "{}")),
        PASSKEY_MFA("/api/v1/auth/webauthn/authenticate/finish",
                c -> c.webauthnAuthenticateFinish(Sensitive.of("t"), "{}")),
        PASSKEY("/api/v1/auth/webauthn/authenticate/discoverable/finish",
                c -> c.webauthnDiscoverableFinish(Sensitive.of("t"), "{}")),
        SSO("/api/v1/auth/federation/oidc/callback", c -> c.ssoComplete("state", "code")),
        SSO_OAUTH2("/api/v1/auth/federation/oauth2/callback", c -> c.ssoCompleteOauth2("state", "code")),
        SSO_HANDOFF("/api/v1/auth/federation/handoff", c -> c.ssoCompleteHandoff("code")),
        DEVICE("/api/v1/auth/device", AxiamClient::authenticateDevice);

        final String path;
        final Consumer<AxiamClient> signIn;

        Kind(String path, Consumer<AxiamClient> signIn) {
            this.path = path;
            this.signIn = signIn;
        }
    }

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private static String token(String who) {
        String payload = "{\"sub\":\"" + who + "\",\"tenant_id\":\"" + TENANT + "\",\"org_id\":\"" + ORG
                + "\",\"jti\":\"j-" + who + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + 900) + "}";
        return B64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    /** One held exchange: the request has arrived; the answer waits for {@link #release()}. */
    private static final class Gate {
        final CountDownLatch arrived = new CountDownLatch(1);
        final CountDownLatch released = new CountDownLatch(1);
        volatile MockResponse answer;

        void await() throws InterruptedException {
            assertTrue(arrived.await(10, TimeUnit.SECONDS), "the held request never arrived");
        }

        void release() {
            released.countDown();
        }
    }

    private static final class Server extends Dispatcher {
        final String a = token("a");
        final String b = token("b");
        final Map<String, Queue<Gate>> gates = new ConcurrentHashMap<>();
        final Map<String, Queue<MockResponse>> next = new ConcurrentHashMap<>();
        final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
        final Map<RecordedRequest, String> bodies = new ConcurrentHashMap<>();
        /** Who the next sign-in signs in. */
        volatile String who = "a";
        volatile String accessMaxAge = "";

        Gate hold(String path) {
            Gate gate = new Gate();
            gates.computeIfAbsent(path, p -> new ConcurrentLinkedQueue<>()).add(gate);
            return gate;
        }

        void answerOnce(String path, MockResponse response) {
            next.computeIfAbsent(path, p -> new ConcurrentLinkedQueue<>()).add(response);
        }

        /** The answer a successful sign-in (or refresh) of {@code user} gets. */
        MockResponse session(String user) {
            return new MockResponse()
                    .addHeader("Set-Cookie", "axiam_access=" + (user.equals("a") ? a : b) + "; Path=/" + accessMaxAge)
                    .addHeader("Set-Cookie", "axiam_refresh=r-" + user + "; Path=" + REFRESH)
                    .addHeader("X-CSRF-Token", "c-" + user)
                    .setBody(signInBody());
        }

        private static String signInBody() {
            return "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900,"
                    + "\"access_token\":\"device-token\",\"refresh_token\":\"r\",\"token_type\":\"Bearer\","
                    + "\"user_id\":\"u\",\"redirect_uri\":\"https://app.example/\"}";
        }

        @Override
        public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
            String path = request.getRequestUrl().encodedPath();
            requests.add(request);
            bodies.put(request, request.getBody().clone().readUtf8());
            String user = who;
            Queue<Gate> held = gates.get(path);
            Gate gate = held == null ? null : held.poll();
            if (gate != null) {
                gate.arrived.countDown();
                gate.released.await(20, TimeUnit.SECONDS);
                if (gate.answer != null) {
                    return gate.answer;
                }
            }
            Queue<MockResponse> queued = next.get(path);
            MockResponse once = queued == null ? null : queued.poll();
            if (once != null) {
                return once;
            }
            if (path.equals("/api/v1/auth/opaque/login/start")) {
                return new MockResponse().setBody("{\"opaque_session\":\"o\",\"ke2\":\"6b6532\","
                        + "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}");
            }
            for (Kind kind : Kind.values()) {
                if (kind.path.equals(path)) {
                    if (kind == Kind.DEVICE) {
                        return new MockResponse().setBody(signInBody());
                    }
                    return session(user);
                }
            }
            if (path.equals(REFRESH)) {
                String cookie = String.valueOf(request.getHeader("Cookie"));
                return session(cookie.contains("axiam_refresh=r-b") ? "b" : "a");
            }
            if (path.equals(LOGOUT)) {
                return new MockResponse().setResponseCode(204);
            }
            if (path.startsWith("/api/v1/users") || path.startsWith("/api/v1/roles")
                    || path.startsWith("/api/v1/resources") || path.startsWith("/api/v1/groups")
                    || path.startsWith("/api/v1/permissions")) {
                return new MockResponse().setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}");
            }
            return new MockResponse().setBody("{\"allowed\":true}");
        }

        long count(String path) {
            return requests.stream().filter(r -> r.getRequestUrl().encodedPath().equals(path)).count();
        }

        RecordedRequest last(String path) {
            return requests.stream().filter(r -> r.getRequestUrl().encodedPath().equals(path))
                    .reduce((x, y) -> y).orElseThrow();
        }
    }

    @TempDir
    static Path certDir;
    private static TestCerts.Identity identity;

    private MockWebServer http;
    private Server server;

    @BeforeAll
    static void certificate() throws Exception {
        identity = TestCerts.selfSignedIdentity(certDir, "device");
    }

    @AfterAll
    static void restoreOpaque() {
        OpaqueTestSupport.reset();
    }

    @BeforeEach
    void start() throws IOException {
        OpaqueTestSupport.installFake();
        server = new Server();
        http = new MockWebServer();
        http.setDispatcher(server);
        http.start();
    }

    @AfterEach
    void stop() throws IOException {
        server.gates.values().forEach(q -> q.forEach(Gate::release));
        http.shutdown();
    }

    private AxiamClient.Builder builder() {
        return AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
                .retryDisabled();
    }

    /** With a client certificate only where the sign-in needs one: a certificate is a credential. */
    private AxiamClient.Builder builder(Kind kind) {
        AxiamClient.Builder builder = builder();
        return kind == Kind.DEVICE ? builder.clientCertificate(identity.certPem(), identity.keyPem()) : builder;
    }

    private AxiamClient signedInAsA() {
        return signedInAsA(Kind.PASSWORD);
    }

    /** Signed in as A with a password, able to sign in as B by {@code next}. */
    private AxiamClient signedInAsA(Kind next) {
        AxiamClient client = builder(next).build();
        server.who = "a";
        client.login("a@example.com", "pw");
        return client;
    }

    private void signInAsB(AxiamClient client, Kind kind) {
        server.who = "b";
        kind.signIn.accept(client);
    }

    // §9 rule 10: a sign-in carries nothing of the session before it.

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aSignInSendsNothingOfThePreviousSession(Kind kind) {
        AxiamClient client = builder(kind).build();
        server.who = "a";
        server.answerOnce(LOGIN, server.session("a")
                .addHeader("Set-Cookie", "axiam_csrf=previous; Path=/")
                .addHeader("Set-Cookie", "axiam_fed_bind=binding; Path=/"));
        client.login("a@example.com", "pw");
        int before = server.requests.size();

        signInAsB(client, kind);

        List<RecordedRequest> sent = server.requests.subList(before, server.requests.size());
        assertFalse(sent.isEmpty());
        for (RecordedRequest request : sent) {
            String path = request.getRequestUrl().encodedPath();
            String cookie = String.valueOf(request.getHeader("Cookie"));
            assertFalse(cookie.contains("axiam_access"), path);
            assertFalse(cookie.contains("axiam_refresh"), path);
            assertFalse(cookie.contains("axiam_csrf"), path);
            assertNull(request.getHeader("X-CSRF-Token"), path);
            assertNull(request.getHeader("Authorization"), path);
            // the setup-token and device calls carry no cookie at all
            if (kind != Kind.PASSKEY_SETUP && kind != Kind.DEVICE) {
                assertEquals("axiam_fed_bind=binding", cookie, path);
            }
        }
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"202,logout", "202,login", "403,logout", "403,login"})
    void aLateChallengeIsRefused(int status, String how) throws Exception {
        AxiamClient client = signedInAsA();
        Gate gate = server.hold(LOGIN);
        gate.answer = new MockResponse().setResponseCode(status).setBody(status == 202
                ? "{\"mfa_required\":true,\"challenge_token\":\"c\"}"
                : "{\"mfa_setup_required\":true,\"setup_token\":\"s\"}");
        CompletableFuture<LoginResult> late = client.loginAsync("x@example.com", "pw");
        gate.await();
        if (how.equals("logout")) {
            client.logout();
        } else {
            signInAsB(client, Kind.PASSWORD);
        }
        gate.release();

        assertInstanceOf(AuthError.class, failureOf(late));
    }

    @Test
    void opaqueLoginSurfacesTheMfaSetupBranch() {
        AxiamClient client = builder().build();
        server.answerOnce(Kind.OPAQUE.path, new MockResponse().setResponseCode(403)
                .setBody("{\"mfa_setup_required\":true,\"setup_token\":\"s\"}"));

        LoginResult result = client.loginOpaque("u@example.com", "pw".toCharArray());

        assertTrue(result.mfaSetupRequired());
    }

    private static <T> Throwable failureOf(CompletableFuture<T> future) {
        ExecutionException e = assertThrows(ExecutionException.class, () -> future.get(10, TimeUnit.SECONDS));
        return e.getCause();
    }

    /** B's cookies, CSRF token and token are exactly what the client holds and sends. */
    private void assertSignedInAs(AxiamClient client, Kind kind, String user) {
        client.can("read", RESOURCE);
        RecordedRequest sent = server.last(CHECK);
        String cookie = String.valueOf(sent.getHeader("Cookie"));
        if (kind == Kind.DEVICE && user.equals("b")) {
            assertEquals("Bearer device-token", sent.getHeader("Authorization"));
            assertEquals("null", cookie);
            assertNull(client.session().csrfToken());
            return;
        }
        String mine = user.equals("a") ? server.a : server.b;
        assertEquals(mine, client.session().cachedAccessToken());
        assertEquals("c-" + user, client.session().csrfToken());
        assertEquals("Bearer " + mine, sent.getHeader("Authorization"));
        assertTrue(cookie.contains("axiam_access=" + mine), cookie);
        assertEquals("c-" + user, sent.getHeader("X-CSRF-Token"));
    }

    private void assertNoCredential(AxiamClient client) {
        assertNull(client.session().cachedAccessToken());
        assertNull(client.session().refreshableAccessToken());
        assertNull(client.session().csrfToken());
        assertNull(client.refreshGuard().cachedAccessToken());
    }

    private void assertRefusedLocally(AxiamClient client) {
        int before = server.requests.size();
        assertThrows(AuthError.class, () -> client.can("read", RESOURCE));
        assertThrows(AuthError.class, client::refresh);
        assertThrows(AuthError.class, () -> client.users().listAll(null));
        assertEquals(before, server.requests.size(), "an authenticated call went to the wire");
    }

    // ---- row 1 ---------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row1_refreshInFlightThenSignIn(Kind kind) throws Exception {
        try (AxiamClient client = signedInAsA(kind)) {
            Gate gate = server.hold(REFRESH);
            CompletableFuture<Void> leader = client.refreshAsync();
            gate.await();
            CompletableFuture<Void> waiter = client.refreshAsync();
            signInAsB(client, kind);
            gate.release();

            assertInstanceOf(AuthError.class, failureOf(leader));
            // the waiter either joined A's flight or was refused before it could start its own
            Throwable waiting = waiter.handle((v, t) -> t).get(10, TimeUnit.SECONDS);
            if (waiting != null) {
                assertInstanceOf(AuthError.class, waiting.getCause());
            }
            assertSignedInAs(client, kind, "b");
        }
    }

    @Test
    void row1_anOldRefreshThatFailsGivesItsWaitersTheAuthenticationError() throws Exception {
        for (MockResponse old : List.of(new MockResponse().setResponseCode(500),
                new MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))) {
            server.who = "a";
            try (AxiamClient client = builder().readTimeout(Duration.ofSeconds(1)).build()) {
                client.login("a@example.com", "pw");
                Gate gate = server.hold(REFRESH);
                gate.answer = old;
                CompletableFuture<Void> refresh = client.refreshAsync();
                gate.await();
                signInAsB(client, Kind.PASSWORD);
                gate.release();

                assertInstanceOf(AuthError.class, failureOf(refresh));
                assertSignedInAs(client, Kind.PASSWORD, "b");
            }
        }
    }

    // ---- rows 2 and 3 --------------------------------------------------------------------------

    /** An application interceptor of the caller's own holds the refresh after it was created. */
    private static final class HeldSend {
        final CountDownLatch created = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final AtomicReference<String> path = new AtomicReference<>();
        final AtomicReference<Integer> skip = new AtomicReference<>(0);

        okhttp3.Response intercept(okhttp3.Interceptor.Chain chain) throws IOException {
            if (chain.request().url().encodedPath().equals(path.get())
                    && skip.getAndUpdate(n -> n - 1) == 0) {
                created.countDown();
                // uninterruptibly: a cancelled caller's interrupt is what the SDK must cope with
                boolean interrupted = false;
                while (true) {
                    try {
                        assertTrue(release.await(10, TimeUnit.SECONDS));
                        break;
                    } catch (InterruptedException e) {
                        interrupted = true;
                    }
                }
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
            return chain.proceed(chain.request());
        }
    }

    private AxiamClient signedInAsA(HeldSend held, boolean network) {
        OkHttpClient.Builder mine = new OkHttpClient.Builder();
        if (network) {
            mine.addNetworkInterceptor(held::intercept);
        } else {
            mine.addInterceptor(held::intercept);
        }
        AxiamClient client = builder().httpClient(mine.build()).build();
        server.who = "a";
        client.login("a@example.com", "pw");
        return client;
    }

    @Test
    void row2_aRefreshNotYetSentIsNeverSentWithTheNextLoginsCookie() throws Exception {
        for (boolean network : new boolean[] {false, true}) {
            HeldSend held = new HeldSend();
            try (AxiamClient client = signedInAsA(held, network)) {
                long before = server.count(REFRESH);
                held.path.set(REFRESH);
                CompletableFuture<Void> refresh = client.refreshAsync();
                assertTrue(held.created.await(10, TimeUnit.SECONDS));
                signInAsB(client, Kind.PASSWORD);
                held.release.countDown();

                assertInstanceOf(AuthError.class, failureOf(refresh));
                assertEquals(before, server.count(REFRESH), "the refresh was sent after the next login");
                assertSignedInAs(client, Kind.PASSWORD, "b");
            }
        }
    }

    @Test
    void row3_aRefreshNotYetSentIsNeverSentAfterLogoutOrClose() throws Exception {
        for (boolean network : new boolean[] {false, true}) {
            for (boolean close : new boolean[] {false, true}) {
                HeldSend held = new HeldSend();
                try (AxiamClient client = signedInAsA(held, network)) {
                    long before = server.count(REFRESH);
                    held.path.set(REFRESH);
                    CompletableFuture<Void> refresh = client.refreshAsync();
                    assertTrue(held.created.await(10, TimeUnit.SECONDS));
                    if (close) {
                        client.close();
                    } else {
                        client.logout();
                    }
                    held.release.countDown();

                    assertInstanceOf(AuthError.class, failureOf(refresh));
                    assertEquals(before, server.count(REFRESH), "a refresh was sent after logout or close");
                    assertNoCredential(client);
                }
            }
        }
    }

    @Test
    void row3_aRefreshInFlightRestoresNothingAfterLogoutOrClose() throws Exception {
        for (boolean close : new boolean[] {false, true}) {
            try (AxiamClient client = signedInAsA()) {
                Gate gate = server.hold(REFRESH);
                CompletableFuture<Void> refresh = client.refreshAsync();
                gate.await();
                if (close) {
                    client.close();
                } else {
                    client.logout();
                }
                long sent = server.count(REFRESH);
                gate.release();

                assertInstanceOf(AuthError.class, failureOf(refresh));
                assertNoCredential(client);
                assertEquals(sent, server.count(REFRESH));
                if (!close) {
                    assertRefusedLocally(client);
                }
            }
        }
    }

    // ---- row 4 ---------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row4_aLate401IsNeitherRefreshedNorReplayed(Kind kind) throws Exception {
        try (AxiamClient client = signedInAsA(kind)) {
            Gate gate = server.hold(CHECK);
            gate.answer = new MockResponse().setResponseCode(401);
            CompletableFuture<Boolean> asA = CompletableFuture.supplyAsync(() -> client.can("read", RESOURCE));
            gate.await();
            signInAsB(client, kind);
            gate.release();

            assertInstanceOf(AuthError.class, failureOf(asA));
            assertEquals(1, server.count(CHECK));
            assertEquals(0, server.count(REFRESH));
            assertSignedInAs(client, kind, "b");
        }
    }

    @Test
    void row4_aLate401OfAManagementCallIsNeitherRefreshedNorReplayed() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            Gate gate = server.hold("/api/v1/users");
            gate.answer = new MockResponse().setResponseCode(401);
            CompletableFuture<Object> asA = CompletableFuture.supplyAsync(() -> client.users().listAll(null));
            gate.await();
            signInAsB(client, Kind.PASSWORD);
            gate.release();

            assertInstanceOf(AuthError.class, failureOf(asA));
            assertEquals(1, server.count("/api/v1/users"));
            assertEquals(0, server.count(REFRESH));
        }
    }

    // ---- row 5 ---------------------------------------------------------------------------------

    @Test
    void row5_aSignInBetweenTheRefreshAndTheReplayStopsTheReplay() throws Exception {
        HeldSend held = new HeldSend();
        try (AxiamClient client = signedInAsA(held, true)) {
            server.answerOnce(CHECK, new MockResponse().setResponseCode(401));
            held.path.set(CHECK);
            held.skip.set(1); // the first send goes out, the replay is held
            CompletableFuture<Boolean> asA = CompletableFuture.supplyAsync(() -> client.can("read", RESOURCE));
            assertTrue(held.created.await(10, TimeUnit.SECONDS));
            signInAsB(client, Kind.PASSWORD);
            held.release.countDown();

            assertInstanceOf(AuthError.class, failureOf(asA));
            assertEquals(1, server.count(CHECK));
            assertEquals(1, server.count(REFRESH));
            assertSignedInAs(client, Kind.PASSWORD, "b");
        }
    }

    // ---- row 6 ---------------------------------------------------------------------------------

    @Test
    void row6_aLateLogoutAnswerDoesNotTouchTheNextSession() throws Exception {
        List<MockResponse> answers = List.of(
                new MockResponse().setResponseCode(204),
                new MockResponse().setResponseCode(204)
                        .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                        .addHeader("Set-Cookie", "axiam_refresh=; Max-Age=0; Path=" + REFRESH),
                new MockResponse().setResponseCode(500)
                        .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                        .addHeader("X-CSRF-Token", "c-logout"),
                new MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE));
        for (MockResponse answer : answers) {
            server.who = "a";
            try (AxiamClient client = builder().readTimeout(Duration.ofSeconds(1)).build()) {
                client.login("a@example.com", "pw");
                Gate gate = server.hold(LOGOUT);
                gate.answer = answer;
                CompletableFuture<Void> logout = client.logoutAsync();
                gate.await();
                String sentCookie = server.last(LOGOUT).getHeader("Cookie");
                assertTrue(sentCookie.contains(server.a), sentCookie);
                assertEquals("c-a", server.last(LOGOUT).getHeader("X-CSRF-Token"));
                signInAsB(client, Kind.PASSWORD);
                gate.release();

                logout.handle((v, t) -> t).get(10, TimeUnit.SECONDS);
                assertSignedInAs(client, Kind.PASSWORD, "b");
            }
        }
    }

    // ---- row 7 ---------------------------------------------------------------------------------

    @Test
    void row7_logoutClearsBeforeItSends() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            Gate gate = server.hold(LOGOUT);
            CompletableFuture<Void> logout = client.logoutAsync();
            gate.await();

            assertNoCredential(client);
            assertRefusedLocally(client);
            gate.release();
            logout.get(10, TimeUnit.SECONDS);
        }
    }

    // ---- row 17 --------------------------------------------------------------------------------

    /** The access cookie really expires out of the jar; polls rather than assuming how long. */
    private static void awaitExpiry(AxiamClient... clients) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        for (AxiamClient client : clients) {
            while (client.session().cachedAccessToken() != null) {
                assertTrue(System.nanoTime() < deadline, "the access cookie never expired");
                Thread.sleep(100);
            }
        }
    }

    /** A signed in with an access cookie that has since expired. */
    private AxiamClient signedInWithAnExpiredCookie() throws InterruptedException {
        server.accessMaxAge = "; Max-Age=2";
        AxiamClient client = signedInAsA();
        server.accessMaxAge = "";
        awaitExpiry(client);
        return client;
    }

    /** A refresh answer whose access token differs from the one the sign-in gave. */
    private MockResponse renewed(String access) {
        return new MockResponse()
                .addHeader("Set-Cookie", "axiam_access=" + access + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=r-a2; Path=" + REFRESH)
                .addHeader("X-CSRF-Token", "c-a2");
    }

    private void assertLoggedOutWith(String access, String csrf) {
        RecordedRequest logout = server.last(LOGOUT);
        assertEquals("Bearer " + access, logout.getHeader("Authorization"));
        assertTrue(logout.getHeader("Cookie").contains("axiam_access=" + access), logout.getHeader("Cookie"));
        assertEquals(csrf, logout.getHeader("X-CSRF-Token"));
    }

    private List<String> sessionCalls() {
        return server.requests.stream()
                .map(r -> r.getRequestUrl().encodedPath())
                .filter(p -> p.equals(REFRESH) || p.equals(LOGOUT))
                .toList();
    }

    private void assertNothingHeld(AxiamClient client) {
        assertNoCredential(client);
        assertRefusedLocally(client);
    }

    @Test
    void row17_everySignInKindEndsTheServerSessionOnceItsAccessCookieHasExpired() throws Exception {
        server.accessMaxAge = "; Max-Age=3";
        Map<Kind, AxiamClient> clients = new java.util.EnumMap<>(Kind.class);
        try {
            for (Kind kind : Kind.values()) {
                if (kind == Kind.DEVICE) {
                    continue; // §6.1 rule 6: a device token holds no refresh credential
                }
                server.who = "a";
                AxiamClient client = builder().build();
                clients.put(kind, client);
                kind.signIn.accept(client);
            }
            awaitExpiry(clients.values().toArray(AxiamClient[]::new));
            for (Map.Entry<Kind, AxiamClient> each : clients.entrySet()) {
                server.requests.clear();
                String fresh = token("a2-" + each.getKey());
                server.answerOnce(REFRESH, renewed(fresh));

                each.getValue().logout();

                assertEquals(List.of(REFRESH, LOGOUT), sessionCalls(), each.getKey().name());
                RecordedRequest refresh = server.last(REFRESH);
                assertTrue(refresh.getHeader("Cookie").contains("axiam_refresh=r-a"), refresh.getHeader("Cookie"));
                assertEquals("c-a", refresh.getHeader("X-CSRF-Token"));
                assertTrue(server.bodies.get(refresh).contains(TENANT), server.bodies.get(refresh));
                assertTrue(server.bodies.get(refresh).contains(ORG), server.bodies.get(refresh));
                assertLoggedOutWith(fresh, "c-a2");
                assertNothingHeld(each.getValue());
            }
        } finally {
            clients.values().forEach(AxiamClient::close);
        }
    }

    @Test
    void row17_anExpiredTokenWhoseCookieRemainsIsRefreshedFirst() throws Exception {
        String stale = B64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(("{\"sub\":\"a\",\"tenant_id\":\"" + TENANT + "\",\"org_id\":\"" + ORG
                        + "\",\"jti\":\"j-a\",\"exp\":1}").getBytes(StandardCharsets.UTF_8)) + ".s";
        server.answerOnce(LOGIN, server.session("a").setHeader("Set-Cookie", "axiam_access=" + stale + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=r-a; Path=" + REFRESH));
        try (AxiamClient client = signedInAsA()) {
            String fresh = token("a2");
            server.answerOnce(REFRESH, renewed(fresh));

            client.logout();

            assertEquals(List.of(REFRESH, LOGOUT), sessionCalls());
            assertLoggedOutWith(fresh, "c-a2");
        }
    }

    @Test
    void row17_theRefreshAndTheLogoutAreNeverResentByTheTransport() throws Exception {
        // a single-use refresh token sent twice reads as theft at the server
        for (String path : List.of(REFRESH, LOGOUT)) {
            server.who = "a";
            try (AxiamClient client = signedInAsA()) {
                client.can("read", RESOURCE); // leaves a pooled connection
                server.requests.clear();
                server.answerOnce(path, new MockResponse()
                        .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AFTER_REQUEST));

                assertThrows(io.axiam.sdk.errors.NetworkError.class, () -> {
                    if (path.equals(REFRESH)) {
                        client.refresh();
                    } else {
                        client.logout();
                    }
                }, path);
                assertEquals(1, server.count(path), path);
            }
        }
    }

    @Test
    void row17_aRefusedRefreshIsAFailureAndNoLogoutIsSent() throws Exception {
        try (AxiamClient client = signedInWithAnExpiredCookie()) {
            server.answerOnce(REFRESH, new MockResponse().setResponseCode(401));

            assertThrows(AuthError.class, client::logout);

            assertEquals(List.of(REFRESH), sessionCalls());
            assertNothingHeld(client);
        }
    }

    @Test
    void row17_onlyA204IsSuccess() throws Exception {
        for (int status : new int[] {200, 202}) {
            server.who = "a";
            try (AxiamClient client = signedInAsA()) {
                server.answerOnce(LOGOUT, new MockResponse().setResponseCode(status));

                assertThrows(NetworkError.class, client::logout);

                assertNothingHeld(client);
            }
        }
    }

    @Test
    void row17_aRefreshThatFailsOtherwiseIsReported() throws Exception {
        for (MockResponse failure : List.of(new MockResponse().setResponseCode(500),
                new MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AT_START))) {
            server.who = "a";
            try (AxiamClient client = signedInWithAnExpiredCookie()) {
                server.requests.clear();
                server.answerOnce(REFRESH, failure);

                assertThrows(RuntimeException.class, client::logout);

                assertTrue(server.count(REFRESH) > 0, "the refresh was never attempted");
                assertEquals(0, server.count(LOGOUT));
                assertNothingHeld(client);
            }
        }
    }

    @Test
    void row17_aLogoutAnswered401IsRefreshedAndSentOnceMore() throws Exception {
        MockResponse refused = new MockResponse().setResponseCode(401);
        // accepted the second time
        try (AxiamClient client = signedInAsA()) {
            String fresh = token("a2");
            server.answerOnce(LOGOUT, refused);
            server.answerOnce(REFRESH, renewed(fresh));
            client.logout();
            assertEquals(List.of(LOGOUT, REFRESH, LOGOUT), sessionCalls());
            assertLoggedOutWith(fresh, "c-a2");
            assertNothingHeld(client);
        }
        // refused twice: reported, and no third attempt
        try (AxiamClient client = signedInAsA()) {
            server.requests.clear();
            server.answerOnce(LOGOUT, refused);
            server.answerOnce(LOGOUT, refused);
            assertThrows(AuthError.class, client::logout);
            assertEquals(List.of(LOGOUT, REFRESH, LOGOUT), sessionCalls());
            assertNothingHeld(client);
        }
        // the refresh is refused: nothing proves that the session is over
        try (AxiamClient client = signedInAsA()) {
            server.requests.clear();
            server.answerOnce(LOGOUT, refused);
            server.answerOnce(REFRESH, refused);
            assertThrows(AuthError.class, client::logout);
            assertEquals(List.of(LOGOUT, REFRESH), sessionCalls());
            assertNothingHeld(client);
        }
    }

    @Test
    void row17_logoutWaitsForARefreshInFlightAndUsesItsResult() throws Exception {
        for (boolean expired : new boolean[] {false, true}) {
            for (int status : new int[] {200, 401, 500}) {
                String which = "expired=" + expired + " refresh answered " + status;
                server.who = "a";
                try (AxiamClient client = expired ? signedInWithAnExpiredCookie() : signedInAsA()) {
                    server.requests.clear();
                    Gate gate = server.hold(REFRESH);
                    String fresh = token("a2");
                    gate.answer = status == 200 ? renewed(fresh) : new MockResponse().setResponseCode(status);
                    CompletableFuture<Void> refresh = client.refreshAsync();
                    gate.await();
                    CompletableFuture<Void> logout = client.logoutAsync();
                    Thread.sleep(200); // time in which a logout that does not wait would send
                    gate.release();
                    Throwable failure = logout.handle((v, t) -> t).get(10, TimeUnit.SECONDS);

                    assertEquals(1, server.count(REFRESH), which);
                    assertInstanceOf(AuthError.class, failureOf(refresh), which);
                    if (status == 200) {
                        assertNull(failure, which);
                        assertLoggedOutWith(fresh, "c-a2");
                    } else if (expired) {
                        assertNotNull(failure, which);
                        assertEquals(0, server.count(LOGOUT), which);
                    } else {
                        assertNull(failure, which); // the held token is sent once, a 401 included
                        assertLoggedOutWith(server.a, "c-a");
                    }
                    assertNothingHeld(client);
                }
            }
        }
    }

    @Test
    void row17_aLogoutRefusedAfterARunningRefreshFailedIsReported() throws Exception {
        for (int status : new int[] {401, 500}) {
            server.who = "a";
            try (AxiamClient client = signedInAsA()) {
                server.requests.clear();
                server.answerOnce(LOGOUT, new MockResponse().setResponseCode(401));
                Gate gate = server.hold(REFRESH);
                gate.answer = new MockResponse().setResponseCode(status);
                CompletableFuture<Void> refresh = client.refreshAsync();
                gate.await();
                CompletableFuture<Void> logout = client.logoutAsync();
                Thread.sleep(200);
                gate.release();

                assertNotNull(logout.handle((v, t) -> t).get(10, TimeUnit.SECONDS), "status " + status);
                assertInstanceOf(AuthError.class, failureOf(refresh));
                assertEquals(1, server.count(REFRESH));
                assertEquals(1, server.count(LOGOUT));
                assertNothingHeld(client);
            }
        }
    }

    @Test
    void row17_theRefreshAheadOfALogoutCommitsNothing() throws Exception {
        try (AxiamClient client = signedInWithAnExpiredCookie()) {
            Gate gate = server.hold(REFRESH);
            String fresh = token("a2");
            gate.answer = renewed(fresh);
            CompletableFuture<Void> logout = client.logoutAsync();
            gate.await();
            signInAsB(client, Kind.PASSWORD);
            gate.release();
            logout.get(10, TimeUnit.SECONDS);

            assertLoggedOutWith(fresh, "c-a2");
            assertSignedInAs(client, Kind.PASSWORD, "b");
        }
    }

    // ---- row 18 --------------------------------------------------------------------------------

    /**
     * Each retried call, each retryable failure and each change of session. The change runs from the
     * telemetry hook, which fires after the failure and before the wait (§16.5).
     */
    @Test
    void row18_aWaitingRetryIsAbandonedOnceTheSessionChanges() throws Exception {
        List<MockResponse> failures = List.of(
                new MockResponse().setResponseCode(429),
                new MockResponse().setResponseCode(503),
                new MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AFTER_REQUEST));
        Map<String, Consumer<AxiamClient>> calls = Map.of(
                CHECK, c -> c.can("read", RESOURCE),
                CHECK + "/batch", c -> c.batchCheck(List.of(new AxiamClient.AccessCheck("read", RESOURCE, null))),
                "/api/v1/users", c -> c.users().listAll(null));
        for (Map.Entry<String, Consumer<AxiamClient>> call : calls.entrySet()) {
            for (int failure = 0; failure < failures.size(); failure++) {
                for (String change : new String[] {"login", "logout", "close"}) {
                    String which = call.getKey() + " failure " + failure + " then " + change;
                    server.who = "a";
                    server.requests.clear();
                    AtomicReference<AxiamClient> self = new AtomicReference<>();
                    java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean(true);
                    try (AxiamClient client = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
                            // so that a dropped connection reaches the §16 policy, not OkHttp's own
                            .httpClient(new okhttp3.OkHttpClient.Builder().retryOnConnectionFailure(false).build())
                            .telemetryHook(event -> {
                                if (event instanceof io.axiam.sdk.telemetry.TelemetryEvent.Retry
                                        && armed.getAndSet(false)) {
                                    meanwhile(self.get(), change);
                                }
                            })
                            .build()) {
                        self.set(client);
                        client.login("a@example.com", "pw");
                        server.answerOnce(call.getKey(), failures.get(failure));

                        assertThrows(AuthError.class, () -> call.getValue().accept(client), which);
                        assertFalse(armed.get(), which + ": no retry was waiting");
                        assertEquals(1, server.count(call.getKey()), which);
                    }
                }
            }
        }
    }

    private void meanwhile(AxiamClient client, String change) {
        CompletableFuture.runAsync(() -> {
            switch (change) {
                case "login" -> signInAsB(client, Kind.PASSWORD);
                case "logout" -> client.logout();
                default -> client.close();
            }
        }).orTimeout(10, TimeUnit.SECONDS).join();
    }

    /** A clock that closes the client during its {@code nth} wait, and never really waits. */
    private static io.axiam.sdk.oidc.CibaClock closingOn(int nth, AtomicReference<AxiamClient> client) {
        java.util.concurrent.atomic.AtomicInteger waits = new java.util.concurrent.atomic.AtomicInteger();
        return new io.axiam.sdk.oidc.CibaClock() {
            @Override
            public java.time.Instant now() {
                return java.time.Instant.now();
            }

            @Override
            public void sleep(Duration duration) {
                if (waits.incrementAndGet() == nth) {
                    client.get().close();
                }
            }
        };
    }

    /** The device grant and CIBA hold no session, but a closed client's loop sends nothing more. */
    @Test
    void row18_aPollingLoopSendsNothingAfterClose() throws Exception {
        for (boolean ciba : new boolean[] {false, true}) {
            // close during the interval wait, then during a poll's retry wait
            for (int nth = 1; nth <= 2; nth++) {
                try (MockWebServer as = new MockWebServer()) {
                    String base = as.url("/").toString();
                    as.enqueue(OidcTestSupport.discoveryResponse(base));
                    if (!ciba) {
                        as.enqueue(OidcTestSupport.deviceAuthorizationResponse(base, 600, 1));
                    }
                    for (int i = 0; i < 3; i++) {
                        as.enqueue(new MockResponse().setResponseCode(503));
                    }
                    for (int i = 0; i < 3; i++) {
                        // ends a loop that goes on, so that it fails rather than spins
                        as.enqueue(OidcTestSupport.oauthError(400, "access_denied"));
                    }
                    // a loop that goes on is answered at once, so that it fails rather than hangs
                    ((okhttp3.mockwebserver.QueueDispatcher) as.getDispatcher()).setFailFast(true);
                    AtomicReference<AxiamClient> self = new AtomicReference<>();
                    var clock = closingOn(nth, self);
                    try (AxiamClient client = AxiamClient.builder(base, TENANT).oidcClientId("c")
                            .oidcClientSecret("s").build()) {
                        self.set(client);
                        String which = (ciba ? "ciba" : "device") + ", close on wait " + nth;

                        assertThrows(RuntimeException.class, () -> {
                            if (ciba) {
                                client.cibaAwait(new io.axiam.sdk.oidc.CibaInitiateResponse(
                                        Sensitive.of("r"), 600, 1, java.time.Instant.now()), null, null, clock);
                            } else {
                                client.deviceLogin(null, null, null, a -> { }, clock);
                            }
                        }, which);
                        int before = ciba ? 1 : 2; // discovery, and the device authorization
                        assertEquals(before + nth - 1, as.getRequestCount(), which);
                    }
                }
            }
        }
    }

    // ---- row 8 ---------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row8_aSignInOvertakenByLogoutOrCloseSignsNothingIn(Kind kind) throws Exception {
        for (boolean close : new boolean[] {false, true}) {
            for (boolean signedInBefore : new boolean[] {false, true}) {
                if (close == signedInBefore) {
                    continue; // logout with no earlier session, close with one
                }
                server.who = "a";
                try (AxiamClient client = builder(kind).build()) {
                    if (signedInBefore) {
                        client.login("a@example.com", "pw");
                    }
                    Gate gate = server.hold(kind.path);
                    server.who = "b";
                    CompletableFuture<Void> signIn = CompletableFuture.runAsync(() -> kind.signIn.accept(client));
                    gate.await();
                    if (close) {
                        client.close();
                    } else {
                        try {
                            client.logout();
                        } catch (AuthError noSessionToLogOut) {
                            // still a logout
                        }
                    }
                    gate.release();

                    assertInstanceOf(AuthError.class, failureOf(signIn), kind + " close=" + close);
                    assertNoCredential(client);
                }
            }
        }
        // a logout on a client that never held a session, with the sign-in pending
        server.who = "b";
        try (AxiamClient client = builder(kind).build()) {
            Gate gate = server.hold(kind.path);
            CompletableFuture<Void> signIn = CompletableFuture.runAsync(() -> kind.signIn.accept(client));
            gate.await();
            assertThrows(AuthError.class, client::logout);
            gate.release();
            assertInstanceOf(AuthError.class, failureOf(signIn));
            assertNoCredential(client);
        }
    }

    @Test
    void row8_logoutBetweenTheOpaqueExchangeAndItsPasswordFallback() throws Exception {
        try (AxiamClient client = builder().build()) {
            Gate gate = server.hold("/api/v1/auth/opaque/login/start");
            gate.answer = new MockResponse().setBody("{\"opaque_session\":\"o\",\"ke2\":\"00\",\"mode\":\"optional\","
                    + "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}");
            OpaqueTestSupport.installFake().fail("login_finish");
            CompletableFuture<Void> signIn = CompletableFuture.runAsync(() -> Kind.OPAQUE.signIn.accept(client));
            gate.await();
            assertThrows(AuthError.class, client::logout);
            gate.release();

            assertInstanceOf(AuthError.class, failureOf(signIn));
            assertEquals(0, server.count(LOGIN), "the fallback login was sent after logout");
            assertNoCredential(client);
        }
    }

    // ---- row 9 ---------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row9_aSignInAnswerThatCannotBeDecodedLeavesTheSessionWhole(Kind kind) throws Exception {
        try (AxiamClient client = signedInAsA(kind)) {
            server.who = "b";
            server.answerOnce(kind.path, server.session("b").setBody("{not json"));
            assertThrows(RuntimeException.class, () -> kind.signIn.accept(client));
            assertSignedInAs(client, Kind.PASSWORD, "a");
        }
    }

    @Test
    void row9_anMfaChallengeLeavesTheSessionWhole() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            server.answerOnce(LOGIN, server.session("b").setResponseCode(202)
                    .setBody("{\"mfa_required\":true,\"challenge_token\":\"ch\"}"));
            assertTrue(client.login("b@example.com", "pw").mfaRequired());
            assertSignedInAs(client, Kind.PASSWORD, "a");
        }
    }

    @Test
    void row9_aRefusedSignInIsSentOnceAndRefreshesNothing() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            server.answerOnce(LOGIN, new MockResponse().setResponseCode(401));
            assertThrows(AuthError.class, () -> client.login("b@example.com", "wrong"));
            assertEquals(2, server.count(LOGIN), "a refused password was sent twice");
            assertEquals(0, server.count(REFRESH));
            assertSignedInAs(client, Kind.PASSWORD, "a");
        }
    }

    // ---- row 10 --------------------------------------------------------------------------------

    @Test
    void row10_lateAnswersOfOtherCallsStoreNothing() throws Exception {
        Map<String, Consumer<AxiamClient>> calls = Map.of(
                "/api/v1/users", c -> c.users().listAll(null),
                "/api/v1/auth/mfa/enroll", AxiamClient::mfaEnroll,
                "/api/v1/auth/webauthn/register/start", AxiamClient::webauthnRegisterStart,
                "/api/v1/users/me/federation-links", AxiamClient::listMyProviderLinks,
                CHECK, c -> c.can("read", RESOURCE));
        for (Map.Entry<String, Consumer<AxiamClient>> call : calls.entrySet()) {
            for (Kind next : new Kind[] {Kind.PASSWORD, null}) {
                try (AxiamClient client = signedInAsA()) {
                    Gate gate = server.hold(call.getKey());
                    gate.answer = server.session("a")
                            .setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1,\"links\":[],"
                                    + "\"allowed\":true,\"secret_base32\":\"A\",\"totp_uri\":\"u\","
                                    + "\"challenge\":{},\"state_token\":\"s\"}");
                    CompletableFuture<Void> late = CompletableFuture.runAsync(() -> call.getValue().accept(client));
                    gate.await();
                    if (next == null) {
                        client.logout();
                    } else {
                        signInAsB(client, next);
                    }
                    gate.release();
                    late.handle((v, t) -> t).get(10, TimeUnit.SECONDS);

                    if (next == null) {
                        assertNoCredential(client);
                    } else {
                        assertSignedInAs(client, next, "b");
                    }
                }
            }
        }
    }

    // ---- row 11 --------------------------------------------------------------------------------

    @Test
    void row11_aCheckOfAWhileBSignsInIsNeverBsDecision() throws Exception {
        for (boolean checkFirst : new boolean[] {true, false}) {
            try (AxiamClient client = builder().decisionMemoTtl(Duration.ofSeconds(5)).build()) {
                server.who = "a";
                client.login("a@example.com", "pw");
                Gate check = server.hold(CHECK);
                CompletableFuture<Boolean> asA = CompletableFuture.supplyAsync(() -> client.can("read", RESOURCE));
                check.await();
                Gate login = server.hold(LOGIN);
                server.who = "b";
                CompletableFuture<Void> signIn = CompletableFuture.runAsync(
                        () -> Kind.PASSWORD.signIn.accept(client));
                login.await();
                if (checkFirst) {
                    check.release();
                    asA.get(10, TimeUnit.SECONDS);
                    login.release();
                    signIn.get(10, TimeUnit.SECONDS);
                } else {
                    login.release();
                    signIn.get(10, TimeUnit.SECONDS);
                    check.release();
                    asA.get(10, TimeUnit.SECONDS);
                }
                long before = server.count(CHECK);
                client.can("read", RESOURCE);
                assertEquals(before + 1, server.count(CHECK), "B was answered from A's decision");
            }
        }
    }

    @Test
    void row11_aRefreshOnA401ClearsTheMemo() {
        try (AxiamClient client = builder().decisionMemoTtl(Duration.ofSeconds(5)).build()) {
            server.who = "a";
            client.login("a@example.com", "pw");
            client.can("read", RESOURCE);
            server.answerOnce(CHECK, new MockResponse().setResponseCode(401));
            client.can("write", RESOURCE); // 401, refresh, replay
            assertEquals(1, server.count(REFRESH));
            long before = server.count(CHECK);
            client.can("read", RESOURCE);
            assertEquals(before + 1, server.count(CHECK));
        }
    }

    // ---- row 12 --------------------------------------------------------------------------------

    private static final ManagementManifest MANIFEST = ManagementManifest.builder()
            .permission("p1", "things:read", "read")
            .permission("p2", "things:write", "write")
            .build();

    @Test
    void row12_anOperationOfSeveralRequestsStopsAtASessionChange() throws Exception {
        String users = "/api/v1/users";
        String permissions = "/api/v1/permissions";
        Map<String, Consumer<AxiamClient>> operations = Map.of(
                "listAll", c -> c.users().listAll(null),
                "plan", c -> c.management().manifest().plan(MANIFEST),
                "apply", c -> c.management().manifest().apply(MANIFEST));
        for (Map.Entry<String, Consumer<AxiamClient>> operation : operations.entrySet()) {
            for (boolean logout : new boolean[] {false, true}) {
                try (AxiamClient client = signedInAsA()) {
                    String path = operation.getKey().equals("listAll") ? users : permissions;
                    Gate gate = server.hold(path);
                    gate.answer = new MockResponse().setBody(operation.getKey().equals("listAll")
                            ? "{\"items\":[" + user() + "],\"total\":2,\"offset\":0,\"limit\":1}"
                            : "{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}");
                    CompletableFuture<Void> running = CompletableFuture.runAsync(
                            () -> operation.getValue().accept(client));
                    gate.await();
                    if (logout) {
                        client.logout();
                    } else {
                        signInAsB(client, Kind.PASSWORD);
                    }
                    int before = server.requests.size();
                    gate.release();

                    assertInstanceOf(AuthError.class, failureOf(running), operation.getKey());
                    assertEquals(before, server.requests.size(), operation.getKey() + " went on");
                }
            }
        }
    }

    @Test
    void row12_anApplyStopsBeforeItsNextWrite() throws Exception {
        String permissions = "/api/v1/permissions";
        try (AxiamClient client = signedInAsA()) {
            server.answerOnce(permissions, new MockResponse()
                    .setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}"));
            AtomicReference<Gate> write = new AtomicReference<>();
            Gate read = server.hold(permissions);
            CompletableFuture<Object> running = CompletableFuture.supplyAsync(
                    () -> client.management().manifest().apply(MANIFEST));
            read.await();
            // hold the first write, which the released read leads to
            write.set(server.hold(permissions));
            read.release();
            write.get().answer = new MockResponse().setResponseCode(201).setBody(
                    "{\"id\":\"" + RESOURCE + "\",\"tenant_id\":\"" + TENANT + "\",\"action\":\"things:read\","
                            + "\"description\":\"read\",\"created_at\":\"2026-01-01T00:00:00Z\","
                            + "\"updated_at\":\"2026-01-01T00:00:00Z\"}");
            write.get().await();
            signInAsB(client, Kind.PASSWORD);
            long writes = server.requests.stream().filter(r -> r.getMethod().equals("POST")
                    && r.getRequestUrl().encodedPath().equals(permissions)).count();
            write.get().release();

            running.handle((v, t) -> t).get(10, TimeUnit.SECONDS);
            assertEquals(1, writes);
            assertEquals(writes, server.requests.stream().filter(r -> r.getMethod().equals("POST")
                    && r.getRequestUrl().encodedPath().equals(permissions)).count(), "the apply went on as B");
        }
    }

    private static String user() {
        return "{\"id\":\"" + RESOURCE + "\",\"tenant_id\":\"" + TENANT + "\",\"username\":\"u\","
                + "\"email\":\"u@example.com\",\"status\":\"Active\",\"mfa_enabled\":false,"
                + "\"created_at\":\"2026-01-01T00:00:00Z\",\"updated_at\":\"2026-01-01T00:00:00Z\"}";
    }

    // ---- row 13 --------------------------------------------------------------------------------

    @Test
    void row13_everySignInKindCanRefreshOnceItsAccessCookieHasExpired() throws Exception {
        server.accessMaxAge = "; Max-Age=3";
        List<Kind> kinds = java.util.Arrays.stream(Kind.values()).filter(k -> k != Kind.DEVICE).toList();
        List<AxiamClient> clients = new java.util.ArrayList<>();
        for (Kind kind : kinds) {
            AxiamClient client = builder().build(); // organization and tenant by slug only
            server.who = "a";
            kind.signIn.accept(client); // nothing reads the token before it expires
            clients.add(client);
        }
        Thread.sleep(3500); // a real Max-Age: only the clock expires a cookie
        for (int i = 0; i < kinds.size(); i++) {
            try (AxiamClient client = clients.get(i)) {
                long before = server.count(REFRESH);
                server.answerOnce(CHECK, new MockResponse().setResponseCode(401));
                assertTrue(client.can("read", RESOURCE), kinds.get(i).name());
                assertEquals(before + 1, server.count(REFRESH), kinds.get(i).name());
                String body = server.bodies.get(server.last(REFRESH));
                assertTrue(body.contains(TENANT) && body.contains(ORG), body);
            }
        }
    }

    @Test
    void row13_aManagementCallRefreshesOnceTheAccessCookieHasExpired() throws Exception {
        server.accessMaxAge = "; Max-Age=3";
        try (AxiamClient client = signedInAsA()) {
            Thread.sleep(3500);
            server.accessMaxAge = "";
            server.answerOnce("/api/v1/users", new MockResponse().setResponseCode(401));
            assertEquals(List.of(), client.users().listAll(null));
            assertEquals(1, server.count(REFRESH));
        }
    }

    // ---- row 14 --------------------------------------------------------------------------------

    private static MockResponse trickle(MockResponse response) {
        return response.setBody("{\"session_id\":\"s\"," + " ".repeat(200) + "\"expires_in\":900}")
                .throttleBody(1, 100, TimeUnit.MILLISECONDS);
    }

    private AxiamClient impatient(Kind kind) {
        return builder(kind).connectTimeout(Duration.ofMillis(500)).readTimeout(Duration.ofMillis(500))
                .writeTimeout(Duration.ofMillis(500)).build();
    }

    @Test
    void row14_aBodyThatNeverEndsIsCutOffByATotalDeadline() throws Exception {
        for (Kind kind : Kind.values()) {
            server.who = "a";
            try (AxiamClient client = impatient(kind)) {
                server.answerOnce(kind.path, trickle(server.session("a")));
                CompletableFuture<Void> signIn = CompletableFuture.runAsync(() -> kind.signIn.accept(client));
                assertNotNull(signIn.handle((v, t) -> t).get(6, TimeUnit.SECONDS), kind.name());
                assertNoCredential(client);
            }
        }
    }

    @Test
    void row14_refreshAndLogoutAreNotHeldByTheirBody() throws Exception {
        try (AxiamClient client = impatient(Kind.PASSWORD)) {
            server.who = "a";
            client.login("a@example.com", "pw");
            server.answerOnce(REFRESH, trickle(server.session("a")));
            client.refreshAsync().handle((v, t) -> t).get(6, TimeUnit.SECONDS);
            client.refreshAsync().get(6, TimeUnit.SECONDS); // the flight was released
            server.answerOnce(LOGOUT, trickle(new MockResponse()));
            client.logoutAsync().handle((v, t) -> t).get(6, TimeUnit.SECONDS);
            assertNoCredential(client);
        }
    }

    // ---- row 15 (and section 9 rule 8's cancelled caller) ---------------------------------------

    /**
     * The refresh is held on the wire, or ({@code beforeSend}) just before it goes out, and one of
     * its callers is cancelled there.
     */
    @Test
    void row15_aCancelledRefreshCallerDoesNotDecideTheOutcomeForTheOthers() throws Exception {
        for (int variant = 0; variant < 4; variant++) {
            boolean cancelTheLeader = variant % 2 == 0;
            boolean beforeSend = variant >= 2;
            HeldSend held = new HeldSend();
            try (AxiamClient client = signedInAsA(held, true)) {
                long sent = server.count(REFRESH);
                Gate gate = beforeSend ? null : server.hold(REFRESH);
                if (beforeSend) {
                    held.path.set(REFRESH);
                }
                AtomicReference<Throwable> leaderFailure = new AtomicReference<>();
                AtomicReference<Throwable> waiterFailure = new AtomicReference<>();
                Thread leader = caller(client, leaderFailure);
                if (beforeSend) {
                    assertTrue(held.created.await(10, TimeUnit.SECONDS));
                } else {
                    gate.await();
                }
                Thread waiter = caller(client, waiterFailure);
                Thread other = caller(client, new AtomicReference<>());
                while (waiter.getState() != Thread.State.WAITING || other.getState() != Thread.State.WAITING) {
                    Thread.onSpinWait();
                }
                Thread cancelled = cancelTheLeader ? leader : waiter;
                cancelled.interrupt();
                if (beforeSend) {
                    held.release.countDown();
                } else {
                    gate.release();
                }
                leader.join(10_000);
                waiter.join(10_000);
                other.join(10_000);

                assertFalse(leader.isAlive() || waiter.isAlive() || other.isAlive(), "a caller hangs");
                assertNull((cancelTheLeader ? waiterFailure : leaderFailure).get(), "the others failed");
                assertEquals(sent + 1, server.count(REFRESH), "one wire call");
                client.refresh(); // a later caller gets a fresh one
                assertEquals(sent + 2, server.count(REFRESH));
            }
        }
    }

    private static Thread caller(AxiamClient client, AtomicReference<Throwable> failure) {
        Thread thread = new Thread(() -> {
            try {
                client.refresh();
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        thread.start();
        return thread;
    }

    @Test
    void row15_aCancelledSignInOrLogoutLeavesOneSessionOrNone() throws Exception {
        for (boolean logout : new boolean[] {false, true}) {
            try (AxiamClient client = signedInAsA()) {
                Gate gate = server.hold(logout ? LOGOUT : LOGIN);
                server.who = "b";
                Thread thread = new Thread(() -> {
                    try {
                        if (logout) {
                            client.logout();
                        } else {
                            client.login("b@example.com", "pw");
                        }
                    } catch (RuntimeException cancelled) {
                        // either outcome is fine; the state is what matters
                    }
                });
                thread.start();
                gate.await();
                thread.interrupt();
                gate.release();
                thread.join(10_000);

                if (logout) {
                    assertNoCredential(client);
                } else {
                    String held = client.session().cachedAccessToken();
                    assertSignedInAs(client, Kind.PASSWORD, server.b.equals(held) ? "b" : "a");
                }
            }
        }
    }

    // ---- row 16 --------------------------------------------------------------------------------

    @Test
    void row16_aRefusedRefreshIsNotReused() {
        try (AxiamClient client = signedInAsA()) {
            server.answerOnce(REFRESH, new MockResponse().setResponseCode(401));
            server.answerOnce(CHECK, new MockResponse().setResponseCode(401));
            assertThrows(AuthError.class, () -> client.can("read", RESOURCE));
            assertEquals(1, server.count(CHECK));
            assertEquals(1, server.count(REFRESH));
            client.refresh(); // a new wire call, not the settled refusal
            assertEquals(2, server.count(REFRESH));
        }
    }

    @Test
    void row16_afterADiscardedRefreshTheNextOneIsTheNewSessions() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            Gate gate = server.hold(REFRESH);
            CompletableFuture<Void> late = client.refreshAsync();
            gate.await();
            signInAsB(client, Kind.PASSWORD);
            gate.release();
            assertInstanceOf(AuthError.class, failureOf(late));

            client.refresh();
            assertEquals(2, server.count(REFRESH));
            assertTrue(server.last(REFRESH).getHeader("Cookie").contains("r-b"));
            assertSignedInAs(client, Kind.PASSWORD, "b");
        }
    }

    // ---- row 24 (contract 1.77) ----------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row24_logoutNamesTheSessionThatIsCurrentWhenItIsCalled(Kind kind) throws Exception {
        for (boolean answeredFirst : new boolean[] {true, false}) {
            String which = kind + ", A's refresh answered " + (answeredFirst ? "first" : "after the logout");
            try (AxiamClient client = signedInAsA(kind)) {
                int before = server.requests.size();
                Gate gate = server.hold(REFRESH);
                CompletableFuture<Void> refreshOfA = client.refreshAsync();
                gate.await();
                signInAsB(client, kind);

                CompletableFuture<Void> logout = client.logoutAsync();
                if (answeredFirst) {
                    while (client.session().cachedAccessToken() != null) {
                        Thread.onSpinWait(); // until the logout has taken what it logs out with
                    }
                    gate.release();
                }
                logout.get(5, TimeUnit.SECONDS);
                gate.release();

                assertInstanceOf(AuthError.class, failureOf(refreshOfA), which);
                List<RecordedRequest> sent = server.requests.subList(before, server.requests.size());
                assertEquals(1, sent.stream().filter(r -> REFRESH.equals(r.getPath())).count(), which);
                List<RecordedRequest> logouts = sent.stream().filter(r -> LOGOUT.equals(r.getPath())).toList();
                if (kind == Kind.DEVICE) {
                    assertEquals(List.of(), logouts, "a device token names no session to end");
                } else {
                    assertEquals(1, logouts.size(), which);
                    RecordedRequest request = logouts.get(0);
                    assertEquals("Bearer " + server.b, request.getHeader("Authorization"), which);
                    assertEquals("axiam_access=" + server.b, request.getHeader("Cookie"), which);
                    assertEquals("c-b", request.getHeader("X-CSRF-Token"), which);
                    assertEquals("{\"session_id\":\"j-b\"}", server.bodies.get(request), which);
                }
                assertNoCredential(client);
            }
        }
    }

    // ---- row 25 (contract 1.77) ----------------------------------------------------------------
    // The two halves of a WebAuthn or an SSO sign-in are calls of the application; each finish is a
    // sign-in of its own that starts when it is called (§9 rule 10).

    private static final String OPAQUE_START = "/api/v1/auth/opaque/login/start";
    private static final String DISCOVERY = "/.well-known/openid-configuration";

    /** A {@code login/start} answer whose exchange goes on to the password when it does not open. */
    private static MockResponse optionalOpaqueStart() {
        return new MockResponse().setBody("{\"opaque_session\":\"o\",\"ke2\":\"00\",\"mode\":\"optional\","
                + "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}");
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
        "opaque,logout", "opaque,close", "opaque,login",
        "fallback,logout", "fallback,close", "fallback,login",
        "device grant,logout", "device grant,close", "device grant,login"})
    void row25_anOvertakenSignInSendsNothingMore(String signIn, String change) throws Exception {
        try (AxiamClient client = builder().oidcClientId("c").build()) {
            server.who = "a";
            client.login("a@example.com", "pw");
            boolean grant = signIn.equals("device grant");
            Gate gate = server.hold(grant ? DISCOVERY : OPAQUE_START);
            if (grant) {
                gate.answer = OidcTestSupport.discoveryResponse(http.url("/").toString());
            } else if (signIn.equals("fallback")) {
                OpaqueTestSupport.installFake().fail("login_finish");
                gate.answer = optionalOpaqueStart();
            }
            CompletableFuture<Void> running = CompletableFuture.runAsync(() -> {
                if (grant) {
                    client.deviceLogin(null, java.util.UUID.fromString(TENANT), null, a -> { });
                } else {
                    Kind.OPAQUE.signIn.accept(client);
                }
            });
            gate.await();
            switch (change) {
                case "logout" -> client.logout();
                case "close" -> client.close();
                default -> signInAsB(client, Kind.PASSWORD);
            }
            int before = server.requests.size();
            gate.release();

            assertInstanceOf(AuthError.class, failureOf(running));
            assertEquals(List.of(), server.requests.subList(before, server.requests.size()).stream()
                    .map(RecordedRequest::getPath).toList());
            if (change.equals("login")) {
                assertSignedInAs(client, Kind.PASSWORD, "b");
            } else {
                assertNoCredential(client);
            }
        }
    }

    /** The password fallback is the sign-in {@code loginOpaque} started, not a later one. */
    @Test
    void row25_theOpaquePasswordFallbackKeepsItsPlaceInTheOrder() throws Exception {
        try (AxiamClient client = signedInAsA()) {
            OpaqueTestSupport.installFake().fail("login_finish");
            Gate start = server.hold(OPAQUE_START);
            start.answer = optionalOpaqueStart();
            Gate newerLogin = server.hold(LOGIN);
            newerLogin.answer = server.session("b");
            Gate fallback = server.hold(LOGIN);
            fallback.answer = server.session("a");
            CompletableFuture<LoginResult> older = client.loginOpaqueAsync("a@example.com", "pw".toCharArray());
            start.await();
            CompletableFuture<LoginResult> newer = client.loginAsync("b@example.com", "pw");
            newerLogin.await();
            start.release();
            fallback.await();
            newerLogin.release();
            newer.get(10, TimeUnit.SECONDS);
            fallback.release();

            assertInstanceOf(AuthError.class, failureOf(older));
            assertSignedInAs(client, Kind.PASSWORD, "b");
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void row25_aClosedClientSendsNoSignIn(Kind kind) {
        AxiamClient client = signedInAsA(kind);
        client.close();

        assertSendsNothing(client, () -> kind.signIn.accept(client));
    }

    @Test
    void row25_aClosedClientStartsNoGrant() {
        AxiamClient client = builder().oidcClientId("c").oidcClientSecret("s").build();
        client.close();
        java.util.UUID tenant = java.util.UUID.fromString(TENANT);

        assertSendsNothing(client, () -> client.loginClientCredentials(null, tenant, null));
        assertSendsNothing(client, () -> client.deviceLogin(null, tenant, null, a -> { }));
        assertSendsNothing(client, () -> client.cibaAwait(new io.axiam.sdk.oidc.CibaInitiateResponse(
                Sensitive.of("r"), 600, 1, java.time.Instant.now())));
    }

    /** &sect;18.1 rule 4, for the OIDC, SSO and UMA calls that sign nobody in. */
    @Test
    void row25_aClosedClientSendsNoOtherRequest() {
        AxiamClient client = builder().oidcClientId("c").oidcClientSecret("s").build();
        client.close();
        Sensitive token = Sensitive.of("t");
        java.util.UUID tenant = java.util.UUID.fromString(TENANT);

        java.util.Map<String, org.junit.jupiter.api.function.Executable> calls = new java.util.LinkedHashMap<>();
        calls.put("oidcDiscover", client::oidcDiscover);
        calls.put("introspect", () -> client.introspect(token, null, tenant, null));
        calls.put("revoke", () -> client.revoke(token, null, tenant, null));
        calls.put("ssoStart", () -> client.ssoStart(TENANT, "https://app.example.com/cb"));
        calls.put("ssoStartOauth2", () -> client.ssoStartOauth2(TENANT, "https://app.example.com/cb"));
        calls.put("ssoProviders", client::ssoProviders);
        calls.put("deviceAuthorize", () -> client.deviceAuthorize(null, tenant, null));
        calls.put("tokenExchange", () -> client.tokenExchange(
                token, "urn:ietf:params:oauth:token-type:access_token", null, null, null, null, tenant, null));
        calls.put("umaListResources", () -> client.umaListResources(token));
        calls.put("umaReadResource", () -> client.umaReadResource(token, tenant));
        calls.put("umaDeleteResource", () -> client.umaDeleteResource(token, tenant));
        calls.put("umaRequestTicket", () -> client.umaRequestTicket(token, java.util.List.of()));
        calls.put("logoutUrl", () -> client.logoutUrl(token));
        calls.put("verifyLogoutToken", () -> client.verifyLogoutToken("a.b.c", null));
        calls.forEach((name, call) -> {
            int before = server.requests.size();
            RuntimeException error = assertThrows(RuntimeException.class, call, name);
            assertEquals(before, server.requests.size(), name + " sent a request");
            assertInstanceOf(NetworkError.class, error, name);
            assertTrue(error.getMessage().contains("client is closed"), name + ": " + error.getMessage());
        });
    }

    private void assertSendsNothing(AxiamClient client, org.junit.jupiter.api.function.Executable signIn) {
        int before = server.requests.size();
        RuntimeException error = assertThrows(RuntimeException.class, signIn);
        assertEquals(before, server.requests.size(), "a closed client sent a request");
        assertInstanceOf(NetworkError.class, error);
        assertNoCredential(client);
    }
}
