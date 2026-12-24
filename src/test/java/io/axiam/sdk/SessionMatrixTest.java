package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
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

    // ---- row 7 ---------------------------------------------------------------------------------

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

    // ---- row 15 (and section 9 rule 8's cancelled caller) ---------------------------------------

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
}
