package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.account.PasswordResetConfirmation;
import io.axiam.sdk.account.PasswordResetRequest;
import io.axiam.sdk.oidc.CibaClock;
import io.axiam.sdk.oidc.CibaInitiateResponse;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.opaque.OpaqueTestSupport;
import io.axiam.sdk.testutil.OidcTestSupport;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Session rules of contract 9 and 17 that the matrix did not yet cover: the late 401, sign-ins
 * ordered by start, polls bound to their session, the principal tenant and the code exchange's
 * ID token.
 */
@Timeout(60)
class SessionRulesTest {

    private static final String TENANT = "33333333-3333-3333-3333-333333333333";
    private static final String ORG = "44444444-4444-4444-4444-444444444444";
    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REFRESH = "/api/v1/auth/refresh";
    private static final String USERS = "/api/v1/users";
    private static final String TOKEN = "/oauth2/token";
    private static final String CB = "https://app.example/cb";

    private static String token(String who, long ttlSeconds) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"" + who + "\",\"tenant_id\":\"" + TENANT + "\",\"org_id\":\"" + ORG
                + "\",\"jti\":\"j-" + who + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + ttlSeconds) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private static final class Gate {
        final CountDownLatch arrived = new CountDownLatch(1);
        final CountDownLatch released = new CountDownLatch(1);
        volatile MockResponse answer;

        void await() throws InterruptedException {
            assertTrue(arrived.await(10, TimeUnit.SECONDS), "the held request never arrived");
        }
    }

    private static final class Server extends Dispatcher {
        final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
        final ConcurrentHashMap<String, Queue<Gate>> gates = new ConcurrentHashMap<>();
        final ConcurrentHashMap<String, Queue<MockResponse>> next = new ConcurrentHashMap<>();
        String base;

        Gate hold(String path) {
            Gate gate = new Gate();
            gates.computeIfAbsent(path, p -> new ConcurrentLinkedQueue<>()).add(gate);
            return gate;
        }

        void answerOnce(String path, MockResponse response) {
            next.computeIfAbsent(path, p -> new ConcurrentLinkedQueue<>()).add(response);
        }

        static MockResponse session(String who, String access) {
            return new MockResponse()
                    .addHeader("Set-Cookie", "axiam_access=" + access + "; Path=/")
                    .addHeader("Set-Cookie", "axiam_refresh=r-" + who + "; Path=" + REFRESH)
                    .addHeader("X-CSRF-Token", "c-" + who)
                    .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900,"
                            + "\"user\":{\"id\":\"" + ORG + "\",\"username\":\"" + who + "\",\"email\":\""
                            + who + "@example.com\",\"tenant_id\":\"" + TENANT
                            + "\",\"principal_tenant_id\":\"" + TENANT + "\"}}");
        }

        @Override
        public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
            String path = request.getRequestUrl().encodedPath();
            requests.add(request);
            String sent = request.getBody().clone().readUtf8();
            String who = sent.contains("b@example.com") ? "b" : "a";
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
            if (path.equals(LOGIN)) {
                return session(who, token(who, 900));
            }
            if (path.endsWith("/discoverable/finish")) {
                // a sign-in whose answer names no user
                return new MockResponse()
                        .addHeader("Set-Cookie", "axiam_access=" + token("p", 900) + "; Path=/")
                        .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900}");
            }
            if (path.equals("/.well-known/openid-configuration")) {
                return OidcTestSupport.discoveryResponse(base);
            }
            if (path.equals("/oauth2/device_authorization")) {
                return new MockResponse().setBody("{\"device_code\":\"d\",\"user_code\":\"U\","
                        + "\"verification_uri\":\"https://v.example\",\"expires_in\":600,\"interval\":5}");
            }
            if (path.equals(TOKEN)) {
                return pending();
            }
            if (path.equals(USERS)) {
                return new MockResponse().setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}");
            }
            return new MockResponse().setResponseCode(204);
        }

        static MockResponse pending() {
            return new MockResponse().setResponseCode(400).setBody("{\"error\":\"authorization_pending\"}");
        }

        static MockResponse tokens(String scope) {
            return new MockResponse().setBody("{\"access_token\":\"x\",\"token_type\":\"Bearer\","
                    + "\"expires_in\":900,\"scope\":\"" + scope + "\"}");
        }

        long count(String path) {
            return requests.stream().filter(r -> r.getRequestUrl().encodedPath().equals(path)).count();
        }
    }

    private MockWebServer http;
    private Server server;
    private AxiamClient client;

    @BeforeEach
    void start() throws IOException {
        OpaqueTestSupport.installFake();
        server = new Server();
        http = new MockWebServer();
        http.setDispatcher(server);
        http.start();
        server.base = http.url("/").toString().replaceAll("/$", "");
        client = AxiamClient.builder(http.url("/").toString(), TENANT).orgSlug("acme")
                .retryDisabled()
                .oidcClientId("test-client")
                .oidcClientSecret("test-secret")
                .build();
    }

    @AfterEach
    void stop() throws IOException {
        server.gates.values().forEach(q -> q.forEach(g -> g.released.countDown()));
        client.close();
        http.shutdown();
        OpaqueTestSupport.reset();
    }

    private static Throwable failureOf(CompletableFuture<?> future) {
        ExecutionException e = assertThrows(ExecutionException.class, () -> future.get(15, TimeUnit.SECONDS));
        return e.getCause();
    }

    private static <T> CompletableFuture<T> onThread(java.util.function.Supplier<T> call) {
        return CompletableFuture.supplyAsync(call, task -> new Thread(task).start());
    }

    // ---- the late 401 (contract 9 rule 6(d), required test) ----

    @Test
    void aLate401ForAnEarlierTokenIsReplayedWithoutASecondRefresh() throws Exception {
        client.login("a@example.com", "pw");
        String rotated = token("a", 1200);
        Gate gate = server.hold(USERS);
        gate.answer = new MockResponse().setResponseCode(401);
        CompletableFuture<Object> call = onThread(() -> client.users().list(io.axiam.sdk.management.PageRequest.first()));
        gate.await();
        server.answerOnce(REFRESH, Server.session("a", rotated));
        client.refresh();

        gate.released.countDown();
        call.get(15, TimeUnit.SECONDS);

        assertEquals(1, server.count(REFRESH));
        assertEquals(2, server.count(USERS));
        assertEquals("Bearer " + rotated, server.requests.get(server.requests.size() - 1)
                .getHeader("Authorization"));
    }

    // ---- sign-ins are ordered by start ----

    @Test
    void aSignInThatCompletesAfterALaterOneWasAdoptedIsNotAdopted() throws Exception {
        Gate gate = server.hold(LOGIN);
        CompletableFuture<Object> older = onThread(() -> client.login("a@example.com", "pw"));
        gate.await();
        client.login("b@example.com", "pw");
        gate.released.countDown();

        assertInstanceOf(AuthError.class, failureOf(older));
        client.users().list(io.axiam.sdk.management.PageRequest.first());
        assertEquals("b", subjectSent());
    }

    @Test
    void aLaterSignInThatFailsDoesNotStopTheEarlierOne() throws Exception {
        Gate gate = server.hold(LOGIN);
        CompletableFuture<Object> older = onThread(() -> client.login("a@example.com", "pw"));
        gate.await();
        server.answerOnce(LOGIN, new MockResponse().setResponseCode(401));
        assertThrows(AuthError.class, () -> client.login("b@example.com", "pw"));
        gate.released.countDown();

        older.get(15, TimeUnit.SECONDS);
        client.users().list(io.axiam.sdk.management.PageRequest.first());
        assertEquals("a", subjectSent());
    }

    private String subjectSent() {
        String bearer = server.requests.get(server.requests.size() - 1).getHeader("Authorization");
        String claims = new String(Base64.getUrlDecoder().decode(bearer.split("\\.")[1]), StandardCharsets.UTF_8);
        return claims.substring(8, claims.indexOf('"', 8));
    }

    // ---- rule a with a two-step sign-in ----

    @Test
    void aSecondStepThatCompletesAfterALaterSignInWasAdoptedIsNotAdopted() throws Exception {
        List<Runnable> secondSteps = List.of(
                () -> client.verifyMfa(Sensitive.of("m"), "000000"),
                () -> client.webauthnAuthenticateFinish(Sensitive.of("t"), "{}"));
        List<String> paths = List.of("/api/v1/auth/mfa/verify", "/api/v1/auth/webauthn/authenticate/finish");
        for (int i = 0; i < secondSteps.size(); i++) {
            Runnable step = secondSteps.get(i);
            Gate gate = server.hold(paths.get(i));
            gate.answer = Server.session("a", token("a", 900));
            CompletableFuture<Object> older = onThread(() -> {
                step.run();
                return null;
            });
            gate.await();
            client.login("b@example.com", "pw");
            gate.released.countDown();

            assertInstanceOf(AuthError.class, failureOf(older), paths.get(i));
            client.users().list(io.axiam.sdk.management.PageRequest.first());
            assertEquals("b", subjectSent(), paths.get(i));
        }
    }

    // ---- what a 401 replays (contract 9 rule 1) ----

    private record Call(String path, boolean replayed, Runnable run) {
    }

    @Test
    void a401IsReplayedOnceUnlessTheRequestCarriedAPasswordOrAOneTimeProof() {
        Sensitive secret = Sensitive.of("s");
        java.util.UUID id = java.util.UUID.fromString(ORG);
        String links = "/api/v1/users/me/federation-links";
        List<Call> calls = List.of(
                new Call("/api/v1/auth/mfa/enroll", true, () -> client.mfaEnroll()),
                new Call("/api/v1/auth/webauthn/register/start", true, () -> client.webauthnRegisterStart()),
                new Call("/api/v1/auth/opaque/register/start", true,
                        () -> client.opaqueEnrollmentForSelf("pw".toCharArray())),
                new Call("/api/v1/users/me/resend-verification", true, () -> client.resendOwnVerification()),
                new Call("/api/v1/auth/resend-verification", true,
                        () -> client.resendVerification("a@example.com", id)),
                new Call("/api/v1/auth/reset", true,
                        () -> client.requestPasswordReset(new PasswordResetRequest("a@example.com"))),
                new Call(links, true, () -> client.listMyProviderLinks()),
                new Call(links + "/start", false, () -> client.startProviderLink(id, CB, secret, null)),
                new Call(links + "/complete", false, () -> client.completeProviderLink("state", secret)),
                new Call(links + "/native", false,
                        () -> client.linkProviderIdToken("google", secret, secret, secret)),
                new Call(links + "/" + ORG, false, () -> client.unlinkProvider(id, secret)),
                // the management calls that send current_password (contract 5.2 rule 4)
                new Call("/api/v1/users/" + ORG + "/reset-mfa", false, () -> client.users().resetMfa(id, secret)),
                new Call("/api/v1/users/" + ORG, false, () -> client.users().update(id,
                        new io.axiam.sdk.management.models.UpdateUserRequest(secret, "n@example.com", null, null, null))),
                new Call("/api/v1/users/" + ORG + "/mfa-methods/totp", false,
                        () -> client.users().deleteMfaMethod(id, "totp", secret)),
                new Call("/api/v1/federation/oidc/authorize", false, () -> client.federation().oidcAuthorize(
                        new io.axiam.sdk.management.models.OidcAuthorizeRequest(id, secret, null, "n", CB, null))),
                new Call("/api/v1/auth/mfa/confirm", false, () -> client.mfaConfirm("000000")),
                new Call("/api/v1/auth/mfa/setup/enroll", false, () -> client.mfaSetupEnroll(secret)),
                new Call("/api/v1/auth/webauthn/register/finish", false,
                        () -> client.webauthnRegisterFinish(secret, "key", "{}")),
                new Call("/api/v1/auth/webauthn/authenticate/start", false,
                        () -> client.webauthnAuthenticateStart(secret)),
                new Call("/api/v1/auth/verify-email", false, () -> client.verifyEmail(secret, id)),
                new Call("/api/v1/auth/reset/context", false, () -> client.passwordResetContext(secret)),
                new Call("/api/v1/auth/reset/confirm", false, () -> client.confirmPasswordReset(
                        new PasswordResetConfirmation(secret, secret, id))));
        List<String> expected = new java.util.ArrayList<>();
        List<String> received = new java.util.ArrayList<>();
        for (Call call : calls) {
            client.login("a@example.com", "pw");
            server.requests.clear();
            server.answerOnce(call.path(), new MockResponse().setResponseCode(401));
            server.answerOnce(REFRESH, Server.session("a", token("a", 1200)));
            try {
                call.run().run();
            } catch (RuntimeException e) {
                // the answers after the 401 are not the point here
            }
            expected.add(call.path() + (call.replayed() ? " sent 2 refreshed 1" : " sent 1 refreshed 0"));
            received.add(call.path() + " sent " + server.count(call.path()) + " refreshed " + server.count(REFRESH));
            server.next.clear();
        }
        assertEquals(String.join("\n", expected), String.join("\n", received));
    }

    // ---- a 200 without a session (contract 9, rule l) ----

    @Test
    void aSignInAnsweredWithoutALiveAccessCookieFailsAndLeavesTheSession() {
        String body = "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900,"
                + "\"user_id\":\"" + ORG + "\",\"redirect_uri\":\"" + CB + "\","
                + "\"access_token\":\"t\",\"refresh_token\":\"r\"}";
        List<Call> signIns = List.of(
                new Call("/api/v1/auth/federation/oidc/callback", false, () -> client.ssoComplete("s", "c")),
                new Call("/api/v1/auth/federation/oauth2/callback", false,
                        () -> client.ssoCompleteOauth2("s", "c")),
                new Call("/api/v1/auth/federation/handoff", false, () -> client.ssoCompleteHandoff("c")),
                new Call("/api/v1/auth/webauthn/authenticate/finish", false,
                        () -> client.webauthnAuthenticateFinish(Sensitive.of("t"), "{}")),
                new Call("/api/v1/auth/webauthn/authenticate/discoverable/finish", false,
                        () -> client.webauthnDiscoverableFinish(Sensitive.of("t"), "{}")));
        client.login("a@example.com", "pw");
        List<String> accepted = new java.util.ArrayList<>();
        for (Call signIn : signIns) {
            for (MockResponse answer : List.of(new MockResponse().setBody(body),
                    new MockResponse().setBody(body).addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/"))) {
                server.answerOnce(signIn.path(), answer);
                try {
                    signIn.run().run();
                    accepted.add(signIn.path());
                } catch (AuthError refused) {
                    // expected
                }
                client.users().list(io.axiam.sdk.management.PageRequest.first());
                assertEquals("a", subjectSent(), signIn.path());
            }
        }
        assertEquals(List.of(), accepted);
    }

    // ---- logout with a device token (contract 6.1 rule 11) ----

    @Test
    void logoutOfADeviceTokenSendsNothingAndSucceeds(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        io.axiam.sdk.testutil.TestCerts.Identity identity =
                io.axiam.sdk.testutil.TestCerts.selfSignedIdentity(dir, "device");
        server.answerOnce("/api/v1/auth/device", new MockResponse().setBody("{\"access_token\":\""
                + token("d", 900) + "\",\"token_type\":\"Bearer\",\"expires_in\":900}"));
        try (AxiamClient device = AxiamClient.builder(server.base, TENANT).orgSlug("acme").retryDisabled()
                .clientCertificate(identity.certPem(), identity.keyPem()).build()) {
            device.authenticateDevice();
            server.requests.clear();

            device.logout();

            assertEquals(0, server.requests.size());
            assertThrows(AuthError.class,
                    () -> device.users().list(io.axiam.sdk.management.PageRequest.first()));
            assertEquals(0, server.requests.size(), "the token was not discarded");
        }
    }

    // ---- revocation by a public client (contract 12.1 rule 4) ----

    @Test
    void aPublicClientRevokesWithItsClientIdAlone() {
        try (AxiamClient open = AxiamClient.builder(server.base, TENANT).orgSlug("acme").retryDisabled()
                .oidcClientId("test-client").build()) {
            open.revoke("t");

            assertEquals(1, server.count("/oauth2/revoke"));
            String form = server.requests.get(server.requests.size() - 1).getBody().clone().readUtf8();
            assertEquals("token=t&client_id=test-client", form);
            assertThrows(AuthError.class, () -> open.introspect("t"));
            assertEquals(0, server.count("/oauth2/introspect"));
        }
    }

    // ---- a poll belongs to the session it was started in ----

    /** A clock whose waits run {@code during} instead of sleeping. */
    private static final class ActingClock implements CibaClock {
        private Instant now = Instant.now();
        private Runnable during;

        ActingClock(Runnable during) {
            this.during = during;
        }

        @Override
        public Instant now() {
            return now;
        }

        @Override
        public void sleep(Duration duration) {
            now = now.plus(duration);
            Runnable then = during;
            during = () -> { };
            then.run();
        }
    }

    private void abandoned(Consumer<CibaClock> loop, Runnable change) {
        server.requests.clear();
        AuthError failure = assertThrows(AuthError.class, () -> loop.accept(new ActingClock(change)));
        assertTrue(failure.getMessage().contains("session"), failure.getMessage());
        assertEquals(0, server.count(TOKEN), "a poll was sent for the old session");
    }

    @Test
    void aWaitingPollIsAbandonedBySignInAndLogout() {
        Consumer<CibaClock> device = clock -> client.deviceLogin(null, null, null, a -> { }, clock);
        Consumer<CibaClock> ciba = clock -> client.cibaAwait(
                new CibaInitiateResponse(Sensitive.of("r"), 600, 5, Instant.now()), null, null, clock);
        for (Consumer<CibaClock> loop : List.of(device, ciba)) {
            client.login("a@example.com", "pw");
            abandoned(loop, () -> client.login("b@example.com", "pw"));
            client.login("a@example.com", "pw");
            abandoned(loop, client::logout);
            // a client that held no session is bound to that state
            abandoned(loop, () -> client.login("a@example.com", "pw"));
        }
    }

    @Test
    void theAnswerToAPollSentForTheOldSessionIsNotReturned() throws Exception {
        List<Runnable> polls = List.of(
                () -> client.devicePoll(Sensitive.of("d"), null, null),
                () -> client.cibaPoll(Sensitive.of("r")));
        for (Runnable poll : polls) {
            client.login("a@example.com", "pw");
            Gate gate = server.hold(TOKEN);
            gate.answer = Server.tokens("profile");
            CompletableFuture<Object> call = onThread(() -> {
                poll.run();
                return null;
            });
            gate.await();
            client.login("b@example.com", "pw");
            gate.released.countDown();

            assertInstanceOf(AuthError.class, failureOf(call));
        }
    }

    // ---- the principal tenant ----

    @Test
    void thePrincipalTenantDoesNotOutliveItsSession() {
        List<Runnable> endings = List.of(
                client::logout,
                () -> client.webauthnDiscoverableFinish(Sensitive.of("t"), "{}"));
        for (Runnable ending : endings) {
            client.login("a@example.com", "pw");
            ending.run();
            server.requests.clear();

            NetworkError failure = assertThrows(NetworkError.class,
                    () -> client.opaqueEnrollmentForSelf("pw".toCharArray()));
            assertTrue(failure.getMessage().contains("principal tenant"), failure.getMessage());
            assertEquals(0, server.requests.size());
        }
    }

    // ---- the code exchange's ID token ----

    @Test
    void aCodeExchangeAnsweredWithoutAnIdTokenIsRefused() {
        OidcConfiguration configuration = client.oidcDiscover();
        for (String[] exchange : new String[][] {{"n", "profile"}, {"", "openid profile"}}) {
            server.answerOnce(TOKEN, Server.tokens(exchange[1]));
            AuthError failure = assertThrows(AuthError.class,
                    () -> client.oidcExchange(configuration, "code", "v", CB, exchange[0]));
            assertEquals("id_token_missing", failure.reason());
        }
        server.answerOnce(TOKEN, Server.tokens("openid"));
        client.oidcRefresh(Sensitive.of("r")); // not for a refresh
    }
}
