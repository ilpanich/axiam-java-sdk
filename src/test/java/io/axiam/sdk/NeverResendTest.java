package io.axiam.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.axiam.sdk.account.PasswordResetConfirmation;
import io.axiam.sdk.account.PasswordResetRequest;
import io.axiam.sdk.management.models.CreateGroupRequest;
import io.axiam.sdk.management.models.UpdateGroup;
import io.axiam.sdk.oidc.CibaInitiateRequest;
import io.axiam.sdk.oidc.CibaUserHint;
import io.axiam.sdk.oidc.RequestedPermission;
import io.axiam.sdk.oidc.ResourceSet;
import io.axiam.sdk.opaque.OpaqueTestSupport;
import io.axiam.sdk.testutil.OidcTestSupport;
import io.axiam.sdk.testutil.TestCerts;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * CONTRACT.md &sect;34.2 P11: a request that changes state or spends a single-use credential is
 * written to the server at most once. The server here reads it and closes the pooled connection
 * without an answer; the client must not put it on a second connection.
 */
@Timeout(120)
class NeverResendTest {

    private static final String TENANT = "33333333-3333-3333-3333-333333333333";
    private static final UUID ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Sensitive SECRET = Sensitive.of("s");

    /** Reads the request whose path ends with the armed suffix and then drops the connection. */
    private static final class Server extends Dispatcher {
        volatile String armed;
        volatile boolean once;
        /** What the armed path answers instead of dropping the connection, when set. */
        volatile Integer status;
        final AtomicBoolean dropped = new AtomicBoolean();
        final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
        String base;
        private final String access = token();

        private static String token() {
            Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
            String claims = "{\"sub\":\"u\",\"tenant_id\":\"" + TENANT + "\",\"org_id\":\"" + ID
                    + "\",\"jti\":\"j\",\"exp\":" + (System.currentTimeMillis() / 1000 + 900) + "}";
            return enc.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                    + enc.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".cw";
        }

        @Override
        public MockResponse dispatch(RecordedRequest request) {
            String path = request.getRequestUrl().encodedPath();
            requests.add(request);
            String suffix = armed;
            if (suffix != null && path.endsWith(suffix) && (!once || dropped.compareAndSet(false, true))) {
                Integer code = status;
                if (code == null) {
                    return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
                }
                // each answer OkHttp would otherwise follow with the same request again, once
                MockResponse refusal = new MockResponse().setResponseCode(code);
                if (code == 503) {
                    refusal.addHeader("Retry-After", "0");
                }
                if (code < 400) {
                    refusal.addHeader("Location", request.getRequestUrl().toString());
                }
                return refusal;
            }
            if (path.equals("/.well-known/openid-configuration")) {
                try {
                    ObjectNode doc = (ObjectNode) MAPPER.readTree(
                            OidcTestSupport.discoveryResponse(base).getBody().readUtf8());
                    doc.put("backchannel_authentication_endpoint", base + "/oauth2/bc-authorize");
                    return new MockResponse().setBody(doc.toString());
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
            if (path.equals("/api/v1/auth/login")) {
                return new MockResponse()
                        .addHeader("Set-Cookie", "axiam_access=" + access + "; Path=/")
                        .addHeader("Set-Cookie", "axiam_refresh=r; Path=/api/v1/auth/refresh")
                        .addHeader("X-CSRF-Token", "c")
                        .setBody("{\"session_id\":\"" + ID + "\",\"expires_in\":900,\"user\":{\"id\":\"" + ID
                                + "\",\"username\":\"u\",\"email\":\"u@example.com\",\"tenant_id\":\""
                                + TENANT + "\"}}");
            }
            if (path.equals("/api/v1/auth/opaque/login/start")) {
                return new MockResponse().setBody("{\"opaque_session\":\"o\",\"ke2\":\"6b6532\","
                        + "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}");
            }
            return new MockResponse().setBody("{\"allowed\":true,\"active\":false}");
        }
    }

    private record Operation(String path, Consumer<AxiamClient> call) {
    }

    private static Operation on(String path, Consumer<AxiamClient> call) {
        return new Operation(path, call);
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
        server.base = http.url("/").toString().replaceAll("/$", "");
    }

    @AfterEach
    void stop() throws IOException {
        http.shutdown();
    }

    private AxiamClient client() {
        return AxiamClient.builder(http.url("/").toString(), TENANT).orgSlug("acme")
                .retryDisabled()
                .oidcClientId("test-client")
                .oidcClientSecret("test-secret")
                .clientCertificate(identity.certPem(), identity.keyPem())
                .build();
    }

    private List<Operation> operations() {
        String registration = http.url("/oauth2/register/abc").toString();
        String cb = "https://app.example/cb";
        return List.of(
                // sign-ins
                on("/auth/login", c -> c.login("u@example.com", "pw")),
                on("/auth/mfa/verify", c -> c.verifyMfa(SECRET, "000000")),
                on("/auth/opaque/login/start", c -> c.loginOpaque("u@example.com", "pw".toCharArray())),
                on("/auth/opaque/login/finish", c -> c.loginOpaque("u@example.com", "pw".toCharArray())),
                on("/auth/mfa/setup/confirm", c -> c.mfaSetupConfirm(SECRET, "000000")),
                on("/auth/webauthn/setup/register/start", c -> c.webauthnSetupRegisterStart(SECRET)),
                on("/auth/webauthn/setup/register/finish",
                        c -> c.webauthnSetupRegisterFinish(SECRET, SECRET, "key", "{}")),
                on("/auth/webauthn/authenticate/start", c -> c.webauthnAuthenticateStart(SECRET)),
                on("/auth/webauthn/authenticate/finish", c -> c.webauthnAuthenticateFinish(SECRET, "{}")),
                on("/auth/webauthn/authenticate/discoverable/finish",
                        c -> c.webauthnDiscoverableFinish(SECRET, "{}")),
                on("/auth/federation/oidc/start", c -> c.ssoStart(ID.toString(), cb)),
                on("/auth/federation/oidc/callback", c -> c.ssoComplete("state", "code")),
                on("/auth/federation/oauth2/start", c -> c.ssoStartOauth2(ID.toString(), cb)),
                on("/auth/federation/oauth2/callback", c -> c.ssoCompleteOauth2("state", "code")),
                on("/auth/federation/handoff", c -> c.ssoCompleteHandoff("code")),
                on("/auth/device", AxiamClient::authenticateDevice),
                // single-use codes and grants, polls
                on("/oauth2/token", c -> c.oidcExchange(c.oidcDiscover(), "code", "v", cb, "n")),
                on("/oauth2/token", c -> c.oidcRefresh(SECRET)),
                on("/oauth2/token", AxiamClient::loginClientCredentials),
                on("/oauth2/token", c -> c.loginWithProviderIdToken("google", SECRET, SECRET)),
                on("/oauth2/token",
                        c -> c.tokenExchange(SECRET, "urn:ietf:params:oauth:token-type:access_token")),
                on("/oauth2/token", c -> c.devicePoll(SECRET, null, null)),
                on("/oauth2/token", c -> c.cibaPoll(SECRET)),
                on("/oauth2/token", c -> c.umaExchangeTicket(SECRET, SECRET, null, null)),
                on("/oauth2/revoke", c -> c.revoke(SECRET)),
                on("/oauth2/device_authorization", c -> c.deviceAuthorize()),
                on("/oauth2/bc-authorize", c -> c.cibaInitiate(
                        CibaInitiateRequest.builder("openid", CibaUserHint.loginHint("u")).build())),
                on("/oauth2/par", c -> c.oidcPar(null, c.oidcBegin(c.oidcDiscover(), cb), cb, null, null)),
                // the client registration and the Protection API
                on("/oauth2/register/abc", c -> c.deleteClientRegistration(registration, SECRET)),
                on("/uma2/rreg/resource_set", c -> c.umaRegisterResource(SECRET, ResourceSet.of("r"))),
                on("/uma2/rreg/resource_set/" + ID,
                        c -> c.umaUpdateResource(SECRET, ID, ResourceSet.of("r"))),
                on("/uma2/rreg/resource_set/" + ID, c -> c.umaDeleteResource(SECRET, ID)),
                on("/uma2/perm", c -> c.umaRequestTicket(SECRET,
                        List.of(RequestedPermission.of(ID, List.of("read"))))),
                // account operations
                on("/auth/logout", AxiamClient::logout),
                on("/auth/refresh", AxiamClient::refresh),
                on("/auth/mfa/enroll", c -> c.mfaEnroll()),
                on("/auth/mfa/confirm", c -> c.mfaConfirm("000000")),
                on("/auth/mfa/setup/enroll", c -> c.mfaSetupEnroll(SECRET)),
                on("/auth/webauthn/register/start", c -> c.webauthnRegisterStart()),
                on("/auth/verify-email", c -> c.verifyEmail(SECRET, ID)),
                on("/auth/resend-verification", c -> c.resendVerification("u@example.com", ID)),
                on("/users/me/resend-verification", AxiamClient::resendOwnVerification),
                on("/auth/reset", c -> c.requestPasswordReset(new PasswordResetRequest("u@example.com"))),
                on("/auth/reset/confirm",
                        c -> c.confirmPasswordReset(new PasswordResetConfirmation(SECRET, SECRET, ID))),
                on("/federation-links/start", c -> c.startProviderLink(ID, cb, SECRET, null)),
                on("/federation-links/complete", c -> c.completeProviderLink("state", SECRET)),
                on("/federation-links/native", c -> c.linkProviderIdToken("google", SECRET, SECRET, SECRET)),
                on("/federation-links/" + ID, c -> c.unlinkProvider(ID, SECRET)),
                // management writes: POST, PUT, DELETE
                on("/api/v1/groups", c -> c.groups().create(new CreateGroupRequest("d", null, "n"))),
                on("/api/v1/groups/" + ID, c -> c.groups().update(ID, new UpdateGroup(null, null, "n"))),
                on("/api/v1/groups/" + ID, c -> c.groups().delete(ID)));
    }

    @Test
    void aRequestTheServerReadAndDroppedIsNotSentAgain() {
        assertEachIsReceivedOnce(null);
    }

    @Test
    void anAnswerTheTransportWouldFollowDoesNotSendTheRequestAgain() {
        for (int status : new int[] {301, 302, 303, 307, 308, 408, 503}) {
            assertEachIsReceivedOnce(status);
        }
    }

    @Test
    void aPostedCheckFollowsNoRedirectEither() {
        try (AxiamClient client = client()) {
            client.login("u@example.com", "pw");
            server.requests.clear();
            server.status = 302;
            server.once = true;
            server.armed = "/authz/check";

            org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                    () -> client.can("read", ID.toString()));

            assertEquals(1, server.requests.size());
        }
    }

    @Test
    void aReadStillFollowsARetryAfterZero() {
        try (AxiamClient client = client()) {
            client.login("u@example.com", "pw");
            server.requests.clear();
            server.status = 503;
            server.once = true;
            server.armed = "/authz/check";

            client.can("read", ID.toString());

            assertEquals(2, server.requests.size());
        }
    }

    private void assertEachIsReceivedOnce(Integer status) {
        List<String> expected = new ArrayList<>();
        List<String> received = new ArrayList<>();
        int n = 0;
        for (Operation operation : operations()) {
            try (AxiamClient client = client()) {
                client.login("u@example.com", "pw");
                client.can("read", ID.toString()); // leaves a pooled connection
                server.requests.clear();
                server.status = status;
                server.armed = operation.path();
                Throwable failure = null;
                try {
                    operation.call().accept(client);
                } catch (RuntimeException e) {
                    failure = e;
                }
                server.armed = null;
                server.status = null;
                long count = server.requests.stream()
                        .filter(r -> r.getRequestUrl().encodedPath().endsWith(operation.path())).count();
                expected.add("#" + n + " " + operation.path() + " x1");
                received.add("#" + n + " " + operation.path() + " x" + count
                        + (count == 0 ? " (" + failure + ")" : ""));
                n++;
            }
        }
        assertEquals(String.join("\n", expected), String.join("\n", received), "status " + status);
    }

    @Test
    void anAuthorizationCheckIsStillRecoveredByTheTransport() {
        try (AxiamClient client = client()) {
            client.login("u@example.com", "pw");
            client.can("read", ID.toString());
            server.requests.clear();
            server.once = true;
            server.armed = "/authz/check";

            client.can("read", ID.toString());

            assertEquals(2, server.requests.size());
        }
    }

    @Test
    void aWriteAnswered401IsStillRefreshedAndReplayed() {
        try (AxiamClient client = client()) {
            client.login("u@example.com", "pw");
            server.requests.clear();
            AtomicBoolean first = new AtomicBoolean(true);
            http.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    MockResponse answer = server.dispatch(request);
                    String path = request.getRequestUrl().encodedPath();
                    if (path.endsWith("/mfa/enroll") && first.getAndSet(false)) {
                        return new MockResponse().setResponseCode(401);
                    }
                    if (path.endsWith("/auth/refresh")) {
                        return new MockResponse().setBody("{\"expires_in\":900}")
                                .addHeader("Set-Cookie", "axiam_access=" + server.access + "; Path=/");
                    }
                    return answer;
                }
            });

            client.mfaEnroll();

            assertEquals(3, server.requests.size(), "write, refresh, replay");
        }
    }
}
