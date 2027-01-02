package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.management.PageRequest;
import io.axiam.sdk.opaque.FakeOpaqueNative;
import io.axiam.sdk.opaque.OpaqueTestSupport;
import io.axiam.sdk.telemetry.TelemetryEvent;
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
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;27.4 rule 3: an organization or tenant id taken from the session goes out only
 * under the credentials of that session. The session changes inside the telemetry hook, which the
 * SDK calls after the ids are in the URL and before the credentials are
 * attached.
 */
@Timeout(60)
class ScopeIdSessionTest {

    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REFRESH = "/api/v1/auth/refresh";
    private static final String ENROL = "/api/v1/auth/opaque/register/start";
    private static final UUID NAMED = UUID.fromString("99999999-9999-9999-9999-999999999999");
    private static final Map<String, String> ORGS = Map.of(
            "a", "aaaaaaaa-0000-0000-0000-000000000001", "b", "bbbbbbbb-0000-0000-0000-000000000001");
    private static final Map<String, String> TENANTS = Map.of(
            "a", "aaaaaaaa-0000-0000-0000-000000000002", "b", "bbbbbbbb-0000-0000-0000-000000000002");

    /** A request the server received: whose credentials, and what it named. */
    private record Seen(String who, String method, String path, String body) {
    }

    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private final AtomicReference<Runnable> between = new AtomicReference<>();
    private volatile int tenantsTotal;
    private MockWebServer http;
    private FakeOpaqueNative opaque;
    private AxiamClient client;

    private static String token(String who) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"" + who + "\",\"tenant_id\":\"" + TENANTS.get(who) + "\",\"org_id\":\""
                + ORGS.get(who) + "\",\"jti\":\"" + UUID.randomUUID() + "\",\"exp\":"
                + (System.currentTimeMillis() / 1000 + 900) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private static String bearer(RecordedRequest request) {
        String header = request.getHeader("Authorization");
        if (header == null) {
            return "";
        }
        String claims = new String(Base64.getUrlDecoder().decode(header.split("\\.")[1]), StandardCharsets.UTF_8);
        return claims.substring(8, 9);
    }

    private static MockResponse signedIn(String who) {
        return new MockResponse()
                .addHeader("Set-Cookie", "axiam_access=" + token(who) + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=r-" + who + "; Path=" + REFRESH)
                .addHeader("X-CSRF-Token", "c-" + who)
                .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900,"
                        + "\"user\":{\"id\":\"" + NAMED + "\",\"username\":\"" + who + "\",\"email\":\"" + who
                        + "@example.com\",\"tenant_id\":\"" + TENANTS.get(who)
                        + "\",\"principal_tenant_id\":\"" + TENANTS.get(who) + "\"}}");
    }

    private final class Server extends Dispatcher {
        @Override
        public MockResponse dispatch(RecordedRequest request) {
            String path = request.getRequestUrl().encodedPath();
            String body = request.getBody().readUtf8();
            if (path.equals(LOGIN)) {
                return signedIn(body.contains("b@example.com") ? "b" : "a");
            }
            if (path.equals(REFRESH)) {
                return signedIn(request.getHeader("Cookie").contains("axiam_refresh=r-b") ? "b" : "a");
            }
            if (path.endsWith("/auth/logout")) {
                return new MockResponse().setResponseCode(204);
            }
            seen.add(new Seen(bearer(request), request.getMethod(), path, body));
            if (path.equals(ENROL)) {
                return new MockResponse().setBody("{\"opaque_session\":\"h\",\"registration_response\":"
                        + "\"726573703a\",\"ksf\":\"argon2id\",\"memory_kib\":8192,\"iterations\":1,"
                        + "\"parallelism\":1}");
            }
            if (path.endsWith("/tenants")) {
                String at = request.getRequestUrl().queryParameter("offset");
                String item = "{\"id\":\"" + NAMED + "\",\"organization_id\":\"" + NAMED + "\",\"name\":\"t\","
                        + "\"slug\":\"t\",\"metadata\":{},\"created_at\":\"2026-01-01T00:00:00Z\","
                        + "\"updated_at\":\"2026-01-01T00:00:00Z\"}";
                return new MockResponse().setBody("{\"items\":[" + (tenantsTotal > 0 ? item : "") + "],\"total\":"
                        + tenantsTotal + ",\"offset\":" + (at == null ? "0" : at) + ",\"limit\":1}");
            }
            return new MockResponse().setResponseCode(204);
        }
    }

    @BeforeEach
    void start() throws IOException {
        opaque = OpaqueTestSupport.installFake();
        http = new MockWebServer();
        http.setDispatcher(new Server());
        http.start();
        client = open(builder());
    }

    private AxiamClient.Builder builder() {
        return AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme");
    }

    private AxiamClient open(AxiamClient.Builder builder) {
        AxiamClient opened = builder.retryDisabled().telemetryHook(event -> {
            Runnable then = event instanceof TelemetryEvent.RequestStart ? between.getAndSet(null) : null;
            if (then != null) {
                // another thread, as an application's would: a pinned operation is per thread
                CompletableFuture.runAsync(then, task -> new Thread(task).start()).join();
            }
        }).build();
        opened.login("a@example.com", "pw");
        return opened;
    }

    @AfterEach
    void stop() throws IOException {
        client.close();
        http.shutdown();
        OpaqueTestSupport.reset();
    }

    private void signInAsB() {
        client.login("b@example.com", "pw");
    }

    private void logoutThenB() {
        client.logout();
        signInAsB();
    }

    private void refused(Runnable change, Runnable call) {
        client.login("a@example.com", "pw");
        between.set(change);
        assertThrows(AuthError.class, call::run);
        assertEquals(List.of(), List.copyOf(seen), "nothing may be sent under another session");
        assertEquals(null, between.get(), "the session never changed");
    }

    private void everyRouteIsRefused(Runnable change) {
        refused(change, () -> client.tenants().list(PageRequest.first()));
        refused(change, () -> client.tenants().delete(NAMED));
        refused(change, () -> client.settings().deleteTenantOverride());
    }

    @Test
    void anIdOfTheSessionIsNotSentAfterAnotherSignIn() {
        everyRouteIsRefused(this::signInAsB);
    }

    @Test
    void anIdOfTheSessionIsNotSentAfterALogoutAndASignIn() {
        everyRouteIsRefused(this::logoutThenB);
    }

    @Test
    void anIdOfTheSessionIsNotSentAfterALogout() {
        everyRouteIsRefused(() -> client.logout());
    }

    @Test
    void aWalkOfPagesStaysWithTheSessionItsFirstIdCameFrom() {
        tenantsTotal = 3;
        between.set(() -> between.set(this::signInAsB)); // before the second page
        assertThrows(AuthError.class, () -> client.tenants().listAll(new PageRequest(0, 1)));
        assertEquals(1, seen.size());
        assertEquals("a", seen.get(0).who());

        seen.clear();
        client.login("a@example.com", "pw");
        between.set(this::signInAsB); // before the first page
        assertThrows(AuthError.class, () -> client.tenants().listAll(new PageRequest(0, 1)));
        assertEquals(List.of(), List.copyOf(seen));
    }

    @Test
    void aRefreshOfTheSameSessionIsNoChange() {
        between.set(() -> client.refresh());
        client.tenants().list(PageRequest.first());
        between.set(() -> client.refresh());
        client.settings().deleteTenantOverride();

        assertEquals(List.of(
                new Seen("a", "GET", "/api/v1/organizations/" + ORGS.get("a") + "/tenants", ""),
                new Seen("a", "DELETE", "/api/v1/tenants/" + TENANTS.get("a") + "/settings", "")), seen);
    }

    @Test
    void anIdOfTheHandleOrTheConfigurationIsSentUnderTheNewSession() {
        between.set(this::signInAsB);
        client.tenants().inOrg(NAMED).list(PageRequest.first());
        client.login("a@example.com", "pw");
        between.set(this::signInAsB);
        client.settings().forTenant(NAMED).deleteTenantOverride();
        client.close();
        client = open(AxiamClient.builder(http.url("/").toString(), "acme").orgId(NAMED));
        between.set(this::signInAsB);
        client.tenants().list(PageRequest.first());

        String org = "/api/v1/organizations/" + NAMED + "/tenants";
        assertEquals(List.of(new Seen("b", "GET", org, ""),
                new Seen("b", "DELETE", "/api/v1/tenants/" + NAMED + "/settings", ""),
                new Seen("b", "GET", org, "")), seen);
    }

    @Test
    void theOwnEnrolmentNamesTheTenantOfItsSessionOnly() {
        for (Runnable change : List.<Runnable>of(this::signInAsB, this::logoutThenB)) {
            client.login("a@example.com", "pw");
            opaque.onRegistrationStart(change);
            assertThrows(AuthError.class, () -> client.opaqueEnrollmentForSelf("pw".toCharArray()));
            assertEquals(List.of(), List.copyOf(seen));
        }
        client.login("a@example.com", "pw");
        opaque.onRegistrationStart(() -> client.refresh());
        client.opaqueEnrollmentForSelf("pw".toCharArray());
        assertEquals(1, seen.size());
        assertTrue(seen.get(0).body().contains(TENANTS.get("a")), seen.get(0).body());
        assertEquals("a", seen.get(0).who());
    }
}
