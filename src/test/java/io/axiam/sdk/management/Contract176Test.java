package io.axiam.sdk.management;

import io.axiam.sdk.management.models.AccountLockReport;
import io.axiam.sdk.management.models.AddressChange;
import io.axiam.sdk.management.models.DirectoryConfig;
import io.axiam.sdk.management.models.DirectoryKind;
import io.axiam.sdk.management.models.EmailTemplateView;
import io.axiam.sdk.management.models.MfaMethodResponse;
import io.axiam.sdk.management.models.SetDirectoryConfig;
import io.axiam.sdk.management.models.ServiceAccountResponse;
import io.axiam.sdk.management.models.TemplateKind;
import io.axiam.sdk.management.models.TemplateSource;
import io.axiam.sdk.management.models.UpdateDirectoryConfig;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.testutil.OidcTestSupport;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 1.76: the optional members, the email templates and the consent client. */
class Contract176Test extends ManagementTestBase {

    private static final String REPORT_WITHOUT_HISTORY = "{\"old_email\":\"old@example.test\","
            + "\"new_email\":\"new@example.test\",\"current_email\":\"now@example.test\"}";

    @Test
    void anAbsentAddressHistoryReadsAsEmpty() throws Exception {
        assertEquals(List.of(), JSON.readValue(REPORT_WITHOUT_HISTORY, AccountLockReport.class).addressHistory());
    }

    @Test
    void noAddressOfALockReportIsPrinted() throws Exception {
        AccountLockReport report = JSON.readValue(REPORT_WITHOUT_HISTORY.replace("}",
                ",\"address_history\":[{\"changed_at\":\"2026-12-01T00:00:00Z\","
                        + "\"old_email\":\"first@example.test\",\"new_email\":\"second@example.test\"}]}"),
                AccountLockReport.class);

        AddressChange change = report.addressHistory().get(0);
        assertEquals("first@example.test", change.oldEmail());
        String printed = report + " " + change;
        assertTrue(!printed.contains("@example.test"), printed);
        assertTrue(printed.startsWith("AccountLockReport["), printed);
    }

    @Test
    void theOptionalMembersDecodeWhenAbsentAndWhenPresent() throws Exception {
        assertNull(JSON.readValue("{}", ServiceAccountResponse.class).tokensValidAfter());
        assertNull(JSON.readValue("{}", DirectoryConfig.class).linkDeletionGraceDays());
        assertNull(JSON.readValue("{}", MfaMethodResponse.class).algorithm());
        assertEquals("ES999", JSON.readValue("{\"algorithm\":\"ES999\"}", MfaMethodResponse.class).algorithm());
        EmailTemplateView view = JSON.readValue("{\"kind\":\"later_kind\",\"source\":\"later\"}",
                EmailTemplateView.class);
        assertEquals(TemplateKind.UNKNOWN, view.kind());
        assertEquals(TemplateSource.UNKNOWN, view.source());
    }

    @Test
    void theGracePeriodIsSentOnlyWhenStatedAndSurvivesAReadModifyWrite() throws Exception {
        assertEquals("{\"link_deletion_grace_days\":0}",
                JSON.writeValueAsString(UpdateDirectoryConfig.builder().linkDeletionGraceDays(0).build()));
        SetDirectoryConfig without = new SetDirectoryConfig("dc=corp", "cn=svc", null, true, null, null, null,
                null, null, null, DirectoryKind.ACTIVE_DIRECTORY, null, false, null, null, "ldaps://dc", null,
                "(uid={username})");
        assertTrue(!JSON.writeValueAsString(without).contains("link_deletion_grace_days"));

        DirectoryConfig read = JSON.readValue("{\"base_dn\":\"dc=corp\",\"bind_dn\":\"cn=svc\",\"enabled\":true,"
                + "\"kind\":\"active_directory\",\"start_tls\":false,\"url\":\"ldaps://dc\","
                + "\"user_filter\":\"(uid={username})\",\"link_deletion_grace_days\":30}", DirectoryConfig.class);
        assertEquals(30, ReplacementBodies.from(read).linkDeletionGraceDays());
    }

    /** An answer that does not decode must not put any of itself into the error. */
    @Test
    void anUndecodableAnswerQuotesNothing() {
        java.util.UUID id = java.util.UUID.randomUUID();
        String secret = "s3cr3t-" + java.util.UUID.randomUUID();
        mount("POST", "/api/v1/service-accounts/" + id + "/rotate-secret", 200, "{\"client_secret\":\"x\"," + secret);
        assertQuotesNothing(() -> client.serviceAccounts().rotateSecret(id), secret);
        mount("POST", "/api/v1/service-accounts/" + id + "/rotate-secret", 200, "{\"client_secret\":{\"" + secret + "\":1}}");
        assertQuotesNothing(() -> client.serviceAccounts().rotateSecret(id), secret);
        mount("GET", "/api/v1/service-accounts/" + id, 200, "{\"created_at\":\"" + secret + "\"}");
        assertQuotesNothing(() -> client.serviceAccounts().get(id), secret);
    }

    private static void assertQuotesNothing(Runnable call, String secret) {
        RuntimeException failure = org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, call::run);
        for (Throwable at = failure; at != null; at = at.getCause()) {
            assertTrue(!String.valueOf(at.getMessage()).contains(secret), at.toString());
        }
    }

    /** §27.8 "Raw bodies": the export arrives byte for byte. */
    @Test
    void theExportsAreReturnedExactlyAsReceived() {
        java.util.UUID tenant = EXAMPLE_ID;
        String export = "{\"name\":\"Zo\u00eb\"}\n";
        mount("GET", "/api/v1/account/export/t1", 200, export);
        mount("POST", "/api/v1/organizations/" + ORG_ID + "/tenants/" + tenant + "/audit-export", 200, export);
        byte[] expected = export.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        org.junit.jupiter.api.Assertions.assertArrayEquals(expected, client.privacy().downloadExport("t1"));
        org.junit.jupiter.api.Assertions.assertArrayEquals(expected, client.tenants().exportAudit(tenant));
    }

    /** §27.8: a 404 maps as usual; the link is spent, so neither a 503 nor a break is retried. */
    @Test
    void aRefusedExportIsNotRetried() {
        mount("GET", "/api/v1/account/export/gone", 404, "{\"error\":\"not_found\"}");
        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NotFoundError.class,
                () -> client.privacy().downloadExport("gone"));
        Route busy = mount("GET", "/api/v1/account/export/busy", 503, "{}");
        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                () -> client.privacy().downloadExport("busy"));
        assertEquals(1, busy.requests().size());
        java.util.concurrent.atomic.AtomicInteger sent = new java.util.concurrent.atomic.AtomicInteger();
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                sent.incrementAndGet();
                return new okhttp3.mockwebserver.MockResponse().setResponseCode(503).addHeader("Retry-After", "0");
            }
        });
        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                () -> client.privacy().downloadExport("again"));
        assertEquals(1, sent.get(), "OkHttp's own re-send of a 503 is off too");
    }

    /** A transfer that breaks off is an error, never a short value. */
    @Test
    void aTruncatedExportIsAnError() {
        java.util.concurrent.atomic.AtomicInteger sent = new java.util.concurrent.atomic.AtomicInteger();
        okhttp3.mockwebserver.Dispatcher mounted = server.getDispatcher();
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request)
                    throws InterruptedException {
                if (request.getPath().startsWith("/api/v1/account/export/")) {
                    sent.incrementAndGet();
                    return new okhttp3.mockwebserver.MockResponse().setBody("{\"half\":\"of a long export\"}")
                            .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY);
                }
                return mounted.dispatch(request);
            }
        });
        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                () -> client.privacy().downloadExport("t1"));
        assertEquals(1, sent.get());
    }

    /** A broker URL holds a password: no error and no cause repeats it. */
    @Test
    void noBrokerUrlReachesAnError() {
        String password = "pw-" + java.util.UUID.randomUUID();
        for (String uri : List.of("amqps://user:" + password + "@host:5671/a b",
                "amqp://user:" + password + "@host")) {
            assertQuotesNothing(() -> io.axiam.sdk.reactor.ReactorConnections.connectionFactory(uri, null), password);
        }
    }

    /** §27.8: the token is a secret while the link is unspent; no error holds it or the URL. */
    @Test
    void noErrorOfADownloadHoldsTheTokenOrTheUrl() throws Exception {
        String token = "tok-" + java.util.UUID.randomUUID();
        String url = server.url("/api/v1/account/export/").toString();
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                return new okhttp3.mockwebserver.MockResponse().setBody("{\"half\":\"of a long export\"}")
                        .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY);
            }
        });
        assertHolds(() -> client.privacy().downloadExport(token), token, url);
        server.shutdown();
        assertHolds(() -> client.privacy().downloadExport(token), token, url);
    }

    private static void assertHolds(Runnable call, String... secrets) {
        RuntimeException failure = org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, call::run);
        java.io.StringWriter printed = new java.io.StringWriter();
        failure.printStackTrace(new java.io.PrintWriter(printed));
        for (String secret : secrets) {
            assertTrue(!printed.toString().contains(secret), printed.toString());
        }
    }

    /** A redirect of a download names the token again: no error repeats it. */
    @Test
    void aRedirectedDownloadDoesNotQuoteTheLocation() {
        String token = "tok-" + java.util.UUID.randomUUID();
        for (String location : List.of("ftp://elsewhere.test/" + token, "/api/v1/account/export/" + token)) {
            server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
                @Override
                public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                    return new okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", location);
                }
            });
            assertHolds(() -> client.privacy().downloadExport(token), token);
        }
    }

    /** What stands before "://" may be a user name: only a scheme the SDK knows is named. */
    @Test
    void aMalformedBrokerUrlShowsNothingBeforeTheSlashes() {
        String user = "user-" + java.util.UUID.randomUUID();
        String password = "pw-" + java.util.UUID.randomUUID();
        for (String uri : List.of(user + ":" + password + "://host", password + "://host")) {
            assertHolds(() -> io.axiam.sdk.reactor.ReactorConnections.connectionFactory(uri, null), user, password);
        }
    }

    /** §12.1 rule 3 "Reads": a redirect to another port or host is not followed. */
    @Test
    void aReadIsNotRedirectedToAnotherOrigin() throws Exception {
        try (okhttp3.mockwebserver.MockWebServer elsewhere = new okhttp3.mockwebserver.MockWebServer()) {
            elsewhere.start();
            String otherPort = elsewhere.url("/x").toString();
            String otherHost = otherPort.contains("//localhost:")
                    ? otherPort.replace("//localhost:", "//127.0.0.1:") : otherPort.replace("//127.0.0.1:", "//localhost:");
            for (String location : List.of(otherPort, otherHost)) {
                redirectAll(location);
                org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                        () -> client.privacy().downloadExport("t1"), location);
                org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                        () -> client.serviceAccounts().get(EXAMPLE_ID), location);
            }
            assertEquals(0, elsewhere.getRequestCount());
        }
    }

    /** Within the origin a redirect is followed. */
    @Test
    void aReadIsRedirectedWithinTheOrigin() {
        okhttp3.mockwebserver.Dispatcher mounted = server.getDispatcher();
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request)
                    throws InterruptedException {
                return request.getPath().equals("/moved")
                        ? new okhttp3.mockwebserver.MockResponse().setBody("here")
                        : new okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", "/moved");
            }
        });
        org.junit.jupiter.api.Assertions.assertArrayEquals("here".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                client.privacy().downloadExport("t1"));
    }

    private void redirectAll(String location) {
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                return new okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", location);
            }
        });
    }

    /** No bearer goes to a discovery request. */
    @Test
    void discoveryCarriesNoBearer() throws Exception {
        java.util.concurrent.atomic.AtomicReference<String> sent = new java.util.concurrent.atomic.AtomicReference<>("unsent");
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                sent.set(request.getHeader("Authorization"));
                return new okhttp3.mockwebserver.MockResponse().setResponseCode(401);
            }
        });
        client.okHttpClient().newCall(new okhttp3.Request.Builder()
                .url(server.url("/.well-known/openid-configuration")).build()).execute().close();
        org.junit.jupiter.api.Assertions.assertNull(sent.get());
    }

    /** An answer of the server keeps the ordinary mapping: its status and its message. */
    @Test
    void aServerErrorOfADownloadKeepsItsMessage() {
        for (int status : new int[] {408, 429, 500, 503}) {
            mount("GET", "/api/v1/account/export/t1", status, "{\"error\":\"x\",\"message\":\"disk full\"}");
            RuntimeException failure = org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                    () -> client.privacy().downloadExport("t1"));
            assertTrue(failure.getMessage().contains("disk full"), status + ": " + failure.getMessage());
        }
    }

    /** java.net.URI reads no host out of these, and the library would dial localhost as guest. */
    @Test
    void aBrokerHostThatCannotBeReadIsRefused() {
        for (String uri : List.of("amqps://user:secret-word@my_broker:5671", "amqps://user:secret-word@host:99x",
                "amqps:///v", "amqps://u:secret-word@/v", "amqps://:5671/v")) {
            assertHolds(() -> io.axiam.sdk.reactor.ReactorConnections.connectionFactory(uri, null),
                    "secret-word", "my_broker");
        }
    }

    /** A login answer holds tokens: a parse error quotes none of it. */
    @Test
    void anUnreadableLoginAnswerIsNotQuoted() {
        String secret = "s3cr3t" + java.util.UUID.randomUUID().toString().replace("-", "");
        server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
            @Override
            public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                return new okhttp3.mockwebserver.MockResponse().setBody("{\"access_token\":" + secret + "}");
            }
        });
        try (io.axiam.sdk.AxiamClient fresh = io.axiam.sdk.AxiamClient
                .builder(server.url("/").toString().replaceAll("/$", ""), TENANT_SLUG).build()) {
            assertHolds(() -> fresh.login("a@example.test", java.util.UUID.randomUUID().toString()), secret);
        }
    }

    /** §27.4 rule 1: three operations need no session, before a sign-in and after a logout. */
    @Test
    void healthReadyAndCancelDeleteNeedNoSession() throws Exception {
        List<okhttp3.mockwebserver.RecordedRequest> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicInteger status = new java.util.concurrent.atomic.AtomicInteger(200);
        String base = server.url("/").toString().replaceAll("/$", "");
        try (io.axiam.sdk.AxiamClient never = io.axiam.sdk.AxiamClient.builder(base, TENANT_SLUG).build();
                io.axiam.sdk.AxiamClient out = io.axiam.sdk.AxiamClient.builder(base, TENANT_SLUG).build()) {
            mount("POST", "/api/v1/auth/logout", 204, "");
            out.login("a@example.test", java.util.UUID.randomUUID().toString());
            out.logout();
            server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
                @Override
                public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                    seen.add(request);
                    String body = request.getPath().startsWith("/health") ? "{\"profile\":\"p\",\"status\":\"ok\"}"
                            : request.getPath().startsWith("/ready") ? "{\"database\":\"ok\",\"status\":\"ok\"}" : "";
                    return new okhttp3.mockwebserver.MockResponse().setResponseCode(status.get()).setBody(body);
                }
            });
            for (io.axiam.sdk.AxiamClient c : List.of(never, out)) {
                List<Runnable> calls = List.of(() -> c.platform().health(), () -> c.platform().ready(),
                        () -> c.privacy().cancelDelete("t1"));
                List<String> paths = List.of("/health", "/ready", "/api/v1/auth/account/delete/cancel");
                for (int i = 0; i < calls.size(); i++) {
                    status.set(200);
                    seen.clear();
                    calls.get(i).run();
                    assertEquals(1, seen.size());
                    assertEquals(paths.get(i), seen.get(0).getRequestUrl().encodedPath());
                    assertNull(seen.get(0).getHeader("Authorization"));
                    assertNull(seen.get(0).getHeader("Cookie"));
                    // A 401 starts no refresh.
                    status.set(401);
                    seen.clear();
                    org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.AuthError.class,
                            calls.get(i)::run);
                    assertEquals(1, seen.size());
                }
                seen.clear();
                org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.AuthError.class,
                        () -> c.serviceAccounts().get(EXAMPLE_ID));
                assertEquals(0, seen.size());
            }
        }
        io.axiam.sdk.AxiamClient closed = io.axiam.sdk.AxiamClient.builder(base, TENANT_SLUG).build();
        closed.close();
        seen.clear();
        org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, () -> closed.platform().health());
        org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                () -> closed.privacy().cancelDelete("t1"));
        assertEquals(0, seen.size());
    }

    /** §16.2: cancel_delete spends a single-use token, so it is sent once. */
    @Test
    void cancelDeleteIsSentOnce() {
        java.util.concurrent.atomic.AtomicInteger sent = new java.util.concurrent.atomic.AtomicInteger();
        for (String retryAfter : new String[] {null, "0"}) {
            server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
                @Override
                public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                    sent.incrementAndGet();
                    okhttp3.mockwebserver.MockResponse answer =
                            new okhttp3.mockwebserver.MockResponse().setResponseCode(503);
                    return retryAfter == null ? answer : answer.addHeader("Retry-After", retryAfter);
                }
            });
            sent.set(0);
            org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.NetworkError.class,
                    () -> client.privacy().cancelDelete("t1"));
            assertEquals(1, sent.get(), "Retry-After " + retryAfter);
        }
    }

    /** §12.1 rule 3, "A secret in a URL": refused, dropped and timed-out calls name no token. */
    @Test
    void noErrorOfACallWithASecretInItsUrlHoldsIt() throws Exception {
        String token = "tok-" + java.util.UUID.randomUUID();
        try (io.axiam.sdk.AxiamClient quick = io.axiam.sdk.AxiamClient
                .builder(server.url("/").toString().replaceAll("/$", ""), TENANT_SLUG)
                .readTimeout(java.time.Duration.ofMillis(300)).retryDisabled().build()) {
            quick.login("a@example.test", java.util.UUID.randomUUID().toString());
            List<Runnable> calls = List.of(
                    () -> quick.privacy().downloadExport(token),
                    () -> quick.privacy().cancelDelete(token),
                    () -> quick.passwordResetContext(io.axiam.sdk.Sensitive.of(token)));
            for (okhttp3.mockwebserver.SocketPolicy policy : List.of(
                    okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE,
                    okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AFTER_REQUEST)) {
                server.setDispatcher(new okhttp3.mockwebserver.Dispatcher() {
                    @Override
                    public okhttp3.mockwebserver.MockResponse dispatch(okhttp3.mockwebserver.RecordedRequest request) {
                        return new okhttp3.mockwebserver.MockResponse().setSocketPolicy(policy);
                    }
                });
                calls.forEach(call -> assertHolds(call, token));
            }
            server.shutdown();
            calls.forEach(call -> assertHolds(call, token));
        }
    }

    @Test
    void theRedirectUriIsLeftOutOfTheQueryWhenNotGiven() {
        Route route = mount("GET", "/api/v1/account/consents/oidc-client", 200,
                "{\"client_id\":\"c\",\"name\":\"App\",\"redirect_origins\":[],\"verified\":false}");

        assertEquals("App", client.privacy().getOidcConsentClient("c", null).name());
        assertEquals(java.util.Map.of("client_id", "c"), route.last().query());
    }

    @Test
    void discoveryDecodesWithoutTheSigningAlgorithmMembers() {
        String document = OidcTestSupport.discoveryResponse(server.url("/").toString()).getBody().readUtf8();
        mount("GET", "/.well-known/openid-configuration", 200, document);

        OidcConfiguration configuration = client.oidcDiscover();

        assertNull(configuration.token_endpoint_auth_signing_alg_values_supported());
        assertNull(configuration.backchannel_authentication_request_signing_alg_values_supported());
    }
}
