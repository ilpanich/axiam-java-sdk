package io.axiam.sdk.spring;

import com.nimbusds.jose.jwk.OctetKeyPair;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.oidc.MemoryOidcStateStore;
import io.axiam.sdk.oidc.OidcStateEntry;
import io.axiam.sdk.testutil.OidcTestSupport;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.servlet.function.HandlerFunction;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;12 "Login with AXIAM" Spring glue:
 * {@link AxiamOidcLoginRoutes#routes} redirects to the IdP on the login path
 * and completes the exchange on the callback path, mapping failures per the
 * class's documented status codes (400/401/503).
 */
class AxiamOidcLoginRoutesTest {

    /** The value the login glue would have set as the binding cookie for the entries these tests pre-store. */
    private static final String BINDING = "binding-cookie-value-of-the-browser-that-started-the-login";

    private static final List<HttpMessageConverter<?>> CONVERTERS =
            List.of(new StringHttpMessageConverter(), new MappingJackson2HttpMessageConverter());

    @Test
    void loginPathRedirectsToTheAuthorizationEndpointAndSavesState() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.start();

            try (AxiamClient client = AxiamClient.builder(base, "33333333-3333-3333-3333-333333333333")
                    .oidcClientId("my-app").build()) {
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, store,
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/oidc/callback"));

                MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/login");

                assertEquals(302, response.getStatus());
                String location = response.getHeader("Location");
                assertNotNull(location);
                assertTrue(location.startsWith(stripSlash(base) + "/oauth2/authorize"));
                assertEquals(1, store.size(), "beginLogin must park state/nonce/codeVerifier in the store");
            }
        }
    }

    @Test
    void callbackWithMissingStateOrCodeIs400() throws Exception {
        try (AxiamClient client = AxiamClient.builder("https://axiam.example.com", "33333333-3333-3333-3333-333333333333")
                .oidcClientId("my-app").build()) {
            RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, new MemoryOidcStateStore(),
                    new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/cb"));

            MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/callback");

            assertEquals(400, response.getStatus());
            assertTrue(response.getContentAsString().contains("invalid_request"));
        }
    }

    @Test
    void callbackWithIdpErrorIs401() throws Exception {
        try (AxiamClient client = AxiamClient.builder("https://axiam.example.com", "33333333-3333-3333-3333-333333333333")
                .oidcClientId("my-app").build()) {
            RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, new MemoryOidcStateStore(),
                    new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/cb"));

            MockHttpServletResponse response = dispatch(routes, "GET",
                    "/oidc/callback?error=access_denied&error_description=user+cancelled");

            assertEquals(401, response.getStatus());
            assertTrue(response.getContentAsString().contains("authentication_failed"));
        }
    }

    @Test
    void callbackWithUnknownStateIs401() throws Exception {
        try (AxiamClient client = AxiamClient.builder("https://axiam.example.com", "33333333-3333-3333-3333-333333333333")
                .oidcClientId("my-app").build()) {
            RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, new MemoryOidcStateStore(),
                    new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/cb"));

            MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/callback?state=never-issued&code=some-code");

            assertEquals(401, response.getStatus());
        }
    }

    @Test
    void callbackHappyPathExchangesTheCodeAndRedirectsToReturnTo() throws Exception {
        OctetKeyPair keyPair = OidcTestSupport.generateEd25519KeyPair("key-1");
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            String idToken = OidcTestSupport.signEdDsa(keyPair,
                    OidcTestSupport.validIdTokenClaims(stripSlash(base), "my-app", "nonce-1"));
            server.enqueue(OidcTestSupport.tokenResponse("access-1", null, idToken));
            server.enqueue(OidcTestSupport.jwksResponse(keyPair.toPublicJWK()));
            server.start();

            try (AxiamClient client = AxiamClient.builder(base, "33333333-3333-3333-3333-333333333333")
                    .oidcClientId("my-app").build()) {
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                store.save(new OidcStateEntry("state-1", "nonce-1", io.axiam.sdk.Sensitive.of("verifier-1"),
                        "https://app.example.com/oidc/callback", "/dashboard", OidcLoginBinding.digest(BINDING)));

                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, store,
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/oidc/callback"));

                MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/callback?state=state-1&code=code-1",
                        new jakarta.servlet.http.Cookie("__Host-axiam_oidc_bind", BINDING));

                assertEquals(302, response.getStatus());
                assertEquals("/dashboard", response.getHeader("Location"));
                assertEquals(0, store.size(), "the state must be consumed (single-use)");
            }
        }
    }

    /** An ID token that does not verify: the browser is told no more than that the login failed. */
    @Test
    void callbackWithAnUnverifiableIdTokenSaysNothingOfTheReason() throws Exception {
        OctetKeyPair keyPair = OidcTestSupport.generateEd25519KeyPair("key-1");
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            String idToken = OidcTestSupport.signEdDsa(keyPair,
                    OidcTestSupport.validIdTokenClaims(stripSlash(base), "another-client", "nonce-1"));
            server.enqueue(OidcTestSupport.tokenResponse("access-1", null, idToken));
            server.enqueue(OidcTestSupport.jwksResponse(keyPair.toPublicJWK()));
            server.start();

            try (AxiamClient client = AxiamClient.builder(base, "33333333-3333-3333-3333-333333333333")
                    .oidcClientId("my-app").build()) {
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                store.save(new OidcStateEntry("state-1", "nonce-1", io.axiam.sdk.Sensitive.of("verifier-1"),
                        "https://app.example.com/oidc/callback", null, OidcLoginBinding.digest(BINDING)));
                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, store,
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/oidc/callback"));

                MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/callback?state=state-1&code=code-1",
                        new jakarta.servlet.http.Cookie("__Host-axiam_oidc_bind", BINDING));

                assertEquals(401, response.getStatus());
                assertEquals("{\"error\":\"authentication_failed\",\"message\":\"the login could not be verified\"}",
                        response.getContentAsString());
            }
        }
    }

    /** §12.8 rule 6: anybody can write this link, so the answer repeats nothing of it but a known code. */
    @Test
    void aCallbackErrorRepeatsOnlyAKnownCode() throws Exception {
        try (AxiamClient client = AxiamClient.builder("https://axiam.example.test",
                "33333333-3333-3333-3333-333333333333").oidcClientId("my-app").build()) {
            RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, new MemoryOidcStateStore(),
                    new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/oidc/callback"));

            MockHttpServletResponse unknown = dispatch(routes, "GET",
                    "/oidc/callback?error=x&error_description=call+this+number");
            assertEquals(401, unknown.getStatus());
            assertEquals("{\"error\":\"authentication_failed\",\"message\":\"the authorization server refused the login\"}",
                    unknown.getContentAsString());

            MockHttpServletResponse known = dispatch(routes, "GET",
                    "/oidc/callback?error=access_denied&error_description=call+this+number");
            assertEquals("{\"error\":\"authentication_failed\",\"message\":\"access_denied\"}",
                    known.getContentAsString());
        }
    }

    @Test
    void callbackHappyPathWithNoDestinationReturnsJsonSummary() throws Exception {
        OctetKeyPair keyPair = OidcTestSupport.generateEd25519KeyPair("key-1");
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            String idToken = OidcTestSupport.signEdDsa(keyPair,
                    OidcTestSupport.validIdTokenClaims(stripSlash(base), "my-app", "nonce-1"));
            server.enqueue(OidcTestSupport.tokenResponse("access-1", null, idToken));
            server.enqueue(OidcTestSupport.jwksResponse(keyPair.toPublicJWK()));
            server.start();

            try (AxiamClient client = AxiamClient.builder(base, "33333333-3333-3333-3333-333333333333")
                    .oidcClientId("my-app").build()) {
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                store.save(new OidcStateEntry("state-1", "nonce-1", io.axiam.sdk.Sensitive.of("verifier-1"),
                        "https://app.example.com/oidc/callback", null, OidcLoginBinding.digest(BINDING)));

                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, store,
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/oidc/callback"));

                MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/callback?state=state-1&code=code-1",
                        new jakarta.servlet.http.Cookie("__Host-axiam_oidc_bind", BINDING));

                assertEquals(200, response.getStatus());
                String body = response.getContentAsString();
                assertTrue(body.contains("\"authenticated\":true"));
                assertTrue(body.contains("\"sub\":\"user-1\""));
            }
        }
    }

    @Test
    void loginPathFailureIs503WhenDiscoveryUnreachable() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setResponseCode(500));
            server.start();

            try (AxiamClient client = AxiamClient.builder(server.url("/").toString(), "33333333-3333-3333-3333-333333333333")
                    .oidcClientId("my-app").build()) {
                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, new MemoryOidcStateStore(),
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/cb"));

                MockHttpServletResponse response = dispatch(routes, "GET", "/oidc/login");

                assertEquals(503, response.getStatus());
            }
        }
    }

    private static MockHttpServletResponse dispatch(RouterFunction<ServerResponse> routes, String method, String uri) throws Exception {
        return dispatch(routes, method, uri, null);
    }

    private static MockHttpServletResponse dispatch(RouterFunction<ServerResponse> routes, String method, String uri,
            jakarta.servlet.http.Cookie cookie) throws Exception {
        String path = uri.contains("?") ? uri.substring(0, uri.indexOf('?')) : uri;
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        if (uri.contains("?")) {
            request.setQueryString(uri.substring(uri.indexOf('?') + 1));
            for (String pair : uri.substring(uri.indexOf('?') + 1).split("&")) {
                String[] kv = pair.split("=", 2);
                request.addParameter(kv[0], java.net.URLDecoder.decode(kv.length > 1 ? kv[1] : "", "UTF-8"));
            }
        }
        if (cookie != null) {
            request.setCookies(cookie);
        }
        ServerRequest serverRequest = ServerRequest.create(request, CONVERTERS);
        HandlerFunction<ServerResponse> handler = routes.route(serverRequest).orElseThrow();
        ServerResponse serverResponse = handler.handle(serverRequest);

        MockHttpServletResponse response = new MockHttpServletResponse();
        serverResponse.writeTo(request, response, new ServerResponse.Context() {
            @Override
            public List<HttpMessageConverter<?>> messageConverters() {
                return CONVERTERS;
            }
        });
        return response;
    }

    private static String stripSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    // --- §12.8 rule 5 (contract 1.75): the tenant of the exchange --------------

    private static final String RESOLVED_TENANT = "44444444-4444-4444-4444-444444444444";

    @Test
    void aSlugClientWithNoTenantIdIsRefusedBeforeTheRedirectAndAtTheCallback() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.start();
            try (AxiamClient client = AxiamClient.builder(base, "acme").oidcClientId("my-app").build()) {
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                RouterFunction<ServerResponse> routes = AxiamOidcLoginRoutes.routes(client, store,
                        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", "https://app.example.com/cb"));

                MockHttpServletResponse login = dispatch(routes, "GET", "/oidc/login");

                assertEquals(500, login.getStatus());
                assertTrue(login.getContentAsString().contains("axiam.oidc.tenant-id"), login.getContentAsString());
                assertEquals(0, store.size());
                store.save(new OidcStateEntry("state-1", "nonce-1", io.axiam.sdk.Sensitive.of("verifier-1"),
                        "https://app.example.com/cb", null, OidcLoginBinding.digest(BINDING)));
                MockHttpServletResponse callback = dispatch(routes, "GET", "/oidc/callback?state=state-1&code=c",
                        new jakarta.servlet.http.Cookie("__Host-axiam_oidc_bind", BINDING));
                assertEquals(500, callback.getStatus());
                assertEquals(0, server.getRequestCount(), "no token request");
            }
        }
    }

    @Test
    void theTokenRequestCarriesTheTenantIdOption() throws Exception {
        assertEquals(RESOLVED_TENANT, exchangedTenant(java.util.UUID.fromString(RESOLVED_TENANT), false));
    }

    @Test
    void theTokenRequestCarriesTheTenantAnEarlierLoginResolved() throws Exception {
        assertEquals(RESOLVED_TENANT, exchangedTenant(null, true));
    }

    /** Runs a slug-configured client through the callback and returns the token request's tenant_id. */
    private String exchangedTenant(java.util.@org.jspecify.annotations.Nullable UUID option, boolean loginFirst)
            throws Exception {
        OctetKeyPair keyPair = OidcTestSupport.generateEd25519KeyPair("key-1");
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.start();
            if (loginFirst) {
                server.enqueue(loginResponse(RESOLVED_TENANT));
            }
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(OidcTestSupport.tokenResponse("access-1", null, OidcTestSupport.signEdDsa(keyPair,
                    OidcTestSupport.validIdTokenClaims(stripSlash(base), "my-app", "nonce-1"))));
            server.enqueue(OidcTestSupport.jwksResponse(keyPair.toPublicJWK()));
            try (AxiamClient client = AxiamClient.builder(base, "acme").orgSlug("acme")
                    .oidcClientId("my-app").build()) {
                if (loginFirst) {
                    client.login("alice@example.com", "pw");
                }
                MemoryOidcStateStore store = new MemoryOidcStateStore();
                store.save(new OidcStateEntry("state-1", "nonce-1", io.axiam.sdk.Sensitive.of("verifier-1"),
                        "https://app.example.com/cb", "/done", OidcLoginBinding.digest(BINDING)));
                AxiamOidcLoginRoutes.Options options = new AxiamOidcLoginRoutes.Options(
                        "/oidc/login", "/oidc/callback", "https://app.example.com/cb");
                if (option != null) {
                    options = options.withTenantId(option);
                }
                MockHttpServletResponse response = dispatch(
                        AxiamOidcLoginRoutes.routes(client, store, options), "GET",
                        "/oidc/callback?state=state-1&code=code-1",
                        new jakarta.servlet.http.Cookie("__Host-axiam_oidc_bind", BINDING));
                assertEquals(302, response.getStatus(), response.getContentAsString());
                if (loginFirst) {
                    server.takeRequest();
                }
                server.takeRequest();
                return server.takeRequest().getRequestUrl().queryParameter("tenant_id");
            }
        }
    }

    private static MockResponse loginResponse(String tenantId) {
        java.util.Base64.Encoder url = java.util.Base64.getUrlEncoder().withoutPadding();
        String token = url.encodeToString("{\"alg\":\"EdDSA\"}".getBytes()) + "." + url.encodeToString(
                ("{\"sub\":\"u\",\"tenant_id\":\"" + tenantId + "\",\"exp\":4000000000}").getBytes()) + ".sig";
        return new MockResponse()
                .addHeader("Set-Cookie", "axiam_access=" + token + "; Path=/; HttpOnly")
                .setHeader("Content-Type", "application/json")
                .setBody("{\"user\":{\"id\":\"11111111-1111-1111-1111-111111111111\",\"username\":\"alice\","
                        + "\"email\":\"alice@example.com\"},\"session_id\":\"22222222-2222-2222-2222-222222222222\","
                        + "\"expires_in\":900}");
    }
}
