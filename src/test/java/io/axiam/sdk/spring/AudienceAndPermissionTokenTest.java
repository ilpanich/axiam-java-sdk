package io.axiam.sdk.spring;

import com.sun.net.httpserver.HttpServer;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.annotations.AxiamRequireAccess;
import io.axiam.sdk.annotations.AxiamRequireAuth;
import io.axiam.sdk.annotations.AxiamRequireRole;
import io.axiam.sdk.annotations.AxiamRequireScope;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.internal.JwksVerifier.LocalVerificationPolicy;
import io.axiam.sdk.testing.GuardTokens;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** CONTRACT.md &sect;10.1 rules 6 and 14, &sect;11.2 rule 12 and &sect;20.7 (contract 1.75). */
class AudienceAndPermissionTokenTest {

    private static final String RESOURCE = "11111111-1111-1111-1111-111111111111";
    private static final String OTHER = "22222222-2222-2222-2222-222222222222";
    private static final Object ABSENT = new Object();
    private static final long FUTURE = 4_000_000_000L;
    private static final LocalVerificationPolicy API = LocalVerificationPolicy.defaults().withExpectedAudiences("api");

    private GuardTokens tokens;
    private HttpServer authz;
    private final AtomicInteger checks = new AtomicInteger();
    private final AtomicInteger tickets = new AtomicInteger();
    private volatile boolean allow = true;
    private String challenge;
    private final List<String> checkBodies = new ArrayList<>();

    @BeforeEach
    void start() throws Exception {
        tokens = new GuardTokens();
        authz = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        authz.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String answer;
            if (path.equals("/api/v1/authz/check")) {
                checks.incrementAndGet();
                checkBodies.add(body);
                answer = "{\"allowed\":" + allow + "}";
            } else if (path.contains("perm") && !path.contains("well-known")) {
                tickets.incrementAndGet();
                answer = "{\"ticket\":\"t-1\"}";
            } else {
                answer = "{}";
            }
            byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(path.contains("perm") ? 201 : 200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        authz.start();
    }

    @AfterEach
    void stop() throws Exception {
        SecurityContextHolder.clearContext();
        authz.stop(0);
        tokens.close();
    }

    // --- the audience decision -------------------------------------------

    @Test
    void theAudienceAndTheOptOutTogetherDoNotStart() {
        ValidationError e = assertThrows(ValidationError.class,
                () -> filter(API.withAcceptAnyTenantAudience()));
        org.junit.jupiter.api.Assertions.assertTrue(e.getMessage().contains("acceptAnyTenantAudience"), e.getMessage());
        assertThrows(ValidationError.class, () -> filter(LocalVerificationPolicy.defaults().withExpectedAudiences()));
        assertThrows(ValidationError.class, () -> filter(LocalVerificationPolicy.defaults().withExpectedAudiences("")));
    }

    @Test
    void eitherOfTwoAudiencesIsAdmittedAndAThirdIsRefused() throws Exception {
        LocalVerificationPolicy two = LocalVerificationPolicy.defaults().withExpectedAudiences("a", "b");
        assertEquals(200, send(two, claims("a", ABSENT)));
        assertEquals(200, send(two, claims("b", ABSENT)));
        assertEquals(401, send(two, claims("c", ABSENT)));
        assertEquals(401, send(two, claims(null, ABSENT)));
    }

    @Test
    void theOptOutAdmitsAnyAudienceAndNothingElse() throws Exception {
        LocalVerificationPolicy any = LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience();
        assertEquals(200, send(any, claims("anything", ABSENT)));
        Map<String, Object> otherTenant = claims("anything", ABSENT);
        otherTenant.put("tenant_id", "tenant-b");
        Map<String, Object> expired = claims("anything", ABSENT);
        expired.put("exp", 1_000L);
        assertEquals(401, send(any, otherTenant));
        assertEquals(401, send(any, expired));
        try (JwksVerifier verifier = new JwksVerifier(tokens.baseUrl(), any)) {
            String typJwt = tokens.sign(GuardTokens.claims(), "JWT");
            assertThrows(AuthError.class, () -> verifier.verifyAccessToken(typJwt, GuardTokens.TENANT));
        }
    }

    @Test
    void aClientWithNoGuardNeedsNoAudience() {
        assertDoesNotThrow(() -> AxiamClient.builder("https://axiam.example", "acme").build().close());
    }

    // --- rule 14 ------------------------------------------------------------

    @Test
    void rule14ByDefaultRefusesAnyPermissionsMemberWithEitherAudienceChoice() throws Exception {
        for (Object permissions : shapes()) {
            assertEquals(401, send(API, claims("api", permissions)), "" + permissions);
            assertEquals(401, send(LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience(),
                    claims("api", permissions)), "" + permissions);
        }
    }

    @Test
    void theOptInAdmitsOnlyWellFormedListsAndMarksTheIdentity() throws Exception {
        LocalVerificationPolicy optIn = API.withAcceptPermissionTokens();
        List<Object> shapes = shapes();
        for (int i = 0; i < shapes.size(); i++) {
            Map<String, Object> claims = claims("api", shapes.get(i));
            assertEquals(i < 2 ? 200 : 401, send(optIn, claims), "" + shapes.get(i));
            if (i < 2) {
                assertEquals(1 - i, identity(optIn, claims).permissions().size());
            }
        }
        assertEquals(401, send(optIn, claims("wrong", shapes.get(0))));
        assertNull(identity(optIn, claims("api", ABSENT)).permissions());
    }

    // --- §11.2 rule 12 and §20.7 -------------------------------------------

    @Test
    void anRptReachesOnlyThePairsItNamesAndTheServerStillDecides() throws Exception {
        Map<String, Object> claims = claims("api", List.of(entry(RESOURCE, FUTURE)));
        claims.put("roles", List.of("admin"));
        claims.put("scope", "read");
        AxiamAuthentication rpt = identity(API.withAcceptPermissionTokens(), claims);
        assertEquals(List.of(), List.copyOf(rpt.getAuthorities()));

        assertEquals(200, intercept("authenticated", RESOURCE));
        assertEquals(403, intercept("role", RESOURCE));
        assertEquals(403, intercept("scope", RESOURCE));
        assertEquals(403, intercept("read", OTHER));
        assertEquals(403, intercept("delete", RESOURCE));
        // §20.7: the refusal carries a fresh ticket, which is how the caller gets a better RPT.
        assertEquals("UMA realm=\"r\", as_uri=\"https://axiam.example\", ticket=\"t-1\"", challenge);
        assertEquals(0, checks.get(), "an uncovered request asks the server nothing");

        assertEquals(200, intercept("read", RESOURCE));
        assertEquals(1, checks.get());
        allow = false;
        assertEquals(403, intercept("read", RESOURCE));
        org.junit.jupiter.api.Assertions.assertTrue(checkBodies.get(0).contains(RESOURCE), checkBodies.get(0));
    }

    @Test
    void anExpiredEntryCountsAsAbsent() throws Exception {
        AxiamAuthentication rpt = identity(API.withAcceptPermissionTokens(),
                claims("api", List.of(entry(RESOURCE, 1_000L))));
        assertNotNull(rpt.permissions());
        assertEquals(List.of(), rpt.permissions());
        assertEquals(403, intercept("read", RESOURCE));
        assertEquals(0, checks.get());
    }

    // --- helpers ------------------------------------------------------------

    private static List<Object> shapes() {
        return java.util.Arrays.asList(List.of(entry(RESOURCE, FUTURE)), List.of(), null, "read",
                List.of(Map.of("resource_id", "not-a-uuid", "resource_scopes", List.of(), "exp", FUTURE)));
    }

    private static Map<String, Object> entry(String resource, long exp) {
        return Map.of("resource_id", resource, "resource_scopes", List.of("read"), "exp", exp);
    }

    /** Claims with an optional audience and, unless {@link #ABSENT}, a {@code permissions} member. */
    private static Map<String, Object> claims(String audience, Object permissions) {
        Map<String, Object> claims = GuardTokens.claims();
        if (audience != null) {
            claims.put("aud", audience);
        }
        if (permissions != ABSENT) {
            claims.put("permissions", permissions);
        }
        return claims;
    }

    private AxiamAuthenticationFilter filter(LocalVerificationPolicy policy) {
        return new AxiamAuthenticationFilter(new JwksVerifier(tokens.baseUrl(), policy), GuardTokens.TENANT);
    }

    /** The identity the application saw on the last {@link #send}. */
    private org.springframework.security.core.Authentication seen;

    private int send(LocalVerificationPolicy policy, Map<String, Object> claims) throws Exception {
        SecurityContextHolder.clearContext();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/");
        request.addHeader("Authorization", "Bearer " + tokens.sign(claims));
        MockHttpServletResponse response = new MockHttpServletResponse();
        seen = null;
        filter(policy).doFilter(request, response,
                (req, res) -> seen = SecurityContextHolder.getContext().getAuthentication());
        return response.getStatus();
    }

    private AxiamAuthentication identity(LocalVerificationPolicy policy, Map<String, Object> claims)
            throws Exception {
        assertEquals(200, send(policy, claims));
        SecurityContextHolder.getContext().setAuthentication(seen); // for the interceptor tests
        return (AxiamAuthentication) seen;
    }

    /** Runs the interceptor, with a challenger, for the current identity. */
    private int intercept(String handler, String resource) throws Exception {
        try (AxiamClient client = AxiamClient.builder("http://127.0.0.1:" + authz.getAddress().getPort(), "acme")
                .build()) {
            AxiamAuthorizationInterceptor interceptor = new AxiamAuthorizationInterceptor(client,
                    new UmaChallenger("r", "https://axiam.example", Sensitive.of("pat"), client));
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/r/" + resource);
            request.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, Map.of("id", resource));
            MockHttpServletResponse response = new MockHttpServletResponse();
            interceptor.preHandle(request, response,
                    new HandlerMethod(new Routes(), Routes.class.getMethod(handler)));
            challenge = response.getHeader("WWW-Authenticate");
            return response.getStatus();
        }
    }

    /** One handler per annotation. */
    public static class Routes {
        @AxiamRequireAuth
        public void authenticated() {
        }

        @AxiamRequireRole("admin")
        public void role() {
        }

        @AxiamRequireScope("read")
        public void scope() {
        }

        @AxiamRequireAccess(action = "read", resourceParam = "id")
        public void read() {
        }

        @AxiamRequireAccess(action = "delete", resourceParam = "id")
        public void delete() {
        }
    }

    // --- a blank member (contract 10.1) ---------------------------------------

    @Test
    void anAudienceListWithABlankMemberCountsAsNotConfigured() {
        for (String[] list : new String[][] {{"", "a"}, {"a", " "}}) {
            LocalVerificationPolicy policy = LocalVerificationPolicy.defaults().withExpectedAudiences(list);
            assertEquals(List.of(), policy.expectedAudiences());
            assertThrows(ValidationError.class, () -> filter(policy));
        }
        assertThrows(ValidationError.class, () -> new AxiamAutoConfiguration().axiamAuthenticationFilter(
                "http://localhost:8080", GuardTokens.TENANT, "",
                new org.springframework.mock.env.MockEnvironment()
                        .withProperty("axiam.expected-audience", ",axiam:user"),
                false, false, 60L, ""));
    }
}
