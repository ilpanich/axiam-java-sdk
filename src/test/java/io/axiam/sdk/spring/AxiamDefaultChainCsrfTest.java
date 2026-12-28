package io.axiam.sdk.spring;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import io.axiam.sdk.internal.JwksVerifier;

import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The zero-config {@link SecurityFilterChain} as Spring Security builds it: CSRF protection
 * is waived only for requests whose AXIAM credential this SDK covers (CONTRACT.md &sect;3a),
 * never for a request authenticated some other way, such as the application's own session.
 */
class AxiamDefaultChainCsrfTest {

    private static final String CONFIGURED_TENANT = "tenant-a";

    private static MockWebServer server;
    private static String token;

    private AnnotationConfigWebApplicationContext context;
    private Filter chain;

    @BeforeEach
    void startChain() throws Exception {
        OctetKeyPair keyPair = generateEd25519KeyPair("key-1");
        server = startJwksServer(keyPair);
        token = signEdDsa(keyPair, claims(CONFIGURED_TENANT, 900_000));
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(App.class);
        context.refresh();
        chain = context.getBean("springSecurityFilterChain", Filter.class);
    }

    @AfterEach
    void stopChain() throws Exception {
        context.close();
        server.shutdown();
        SecurityContextHolder.clearContext();
    }

    @Configuration
    @EnableWebSecurity
    static class App {
        @Bean
        AxiamAuthenticationFilter filter() {
            return new AxiamAuthenticationFilter(new JwksVerifier(server.url("/").toString(), JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience()), CONFIGURED_TENANT);
        }

        @Bean
        SecurityFilterChain securityFilterChain(HttpSecurity http, AxiamAuthenticationFilter filter) throws Exception {
            return new AxiamAutoConfiguration().axiamSecurityFilterChain(http, filter);
        }
    }

    @Test
    void sessionAuthenticatedPostWithoutSpringCsrfTokenIsRefused() throws Exception {
        MockHttpServletRequest request = request("POST", session());

        assertOutcome(request, 403, false);
    }

    @Test
    void sessionAuthenticatedPostWithSpringCsrfTokenIsAdmitted() throws Exception {
        MockHttpSession session = session();
        MockHttpServletRequest get = request("GET", session);
        assertOutcome(get, 200, true);
        CsrfToken csrf = (CsrfToken) get.getAttribute(CsrfToken.class.getName());
        assertNotNull(csrf, "the default chain must keep Spring Security's CSRF protection");
        MockHttpServletRequest post = request("POST", session);
        post.addHeader(csrf.getHeaderName(), csrf.getToken());

        assertOutcome(post, 200, true);
    }

    @Test
    void bearerPostNeedsNoCsrfMaterial() throws Exception {
        MockHttpServletRequest request = request("POST", null);
        request.addHeader("Authorization", "Bearer " + token);

        assertOutcome(request, 200, true);
    }

    @Test
    void cookiePostIsGovernedByTheDoubleSubmitCheckAlone() throws Exception {
        MockHttpServletRequest refused = request("POST", null);
        refused.setCookies(new Cookie("axiam_access", token), new Cookie("axiam_csrf", "csrf-abc"));
        MockHttpServletResponse response = assertOutcome(refused, 403, false);
        assertEquals(true, response.getContentAsString().contains("csrf_validation_failed"));

        MockHttpServletRequest admitted = request("POST", null);
        admitted.setCookies(new Cookie("axiam_access", token), new Cookie("axiam_csrf", "csrf-abc"));
        admitted.addHeader("X-CSRF-Token", "csrf-abc");
        assertOutcome(admitted, 200, true);
    }

    private static MockHttpSession session() {
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(UsernamePasswordAuthenticationToken.authenticated(
                        "local-user", "n/a", AuthorityUtils.createAuthorityList("ROLE_USER"))));
        return session;
    }

    private static MockHttpServletRequest request(String method, MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/things");
        request.setServletPath("/things");
        if (session != null) {
            request.setSession(session);
        }
        return request;
    }

    private MockHttpServletResponse assertOutcome(MockHttpServletRequest request, int status, boolean reached)
            throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain downstream = new MockFilterChain();
        chain.doFilter(request, response, downstream);
        if (reached) {
            assertNotNull(downstream.getRequest(), "the application must be reached");
        } else {
            assertNull(downstream.getRequest(), "the application must not be reached");
        }
        assertEquals(status, response.getStatus());
        return response;
    }

private static MockWebServer startJwksServer(OctetKeyPair keyPair) throws Exception {
        MockWebServer server = new MockWebServer();
        // Enqueue generously: RemoteJWKSet may re-fetch on cache-miss checks
        // across the four independent test methods sharing this helper.
        for (int i = 0; i < 4; i++) {
            server.enqueue(jwksResponse(keyPair.toPublicJWK()));
        }
        server.start();
        return server;
    }

private static OctetKeyPair generateEd25519KeyPair(String kid) throws Exception {
        return new OctetKeyPairGenerator(Curve.Ed25519).keyID(kid).generate();
    }

private static JWTClaimsSet claims(String tenantId, long expiresInMillis) {
        return new JWTClaimsSet.Builder()
                .subject("user-1")
                .claim("tenant_id", tenantId)
                .claim("scope", "users:read users:write")
                .expirationTime(new Date(System.currentTimeMillis() + expiresInMillis))
                .build();
    }

private static String signEdDsa(OctetKeyPair keyPair, JWTClaimsSet claims) throws Exception {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.EdDSA)
                .type(new JOSEObjectType("at+jwt"))
                .keyID(keyPair.getKeyID())
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new Ed25519Signer(keyPair));
        return jwt.serialize();
    }

private static MockResponse jwksResponse(OctetKeyPair publicKey) {
        String body = new JWKSet(java.util.List.of(publicKey)).toString();
        return new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(body);
    }
}
