package io.axiam.sdk.spring;

import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.testing.GuardTokens;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A request's AXIAM identity is that request's alone: it never enters the SecurityContext the
 * application's HTTP session holds, so it cannot outlive the token or reach another request.
 */
class SessionIdentityTest {

    private static GuardTokens tokens;

    private AnnotationConfigWebApplicationContext context;
    private Filter chain;

    @BeforeEach
    void start() throws Exception {
        tokens = new GuardTokens();
    }

    @AfterEach
    void stop() throws Exception {
        if (context != null) {
            context.close();
        }
        tokens.close();
        SecurityContextHolder.clearContext();
    }

    static AxiamAuthenticationFilter axiamFilter() {
        return new AxiamAuthenticationFilter(new JwksVerifier(tokens.baseUrl(),
                JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience()), GuardTokens.TENANT);
    }

    @Configuration
    @EnableWebSecurity
    static class DefaultChain {
        @Bean
        AxiamAuthenticationFilter filter() {
            return axiamFilter();
        }

        @Bean
        SecurityFilterChain securityFilterChain(HttpSecurity http, AxiamAuthenticationFilter filter) throws Exception {
            return new AxiamAutoConfiguration().axiamSecurityFilterChain(http, filter);
        }
    }

    /** An application that lets Spring Security save the context on its own. */
    @Configuration
    @EnableWebSecurity
    static class ImplicitSaveChain {
        @Bean
        SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
            http.securityContext(c -> c.requireExplicitSave(false))
                    .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                    .addFilterBefore(axiamFilter(), org.springframework.security.web.authentication
                            .UsernamePasswordAuthenticationFilter.class);
            return http.build();
        }
    }

    private void start(Class<?> config) {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(config);
        context.refresh();
        chain = context.getBean("springSecurityFilterChain", Filter.class);
    }

    @Test
    void aBearerRequestDoesNotReplaceTheSessionsIdentity() throws Exception {
        start(DefaultChain.class);
        MockHttpSession session = session();

        assertEquals("user-1", nameSeen(request(session, tokens.sign(GuardTokens.claims()))));

        assertEquals("local-user", nameSeen(request(session, null)));
        assertEquals("local-user", stored(session));
    }

    @Test
    void anImplicitlySavingApplicationDoesNotStoreTheAxiamIdentity() throws Exception {
        start(ImplicitSaveChain.class);
        MockHttpSession session = session();
        MockHttpServletResponse response = new MockHttpServletResponse();

        // committing the response mid-chain makes the implicit repository save at once
        chain.doFilter(request(session, tokens.sign(GuardTokens.claims())), response,
                (req, res) -> ((jakarta.servlet.http.HttpServletResponse) res).flushBuffer());

        assertEquals("local-user", stored(session));
        assertEquals("local-user", nameSeen(request(session, null)));
    }

    @Test
    void parallelRequestsInOneSessionNeverSeeEachOthersIdentity() throws Exception {
        start(DefaultChain.class);
        MockHttpSession session = session();
        Map<String, Object> other = GuardTokens.claims();
        other.put("sub", "user-2");
        MockHttpServletRequest first = request(session, tokens.sign(GuardTokens.claims()));
        String second = tokens.sign(other);
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<String> firstAfter = new AtomicReference<>();

        CompletableFuture<Void> running = CompletableFuture.runAsync(() -> {
            try {
                chain.doFilter(first, new MockHttpServletResponse(), (req, res) -> {
                    inside.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                    firstAfter.set(name(SecurityContextHolder.getContext()));
                });
            } catch (IOException | ServletException e) {
                throw new IllegalStateException(e);
            }
        });
        try {
            assertEquals(true, inside.await(20, TimeUnit.SECONDS));
            assertEquals("local-user", nameSeen(request(session, null)));
            assertEquals("user-2", nameSeen(request(session, second)));
        } finally {
            release.countDown();
        }
        running.get(20, TimeUnit.SECONDS);
        assertEquals("user-1", firstAfter.get());
    }

    @Test
    void anExpiredOrRevokedTokenLeavesNothingBehindInTheSession() throws Exception {
        start(DefaultChain.class);
        MockHttpSession session = session();
        Map<String, Object> claims = GuardTokens.claims();
        claims.put("exp", 1_000L);

        assertEquals("user-1", nameSeen(request(session, tokens.sign(GuardTokens.claims()))));
        MockHttpServletResponse response = new MockHttpServletResponse();
        chain.doFilter(request(session, tokens.sign(claims)), response, (req, res) -> {
            throw new AssertionError("an expired token must not reach the application");
        });
        assertEquals(401, response.getStatus());

        assertEquals("local-user", nameSeen(request(session, null)));
        assertEquals("local-user", stored(session));
    }

    @Test
    void anErrorDispatchOfABearerRequestKeepsThatRequestsIdentity() throws Exception {
        start(DefaultChain.class);
        MockHttpSession session = session();
        MockHttpServletRequest request = request(session, tokens.sign(GuardTokens.claims()));
        assertThrows(ServletException.class, () -> chain.doFilter(request, new MockHttpServletResponse(),
                (req, res) -> {
                    throw new ServletException("boom");
                }));

        request.setDispatcherType(DispatcherType.ERROR);
        request.setAttribute("jakarta.servlet.error.request_uri", "/things");

        assertEquals("user-1", nameSeen(request));
        assertEquals("local-user", nameSeen(request(session, null)));
    }

    @Test
    void anAsyncDispatchOfABearerRequestKeepsThatRequestsIdentity() throws Exception {
        start(DefaultChain.class);
        MockHttpSession session = session();
        MockHttpServletRequest request = request(session, tokens.sign(GuardTokens.claims()));
        assertEquals("user-1", nameSeen(request));

        request.setDispatcherType(DispatcherType.ASYNC);

        assertEquals("user-1", nameSeen(request));
        assertEquals("local-user", stored(session));
    }

    @Test
    void theFilterRestoresTheContextItFoundAlsoWhenTheChainThrows() throws Exception {
        SecurityContext before = new SecurityContextImpl(local());
        SecurityContextHolder.setContext(before);
        AxiamAuthenticationFilter filter = axiamFilter();
        FilterChain failing = (req, res) -> {
            assertEquals("user-1", name(SecurityContextHolder.getContext()));
            throw new ServletException("boom");
        };

        assertThrows(ServletException.class, () -> filter.doFilter(
                request(null, tokens.sign(GuardTokens.claims())), new MockHttpServletResponse(), failing));

        assertSame(before, SecurityContextHolder.getContext());
        assertEquals("local-user", name(before));
    }

    // --- logout -------------------------------------------------------------

    @Test
    void aCookieOnlyLogoutNeedsSpringsCsrfTokenAndABearerLogoutDoesNot() throws Exception {
        start(DefaultChain.class);
        String token = tokens.sign(GuardTokens.claims());

        MockHttpServletRequest crossSite = post("/logout", session());
        crossSite.setCookies(new jakarta.servlet.http.Cookie("axiam_access", token));
        MockHttpServletResponse refused = new MockHttpServletResponse();
        chain.doFilter(crossSite, refused, (req, res) -> { });
        assertEquals(403, refused.getStatus());

        MockHttpServletRequest bearer = post("/logout", null);
        bearer.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse admitted = new MockHttpServletResponse();
        chain.doFilter(bearer, admitted, (req, res) -> { });
        assertEquals(302, admitted.getStatus());
    }

    private static MockHttpServletRequest post(String path, MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setServletPath(path);
        if (session != null) {
            request.setSession(session);
        }
        return request;
    }

    private static UsernamePasswordAuthenticationToken local() {
        return UsernamePasswordAuthenticationToken.authenticated(
                "local-user", "n/a", AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    private static MockHttpSession session() {
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(local()));
        return session;
    }

    private static String stored(MockHttpSession session) {
        return name((SecurityContext) session.getAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY));
    }

    private static String name(SecurityContext context) {
        return context.getAuthentication() == null ? null : context.getAuthentication().getName();
    }

    private static MockHttpServletRequest request(MockHttpSession session, String bearer) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/things");
        request.setServletPath("/things");
        if (session != null) {
            request.setSession(session);
        }
        if (bearer != null) {
            request.addHeader("Authorization", "Bearer " + bearer);
        }
        return request;
    }

    private String nameSeen(MockHttpServletRequest request) throws Exception {
        AtomicReference<String> seen = new AtomicReference<>("not reached");
        chain.doFilter(request, new MockHttpServletResponse(),
                (req, res) -> seen.set(name(SecurityContextHolder.getContext())));
        return seen.get();
    }
}
