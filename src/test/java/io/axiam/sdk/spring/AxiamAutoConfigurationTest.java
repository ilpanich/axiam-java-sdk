package io.axiam.sdk.spring;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.oidc.MemoryOidcStateStore;
import io.axiam.sdk.oidc.OidcStateStore;

import org.junit.jupiter.api.Test;

import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Coverage for {@link AxiamAutoConfiguration}'s bean factory methods without
 * bootstrapping a full Spring {@code ApplicationContext}: the no-arg
 * constructor (invoked by Spring Boot), the default
 * {@link AxiamAuthenticationFilter} bean built from the {@code axiam.base-url}
 * / {@code axiam.tenant-id} properties, and the nested
 * {@link AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration} that wires
 * the &sect;11 {@link AxiamAuthorizationInterceptor} through a
 * {@link WebMvcConfigurer}. The {@code JwksVerifier}/{@code AxiamClient} these
 * construct do no network I/O at construction time, so this is fully offline.
 */
class AxiamAutoConfigurationTest {

    @Test
    void buildsDefaultAuthenticationFilterFromProperties() {
        AxiamAutoConfiguration config = new AxiamAutoConfiguration();

        AxiamAuthenticationFilter filter =
                config.axiamAuthenticationFilter("http://localhost:8080", "tenant-a", "", new org.springframework.core.env.StandardEnvironment(), true, false, 60L, "");

        assertNotNull(filter, "the auto-configuration must produce a default authentication filter bean");
    }

    @Test
    void buildsAuthenticationFilterWithConfiguredIssuerAudienceAndSkew() {
        AxiamAutoConfiguration config = new AxiamAutoConfiguration();

        AxiamAuthenticationFilter filter = config.axiamAuthenticationFilter(
                "http://localhost:8080", "tenant-a", "https://axiam.example",
                new org.springframework.mock.env.MockEnvironment().withProperty("axiam.expected-audience", "axiam:user"),
                false, false, 30L, "");

        assertNotNull(filter, "the §10.1 rule 5-7 properties must be accepted by the auto-configuration");
    }

    @Test
    void rejectsAnUnboundedConfiguredClockSkew() {
        AxiamAutoConfiguration config = new AxiamAutoConfiguration();

        // CONTRACT.md §10.1 rule 7: the leeway MUST NOT be operator-settable
        // to an unbounded value — an out-of-range property fails context
        // startup rather than silently widening acceptance.
        assertThrows(
                IllegalArgumentException.class,
                () -> config.axiamAuthenticationFilter("http://localhost:8080", "tenant-a", "", new org.springframework.core.env.StandardEnvironment(), true, false, 86_400L, ""));
    }

    @Test
    void buildsDefaultAxiamClientForTheInterceptor() {
        AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration mvcConfig =
                new AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration();

        try (AxiamClient client = mvcConfig.axiamClient("http://localhost:8080", "tenant-a", "")) {
            assertNotNull(client, "the auto-configuration must produce a default AxiamClient bean");
        }
    }

    @Test
    void registersTheAuthorizationInterceptorViaWebMvcConfigurer() {
        AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration mvcConfig =
                new AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration();

        try (AxiamClient client = mvcConfig.axiamClient("http://localhost:8080", "tenant-a", "")) {
            WebMvcConfigurer configurer =
                    AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration.authorizationWebMvcConfigurer(client);
            assertNotNull(configurer, "the auto-configuration must produce a WebMvcConfigurer bean");
            // Exercise the registration callback — must not throw.
            configurer.addInterceptors(new InterceptorRegistry());
        }
    }

    /** Both clients the OIDC wiring can register: injection by type alone would be ambiguous (Sonar S9352). */
    @Configuration(proxyBeanMethods = false)
    static class TwoClients {
        @Bean
        AxiamClient axiamClient() {
            return AxiamClient.builder("http://localhost:8080", "tenant-a").build();
        }

        @Bean
        AxiamClient axiamOidcClient() {
            return AxiamClient.builder("http://localhost:8080", "tenant-a").build();
        }
    }

    /** A consumer's own client under a name of its choosing. */
    @Configuration(proxyBeanMethods = false)
    static class CustomNamedClient {
        @Bean
        AxiamClient myAxiamClient() {
            return AxiamClient.builder("http://localhost:8080", "tenant-a").build();
        }
    }

    @Test
    void interceptorConfigurerStartsWithBothTheDefaultAndTheOidcClient() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext(
                TwoClients.class, AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration.class)) {
            assertNotNull(ctx.getBean("axiamAuthorizationWebMvcConfigurer", WebMvcConfigurer.class));
        }
    }

    @Test
    void interceptorConfigurerUsesAConsumerClientOfAnyName() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext(
                CustomNamedClient.class, AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration.class)) {
            assertNotNull(ctx.getBean("axiamAuthorizationWebMvcConfigurer", WebMvcConfigurer.class));
        }
    }

    @Test
    void buildsDefaultOidcClientFromProperties() {
        AxiamAutoConfiguration.AxiamOidcMvcConfiguration oidcConfig =
                new AxiamAutoConfiguration.AxiamOidcMvcConfiguration();

        try (AxiamClient client = oidcConfig.axiamOidcClient("http://localhost:8080", "tenant-a", "my-app", "", "")) {
            assertNotNull(client, "the auto-configuration must produce a default OIDC-configured AxiamClient bean");
        }
    }

    @Test
    void buildsOidcClientWithAConfidentialClientSecret() {
        AxiamAutoConfiguration.AxiamOidcMvcConfiguration oidcConfig =
                new AxiamAutoConfiguration.AxiamOidcMvcConfiguration();

        try (AxiamClient client = oidcConfig.axiamOidcClient("http://localhost:8080", "tenant-a", "my-app", "shh", "")) {
            assertNotNull(client);
        }
    }

    @Test
    void buildsDefaultInMemoryOidcStateStore() {
        AxiamAutoConfiguration.AxiamOidcMvcConfiguration oidcConfig =
                new AxiamAutoConfiguration.AxiamOidcMvcConfiguration();

        OidcStateStore store = oidcConfig.axiamOidcStateStore();

        assertNotNull(store);
        assertTrue(store instanceof MemoryOidcStateStore);
    }

    @Test
    void registersTheOidcLoginRoutes() {
        AxiamAutoConfiguration.AxiamOidcMvcConfiguration oidcConfig =
                new AxiamAutoConfiguration.AxiamOidcMvcConfiguration();

        try (AxiamClient client = oidcConfig.axiamOidcClient("http://localhost:8080", "tenant-a", "my-app", "", "")) {
            RouterFunction<ServerResponse> routes = oidcConfig.axiamOidcLoginRoutes(
                    client, oidcConfig.axiamOidcStateStore(), "/oidc/login", "/oidc/callback",
                    "http://localhost:8080/oidc/callback", "", "", "");

            assertNotNull(routes, "the auto-configuration must produce the login-redirect + callback RouterFunction");
        }
    }

    @Test
    void anUnreadableCustomCaPathFailsStartupNamingThePath() {
        AxiamAutoConfiguration config = new AxiamAutoConfiguration();

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> config.axiamAuthenticationFilter(
                "http://localhost:8080", "tenant-a", "", new org.springframework.core.env.StandardEnvironment(), true, false, 60L, "/nonexistent/axiam-ca.pem"));

        assertTrue(e.getMessage().contains("/nonexistent/axiam-ca.pem"));
    }

    @Test
    void aCustomCaPathIsAcceptedForTheFilterAndBothClients(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path ca = dir.resolve("ca.pem");
        java.nio.file.Files.write(ca, io.axiam.sdk.testutil.TestCerts.selfSignedCertPem(dir, "axiam-spring-ca"));
        AxiamAutoConfiguration config = new AxiamAutoConfiguration();

        assertNotNull(config.axiamAuthenticationFilter(
                "https://localhost:8443", "tenant-a", "", new org.springframework.core.env.StandardEnvironment(), true, false, 60L, ca.toString()));
        try (AxiamClient c = new AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration()
                .axiamClient("https://localhost:8443", "tenant-a", ca.toString())) {
            assertNotNull(c);
        }
        try (AxiamClient c = new AxiamAutoConfiguration.AxiamOidcMvcConfiguration()
                .axiamOidcClient("https://localhost:8443", "tenant-a", "my-app", "", ca.toString())) {
            assertNotNull(c);
        }
    }

    /** A YAML list arrives as indexed keys; a comma-separated value and the environment variable bind too. */
    @Test
    void everyWayOfWritingSeveralAudiencesIsRead() throws Exception {
        for (java.util.Map<String, Object> source : java.util.List.<java.util.Map<String, Object>>of(
                java.util.Map.of("axiam.expected-audience[0]", "axiam:user",
                        "axiam.expected-audience[1]", "axiam:m2m"),
                java.util.Map.of("axiam.expected-audience", "axiam:user, axiam:m2m"),
                java.util.Map.of("AXIAM_EXPECTED_AUDIENCE", "axiam:user,axiam:m2m"))) {
            org.springframework.core.env.StandardEnvironment environment =
                    new org.springframework.core.env.StandardEnvironment();
            environment.getPropertySources().addFirst(source.containsKey("AXIAM_EXPECTED_AUDIENCE")
                    ? new org.springframework.core.env.SystemEnvironmentPropertySource("test-env", source)
                    : new org.springframework.core.env.MapPropertySource("test", source));
            try (io.axiam.sdk.testing.GuardTokens tokens = new io.axiam.sdk.testing.GuardTokens()) {
                AxiamAuthenticationFilter filter = new AxiamAutoConfiguration().axiamAuthenticationFilter(
                        tokens.baseUrl(), "tenant-a", "", environment, false, false, 60L, "");
                for (String audience : new String[] {"axiam:user", "axiam:m2m", "other"}) {
                    java.util.Map<String, Object> claims = io.axiam.sdk.testing.GuardTokens.claims();
                    claims.put("aud", audience);
                    var request = new org.springframework.mock.web.MockHttpServletRequest("GET", "/x");
                    request.addHeader("Authorization", "Bearer " + tokens.sign(claims, "at+jwt"));
                    var response = new org.springframework.mock.web.MockHttpServletResponse();
                    filter.doFilter(request, response, new org.springframework.mock.web.MockFilterChain());
                    org.junit.jupiter.api.Assertions.assertEquals(audience.equals("other") ? 401 : 200,
                            response.getStatus(), source + " " + audience);
                    org.springframework.security.core.context.SecurityContextHolder.clearContext();
                }
            }
        }
    }

    /** OIDC login plus an application client under its own name: the application's client is used. */
    @Test
    void oidcLoginBesideAnApplicationNamedClientStarts() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("t", java.util.Map.of(
                            "axiam.base-url", "http://localhost:8080",
                            "axiam.tenant-id", "tenant-a",
                            "axiam.accept-any-tenant-audience", "true",
                            "axiam.oidc.enabled", "true",
                            "axiam.oidc.client-id", "rp",
                            "axiam.oidc.redirect-uri", "https://app.example/cb")));
            context.register(NamedClientApp.class);
            context.register(AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration.class,
                    AxiamAutoConfiguration.AxiamOidcMvcConfiguration.class);
            context.refresh();
            assertNotNull(context.getBean("axiamAuthorizationWebMvcConfigurer"));
        }
    }

    @Configuration
    static class NamedClientApp {
        @Bean
        AxiamClient myAxiamClient() {
            return AxiamClient.builder("http://localhost:8080", "tenant-a").build();
        }
    }
}
