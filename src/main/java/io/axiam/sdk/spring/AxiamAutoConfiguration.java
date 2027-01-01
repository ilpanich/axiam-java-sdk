package io.axiam.sdk.spring;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.oidc.MemoryOidcStateStore;
import io.axiam.sdk.oidc.OidcStateStore;

import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

/**
 * Zero-config Spring Boot auto-registration for {@link AxiamAuthenticationFilter}
 * (D-15, RESEARCH.md Pattern 9). Registered via {@code
 * META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports}
 * (the Spring Boot 3.x mechanism; NOT the legacy {@code spring.factories}
 * path).
 *
 * <p>{@code @ConditionalOnClass(SecurityFilterChain.class)} keeps this
 * configuration inert unless Spring Security is actually on the classpath —
 * combined with the {@code provided}/{@code optional} Spring dependencies in
 * {@code pom.xml}, a non-Spring consumer's classpath is never affected.
 *
 * <p>Reads {@code axiam.base-url} and {@code axiam.tenant-id} from the
 * Spring {@code Environment} to build a default {@link AxiamAuthenticationFilter}
 * and, if the consuming application has not defined its OWN
 * {@link SecurityFilterChain} bean, a default one that requires
 * authentication for every request via that filter. Both beans are
 * {@code @ConditionalOnMissingBean} — a consumer who wires the filter
 * explicitly in their own {@code SecurityFilterChain} (the example app's
 * pattern, 20-09) takes precedence and this auto-configuration yields
 * entirely (D-15's "explicit example + zero-config convenience").
 */
@AutoConfiguration
@ConditionalOnClass(SecurityFilterChain.class)
public class AxiamAutoConfiguration {

    /** Creates a new auto-configuration instance (instantiated by Spring Boot, not user code). */
    public AxiamAutoConfiguration() {
    }

    /**
     * Builds the default {@link AxiamAuthenticationFilter} bean from {@code axiam.base-url}/
     * {@code axiam.tenant-id}, unless the consuming application already defines its own.
     *
     * <p>The CONTRACT.md &sect;10.1 settings are read from properties. <strong>Exactly one</strong>
     * of {@code axiam.expected-audience} (one value, a comma-separated value or a YAML list)
     * and {@code axiam.accept-any-tenant-audience=true} is required, or the context fails to
     * start (contract 1.75); no audience is ever assumed. {@code axiam.accept-permission-tokens}
     * (default {@code false}) admits permission tokens (RPTs), for a resource server that enforces
     * their permissions. {@code axiam.expected-issuer} is optional.
     * {@code axiam.clock-skew-seconds} defaults to
     * {@link JwksVerifier#DEFAULT_CLOCK_SKEW_SECONDS} and is bounded by
     * {@link JwksVerifier#MAX_CLOCK_SKEW_SECONDS}, so an out-of-range value fails context startup.
     *
     * @param baseUrl          the AXIAM server base URL ({@code axiam.base-url} property)
     * @param tenantId         the configured tenant identifier ({@code axiam.tenant-id} property)
     * @param expectedIssuer   the expected {@code iss} ({@code axiam.expected-issuer} property);
     *                         blank means the {@code iss} claim is not checked
     * @param environment      where the expected audiences ({@code axiam.expected-audience}) are bound from
     * @param acceptAnyTenantAudience the audience opt-out ({@code axiam.accept-any-tenant-audience})
     * @param acceptPermissionTokens  the RPT opt-in ({@code axiam.accept-permission-tokens})
     * @param clockSkewSeconds the &sect;10.1 rule 7 leeway in seconds
     *                         ({@code axiam.clock-skew-seconds} property)
     * @param customCaPath     path of a PEM CA bundle the JWKS fetch also trusts
     *                         ({@code axiam.custom-ca-path} property, CONTRACT.md &sect;6); blank means the
     *                         system trust store only
     * @return the default {@link AxiamAuthenticationFilter} bean
     */
    @Bean
    @ConditionalOnMissingBean(AxiamAuthenticationFilter.class)
    public AxiamAuthenticationFilter axiamAuthenticationFilter(
            @Value("${axiam.base-url}") String baseUrl,
            @Value("${axiam.tenant-id}") String tenantId,
            @Value("${axiam.expected-issuer:}") String expectedIssuer,
            Environment environment,
            @Value("${axiam.accept-any-tenant-audience:false}") boolean acceptAnyTenantAudience,
            @Value("${axiam.accept-permission-tokens:false}") boolean acceptPermissionTokens,
            @Value("${axiam.clock-skew-seconds:60}") long clockSkewSeconds,
            @Value("${axiam.custom-ca-path:}") String customCaPath) {
        JwksVerifier.LocalVerificationPolicy policy = new JwksVerifier.LocalVerificationPolicy(
                expectedIssuer.isBlank() ? null : expectedIssuer,
                // Binder, not @Value: a YAML list arrives as indexed keys, which @Value does not see.
                Binder.get(environment).bind("axiam.expected-audience", Bindable.listOf(String.class))
                        .map(values -> values.stream().map(String::trim).toList())
                        .orElse(List.of()),
                clockSkewSeconds,
                acceptAnyTenantAudience,
                acceptPermissionTokens);
        byte[] customCaPem = readCustomCa(customCaPath);
        if (tenantId.isBlank()) {
            org.slf4j.LoggerFactory.getLogger(AxiamAutoConfiguration.class)
                    .warn("axiam_sdk: axiam.tenant-id is blank; no token will be accepted");
        }
        return new AxiamAuthenticationFilter(
                new JwksVerifier(baseUrl, policy, null, customCaPem, null, null), tenantId);
    }

    /** Reads the PEM CA bundle named by {@code axiam.custom-ca-path}; blank means none. The path, never the body, is named in an error. */
    private static byte @Nullable [] readCustomCa(String customCaPath) {
        if (customCaPath.isBlank()) {
            return null;
        }
        try {
            return Files.readAllBytes(Path.of(customCaPath));
        } catch (IOException | RuntimeException e) {
            throw new IllegalStateException("axiam.custom-ca-path is not a readable file: " + customCaPath, e);
        }
    }

    /**
     * Builds a default {@link SecurityFilterChain} requiring authentication for every
     * request via {@code filter}, unless the consuming application already defines its own.
     *
     * <p>Spring Security's CSRF protection stays on for every request that presents no AXIAM
     * credential (no {@code Authorization: Bearer} header and no {@code axiam_access} cookie),
     * and for a {@code POST /logout} with only the cookie.
     * @param http   the {@code HttpSecurity} builder to configure
     * @param filter the {@link AxiamAuthenticationFilter} bean to register
     * @return the default {@link SecurityFilterChain}
     * @throws Exception if {@code http.build()} fails
     */
    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain axiamSecurityFilterChain(HttpSecurity http, AxiamAuthenticationFilter filter)
            throws Exception {
        http
                // CONTRACT.md §3a: a request carrying an AXIAM credential is this
                // filter's to protect — a Bearer header cannot be set cross-site,
                // and an axiam_access cookie is held to the X-CSRF-Token /
                // axiam_csrf double-submit check — so Spring's CSRF token is not
                // asked of it. POST /logout is the exception for the cookie: LogoutFilter
                // answers it before this filter runs. Every other request (the application's own session,
                // for one) keeps Spring Security's CSRF protection.
                .csrf(csrf -> csrf.ignoringRequestMatchers(AxiamAuthenticationFilter::exemptFromSpringCsrf))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * Declarative-authorization (&sect;11) enforcement wiring, active only when
     * Spring MVC is on the classpath ({@code @ConditionalOnClass(HandlerInterceptor.class)}),
     * kept in a nested configuration so a non-MVC consumer never loads the
     * {@code spring-webmvc} types this section references.
     *
     * <p>Registers {@link AxiamAuthorizationInterceptor} through a
     * {@link WebMvcConfigurer}, backed by an {@link AxiamClient} built from the
     * same {@code axiam.base-url}/{@code axiam.tenant-id} properties as the
     * authentication filter. Both beans are {@code @ConditionalOnMissingBean},
     * so a consumer who defines their own {@link AxiamClient} or their own
     * {@code axiamAuthorizationWebMvcConfigurer} takes precedence.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HandlerInterceptor.class)
    public static class AxiamAuthorizationMvcConfiguration {

        /** Creates the nested MVC configuration (instantiated by Spring, not user code). */
        public AxiamAuthorizationMvcConfiguration() {
        }

        // a field, not a parameter: the bean method keeps its public signature
        @Autowired
        @Qualifier("axiamOidcClient")
        private @Nullable ObjectProvider<AxiamClient> oidcClient;

        /**
         * Builds a default {@link AxiamClient} for the &sect;11 interceptor from
         * {@code axiam.base-url}/{@code axiam.tenant-id}, unless the consuming
         * application already defines its own {@link AxiamClient} bean.
         *
         * @param baseUrl  the AXIAM server base URL ({@code axiam.base-url} property)
         * @param tenantId the configured tenant identifier ({@code axiam.tenant-id} property)
         * @param customCaPath optional PEM CA bundle path ({@code axiam.custom-ca-path} property), or blank
         * @return the default {@link AxiamClient} bean
         */
        @Bean
        @ConditionalOnMissingBean(AxiamClient.class)
        public AxiamClient axiamClient(
                @Value("${axiam.base-url}") String baseUrl, @Value("${axiam.tenant-id}") String tenantId,
                @Value("${axiam.custom-ca-path:}") String customCaPath) {
            AxiamClient.Builder builder = AxiamClient.builder(baseUrl, tenantId);
            byte[] customCaPem = readCustomCa(customCaPath);
            if (customCaPem != null) {
                builder.customCa(customCaPem);
            }
            return builder.build();
        }

        /**
         * Registers {@link AxiamAuthorizationInterceptor} via a
         * {@link WebMvcConfigurer}, unless the consuming application already
         * defines a bean named {@code axiamAuthorizationWebMvcConfigurer}.
         *
         * <p>The interceptor uses the bean named {@code axiamClient} (this
         * configuration's own, or the consumer's of that name). With
         * {@code axiam.oidc.enabled=true} a second {@link AxiamClient},
         * {@code axiamOidcClient}, exists as well, so injection by type alone
         * would be ambiguous. Without an {@code axiamClient} bean the
         * consumer's single {@link AxiamClient}, whatever its name, is used;
         * {@code axiamOidcClient} is used only when there is no other.
         *
         * @param axiamClient the bean named {@code axiamClient}, if any
         * @param anyClient   every {@link AxiamClient} bean, for a consumer-defined one under another name
         * @return a {@link WebMvcConfigurer} that adds the &sect;11 interceptor
         */
        @Bean
        @ConditionalOnMissingBean(name = "axiamAuthorizationWebMvcConfigurer")
        public WebMvcConfigurer axiamAuthorizationWebMvcConfigurer(
                @Qualifier("axiamClient") ObjectProvider<AxiamClient> axiamClient,
                ObjectProvider<AxiamClient> anyClient) {
            return authorizationWebMvcConfigurer(axiamClient.getIfAvailable(() -> {
                AxiamClient oidc = oidcClient == null ? null : oidcClient.getIfAvailable();
                List<AxiamClient> others = anyClient.stream().filter(client -> client != oidc).toList();
                // Several (or none but the OIDC one): by type, which honours @Primary and names
                // the candidates when it cannot choose.
                return others.size() == 1 ? others.get(0) : anyClient.getObject();
            }));
        }

        /** The &sect;11 interceptor registration over {@code client}. */
        static WebMvcConfigurer authorizationWebMvcConfigurer(AxiamClient client) {
            AxiamAuthorizationInterceptor interceptor = new AxiamAuthorizationInterceptor(client);
            return new WebMvcConfigurer() {
                @Override
                public void addInterceptors(InterceptorRegistry registry) {
                    registry.addInterceptor(interceptor);
                }
            };
        }
    }

    /**
     * CONTRACT.md &sect;12 "Login with AXIAM" wiring — active only when
     * {@code spring-webmvc}'s {@link RouterFunction} is on the classpath
     * <strong>and</strong> the consuming application opts in via
     * {@code axiam.oidc.enabled=true} (plan T5 item 2: "auto-configured only
     * when the consumer opts in via properties" — unlike
     * {@link AxiamAuthorizationMvcConfiguration}, this section is never
     * active by the mere presence of a dependency, since an OIDC login route
     * is a much larger behavioral surface to add silently).
     *
     * <p>Reads {@code axiam.oidc.client-id} (required), {@code axiam.oidc.client-secret}
     * (optional — confidential clients only), {@code axiam.oidc.redirect-uri}
     * (required), {@code axiam.oidc.login-path}/{@code axiam.oidc.callback-path}
     * (default {@code /oidc/login}/{@code /oidc/callback}), {@code axiam.oidc.scope},
     * {@code axiam.oidc.success-redirect} and {@code axiam.oidc.tenant-id} (the tenant UUID, needed
     * when {@code axiam.tenant-id} is a slug). Builds its own {@link AxiamClient}
     * bean (named {@code axiamOidcClient}, distinct from
     * {@link AxiamAuthorizationMvcConfiguration}'s {@code axiamClient} — the
     * two auto-configurations are independent and, if both are enabled without
     * an application-supplied shared bean, construct separate client
     * instances) unless the application already supplies one under that name.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(RouterFunction.class)
    @ConditionalOnProperty(prefix = "axiam.oidc", name = "enabled", havingValue = "true")
    public static class AxiamOidcMvcConfiguration {

        /** Creates the nested OIDC configuration (instantiated by Spring, not user code). */
        public AxiamOidcMvcConfiguration() {
        }

        // the tenant UUID of the code exchange, blank for the client's own (§12.8 rule 5); a
        // field, so that the routes bean method keeps its public signature
        @Value("${axiam.oidc.tenant-id:}")
        private String exchangeTenantId = "";

        // §12.3 rule 6: the discovery document is held to it
        @Value("${axiam.expected-issuer:}")
        private String oidcExpectedIssuer = "";

        /**
         * Builds the OIDC-configured {@link AxiamClient} bean, unless the
         * consuming application already defines one named {@code axiamOidcClient}.
         *
         * @param baseUrl      the AXIAM server base URL ({@code axiam.base-url} property)
         * @param tenantId     the configured tenant identifier ({@code axiam.tenant-id} property)
         * @param clientId     the relying party's OAuth2 {@code client_id} ({@code axiam.oidc.client-id} property)
         * @param clientSecret the confidential client's {@code client_secret} ({@code axiam.oidc.client-secret} property), or blank for a public client
         * @param customCaPath optional PEM CA bundle path ({@code axiam.custom-ca-path} property), or blank
         * @return the OIDC-configured {@link AxiamClient} bean
         */
        @Bean
        @ConditionalOnMissingBean(name = "axiamOidcClient")
        public AxiamClient axiamOidcClient(
                @Value("${axiam.base-url}") String baseUrl,
                @Value("${axiam.tenant-id}") String tenantId,
                @Value("${axiam.oidc.client-id}") String clientId,
                @Value("${axiam.oidc.client-secret:}") String clientSecret,
                @Value("${axiam.custom-ca-path:}") String customCaPath) {
            AxiamClient.Builder builder = AxiamClient.builder(baseUrl, tenantId).oidcClientId(clientId);
            if (!oidcExpectedIssuer.isBlank()) {
                builder.oidcExpectedIssuer(oidcExpectedIssuer);
            }
            byte[] customCaPem = readCustomCa(customCaPath);
            if (customCaPem != null) {
                builder.customCa(customCaPem);
            }
            if (!clientSecret.isBlank()) {
                builder.oidcClientSecret(clientSecret);
            }
            return builder.build();
        }

        /**
         * Builds the default in-memory {@link OidcStateStore} bean, unless the
         * consuming application already defines its own (e.g. a Redis-backed
         * implementation for a multi-instance deployment).
         *
         * @return the default {@link MemoryOidcStateStore} bean
         */
        @Bean
        @ConditionalOnMissingBean(OidcStateStore.class)
        public OidcStateStore axiamOidcStateStore() {
            return new MemoryOidcStateStore();
        }

        /**
         * Registers the {@link AxiamOidcLoginRoutes#routes} login-redirect +
         * callback pair, unless the consuming application already defines a
         * bean named {@code axiamOidcLoginRoutes}.
         *
         * @param client          the {@code axiamOidcClient} bean
         * @param store           the configured {@link OidcStateStore} bean
         * @param loginPath       the login route path ({@code axiam.oidc.login-path} property, default {@code /oidc/login})
         * @param callbackPath    the callback route path ({@code axiam.oidc.callback-path} property, default {@code /oidc/callback})
         * @param redirectUri     the relying party's registered redirect URI ({@code axiam.oidc.redirect-uri} property)
         * @param scope           requested scope, space-separated ({@code axiam.oidc.scope} property), or blank for the default
         * @param successRedirect where to send the browser after a successful login ({@code axiam.oidc.success-redirect} property), or blank to fall back to the captured {@code returnTo}/a JSON summary
         * @return the login-redirect + callback {@link RouterFunction}
         */
        @Bean
        @ConditionalOnMissingBean(name = "axiamOidcLoginRoutes")
        public RouterFunction<ServerResponse> axiamOidcLoginRoutes(
                @Qualifier("axiamOidcClient") AxiamClient client,
                OidcStateStore store,
                @Value("${axiam.oidc.login-path:/oidc/login}") String loginPath,
                @Value("${axiam.oidc.callback-path:/oidc/callback}") String callbackPath,
                @Value("${axiam.oidc.redirect-uri}") String redirectUri,
                @Value("${axiam.oidc.scope:}") String scope,
                @Value("${axiam.oidc.success-redirect:}") String successRedirect) {
            AxiamOidcLoginRoutes.Options options = new AxiamOidcLoginRoutes.Options(
                    loginPath, callbackPath, redirectUri,
                    scope.isBlank() ? null : scope,
                    successRedirect.isBlank() ? null : successRedirect,
                    null);
            if (!exchangeTenantId.isBlank()) {
                options = options.withTenantId(UUID.fromString(exchangeTenantId.trim()));
            }
            return AxiamOidcLoginRoutes.routes(client, store, options);
        }
    }
}
