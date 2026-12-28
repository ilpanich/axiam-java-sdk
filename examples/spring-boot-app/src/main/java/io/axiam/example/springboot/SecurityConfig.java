package io.axiam.example.springboot;

import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.spring.AxiamAuthenticationFilter;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Explicit {@link SecurityFilterChain} wiring (RESEARCH.md Pattern 8, D-15's
 * "explicit example + zero-config convenience" pairing — this class takes
 * precedence over {@code AxiamAutoConfiguration}'s
 * {@code @ConditionalOnMissingBean} defaults precisely because it defines
 * its own {@link AxiamAuthenticationFilter} and {@link SecurityFilterChain}
 * beans).
 *
 * <p>Constructs ONE {@link JwksVerifier} against the configured AXIAM
 * {@code axiam.base-url}, builds an {@link AxiamAuthenticationFilter} bound
 * to {@code axiam.tenant-id} (the tenant's UUID), keeps Spring Security's CSRF protection for
 * every request that carries no Bearer token (this example authenticates its callers that way;
 * a state-changing request with only a cookie needs Spring's CSRF token),
 * permits {@code /public/**}, requires
 * authentication for everything else, and inserts the AXIAM filter
 * immediately before {@link UsernamePasswordAuthenticationFilter} in the
 * chain.
 */
@Configuration
public class SecurityConfig {

    @Bean
    public JwksVerifier jwksVerifier(
            @Value("${axiam.base-url}") String axiamBaseUrl,
            @Value("${axiam.expected-audience}") String axiamAudience) {
        // CONTRACT.md §10.1: a guard names the audience it answers to, or it does not start.
        return new JwksVerifier(axiamBaseUrl,
                JwksVerifier.LocalVerificationPolicy.defaults().withExpectedAudiences(axiamAudience));
    }

    @Bean
    public AxiamAuthenticationFilter axiamAuthenticationFilter(
            JwksVerifier jwksVerifier, @Value("${axiam.tenant-id}") String axiamTenantId) {
        return new AxiamAuthenticationFilter(jwksVerifier, axiamTenantId);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, AxiamAuthenticationFilter axiamAuthenticationFilter)
            throws Exception {
        http
                // Spring's CSRF protection stays on. Only a request carrying a Bearer
                // token is excused: another site cannot make a browser send that
                // header. A cookie it would send by itself.
                .csrf(csrf -> csrf.ignoringRequestMatchers(SecurityConfig::carriesBearerToken))
                .authorizeHttpRequests(auth -> auth
                        // "/error" so that a refusal keeps its own status.
                        .requestMatchers("/public/**", "/error").permitAll()
                        .anyRequest().authenticated())
                .addFilterBefore(axiamAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                // Without an explicit AuthenticationEntryPoint, Spring
                // Security falls back to Http403ForbiddenEntryPoint for an
                // unauthenticated request to a protected resource (no
                // formLogin/httpBasic is configured here) — a REST API
                // MUST distinguish "no/invalid credentials" (401) from
                // "authenticated but forbidden" (403), matching this
                // filter's own writeJsonError contract.
                .exceptionHandling(handling -> handling.authenticationEntryPoint(
                        new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        return http.build();
    }

    /** The same test {@link AxiamAuthenticationFilter} applies to the {@code Authorization} header. */
    private static boolean carriesBearerToken(HttpServletRequest request) {
        String authorization = request.getHeader("Authorization");
        return authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                && !authorization.substring(7).isBlank();
    }
}
