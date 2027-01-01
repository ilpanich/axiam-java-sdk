package io.axiam.sdk.spring;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.nimbusds.jwt.JWTClaimsSet;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.AuthzError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.mcp.Mcp;
import io.axiam.sdk.oidc.RptPermission;
import io.axiam.sdk.mcp.McpGuardChallenges;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Spring Security {@code OncePerRequestFilter} that locally verifies the
 * bearer/cookie token, enforces the MUST-carry-forward cross-tenant claim
 * check, and populates {@code SecurityContextHolder} (D-14, CONTRACT.md
 * &sect;10 "Spring Boot" row).
 *
 * <p><strong>Sequence</strong> (RESEARCH.md Pattern 8, mirrors
 * {@code sdks/go/middleware/nethttp.go}'s extract &rarr; verify &rarr;
 * inject-identity &rarr; 401/403 JSON):
 * {@link #extractToken(HttpServletRequest)} reads the {@code Authorization:
 * Bearer} header first, then the {@code axiam_access} cookie. When no
 * credentials are presented, the request is passed through unauthenticated
 * — Spring Security's own {@code authorizeHttpRequests} rules 401/403 it.
 * When a token IS presented, it is verified LOCALLY, so this filter MUST
 * apply the complete CONTRACT.md &sect;10.1 minimum local-verification set —
 * and it does so through the single
 * {@link JwksVerifier#verifyAccessToken(String, String)} entry point:
 * algorithm-pinned signature before any key lookup, a <strong>required</strong>
 * {@code exp} (an absent {@code exp} is a permanent credential and is
 * rejected), {@code nbf} when present, a <strong>required</strong>
 * {@code tenant_id} asserted against {@code configuredTenantId} (T-20-07 —
 * the JWKS is organization-wide, so signature validity alone never implies
 * tenant authorization), and {@code iss}/{@code aud} when the verifier's
 * {@link JwksVerifier.LocalVerificationPolicy} configures them, all under a
 * bounded, named clock skew — plus CONTRACT.md &sect;10.1 rule 9 (contract 1.51),
 * the sender constraint: evidence is this connection's own verified client
 * certificate ({@link #peerCertificateThumbprint}), never a header, so a
 * certificate-bound token lifted off a device is refused unless replayed over
 * that device's own connection. The signature-only primitive
 * ({@link JwksVerifier#verifySignatureOnlyUnchecked(String)}) is deliberately
 * never called here: a guard that checks the signature and stops is not a
 * weaker guard, it is not a guard. On success, an {@code Authentication} is
 * built from the verified subject, with roles from the {@code roles} claim and scopes
 * (under {@code SCOPE_}) from the {@code scope} claim, and set on
 * a {@code SecurityContext} of this request's own.
 *
 * <p><strong>That identity belongs to the request, never to the session.</strong> The filter
 * neither changes the context it finds (which may be the HTTP session's) nor saves one, and
 * restores what it found after the chain. Async and error dispatches of the same request verify
 * the token again. Send the token on every request.
 *
 * <p>{@link AuthError} maps to HTTP 401, {@link AuthzError} maps to HTTP
 * 403, both via a standardized JSON error body ({@link #writeJsonError}) —
 * the wrapped filter chain is never invoked on failure.
 *
 * <p><strong>CSRF (cookie double-submit, CONTRACT.md &sect;3):</strong> when
 * the credential was sourced from the {@code axiam_access} COOKIE (not the
 * {@code Authorization} header) and the request method is state-changing
 * (anything other than GET/HEAD/OPTIONS), this filter additionally requires
 * the {@code X-CSRF-Token} request header to be present and equal (constant
 * time) to the {@code axiam_csrf} cookie value, rejecting with 403 on
 * mismatch/absence. Bearer-header requests are CSRF-immune by construction
 * — a cross-site attacker cannot set arbitrary request headers — but a
 * cookie automatically attached by the browser is not, and in any
 * same-site deployment where {@code axiam_access} reaches this app, the
 * non-{@code httpOnly} {@code axiam_csrf} cookie does too. This mirrors,
 * locally, the same double-submit check the AXIAM server performs on its
 * own endpoints (&sect;3) — {@code AxiamAutoConfiguration} therefore exempts
 * requests carrying a Bearer header or an {@code axiam_access} cookie, and only
 * those, from Spring Security's own CSRF filter; on {@code POST /logout}, which
 * this filter never sees, only a Bearer header is exempt.
 *
 * <p><strong>MCP resource-server challenge (CONTRACT.md &sect;28, opt-in):</strong>
 * pass {@code resourceMetadataUrl} to {@link #AxiamAuthenticationFilter(JwksVerifier, String, String)}
 * and this filter's <em>own</em> 401 &mdash; a credential was presented and
 * rejected &mdash; gains a {@code WWW-Authenticate: Bearer …} header (&sect;28.4)
 * naming the RFC 9728 protected-resource metadata document, and that document's
 * own path, derived from that same URL, is exempted from authentication
 * entirely (&sect;28.3 rule 2), so it answers unauthenticated even though this
 * filter runs globally. The <em>other</em> §28.4 vector &mdash; no credential
 * presented at all &mdash; is not this filter's response to make: on that path
 * this filter passes the request through unauthenticated exactly as it always
 * has, deferring to whatever {@code AuthenticationEntryPoint} the application's
 * {@code SecurityFilterChain} configures; pair {@link AxiamMcpAuthenticationEntryPoint}
 * with the same {@code jwksVerifier}/{@code resourceMetadataUrl} there for that
 * vector. {@code jwksVerifier}'s own {@link JwksVerifier.LocalVerificationPolicy#expectedAudience()}
 * is reused as the &sect;28.5 rule 2 expected audience &mdash; &sect;28 adds no
 * second audience option &mdash; and MUST already be set when
 * {@code resourceMetadataUrl} is: the two-argument constructor's implicit
 * {@code null} leaves &sect;28 off, but passing a URL with no audience
 * configured on {@code jwksVerifier} fails at construction
 * ({@link io.axiam.sdk.errors.ValidationError}), naming both. With
 * {@code resourceMetadataUrl} unset, this filter's behaviour is byte-for-byte
 * what it was before &sect;28 existed.
 */
public final class AxiamAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger LOG = LoggerFactory.getLogger(AxiamAuthenticationFilter.class);
    private static final String ACCESS_COOKIE_NAME = "axiam_access";
    private static final String CSRF_COOKIE_NAME = "axiam_csrf";
    private static final String CSRF_HEADER_NAME = "X-CSRF-Token";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final RequestMatcher LOGOUT =
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/logout");

    private final JwksVerifier jwksVerifier;
    private final String configuredTenantId;
    private final @Nullable McpGuardChallenges mcpChallenges;

    /**
     * Creates a filter that verifies tokens via {@code jwksVerifier} and enforces the
     * cross-tenant claim check against {@code configuredTenantId}.
     *
     * <p>Equivalent to {@link #AxiamAuthenticationFilter(JwksVerifier, String, String)}
     * with a {@code null} {@code resourceMetadataUrl} — CONTRACT.md &sect;28 stays off.
     *
     * @param jwksVerifier       verifies a token's signature and returns its claims
     * @param configuredTenantId the tenant this resource server accepts tokens for
     *                           (CONTRACT.md &sect;10 "Spring Boot" row)
     */
    public AxiamAuthenticationFilter(JwksVerifier jwksVerifier, String configuredTenantId) {
        this(jwksVerifier, configuredTenantId, null);
    }

    /**
     * Creates a filter that verifies tokens via {@code jwksVerifier}, enforces the
     * cross-tenant claim check against {@code configuredTenantId}, and — when
     * {@code resourceMetadataUrl} is given — emits the CONTRACT.md &sect;28
     * {@code WWW-Authenticate} challenge on every 401 and exempts the RFC 9728
     * protected-resource metadata document's own path from authentication.
     *
     * @param jwksVerifier         verifies a token's signature and returns its claims
     * @param configuredTenantId   the tenant this resource server accepts tokens for
     *                             (CONTRACT.md &sect;10 "Spring Boot" row)
     * @param resourceMetadataUrl  the RFC 9728 protected-resource metadata document's
     *                             URL (&sect;28.5), as {@link io.axiam.sdk.mcp.Mcp#protectedResourceMetadata}
     *                             derived it, or {@code null} to leave &sect;28 off
     * @throws io.axiam.sdk.errors.ValidationError if {@code resourceMetadataUrl} is
     *         given and {@code jwksVerifier}'s {@link JwksVerifier.LocalVerificationPolicy#expectedAudience()}
     *         is not set (&sect;28.5 rule 2), or {@code resourceMetadataUrl} is outside
     *         &sect;28.4's syntax
     */
    public AxiamAuthenticationFilter(
            JwksVerifier jwksVerifier, String configuredTenantId, @Nullable String resourceMetadataUrl) {
        this.jwksVerifier = jwksVerifier;
        this.configuredTenantId = configuredTenantId;
        // §10.1 (contract 1.75): no audience decision is a start-up failure, not a per-request 401.
        jwksVerifier.policy().requireAudienceDecision("AxiamAuthenticationFilter");
        this.mcpChallenges = Mcp.mcpGuardChallenges(
                resourceMetadataUrl, jwksVerifier.policy().expectedAudience(), "AxiamAuthenticationFilter");
    }

    /**
     * {@code false}: an async dispatch is authenticated from the request's token again. Spring
     * Security would otherwise load the HTTP session's own identity for it.
     */
    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }

    /** {@code false}, for the same reason as {@link #shouldNotFilterAsyncDispatch()}. */
    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // §28.3 rule 2: the metadata document MUST answer without a
        // credential, and this filter is normally mounted globally — so the
        // exemption is here, explicit, and derived from the one path
        // resourceMetadataUrl names. A no-op (mcpChallenges is null) unless
        // §28 is configured.
        if (Mcp.isMetadataDocumentRequest(mcpChallenges, request.getMethod(), request.getRequestURI())) {
            chain.doFilter(request, response);
            return;
        }

        Credential credential = extractToken(request);
        if (credential == null) {
            // No credentials presented; let the request through unauthenticated
            // — Spring Security's own access-control rules 401/403 it, via
            // whatever AuthenticationEntryPoint the application configured.
            // This filter cannot emit the §28.4 "no credential" challenge
            // itself here: unlike the branches below, this one does not own
            // the eventual response — the request may yet reach a route that
            // permits anonymous access and answer 200, and attaching a
            // WWW-Authenticate header to that response would violate §28.3
            // rule 7 ("no other response is touched"). AxiamMcpAuthenticationEntryPoint
            // is the collaborator that owns that 401 instead, and emits the
            // same challenge from the same configuration.
            chain.doFilter(request, response);
            return;
        }

        if (credential.fromCookie() && !isSafeMethod(request) && !isCsrfValid(request)) {
            writeJsonError(response, HttpServletResponse.SC_FORBIDDEN, "csrf_validation_failed");
            return;
        }

        String token = credential.value();
        Authentication authentication;
        try {
            // CONTRACT.md §10.1: applies every rule of the minimum local-verification
            // set — algorithm-pinned signature before key lookup, REQUIRED exp, nbf when
            // present, REQUIRED tenant_id asserted against configuredTenantId, iss/aud
            // when the verifier's policy configures them, all under a bounded, named
            // clock skew — AND rule 9, the sender constraint (contract 1.51). This
            // filter's evidence is the connection's own verified client certificate
            // (§10.1 rule 9's "the thumbprint must come from the transport" — never a
            // caller-settable header, which would make the whole mechanism decorative):
            // the servlet container records it, when TLS client auth negotiated one, as
            // the standard jakarta.servlet.request.X509Certificate request attribute.
            // With no certificate on this connection, peerCertificateThumbprint() is
            // null, and verifySenderConstrained then refuses any cnf-bound token exactly
            // as the bare verifyAccessToken does — a device token lifted off a device and
            // replayed without its key opens nothing here. The previous inline
            // `exp != null && exp.before(now)` accepted a token carrying no exp at all —
            // a permanent credential (SEC-080).
            JWTClaimsSet claims = jwksVerifier.verifySenderConstrained(
                    token, configuredTenantId, peerCertificateThumbprint(request));

            authentication = authenticationFor(claims, jwksVerifier.permissions(claims));
        } catch (AuthzError e) {
            // §28.5 rule 5: this 403 is not a §11 no_grant scope denial — no header.
            LOG.debug("axiam_sdk.guard: request denied: {}", printable(e.getMessage()));
            writeJsonError(response, HttpServletResponse.SC_FORBIDDEN, "access denied");
            return;
        } catch (AuthError e) {
            // §28.4: a credential was presented and rejected. Expired, not yet
            // valid, wrong tenant, wrong audience, bad signature, an
            // unsatisfiable cnf, a revoked sid — all of them are
            // invalid_token, indistinguishably. Every distinction a 401 draws
            // for an unauthenticated stranger is an oracle.
            if (mcpChallenges != null) {
                response.setHeader("WWW-Authenticate", mcpChallenges.invalidToken());
            }
            // The reason is the operator's: the caller gets one text for every refused token.
            LOG.debug("axiam_sdk.guard: token refused: {}", printable(e.getMessage()));
            writeJsonError(response, HttpServletResponse.SC_UNAUTHORIZED, "invalid or expired token");
            return;
        } catch (RuntimeException e) {
            // Any other verification failure (malformed claims, etc.) is an
            // authentication failure — never let an unexpected exception
            // fall through to an authenticated SecurityContext.
            LOG.debug("axiam_sdk.guard: request refused: {}", e.getClass().getName());
            if (mcpChallenges != null) {
                response.setHeader("WWW-Authenticate", mcpChallenges.invalidToken());
            }
            writeJsonError(response, HttpServletResponse.SC_UNAUTHORIZED, "invalid or expired token");
            return;
        }

        // Outside the try: what the application throws further down is not the guard's to answer.
        // A context of this request's own. The one in the holder may be the very object the
        // application's HTTP session holds: setting the authentication on it would put the
        // token's identity into the session, past the token's expiry and into other requests.
        Supplier<SecurityContext> previous = SecurityContextHolder.getDeferredContext();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        try {
            chain.doFilter(request, response);
        } finally {
            SecurityContextHolder.setDeferredContext(previous);
        }
    }

    /**
     * Builds the identity from the verified claims (CONTRACT.md &sect;11.2 rule 11; N15).
     *
     * <p>Roles come from the {@code roles} claim alone and become {@code ROLE_<name>}; scopes
     * come from the {@code scope} claim alone and become {@code SCOPE_<scope>}. Nothing is ever
     * derived from {@code scope} into a role, and a {@code roles} claim that is not a JSON array
     * of strings is treated as absent.
     */
    private static AxiamAuthentication authenticationFor(
            JWTClaimsSet claims, @Nullable List<RptPermission> permissions) {
        if (permissions != null) {
            // §11.2 rule 12: a permission token carries no role or scope, so nothing that reads
            // authorities (hasRole, @PreAuthorize) can be satisfied by one.
            return new AxiamAuthentication(claims.getSubject(), List.of(), null, List.of(), permissions);
        }
        List<String> roles = rolesClaim(claims);
        List<String> scopes = scopeClaim(claims);
        List<GrantedAuthority> authorities = new ArrayList<>();
        if (roles != null) {
            for (String role : roles) {
                authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
            }
        }
        for (String scope : scopes) {
            authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
        }
        return new AxiamAuthentication(claims.getSubject(), authorities, roles, scopes, null);
    }

    /** The {@code roles} claim, or {@code null} when absent or not a JSON array of non-blank strings. */
    private static @Nullable List<String> rolesClaim(JWTClaimsSet claims) {
        Object raw = claims.getClaim("roles");
        if (!(raw instanceof List<?> list)) {
            return null;
        }
        List<String> roles = new ArrayList<>(list.size());
        for (Object entry : list) {
            if (!(entry instanceof String name) || name.isBlank()) {
                return null;
            }
            roles.add(name);
        }
        return roles;
    }

    /** The space-separated {@code scope} claim (RFC 6749 &sect;3.3), split on single spaces. */
    private static List<String> scopeClaim(JWTClaimsSet claims) {
        if (!(claims.getClaim("scope") instanceof String scope) || scope.isBlank()) {
            return List.of();
        }
        List<String> scopes = new ArrayList<>();
        for (String s : scope.split(" ")) {
            if (!s.isEmpty()) {
                scopes.add(s);
            }
        }
        return scopes;
    }

    /** Bearer header first, then the {@code axiam_access} cookie; {@code null} when neither is present. */
    private static @Nullable Credential extractToken(HttpServletRequest request) {
        String auth = request.getHeader("Authorization");
        if (auth != null && auth.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            String credentials = auth.substring(BEARER_PREFIX.length()).trim();
            if (!credentials.isEmpty()) {
                return new Credential(credentials, false);
            }
        }
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie c : cookies) {
                if (ACCESS_COOKIE_NAME.equals(c.getName()) && !c.getValue().isEmpty()) {
                    return new Credential(c.getValue(), true);
                }
            }
        }
        return null;
    }

    /**
     * Whether {@code request} carries a credential whose cross-site protection Spring's CSRF token
     * is not needed for (&sect;3a): a Bearer token, or an {@code axiam_access} cookie on a request
     * this filter sees and checks itself. {@code POST /logout} is answered by Spring Security's
     * {@code LogoutFilter} before this filter runs, so a cookie alone exempts nothing there. The
     * same extraction as {@link #doFilterInternal}, so the two cannot disagree.
     */
    static boolean exemptFromSpringCsrf(HttpServletRequest request) {
        Credential credential = extractToken(request);
        return credential != null && !(credential.fromCookie() && LOGOUT.matches(request));
    }

    /** A verified-candidate token plus whether it was sourced from the {@code axiam_access} cookie. */
    private record Credential(String value, boolean fromCookie) {}

    /**
     * The RFC 8705 &sect;3.1 {@code x5t#S256} thumbprint of the client certificate the
     * servlet container verified for this connection, or {@code null} when there is none.
     *
     * <p>CONTRACT.md &sect;10.1 rule 9: evidence for a sender-constrained token MUST come
     * from the transport, never from a caller-settable header. Under a servlet container
     * with client-certificate authentication configured on the connector, the container
     * places the verified chain — leaf first — under the standard
     * {@code jakarta.servlet.request.X509Certificate} request attribute; this reads only
     * that attribute, never a header a request could forge.
     *
     * @param request the current request
     * @return the leaf certificate's thumbprint, or {@code null} when this connection
     *         presented none
     */
    private static @Nullable String peerCertificateThumbprint(HttpServletRequest request) {
        Object attribute = request.getAttribute("jakarta.servlet.request.X509Certificate");
        if (!(attribute instanceof X509Certificate[] chain) || chain.length == 0) {
            return null;
        }
        try {
            return JwksVerifier.certificateThumbprintS256(chain[0].getEncoded());
        } catch (CertificateEncodingException e) {
            // An unencodable "certificate" cannot be evidence of anything; treat it as
            // though this connection presented none rather than let an unrelated
            // exception fall out of a token-verification path.
            return null;
        }
    }

    /**
     * CONTRACT.md &sect;3 (contract 1.77): the method on the wire decides, and a method override
     * never makes a request safe. A wrapper that reports another method has to report a safe one
     * too.
     */
    private static boolean isSafeMethod(HttpServletRequest request) {
        jakarta.servlet.ServletRequest wire = request;
        while (wire instanceof jakarta.servlet.ServletRequestWrapper wrapper) {
            wire = wrapper.getRequest();
        }
        return isSafe(request.getMethod()) && isSafe(((HttpServletRequest) wire).getMethod());
    }

    private static boolean isSafe(String method) {
        return SAFE_METHODS.contains(method.toUpperCase(java.util.Locale.ROOT));
    }

    /**
     * Cookie double-submit check (CONTRACT.md &sect;3): the {@code X-CSRF-Token} header
     * must be present and equal, constant-time, to the {@code axiam_csrf} cookie value.
     */
    private static boolean isCsrfValid(HttpServletRequest request) {
        String header = request.getHeader(CSRF_HEADER_NAME);
        if (header == null || header.isEmpty()) {
            return false;
        }
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return false;
        }
        for (Cookie c : cookies) {
            if (CSRF_COOKIE_NAME.equals(c.getName())) {
                return MessageDigest.isEqual(
                        header.getBytes(StandardCharsets.UTF_8), c.getValue().getBytes(StandardCharsets.UTF_8));
            }
        }
        return false;
    }

    /**
     * Writes a standardized JSON error body via Jackson (not manual string
     * concatenation) so an error message containing quotes/control
     * characters can never produce malformed or injected JSON.
     */
    private static void writeJsonError(HttpServletResponse response, int status, @Nullable String message)
            throws IOException {
        // CONTRACT.md §10.1 rule 8 — "subject of the decision". Rejecting the
        // request is not sufficient on its own: the caller PRESENTED a
        // credential and it failed, so no identity may remain attached to this
        // thread afterwards. Without this, an authentication placed in the
        // ambient context by an earlier filter (or left behind on a pooled
        // container thread) survives the rejection, and a later read of
        // SecurityContextHolder sees an identity this caller never
        // authenticated as — the servlet analogue of the SEC-085 substitution.
        //
        // This only ever runs on a rejection path. A request that presents no
        // credential at all returns earlier and never reaches here, so
        // session-authenticated traffic that does not carry an AXIAM token is
        // untouched.
        SecurityContextHolder.clearContext();

        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        ObjectNode body = MAPPER.createObjectNode();
        body.put("error", status == HttpServletResponse.SC_FORBIDDEN ? "authorization_denied" : "authentication_failed");
        body.put("message", message == null ? "invalid or expired token" : message);
        response.getWriter().write(MAPPER.writeValueAsString(body));
    }

    /** A token's {@code alg} and {@code kid} are the sender's text: no line break gets into the log. */
    static String printable(@Nullable String text) {
        return String.valueOf(text).replaceAll("\\p{Cntrl}", "?");
    }
}
