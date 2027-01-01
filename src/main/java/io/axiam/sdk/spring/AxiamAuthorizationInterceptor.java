package io.axiam.sdk.spring;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.annotations.AxiamRequireAccess;
import io.axiam.sdk.annotations.AxiamRequireAuth;
import io.axiam.sdk.annotations.AxiamRequireRole;
import io.axiam.sdk.annotations.AxiamRequireScope;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.AuthzError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.mcp.Mcp;
import io.axiam.sdk.mcp.McpGuardChallenges;
import io.axiam.sdk.oidc.RequestedPermission;
import io.axiam.sdk.oidc.RptPermission;
import io.axiam.sdk.oidc.UmaChallenge;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.lang.annotation.Annotation;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Spring MVC {@link HandlerInterceptor} that enforces the CONTRACT.md &sect;11
 * declarative authorization annotations
 * ({@link io.axiam.sdk.annotations.AxiamRequireAuth},
 * {@link io.axiam.sdk.annotations.AxiamRequireAccess},
 * {@link io.axiam.sdk.annotations.AxiamRequireRole}) on {@code @Controller}
 * handler methods.
 *
 * <p>It runs strictly <em>after</em> the &sect;10
 * {@link AxiamAuthenticationFilter} (interceptors execute inside the
 * {@code DispatcherServlet}, after the security filter chain has populated
 * {@code SecurityContextHolder}); it consumes the injected identity and never
 * re-implements token extraction, JWKS verification, the tenant check, or the
 * &sect;3a CSRF check.
 *
 * <p>For each annotated handler
 * ({@link #preHandle(HttpServletRequest, HttpServletResponse, Object) preHandle}):
 * <ol>
 *   <li>Method-level annotations take precedence over type-level ones of the
 *       same kind. Both are inherited: a guard declared on a base class, an
 *       interface or through a composed annotation holds for every handler of
 *       the sub-type (&sect;11.2 rule 14).</li>
 *   <li>The authenticated principal is read from {@code SecurityContextHolder};
 *       absent (or anonymous) &rarr; HTTP 401 ({@code authentication_failed}).
 *       Its name is the {@code subject_id} used for the check.</li>
 *   <li>{@link AxiamRequireRole}: a local check against the {@code roles} claim
 *       (the {@code ROLE_} authorities) &mdash; none match, or no {@code roles}
 *       claim &rarr; HTTP 403. {@link AxiamRequireScope}: the same against the
 *       {@code scope} claim (the {@code SCOPE_} authorities).</li>
 *   <li>{@link AxiamRequireAccess}: the resource UUID is resolved from the
 *       static {@code resourceId} literal, else the {@code resourceParam} path
 *       variable read from {@link HandlerMapping#URI_TEMPLATE_VARIABLES_ATTRIBUTE};
 *       missing/non-UUID &rarr; HTTP 400 ({@code invalid_request}). It then
 *       calls {@link AxiamClient#checkAccess(String, String, String, String)}
 *       with the subject id: denied &rarr; HTTP 403
 *       ({@code authorization_denied}); {@link NetworkError} &rarr; HTTP 503
 *       ({@code authz_unavailable}, fail closed). No decision is cached.</li>
 * </ol>
 *
 * <p>Error responses use the same standardized JSON body as &sect;10:
 * {@code { "error": ..., "message": ... }}. No token material is ever logged or
 * echoed; a denied check logs the {@code action} and {@code resource_id} at
 * debug level only.
 */
public final class AxiamAuthorizationInterceptor implements HandlerInterceptor {

    private static final Logger LOG = LoggerFactory.getLogger(AxiamAuthorizationInterceptor.class);
    private static final Pattern UUID_FORM = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ROLE_PREFIX = "ROLE_";
    private static final String SCOPE_PREFIX = "SCOPE_";

    private final AxiamClient client;
    private final @Nullable UmaChallenger challenger;
    private final @Nullable String resourceMetadataUrl;
    private final @Nullable McpGuardChallenges mcpChallenges;

    /**
     * Creates an interceptor that enforces the &sect;11 annotations by calling
     * {@code client} for {@link AxiamRequireAccess} checks.
     *
     * @param client the AXIAM client used to evaluate authorization checks; the
     *               request's authenticated user id is passed as the check
     *               subject, so this client's own session need only be able to
     *               reach the authz endpoint
     */
    public AxiamAuthorizationInterceptor(AxiamClient client) {
        this(client, null);
    }

    /**
     * Creates an interceptor that additionally answers an
     * {@link AxiamRequireAccess} denial with a {@code WWW-Authenticate: UMA}
     * challenge (&sect;20.3, emit half).
     *
     * @param client     as above
     * @param challenger the challenge emitter, or {@code null} for the plain
     *                   &sect;11 behaviour. See {@link UmaChallenger} for why
     *                   this is opt-in and why a minting failure still denies
     *                   rather than escalating
     */
    public AxiamAuthorizationInterceptor(AxiamClient client, @Nullable UmaChallenger challenger) {
        this(client, challenger, null, null);
    }

    /**
     * Creates an interceptor that additionally emits the CONTRACT.md
     * &sect;28.4 {@code WWW-Authenticate} challenge: on the initial 401 (no
     * verified identity in the request context) and on a &sect;11 denial
     * whose {@code reason_code} is {@code no_grant} on a route that named a
     * scope (&sect;28.5 rule 5).
     *
     * <p>&sect;28.5's rule that only <strong>one</strong>
     * {@code WWW-Authenticate} value is ever emitted holds here too: where
     * both a {@link UmaChallenger} and a &sect;28 configuration apply to the
     * same denial, a successfully minted UMA ticket wins; the &sect;28
     * challenge is used only when {@code challenger} is {@code null} or
     * minting failed &mdash; UMA's "failure is not escalation" rule is
     * preserved, and a caller who was going to be told nothing now gets the
     * scope hint instead of silence.
     *
     * @param client              as above
     * @param challenger          as above, or {@code null}
     * @param resourceMetadataUrl the RFC 9728 protected-resource metadata
     *                            document's URL (&sect;28.5), as
     *                            {@link io.axiam.sdk.mcp.Mcp#protectedResourceMetadata}
     *                            derived it, or {@code null} to leave &sect;28 off
     * @param expectedAudience    the &sect;10.1 row 6 expected audience this
     *                            resource server's tokens must carry &mdash;
     *                            the SAME value configured on the
     *                            {@link AxiamAuthenticationFilter} guarding
     *                            these routes, since &sect;28 adds no second
     *                            audience option. MUST be set whenever
     *                            {@code resourceMetadataUrl} is
     * @throws io.axiam.sdk.errors.ValidationError if {@code resourceMetadataUrl}
     *         is given and {@code expectedAudience} is not (&sect;28.5 rule 2),
     *         or {@code resourceMetadataUrl} is outside &sect;28.4's syntax
     */
    public AxiamAuthorizationInterceptor(
            AxiamClient client,
            @Nullable UmaChallenger challenger,
            @Nullable String resourceMetadataUrl,
            @Nullable String expectedAudience) {
        this.client = client;
        this.challenger = challenger;
        this.resourceMetadataUrl = resourceMetadataUrl;
        this.mcpChallenges = Mcp.mcpGuardChallenges(resourceMetadataUrl, expectedAudience, "AxiamAuthorizationInterceptor");
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if (!(handler instanceof HandlerMethod handlerMethod)) {
            // Not a controller method (static resource, default handler, ...):
            // nothing to enforce.
            return true;
        }

        AxiamRequireAuth requireAuth = resolve(handlerMethod, AxiamRequireAuth.class);
        AxiamRequireRole requireRole = resolve(handlerMethod, AxiamRequireRole.class);
        AxiamRequireScope requireScope = resolve(handlerMethod, AxiamRequireScope.class);
        AxiamRequireAccess requireAccess = resolve(handlerMethod, AxiamRequireAccess.class);

        if (requireAuth == null && requireRole == null && requireScope == null && requireAccess == null) {
            return true; // no §11 annotation on this handler
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        // Only the identity AxiamAuthenticationFilter verified: the application's own login, or an
        // authentication some other filter set, names nobody AXIAM has checked.
        if (!isAuthenticated(authentication) || !(authentication instanceof AxiamAuthentication)) {
            // §28.5 rule 4: every 401 this guard emits carries the challenge.
            // This interceptor runs strictly after AxiamAuthenticationFilter
            // (D-14), so an unauthenticated SecurityContext here always means
            // the filter saw no credential at all — never a rejected one, which
            // the filter would already have 401'd before this interceptor ran —
            // so this is always §28.4 vector 1.
            if (mcpChallenges != null) {
                response.setHeader("WWW-Authenticate", mcpChallenges.noCredential());
            }
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED,
                    "authentication_failed", "authentication required");
            return false;
        }
        String subjectId = authentication.getName();
        // §11.2 rule 12: non-null means a permission token, which holds no role and no scope and
        // reaches only the (resource, action) pairs it names.
        List<RptPermission> permissions = authentication instanceof AxiamAuthentication axiam
                ? axiam.permissions() : null;

        if (permissions != null && (requireRole != null || requireScope != null)) {
            writeError(response, HttpServletResponse.SC_FORBIDDEN,
                    "authorization_denied", "a permission token carries no role or scope");
            return false;
        }

        if (requireRole != null && !hasAnyRole(authentication, requireRole.value())) {
            writeError(response, HttpServletResponse.SC_FORBIDDEN,
                    "authorization_denied", "caller lacks a required role");
            return false;
        }

        if (requireScope != null && !hasAnyScope(authentication, requireScope.value())) {
            writeError(response, HttpServletResponse.SC_FORBIDDEN,
                    "authorization_denied", "caller lacks a required scope");
            return false;
        }

        if (requireAccess != null) {
            return enforceAccess(request, response, requireAccess, subjectId, permissions);
        }

        return true;
    }

    /** Runs the resource-level authorization check for an {@link AxiamRequireAccess} handler. */
    private boolean enforceAccess(HttpServletRequest request, HttpServletResponse response,
            AxiamRequireAccess requireAccess, String subjectId, @Nullable List<RptPermission> permissions)
            throws IOException {
        // An empty subject names nobody: refused here, with no check call.
        if (subjectId == null || subjectId.isEmpty()) {
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED,
                    "authentication_failed", "authentication required");
            return false;
        }
        String resourceId = resolveResourceId(request, requireAccess);
        if (resourceId == null || !isUuid(resourceId)) {
            writeError(response, HttpServletResponse.SC_BAD_REQUEST,
                    "invalid_request", "missing or invalid resource identifier");
            return false;
        }

        String scope = requireAccess.scope().isEmpty() ? null : requireAccess.scope();
        String action = requireAccess.action();
        if (permissions != null) {
            UUID resource = UUID.fromString(resourceId);
            if (permissions.stream().noneMatch(permission -> permission.resourceId().equals(resource)
                    && permission.resourceScopes().contains(action))) {
                deny(response, action, resourceId, null, scope);
                return false;
            }
        }
        try {
            AxiamClient.AccessResult result = client.checkAccess(subjectId, action, resourceId, scope);
            if (!result.allowed()) {
                deny(response, action, resourceId, result.reasonCode(), scope);
                return false;
            }
            return true;
        } catch (NetworkError e) {
            // Fail closed (§11.2.5): a transport failure is "couldn't decide",
            // never a silent allow.
            LOG.debug("authz check unavailable: action={} resource_id={}", action, resourceId);
            writeError(response, 503, "authz_unavailable", "authorization service unavailable");
            return false;
        } catch (AuthzError e) {
            // No reason_code accompanies a thrown AuthzError — §28.5 rule 5
            // requires an unrecognised (here, absent) reason_code to leave the
            // outcome alone, so this 403 gains no §28 header either.
            deny(response, action, resourceId, null, scope);
            return false;
        } catch (AuthError e) {
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED,
                    "authentication_failed", "authentication required");
            return false;
        }
    }

    /**
     * The single deny path for a resource check: a 403, carrying at most ONE
     * {@code WWW-Authenticate} challenge.
     *
     * <p>A successfully minted {@code UMA} ticket ({@link UmaChallenger},
     * &sect;20.3) wins when both apply; the CONTRACT.md &sect;28.4
     * {@code insufficient_scope} hint (&sect;28.5 rule 5) is used only when no
     * {@link UmaChallenger} is configured or minting failed &mdash; UMA's
     * "failure is not escalation" rule is preserved (the request was already
     * going to be refused), and a caller who would otherwise be told nothing
     * now gets the scope hint instead of silence. The JSON body is unchanged
     * either way: still {@code authorization_denied}.
     *
     * @param reasonCode the decision's {@code reason_code} (&sect;11 rule 9), or
     *                   {@code null} when the denial came from a thrown exception
     * @param scope      this route's own {@code @AxiamRequireAccess} scope, or
     *                   {@code null} for none
     */
    private void deny(HttpServletResponse response, String action, String resourceId,
            @Nullable String reasonCode, @Nullable String scope) throws IOException {
        LOG.debug("authorization denied: action={} resource_id={}", action, resourceId);
        UmaChallenger emitter = challenger;
        String header = emitter != null ? mintChallenge(emitter, action, resourceId) : null;
        if (header == null) {
            header = Mcp.challengeFor403(resourceMetadataUrl, reasonCode, scope);
        }
        if (header != null) {
            response.setHeader("WWW-Authenticate", header);
        }
        writeError(response, HttpServletResponse.SC_FORBIDDEN, "authorization_denied", "access denied");
    }

    /**
     * Mints one ticket for the pair that was just refused and formats the
     * challenge, or returns {@code null} when that fails.
     *
     * <p>The requested scope is the AXIAM <em>action</em> (§20.2): asking for
     * anything else would offer the caller authority other than the one they
     * were denied, and would step outside the grants the engine just evaluated.
     *
     * <p>Every failure is swallowed deliberately. A PAT that expired, a
     * Protection API that is down, a resource that declares none of the
     * requested scopes — none of these change the answer to the request, which
     * was already "no". Letting them turn a deny into a 500 would give the
     * outage a second consequence; letting them turn it into an allow would be
     * a security bug.
     */
    private static @Nullable String mintChallenge(UmaChallenger emitter, String action, String resourceId) {
        try {
            Sensitive ticket = emitter.client().umaRequestTicket(
                    emitter.pat(),
                    List.of(RequestedPermission.of(UUID.fromString(resourceId), List.of(action))));
            return UmaChallenge.header(emitter.realm(), emitter.asUri(), ticket);
        } catch (RuntimeException e) {
            // The class of the failure, never its message: an error body from
            // the Protection API is not something to widen into a response.
            LOG.debug("uma ticket minting failed ({}); denying without a challenge",
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Resolves the resource UUID string per §11.3 precedence: a static
     * {@code resourceId} literal first, else the {@code resourceParam} path
     * variable; {@code null} when neither yields a value.
     */
    private static @Nullable String resolveResourceId(HttpServletRequest request, AxiamRequireAccess requireAccess) {
        if (!requireAccess.resourceId().isEmpty()) {
            return requireAccess.resourceId();
        }
        Object attribute = request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        if (attribute instanceof Map<?, ?> pathVariables) {
            Object value = pathVariables.get(requireAccess.resourceParam());
            if (value != null) {
                return value.toString();
            }
        }
        return null;
    }

    /**
     * The nearest declaration of {@code type} (CONTRACT.md &sect;11.2 rule 14): on the method, on a
     * method it overrides or implements, on the handler's class, then on its base classes and
     * interfaces; directly or through a composed annotation. A method-level annotation overrides a
     * type-level one of the same kind.
     */
    private static <A extends Annotation> @Nullable A resolve(HandlerMethod handlerMethod, Class<A> type) {
        A onMethod = handlerMethod.getMethodAnnotation(type);
        if (onMethod != null) {
            return onMethod;
        }
        return AnnotatedElementUtils.findMergedAnnotation(handlerMethod.getBeanType(), type);
    }

    /** An identity is usable only when present, authenticated, and not anonymous. */
    private static boolean isAuthenticated(@Nullable Authentication authentication) {
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    /**
     * Local role check (CONTRACT.md &sect;11.2 rule 11): true when the caller holds at least one
     * of {@code roles} as a {@code ROLE_}-prefixed authority, which is how
     * {@link AxiamAuthenticationFilter} publishes the token's {@code roles} claim and nothing
     * else. An authority is never matched verbatim, so a scope (published as {@code SCOPE_...})
     * cannot satisfy a role.
     */
    private static boolean hasAnyRole(Authentication authentication, String[] roles) {
        return hasAnyPrefixed(authentication, ROLE_PREFIX, roles);
    }

    /** Local scope check: true when the token carries at least one of {@code scopes} ({@code SCOPE_} authority). */
    private static boolean hasAnyScope(Authentication authentication, String[] scopes) {
        return hasAnyPrefixed(authentication, SCOPE_PREFIX, scopes);
    }

    private static boolean hasAnyPrefixed(Authentication authentication, String prefix, String[] names) {
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String granted = authority.getAuthority();
            if (granted == null) {
                continue;
            }
            for (String name : names) {
                if (granted.equals(prefix + name)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The 36-character form only: {@link UUID#fromString} also pads short groups, taking "1-1-1-1-1". */
    private static boolean isUuid(String value) {
        return UUID_FORM.matcher(value).matches();
    }

    /**
     * Writes the standardized JSON error body via Jackson (never manual string
     * concatenation) so a message with quotes/control characters can never
     * produce malformed or injected JSON. No token material is ever included.
     */
    private static void writeError(HttpServletResponse response, int status, String error, String message)
            throws IOException {
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        ObjectNode body = MAPPER.createObjectNode();
        body.put("error", error);
        body.put("message", message);
        response.getWriter().write(MAPPER.writeValueAsString(body));
    }
}
