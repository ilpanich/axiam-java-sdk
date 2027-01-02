package io.axiam.sdk.internal;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ErrorMapper;
import io.axiam.sdk.errors.NetworkError;

import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookieStore;
import java.net.HttpCookie;
import java.net.URI;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Per-{@code AxiamClient} session/cookie/CSRF/tenant/org state (CONTRACT.md
 * &sect;3/&sect;4/&sect;5). Holds no access/refresh token cache of its own —
 * {@link #cachedAccessToken()} always reads the live {@code axiam_access}
 * cookie out of the shared {@link CookieManager}, which the SDK's
 * {@code OkHttpClient} (via {@code JavaNetCookieJar}) keeps in sync
 * automatically on every response. This mirrors {@code sdks/go}'s
 * {@code cookieValue()} helper and avoids a second, potentially-stale,
 * in-memory copy of the token.
 *
 * <p>{@link #doHttpRefresh()} is the {@code Supplier<TokenPair>} handed to
 * {@link RefreshGuard#refreshIfNeeded}: it performs the actual
 * {@code POST /api/v1/auth/refresh} call, whose body carries the resolved
 * {@code tenant_id}/{@code org_id} UUIDs (both non-optional per the real
 * handler, RESEARCH.md Pitfall 2) decoded, unverified, from the current
 * access token's claims. Signature verification remains
 * {@link JwksVerifier}'s exclusive responsibility elsewhere (resource-server/
 * Spring middleware use) — the decode here is only ever used as an
 * operational hint (tenant/org resolution, near-expiry check), never as an
 * authorization decision.
 */
public final class SessionState {

    static final String ACCESS_COOKIE = "axiam_access";
    private static final String LOGOUT_PATH = "/api/v1/auth/logout";
    static final String REFRESH_COOKIE = "axiam_refresh";

    /** The refresh endpoint path — special-cased by {@code AuthInterceptor}/
     * {@code AuthAuthenticator} so a refresh call can never recursively
     * trigger a nested refresh (this call itself runs through the same
     * OkHttpClient those two are registered on). */
    public static final String REFRESH_PATH = "/api/v1/auth/refresh";

    /**
     * The four OAuth2 endpoints CONTRACT.md &sect;12.3 rule 3 (and &sect;33.4 for
     * {@code bc-authorize}) forbids from ever entering the &sect;9 single-flight
     * refresh guard: a client-credential failure at one of these is not a session
     * expiry, and retrying via the cookie-session refresh cannot fix it.
     * Special-cased by {@code AuthAuthenticator} (reactive 401 handling) and
     * {@code AuthInterceptor} (proactive near-expiry refresh), mirroring how
     * {@link #REFRESH_PATH} is already special-cased for the same reason.
     *
     * <p>Matched on the endpoint, not on one literal path (&sect;34.2 P11): the
     * issuer has two forms, {@code /oauth2/…} and {@code /t/{tenant_id}/oauth2/…},
     * and a discovery document may name either. An exact-path set let a {@code 401}
     * on {@code /t/{tid}/oauth2/bc-authorize} refresh the session and re-send the
     * initiate &sect;33.7 rule 1 says is never sent twice.
     */
    private static final java.util.regex.Pattern OAUTH2_SKIP_REFRESH_ENDPOINT =
            java.util.regex.Pattern.compile("(?:.*/)?oauth2/(?:token|introspect|revoke|bc-authorize)");

    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final CookieManager cookieManager;
    private final URI baseUri;
    private final okhttp3.@Nullable HttpUrl base;
    private final String baseUrl;
    private final String tenantId;
    private final @Nullable String configuredOrgSlug;
    private final @Nullable UUID configuredOrgId;

    private final AtomicReference<String> csrfToken = new AtomicReference<>();
    // CONTRACT.md §9 rule 8: every write of the jar, the generation and the CSRF token that a
    // response or a sign-in makes happens under this lock.
    private final Object commitLock = new Object();
    /** Held by the manifest plan or apply that is running (§27.6.1). */
    private final java.util.concurrent.locks.ReentrantLock manifestGate =
            new java.util.concurrent.locks.ReentrantLock();
    private long generation;
    // How many times logout or close ran: a sign-in started before one adopts nothing.
    private long endings;
    private boolean signInStarted;
    // §9 rule 8: sign-ins are ordered by when they were started, not by when they finish.
    private long signInsStarted;
    private long lastAdopted;
    // §5.2.2 rule 2: the tenant of the signed-in principal's record, held for this session only.
    private final AtomicReference<@Nullable UUID> principalTenant = new AtomicReference<>();
    // The refresh on the wire, for a logout that must not spend the same token again.
    private @Nullable RefreshAttempt inFlight;
    private volatile Runnable credentialsChanged = () -> { };
    // §9 rule 9: the last access token seen in the jar, for a refresh after the cookie expired.
    private volatile @Nullable Seen lastAccess;
    // Set by logout and close, until a credential arrives.
    private volatile boolean signedOut;
    private volatile boolean clientCertificate;

    private record Seen(long generation, String token) {
    }
    // CONTRACT.md §6.1 rules 6-10 (contract 1.51): the mTLS device login's
    // token. Unlike every other credential this session holds, it never
    // arrives as a Set-Cookie — adopting it means AuthInterceptor sends it as
    // Authorization: Bearer AND an explicit empty Cookie header, so a stale
    // axiam_access left in the jar from an earlier session cannot silently
    // win (the server reads the cookie BEFORE the header). null means "no
    // device token adopted" — the ordinary cookie-jar-backed path applies.
    private final AtomicReference<@Nullable String> adoptedAccessToken = new AtomicReference<>();
    // Set once, right after AxiamClient finishes building its OkHttpClient —
    // this session's own HTTP calls (the refresh POST) run through that same
    // client so they pick up the shared cookie jar + tenant header injection.
    private final AtomicReference<OkHttpClient> httpClient = new AtomicReference<>();

    // CONTRACT.md §5.2 rule 1 (contract 1.51): what the acting-tenant gate on
    // AxiamClient.actingTenant(UUID) knows about the principal behind THIS
    // session — shared across every handle over it, exactly as the access
    // token itself is. null means "no login result held": the on-client
    // rebind cannot gate on anything and sends the header as asked, letting
    // the server's 403 answer. Non-null is set only where the SDK actually
    // read organization_level/reachable_tenant_ids off a completed login.
    private final AtomicReference<@Nullable PrincipalScopeState> principalScope = new AtomicReference<>();

    /**
     * What is known, session-wide, about the signed-in principal's reach.
     *
     * @param organizationLevel {@code LoginResult#organizationLevel()} off the response
     *                          that recorded this state
     * @param reachableTenantIds {@code PrincipalScope#reachableTenantIds()} off the same
     *                            response, or {@code null} when the reach is unrestricted
     */
    public record PrincipalScopeState(
            boolean organizationLevel, @Nullable List<UUID> reachableTenantIds) {
    }

    /**
     * Creates the session state for one {@code AxiamClient}.
     *
     * @param cookieManager       the SDK's shared cookie jar (access/refresh/CSRF cookies)
     * @param baseUrl             the AXIAM server base URL (trailing slash stripped)
     * @param tenantId            the client's configured tenant identifier
     * @param configuredOrgSlug   the configured organization slug, or {@code null}
     * @param configuredOrgId     the configured organization UUID, or {@code null}
     */
    public SessionState(CookieManager cookieManager, String baseUrl, String tenantId,
                         @Nullable String configuredOrgSlug, @Nullable UUID configuredOrgId) {
        this.cookieManager = cookieManager;
        this.baseUrl = stripTrailingSlash(baseUrl);
        this.baseUri = URI.create(this.baseUrl);
        this.base = okhttp3.HttpUrl.parse(this.baseUrl);
        this.tenantId = tenantId;
        this.configuredOrgSlug = configuredOrgSlug;
        this.configuredOrgId = configuredOrgId;
    }

    /** Two-phase wiring: called once by {@code AxiamClient} right after it builds
     * the OkHttpClient this session's {@link #doHttpRefresh()} call is sent through.
     *
     * @param client the shared {@code OkHttpClient} the SDK's REST transport uses;
     *               this session's own refresh POST is routed through it so it
     *               shares the same cookie jar and header injection */
    public void attachHttpClient(OkHttpClient client) {
        httpClient.set(client);
    }

    /** Returns this session's configured tenant identifier.
     *
     * @return this session's configured tenant identifier */
    public String tenantId() {
        return tenantId;
    }

    /** Returns this session's base URL.
     *
     * @return this session's trailing-slash-stripped base URL */
    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Whether {@code url} is at this session's configured origin: scheme, host and port, not the
     * host alone. Only such a request carries the session.
     *
     * @param url the request URL
     * @return {@code true} if the origins are equal
     */
    public boolean isBaseOrigin(okhttp3.HttpUrl url) {
        return base != null && url.scheme().equals(base.scheme()) && url.host().equals(base.host()) && url.port() == base.port();
    }

    /** Returns the configured organization slug, if any.
     *
     * @return the configured organization slug, or {@code null} if none/an org id was configured instead */
    public @Nullable String configuredOrgSlug() {
        return configuredOrgSlug;
    }

    /** Returns the configured organization UUID, if any.
     *
     * @return the configured organization UUID, or {@code null} if none/a slug was configured instead */
    public @Nullable UUID configuredOrgId() {
        return configuredOrgId;
    }

    /** The requests that carry a one-time token, code or proof. */
    private static final List<String> ONE_TIME_PROOF_PATHS = List.of(
            "/api/v1/auth/mfa/confirm",
            "/api/v1/auth/mfa/setup/enroll",
            "/api/v1/auth/webauthn/register/finish",
            "/api/v1/auth/webauthn/authenticate/start",
            "/api/v1/auth/verify-email",
            "/api/v1/auth/reset/context",
            "/api/v1/auth/reset/confirm",
            "/api/v1/users/me/federation-links/complete");

    /**
     * Whether a request to this path carries a one-time token, code or proof. A {@code 401} to
     * one is not replayed: the proof has been presented.
     *
     * @param encodedPath the request's encoded path
     * @return whether the §9 guard must leave its {@code 401} alone
     */
    public static boolean isOneTimeProofPath(String encodedPath) {
        return ONE_TIME_PROOF_PATHS.stream().anyMatch(encodedPath::endsWith);
    }

    /**
     * Checks whether {@code encodedPath} is the refresh endpoint's path.
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} is the refresh endpoint's path
     */
    public static boolean isRefreshPath(String encodedPath) {
        return REFRESH_PATH.equals(encodedPath);
    }

    /**
     * Checks whether {@code encodedPath} is one of the four OAuth2 endpoints
     * that must never enter the &sect;9 single-flight refresh guard
     * (CONTRACT.md &sect;12.3 rule 3, &sect;33.4), in either issuer form
     * (&sect;34.2 P11).
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} names the token, introspection,
     *         revocation or backchannel-authentication endpoint &mdash;
     *         {@code /oauth2/token} or {@code /t/{tenant_id}/oauth2/token}, and so on
     */
    public static boolean isOauth2SkipRefreshPath(String encodedPath) {
        return OAUTH2_SKIP_REFRESH_ENDPOINT.matcher(encodedPath).matches();
    }

    /**
     * {@code setup/register/start} — the WebAuthn twin of
     * {@code mfa_setup_enroll}, taking a setup token rather than a session
     * (CONTRACT.md &sect;24.1, contract 1.45).
     */
    public static final String WEBAUTHN_SETUP_REGISTER_START_PATH =
            "/api/v1/auth/webauthn/setup/register/start";

    /**
     * {@code setup/register/finish} — the WebAuthn twin of
     * {@code mfa_setup_confirm} (CONTRACT.md &sect;24.1, contract 1.45).
     */
    public static final String WEBAUTHN_SETUP_REGISTER_FINISH_PATH =
            "/api/v1/auth/webauthn/setup/register/finish";

    /**
     * {@code POST /api/v1/auth/device} — the &sect;6.1 mTLS device login
     * (CONTRACT.md &sect;6.1 rules 6-10, contract 1.51). Special-cased by
     * {@code AuthAuthenticator} for the same reason as {@link #REFRESH_PATH}:
     * this call's own 401 is the terminal answer, never something to retry
     * after a refresh this credential has no token for.
     */
    public static final String DEVICE_AUTH_PATH = "/api/v1/auth/device";

    /**
     * Checks whether {@code encodedPath} is {@link #DEVICE_AUTH_PATH}.
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} is {@link #DEVICE_AUTH_PATH}
     */
    public static boolean isDeviceAuthPath(String encodedPath) {
        return DEVICE_AUTH_PATH.equals(encodedPath);
    }

    /**
     * Checks whether {@code encodedPath} is one of the two session-less
     * {@code webauthn/setup/register/*} endpoints (CONTRACT.md &sect;24.1,
     * contract 1.45): the setup token is the only credential this pair
     * accepts, and it travels in the request body, never as a header. An
     * already-authenticated client's {@code Authorization} header and cookies
     * MUST NOT reach either endpoint, so {@code AuthInterceptor} special-cases
     * this predicate exactly as it already special-cases
     * {@link #isRefreshPath(String)}.
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} is
     *         {@link #WEBAUTHN_SETUP_REGISTER_START_PATH} or
     *         {@link #WEBAUTHN_SETUP_REGISTER_FINISH_PATH}
     */
    public static boolean isWebauthnSetupRegisterPath(String encodedPath) {
        return WEBAUTHN_SETUP_REGISTER_START_PATH.equals(encodedPath)
                || WEBAUTHN_SETUP_REGISTER_FINISH_PATH.equals(encodedPath);
    }

    /**
     * Checks whether {@code encodedPath} is an {@code /oauth2/*} endpoint —
     * broader than {@link #isOauth2SkipRefreshPath(String)}'s three-path
     * refresh-guard set, covering every endpoint a discovery document can
     * advertise (token, introspection, revocation, jwks, userinfo, …).
     *
     * <p>Follow-up F-15 (cross-SDK CONTRACT.md &sect;12 conformance review,
     * T9): {@code AuthInterceptor} used to gate {@code X-Tenant-Id} on
     * same-host only (&sect;3A host isolation), which silently dropped the
     * header on a discovery-document-derived endpoint hosted on a different
     * origin than {@code base_url} (e.g. a proxy-fronted deployment) — but
     * CONTRACT.md &sect;12.1 note 2 calls {@code X-Tenant-Id} unconditional
     * on {@code /oauth2/*}. This predicate lets the interceptor emit the
     * tenant header for any {@code /oauth2/*} request regardless of host,
     * while the {@code Authorization} bearer token and CSRF token — the
     * genuinely sensitive, cross-origin-leak-risk headers &sect;3A exists to
     * protect — stay strictly same-host-gated.
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} starts with {@code /oauth2/}
     */
    public static boolean isOauth2Path(String encodedPath) {
        return encodedPath.startsWith("/oauth2/");
    }

    private static final java.util.regex.Pattern OAUTH2_ENDPOINT =
            java.util.regex.Pattern.compile("(?:/t/[^/]+)?/oauth2/.*");

    /**
     * Checks whether {@code encodedPath} is an {@code /oauth2/*} endpoint in either issuer form
     * &mdash; {@code /oauth2/&hellip;} or {@code /t/{tenant_id}/oauth2/&hellip;} &mdash; the
     * requests to which no session or adopted credential is ever attached (CONTRACT.md
     * &sect;12.1 rule 3 last paragraph, &sect;6.1 rule 11, &sect;14.6; contract 1.62, C162-05).
     * Unlike {@link #isOauth2Path(String)} it is anchored, so the federation endpoints
     * ({@code /api/v1/auth/federation/oauth2/*}) are not matched.
     *
     * @param encodedPath a request URL's encoded path
     * @return {@code true} if {@code encodedPath} is under {@code /oauth2/} or {@code /t/{id}/oauth2/}
     */
    public static boolean isOauth2Endpoint(String encodedPath) {
        return OAUTH2_ENDPOINT.matcher(encodedPath).matches();
    }

    /** Returns the last captured CSRF token, if any.
     *
     * @return the last captured CSRF token, or {@code null} if none has been observed yet */
    public @Nullable String csrfToken() {
        return csrfToken.get();
    }

    /** Captures a freshly-observed {@code X-CSRF-Token} response header value (&sect;3).
     *
     * @param token the CSRF token value read from the response's {@code X-CSRF-Token} header */
    public void setCsrfToken(String token) {
        csrfToken.set(token);
    }

    /**
     * Non-blocking read of the current access token: the adopted &sect;6.1 device
     * token when one is set, else the shared cookie jar's {@code axiam_access}
     * value — never acquires {@link RefreshGuard}'s lock. Safe to call from the
     * {@code AuthInterceptor}/{@code AuthAuthenticator} hot path.
     *
     * @return the adopted device token, the current {@code axiam_access} cookie
     *         value, or {@code null} if neither is present
     */
    public @Nullable String cachedAccessToken() {
        String adopted = adoptedAccessToken.get();
        if (adopted != null) {
            signedOut = false;
            return adopted;
        }
        long seenUnder = sessionGeneration();
        String cookie = cookieValue(ACCESS_COOKIE);
        if (cookie != null) {
            signedOut = false;
            lastAccess = new Seen(seenUnder, cookie);
        }
        return cookie;
    }

    /**
     * The access token a refresh starts from: the current one, or, when its cookie has expired out
     * of the jar (its {@code Max-Age} is the token's lifetime), the last one seen in this session.
     *
     * @return {@code null} when this session never held one, or was replaced, logged out or closed
     */
    public @Nullable String refreshableAccessToken() {
        String current = cachedAccessToken();
        if (current != null) {
            return current;
        }
        Seen seen = lastAccess;
        return seen == null || seen.generation() != sessionGeneration() ? null : seen.token();
    }

    /**
     * Forgets every credential of this session (CONTRACT.md &sect;9 rule 9): the cookies at every
     * path, the CSRF token and an adopted device token. Called by logout, whatever the server
     * answered, and by close.
     */
    public void signOut() {
        synchronized (commitLock) {
            endings++;
            // A client that never held or asked for a session has nothing to be signed out of.
            if (signInStarted || lastAccess != null
                    || !cookieManager.getCookieStore().getCookies().isEmpty()) {
                signedOut = true;
            }
            clear();
            cookieManager.getCookieStore().removeAll();
            lastAccess = null;
        }
    }

    /**
     * Logout: detaches the session's credentials and clears the client, in one step, before
     * anything is sent (CONTRACT.md &sect;9 rule 9).
     *
     * @return what the logout request is to be made with
     */
    public @Nullable Departure depart() {
        synchronized (commitLock) {
            // §6.1 rule 11: a device-certificate token names no session at the server, so there is
            // nothing to send: the token is discarded here and that is the whole logout.
            if (adoptedAccessToken.get() != null) {
                signOut();
                return null;
            }
            String access = cachedAccessToken();
            Claims claims = access == null ? null : decodeUnverifiedClaims(access);
            boolean usable = access != null && (claims == null || claims.exp() <= 0
                    || claims.exp() * 1000L > System.currentTimeMillis());
            String expired = refreshableAccessToken();
            Claims session = expired == null ? null : decodeUnverifiedClaims(expired);
            UUID org = session == null ? null : resolveOrgId(session);
            okhttp3.JavaNetCookieJar jar = new okhttp3.JavaNetCookieJar(cookieManager);
            Departure departure = new Departure(access, usable, csrfToken.get(),
                    jar.loadForRequest(okhttp3.HttpUrl.get(baseUrl + LOGOUT_PATH)),
                    jar.loadForRequest(okhttp3.HttpUrl.get(baseUrl + REFRESH_PATH)),
                    session == null ? null : session.tenantId(),
                    org == null ? null : org.toString(),
                    // §9 rule 9: an earlier session's refresh has no part in ending this one
                    inFlight != null && inFlight.generation() == generation ? inFlight.answer : null);
            inFlight = null;
            signOut();
            return departure;
        }
    }

    /**
     * Sets what runs, inside the same step, whenever the session's credentials are replaced or
     * refreshed (CONTRACT.md &sect;17.1 rule 9).
     *
     * @param action the action to run
     */
    public void onCredentialsChanged(Runnable action) {
        credentialsChanged = action;
    }

    /**
     * Starts a sign-in. A logout or close from here on stops it from being adopted.
     *
     * @return the sign-in to tag the request with
     */
    public SignIn beginSignIn() {
        synchronized (commitLock) {
            signInStarted = true;
            return new SignIn(endings, ++signInsStarted);
        }
    }

    /**
     * Makes a successful sign-in the session, in one step (CONTRACT.md &sect;9 rule 8): the earlier
     * session's cookies go, the response's cookies and CSRF token (or the device token) take their
     * place, and the generation moves.
     *
     * @param signIn      the sign-in being completed
     * @param deviceToken the &sect;6.1 device token, or {@code null} for a cookie session
     * @param record      what the caller stores about the new principal, run in the same step
     * @throws AuthError if a logout or close happened since the sign-in started, or a sign-in
     *                   started after it has been adopted; nothing changes
     */
    public void adopt(SignIn signIn, @Nullable String deviceToken, Runnable record) {
        synchronized (commitLock) {
            requireNotEnded(signIn);
            if (signIn.order() < lastAdopted) {
                throw new AuthError("a sign-in started after this one has already signed in; "
                        + "nothing was signed in by this one");
            }
            // rule l: an answer that carries no session replaces none
            if (deviceToken == null && !signIn.hasLiveAccessCookie()) {
                throw new AuthError("the sign-in was answered without an access token; nothing was "
                        + "signed in");
            }
            lastAdopted = signIn.order();
            principalTenant.set(null);
            generation++;
            CookieStore store = cookieManager.getCookieStore();
            for (HttpCookie cookie : List.copyOf(store.getCookies())) {
                String name = cookie.getName();
                if (name.equals(ACCESS_COOKIE) || name.equals(REFRESH_COOKIE) || name.equals("axiam_csrf")
                        || name.startsWith("axiam_op")) {
                    store.remove(null, cookie);
                }
            }
            okhttp3.HttpUrl url = signIn.url();
            if (url != null) {
                new okhttp3.JavaNetCookieJar(cookieManager).saveFromResponse(url, signIn.cookies());
            }
            csrfToken.set(signIn.csrfToken());
            adoptedAccessToken.set(deviceToken);
            principalScope.set(null);
            signedOut = false;
            String access = signIn.accessToken();
            // kept for a refresh after the cookie expired, even if nothing reads it before then
            lastAccess = deviceToken == null && access != null ? new Seen(generation, access) : null;
            credentialsChanged.run();
            record.run();
        }
    }

    /**
     * Runs {@code action} only while the session is still the one that existed at
     * {@code askedUnder}, atomically with any change of session.
     *
     * @param askedUnder a value {@link #sessionGeneration()} returned earlier
     * @param action     what to run
     */
    public void ifCurrent(long askedUnder, Runnable action) {
        synchronized (commitLock) {
            if (askedUnder == generation) {
                action.run();
            }
        }
    }

    /**
     * Refuses to go on with a sign-in that was overtaken: none of its further requests is sent, and
     * nothing may be continued from its challenge or pending setup (&sect;9 rules 9 and 10).
     *
     * @param signIn the sign-in
     * @throws AuthError if a logout or close happened since it started, or a sign-in started
     *                   after it has been adopted
     */
    public void requireWanted(SignIn signIn) {
        synchronized (commitLock) {
            requireNotEnded(signIn);
            if (signIn.order() < lastAdopted) {
                throw new AuthError("a sign-in started after this one has already signed in; "
                        + "nothing may be continued from this one");
            }
        }
    }

    private void requireNotEnded(SignIn signIn) {
        synchronized (commitLock) {
            if (signIn.endings() != endings) {
                throw new AuthError("logout or close happened while signing in; nothing was signed in");
            }
        }
    }

    /**
     * Whether a logout or close left this session with no credential of its own. A client
     * certificate is one.
     *
     * @return {@code true} when an authenticated call has nothing to authenticate with
     */
    public boolean isSignedOut() {
        return !clientCertificate && cachedAccessToken() == null && signedOut;
    }

    /** Records that this client authenticates its connections with a client certificate. */
    public void useClientCertificate() {
        clientCertificate = true;
    }

    /**
     * Adopts a &sect;6.1 device token as this session's credential (CONTRACT.md
     * &sect;6.1 rule 6), exactly as a completed login adopts its token —
     * except the server sets no cookie for this route, so this is the only way
     * a device token becomes the credential subsequent calls use.
     *
     * @param accessToken the device token's compact-serialized value
     */
    public void adoptAccessToken(String accessToken) {
        adoptedAccessToken.set(accessToken);
    }

    /**
     * Whether this session currently holds an adopted &sect;6.1 device token
     * rather than (or in place of) a cookie-jar-backed one.
     *
     * <p>{@code AuthInterceptor} reads this to withhold the {@code Cookie}
     * header entirely on every request while a device token is adopted — the
     * server reads {@code axiam_access} BEFORE {@code Authorization}, so a
     * cookie left over from an earlier session would otherwise silently win
     * and the request would run as that session's principal, not the device's.
     * {@code AuthAuthenticator} reads it to skip the &sect;9 refresh guard on a
     * device token's 401: there is no refresh token for it (&sect;6.1 rule 6),
     * so attempting one would be a wire call to a guard that has nothing to
     * spend.
     *
     * @return {@code true} while a device token is adopted
     */
    public boolean hasAdoptedAccessToken() {
        return adoptedAccessToken.get() != null;
    }

    /**
     * One manifest plan or apply of this client runs at a time (CONTRACT.md &sect;27.6.1).
     *
     * @return the lock a run holds
     */
    public java.util.concurrent.locks.ReentrantLock manifestGate() {
        return manifestGate;
    }

    /**
     * Drops the adopted token when its subject is {@code subject}: the server has ended it
     * (CONTRACT.md &sect;12.1, contract 1.76: a rotation of the account's secret). A change of
     * session; any other credential, and another subject's token, stay.
     *
     * @param subject the account whose tokens ended
     */
    public void dropAdoptedTokenOf(String subject) {
        synchronized (commitLock) {
            String adopted = adoptedAccessToken.get();
            Claims claims = adopted == null ? null : decodeUnverifiedClaims(adopted);
            if (claims == null || !subject.equalsIgnoreCase(claims.sub())) {
                return;
            }
            generation++;
            adoptedAccessToken.set(null);
            principalScope.set(null);
            principalTenant.set(null);
            credentialsChanged.run();
        }
    }

    /**
     * Drops a previously-adopted &sect;6.1 device token, if any, WITHOUT touching
     * the CSRF token or acting-tenant gate {@link #clear()} also resets — the
     * narrower reset {@code onCredentialChange} needs before adopting a
     * <em>different</em> credential of any kind, device token or not.
     */
    public void clearAdoptedAccessToken() {
        adoptedAccessToken.set(null);
    }

    /**
     * Local, unverified {@code exp}-claim check (no network round trip) —
     * used ONLY as a proactive-refresh hint by {@code AuthInterceptor}. The
     * interceptor hot path must never block on a full, signature-verifying
     * JWKS fetch ({@link JwksVerifier#verifyAccessToken(String, String)}).
     *
     * @param accessToken  the access token whose {@code exp} claim is checked
     * @param bufferMillis how many milliseconds before the token's actual
     *                     {@code exp} it should already be treated as near-expiry
     * @return {@code true} once wall-clock time is within {@code bufferMillis} of
     *         the token's {@code exp} claim; {@code false} if the token has no
     *         decodable {@code exp} claim (treated conservatively as not-yet-near,
     *         since this is only a proactive-refresh hint) or the buffer has not
     *         yet been reached
     */
    public boolean isNearExpiry(String accessToken, long bufferMillis) {
        Claims claims = decodeUnverifiedClaims(accessToken);
        if (claims == null || claims.exp() <= 0) {
            return false;
        }
        return System.currentTimeMillis() >= (claims.exp() * 1000L) - bufferMillis;
    }

    /** Resets locally-cached derived state after logout. The cookie jar itself
     * is cleared by the server's clear-cookie {@code Set-Cookie} response
     * headers, captured automatically by the shared {@link CookieManager}. */
    public void clear() {
        beginNewSession();
        csrfToken.set(null);
        principalScope.set(null);
        principalTenant.set(null);
        adoptedAccessToken.set(null);
    }

    /**
     * The tenant of the signed-in principal's record (CONTRACT.md &sect;5.2.2), as this session's
     * sign-in reported it.
     *
     * @return the tenant, or {@code null} when this session's sign-in named none
     */
    public @Nullable UUID principalTenantId() {
        return principalTenant.get();
    }

    /**
     * Records the principal's tenant; only from the record step of {@link #adopt}.
     *
     * @param tenant the tenant the sign-in reported
     */
    public void recordPrincipalTenant(UUID tenant) {
        principalTenant.set(tenant);
    }

    /**
     * Records what a just-completed login reported about the principal's reach
     * (CONTRACT.md &sect;5.2 rule 1). Read by {@code AxiamClient.actingTenant(UUID)}
     * to decide, client-side, whether a tenant switch is even worth asking the
     * server about.
     *
     * @param organizationLevel {@code LoginResult#organizationLevel()} off the
     *                          response that just completed
     * @param reachableTenantIds {@code PrincipalScope#reachableTenantIds()} off
     *                            the same response, or {@code null} when the
     *                            reach is unrestricted (or the server predates
     *                            contract 1.35)
     */
    public void recordPrincipalScope(
            boolean organizationLevel, @Nullable List<UUID> reachableTenantIds) {
        principalScope.set(new PrincipalScopeState(organizationLevel, reachableTenantIds));
    }

    /**
     * Forgets what was known about the principal's reach (CONTRACT.md &sect;5.2
     * rule 1). Every session-establishing path that does not report
     * {@code organization_level}/{@code reachable_tenant_ids} in the same shape a
     * password login does MUST call this rather than let a previous login's
     * scope silently keep gating a different principal.
     */
    public void resetPrincipalScope() {
        principalScope.set(null);
    }

    /**
     * What is currently known about the signed-in principal's reach, or
     * {@code null} when this session holds no login result to gate on.
     *
     * @return the last-recorded scope, or {@code null}
     */
    public @Nullable PrincipalScopeState principalScope() {
        return principalScope.get();
    }

    /**
     * Evicts the session cookies from the shared jar, in addition to
     * {@link #clear()}.
     *
     * <p>The ordinary way a cookie leaves the jar is the server expiring it,
     * which is exactly what is unavailable to the one caller here: the
     * {@code M2} mismatch in {@code AxiamClient.loginSrp}, where the response
     * came from an endpoint that has just failed to prove it holds the
     * account's verifier. CONTRACT.md &sect;23.3 rule 6 requires the session
     * discarded "including any cookies the response set", so the client
     * evicts them itself rather than trusting the other side to.
     */
    public void discardSessionCookies() {
        clear();
        CookieStore store = cookieManager.getCookieStore();
        for (HttpCookie cookie : List.copyOf(store.get(baseUri))) {
            store.remove(baseUri, cookie);
        }
    }

    private @Nullable String cookieValue(String name) {
        List<HttpCookie> cookies = cookieManager.getCookieStore().get(baseUri);
        for (HttpCookie cookie : cookies) {
            if (cookie.getName().equals(name)) {
                return cookie.getValue();
            }
        }
        return null;
    }

    /**
     * Performs {@code POST /api/v1/auth/refresh} (CONTRACT.md &sect;1). Body
     * carries the tenant/org UUIDs resolved from the CURRENT access token's
     * claims (unverified decode) — the real {@code RefreshRequest} handler
     * requires both as non-optional UUIDs. Runs through the SDK's shared
     * OkHttpClient; the refresh path is special-cased in
     * {@code AuthInterceptor}/{@code AuthAuthenticator} so this call can
     * never recursively trigger a nested refresh.
     *
     * @return the newly issued {@link TokenPair} — the fresh access token, the
     *         fresh refresh token (empty string if the response does not resend
     *         one), and the expiry epoch millis derived from the new access
     *         token's {@code exp} claim (falling back to "now" if undecodable)
     * @throws AuthError    if no access token / tenant_id / org_id can be
     *                       resolved, or the server rejects the refresh
     *                       (&sect;9.3: propagated as-is, no retry)
     * @throws NetworkError on request encode/transport failure
     */
    public TokenPair doHttpRefresh() {
        return doHttpRefresh(null);
    }

    /**
     * As {@link #doHttpRefresh()}, additionally tagging the request with {@code
     * actingTenant} when non-null (CONTRACT.md &sect;5.2 rule 1 / &sect;5.2.2 rule 4,
     * contract 1.51) — {@code refresh()} carries {@code X-Axiam-Tenant} exactly as every
     * other authenticated {@code /api/v1} call this client sends does, the header
     * "sent as normal" rather than cleared for this call.
     *
     * @param actingTenant the tenant this handle acts on, or {@code null} for none
     * @return the newly issued {@link TokenPair}
     */
    public TokenPair doHttpRefresh(@Nullable UUID actingTenant) {
        return doHttpRefresh(actingTenant, sessionGeneration());
    }

    /**
     * As {@link #doHttpRefresh(UUID)}, on behalf of the session that existed at {@code askedUnder}:
     * nothing is sent once that session has been replaced or ended, the check being the last step
     * before the send (CONTRACT.md &sect;9 rule 8).
     *
     * @param actingTenant the tenant this handle acts on, or {@code null} for none
     * @param askedUnder   the {@link #sessionGeneration()} of the caller that needs the refresh
     * @return the newly issued {@link TokenPair}
     */
    public TokenPair doHttpRefresh(@Nullable UUID actingTenant, long askedUnder) {
        RefreshAttempt attempt = new RefreshAttempt(askedUnder);
        requireSameSession(askedUnder);
        String observedAccess = refreshableAccessToken();
        if (observedAccess == null) {
            throw new AuthError("no access token to refresh — call login() first");
        }
        Claims observedClaims = decodeUnverifiedClaims(observedAccess);
        if (observedClaims == null || observedClaims.tenantId() == null) {
            throw new AuthError("tenant_id could not be resolved; login() must succeed before refresh()");
        }
        UUID tenantUuid = parseUuidOrThrow(observedClaims.tenantId(), "tenant_id");
        UUID orgUuid = resolveOrgId(observedClaims);
        if (orgUuid == null) {
            throw new AuthError("org_id could not be resolved; login() must succeed before refresh() "
                    + "— supply orgId()/orgSlug() or call login() first");
        }

        ObjectNode body = MAPPER.createObjectNode();
        body.put("tenant_id", tenantUuid.toString());
        body.put("org_id", orgUuid.toString());

        byte[] payload;
        try {
            payload = MAPPER.writeValueAsBytes(body);
        } catch (IOException e) {
            throw new NetworkError("failed to encode refresh request: " + e.getMessage(), e);
        }

        Request.Builder requestBuilder = new Request.Builder()
                .url(baseUrl + REFRESH_PATH)
                .tag(RefreshAttempt.class, attempt)
                .post(new OneShotRequestBody(RequestBody.create(payload, JSON)));
        if (actingTenant != null) {
            requestBuilder.tag(io.axiam.sdk.internal.ActingTenantTag.class,
                    new io.axiam.sdk.internal.ActingTenantTag(actingTenant));
        }
        Request request = requestBuilder.build();

        OkHttpClient client = httpClient.get();
        if (client == null) {
            throw new IllegalStateException("SessionState.attachHttpClient() was never called");
        }

        try (Response response = withDeadline(client, request).execute()) {
            if (!response.isSuccessful()) {
                // an earlier session's failure is not this one's: its waiters get the AuthError
                requireSameSession(askedUnder);
                // §9.3: no retry — RefreshGuard propagates this as-is to every waiter.
                throw ErrorMapper.fromHttpStatus(response.code(), "token refresh failed", response);
            }
            String newAccess = cookieValue(ACCESS_COOKIE);
            if (newAccess == null) {
                throw new AuthError("refresh response did not set the axiam_access cookie");
            }
            String newRefresh = cookieValue(REFRESH_COOKIE);
            Claims newClaims = decodeUnverifiedClaims(newAccess);
            long expiresAtEpochMs = newClaims != null && newClaims.exp() > 0
                    ? newClaims.exp() * 1000L
                    : System.currentTimeMillis();
            // Read after the cookies: a newer session's token is never handed out as this one's.
            requireSameSession(askedUnder);
            return new TokenPair(newAccess, newRefresh == null ? "" : newRefresh, expiresAtEpochMs);
        } catch (IOException e) {
            requireSameSession(askedUnder);
            throw new NetworkError("refresh request failed: " + e.getMessage(), e);
        }
    }

    /** One refresh call: the session it was started for, and what it was answered. */
    private static final class RefreshAttempt {
        private final long generation;
        private final java.util.concurrent.CompletableFuture<Departure.Answer> answer =
                new java.util.concurrent.CompletableFuture<>();

        RefreshAttempt(long generation) {
            this.generation = generation;
        }

        long generation() {
            return generation;
        }
    }

    /**
     * How many times this session has been replaced or ended. A refresh started under an older
     * value is discarded (CONTRACT.md &sect;9 rule 8).
     *
     * @return the current value
     */
    public long sessionGeneration() {
        synchronized (commitLock) {
            return generation;
        }
    }

    /** Marks the session as replaced or ended: a login, a logout or a close. */
    public void beginNewSession() {
        synchronized (commitLock) {
            generation++;
        }
    }

    private void settled(RefreshAttempt attempt) {
        synchronized (commitLock) {
            if (inFlight == attempt) {
                inFlight = null;
            }
        }
    }

    /**
     * The whole-call deadline of a client: its call timeout, or else its three phase timeouts
     * together. A phase timeout alone does not end a body that trickles.
     *
     * @param client the client
     * @return the deadline in milliseconds, or {@code 0} for none
     */
    public static long totalTimeoutMillis(OkHttpClient client) {
        if (client.callTimeoutMillis() > 0 || client.readTimeoutMillis() == 0) {
            return client.callTimeoutMillis();
        }
        return (long) client.connectTimeoutMillis() + client.readTimeoutMillis() + client.writeTimeoutMillis();
    }

    /**
     * A call on {@code client} bounded by {@link #totalTimeoutMillis}.
     *
     * @param client  the client
     * @param request the request
     * @return the call, not yet executed
     */
    public okhttp3.Call withDeadline(OkHttpClient client, Request request) {
        okhttp3.Call call = client.newCall(request);
        call.timeout().timeout(totalTimeoutMillis(client), java.util.concurrent.TimeUnit.MILLISECONDS);
        return call;
    }

    private void requireSameSession(long askedUnder) {
        if (askedUnder != sessionGeneration()) {
            throw new AuthError("the session changed (login, logout or close); the request made for the "
                    + "earlier session is not sent, and its result is discarded");
        }
    }

    /**
     * The one place a response's cookies and CSRF token are stored (CONTRACT.md &sect;9 rule 8); the
     * client's cookie jar only reads. It runs below OkHttp's own cookie handling, immediately around
     * the exchange:
     *
     * <ul>
     * <li>a refresh, a replay, a request of a several-request operation and a request that names an
     * id of its session (&sect;27.4 rule 3) are not sent once their session is gone, nor is a request of a sign-in once a logout, a close or a later sign-in
     * has overtaken it;</li>
     * <li>a sign-in's answer is held for {@link #adopt};</li>
     * <li>any other answer is stored only while the session it was asked for is current.</li>
     * </ul>
     *
     * @param chain the OkHttp chain
     * @return the response, unchanged
     * @throws IOException if the exchange fails
     */
    public okhttp3.Response guardSessionCookies(okhttp3.Interceptor.Chain chain) throws IOException {
        okhttp3.Request request = chain.request();
        RefreshAttempt attempt = request.tag(RefreshAttempt.class);
        SignIn signIn = request.tag(SignIn.class);
        SessionTag sent = request.tag(SessionTag.class);
        if (request.tag(Detached.class) != null) {
            return chain.proceed(request); // a logout's own requests touch nothing here
        }
        if (signIn != null) {
            requireWanted(signIn);
        } else if (attempt == null && sent != null && sent.required()) {
            requireSameSession(sent.generation());
        }
        long askedUnder = attempt != null ? attempt.generation()
                : sent != null ? sent.generation() : sessionGeneration();
        if (attempt != null) {
            synchronized (commitLock) {
                requireSameSession(attempt.generation());
                inFlight = attempt; // sent: a logout from here on waits for it
            }
        }

        okhttp3.Response response;
        try {
            response = chain.proceed(request);
        } catch (IOException | RuntimeException e) {
            if (attempt != null) {
                settled(attempt);
                attempt.answer.completeExceptionally(e);
            }
            throw e;
        }

        if (signIn != null) {
            signIn.hold(response);
            return response;
        }
        okhttp3.HttpUrl url = response.request().url();
        List<okhttp3.Cookie> cookies = okhttp3.Cookie.parseAll(url, response.headers());
        String csrf = response.header("X-CSRF-Token");
        synchronized (commitLock) {
            if (attempt != null) {
                settled(attempt);
                attempt.answer.complete(new Departure.Answer(response.code(), cookies, csrf));
            }
            if (askedUnder != generation) {
                return response;
            }
            if (!cookies.isEmpty()) {
                new okhttp3.JavaNetCookieJar(cookieManager).saveFromResponse(url, cookies);
            }
            if (csrf != null && isBaseOrigin(url)) {
                csrfToken.set(csrf);
            }
            boolean setsSession = false;
            for (okhttp3.Cookie cookie : cookies) {
                if (cookie.name().equals(ACCESS_COOKIE) || cookie.name().equals(REFRESH_COOKIE)) {
                    setsSession = true;
                }
            }
            if (attempt == null && setsSession) {
                generation++; // cookies re-issued outside a refresh: a refresh in flight is stale
            }
            if (setsSession || (attempt != null && response.isSuccessful())) {
                for (okhttp3.Cookie cookie : cookies) {
                    if (cookie.name().equals(ACCESS_COOKIE) && !cookie.value().isEmpty()) {
                        lastAccess = new Seen(generation, cookie.value());
                    }
                }
                credentialsChanged.run();
            }
        }
        return response;
    }

    private @Nullable UUID resolveOrgId(Claims fallbackClaims) {
        if (configuredOrgId != null) {
            return configuredOrgId;
        }
        if (fallbackClaims.orgId() != null) {
            try {
                return UUID.fromString(fallbackClaims.orgId());
            } catch (IllegalArgumentException ignored) {
                // fall through — no usable org_id
            }
        }
        return null;
    }

    private static UUID parseUuidOrThrow(String value, String claimName) {
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new AuthError(claimName + " claim is not a valid UUID");
        }
    }

    // ------------------------------------------------------------------
    // Unverified JWT payload decode (tenant_id/org_id/jti/scope/exp
    // resolution ONLY — mirrors sdks/go's decodeUnverifiedClaims). NOT a
    // substitute for JwksVerifier's signature verification.
    // ------------------------------------------------------------------

    /**
     * The subset of access-token claims this class needs, decoded WITHOUT
     * verifying the signature. {@code roles} comes from the
     * {@code roles} claim alone (CONTRACT.md &sect;10, contract 1.68; JAV-R1-1) and is never
     * derived from the {@code scope} claim: an OAuth2 scope is a grant, not a role.
     *
     * @param sub      the token subject (user id) from the {@code sub} claim, or {@code null} if absent
     * @param tenantId the resolved tenant UUID string from the {@code tenant_id} claim, or {@code null} if absent
     * @param orgId    the resolved organization UUID string from the {@code org_id} claim, or {@code null} if absent
     * @param jti      the JWT id from the {@code jti} claim (used as the refresh {@code session_id}), or {@code null} if absent
     * @param roles    the strings of the {@code roles} claim; empty (never {@code null}) when the claim is absent, is not a JSON array, or holds a non-string member. Never filled from {@code scope}
     * @param exp      the {@code exp} claim as epoch seconds, or {@code 0} if absent
     */
    public record Claims(@Nullable String sub, @Nullable String tenantId, @Nullable String orgId,
                          @Nullable String jti, List<String> roles, long exp) {
    }

    /**
     * Decodes {@code token}'s claims WITHOUT verifying its signature (see {@link Claims}).
     *
     * @param token a compact-serialized JWT
     * @return the decoded claims, or {@code null} if {@code token} is malformed
     *         (wrong segment count, unparseable Base64url, or invalid JSON)
     */
    public static @Nullable Claims decodeUnverifiedClaims(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            return null;
        }
        byte[] payloadBytes;
        try {
            payloadBytes = Base64.getUrlDecoder().decode(padBase64Url(parts[1]));
        } catch (IllegalArgumentException e) {
            return null;
        }
        JsonNode node;
        try {
            node = MAPPER.readTree(payloadBytes);
        } catch (IOException e) {
            return null;
        }
        List<String> roles = rolesClaim(node);
        long exp = node.hasNonNull("exp") ? node.get("exp").asLong() : 0L;
        return new Claims(textOrNull(node, "sub"), textOrNull(node, "tenant_id"), textOrNull(node, "org_id"),
                textOrNull(node, "jti"), roles, exp);
    }

    /** The {@code roles} claim as a list; empty unless it is a JSON array of strings (fail closed). */
    private static List<String> rolesClaim(JsonNode node) {
        JsonNode raw = node.get("roles");
        if (raw == null || !raw.isArray()) {
            return List.of();
        }
        List<String> out = new java.util.ArrayList<>(raw.size());
        for (JsonNode item : raw) {
            if (!item.isTextual()) {
                return List.of();
            }
            out.add(item.asText());
        }
        return List.copyOf(out);
    }

    private static @Nullable String textOrNull(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private static String padBase64Url(String s) {
        int rem = s.length() % 4;
        return rem == 0 ? s : s + "====".substring(rem);
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    /**
     * The organization UUID this session can address, or {@code null}.
     *
     * <p>The client's configured {@code orgId} first, then the live access
     * token's {@code org_id} claim. A configured value outranks the claim so
     * that naming an organization on the builder is a decision rather than a
     * hint, and an unparseable claim reads as no claim: a malformed UUID cannot
     * go into a path, and pretending otherwise turns a local refusal into a
     * server-side 404.
     *
     * @return the resolved organization UUID, or {@code null} if none is available
     */
    public @Nullable UUID resolvedOrgId() {
        UUID configured = configuredOrgId();
        return configured != null ? configured : claim(true);
    }

    /**
     * The tenant UUID this session can address, or {@code null}.
     *
     * <p>Read from the live access token's {@code tenant_id} claim. The
     * client's configured tenant identifier is deliberately not consulted: it
     * is a slug as often as a UUID (CONTRACT.md &sect;5), and resolving a slug
     * would take a wire call the caller did not ask for.
     *
     * @return the resolved tenant UUID, or {@code null} if none is available
     */
    public @Nullable UUID resolvedTenantId() {
        return claim(false);
    }

    /**
     * {@link #resolvedOrgId()}, with the session it was taken from unless it is the configured one.
     *
     * @return the id, or {@code null} if none is available
     */
    public @Nullable ScopeId orgScope() {
        UUID configured = configuredOrgId();
        return configured != null ? new ScopeId(configured, null) : ofSession(() -> claim(true));
    }

    /**
     * {@link #resolvedTenantId()}, with the session it was taken from.
     *
     * @return the id, or {@code null} if none is available
     */
    public @Nullable ScopeId tenantScope() {
        return ofSession(() -> claim(false));
    }

    /**
     * {@link #principalTenantId()}, with the session it was taken from.
     *
     * @return the id, or {@code null} if this session's sign-in named none
     */
    public @Nullable ScopeId principalTenantScope() {
        return ofSession(this::principalTenantId);
    }

    /** Reads an id and the generation it belongs to in one step. */
    private @Nullable ScopeId ofSession(java.util.function.Supplier<@Nullable UUID> read) {
        synchronized (commitLock) {
            UUID id = read.get();
            return id == null ? null : new ScopeId(id, generation);
        }
    }

    /** Reads the org or tenant UUID out of the live access token's claims. */
    private @Nullable UUID claim(boolean org) {
        String token = refreshableAccessToken();
        if (token == null) {
            return null;
        }
        Claims claims = decodeUnverifiedClaims(token);
        if (claims == null) {
            return null;
        }
        String raw = org ? claims.orgId() : claims.tenantId();
        if (raw == null) {
            return null;
        }
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
