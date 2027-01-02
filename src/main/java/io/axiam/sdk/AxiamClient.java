package io.axiam.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.nimbusds.jwt.JWTClaimsSet;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ErrorMapper;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.OAuthProtocolError;
import io.axiam.sdk.internal.DiscoveryCache;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.internal.DecisionMemo;
import io.axiam.sdk.internal.RefreshGuard;
import io.axiam.sdk.internal.TelemetryDispatcher;
import io.axiam.sdk.telemetry.TelemetryEvent;
import io.axiam.sdk.webauthn.WebauthnChallenge;
import io.axiam.sdk.webauthn.WebauthnCredential;
import io.axiam.sdk.webauthn.WebauthnLoginResult;
import io.axiam.sdk.webauthn.WebauthnWorkspace;
import io.axiam.sdk.telemetry.TelemetryHook;
import io.axiam.sdk.internal.Retry;
import io.axiam.sdk.internal.Departure;
import io.axiam.sdk.internal.AuthzLimits;
import io.axiam.sdk.internal.Detached;
import io.axiam.sdk.internal.OperationPin;
import io.axiam.sdk.internal.SessionState;
import io.axiam.sdk.internal.SignIn;
import io.axiam.sdk.internal.SingleFlight;
import io.axiam.sdk.oidc.AuthorizationRequest;
import io.axiam.sdk.oidc.DeviceAuthorization;
import io.axiam.sdk.oidc.ExchangedToken;
import io.axiam.sdk.oidc.FederationProvider;
import io.axiam.sdk.oidc.FederationProviderList;
import io.axiam.sdk.oidc.RequestedPermission;
import io.axiam.sdk.oidc.RequestingPartyToken;
import io.axiam.sdk.oidc.ResourceSet;
import io.axiam.sdk.oidc.IdTokenClaims;
import io.axiam.sdk.oidc.MtlsEndpointAliases;
import io.axiam.sdk.oidc.IdTokenValidator;
import io.axiam.sdk.oidc.IntrospectionResult;
import io.axiam.sdk.grpc.GrpcAuthzClient;
import io.axiam.sdk.oidc.RptPermission;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.oidc.OidcOperations;
import io.axiam.sdk.oidc.OidcPkce;
import io.axiam.sdk.oidc.OidcTokenSet;
import io.axiam.sdk.oidc.ProviderNonce;
import io.axiam.sdk.oidc.PushedAuthorizationRequest;
import io.axiam.sdk.oidc.SsoCompleteResult;
import io.axiam.sdk.oidc.SsoStartResult;
import io.axiam.sdk.oidc.VerifiedLogoutToken;
import io.axiam.sdk.account.LinkableProvider;
import io.axiam.sdk.account.LinkedProvider;
import io.axiam.sdk.account.MfaEnrollment;
import io.axiam.sdk.account.MyProviderLinks;
import io.axiam.sdk.account.PasswordResetConfirmation;
import io.axiam.sdk.account.PasswordResetContext;
import io.axiam.sdk.account.PasswordResetRequest;
import io.axiam.sdk.account.ProviderLinkResult;
import io.axiam.sdk.account.ProviderLinkStart;
import io.axiam.sdk.account.ProviderLinkOffer;
import io.axiam.sdk.account.ProviderLinkStepUp;
import io.axiam.sdk.account.ProviderNativeLinkStart;
import io.axiam.sdk.opaque.KsfParams;
import io.axiam.sdk.opaque.LoginExchange;
import io.axiam.sdk.opaque.Opaque;
import io.axiam.sdk.opaque.OpaqueEnrollment;
import io.axiam.sdk.opaque.OpaqueMode;
import io.axiam.sdk.opaque.RegistrationExchange;

import okhttp3.java.net.cookiejar.JavaNetCookieJar;
import okhttp3.FormBody;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;

import org.jspecify.annotations.Nullable;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The AXIAM Java SDK's public REST entry point (CONTRACT.md &sect;1&ndash;&sect;6,
 * &sect;9). {@link #builder(String, String)} is the ONLY construction path —
 * {@code tenantId} is a required, positional argument (SC#1); there is no
 * no-arg builder factory.
 *
 * <p>Owns exactly ONE {@link RefreshGuard}, ONE {@link SessionState}, and ONE
 * {@link JwksVerifier} per client — shared by the REST interceptor/
 * authenticator here and, by future plans, the gRPC transport (D-07/D-08:
 * "one guard"). Package-internal accessors ({@link #refreshGuard()},
 * {@link #tenantId()}, {@link #baseUrl()}, {@link #okHttpClient()},
 * {@link #customCa()}, {@link #session()}) expose this seam without
 * requiring the gRPC plan (20-08) or the examples (20-09) to edit this
 * class.
 */
public final class AxiamClient implements AutoCloseable, OidcOperations {

    private static final String LOGIN_PATH = "/api/v1/auth/login";
    private static final String MFA_VERIFY_PATH = "/api/v1/auth/mfa/verify";

    // CONTRACT.md §24 — WebAuthn / passkeys.
    /** Only the first few KB of a §24.4 rule 1 attestation-policy body are read. */
    private static final long MAX_POLICY_MESSAGE_PEEK_BYTES = 8192;

    private static final String WEBAUTHN_REGISTER_START_PATH = "/api/v1/auth/webauthn/register/start";
    private static final String WEBAUTHN_STEP_UP_START_PATH = "/api/v1/auth/webauthn/step-up/start";
    private static final String WEBAUTHN_REGISTER_FINISH_PATH = "/api/v1/auth/webauthn/register/finish";
    private static final String WEBAUTHN_AUTH_START_PATH = "/api/v1/auth/webauthn/authenticate/start";
    private static final String WEBAUTHN_AUTH_FINISH_PATH = "/api/v1/auth/webauthn/authenticate/finish";
    private static final String WEBAUTHN_DISCOVERABLE_START_PATH =
            "/api/v1/auth/webauthn/authenticate/discoverable/start";
    private static final String WEBAUTHN_DISCOVERABLE_FINISH_PATH =
            "/api/v1/auth/webauthn/authenticate/discoverable/finish";
    // Contract 1.45 — §24.1's session-less pair; single source of truth is
    // SessionState, which AuthInterceptor also reads to withhold this
    // client's session credential from these two.
    private static final String WEBAUTHN_SETUP_REGISTER_START_PATH =
            SessionState.WEBAUTHN_SETUP_REGISTER_START_PATH;
    private static final String WEBAUTHN_SETUP_REGISTER_FINISH_PATH =
            SessionState.WEBAUTHN_SETUP_REGISTER_FINISH_PATH;

    // CONTRACT.md §25 — account lifecycle and MFA enrolment.
    private static final String MFA_ENROLL_PATH = "/api/v1/auth/mfa/enroll";
    private static final String MFA_CONFIRM_PATH = "/api/v1/auth/mfa/confirm";
    private static final String MFA_SETUP_ENROLL_PATH = "/api/v1/auth/mfa/setup/enroll";
    private static final String MFA_SETUP_CONFIRM_PATH = "/api/v1/auth/mfa/setup/confirm";
    private static final String VERIFY_EMAIL_PATH = "/api/v1/auth/verify-email";
    private static final String RESEND_VERIFICATION_PATH = "/api/v1/auth/resend-verification";
    private static final String RESEND_OWN_VERIFICATION_PATH =
            "/api/v1/users/me/resend-verification";
    private static final String RESET_PATH = "/api/v1/auth/reset";
    private static final String RESET_CONFIRM_PATH = "/api/v1/auth/reset/confirm";
    private static final String RESET_CONTEXT_PATH = "/api/v1/auth/reset/context";
    private static final String OPAQUE_REGISTER_START_PATH = "/api/v1/auth/opaque/register/start";
    private static final String OPAQUE_LOGIN_START_PATH = "/api/v1/auth/opaque/login/start";
    private static final String OPAQUE_LOGIN_FINISH_PATH = "/api/v1/auth/opaque/login/finish";
    private static final String LOGOUT_PATH = "/api/v1/auth/logout";
    private static final String CHECK_PATH = "/api/v1/authz/check";
    private static final String BATCH_CHECK_PATH = "/api/v1/authz/check/batch";

    // CONTRACT.md §12 OIDC/SSO relying-party helpers.
    private static final String DISCOVERY_PATH = "/.well-known/openid-configuration";
    private static final String SSO_START_PATH = "/api/v1/auth/federation/oidc/start";
    private static final String SSO_CALLBACK_PATH = "/api/v1/auth/federation/oidc/callback";
    // Contract 1.38's public "Sign in with X" surface.
    private static final String SSO_PROVIDERS_PATH = "/api/v1/auth/federation/providers";
    private static final String SSO_OAUTH2_START_PATH = "/api/v1/auth/federation/oauth2/start";
    private static final String SSO_OAUTH2_CALLBACK_PATH = "/api/v1/auth/federation/oauth2/callback";
    private static final String SSO_HANDOFF_PATH = "/api/v1/auth/federation/handoff";
    /** §12.3 rule 6 floor: the discovery cache TTL is never allowed below 5 minutes. */
    private static final long MIN_OIDC_DISCOVERY_TTL_MILLIS = 300_000L;
    /** The eight query parameters {@code oidcBegin} owns (§12.1 rule 5); {@code extraParams} may not override these. */
    private static final Set<String> RESERVED_AUTHORIZE_PARAMS = Set.of(
            "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
            "code_challenge", "code_challenge_method");
    /** The query / form parameter carrying {@code idp_hint} (§12.1, contract 1.65); there is no {@code kc_idp_hint} alias. */
    private static final String IDP_HINT_PARAM = "axiam_idp_hint";
    /** §12.1 {@code idp_hint} rule 2: the longest hint, in UTF-8 bytes. */
    private static final int MAX_IDP_HINT_BYTES = 256;
    /** §37: the grant type of a native sign-in with a provider ID token. */
    private static final String PROVIDER_ID_TOKEN_GRANT = "urn:axiam:params:oauth:grant-type:provider-id-token";
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final String baseUrl;
    private final String tenantId;
    private final byte @Nullable [] customCaPem;
    private final OkHttpClient httpClient;
    private final RefreshGuard refreshGuard;
    private final JwksVerifier jwksVerifier;
    /** The §6.1 client identity, kept only to hand to a same-origin JWKS fetch. */
    private final byte @Nullable [] clientCertPem;
    private final byte @Nullable [] clientKeyPem;
    private final SessionState session;


    // CONTRACT.md §12 OIDC/SSO relying-party state — see the Builder's
    // oidcClientId/oidcClientSecret/oidcDiscoveryTtl/oidcClockSkew.
    private final @Nullable String oidcClientId;
    private final @Nullable Sensitive oidcClientSecret;
    private final @Nullable Integer oidcClockSkewSec;
    /** What a logout token's times are judged by; replaced only by tests in this package. */
    java.time.Clock logoutClock = java.time.Clock.systemUTC();
    private final DiscoveryCache<OidcConfiguration> oidcDiscoveryCache;
    private final @Nullable String oidcExpectedIssuer;
    private final Map<String, JwksVerifier> oidcJwksVerifiers = new ConcurrentHashMap<>();

    /**
     * §16.1 disable switch. There is deliberately no field for the attempt cap,
     * base delay or delay cap: §16.1 forbids raising them above the contract's
     * values, and eleven SDKs agreeing on one table is the point.
     */
    private final boolean retryEnabled;

    /** §17 decision memo. Disabled unless the builder was given a TTL. */
    private final DecisionMemo<AccessResult> decisionMemo;

    /** §19 telemetry dispatcher. Inert unless a hook was installed. */
    private final TelemetryDispatcher telemetry;

    /**
     * Whether this client was built with a &sect;6.1 mTLS identity
     * ({@code clientCertificate(...)}), and so whether CONTRACT.md &sect;21.3
     * rule 2 applies to the calls it makes.
     *
     * <p>The identity is configured once and presented on every request, so
     * "is this call going over mutual TLS" has a whole-client answer here
     * rather than a per-call one.
     */
    private final boolean presentsClientCertificate;

    /**
     * CONTRACT.md &sect;6.2 rule 4: whether this client's REST context offers
     * {@code X25519MLKEM768}. Read from the context it built, which is the one every REST request
     * uses, an {@link Builder#httpClient} override included (its socket factory is replaced).
     */
    private final boolean restOffersPostQuantumKex;

    /**
     * {@link #httpClient} without the session: no cookie jar, no
     * {@code AuthInterceptor}/{@code AuthAuthenticator}, no redirects, no
     * OkHttp connection-failure retry (CONTRACT.md &sect;28.12.2 rule 3).
     * Same TLS configuration and connection pool.
     */
    private final OkHttpClient sessionlessHttpClient;

    /**
     * {@link #httpClient} with every second route to the server off: OkHttp's
     * silent connection-failure retry, the {@code 401} authenticator and redirect
     * following. Every request decoration is kept, but a request is put on the
     * wire at most once (CONTRACT.md &sect;33.7 rule 1, {@code cibaInitiate};
     * &sect;34.2 P11 &mdash; a {@code 307} would re-send the POST elsewhere).
     */
    private final OkHttpClient sendOnceHttpClient;
    /** The client the device and CIBA polls use: OkHttp's silent replay of a POST is off, so the §16 runner alone counts attempts (§16.1: three in total). */
    private final OkHttpClient pollHttpClient;
    /** {@link #httpClient} without OkHttp's silent re-send: every request that must go out once. */
    private final OkHttpClient writeHttpClient;
    /**
     * The client every {@code /oauth2/*} form POST rides: {@link #httpClient} with redirects off
     * (CONTRACT.md &sect;12.1 rule 3 -- a {@code 3xx} is a {@link io.axiam.sdk.errors.NetworkError}, never followed, so a
     * {@code refresh_token} or {@code client_secret} in the body cannot be replayed to another host).
     */
    private final OkHttpClient oauth2HttpClient;

    /** §18 shutdown flag, read on every operation. */
    private final AtomicBoolean closed = new AtomicBoolean(false);

    /**
     * {@code true} only for the handle {@link Builder#build()} produced — {@code false} for
     * every handle {@link #actingTenant(UUID)}/{@link #clearActingTenant()} returned. Guards
     * {@link #close()}'s shared-resource teardown: {@link #httpClient} and everything it owns
     * (connection pool, dispatcher executor) are shared across every handle over one session, so
     * only the handle that actually built them may shut them down. A rebound handle's
     * {@link #close()} still flips its OWN {@link #closed} flag (so ITS {@link #ensureOpen()}
     * starts refusing calls), but leaves the shared transport running for every other handle.
     */
    private final boolean isPrimaryHandle;
    /**
     * CONTRACT.md &sect;9: the {@code oidc_refresh} single-flight, keyed PER refresh token and effective
     * tenant — the key is a SHA-256 digest, never the raw token. Each flight owns its outcome holder and
     * vacates its key once published, so the map does not grow. Built by the primary handle and shared by
     * every {@link #actingTenant(UUID)}/{@link #clearActingTenant()} handle over the same session, so the same
     * token and resolved tenant from two handles at once is one flight and one wire call.
     */
    private final SingleFlight<OidcTokenSet> oidcRefreshFlights;

    /**
     * Runs the leader's wire call for {@link #oidcRefreshAsync(Sensitive)}. Async callers join on their
     * own thread and get a future; only a flight's leader takes a thread here, and none ever blocks on
     * another flight, so distinct tokens are never starved by a burst of the same one. Shared with the
     * rebound handles like {@link #httpClient}, and shut down only when the primary handle closes.
     */
    private final java.util.concurrent.ExecutorService oidcRefreshExecutor;

    private static java.util.concurrent.ExecutorService newOidcRefreshExecutor() {
        return java.util.concurrent.Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, "axiam-oidc-refresh");
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Number of live {@code oidc_refresh} flights; test seam. */
    int oidcRefreshSlotCount() {
        return oidcRefreshFlights.size();
    }

    /** Callers that have claimed a live flight (leaders and joiners); test seam. */
    int oidcRefreshUsers() {
        return oidcRefreshFlights.callers();
    }

    /** The (digest) keys of the live flights; test seam. */
    java.util.Set<String> oidcRefreshSlotKeys() {
        return oidcRefreshFlights.keys();
    }

    /** The {@code oidc_refresh} single-flight itself, for its publish/vacate hooks; test seam. */
    SingleFlight<OidcTokenSet> oidcRefreshFlight() {
        return oidcRefreshFlights;
    }

    /** SHA-256 over the canonical (lower-case hyphenated) tenant, a separator that cannot occur in it, and the token. */
    private static String oidcRefreshKey(UUID tenant, Sensitive refreshToken) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            md.update(tenant.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update(refreshToken.expose().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(md.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    /**
     * CONTRACT.md &sect;5.2 rule 1 (contract 1.51) — the tenant THIS handle acts on,
     * or {@code null} when none was set. Scoped to the handle, not the shared
     * {@link #session}: {@link #actingTenant(UUID)} returns a NEW {@code AxiamClient}
     * over the same session rather than mutating this one, so two handles acting on
     * two tenants cannot race to overwrite each other's header between deciding and
     * sending it. REST-only ({@link #management()} and {@link #checkAccess}/
     * {@link #batchCheck} carry it; the gRPC interceptor sends no acting-tenant
     * metadata and never will — see &sect;5.2 rule 1's own text on why).
     */
    private final @Nullable UUID actingTenant;

    /**
     * The ONLY construction path (SC#1) — {@code tenantId} is required and
     * positional; there is no no-arg builder factory reachable from this
     * class. A blank {@code tenantId} is a runtime guard backing the
     * compile-time guarantee (this factory is the sole way to obtain a
     * {@link Builder}, whose constructor is private).
     *
     * @param baseUrl  the AXIAM server's base URL (e.g. {@code "https://axiam.example.com"})
     * @param tenantId the tenant identifier (CONTRACT.md &sect;5); required, never {@code null}/blank
     * @return a new {@link Builder} for further configuration
     * @throws AuthError if {@code tenantId} is {@code null} or blank
     *                    (CONTRACT.md &sect;5 — AXIAM is multi-tenant, there
     *                    is no default tenant)
     */
    public static Builder builder(String baseUrl, @Nullable String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new AuthError("tenantId is required — AXIAM is multi-tenant "
                    + "and there is no default tenant (CONTRACT.md §5)");
        }
        return new Builder(baseUrl, tenantId);
    }

    /** Fluent builder for {@link AxiamClient} — the ONLY construction path (SC#1);
     * obtain an instance via {@link AxiamClient#builder(String, String)}, never directly. */
    public static final class Builder {
        private final String baseUrl;
        private final String tenantId;
        private @Nullable String orgSlug;
        private @Nullable UUID orgId;
        private byte @Nullable [] customCaPem;
        private byte @Nullable [] clientCertPem;
        private byte @Nullable [] clientKeyPem;
        private @Nullable OkHttpClient overrideHttpClient;
        private Duration connectTimeout = Duration.ofSeconds(10);
        private Duration readTimeout = Duration.ofSeconds(30);
        private Duration writeTimeout = Duration.ofSeconds(30);
        private @Nullable String oidcExpectedIssuer;
        private @Nullable String oidcClientId;
        private @Nullable Sensitive oidcClientSecret;
        private long oidcDiscoveryTtlMillis = MIN_OIDC_DISCOVERY_TTL_MILLIS;
        private @Nullable Integer oidcClockSkewSec;
        private boolean retryEnabled = true;
        private @Nullable Duration decisionMemoTtl;
        private @Nullable TelemetryHook telemetryHook;
        private @Nullable UUID actingTenant;

        private Builder(String baseUrl, String tenantId) {
            this.baseUrl = baseUrl;
            this.tenantId = tenantId;
        }

        /** Mutually exclusive with {@link #orgId(UUID)} — last call wins. The
         * real login/refresh endpoints need an org identifier beyond §5's
         * documented tenant-only minimum (Pitfall 2).
         *
         * @param slug the organization slug to resolve login/refresh calls against
         * @return this builder, for chaining
         */
        public Builder orgSlug(String slug) {
            // §5.2.1 rule 2: an SDK MUST NOT send an empty-string slug. Nothing
            // can carry one, so it resolves nothing and the server answers a
            // generic refusal that says nothing about which half was wrong.
            // Rejected here rather than at build() because this setter can
            // throw, and the sooner the caller sees it the less it looks like a
            // credential problem. `tenantId` gets the same treatment in
            // builder(String, String).
            if (slug != null && slug.isBlank()) {
                throw new AuthError("orgSlug must not be blank — omit it entirely, "
                        + "or name the organization (CONTRACT.md §5.1, §5.2.1)");
            }
            this.orgSlug = slug;
            this.orgId = null;
            return this;
        }

        /** Mutually exclusive with {@link #orgSlug(String)} — last call wins.
         *
         * @param id the organization UUID to resolve login/refresh calls against
         * @return this builder, for chaining
         */
        public Builder orgId(UUID id) {
            this.orgId = id;
            this.orgSlug = null;
            return this;
        }

        /** The ONLY TLS escape hatch (§6) — adds a PEM-encoded CA certificate to
         * the verification chain, alongside (never instead of) the system trust
         * store. There is no API surface anywhere in this SDK that disables or
         * weakens certificate verification.
         *
         * @param pem a PEM-encoded X.509 CA certificate to trust in addition to
         *            the system trust store
         * @return this builder, for chaining
         */
        public Builder customCa(byte[] pem) {
            this.customCaPem = pem;
            return this;
        }

        /**
         * Configures the client-side X.509 identity presented for mutual TLS
         * (mTLS) authentication (CONTRACT.md &sect;6.1). AXIAM binds this
         * certificate to a service account / IoT device
         * ({@code POST /api/v1/auth/device}); presenting it lets the same
         * {@link AxiamClient} authenticate by client certificate on both its
         * REST and gRPC transports.
         *
         * <p>Both arguments are PEM-encoded: {@code certPem} is the client
         * certificate chain (leaf first; additional intermediates may be
         * concatenated), {@code keyPem} is the matching PKCS#8 private key
         * ({@code -----BEGIN PRIVATE KEY-----}; RSA, EC, or Ed25519). A
         * malformed value surfaces as a clear error at {@link #build()} time.
         *
         * <p><strong>mTLS is opt-in and never relaxes server verification</strong>
         * (CONTRACT.md &sect;6.1 rule 2): the SDK's strict system-trust-store +
         * optional {@link #customCa(byte[])} chain is applied unchanged. Both a
         * certificate and a private key are required together — supplying only
         * one throws {@link IllegalArgumentException} at {@link #build()}.
         *
         * <p>The private key is secret material (CONTRACT.md &sect;7): it is
         * consumed into an in-memory key store at build time, is never retained
         * in a way that a getter, {@code toString()}, or log can expose, and has
         * no public accessor.
         *
         * @param certPem the PEM-encoded client certificate chain (leaf certificate
         *                first); must not be {@code null}
         * @param keyPem  the PEM-encoded PKCS#8 private key matching {@code certPem}
         *                ({@code -----BEGIN PRIVATE KEY-----}); must not be {@code null}
         * @return this builder, for chaining
         */
        public Builder clientCertificate(byte[] certPem, byte[] keyPem) {
            this.clientCertPem = certPem;
            this.clientKeyPem = keyPem;
            return this;
        }

        /** Supplies a base {@code OkHttpClient} whose non-TLS/jar configuration
         * (e.g. connection pool, timeouts, custom interceptors) is adopted. The
         * SDK ALWAYS re-applies its own cookie jar, TLS socket factory and trust
         * manager, TLS 1.3 connection specs and OkHttp's default hostname verifier
         * over this via {@code newBuilder()} afterward (D-27, SC#4). Interceptors,
         * a proxy or a DNS resolver the supplied client carries stay the caller's
         * to answer for.
         *
         * @param client the base {@code OkHttpClient} to adopt non-TLS/jar
         *               configuration from
         * @return this builder, for chaining
         */
        public Builder httpClient(OkHttpClient client) {
            this.overrideHttpClient = client;
            return this;
        }

        /** Sets the connect timeout (default 10s).
         *
         * @param d the connect timeout
         * @return this builder, for chaining
         */
        public Builder connectTimeout(Duration d) {
            this.connectTimeout = d;
            return this;
        }

        /** Sets the read timeout (default 30s).
         *
         * @param d the read timeout
         * @return this builder, for chaining
         */
        public Builder readTimeout(Duration d) {
            this.readTimeout = d;
            return this;
        }

        /** Sets the write timeout (default 30s).
         *
         * @param d the write timeout
         * @return this builder, for chaining
         */
        public Builder writeTimeout(Duration d) {
            this.writeTimeout = d;
            return this;
        }

        /**
         * The relying party's OAuth2 {@code client_id} (CONTRACT.md &sect;12),
         * required by every &sect;12 operation that builds a request (all
         * except {@link #oidcDiscover()}). Comes from client configuration,
         * never a per-call argument (CONTRACT.md &sect;12 T1 reference
         * judgment call 21) — it is also the value &sect;12.4 rule 4 matches
         * an ID token's {@code aud}/{@code azp} against, and two sources
         * could otherwise disagree.
         *
         * @param clientId the relying party's OAuth2 {@code client_id}
         * @return this builder, for chaining
         */
        public Builder oidcClientId(String clientId) {
            this.oidcClientId = clientId;
            return this;
        }

        /**
         * The {@code client_secret} for a confidential OIDC client (CONTRACT.md
         * &sect;12.1 note 4), held behind {@link Sensitive} (&sect;12.5). Omit
         * for a public client — {@code oidcExchange}/{@code oidcRefresh} then
         * never add {@code client_secret} to the form body (&sect;12.1 "MUST
         * omit rather than send empty/null"). {@code introspect}, {@code revoke},
         * and {@code loginClientCredentials} REQUIRE it and raise {@code AuthError}
         * client-side, without a wire call, when it is absent.
         *
         * <p>Contract 1.62 (&sect;14.1): the device grant sends it too &mdash; at
         * {@code deviceAuthorize} and at every {@code devicePoll} &mdash; as
         * {@code client_secret} in the form body and never as
         * {@code Authorization: Basic}, even for a client registered
         * {@code client_secret_basic}. A public client configures none and sends none.
         *
         * @param clientSecret the confidential client's {@code client_secret}
         * @return this builder, for chaining
         */
        public Builder oidcClientSecret(Sensitive clientSecret) {
            this.oidcClientSecret = clientSecret;
            return this;
        }

        /**
         * Bare-string convenience for {@link #oidcClientSecret(Sensitive)}.
         *
         * @param clientSecret the confidential client's {@code client_secret}
         * @return this builder, for chaining
         */
        public Builder oidcClientSecret(String clientSecret) {
            return oidcClientSecret(Sensitive.of(clientSecret));
        }

        /**
         * The issuer the authorization server is expected to name (CONTRACT.md &sect;10.1 rule 5,
         * &sect;12.3 rule 6). When set, a discovery document that names another {@code issuer} is
         * refused before any of its endpoints is used. Unset by default: the issuer may differ from
         * the base URL behind a proxy.
         *
         * @param issuer the expected {@code iss}
         * @return this builder, for chaining
         */
        public Builder oidcExpectedIssuer(String issuer) {
            this.oidcExpectedIssuer = issuer;
            return this;
        }

        /**
         * The OIDC discovery-document cache TTL (CONTRACT.md &sect;12.3
         * rule 6). <strong>Floored</strong> at 5 minutes: a smaller value is
         * silently raised to it. Defaults to 5 minutes.
         *
         * @param ttl the requested discovery-cache TTL
         * @return this builder, for chaining
         */
        public Builder oidcDiscoveryTtl(Duration ttl) {
            this.oidcDiscoveryTtlMillis = ttl.toMillis();
            return this;
        }

        /**
         * Disables the CONTRACT.md §16 bounded read-only retry policy, making
         * every operation exactly one attempt.
         *
         * <p>That is the right choice for a caller who owns their own retry
         * layer — they know their deadline and this SDK does not — but it is
         * not a way to make failures quieter: a transient {@code NetworkError}
         * simply surfaces immediately.
         *
         * <p>§16.1 permits this switch but forbids raising the attempt cap,
         * base delay or delay cap above the contract's values, so there is no
         * builder method for those.
         *
         * @return this builder
         */
        public Builder retryDisabled() {
            this.retryEnabled = false;
            return this;
        }

        /**
         * Enables the CONTRACT.md §17 client-side decision memo.
         *
         * <p><strong>Disabled by default</strong> — §11.2 rule 6's ban on
         * caching authorization decisions is still the default behaviour, and
         * this is the single opt-in exception.
         *
         * <p><strong>What you are accepting:</strong> the staleness bound is
         * {@code ttl} in <em>both</em> directions. A grant revoked on the
         * server can still read as allowed for up to the TTL, and a grant just
         * added can still read as denied for up to the TTL.
         *
         * <p><strong>Reads-your-own-writes is not guaranteed.</strong> An admin
         * UI that grants a role and immediately re-checks is the case that
         * breaks, and it breaks silently. If that is your workload, do not set
         * this.
         *
         * <p>{@code ttl} is clamped to {@link DecisionMemo#MAX_TTL} rather than
         * rejected. Allows and denies are memoized identically (asymmetric
         * caching leaks the outcome through latency), failures are never
         * memoized, and the memo is cleared on any credential change.
         *
         * @param ttl how long a decision may be reused
         * @return this builder
         */
        public Builder decisionMemoTtl(Duration ttl) {
            this.decisionMemoTtl = ttl;
            return this;
        }

        /**
         * Installs a CONTRACT.md §19 telemetry sink.
         *
         * <p>It receives request start/end, §16 retry and §9 refresh events, so
         * metrics can be wired without this library depending on any metrics
         * API.
         *
         * <p>A hook that throws cannot fail the operation that fired it (§19.2
         * rule 2), and no event payload can carry a token — {@code
         * TelemetryEvent} is a sealed hierarchy of records with fixed component
         * lists (§19.2 rule 3). It is invoked on the calling thread, so it must
         * not block.
         *
         * @param hook the sink
         * @return this builder
         */
        public Builder telemetryHook(TelemetryHook hook) {
            this.telemetryHook = hook;
            return this;
        }

        /**
         * Permitted clock skew for ID tokens (CONTRACT.md &sect;12.4 rule 5) and
         * back-channel logout tokens (&sect;12.7.3). <strong>Clamped</strong> to
         * 0&ndash;60 seconds: a larger value is silently reduced and a negative one
         * means no leeway. Defaults to 60 seconds when never called.
         *
         * @param skew the requested permitted clock skew
         * @return this builder, for chaining
         */
        public Builder oidcClockSkew(Duration skew) {
            this.oidcClockSkewSec = (int) Math.min(skew.toSeconds(), IdTokenValidator.MAX_CLOCK_SKEW_SEC);
            return this;
        }

        /**
         * Sets the tenant this client acts on, distinct from the constructor
         * {@code tenantId} (CONTRACT.md &sect;5.2 rule 1, contract 1.51).
         *
         * <p>Meaningful only for an organization-level principal (&sect;5.2):
         * every {@code /api/v1} request of the built client carries
         * {@code X-Axiam-Tenant} naming {@code tenantId}, on top of the
         * unconditional {@code X-Tenant-Id} the constructor tenant already
         * sends. This form precedes any login, so it cannot gate on
         * {@code organizationLevel} the way {@link #actingTenant(UUID)} does —
         * the server's {@code 403} is the answer for a client that turns out not
         * to be organization-level.
         *
         * @param tenantId the tenant this client acts on
         * @return this builder, for chaining
         */
        public Builder withActingTenant(UUID tenantId) {
            this.actingTenant = Objects.requireNonNull(tenantId, "tenantId");
            return this;
        }

        /** Builds the configured {@link AxiamClient}.
         *
         * @return a new, ready-to-use {@link AxiamClient}
         * @throws IllegalArgumentException if exactly one of the client
         *         certificate / private key was supplied via
         *         {@link #clientCertificate(byte[], byte[])} — mTLS requires
         *         both together (CONTRACT.md &sect;6.1)
         */
        public AxiamClient build() {
            boolean hasCert = clientCertPem != null;
            boolean hasKey = clientKeyPem != null;
            if (hasCert != hasKey) {
                throw new IllegalArgumentException(
                        "clientCertificate(...) requires BOTH a certificate and a private key — "
                                + (hasCert ? "the private key was null" : "the certificate was null")
                                + " (CONTRACT.md §6.1)");
            }
            return new AxiamClient(this);
        }
    }

    private AxiamClient(Builder b) {
        this.isPrimaryHandle = true;
        // §6 (contract 1.77): https only, judged before anything is built.
        io.axiam.sdk.internal.HttpsOnly.require(b.baseUrl, "baseUrl");
        this.baseUrl = stripTrailingSlash(b.baseUrl);
        this.tenantId = b.tenantId;
        this.actingTenant = b.actingTenant;
        this.customCaPem = b.customCaPem;
        this.oidcClientId = b.oidcClientId;
        this.oidcExpectedIssuer = b.oidcExpectedIssuer;
        this.oidcClientSecret = b.oidcClientSecret;
        this.oidcClockSkewSec = b.oidcClockSkewSec;
        this.oidcDiscoveryCache = new DiscoveryCache<>(b.oidcDiscoveryTtlMillis, MIN_OIDC_DISCOVERY_TTL_MILLIS);
        this.retryEnabled = b.retryEnabled;
        // §17.1 rule 1 — off unless the caller asked for it.
        this.decisionMemo = new DecisionMemo<>(b.decisionMemoTtl);
        this.telemetry = new TelemetryDispatcher(b.telemetryHook);
        // §19.2 rule 6: a clamped setting is reported, not swallowed. Emitted
        // once, here, because construction is the only moment an operator can
        // act on it.
        this.decisionMemo.reportClamp(b.decisionMemoTtl, this.telemetry);

        CookieManager cookieManager = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        this.oidcRefreshFlights = new SingleFlight<>();
        this.oidcRefreshExecutor = newOidcRefreshExecutor();
        this.session = new SessionState(cookieManager, this.baseUrl, this.tenantId, b.orgSlug, b.orgId);
        this.refreshGuard = new RefreshGuard(this.session::sessionGeneration);
        this.session.onCredentialsChanged(this.decisionMemo::clear);
        if (b.clientCertPem != null && b.clientKeyPem != null) {
            this.session.useClientCertificate();
        }

        X509TrustManager trustManager = buildTrustManager(b.customCaPem);
        KeyManager[] keyManagers = (b.clientCertPem != null && b.clientKeyPem != null)
                ? io.axiam.sdk.internal.TlsSupport.keyManagers(b.clientCertPem, b.clientKeyPem)
                : null;
        // §6.1 is all-or-nothing: the Builder has already refused a
        // half-configured pair, so a non-null keyManagers is the identity.
        this.presentsClientCertificate = keyManagers != null;
        SSLContext sslContext = buildStrictSslContext(trustManager, keyManagers);
        this.restOffersPostQuantumKex = io.axiam.sdk.internal.PostQuantumTls.offers(sslContext);
        // The JWKS fetch behind local verification trusts what REST and gRPC trust (§6), customCa included.
        this.clientCertPem = b.clientCertPem;
        this.clientKeyPem = b.clientKeyPem;
        this.jwksVerifier = new JwksVerifier(this.baseUrl, JwksVerifier.LocalVerificationPolicy.defaults(), null,
                b.customCaPem, b.clientCertPem, b.clientKeyPem);

        OkHttpClient.Builder clientBuilder = b.overrideHttpClient != null
                ? b.overrideHttpClient.newBuilder()
                : new OkHttpClient.Builder();

        // D-27/SC#4: ALWAYS re-apply the SDK's own cookie jar + strict TLS
        // (system trust store + optional customCa, strict hostname
        // verification), regardless of what an overridden client had
        // configured — an override can never silently drop the jar or
        // weaken TLS.
        // Hostname verification is OkHttp's own default (the strict
        // okhttp3.internal.tls.OkHostnameVerifier, which performs full RFC 2818
        // SAN/CN matching). We deliberately do NOT override it with
        // HttpsURLConnection.getDefaultHostnameVerifier(): that JDK default is an
        // always-reject verifier (it returns false for every host, because
        // HttpsURLConnection does its own endpoint identification internally), so
        // wiring it into OkHttp — which relies solely on the configured verifier —
        // would reject EVERY HTTPS host, including a correctly-presented server
        // certificate.
        // a caller-supplied client never keeps its own hostname verification (contract 1.77 §6)
        clientBuilder.hostnameVerifier(new OkHttpClient().hostnameVerifier());
        clientBuilder
                // read-only: SessionState.guardSessionCookies is the only writer (§9 rule 8)
                .cookieJar(new JavaNetCookieJar(readOnly(cookieManager)))
                .sslSocketFactory(sslContext.getSocketFactory(), trustManager)
                // §6.3: TLS 1.3 only. The socket factory already enables nothing older; the connection
                // specs say the same, so an overridden client's own specs cannot reintroduce TLS 1.2.
                .connectionSpecs(List.of(
                        new okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS)
                                .tlsVersions(okhttp3.TlsVersion.TLS_1_3)
                                .build(),
                        okhttp3.ConnectionSpec.CLEARTEXT))
                .connectTimeout(b.connectTimeout)
                .readTimeout(b.readTimeout)
                .writeTimeout(b.writeTimeout)
                .addInterceptor(new io.axiam.sdk.rest.AuthInterceptor(refreshGuard, session))
                .authenticator(new io.axiam.sdk.rest.AuthAuthenticator(refreshGuard, session))
                .addNetworkInterceptor(session::guardSessionCookies)
                .addNetworkInterceptor(new io.axiam.sdk.internal.NoResend());

        this.httpClient = clientBuilder.build();
        this.session.attachHttpClient(this.httpClient);
        this.sessionlessHttpClient = io.axiam.sdk.internal.Sessionless.of(this.httpClient);
        this.oauth2HttpClient = this.httpClient.newBuilder().followRedirects(false).followSslRedirects(false).build();
        this.pollHttpClient = this.oauth2HttpClient.newBuilder().retryOnConnectionFailure(false).build();
        // §34.2 P11. The flag does not gate OkHttp 5's fallback to the next address while
        // connecting, when nothing has been sent; the 401 authenticator stays.
        this.writeHttpClient = this.httpClient.newBuilder().retryOnConnectionFailure(false).build();
        this.sendOnceHttpClient = this.httpClient.newBuilder().retryOnConnectionFailure(false)
                .authenticator(okhttp3.Authenticator.NONE).followRedirects(false).followSslRedirects(false)
                .build();
    }

    /** A cookie handler that sends cookies and stores none. */
    private static java.net.CookieHandler readOnly(java.net.CookieHandler cookies) {
        return new java.net.CookieHandler() {
            @Override
            public Map<String, List<String>> get(java.net.URI uri, Map<String, List<String>> headers)
                    throws IOException {
                return cookies.get(uri, headers);
            }

            @Override
            public void put(java.net.URI uri, Map<String, List<String>> headers) {
                // stored by the session, once it has checked whose answer this is
            }
        };
    }

    /**
     * The rebind constructor for {@link #actingTenant(UUID)}/{@link #clearActingTenant()}:
     * every field {@code other} already built is shared, unchanged — the same
     * {@link #httpClient}, the same {@link #session} (so the same cookies, the same
     * cached token, the same CSRF state), the same {@link #refreshGuard}, the same
     * {@link #decisionMemo} — and only {@link #actingTenant} differs. No OkHttpClient,
     * SSLContext or CookieManager is rebuilt: this is a NEW handle over the SAME
     * session, exactly as CONTRACT.md &sect;5.2 rule 1 asks for, never a second
     * session's worth of setup for the sake of one header.
     */
    private AxiamClient(AxiamClient other, @Nullable UUID actingTenant) {
        this.isPrimaryHandle = false;
        this.baseUrl = other.baseUrl;
        this.tenantId = other.tenantId;
        this.actingTenant = actingTenant;
        this.customCaPem = other.customCaPem;
        this.httpClient = other.httpClient;
        this.sessionlessHttpClient = other.sessionlessHttpClient;
        this.sendOnceHttpClient = other.sendOnceHttpClient;
        this.pollHttpClient = other.pollHttpClient;
        this.writeHttpClient = other.writeHttpClient;
        this.oauth2HttpClient = other.oauth2HttpClient;
        this.refreshGuard = other.refreshGuard;
        this.oidcRefreshFlights = other.oidcRefreshFlights; // one flight map per session (§9)
        this.oidcRefreshExecutor = other.oidcRefreshExecutor;
        this.jwksVerifier = other.jwksVerifier;
        this.clientCertPem = other.clientCertPem;
        this.clientKeyPem = other.clientKeyPem;
        this.session = other.session;
        this.oidcClientId = other.oidcClientId;
        this.oidcClientSecret = other.oidcClientSecret;
        this.oidcClockSkewSec = other.oidcClockSkewSec;
        this.oidcDiscoveryCache = other.oidcDiscoveryCache;
        this.oidcExpectedIssuer = other.oidcExpectedIssuer;
        this.retryEnabled = other.retryEnabled;
        this.decisionMemo = other.decisionMemo;
        this.telemetry = other.telemetry;
        this.presentsClientCertificate = other.presentsClientCertificate;
        this.restOffersPostQuantumKex = other.restOffersPostQuantumKex;
    }

    /**
     * Returns a new handle over this same session, acting on {@code tenantId}
     * (CONTRACT.md &sect;5.2 rule 1, contract 1.51).
     *
     * <p>Every {@code /api/v1} request the returned handle makes through
     * {@link #management()}, {@link #checkAccess}/{@link #batchCheck} carries
     * {@code X-Axiam-Tenant: tenantId}. This client is unchanged: two handles over
     * one session can act on two different tenants without racing to overwrite
     * each other's header.
     *
     * <p><strong>Gated on what this client already knows</strong> (&sect;5.2 rule
     * 1's "let the server decide the rest"): when this session holds a login
     * result (a password/OPAQUE/MFA-setup login, or WebAuthn's own registration
     * finish — every path that reports {@code organization_level} the same way a
     * password login does), this refuses client-side, with <strong>zero wire
     * calls</strong>, unless that principal is organization-level, and refuses a
     * {@code tenantId} outside a reported {@code reachable_tenant_ids} (&sect;5.2.3
     * rule 4). A session with no login result held — a device login, an injected
     * token, a plain WebAuthn/SSO sign-in, or before any login at all — has
     * nothing to gate on: the header is sent as asked, and the server's
     * {@code 403} is the answer for a principal this turns out not to fit.
     *
     * @param tenantId the tenant to act on
     * @return a new handle, acting on {@code tenantId}
     * @throws io.axiam.sdk.errors.AuthzError if this session holds a login result
     *         that is not organization-level, or whose {@code reachable_tenant_ids}
     *         does not include {@code tenantId} — before any wire call
     */
    public AxiamClient actingTenant(UUID tenantId) {
        Objects.requireNonNull(tenantId, "tenantId");
        SessionState.PrincipalScopeState scope = session.principalScope();
        if (scope != null) {
            if (!scope.organizationLevel()) {
                throw new io.axiam.sdk.errors.AuthzError(
                        "actingTenant(" + tenantId + ") refused: this session's principal is not "
                                + "organization-level (CONTRACT.md §5.2 rule 1) — an ordinary tenant "
                                + "principal gets a 403 for the same header change, so this SDK refuses "
                                + "client-side rather than turning a type-level distinction into a wire "
                                + "round trip");
            }
            List<UUID> reachable = scope.reachableTenantIds();
            if (reachable != null && !reachable.contains(tenantId)) {
                throw new io.axiam.sdk.errors.AuthzError(
                        "actingTenant(" + tenantId + ") refused: outside this account's "
                                + "reachable_tenant_ids (CONTRACT.md §5.2.3 rule 4)");
            }
        }
        return new AxiamClient(this, tenantId);
    }

    /**
     * Returns a new handle over this same session, acting on no tenant beyond its
     * constructor {@code tenantId} — the inverse of {@link #actingTenant(UUID)}.
     *
     * <p>The returned handle sends no {@code X-Axiam-Tenant} at all, byte-for-byte
     * what a client that never called {@link #actingTenant(UUID)} sends. This
     * client is unchanged.
     *
     * @return a new handle, with no acting tenant set
     */
    public AxiamClient clearActingTenant() {
        return new AxiamClient(this, null);
    }

    // ------------------------------------------------------------------
    // AutoCloseable (D-09)
    // ------------------------------------------------------------------

    @Override
    public void close() {
        // Idempotent (CONTRACT.md §18.1 rule 2): cleanup runs from error paths,
        // and an error path that itself throws hides the original failure.
        // compareAndSet also means a concurrent double-close does the work once.
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        // Every handle owns its own lazily-built OIDC jwks_uri verifiers; each holds an HTTP client with a thread.
        oidcJwksVerifiers.values().forEach(JwksVerifier::close);
        if (isPrimaryHandle) {
            session.signOut(); // §9 rules 8 and 9: nothing is kept, and nothing in flight restores it
        } else {
            // A rebound handle (actingTenant(UUID)/clearActingTenant()) does not own
            // httpClient — every other handle over this same session is still using
            // it, so closing THIS one must not shut the shared transport down under
            // them. Only this handle's own `closed` flag (above) is affected.
            return;
        }
        decisionMemo.clear();
        jwksVerifier.close(); // shared with rebound handles, so only the primary handle closes it
        oidcRefreshExecutor.shutdown(); // likewise shared; a running wire call finishes and publishes to its callers
        httpClient.dispatcher().executorService().shutdown();
        httpClient.connectionPool().evictAll();
        okhttp3.Cache cache = httpClient.cache();
        if (cache != null) {
            try {
                cache.close();
            } catch (IOException ignored) {
                // best-effort — nothing actionable on a failed cache close.
            }
        }
    }

    /** A retry that waited past {@code close()} is abandoned like any other change of session. */
    private void requireStillOpen() {
        if (closed.get()) {
            throw new AuthError("the client was closed; the retry is abandoned");
        }
    }

    /**
     * Throws if {@link #close()} has been called (CONTRACT.md §18.1 rule 4).
     *
     * <p>Use-after-close is an error, not a silent reconnect: a client that
     * quietly rebuilt its transport would make {@code close()} meaningless and
     * hide the lifecycle bug that caused the call.
     */
    private void ensureOpen() {
        if (closed.get()) {
            throw new NetworkError("client is closed: this AxiamClient was shut down with close()");
        }
    }

    /**
     * Drops memoized decisions (CONTRACT.md §17.1 rule 9) and resets the
     * &sect;5.2 acting-tenant gate to "no login result held" (&sect;5.2 rule 1,
     * contract 1.51).
     *
     * <p>Entries are keyed by subject rather than session, so a
     * re-authentication as a <em>different</em> principal would otherwise
     * inherit the previous one's decisions. The same reasoning applies to the
     * acting-tenant gate: called at the START of every credential-changing
     * operation, before the new credential (if any) is adopted, so a caller
     * that completes a session through a path with no
     * {@code organization_level}/{@code reachable_tenant_ids} of its own (a
     * plain WebAuthn/discoverable login, a refresh, a logout) is left with
     * "unknown" rather than a stale answer for whoever was signed in before —
     * {@code authenticatedFrom} then records a REAL scope immediately
     * afterward on the paths that have one to report.
     */
    private void onCredentialChange() {
        resetDecisionMemoAndScope();
        session.beginNewSession();
        session.clearAdoptedAccessToken();
    }

    /**
     * The subset of {@link #onCredentialChange()} that {@link #refresh()} uses
     * (CONTRACT 1.52 N4.4, C-12): drops memoized decisions and resets the
     * &sect;5.2 acting-tenant gate exactly as a full credential change does, but
     * WITHOUT dropping an adopted &sect;6.1 device token — {@code refresh()}
     * never establishes a different credential, so it must never release one
     * held by a device login. (N5.5 leaves the gate reset here as a SHOULD, not
     * a MUST: this SDK's settled choice is to still reset it, matching every
     * other credential-changing call, rather than let a stale scope answer for
     * whatever {@code refresh()} turns out to renew.)
     */
    private void resetDecisionMemoAndScope() {
        decisionMemo.clear();
        session.resetPrincipalScope();
    }

    // ------------------------------------------------------------------
    // SDK-internal accessors (gRPC seam, 20-08) — not part of the public API
    // contract, but Java has no cross-package "friend" visibility; the
    // `internal`-style comment here is the boundary marker, not enforced by
    // the language (mirrors the `internal` package's own convention).
    // ------------------------------------------------------------------

    /** The single {@link RefreshGuard} this client's REST transport uses; shared with
     * other transports (e.g. {@link io.axiam.sdk.grpc.GrpcAuthzClient}, D-07 "one guard").
     *
     * @return this client's {@link RefreshGuard} instance
     */
    public RefreshGuard refreshGuard() {
        return refreshGuard;
    }

    /** Returns this client's configured tenant identifier.
     *
     * @return this client's configured tenant identifier (CONTRACT.md &sect;5) */
    public String tenantId() {
        return tenantId;
    }

    /**
     * The organization UUID this client can address, if one has resolved.
     *
     * <p>The value CONTRACT.md &sect;27.4 rule 3 interpolates into every
     * {@code {org_id}} path: the {@code orgId(...)} the client was built with,
     * else the {@code org_id} claim of the live access token. Empty until one
     * of those exists — notably, before {@link #login} on a client built with
     * an organization <em>slug</em>, since resolving a slug would cost a wire
     * call the caller did not ask for.
     *
     * <p>Public because &sect;27 routes exist where {@code {org_id}} names the
     * organization being administered rather than the calling context, and
     * those take it as an ordinary argument. Without this, a caller would have
     * no way to pass the same organization the implicit routes are using.
     *
     * @return the resolved organization UUID, or empty if none has resolved
     */
    public java.util.Optional<UUID> resolvedOrgId() {
        return java.util.Optional.ofNullable(session.resolvedOrgId());
    }

    /**
     * The tenant UUID this client can address, if one has resolved.
     *
     * <p>Read from the live access token's {@code tenant_id} claim, so it is
     * empty until {@link #login} (or an OAuth2 flow) has established a session.
     * Distinct from {@link #tenantId()}, which is the identifier the client was
     * built with and is a slug as often as a UUID.
     *
     * <p>Public for the same reason as {@link #resolvedOrgId()}: on
     * {@code tenants} and on the signing CAs under {@code caCertificates},
     * {@code {tenant_id}} names the tenant being administered and is an
     * argument rather than an implicit.
     *
     * @return the resolved tenant UUID, or empty if none has resolved
     */
    public java.util.Optional<UUID> resolvedTenantId() {
        return java.util.Optional.ofNullable(session.resolvedTenantId());
    }

    /** Returns this client's base URL.
     *
     * @return this client's configured, trailing-slash-stripped base URL */
    public String baseUrl() {
        return baseUrl;
    }

    /** The shared, fully-configured {@code OkHttpClient} (cookie jar, strict TLS,
     * {@code AuthInterceptor}/{@code AuthAuthenticator}) this client's REST calls run through.
     *
     * @return this client's {@code OkHttpClient}
     */
    public OkHttpClient okHttpClient() {
        return httpClient;
    }

    /**
     * CONTRACT.md &sect;6.2 rule 4: whether each TLS transport this SDK ships will offer the hybrid
     * post-quantum key-exchange group {@code X25519MLKEM768} in this runtime, as configured.
     *
     * <ul>
     *   <li>{@code rest}: this client's own REST context (JSSE). An {@link Builder#httpClient}
     *       override does not change the answer: its TLS socket factory is always replaced by this
     *       client's, which is the one asked here.</li>
     *   <li>{@code grpc}: a channel built by {@link io.axiam.sdk.grpc.AuthClientInterceptor#channelBuilder}
     *       (and so by {@link io.axiam.sdk.grpc.GrpcAuthzClient}'s public constructors), see
     *       {@link io.axiam.sdk.grpc.AuthClientInterceptor#postQuantumKexAvailable()}.</li>
     *   <li>{@code amqp}: a broker connection factory built by
     *       {@link io.axiam.sdk.reactor.ReactorConnections}, see
     *       {@link io.axiam.sdk.reactor.ReactorConnections#postQuantumKexAvailable()}.</li>
     * </ul>
     *
     * <p>Derived from the TLS stack in use (the JDK's JSSE provider, Netty's BoringSSL), never from
     * a version table. Performs no network I/O. A {@code false} means that transport's handshakes
     * use classical key exchange; nothing fails because of it (&sect;6.2 rule 2).
     *
     * @return one boolean per shipped transport
     */
    public PostQuantumKexAvailability postQuantumKexAvailable() {
        return new PostQuantumKexAvailability(
                restOffersPostQuantumKex,
                io.axiam.sdk.grpc.AuthClientInterceptor.postQuantumKexAvailable(),
                io.axiam.sdk.reactor.ReactorConnections.postQuantumKexAvailable());
    }

    /** The CONTRACT.md &sect;19 telemetry hook this client was built with
     * ({@link Builder#telemetryHook}), or {@code null}. Read by helpers built over
     * this client, e.g. {@link io.axiam.sdk.ssf.SsfReceiver}, so their requests and
     * retries reach the same hook (&sect;16.5).
     *
     * @return the installed hook, or {@code null} when none was installed
     */
    public @Nullable TelemetryHook telemetryHook() {
        return telemetry.hook();
    }

    /** Whether the CONTRACT.md &sect;16 retry policy is on for this client
     * ({@link Builder#retryDisabled()} turns it off). Read by helpers built over
     * this client, e.g. {@link io.axiam.sdk.ssf.SsfReceiver}.
     *
     * @return {@code true} unless retries were disabled
     */
    public boolean retryEnabled() {
        return retryEnabled;
    }

    /** Returns the configured custom CA certificate, if any.
     *
     * @return the PEM-encoded custom CA certificate supplied via {@link Builder#customCa(byte[])},
     *         or {@code null} if none was configured */
    public byte @Nullable [] customCa() {
        return customCaPem;
    }

    /**
     * The SAME {@link SessionState} instance this client's REST transport
     * uses — required by {@link io.axiam.sdk.grpc.GrpcAuthzClient}'s public
     * constructor so the gRPC transport shares one session/guard pair with
     * REST (D-07/D-08 "one guard"), never a second, independently
     * constructed session.
     *
     * @return this client's shared {@link SessionState} instance
     */
    public SessionState session() {
        return session;
    }

    // ------------------------------------------------------------------
    // Auth methods (CONTRACT.md §1): login / verifyMfa / refresh / logout
    // ------------------------------------------------------------------

    /**
     * The CONTRACT.md &sect;27 management surface: 147 administrative operations
     * across 24 namespaces, reached as
     * {@code client.management().users().list(...)}.
     *
     * <p>This is &sect;27.2 rule 4's single accessor, which the section makes an
     * addition to the per-namespace methods below rather than a replacement for
     * them: {@code client.users()} and {@code client.management().users()} are
     * the same handle. It exists for callers who prefer the management surface
     * not to be mixed in with &sect;1's methods when reading a call site.
     *
     * <p>What &sect;27.2 actually argues against is spreading the 147
     * <em>operations</em> across this class — twenty namespaces have a
     * {@code list} and fourteen a {@code get}, so flattened they would need a
     * disambiguating prefix each. Twenty-four namespace accessors are not that,
     * and &sect;27.3's Java row asks for them by name.
     *
     * <p>Acquiring the surface, or any handle on it, performs no I/O
     * (&sect;27.2 rule 1).
     *
     * @return the management surface for this client
     */
    public io.axiam.sdk.management.ManagementApi management() {
        return new io.axiam.sdk.management.ManagementApi(
                new io.axiam.sdk.internal.ManagementTransport(
                        httpClient, baseUrl, session, telemetry, retryEnabled, this::ensureOpen,
                        actingTenant));
    }

    // ---- CONTRACT.md §27.2/§27.3: the namespace handles, on the client ----
    //
    // `client.serviceAccounts().rotateSecret(id)` -- the form §27.3's Java row shows.
    // `management()` above reaches the same handles behind one accessor, which §27.2
    // rule 4 makes the ADDITIONAL one ("SHOULD additionally be reachable behind one
    // accessor"); shipping only that had the two the wrong way round, with the optional
    // form present and the one the naming map specifies absent.
    //
    // Each forwards to management(), so rule 4's "where an SDK offers both, the two MUST
    // return equivalent handles" holds structurally rather than by two code paths
    // agreeing to stay in step.

    /**
     * Organizations an SDK client may read and configure. Creation and deletion are outside the
     * SDK boundary (§27.0).
     *
     *
     * <p>The same handle as {@code management().organizations()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the organizations namespace handle
     */
    public io.axiam.sdk.management.OrganizationsApi organizations() {
        return management().organizations();
    }

    /**
     * Tenants within an organization -- the isolation boundary every other namespace is scoped to.
     *
     *
     * <p>The same handle as {@code management().tenants()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the tenants namespace handle
     */
    public io.axiam.sdk.management.TenantsApi tenants() {
        return management().tenants();
    }

    /**
     * Users within the client's tenant, and the administrative side of their second factor and
     * lockout state.
     *
     *
     * <p>The same handle as {@code management().users()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the users namespace handle
     */
    public io.axiam.sdk.management.UsersApi users() {
        return management().users();
    }

    /**
     * Named collections of users. Roles assigned to a group are inherited by every member.
     *
     *
     * <p>The same handle as {@code management().groups()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the groups namespace handle
     */
    public io.axiam.sdk.management.GroupsApi groups() {
        return management().groups();
    }

    /**
     * Roles, their permission sets, and their assignment to users and groups.
     *
     *
     * <p>The same handle as {@code management().roles()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the roles namespace handle
     */
    public io.axiam.sdk.management.RolesApi roles() {
        return management().roles();
    }

    /**
     * Permissions -- an action on a resource, optionally narrowed by a scope.
     *
     *
     * <p>The same handle as {@code management().permissions()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the permissions namespace handle
     */
    public io.axiam.sdk.management.PermissionsApi permissions() {
        return management().permissions();
    }

    /**
     * The resource hierarchy role assignments cascade down.
     *
     *
     * <p>The same handle as {@code management().resources()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the resources namespace handle
     */
    public io.axiam.sdk.management.ResourcesApi resources() {
        return management().resources();
    }

    /**
     * Sub-resource granularity, always addressed under their resource.
     *
     *
     * <p>The same handle as {@code management().scopes()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the scopes namespace handle
     */
    public io.axiam.sdk.management.ScopesApi scopes() {
        return management().scopes();
    }

    /**
     * Machine identities, their secrets, and the certificate a device-bound one authenticates
     * with.
     *
     *
     * <p>The same handle as {@code management().serviceAccounts()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the service_accounts namespace handle
     */
    public io.axiam.sdk.management.ServiceAccountsApi serviceAccounts() {
        return management().serviceAccounts();
    }

    /**
     * End-entity X.509 certificates -- the ones issued to users, services and IoT devices.
     *
     *
     * <p>The same handle as {@code management().certificates()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the certificates namespace handle
     */
    public io.axiam.sdk.management.CertificatesApi certificates() {
        return management().certificates();
    }

    /**
     * Organization CAs and the per-tenant signing CAs chained beneath them.
     *
     *
     * <p>The same handle as {@code management().caCertificates()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the ca_certificates namespace handle
     */
    public io.axiam.sdk.management.CaCertificatesApi caCertificates() {
        return management().caCertificates();
    }

    /**
     * OpenPGP keys used for audit signing and encrypted data export.
     *
     *
     * <p>The same handle as {@code management().pgpKeys()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the pgp_keys namespace handle
     */
    public io.axiam.sdk.management.PgpKeysApi pgpKeys() {
        return management().pgpKeys();
    }

    /**
     * Outbound event notifications. Delivery signatures are verified with the §13 helper, which
     * this namespace configures.
     *
     *
     * <p>The same handle as {@code management().webhooks()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the webhooks namespace handle
     */
    public io.axiam.sdk.management.WebhooksApi webhooks() {
        return management().webhooks();
    }

    /**
     * Registered OAuth2/OIDC clients -- the registration half of what §12, §21 and §26 then speak
     * to.
     *
     *
     * <p>The same handle as {@code management().oauth2Clients()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the oauth2_clients namespace handle
     */
    public io.axiam.sdk.management.Oauth2ClientsApi oauth2Clients() {
        return management().oauth2Clients();
    }

    /**
     * Upstream IdP configuration and the per-user links it produces.
     *
     *
     * <p>The same handle as {@code management().federation()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the federation namespace handle
     */
    public io.axiam.sdk.management.FederationApi federation() {
        return management().federation();
    }

    /**
     * Which events raise a notification, and to whom.
     *
     *
     * <p>The same handle as {@code management().notificationRules()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the notification_rules namespace handle
     */
    public io.axiam.sdk.management.NotificationRulesApi notificationRules() {
        return management().notificationRules();
    }

    /**
     * Transactional-mail transport, configurable at organization level and overridable per tenant.
     *
     *
     * <p>The same handle as {@code management().emailConfig()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the email_config namespace handle
     */
    public io.axiam.sdk.management.EmailConfigApi emailConfig() {
        return management().emailConfig();
    }

    /**
     * The mail templates of an organization or a tenant: the effective text, its placeholders,
     * and replacing or removing an own version (AXIAM 1.9.0 or later).
     *
     * <p>The same handle as {@code management().emailTemplates()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the email_templates namespace handle
     */
    public io.axiam.sdk.management.EmailTemplatesApi emailTemplates() {
        return management().emailTemplates();
    }

    /**
     * Effective settings, and the organization/tenant layers they resolve from.
     *
     *
     * <p>The same handle as {@code management().settings()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the settings namespace handle
     */
    public io.axiam.sdk.management.SettingsApi settings() {
        return management().settings();
    }

    /**
     * Bearer tokens for the SCIM 2.0 provisioning endpoint.
     *
     *
     * <p>The same handle as {@code management().scimTokens()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the scim_tokens namespace handle
     */
    public io.axiam.sdk.management.ScimTokensApi scimTokens() {
        return management().scimTokens();
    }

    /**
     * Registration of §22 AMQP extension actors -- the admin surface §22.9 describes, which no SDK
     * could previously reach.
     *
     *
     * <p>The same handle as {@code management().reactors()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the reactors namespace handle
     */
    public io.axiam.sdk.management.ReactorsApi reactors() {
        return management().reactors();
    }

    /**
     * Per-tenant attestation policy governing the §24 ceremonies, and the compliance report over
     * it.
     *
     *
     * <p>The same handle as {@code management().webauthnPolicy()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the webauthn_policy namespace handle
     */
    public io.axiam.sdk.management.WebauthnPolicyApi webauthnPolicy() {
        return management().webauthnPolicy();
    }

    /**
     * Append-only audit log, read-only by construction.
     *
     *
     * <p>The same handle as {@code management().audit()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the audit namespace handle
     */
    public io.axiam.sdk.management.AuditApi audit() {
        return management().audit();
    }

    /**
     * GDPR self-service: the authenticated account's own export and erasure. Scoped to the caller,
     * never to another user.
     *
     *
     * <p>The same handle as {@code management().privacy()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the privacy namespace handle
     */
    public io.axiam.sdk.management.PrivacyApi privacy() {
        return management().privacy();
    }

    /**
     * Deployment-level probes and FIDO metadata state. Unauthenticated where the server leaves
     * them so.
     *
     *
     * <p>The same handle as {@code management().platform()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the platform namespace handle
     */
    public io.axiam.sdk.management.PlatformApi platform() {
        return management().platform();
    }

    /**
     * A tenant's LDAP / Active Directory identity source (CONTRACT §30): the one configuration,
     * the explicit act that links an existing local account to its directory entry, and a
     * read-only view of the sync job. Signing in needs nothing new -- a directory account calls
     * the same §1 {@code login}.
     *
     *
     * <p>The same handle as {@code management().directory()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the directory namespace handle
     */
    public io.axiam.sdk.management.DirectoryApi directory() {
        return management().directory();
    }

    /**
     * A tenant's SAML 2.0 identity provider (CONTRACT §29): the registry of service providers, the
     * import of an SP's metadata into a *draft* registration (never a write), and the lifecycle of
     * the IdP signing credential. The protocol itself -- single sign-on, single logout, the IdP
     * metadata document -- is browser and SP-to-IdP surface under /saml/v2/{tenant_id}, an SP's
     * own SAML library speaks to it, and it is not in this registry.
     *
     *
     * <p>The same handle as {@code management().saml()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the saml namespace handle
     */
    public io.axiam.sdk.management.SamlApi saml() {
        return management().saml();
    }

    /**
     * A tenant's Shared Signals Framework streams (CONTRACT §32): which receiver -- an OAuth2
     * client of the tenant -- receives which CAEP and RISC security events, as SETs pushed to its
     * endpoint or polled. The receiver's own protocol (transmitter metadata, the SSF stream
     * management API, polling) is not in this registry.
     *
     *
     * <p>The same handle as {@code management().ssf()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the ssf namespace handle
     */
    public io.axiam.sdk.management.SsfApi ssf() {
        return management().ssf();
    }

    /**
     * A tenant's outbound SCIM targets (CONTRACT §31): the downstream SCIM 2.0 service providers
     * AXIAM pushes the tenant's users and groups to, each with its delivery state. The credential
     * AXIAM pushes with is write-only. Deleting a target does not deprovision anything downstream.
     *
     *
     * <p>The same handle as {@code management().scimTargets()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the scim_targets namespace handle
     */
    public io.axiam.sdk.management.ScimTargetsApi scimTargets() {
        return management().scimTargets();
    }

    /**
     * A tenant's network segments and the RADIUS reply profile each owns (CONTRACT &sect;36,
     * contract 1.62): a segment is a node of the reserved {@code /network} subtree of the resource
     * tree (kind, VLAN, Filter-Id envelope, placement rank), its profile is the typed
     * {@code axiam-radius-reply/1} record a decision renders, and the tenant's Session-Timeout cap
     * is one more row of it. Every write is conditional on the {@code version} the caller read
     * and a {@code 409} names its {@code reason_code}. The namespace is human-only, and the
     * decision route FreeRADIUS calls is not SDK work.
     *
     * <p>The same handle as {@code management().network()} (&sect;27.2 rule 4).
     * Acquiring it performs no I/O (&sect;27.2 rule 1).
     *
     * @return the network namespace handle
     */
    public io.axiam.sdk.management.NetworkApi network() {
        return management().network();
    }

    /**
     * {@code POST /api/v1/auth/login}. Returns a typed {@link LoginResult} —
     * an MFA challenge (HTTP 202) is an expected outcome, not an exception;
     * check {@link LoginResult#mfaRequired()} before assuming a session was
     * established.
     *
     * @param email    the username or email to authenticate with
     * @param password the account password
     * @return the login outcome: either an established session ({@code mfaRequired=false})
     *         or an MFA challenge to complete via {@link #verifyMfa}
     */
    public LoginResult login(String email, String password) {
        ensureOpen();
        return login(email, password, session.beginSignIn());
    }

    private LoginResult login(String email, String password, SignIn signIn) {
        ObjectNode body = MAPPER.createObjectNode();
        putConfiguredTenant(body);
        UUID orgId = session.configuredOrgId();
        String orgSlug = session.configuredOrgSlug();
        if (orgId != null) {
            body.put("org_id", orgId.toString());
        } else if (orgSlug != null) {
            body.put("org_slug", orgSlug);
        }
        body.put("username_or_email", email);
        body.put("password", password);

        try (Response response = executeSignIn(LOGIN_PATH, body, false, signIn)) {
            if (response.code() == 200) {
                return authenticatedFrom(response, signIn);
            }
            if (response.code() == 202) {
                JsonNode wire = readJson(response);
                String challengeToken = wire.path("challenge_token").asText();
                session.requireWanted(signIn);
                return new LoginResult(true, Sensitive.of(challengeToken), null);
            }
            if (response.code() == 403) {
                // CONTRACT.md §25.2 rule 1: a 403 carrying mfa_setup_required
                // is an OUTCOME, not a refusal. The tenant requires MFA, this
                // account has none, and the server handed back the token to
                // finish.
                //
                // Matched on the body's own discriminant rather than the status
                // alone: a genuine authorization refusal is also a 403, and
                // only one of the two carries a setup_token.
                //
                // Read with peekBody, not readJson: a 403 that is NOT this
                // outcome must reach ErrorMapper with its body still intact,
                // both so the §2 authz mapping can lift action/resource_id out
                // of it and so a non-JSON body stays an AuthzError rather than
                // becoming a parse failure.
                Sensitive setupToken = readSetupToken(response);
                if (setupToken != null) {
                    session.requireWanted(signIn);
                    return LoginResult.mfaSetupRequired(setupToken);
                }
                throw ErrorMapper.fromHttpStatus(403, "login failed", response);
            }
            throw ErrorMapper.fromHttpStatus(response.code(), "login failed", response);
        }
    }

    /**
     * The {@code setup_token} from a &sect;25.2 rule 1 {@code 403}, or
     * {@code null} when this 403 is an ordinary authorization refusal.
     *
     * <p>Non-destructive: the response body is left exactly as received, so
     * the caller can still hand it to {@link ErrorMapper}.
     */
    private static @Nullable Sensitive readSetupToken(Response response) {
        try {
            JsonNode wire = MAPPER.readTree(
                    response.peekBody(MAX_POLICY_MESSAGE_PEEK_BYTES).string());
            String token = wire.path("setup_token").asText("");
            if (wire.path("mfa_setup_required").asBoolean(false) && !token.isEmpty()) {
                return Sensitive.of(token);
            }
        } catch (IOException | RuntimeException ignored) {
            // A non-JSON 403 is simply not this outcome.
        }
        return null;
    }

    /** {@code CompletableFuture} async twin of {@link #login}.
     *
     * @param email    the username or email to authenticate with
     * @param password the account password
     * @return a future resolving to the login outcome
     */
    public CompletableFuture<LoginResult> loginAsync(String email, String password) {
        return CompletableFuture.supplyAsync(() -> login(email, password));
    }

    /**
     * {@code POST /api/v1/auth/mfa/verify} (CONTRACT.md &sect;1), completing
     * the two-phase flow started by {@link #login} when {@code mfaRequired}
     * was {@code true}.
     *
     * @param mfaToken the MFA challenge token returned by {@link #login} (wrapped
     *                 in {@link Sensitive} so it never appears in a naive log/toString)
     * @param totpCode the current TOTP code from the user's authenticator app
     * @return the login outcome; {@code mfaRequired} is always {@code false} on success
     */
    public LoginResult verifyMfa(Sensitive mfaToken, String totpCode) {
        ensureOpen();
        SignIn signIn = session.beginSignIn();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("challenge_token", mfaToken.expose());
        body.put("totp_code", totpCode);

        try (Response response = executeSignIn(MFA_VERIFY_PATH, body, false, signIn)) {
            if (response.code() != 200) {
                throw ErrorMapper.fromHttpStatus(response.code(), "MFA verification failed", response);
            }
            return authenticatedFrom(response, signIn);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #verifyMfa}.
     *
     * @param mfaToken the MFA challenge token returned by {@link #login}
     * @param totpCode the current TOTP code from the user's authenticator app
     * @return a future resolving to the login outcome
     */
    public CompletableFuture<LoginResult> verifyMfaAsync(Sensitive mfaToken, String totpCode) {
        return CompletableFuture.supplyAsync(() -> verifyMfa(mfaToken, totpCode));
    }

    /**
     * {@code POST /api/v1/auth/refresh} (CONTRACT.md &sect;1), routed through
     * the single-flight {@link RefreshGuard} (&sect;9). A 401 on the refresh
     * call itself is {@link io.axiam.sdk.errors.AuthError} with no retry (&sect;9.3).
     */
    public void refresh() {
        ensureOpen();
        // N4.4 (C-12): NOT the full onCredentialChange() — refresh() renews the
        // credential this session already holds, it never establishes a
        // different one, so an adopted device token must survive this call.
        resetDecisionMemoAndScope();
        long askedUnder = session.sessionGeneration();
        String observedAccess = session.refreshableAccessToken();
        if (observedAccess == null) {
            throw new AuthError("no access token to refresh — call login() first");
        }
        // CONTRACT.md §5.2.2 rule 4: X-Axiam-Tenant is sent "as normal" on
        // refresh(), like every other authenticated call — never cleared or
        // rewritten to work around the header naming a different tenant.
        refreshGuard.refreshIfNeeded(observedAccess, askedUnder,
                () -> session.doHttpRefresh(actingTenant, askedUnder));
    }

    /** {@code CompletableFuture} async twin of {@link #refresh}.
     *
     * @return a future that completes once the refresh finishes
     */
    public CompletableFuture<Void> refreshAsync() {
        return CompletableFuture.runAsync(this::refresh);
    }

    /**
     * {@code POST /api/v1/auth/logout} (CONTRACT.md &sect;1) and clears
     * in-memory session state. The session id comes from the current access
     * token's {@code jti} claim.
     *
     * <p>The client is cleared whatever happens. Only a {@code 204} is success: after an
     * exception, do not tell the person that they are signed out, because the session may still be
     * live at the server.
     */
    public void logout() {
        ensureOpen();
        // §9 rule 9: the client is cleared first, whatever the server then answers, so that
        // neither a slow answer nor a late one can touch what signs in next.
        Departure departure = session.depart();
        resetDecisionMemoAndScope();
        if (departure != null) {
            endAtServer(departure);
        }
    }

    /**
     * Ends the departed session at the server. {@code POST /auth/logout} needs a valid access
     * token: without one, or on a {@code 401}, the session is refreshed once for this purpose alone.
     * Only a {@code 204} of the logout is a success: a refused refresh ({@code 401}) does not prove
     * that the session is over.
     */
    private void endAtServer(Departure departure) {
        boolean refreshed = false;
        if (departure.inFlight() != null) {
            // never spend the same single-use refresh token twice
            refreshed = true;
            departure = renewedBy(departure, departure.inFlight(), true);
        } else if (!departure.usable() && departure.canRefresh()) {
            refreshed = true;
            departure = renewedBy(departure, refreshDetached(departure), false);
        }
        Response response = sendLogout(departure);
        try {
            if (response.code() == 401 && !refreshed && departure.canRefresh()) {
                response.close();
                response = sendLogout(renewedBy(departure, refreshDetached(departure), false));
            }
            if (response.code() != 204) {
                throw ErrorMapper.fromHttpStatus(response.code(), "logout failed", response);
            }
            consumeBody(response);
        } finally {
            response.close();
        }
    }

    /**
     * The credentials to log out with after {@code refresh}. A refresh that failed, a {@code 401}
     * included, is reported. After one that was already running ({@code inFlight}) the logout is
     * still sent once with the access token held, if there is one.
     */
    private Departure renewedBy(Departure departure, CompletableFuture<Departure.Answer> refresh,
            boolean inFlight) {
        boolean held = inFlight && departure.access() != null;
        Departure.Answer answer;
        try {
            long deadline = SessionState.totalTimeoutMillis(httpClient);
            answer = deadline == 0 ? refresh.get() : refresh.get(deadline, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NetworkError("logout interrupted while waiting for the refresh", e);
        } catch (java.util.concurrent.ExecutionException | TimeoutException e) {
            if (held) {
                return departure;
            }
            throw new NetworkError("logout failed: the refresh it needs did not answer", e);
        }
        Departure renewed = answer.status() < 300 ? departure.renewedBy(answer) : null;
        if (renewed != null) {
            return renewed;
        }
        if (held) {
            return departure;
        }
        if (answer.status() >= 300) {
            throw ErrorMapper.fromHttpStatus(answer.status(), "logout failed: refresh refused", null);
        }
        throw new AuthError("logout failed: the refresh set no access token");
    }

    private CompletableFuture<Departure.Answer> refreshDetached(Departure departure) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("tenant_id", departure.tenantId());
        body.put("org_id", departure.orgId());
        Request request = detachedPost(io.axiam.sdk.internal.SessionState.REFRESH_PATH, body, departure,
                departure.refreshCookies(), null);
        try (Response response = session.withDeadline(transportFor(request), request).execute()) {
            return CompletableFuture.completedFuture(new Departure.Answer(response.code(),
                    okhttp3.Cookie.parseAll(response.request().url(), response.headers()),
                    response.header("X-CSRF-Token")));
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private Response sendLogout(Departure departure) {
        String access = departure.access();
        if (access == null) {
            throw new AuthError("no active session to log out");
        }
        SessionState.Claims claims = SessionState.decodeUnverifiedClaims(access);
        if (claims == null || claims.jti() == null) {
            throw new AuthError("access token has no session id (jti) to log out");
        }
        ObjectNode body = MAPPER.createObjectNode();
        body.put("session_id", claims.jti());
        return executeRequest(detachedPost(LOGOUT_PATH, body, departure, departure.logoutCookies(), access));
    }

    private Request detachedPost(String path, ObjectNode body, Departure departure,
            List<okhttp3.Cookie> cookies, @Nullable String bearer) {
        Request.Builder builder = jsonPost(path, body, true);
        builder.post(new io.axiam.sdk.internal.OneShotRequestBody(builder.build().body()))
                .tag(Detached.class, new Detached())
                .header("X-Tenant-Id", session.tenantId());
        if (actingTenant != null) {
            builder.header("X-Axiam-Tenant", actingTenant.toString());
        }
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        if (departure.csrfToken() != null) {
            builder.header("X-CSRF-Token", departure.csrfToken());
        }
        if (!cookies.isEmpty()) {
            builder.header("Cookie", cookies.stream()
                    .map(cookie -> cookie.name() + "=" + cookie.value())
                    .collect(java.util.stream.Collectors.joining("; ")));
        }
        return builder.build();
    }

    /** {@code CompletableFuture} async twin of {@link #logout}.
     *
     * @return a future that completes once logout finishes
     */
    public CompletableFuture<Void> logoutAsync() {
        return CompletableFuture.runAsync(this::logout);
    }

    // ------------------------------------------------------------------
    // OPAQUE, RFC 9807 (CONTRACT.md §23)
    // ------------------------------------------------------------------

    /**
     * {@code POST /api/v1/auth/opaque/login/start} followed by
     * {@code /finish} — OPAQUE login, RFC 9807 (CONTRACT.md &sect;23).
     *
     * <p>A sibling of {@link #login}, not a replacement. It takes the same
     * arguments and returns the same {@link LoginResult}, MFA branch included,
     * so an application can switch a tenant to OPAQUE without touching its own
     * code.
     *
     * <p><strong>What this does that {@code login} does not.</strong> The
     * password never leaves this process. What crosses the wire is a blinded
     * group element and a MAC, neither useful without the account's
     * registration record <em>and</em> the tenant's OPRF seed — so a
     * TLS-terminating proxy, an accidentally verbose request log, or a heap
     * dump on the server cannot capture a plaintext password, because the
     * server never has one. It also means a stolen record database is not
     * offline-crackable on its own, which is the pre-computation resistance
     * SRP could not offer. It does <strong>not</strong> protect against a
     * compromised AXIAM server.
     *
     * <p><strong>One round trip, and no server-proof step.</strong> SRP had to
     * guess a group before the server named one and restart the exchange if it
     * guessed wrong; {@code KE1} does not depend on the key-stretching
     * function. And where the old &sect;23.3 rule 6 had to mandate an
     * {@code M2} check in capitals — because skipping it kept only half the
     * protocol — RFC 9807's AKE authenticates the server during the handshake,
     * so opening {@code KE2} <em>is</em> the proof that it holds the record.
     * There is nothing left to skip.
     *
     * <p><strong>Cost.</strong> Runs the tenant's key-stretching function:
     * Argon2id at 19 MiB and t=2 by default, tens to hundreds of milliseconds
     * of CPU plus that memory, per attempt. That cost is the point — it is what
     * makes a stolen record expensive to attack even by someone holding the
     * OPRF seed.
     *
     * <p><strong>What happens when the exchange fails.</strong> A {@code KE2}
     * that does not open <em>is</em> the credential check, and nothing is sent
     * to {@code login/finish} afterwards (&sect;23.4 rule 7). What follows
     * depends on the {@code mode} the {@code login/start} response carried,
     * and on nothing else:
     *
     * <ul>
     *   <li>{@link OpaqueMode#OPTIONAL} — this call retries over
     *       {@link #login} with the same credentials and returns that call's
     *       outcome, success or failure. Under {@code optional} an account
     *       with no registration record is the ordinary case: every account
     *       has none the moment an operator enables OPAQUE, and acquires one
     *       only as its password is next set. Treating the failed exchange as
     *       final would lock out every user of a tenant mid-migration, which
     *       is the state {@code optional} exists to serve.</li>
     *   <li>{@link OpaqueMode#REQUIRED}, and <strong>any response with no
     *       {@code mode} field</strong> (a server older than it) — an
     *       {@link io.axiam.sdk.errors.AuthError}, and the exchange is over. No retry: under
     *       {@code required} the password endpoint answers {@code 403
     *       opaque_required} for every principal anyway, so trying would put a
     *       plaintext password on the wire for nothing.</li>
     * </ul>
     *
     * <p>{@code mode} is <strong>not</strong> downgrade protection and this SDK
     * does not present it as such: a hostile server that wanted the plaintext
     * could answer {@code 404} and get a fallback whatever it puts there. What
     * closes that is {@code required}, server-side.
     *
     * @param usernameOrEmail the username or email to authenticate with
     * @param password        the account password, as a {@code char[]} so the
     *                        caller can clear it; this SDK clears every copy it
     *                        makes but cannot clear the caller's
     * @return the login outcome, exactly as {@link #login} returns it — and,
     *         after an {@code optional}-mode fallback, literally that call's
     *         own result
     * @throws NetworkError if the tenant has OPAQUE disabled (the endpoint
     *                      answers {@code 404} — a property of the tenant, not
     *                      of any user), if {@code libaxiam_opaque_ffi} is not
     *                      installed, or if the server names a key-stretching
     *                      function this SDK cannot ask for. Deliberately not
     *                      {@link io.axiam.sdk.errors.AuthError}: reporting a configuration gap as
     *                      a credential failure would send a user off to reset
     *                      a password that works, and would stop a caller
     *                      falling back to {@link #login}
     * @throws AuthError    for a wrong password, an account that does not
     *                      exist, and a server that does not hold the record —
     *                      indistinguishable by design — under {@code required}
     *                      or a server that named no mode; under
     *                      {@code optional}, whatever {@link #login} then
     *                      raises
     */
    public LoginResult loginOpaque(String usernameOrEmail, char[] password) {
        ensureOpen();
        SignIn signIn = session.beginSignIn();

        try (LoginExchange exchange = Opaque.startLogin(password)) {
            JsonNode started = opaqueStart(OPAQUE_LOGIN_START_PATH,
                    opaqueLoginStartBody(usernameOrEmail, exchange.ke1()), "login/start", null);

            JsonNode ke2 = started.get("ke2");
            if (ke2 == null || !ke2.isTextual()) {
                throw new NetworkError("OPAQUE: login/start returned no `ke2`");
            }

            // §23.4 rule 7. Read the mode BEFORE the exchange can fail: it is
            // the only input to what happens next, and after a failure there is
            // no second response to read it from.
            OpaqueMode mode = OpaqueMode.fromWire(started);

            String ke3;
            try {
                ke3 = exchange.finish(password, ke2.asText(), KsfParams.fromWire(started));
            } catch (AuthError credentialFailure) {
                if (!mode.allowsPasswordLoginFallback()) {
                    throw credentialFailure;
                }
                // Fall through to the password login, below and OUTSIDE this
                // block -- the fallback must not run with the native exchange
                // still open, and must not be reachable from a failure of
                // login/finish itself, which is a different AuthError entirely.
                ke3 = null;
            }

            if (ke3 != null) {
                return opaqueLoginFinish(started.path("opaque_session").asText(""), ke3, signIn);
            }
        }

        // §23.4 rule 7, `optional`: an account with no registration record is
        // the ordinary mid-migration case, so the plaintext path decides. Its
        // outcome -- success or failure -- is this call's outcome; the OPAQUE
        // attempt is not reported separately, because it is indistinguishable
        // from a wrong password and saying otherwise would claim to know which
        // occurred.
        return login(usernameOrEmail, new String(password), signIn);
    }

    /**
     * Sends {@code KE3} to {@code login/finish} and reads the &sect;3 login
     * union back.
     *
     * <p>Split out so the &sect;23.4 rule 7 fallback cannot catch an
     * {@link io.axiam.sdk.errors.AuthError} raised <em>here</em> — a 401 from the server after a
     * {@code KE2} that opened perfectly well is not a failed credential check
     * and must never trigger a plaintext retry.
     */
    private LoginResult opaqueLoginFinish(String opaqueSession, String ke3, SignIn signIn) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("opaque_session", opaqueSession);
        body.put("ke3", ke3);

        try (Response response = executeSignIn(OPAQUE_LOGIN_FINISH_PATH, body, false, signIn)) {
            int code = response.code();
            // §23.2: the same 200/202/403 union as login, the pending MFA setup included.
            if (code == 403) {
                Sensitive setupToken = readSetupToken(response);
                if (setupToken != null) {
                    session.requireWanted(signIn);
                    return LoginResult.mfaSetupRequired(setupToken);
                }
            }
            if (code != 200 && code != 202) {
                throw ErrorMapper.fromHttpStatus(code, "OPAQUE login/finish failed", response);
            }
            if (code == 202) {
                JsonNode wire = readJson(response);
                session.requireWanted(signIn);
                return new LoginResult(true,
                        Sensitive.of(wire.path("challenge_token").asText()), null);
            }
            return authenticatedFrom(response, signIn);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #loginOpaque}.
     *
     * <p>Identical in every respect, &sect;23.4 rule 7's {@code optional}
     * fallback included: the retry over {@link #login} happens on the same
     * worker thread, and its outcome is what the returned future carries.
     *
     * @param usernameOrEmail the username or email to authenticate with
     * @param password        the account password
     * @return a future resolving to the login outcome
     */
    public CompletableFuture<LoginResult> loginOpaqueAsync(String usernameOrEmail, char[] password) {
        return CompletableFuture.supplyAsync(() -> loginOpaque(usernameOrEmail, password));
    }

    /**
     * Builds a registration record for {@code password}, to send with any
     * request that sets one: {@code POST /api/v1/users},
     * {@code /auth/password/change}, {@code /auth/reset/confirm} and
     * {@code /admin/bootstrap}.
     *
     * <p>The server cannot build this — it never sees the plaintext — so it has
     * to arrive with the request or not at all.
     *
     * <p>Unlike the {@code srpEnrollment} it replaces this performs I/O: one
     * {@code register/start} round trip. OPAQUE's envelope is sealed under the
     * server's oblivious PRF, so there is no offline computation that produces
     * a valid record.
     *
     * <p>Note the arguments that are gone. There is no {@code identity}: the
     * SRP version required the account's canonical <em>username</em>, and an
     * email there produced a verifier no login could ever satisfy, whereas a
     * record binds to a credential identifier the server chooses. And there is
     * no group or KDF, because those come from the {@code register/start}
     * response — a caller cannot pick a cost the server will not honour.
     *
     * @param password the plaintext being enrolled
     * @return the {@code opaque} object to attach to the request
     * @throws NetworkError if the tenant has OPAQUE disabled, if
     *                      {@code libaxiam_opaque_ffi} is not installed, or if
     *                      the server names a key-stretching function this SDK
     *                      cannot ask for
     */
    public OpaqueEnrollment opaqueEnrollment(char[] password) {
        return enroll(password, null);
    }

    /**
     * Builds a registration record for the <strong>caller's own</strong> new
     * password, sealed against the tenant the caller's account lives in.
     *
     * <p>CONTRACT.md &sect;5.2.2 rule 2. {@code POST /auth/password/change} and
     * the record that accompanies it are about the account, not about whatever
     * tenant the client is currently pointed at, and a record sealed against
     * the acting tenant is refused with <em>"the OPAQUE session was issued for
     * a different tenant"</em>.
     *
     * <p>The distinction only bites for an organization-level principal that
     * has selected another tenant to act on; for everyone else the two tenants
     * are the same value and this behaves identically to
     * {@link #opaqueEnrollment(char[])}. It is still the method to call for a
     * self-service password change, because which principal is signed in is not
     * something the call site usually knows.
     *
     * @param password the new password
     * @return the enrolment to send with the password change
     * @throws NetworkError when no login has completed on this client yet —
     *     the principal tenant is reported by the login response, so there is
     *     nothing to seal against before then — and on the same terms as
     *     {@link #opaqueEnrollment(char[])} otherwise
     */
    public OpaqueEnrollment opaqueEnrollmentForSelf(char[] password) {
        io.axiam.sdk.internal.ScopeId principalTenantId = session.principalTenantScope();
        if (principalTenantId == null) {
            throw new NetworkError(
                    "OPAQUE: no principal tenant is known yet — sign in before building a "
                            + "registration record for your own password");
        }
        return enroll(password, principalTenantId);
    }

    /**
     * The shared body of the two enrolment methods; they differ only in the
     * tenant the record is sealed against.
     */
    private OpaqueEnrollment enroll(char[] password,
            io.axiam.sdk.internal.@Nullable ScopeId principalTenantId) {
        ensureOpen();

        try (RegistrationExchange exchange = Opaque.startRegistration(password)) {
            JsonNode started = opaqueStart(OPAQUE_REGISTER_START_PATH,
                    opaqueRegisterStartBody(exchange.request(),
                            principalTenantId == null ? null : principalTenantId.id()),
                    "register/start", principalTenantId == null ? null : principalTenantId.generation());
            String record = exchange.finish(password,
                    started.path("registration_response").asText(""),
                    KsfParams.fromWire(started));
            return new OpaqueEnrollment(started.path("opaque_session").asText(""), record);
        }
    }

    /**
     * Whether this installation can perform OPAQUE (&sect;23.2).
     *
     * <p>Genuinely able to answer {@code false}, unlike the {@code srpAvailable}
     * it replaces — which was hard-coded {@code true} on the JVM because
     * {@code BigInteger} and BouncyCastle are always there. The protocol now
     * comes from {@code libaxiam_opaque_ffi} via JNA, and both are optional:
     * {@code net.java.dev.jna:jna} is an optional dependency of this SDK, and
     * the shared library is a per-platform release asset rather than a Maven
     * artifact. Ask before a login rather than discovering the gap mid-exchange.
     *
     * @return {@code true} when both are present and the library says it can
     */
    public boolean opaqueAvailable() {
        return Opaque.available();
    }

    /**
     * Sends one {@code &#42;/start} request and returns the parsed response.
     *
     * <p>Shared by both OPAQUE paths so the meaning of a failure cannot drift
     * between them. A {@code 404} is a property of the tenant ("OPAQUE is off
     * here"), not of the user and not of the credentials — so it is a
     * {@link io.axiam.sdk.errors.NetworkError} a caller can fall back on, never an
     * {@link io.axiam.sdk.errors.AuthError} that would be shown as "invalid password".
     */
    private JsonNode opaqueStart(String path, ObjectNode body, String what, @Nullable Long madeUnder) {
        Request.Builder request = jsonPost(path, body, false);
        if (madeUnder != null) {
            // the body names a tenant of this session: it goes out under no other (§27.4 rule 3)
            request.tag(io.axiam.sdk.internal.SessionTag.class,
                    new io.axiam.sdk.internal.SessionTag(madeUnder, true));
        }
        try (Response response = executeRequest(request.build())) {
            if (response.code() == 404) {
                throw new NetworkError("OPAQUE: this tenant does not offer OPAQUE "
                        + "(opaque_mode is disabled); use login() instead");
            }
            if (response.code() != 200) {
                throw ErrorMapper.fromHttpStatus(response.code(),
                        "OPAQUE " + what + " failed", response);
            }
            return readJson(response);
        }
    }

    /**
     * Builds the {@code login/start} body.
     *
     * <p>Carries the same tenant/org resolution as the password login so the
     * two paths cannot drift, and no {@code password} field — that absence is
     * the entire point of the exchange.
     */
    private ObjectNode opaqueLoginStartBody(String usernameOrEmail, String ke1) {
        ObjectNode body = opaqueWorkspaceBody();
        body.put("username_or_email", usernameOrEmail);
        body.put("ke1", ke1);
        return body;
    }

    /**
     * Builds the {@code register/start} body.
     *
     * <p>Names no account at all: enrolment binds to a credential identifier
     * the server chooses, which is why a later rename cannot invalidate a
     * credential.
     */
    private ObjectNode opaqueRegisterStartBody(
            String registrationRequest, @Nullable UUID principalTenantId) {
        ObjectNode body = opaqueWorkspaceBody();
        if (principalTenantId != null) {
            // CONTRACT.md §5.2.2 rule 2. Name the principal tenant by id and
            // drop the slug: a slug naming the acting tenant would out-vote the
            // id server-side, which is the exact confusion this override exists
            // to avoid.
            body.remove("tenant_slug");
            body.put("tenant_id", principalTenantId.toString());
        }
        body.put("registration_request", registrationRequest);
        return body;
    }

    /**
     * The tenant the client was constructed with, by the member that fits it (CONTRACT.md
     * &sect;5.1): a UUID is a {@code tenant_id}, anything else a {@code tenant_slug}.
     */
    private void putConfiguredTenant(ObjectNode body) {
        if (UUID_PATTERN.matcher(tenantId).matches()) {
            body.put("tenant_id", tenantId);
        } else {
            body.put("tenant_slug", tenantId);
        }
    }

    /** The tenant/org fields every OPAQUE request carries. */
    private ObjectNode opaqueWorkspaceBody() {
        ObjectNode body = MAPPER.createObjectNode();
        putConfiguredTenant(body);
        UUID orgId = session.configuredOrgId();
        String orgSlug = session.configuredOrgSlug();
        if (orgId != null) {
            body.put("org_id", orgId.toString());
        } else if (orgSlug != null) {
            body.put("org_slug", orgSlug);
        }
        return body;
    }

    private static AxiamUser buildUser(@Nullable String access) {
        if (access == null) {
            throw new AuthError("login succeeded but no access token was set");
        }
        SessionState.Claims claims = SessionState.decodeUnverifiedClaims(access);
        if (claims == null || claims.sub() == null || claims.tenantId() == null) {
            throw new AuthError("failed to decode access token claims after login");
        }
        return new AxiamUser(claims.sub(), claims.tenantId(), claims.roles());
    }

    // ------------------------------------------------------------------
    // Authz methods (CONTRACT.md §1): checkAccess / can / batchCheck
    // ------------------------------------------------------------------

    /** A single authorization check request (CONTRACT.md &sect;1).
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     */
    public record AccessCheck(String action, String resourceId, @Nullable String scope) {
        /** Convenience constructor for a check with no sub-resource scope.
         *
         * @param action     the action being checked
         * @param resourceId the resource identifier the action is checked against
         */
        public AccessCheck(String action, String resourceId) {
            this(action, resourceId, null);
        }
    }

    /** The outcome of a single authorization check (mirrors {@code CheckAccessResponse}).
     *
     * @param allowed whether the checked action is permitted
     * @param reason  a human-readable deny reason, or {@code null} when {@code allowed}
     * @param reasonCode machine-readable decision reason (CONTRACT.md &sect;11 rule 9, B1 deny-override): {@code "allowed"}, {@code "no_grant"} or {@code "denied_by_rule"}. <strong>The two refusals mean opposite things to the person on the other end</strong> — {@code no_grant} says <em>ask an admin for access</em>, {@code denied_by_rule} says <em>an admin has already decided</em> — which is why the contract forbids collapsing them into a bare {@code false}. {@code null} when the server omits the field, so a newer SDK against an older server degrades rather than failing. An unrecognised value is surfaced verbatim and never changes {@code allowed}, which is why this is a {@code String} rather than an enum
     *                is {@code true} or the server did not supply one
     */
    public record AccessResult(boolean allowed, @Nullable String reason, @Nullable String reasonCode) {
    }

    /**
     * {@code POST /api/v1/authz/check} — evaluates a single authorization
     * check. Read-only/idempotent: eligible for {@link Retry}'s bounded
     * backoff on a transient {@link io.axiam.sdk.errors.NetworkError}.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return the check outcome (allowed/denied, with an optional deny reason)
     */
    public AccessResult checkAccess(String action, String resourceId, @Nullable String scope) {
        return memoizedCheck(null, action, resourceId, scope);
    }

    /** {@link #checkAccess(String, String, String)} with no sub-resource scope.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @return the check outcome (allowed/denied, with an optional deny reason)
     */
    public AccessResult checkAccess(String action, String resourceId) {
        return checkAccess(action, resourceId, null);
    }

    /**
     * {@code POST /api/v1/authz/check} for an <strong>explicit subject</strong>
     * (CONTRACT.md &sect;11.2 subject propagation). Additive subject-aware
     * overload: the existing {@link #checkAccess(String, String, String)}
     * signatures are unchanged and check the client's own session; this
     * overload sets {@code subject_id} in the request body so the check is
     * evaluated for {@code subjectId} rather than the caller's session. Used by
     * {@code AxiamAuthorizationInterceptor} to check the request's authenticated
     * end user, not the application's service-account session.
     *
     * <p>Read-only/idempotent: eligible for {@link Retry}'s bounded backoff on
     * a transient {@link io.axiam.sdk.errors.NetworkError}.
     *
     * @param subjectId  the subject (user id) the check is evaluated for; sent
     *                   as {@code subject_id}
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return the check outcome (allowed/denied, with an optional deny reason)
     */
    public AccessResult checkAccess(String subjectId, String action, String resourceId, @Nullable String scope) {
        return memoizedCheck(subjectId, action, resourceId, scope);
    }

    /**
     * The shared body of both {@code checkAccess} overloads: §18 guard, §17
     * memo, §16 retry, §19 telemetry.
     *
     * <p>The call is a {@code POST} but changes no server state, so it is
     * retry-eligible: §16.2's test is "changes no server state", <em>not</em>
     * "is a GET". Gating on the verb would exclude the single most important
     * operation this policy covers.
     */
    private AccessResult memoizedCheck(@Nullable String subjectId, String action,
                                       String resourceId, @Nullable String scope) {
        ensureOpen();
        AuthzLimits.requireName("checkAccess", "action", action);
        AuthzLimits.requireName("checkAccess", "scope", scope);

        // §17: consult the memo first. Disabled by default, in which case this
        // is one map lookup that always misses. The acting tenant widens the
        // key (CONTRACT.md §17 candidate amendment, contract 1.51): since one
        // session can now ask this question of two tenants, a memo keyed on
        // the original four alone would answer tenant B's check with tenant
        // A's cached decision within the TTL.
        String key = DecisionMemo.key(subjectId, resourceId, action, scope, actingTenant);
        long askedUnder = session.sessionGeneration();
        AccessResult memoized = decisionMemo.get(key);
        if (memoized != null) {
            return memoized;
        }

        ObjectNode body = MAPPER.createObjectNode();
        if (subjectId != null) {
            body.put("subject_id", subjectId);
        }
        body.put("action", action);
        body.put("resource_id", resourceId);
        if (scope != null) {
            body.put("scope", scope);
        }

        AccessResult result = OperationPin.run(() -> Retry.withRetry(
                retryEnabled ? Retry.DEFAULT_MAX_ATTEMPTS : 1,
                attempt -> {
                    requireStillOpen();
                    return sendCheckAccess(body, "checkAccess", attempt);
                },
                AxiamClient::isRetryableNetworkError,
                telemetry,
                "checkAccess"));

        // Only a decision the server actually returned is memoized: reaching
        // here means success, so §17.1 rule 7's ban on caching a failure is
        // structural rather than a check that could be forgotten.
        // never one asked under an earlier session (rule 9)
        session.ifCurrent(askedUnder, () -> decisionMemo.put(key, result));
        return result;
    }

    /** {@code CompletableFuture} async twin of
     * {@link #checkAccess(String, String, String, String)} (the subject-aware overload).
     *
     * @param subjectId  the subject (user id) the check is evaluated for
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return a future resolving to the check outcome
     */
    public CompletableFuture<AccessResult> checkAccessAsync(
            String subjectId, String action, String resourceId, @Nullable String scope) {
        return CompletableFuture.supplyAsync(() -> checkAccess(subjectId, action, resourceId, scope));
    }

    /** {@code CompletableFuture} async twin of {@link #checkAccess(String, String, String)}.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return a future resolving to the check outcome
     */
    public CompletableFuture<AccessResult> checkAccessAsync(String action, String resourceId, @Nullable String scope) {
        return CompletableFuture.supplyAsync(() -> checkAccess(action, resourceId, scope));
    }

    /** {@link #checkAccessAsync(String, String, String)} with no sub-resource scope.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @return a future resolving to the check outcome
     */
    public CompletableFuture<AccessResult> checkAccessAsync(String action, String resourceId) {
        return checkAccessAsync(action, resourceId, null);
    }

    /** Browser/UI-scenario alias for {@link #checkAccess} (CONTRACT.md &sect;1 note).
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return {@code true} if the action is allowed
     */
    public boolean can(String action, String resourceId, @Nullable String scope) {
        return checkAccess(action, resourceId, scope).allowed();
    }

    /** {@link #can(String, String, String)} with no sub-resource scope.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @return {@code true} if the action is allowed
     */
    public boolean can(String action, String resourceId) {
        return can(action, resourceId, null);
    }

    /** {@code CompletableFuture} async twin of {@link #can(String, String, String)}.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @param scope      an optional sub-resource scope qualifier, or {@code null}
     * @return a future resolving to {@code true} if the action is allowed
     */
    public CompletableFuture<Boolean> canAsync(String action, String resourceId, @Nullable String scope) {
        return CompletableFuture.supplyAsync(() -> can(action, resourceId, scope));
    }

    /** {@link #canAsync(String, String, String)} with no sub-resource scope.
     *
     * @param action     the action being checked
     * @param resourceId the resource identifier the action is checked against
     * @return a future resolving to {@code true} if the action is allowed
     */
    public CompletableFuture<Boolean> canAsync(String action, String resourceId) {
        return canAsync(action, resourceId, null);
    }

    /**
     * {@code POST /api/v1/authz/check/batch} — evaluates an ordered list of
     * checks; results are returned in the same order as {@code checks}.
     * Read-only/idempotent: eligible for {@link Retry}'s bounded backoff.
     *
     * @param checks the ordered list of checks to evaluate
     * @return the outcomes, in the same order as {@code checks}
     */
    public List<AccessResult> batchCheck(List<AccessCheck> checks) {
        // §11.2 rule 15: every name is judged before the first request.
        for (AccessCheck check : checks) {
            AuthzLimits.requireName("batchCheck", "action", check.action());
            AuthzLimits.requireName("batchCheck", "scope", check.scope());
        }
        ensureOpen();
        return OperationPin.run(() -> {
            // More than the server takes in one request goes in order, in several; one that
            // fails fails the call, so a caller never gets a shorter list.
            List<AccessResult> results = new ArrayList<>();
            int from = 0;
            do {
                int to = Math.min(checks.size(), from + AuthzLimits.MAX_BATCH);
                results.addAll(batchCheckOnce(checks.subList(from, to)));
                from = to;
            } while (from < checks.size());
            return results;
        });
    }

    private List<AccessResult> batchCheckOnce(List<AccessCheck> checks) {
        ArrayNode checksArray = MAPPER.createArrayNode();
        for (AccessCheck check : checks) {
            ObjectNode item = MAPPER.createObjectNode();
            item.put("action", check.action());
            item.put("resource_id", check.resourceId());
            if (check.scope() != null) {
                item.put("scope", check.scope());
            }
            checksArray.add(item);
        }
        ObjectNode body = MAPPER.createObjectNode();
        body.set("checks", checksArray);

        return Retry.withRetry(
                retryEnabled ? Retry.DEFAULT_MAX_ATTEMPTS : 1,
                attempt -> {
                    requireStillOpen();
                    return sendBatchCheck(body, "batchCheck", attempt);
                },
                AxiamClient::isRetryableNetworkError,
                telemetry,
                "batchCheck");
    }

    /** {@code CompletableFuture} async twin of {@link #batchCheck}.
     *
     * @param checks the ordered list of checks to evaluate
     * @return a future resolving to the outcomes, in the same order as {@code checks}
     */
    public CompletableFuture<List<AccessResult>> batchCheckAsync(List<AccessCheck> checks) {
        return CompletableFuture.supplyAsync(() -> batchCheck(checks));
    }

    private AccessResult sendCheckAccess(ObjectNode body, String operation, int attempt) {
        TelemetryDispatcher.Span span = telemetry.startRequest(operation, "POST", CHECK_PATH, attempt);
        try (Response response = executeJsonPost(CHECK_PATH, body, true)) {
            if (!response.isSuccessful()) {
                span.end(response.code(), TelemetryEvent.Outcome.FAILURE);
                throw ErrorMapper.fromHttpStatus(response.code(), "checkAccess failed", response);
            }
            span.end(response.code(), TelemetryEvent.Outcome.SUCCESS);
            JsonNode wire = readJson(response);
            boolean allowed = wire.path("allowed").asBoolean(false);
            String reason = wire.hasNonNull("reason") ? wire.get("reason").asText() : null;
            // §11 rule 9: surfaced verbatim, including a code this SDK has
            // never heard of — the outcome is carried by `allowed` alone, so
            // an unknown code can never change it.
            String reasonCode = wire.hasNonNull("reason_code") ? wire.get("reason_code").asText() : null;
            return new AccessResult(allowed, reason, reasonCode);
        }
    }

    private List<AccessResult> sendBatchCheck(ObjectNode body, String operation, int attempt) {
        TelemetryDispatcher.Span span = telemetry.startRequest(operation, "POST", BATCH_CHECK_PATH, attempt);
        try (Response response = executeJsonPost(BATCH_CHECK_PATH, body, true)) {
            if (!response.isSuccessful()) {
                span.end(response.code(), TelemetryEvent.Outcome.FAILURE);
                throw ErrorMapper.fromHttpStatus(response.code(), "batchCheck failed", response);
            }
            span.end(response.code(), TelemetryEvent.Outcome.SUCCESS);
            JsonNode wire = readJson(response);
            List<AccessResult> results = new ArrayList<>();
            for (JsonNode item : wire.path("results")) {
                boolean allowed = item.path("allowed").asBoolean(false);
                String reason = item.hasNonNull("reason") ? item.get("reason").asText() : null;
                String reasonCode = item.hasNonNull("reason_code") ? item.get("reason_code").asText() : null;
                results.add(new AccessResult(allowed, reason, reasonCode));
            }
            if (results.size() != body.path("checks").size()) {
                // one answer per check, in order: a shorter list would shift them
                throw new NetworkError(operation + ": the server answered " + results.size()
                        + " results for " + body.path("checks").size() + " checks");
            }
            return results;
        }
    }

    private static boolean isRetryableNetworkError(RuntimeException e) {
        return e instanceof NetworkError;
    }

    // ------------------------------------------------------------------
    // OIDC / SSO relying-party helpers (CONTRACT.md §12): oidcDiscover,
    // oidcBegin, oidcExchange, oidcRefresh, loginClientCredentials,
    // introspect, revoke, ssoStart, ssoComplete. Built on this class's
    // existing httpClient/refreshGuard/session/jwksVerifier machinery —
    // §12 forbids forking any of it. See io.axiam.sdk.oidc.OidcOperations
    // for the canonical (full-argument) signatures; the overloads and
    // *Async companions here (§12.2 Java note) all delegate to them.
    // ------------------------------------------------------------------

    @Override
    public OidcConfiguration oidcDiscover() {
        ensureOpen();
        String originKey = normalizeOrigin(baseUrl);
        return oidcDiscoveryCache.get(originKey, this::fetchDiscoveryDocument);
    }

    /** The caller's document or the discovered one, on a client that is open (&sect;18.1 rule 4). */
    private OidcConfiguration configured(@Nullable OidcConfiguration given) {
        ensureOpen();
        return given != null ? given : oidcDiscover();
    }

    /** {@code CompletableFuture} async twin of {@link #oidcDiscover()}.
     *
     * @return a future resolving to the discovery document
     */
    public CompletableFuture<OidcConfiguration> oidcDiscoverAsync() {
        return CompletableFuture.supplyAsync(this::oidcDiscover);
    }

    /** {@link #oidcBegin(OidcConfiguration, String, String, Map)} with the default scope ({@code openid}) and no extra parameters.
     *
     * @param configuration the discovery document, as returned by {@link #oidcDiscover()}
     * @param redirectUri   the relying party's redirect URI
     * @return the built authorization request
     */
    public AuthorizationRequest oidcBegin(OidcConfiguration configuration, String redirectUri) {
        return oidcBegin(configuration, redirectUri, null, null);
    }

    @Override
    public AuthorizationRequest oidcBegin(OidcConfiguration configuration, String redirectUri,
            @Nullable String scope, @Nullable Map<String, String> extraParams) {
        return oidcBegin(configuration, redirectUri, scope, extraParams, null);
    }

    /**
     * {@link #oidcBegin(OidcConfiguration, String, String, Map)} with the optional {@code idp_hint}
     * (CONTRACT.md &sect;12.1, contract 1.65): sends the browser straight to a provider the
     * relying party already knows its user should use.
     *
     * <p>The hint is emitted as the query parameter {@code axiam_idp_hint} &mdash; the ninth
     * parameter after the eight of &sect;12.1 rule 5, present only when set &mdash; exactly once.
     * It is a provider's UUID, its {@code provider_slug} or a branded kind name ({@code google},
     * {@code github}, {@code facebook}, {@code apple}, {@code microsoft}). The SDK validates
     * emptiness and length only; it does not trim, fold, parse or look the value up, and the
     * server ignores a hint it cannot resolve. There is no {@code kc_idp_hint} alias.
     *
     * <p>When {@code idpHint} is set, an {@code axiam_idp_hint} entry in {@code extraParams} is
     * dropped and not emitted, so the option is the single source; when it is unset such an entry
     * passes through, still once. Under PAR the hint rides the pushed body instead
     * ({@link #oidcPar(OidcConfiguration, AuthorizationRequest, String, String, UUID, String, String)}).
     *
     * @param configuration the discovery document, as returned by {@link #oidcDiscover()}
     * @param redirectUri   the relying party's redirect URI
     * @param scope         requested scope; {@code openid} is added when absent
     * @param extraParams   additional query parameters, or {@code null}
     * @param idpHint       the provider hint, or {@code null} for none; empty or over 256 UTF-8 bytes is refused
     * @return the built authorization request
     * @throws io.axiam.sdk.errors.ValidationError if {@code idpHint} is empty or longer than 256 bytes (no URL is built)
     */
    public AuthorizationRequest oidcBegin(OidcConfiguration configuration, String redirectUri,
            @Nullable String scope, @Nullable Map<String, String> extraParams, @Nullable String idpHint) {
        checkIdpHint("oidc_begin", idpHint);
        requireOidcClientId();
        String state = OidcPkce.randomUrlSafeToken();
        String nonce = OidcPkce.randomUrlSafeToken();
        String codeVerifierRaw = OidcPkce.generateCodeVerifier();
        String codeChallenge = OidcPkce.computeCodeChallenge(codeVerifierRaw);

        HttpUrl authorizationEndpoint = HttpUrl.parse(configuration.authorization_endpoint());
        if (authorizationEndpoint == null) {
            throw new NetworkError(
                    "discovery document authorization_endpoint is not a valid URL: " + configuration.authorization_endpoint());
        }
        HttpUrl.Builder urlBuilder = authorizationEndpoint.newBuilder();

        if (extraParams != null) {
            for (Map.Entry<String, String> entry : extraParams.entrySet()) {
                if (RESERVED_AUTHORIZE_PARAMS.contains(entry.getKey())) {
                    throw new IllegalArgumentException("oidcBegin: extraParams may not override the SDK-owned "
                            + "authorization parameter \"" + entry.getKey() + "\" (CONTRACT.md §12.1 rule 5).");
                }
                if (idpHint != null && IDP_HINT_PARAM.equals(entry.getKey())) {
                    // §12.1 idp_hint rule 3: the option is the single source; a repeated
                    // axiam_idp_hint is refused by the server.
                    continue;
                }
                urlBuilder.addQueryParameter(entry.getKey(), entry.getValue());
            }
        }

        urlBuilder.addQueryParameter("response_type", "code")
                .addQueryParameter("client_id", oidcClientId)
                .addQueryParameter("redirect_uri", redirectUri)
                .addQueryParameter("scope", normalizeScope(scope))
                .addQueryParameter("state", state)
                .addQueryParameter("nonce", nonce)
                .addQueryParameter("code_challenge", codeChallenge)
                .addQueryParameter("code_challenge_method", OidcPkce.CODE_CHALLENGE_METHOD_S256);
        if (idpHint != null) {
            urlBuilder.addQueryParameter(IDP_HINT_PARAM, idpHint);
        }

        return new AuthorizationRequest(urlBuilder.build().toString(), state, nonce, Sensitive.of(codeVerifierRaw));
    }

    /**
     * §12.1 {@code idp_hint} rule 2: emptiness and length (256 UTF-8 bytes) only. Nothing else —
     * no trim, no case fold, no UUID parse, no lookup — and the value is never quoted back.
     */
    private static void checkIdpHint(String operation, @Nullable String idpHint) {
        if (idpHint == null) {
            return;
        }
        if (idpHint.isEmpty()) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "idp_hint",
                    "must not be empty; omit it (null) to send no hint (CONTRACT.md §12.1)");
        }
        if (idpHint.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_IDP_HINT_BYTES) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "idp_hint",
                    "must be at most " + MAX_IDP_HINT_BYTES + " bytes (UTF-8) (CONTRACT.md §12.1)");
        }
    }

    @Override
    public OidcTokenSet oidcExchange(OidcConfiguration configuration, String code, Sensitive codeVerifier,
            String redirectUri, String nonce, @Nullable UUID tenantId) {
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", "authorization_code")
                .add("code", code)
                .add("code_verifier", codeVerifier.expose())
                .add("redirect_uri", redirectUri)
                .add("client_id", requireOidcClientId());
        appendOidcClientSecret(form);

        JsonNode wire = postToken(configuration, form.build(), tenantId);
        requireIdToken(wire, nonce);
        return buildTokenSet(wire, configuration, nonce);
    }

    /** Bare-string convenience for {@link #oidcExchange(OidcConfiguration, String, Sensitive, String, String, UUID)}
     * (port-brief-addendum item 6: secret inputs accept either the wrapped or bare form), defaulting {@code tenantId}
     * to the client's configured tenant.
     *
     * @param configuration the discovery document the authorization request was built from
     * @param code          the authorization code the IdP redirected back with
     * @param codeVerifier  the verifier from the matching {@link AuthorizationRequest}
     * @param redirectUri   the same {@code redirect_uri} sent on the authorization request
     * @param nonce         the {@code nonce} from the matching {@link AuthorizationRequest}
     * @return the validated token set
     */
    public OidcTokenSet oidcExchange(OidcConfiguration configuration, String code, String codeVerifier,
            String redirectUri, String nonce) {
        return oidcExchange(configuration, code, Sensitive.of(codeVerifier), redirectUri, nonce, null);
    }

    /** {@code CompletableFuture} async twin of {@link #oidcExchange(OidcConfiguration, String, Sensitive, String, String, UUID)}.
     *
     * @param configuration the discovery document the authorization request was built from
     * @param code          the authorization code the IdP redirected back with
     * @param codeVerifier  the verifier from the matching {@link AuthorizationRequest}
     * @param redirectUri   the same {@code redirect_uri} sent on the authorization request
     * @param nonce         the {@code nonce} from the matching {@link AuthorizationRequest}
     * @param tenantId      tenant UUID for the {@code tenant_id} query parameter, or {@code null} to default
     * @return a future resolving to the validated token set
     */
    public CompletableFuture<OidcTokenSet> oidcExchangeAsync(OidcConfiguration configuration, String code,
            Sensitive codeVerifier, String redirectUri, String nonce, @Nullable UUID tenantId) {
        return CompletableFuture.supplyAsync(() -> oidcExchange(configuration, code, codeVerifier, redirectUri, nonce, tenantId));
    }

    @Override
    public OidcTokenSet oidcRefresh(Sensitive refreshToken, @Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        ensureOpen(); // §18.1 rule 4: use after close is an error, before any slot or request
        // §12.3 rule 4: always tenant-scoped. Resolve ONCE, before any slot, discovery or wire call; the same
        // canonical UUID is the key's tenant AND the request's tenant_id (doOidcRefresh never re-resolves).
        UUID tenant = resolveOauth2TenantId(tenantId);
        String key = oidcRefreshKey(tenant, refreshToken);

        // §9 rules 2/6a-6d apply per key; other keys run independently and concurrently, and no lock shared
        // with the §1 cookie-session refresh is held across the wire call (rule 7). The leader runs the wire
        // call on this thread; a joiner waits on this thread for its flight's own outcome.
        return oidcRefreshFlights.run(key, () -> doOidcRefresh(refreshToken, scope, tenant, configuration));
    }

    private OidcTokenSet doOidcRefresh(Sensitive refreshToken, @Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", "refresh_token")
                .add("refresh_token", refreshToken.expose())
                .add("client_id", requireOidcClientId());
        appendOidcClientSecret(form);
        if (scope != null) {
            form.add("scope", scope);
        }
        JsonNode wire = postToken(config, form.build(), tenantId);
        // No nonce: rule 6 does not apply to a refresh-issued ID token.
        return buildTokenSet(wire, config, null);
    }

    /** {@link #oidcRefresh(Sensitive, String, UUID, OidcConfiguration)} with every optional argument defaulted.
     *
     * @param refreshToken the refresh token to redeem
     * @return the refreshed token set
     */
    public OidcTokenSet oidcRefresh(Sensitive refreshToken) {
        return oidcRefresh(refreshToken, null, null, null);
    }

    /** Bare-string convenience for {@link #oidcRefresh(Sensitive)}.
     *
     * @param refreshToken the refresh token to redeem
     * @return the refreshed token set
     */
    public OidcTokenSet oidcRefresh(String refreshToken) {
        return oidcRefresh(Sensitive.of(refreshToken), null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #oidcRefresh(Sensitive)}.
     *
     * @param refreshToken the refresh token to redeem
     * @return a future resolving to the refreshed token set
     */
    public CompletableFuture<OidcTokenSet> oidcRefreshAsync(Sensitive refreshToken) {
        // Resolve the tenant and key, and join or start the flight, on the CALLER's thread: a joiner gets a
        // future of its flight's outcome and never parks a pool thread. Only the leader's wire call takes a
        // thread, from this handle's own executor rather than the common pool.
        UUID tenant;
        String key;
        try {
            ensureOpen(); // this handle may be closed while the shared executor is not (a closed rebound handle)
            tenant = resolveOauth2TenantId(null);
            key = oidcRefreshKey(tenant, refreshToken);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        return oidcRefreshFlights.submit(key, () -> doOidcRefresh(refreshToken, null, tenant, null),
                this::executeOidcRefresh);
    }

    /** Hands a leader's wire call to {@link #oidcRefreshExecutor}; after {@link #close()} that is a closed-client error. */
    private void executeOidcRefresh(Runnable wireCall) {
        try {
            oidcRefreshExecutor.execute(wireCall);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            throw new NetworkError("client is closed: this AxiamClient was shut down with close()");
        }
    }

    @Override
    public OidcTokenSet loginClientCredentials(@Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        ensureOpen();
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", "client_credentials")
                .add("client_id", requireOidcClientId())
                .add("client_secret", requireOidcClientSecret("loginClientCredentials"));
        if (scope != null) {
            form.add("scope", scope);
        }
        JsonNode wire = postToken(config, form.build(), tenantId);
        // No nonce: rule 6 does not apply to this grant, which requests no
        // openid scope and carries no id_token in practice.
        return buildTokenSet(wire, config, null);
    }

    /** {@link #loginClientCredentials(String, UUID, OidcConfiguration)} with every optional argument defaulted.
     *
     * @return the issued token set
     */
    public OidcTokenSet loginClientCredentials() {
        return loginClientCredentials(null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #loginClientCredentials()}.
     *
     * @return a future resolving to the issued token set
     */
    public CompletableFuture<OidcTokenSet> loginClientCredentialsAsync() {
        return CompletableFuture.supplyAsync(this::loginClientCredentials);
    }

    // -----------------------------------------------------------------------
    // §37 Native sign-in with a provider ID token (contract 1.65)
    // -----------------------------------------------------------------------

    /**
     * {@code POST /oauth2/token} with
     * {@code grant_type=urn:axiam:params:oauth:grant-type:provider-id-token} (CONTRACT.md &sect;37):
     * signs a user in with the ID token a provider's <em>native</em> SDK (Google, Apple, Facebook
     * Limited Login) produced for the app, and returns the client's ordinary {@link OidcTokenSet}.
     * This is the helper a mobile or desktop app uses; a public client (no secret) is its primary
     * persona, and a backend relaying the token and the raw nonce as a confidential client is
     * equally conformant.
     *
     * <p><strong>The nonce is the raw one.</strong> Generate it with {@link #nativeNonce()}, give the
     * provider's SDK {@link ProviderNonce#hashed()}, and pass {@link ProviderNonce#raw()} here. It is
     * sent byte for byte: never hashed, never replaced by the token's own {@code nonce} claim, and
     * never generated here.
     *
     * <p><strong>The ID token is single-use across the whole deployment, so this call is never
     * retried</strong> &mdash; on any status or transport failure, here or by a wrapper. Every refusal
     * of the provider token is the one generic {@code invalid_grant}, which is not refined; recover
     * with a <em>fresh</em> provider ID token and a <em>fresh</em> nonce. A transport failure after
     * the request left is a {@link io.axiam.sdk.errors.NetworkError} and indeterminate (the token may be spent). A
     * {@code consent_required} answer has spent the token too; the SDK does not turn it into a
     * browser flow. Not a token exchange (&sect;15) and never routed through one.
     *
     * <p>Neither the ID token nor the raw nonce is logged, stored, cached or echoed into an error;
     * hold both only for the length of the attempt. The request carries none of this client's
     * session: no cookie, no CSRF header, no {@code Authorization} header, no redirect followed, and
     * a {@code 401} never enters the &sect;9 refresh guard. Like {@link #loginClientCredentials()}, the
     * result is returned and <strong>not adopted</strong> as the client's own credential.
     *
     * <p>Scopes are sent only when named: an omitted list is the empty set, which adds no
     * {@code openid} (so the response carries no ID token). Pass {@code openid} to get
     * {@link OidcTokenSet#idClaims()}, validated under &sect;12.4 against the raw nonce.
     *
     * @param provider      the provider's UUID or its {@code provider_slug}, sent verbatim (a kind name such as
     *                      {@code google} is not accepted by the server unless the operator chose it as the slug)
     * @param idToken       the ID token the provider's SDK produced (a credential)
     * @param nonce         the <em>raw</em> nonce whose SHA-256 hex was given to the provider's SDK (a credential)
     * @param scopes        scopes to request, or {@code null}/empty to send none
     * @param resource      an RFC 8707 resource indicator, or {@code null} to send none
     * @param tenantId      tenant UUID for the {@code tenant_id} query parameter, or {@code null} to use the client's
     * @param configuration the discovery document, or {@code null} to discover
     * @return the issued token set
     * @throws io.axiam.sdk.errors.ValidationError if {@code provider}, {@code idToken} or {@code nonce} is empty (no request sent)
     * @throws io.axiam.sdk.errors.AuthError if the client has no usable tenant UUID (no request sent), or an ID token
     *         in the response fails &sect;12.4 validation
     * @throws OAuthProtocolError on any answer carrying an {@code error} member, at any status
     * @throws NetworkError on a transport failure, or a {@code 5xx} without a well-formed error body
     */
    public OidcTokenSet loginWithProviderIdToken(String provider, Sensitive idToken, Sensitive nonce,
            @Nullable List<String> scopes, @Nullable String resource, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        final String op = "login_with_provider_id_token";
        ensureOpen();
        // §37.2 rule 4: the three required inputs, refused locally with the field named and no value.
        if (provider == null || provider.isEmpty()) {
            throw io.axiam.sdk.internal.LocalRefusal.of(op, "provider", "must not be empty (CONTRACT.md §37.2 rule 4)");
        }
        if (idToken == null || idToken.expose().isEmpty()) {
            throw io.axiam.sdk.internal.LocalRefusal.of(op, "id_token", "must not be empty (CONTRACT.md §37.2 rule 4)");
        }
        if (nonce == null || nonce.expose().isEmpty()) {
            throw io.axiam.sdk.internal.LocalRefusal.of(op, "nonce", "must not be empty (CONTRACT.md §37.2 rule 4)");
        }
        String clientId = requireOidcClientId();
        // §12.3 rule 4 before any wire call, discovery included: a slug-only client is refused here.
        UUID tenant = resolveOauth2TenantId(tenantId);
        OidcConfiguration config = configured(configuration);

        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", PROVIDER_ID_TOKEN_GRANT)
                .add("client_id", clientId)
                .add("provider", provider)
                .add("id_token", idToken.expose())
                .add("nonce", nonce.expose());
        // §37.2 rule 7: only what the caller named; never `openid`, never an empty `scope=`.
        if (scopes != null && !scopes.isEmpty()) {
            form.add("scope", String.join(" ", scopes));
        }
        if (resource != null && !resource.isEmpty()) {
            form.add("resource", resource);
        }
        appendOidcClientSecret(form);

        String url = oauth2Url("token_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::token_endpoint, config.token_endpoint()),
                tenant);
        // The session-free transport: no cookie, no SDK access token, no CSRF header, no §9 refresh on
        // a 401, no redirect, and no silent connection retry -- the provider's token is spent once.
        Request request = new Request.Builder().url(url).post(form.build())
                .header("X-Tenant-ID", this.tenantId)
                .build();
        JsonNode wire;
        try (Response response = sessionlessHttpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                // Built from the response alone: the error never embeds the request.
                throw ErrorMapper.fromOAuth2ErrorAtAnyStatus(response.code(), response, "token request failed");
            }
            wire = readJson(response);
        } catch (IOException e) {
            throw new NetworkError("request failed: " + e.getClass().getSimpleName());
        }
        // §37.2 rule 8: validated under §12.4 against the RAW nonce, which is what the AXIAM ID token carries.
        return buildTokenSet(wire, config, nonce.expose());
    }

    /** {@link #loginWithProviderIdToken(String, Sensitive, Sensitive, List, String, UUID, OidcConfiguration)}
     * with no scopes, no resource, the client's tenant and discovery.
     *
     * @param provider the provider's UUID or slug, sent verbatim
     * @param idToken  the ID token the provider's SDK produced
     * @param nonce    the raw nonce (see {@link #nativeNonce()})
     * @return the issued token set
     */
    public OidcTokenSet loginWithProviderIdToken(String provider, Sensitive idToken, Sensitive nonce) {
        return loginWithProviderIdToken(provider, idToken, nonce, null, null, null, null);
    }

    /** Bare-string convenience for
     * {@link #loginWithProviderIdToken(String, Sensitive, Sensitive, List, String, UUID, OidcConfiguration)}
     * (wrapped on entry, as {@code tokenExchange} takes its {@code subject_token}).
     *
     * @param provider the provider's UUID or slug, sent verbatim
     * @param idToken  the ID token the provider's SDK produced
     * @param nonce    the raw nonce (see {@link #nativeNonce()})
     * @param scopes   scopes to request, or {@code null} for none
     * @return the issued token set
     */
    public OidcTokenSet loginWithProviderIdToken(String provider, String idToken, String nonce,
            @Nullable List<String> scopes) {
        return loginWithProviderIdToken(provider, Sensitive.of(idToken == null ? "" : idToken),
                Sensitive.of(nonce == null ? "" : nonce), scopes, null, null, null);
    }

    /** {@code CompletableFuture} async twin of
     * {@link #loginWithProviderIdToken(String, Sensitive, Sensitive, List, String, UUID, OidcConfiguration)}.
     * Never retried, like its twin.
     *
     * @param provider      the provider's UUID or slug, sent verbatim
     * @param idToken       the ID token the provider's SDK produced
     * @param nonce         the raw nonce
     * @param scopes        scopes to request, or {@code null}
     * @param resource      a resource indicator, or {@code null}
     * @param tenantId      a tenant override, or {@code null}
     * @param configuration the discovery document, or {@code null} to discover
     * @return a future resolving to the issued token set
     */
    public CompletableFuture<OidcTokenSet> loginWithProviderIdTokenAsync(String provider, Sensitive idToken,
            Sensitive nonce, @Nullable List<String> scopes, @Nullable String resource, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        return CompletableFuture.supplyAsync(() ->
                loginWithProviderIdToken(provider, idToken, nonce, scopes, resource, tenantId, configuration));
    }

    /**
     * Generates the nonce pair for a native sign-in (CONTRACT.md &sect;37.4) &mdash; pure local
     * computation, no network I/O, nothing stored. Give the provider's SDK
     * {@link ProviderNonce#hashed()} and pass {@link ProviderNonce#raw()} to
     * {@link #loginWithProviderIdToken(String, Sensitive, Sensitive)}.
     *
     * @return a fresh pair: 32 CSPRNG bytes as unpadded base64url, wrapped, and its SHA-256 as lower-case hex
     */
    public static ProviderNonce nativeNonce() {
        return ProviderNonce.generate();
    }

    @Override
    public IntrospectionResult introspect(Sensitive token, @Nullable String tokenTypeHint, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("token", token.expose())
                .add("client_id", requireOidcClientId())
                .add("client_secret", requireOidcClientSecret("introspect"));
        if (tokenTypeHint != null) {
            form.add("token_type_hint", tokenTypeHint);
        }
        String url = oauth2Url("introspection_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::introspection_endpoint,
                        config.introspection_endpoint()),
                tenantId);
        // A read: the transport may still recover it.
        try (Response response = executeFormPost(oauth2HttpClient, url, form.build())) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response, "introspect request failed");
            }
            JsonNode wire = readJson(response);
            return new IntrospectionResult(
                    wire.path("active").asBoolean(false),
                    wire.hasNonNull("sub") ? wire.get("sub").asText() : null,
                    wire.hasNonNull("client_id") ? wire.get("client_id").asText() : null,
                    wire.hasNonNull("scope") ? wire.get("scope").asText() : null,
                    wire.hasNonNull("token_type") ? wire.get("token_type").asText() : null,
                    wire.hasNonNull("exp") ? wire.get("exp").asLong() : null,
                    wire.hasNonNull("iat") ? wire.get("iat").asLong() : null,
                    confirmationOf(wire.get("cnf")),
                    wire.hasNonNull("aud") ? wire.get("aud").asText() : null,
                    permissionsOf(wire.get("permissions")));
        }
    }

    /** Absent or null is unbound; anything else, understood or not, is a confirmation (§12.1). */
    private static GrpcAuthzClient.@Nullable CnfConfirmation confirmationOf(@Nullable JsonNode cnf) {
        if (cnf == null || cnf.isNull()) {
            return null;
        }
        return new GrpcAuthzClient.CnfConfirmation(
                cnf.hasNonNull("x5t#S256") ? cnf.get("x5t#S256").asText() : null,
                cnf.hasNonNull("jkt") ? cnf.get("jkt").asText() : null);
    }

    private static @Nullable List<RptPermission> permissionsOf(@Nullable JsonNode permissions) {
        if (permissions == null || permissions.isNull()) {
            return null;
        }
        List<RptPermission> entries = new ArrayList<>();
        for (JsonNode entry : permissions) {
            List<String> scopes = new ArrayList<>();
            entry.path("resource_scopes").forEach(scope -> scopes.add(scope.asText()));
            try {
                entries.add(new RptPermission(UUID.fromString(entry.path("resource_id").asText()),
                        List.copyOf(scopes), entry.path("exp").asLong()));
            } catch (IllegalArgumentException e) {
                throw new NetworkError("introspect: a permission entry has no resource id", e);
            }
        }
        return List.copyOf(entries);
    }

    /** {@link #introspect(Sensitive, String, UUID, OidcConfiguration)} with every optional argument defaulted.
     *
     * @param token the token to introspect
     * @return the introspection result
     */
    public IntrospectionResult introspect(Sensitive token) {
        return introspect(token, null, null, null);
    }

    /** Bare-string convenience for {@link #introspect(Sensitive)}.
     *
     * @param token the token to introspect
     * @return the introspection result
     */
    public IntrospectionResult introspect(String token) {
        return introspect(Sensitive.of(token), null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #introspect(Sensitive)}.
     *
     * @param token the token to introspect
     * @return a future resolving to the introspection result
     */
    public CompletableFuture<IntrospectionResult> introspectAsync(Sensitive token) {
        return CompletableFuture.supplyAsync(() -> introspect(token));
    }

    @Override
    public void revoke(Sensitive token, @Nullable String tokenTypeHint, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("token", token.expose())
                .add("client_id", requireOidcClientId());
        appendOidcClientSecret(form); // a public client sends client_id alone
        if (tokenTypeHint != null) {
            form.add("token_type_hint", tokenTypeHint);
        }
        String url = oauth2Url("revocation_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::revocation_endpoint,
                        config.revocation_endpoint()),
                tenantId);
        try (Response response = executeFormPost(url, form.build())) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response, "revoke request failed");
            }
            consumeBody(response);
        }
    }

    /** {@link #revoke(Sensitive, String, UUID, OidcConfiguration)} with every optional argument defaulted.
     *
     * @param token the token to revoke
     */
    public void revoke(Sensitive token) {
        revoke(token, null, null, null);
    }

    /** Bare-string convenience for {@link #revoke(Sensitive)}.
     *
     * @param token the token to revoke
     */
    public void revoke(String token) {
        revoke(Sensitive.of(token), null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #revoke(Sensitive)}.
     *
     * @param token the token to revoke
     * @return a future that completes once revocation finishes
     */
    public CompletableFuture<Void> revokeAsync(Sensitive token) {
        return CompletableFuture.runAsync(() -> revoke(token));
    }

    /**
     * The JSON body shared by {@code ssoStart} and {@code ssoStartOauth2}: tenant and org forms
     * resolved from the arguments or the client's construction-time context (§5.1). Throws
     * {@link io.axiam.sdk.errors.AuthError} client-side, with no wire call, when either cannot be resolved.
     */
    private ObjectNode ssoStartBody(String operation, String federationConfigId, String redirectUri,
            @Nullable UUID tenantId, @Nullable String tenantSlug, @Nullable UUID orgId,
            @Nullable String orgSlug) {
        UUID resolvedTenantId = tenantId;
        String resolvedTenantSlug = tenantSlug;
        if (resolvedTenantId == null && resolvedTenantSlug == null) {
            // Default from the client's own construction-time tenant identifier
            // (§5.1 by analogy with LoginRequest): the UUID form wins when the
            // configured value looks like one, else it is treated as a slug.
            if (UUID_PATTERN.matcher(this.tenantId).matches()) {
                resolvedTenantId = UUID.fromString(this.tenantId);
            } else {
                resolvedTenantSlug = this.tenantId;
            }
        }
        UUID resolvedOrgId = orgId != null ? orgId : session.configuredOrgId();
        String resolvedOrgSlug = orgSlug != null ? orgSlug : session.configuredOrgSlug();

        if (resolvedTenantId == null && resolvedTenantSlug == null) {
            throw new AuthError(operation + " requires tenant context: pass tenantId or tenantSlug, or construct "
                    + "the client with one (CONTRACT.md §5.1).");
        }
        if (resolvedOrgId == null && resolvedOrgSlug == null) {
            throw new AuthError(operation + " requires organization context: pass orgId or orgSlug, or construct "
                    + "the client with one (CONTRACT.md §5.1).");
        }

        ObjectNode body = MAPPER.createObjectNode();
        body.put("federation_config_id", federationConfigId);
        body.put("redirect_uri", redirectUri);
        if (resolvedTenantId != null) {
            body.put("tenant_id", resolvedTenantId.toString());
        } else {
            body.put("tenant_slug", resolvedTenantSlug);
        }
        if (resolvedOrgId != null) {
            body.put("org_id", resolvedOrgId.toString());
        } else {
            body.put("org_slug", resolvedOrgSlug);
        }

        return body;
    }

    @Override
    public SsoStartResult ssoStart(String federationConfigId, String redirectUri, @Nullable UUID tenantId,
            @Nullable String tenantSlug, @Nullable UUID orgId, @Nullable String orgSlug) {
        ensureOpen();
        ObjectNode body = ssoStartBody("ssoStart", federationConfigId, redirectUri, tenantId, tenantSlug, orgId, orgSlug);

        // port-brief-addendum item 12: the federation start error body shape is
        // undocumented — this falls through to the generic §2 status mapping,
        // never OAuthProtocolError (reserved for /oauth2/* endpoints).
        try (Response response = executeJsonPost(SSO_START_PATH, body)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromHttpStatus(response.code(), "ssoStart request failed", response);
            }
            JsonNode wire = readJson(response);
            return new SsoStartResult(
                    wire.path("authorize_url").asText(),
                    wire.path("state").asText(),
                    wire.path("expires_in_secs").asLong());
        }
    }

    /** {@link #ssoStart(String, String, UUID, String, UUID, String)} defaulting tenant/org context from the client's own configuration.
     *
     * @param federationConfigId UUID of the server-side federation configuration identifying the upstream IdP
     * @param redirectUri        post-login destination, echoed back by {@code ssoComplete}
     * @return the federation start result
     */
    public SsoStartResult ssoStart(String federationConfigId, String redirectUri) {
        return ssoStart(federationConfigId, redirectUri, null, null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #ssoStart(String, String)}.
     *
     * @param federationConfigId UUID of the server-side federation configuration identifying the upstream IdP
     * @param redirectUri        post-login destination, echoed back by {@code ssoComplete}
     * @return a future resolving to the federation start result
     */
    public CompletableFuture<SsoStartResult> ssoStartAsync(String federationConfigId, String redirectUri) {
        return CompletableFuture.supplyAsync(() -> ssoStart(federationConfigId, redirectUri));
    }

    @Override
    public SsoCompleteResult ssoComplete(String state, String code) {
        return ssoComplete(state, code, null, null);
    }

    /**
     * {@link #ssoComplete(String, String)} for an application with its own callback page: what the
     * browser came back with, passed through unchanged (&sect;12.1 rule 12e, contract 1.77).
     *
     * @param state            the {@code state} of the return
     * @param code             the {@code code} of the return
     * @param callbackConfigId the provider whose callback address the browser came back to, or
     *                         {@code null}
     * @param iss              the {@code iss} parameter of the return (RFC 9207), or {@code null}
     * @return as there
     */
    public SsoCompleteResult ssoComplete(String state, String code, @Nullable UUID callbackConfigId,
            @Nullable String iss) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("state", state);
        body.put("code", code);
        callbackReturn(body, callbackConfigId, iss);

        // §4: the response's cookies and CSRF token become the session once the body has been
        // read, exactly as for login() (SessionState.adopt).
        SignIn signIn = session.beginSignIn();
        try (Response response = executeSignIn(SSO_CALLBACK_PATH, body, false, signIn)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromFederationSignIn(response.code(), "ssoComplete request failed", response);
            }
            JsonNode wire = readJson(response);
            // CONTRACT.md §5.2 rule 1: this response reports no
            // organization_level/reachable_tenant_ids (§5.2's premise for SSO), so adoption
            // leaves the principal scope unknown and the server's 403 answers.
            SsoCompleteResult completed = new SsoCompleteResult(
                    wire.path("user_id").asText(),
                    wire.path("session_id").asText(),
                    wire.path("expires_in").asLong(),
                    wire.path("redirect_uri").asText());
            session.adopt(signIn, null, () -> { });
            return completed;
        }
    }

    /** {@code CompletableFuture} async twin of {@link #ssoComplete(String, String)}.
     *
     * @param state the {@code state} value the IdP redirected back with
     * @param code  the authorization code the IdP redirected back with
     * @return a future resolving to the federation completion result
     */
    public CompletableFuture<SsoCompleteResult> ssoCompleteAsync(String state, String code) {
        return CompletableFuture.supplyAsync(() -> ssoComplete(state, code));
    }

    @Override
    public FederationProviderList ssoProviders(@Nullable UUID orgId, @Nullable String orgSlug,
            @Nullable UUID tenantId, @Nullable String tenantSlug) {
        ensureOpen();
        UUID resolvedTenantId = tenantId;
        String resolvedTenantSlug = tenantSlug;
        if (resolvedTenantId == null && resolvedTenantSlug == null) {
            if (UUID_PATTERN.matcher(this.tenantId).matches()) {
                resolvedTenantId = UUID.fromString(this.tenantId);
            } else {
                resolvedTenantSlug = this.tenantId;
            }
        }
        UUID resolvedOrgId = orgId != null ? orgId : session.configuredOrgId();
        String resolvedOrgSlug = orgSlug != null ? orgSlug : session.configuredOrgSlug();

        // Deliberately NO client-side refusal when nothing resolves. §12.1
        // note 9 makes an unknown organization, a known one with nothing
        // configured, and a request naming no workspace at all answer
        // identically -- 200 with an empty list -- precisely so the endpoint
        // cannot be used to enumerate organization or tenant slugs. Refusing
        // here would restore that two-valued answer by another route.
        HttpUrl.Builder url = HttpUrl.get(baseUrl + SSO_PROVIDERS_PATH).newBuilder();
        if (resolvedOrgId != null) {
            url.addQueryParameter("org_id", resolvedOrgId.toString());
        } else if (resolvedOrgSlug != null) {
            url.addQueryParameter("org_slug", resolvedOrgSlug);
        }
        if (resolvedTenantId != null) {
            url.addQueryParameter("tenant_id", resolvedTenantId.toString());
        } else if (resolvedTenantSlug != null) {
            url.addQueryParameter("tenant_slug", resolvedTenantSlug);
        }

        Request request = new Request.Builder().url(url.build()).get().build();
        try (Response response = executeRequest(request)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromHttpStatus(response.code(), "ssoProviders request failed", response);
            }
            JsonNode wire = readJson(response);
            List<FederationProvider> providers = new ArrayList<>();
            for (JsonNode node : wire.path("providers")) {
                JsonNode icon = node.get("button_icon");
                providers.add(new FederationProvider(
                        node.path("id").asText(),
                        node.path("provider_kind").asText(),
                        node.path("display_name").asText(),
                        node.path("protocol").asText(),
                        node.path("has_bundled_mark").asBoolean(),
                        node.path("inherited").asBoolean(),
                        icon == null || icon.isNull() ? null : icon.asText()));
            }
            return new FederationProviderList(List.copyOf(providers));
        }
    }

    /** {@link #ssoProviders(UUID, String, UUID, String)} defaulting the whole workspace from the client's own configuration.
     *
     * @return the providers to offer, possibly empty
     */
    public FederationProviderList ssoProviders() {
        return ssoProviders(null, null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #ssoProviders()}.
     *
     * @return a future resolving to the providers to offer, possibly empty
     */
    public CompletableFuture<FederationProviderList> ssoProvidersAsync() {
        return CompletableFuture.supplyAsync(this::ssoProviders);
    }

    @Override
    public SsoStartResult ssoStartOauth2(String federationConfigId, String redirectUri, @Nullable UUID tenantId,
            @Nullable String tenantSlug, @Nullable UUID orgId, @Nullable String orgSlug) {
        ensureOpen();
        ObjectNode body = ssoStartBody("ssoStartOauth2", federationConfigId, redirectUri, tenantId, tenantSlug, orgId,
                orgSlug);
        // No PKCE anywhere in this body, and there must not be: the verifier is
        // generated and held server-side (§12.1 note 11).

        // The federation endpoints document no error schema, so this falls
        // through to the generic §2 status mapping, never OAuthProtocolError
        // (§12.3 rule 3 scopes that to /oauth2/*). One case is worth naming: a
        // 400 can mean the redirectUri is not on an origin the deployment
        // accepts (§12.1 rule 12a), and §2's 400 row makes that a NetworkError
        // -- this taxonomy's configuration/programming-error member, distinct
        // from the AuthError a 401 gets. It is not retried.
        try (Response response = executeJsonPost(SSO_OAUTH2_START_PATH, body)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromHttpStatus(response.code(), "ssoStartOauth2 request failed", response);
            }
            JsonNode wire = readJson(response);
            return new SsoStartResult(
                    wire.path("authorize_url").asText(),
                    wire.path("state").asText(),
                    wire.path("expires_in_secs").asLong());
        }
    }

    /** {@link #ssoStartOauth2(String, String, UUID, String, UUID, String)} defaulting tenant/org context from the client's own configuration.
     *
     * @param federationConfigId UUID of the federation configuration, from the providers listing
     * @param redirectUri        the SPA callback route, sent to the provider verbatim
     * @return the federation start result
     */
    public SsoStartResult ssoStartOauth2(String federationConfigId, String redirectUri) {
        return ssoStartOauth2(federationConfigId, redirectUri, null, null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #ssoStartOauth2(String, String)}.
     *
     * @param federationConfigId UUID of the federation configuration, from the providers listing
     * @param redirectUri        the SPA callback route, sent to the provider verbatim
     * @return a future resolving to the federation start result
     */
    public CompletableFuture<SsoStartResult> ssoStartOauth2Async(String federationConfigId, String redirectUri) {
        return CompletableFuture.supplyAsync(() -> ssoStartOauth2(federationConfigId, redirectUri));
    }

    @Override
    public SsoCompleteResult ssoCompleteOauth2(String state, String code) {
        return ssoCompleteOauth2(state, code, null, null);
    }

    /**
     * {@link #ssoCompleteOauth2(String, String)} for an application with its own callback page: what the
     * browser came back with, passed through unchanged (&sect;12.1 rule 12e, contract 1.77).
     *
     * @param state            the {@code state} of the return
     * @param code             the {@code code} of the return
     * @param callbackConfigId the provider whose callback address the browser came back to, or
     *                         {@code null}
     * @param iss              the {@code iss} parameter of the return (RFC 9207), or {@code null}
     * @return as there
     */
    public SsoCompleteResult ssoCompleteOauth2(String state, String code, @Nullable UUID callbackConfigId,
            @Nullable String iss) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("state", state);
        body.put("code", code);
        callbackReturn(body, callbackConfigId, iss);
        return completeFederationSession(SSO_OAUTH2_CALLBACK_PATH, body, "ssoCompleteOauth2");
    }

    /** {@code CompletableFuture} async twin of {@link #ssoCompleteOauth2(String, String)}.
     *
     * @param state the {@code state} the provider redirected back with
     * @param code  the authorization code the provider redirected back with
     * @return a future resolving to the federation completion result
     */
    public CompletableFuture<SsoCompleteResult> ssoCompleteOauth2Async(String state, String code) {
        return CompletableFuture.supplyAsync(() -> ssoCompleteOauth2(state, code));
    }

    @Override
    public SsoCompleteResult ssoCompleteHandoff(String code) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("code", code);
        // Exactly one wire call, so a terminal 401 cannot become a retry by
        // accident (§12.1 note 12): the code is spent either way.
        return completeFederationSession(SSO_HANDOFF_PATH, body, "ssoCompleteHandoff");
    }

    /** {@code CompletableFuture} async twin of {@link #ssoCompleteHandoff(String)}.
     *
     * @param code the single-use code read from the {@code axiam_handoff} query parameter
     * @return a future resolving to the federation completion result
     */
    public CompletableFuture<SsoCompleteResult> ssoCompleteHandoffAsync(String code) {
        return CompletableFuture.supplyAsync(() -> ssoCompleteHandoff(code));
    }

    /**
     * The shared body of the two session-establishing federation POSTs: one
     * wire call, the §2 status mapping on anything but success, and the same
     * cookie-jar/CSRF sync every other response through {@code httpClient}
     * receives (§4, §3).
     */
    private SsoCompleteResult completeFederationSession(String path, ObjectNode body, String operation) {
        ensureOpen();
        SignIn signIn = session.beginSignIn();
        try (Response response = executeSignIn(path, body, false, signIn)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromFederationSignIn(response.code(), operation + " request failed", response);
            }
            JsonNode wire = readJson(response);
            SsoCompleteResult completed = new SsoCompleteResult(
                    wire.path("user_id").asText(),
                    wire.path("session_id").asText(),
                    wire.path("expires_in").asLong(),
                    wire.path("redirect_uri").asText());
            session.adopt(signIn, null, () -> { });
            return completed;
        }
    }

    // ------------------------------------------------------------------
    // OIDC internals
    // ------------------------------------------------------------------

    private OidcConfiguration fetchDiscoveryDocument() {
        Request request = new Request.Builder().url(baseUrl + DISCOVERY_PATH).get().build();
        try (Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromHttpStatus(response.code(), "oidc discovery request failed", response);
            }
            OidcConfiguration document = parseDiscoveryDocument(readJson(response));
            if (oidcExpectedIssuer != null && !oidcExpectedIssuer.equals(document.issuer())) {
                throw new AuthError("the discovery document's issuer is not the configured expected issuer");
            }
            return document;
        } catch (IOException e) {
            throw new NetworkError("oidc discovery request failed: " + e.getMessage(), e);
        }
    }

    private static OidcConfiguration parseDiscoveryDocument(JsonNode wire) {
        return new OidcConfiguration(
                wire.path("issuer").asText(""),
                wire.path("authorization_endpoint").asText(""),
                wire.path("token_endpoint").asText(""),
                wire.path("userinfo_endpoint").asText(""),
                wire.path("jwks_uri").asText(""),
                wire.path("revocation_endpoint").asText(""),
                wire.path("introspection_endpoint").asText(""),
                textList(wire, "response_types_supported"),
                textList(wire, "subject_types_supported"),
                textList(wire, "id_token_signing_alg_values_supported"),
                textList(wire, "scopes_supported"),
                textList(wire, "token_endpoint_auth_methods_supported"),
                textList(wire, "claims_supported"),
                textList(wire, "grant_types_supported"),
                wire.hasNonNull("device_authorization_endpoint")
                        ? wire.get("device_authorization_endpoint").asText() : null,
                wire.hasNonNull("pushed_authorization_request_endpoint")
                        ? wire.get("pushed_authorization_request_endpoint").asText() : null,
                wire.hasNonNull("end_session_endpoint")
                        ? wire.get("end_session_endpoint").asText() : null,
                wire.path("backchannel_logout_supported").asBoolean(false),
                wire.path("backchannel_logout_session_supported").asBoolean(false),
                parseMtlsEndpointAliases(wire),
                // Contract 1.42 marks both REQUIRED in openapi.json; they are
                // read as optional here on purpose. RFC 8414 defines no default
                // for either, so an absent code_challenge_methods_supported does
                // NOT mean S256 (CONTRACT.md §21.5) — and §12.3 rule 6 means this
                // model must still parse a document from a non-AXIAM OP that
                // predates them. `null` is "the OP published nothing", which is
                // information an empty list would destroy.
                textListOrNull(wire, "code_challenge_methods_supported"),
                textListOrNull(wire, "token_endpoint_auth_signing_alg_values_supported"),
                // Contract 1.58 (CONTRACT.md §21.5, §33): optional, as every
                // conditionally-advertised endpoint is — absence means "this
                // server does not support CIBA", never a URL to synthesise.
                wire.hasNonNull("backchannel_authentication_endpoint")
                        ? wire.get("backchannel_authentication_endpoint").asText() : null,
                textListOrNull(wire, "backchannel_token_delivery_modes_supported"),
                wire.path("backchannel_user_code_parameter_supported").isBoolean()
                        ? wire.get("backchannel_user_code_parameter_supported").asBoolean() : null,
                textListOrNull(wire, "backchannel_authentication_request_signing_alg_values_supported"));
    }

    /**
     * Parses the RFC 8705 &sect;5 {@code mtls_endpoint_aliases} object
     * (contract 1.40, CONTRACT.md &sect;21.3 rule 2), or {@code null} when the
     * document carries none.
     *
     * <p>Absence is never an error: it means "no separate mTLS host", not
     * "mTLS unsupported". Each member is read independently, so a partial
     * object — which RFC 8705 &sect;5 permits — aliases what it names and
     * leaves the rest falling back to the top-level entries, rather than
     * failing the whole document.
     */
    private static @Nullable MtlsEndpointAliases parseMtlsEndpointAliases(JsonNode wire) {
        if (!wire.hasNonNull("mtls_endpoint_aliases")) {
            return null;
        }
        JsonNode aliases = wire.get("mtls_endpoint_aliases");
        return new MtlsEndpointAliases(
                aliasEntry(aliases, "token_endpoint"),
                aliasEntry(aliases, "userinfo_endpoint"),
                aliasEntry(aliases, "revocation_endpoint"),
                aliasEntry(aliases, "introspection_endpoint"),
                aliasEntry(aliases, "device_authorization_endpoint"),
                aliasEntry(aliases, "pushed_authorization_request_endpoint"),
                aliasEntry(aliases, "backchannel_authentication_endpoint"));
    }

    private static @Nullable String aliasEntry(JsonNode aliases, String field) {
        return aliases.hasNonNull(field) ? aliases.get(field).asText() : null;
    }

    /**
     * The endpoint a call should use, preferring its RFC 8705 &sect;5 alias
     * when this client presents a &sect;6.1 certificate (CONTRACT.md
     * &sect;21.3 rule 2).
     *
     * <p>Three things this deliberately does NOT do, each of them a documented
     * way to get rule 2 wrong:
     *
     * <ul>
     *   <li>An absent {@code mtls_endpoint_aliases} is never an error. It means
     *       "no separate mTLS host", not "mTLS unsupported" — a deployment
     *       running {@code client_auth = optional} on one listener serves both
     *       populations at the conventional endpoints and correctly publishes
     *       nothing.</li>
     *   <li>{@code pick} can only reach {@link MtlsEndpointAliases}, so
     *       {@code authorization_endpoint}, {@code end_session_endpoint} and
     *       {@code jwks_uri} are unreachable rather than merely unused: they
     *       are front-channel or public, and an mTLS host would raise a
     *       certificate-chooser dialog in the user's browser.</li>
     *   <li>{@code issuer} is untouched. It is an identifier, not an endpoint,
     *       and &sect;12.4 rule 3 still compares a token's {@code iss} against
     *       {@code configuration.issuer()} by exact string — including for a
     *       token minted at an alias endpoint.</li>
     * </ul>
     *
     * <p>A {@code null} result for a conditionally-advertised endpoint still
     * means "this server does not support the feature" — the caller raises
     * that, and never concatenates a URL onto the issuer.
     */
    private String preferredEndpoint(
            OidcConfiguration configuration,
            Function<MtlsEndpointAliases, @Nullable String> pick,
            String topLevel) {
        return preferredEndpointOrNull(configuration, pick, topLevel);
    }

    /**
     * {@link #preferredEndpoint} for a conditionally-advertised endpoint,
     * where {@code null} at both levels still means "this server does not
     * support the feature" — the caller raises that, and never concatenates a
     * URL onto the issuer.
     *
     * @param configuration the discovery document
     * @param pick          selects the endpoint from the alias object
     * @param topLevel      the top-level entry of the same name, or {@code null}
     * @return the alias, else the top-level entry, else {@code null}
     */
    private @Nullable String preferredEndpointOrNull(
            OidcConfiguration configuration,
            Function<MtlsEndpointAliases, @Nullable String> pick,
            @Nullable String topLevel) {
        MtlsEndpointAliases aliases = configuration.mtls_endpoint_aliases();
        if (presentsClientCertificate && aliases != null) {
            String alias = pick.apply(aliases);
            if (alias != null && !alias.isEmpty()) {
                assertUsableMtlsAlias(alias, topLevel);
                return alias;
            }
        }
        return topLevel;
    }

    /**
     * Refuses an {@code mtls_endpoint_aliases} entry that cannot carry a client
     * certificate (CONTRACT.md &sect;21.3.1 vector C, contract 1.43).
     *
     * <p>Falling back to the top-level endpoint looks like the safe answer and
     * is the dangerous one: the caller asked to authenticate with a
     * certificate, the operator published something unusable, and sending the
     * certificate to the front-channel host authenticates nothing while
     * appearing to work.
     *
     * <p>Two defects, each a refusal on its own:
     *
     * <ul>
     *   <li><strong>Not an absolute URL.</strong> A relative alias resolves
     *       against nothing the client holds, and the base that might seem
     *       obvious &mdash; the issuer's host &mdash; is precisely the host the
     *       alias exists to name a different one from.</li>
     *   <li><strong>A scheme weaker than the endpoint it replaces.</strong> An
     *       alias substitutes for exactly one top-level endpoint, so that is
     *       what it is compared against: {@code https} &rarr; {@code http} is a
     *       downgrade, while {@code http} &rarr; {@code http} is a development
     *       deployment, which AXIAM's own {@code build_mtls_aliases} supports
     *       and this suite's harness is.</li>
     * </ul>
     *
     * <p>The refusal is an {@link io.axiam.sdk.errors.AuthError}, matching every other "the
     * discovery document advertises something this client cannot use" in this
     * class. It also matters operationally: &sect;16.3 retries
     * {@link io.axiam.sdk.errors.NetworkError} and only that, so the other
     * choice would have attempted a permanent, deterministic misconfiguration
     * three times and reported it as transient.
     *
     * @param alias    the published alias
     * @param replaces the top-level endpoint it stands in for, or {@code null}
     *                 when the document names none
     * @throws AuthError if the alias cannot carry a client certificate
     */
    private static void assertUsableMtlsAlias(String alias, @Nullable String replaces) {
        URI parsed;
        try {
            parsed = URI.create(alias);
        } catch (IllegalArgumentException e) {
            parsed = null;
        }
        if (parsed == null || parsed.getScheme() == null || parsed.getHost() == null) {
            throw new AuthError("mtls_endpoint_aliases publishes \"" + alias + "\", which is not an absolute URL. "
                    + "Refusing rather than falling back to the top-level endpoint: this call presents a client "
                    + "certificate, and sending it to the front-channel host would authenticate nothing while "
                    + "appearing to work (CONTRACT.md §21.3.1 vector C)");
        }
        boolean replacedIsTls = replaces != null && replaces.regionMatches(true, 0, "https://", 0, 8);
        if (replacedIsTls && !"https".equalsIgnoreCase(parsed.getScheme())) {
            throw new AuthError("mtls_endpoint_aliases publishes \"" + alias + "\", whose scheme is \""
                    + parsed.getScheme() + "\", in place of an https endpoint. That is a downgrade, and mutual TLS "
                    + "over cleartext is a contradiction; refusing rather than falling back to the top-level "
                    + "endpoint (CONTRACT.md §21.3.1 vector C)");
        }
    }

    /**
     * {@link #textList} for a member whose <em>absence</em> is meaningful:
     * returns {@code null} rather than an empty list when the document does
     * not carry {@code field} (or carries JSON {@code null}). Used for the
     * discovery members RFC 8414 gives no default — see
     * {@link #parseDiscoveryDocument}.
     */
    private static @Nullable List<String> textListOrNull(JsonNode wire, String field) {
        JsonNode node = wire.get(field);
        if (node == null || node.isNull() || !node.isArray()) {
            return null;
        }
        return textList(wire, field);
    }

    private static List<String> textList(JsonNode wire, String field) {
        List<String> values = new ArrayList<>();
        for (JsonNode item : wire.path(field)) {
            values.add(item.asText());
        }
        return values;
    }

    /**
     * Normalizes a URL to a discovery-cache key: lowercased scheme and host
     * with the port always explicit (CONTRACT.md &sect;12.3 rule 6).
     */
    private static String normalizeOrigin(String url) {
        URI uri = URI.create(url);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        String portStr = port != -1
                ? String.valueOf(port)
                : ("https".equals(scheme) ? "443" : "http".equals(scheme) ? "80" : "");
        return scheme + "://" + host + ":" + portStr;
    }

    /**
     * Normalizes the requested scope to a space-separated string that always
     * contains {@code openid} (§12.1 rule 4). Duplicate entries are collapsed.
     */
    private static String normalizeScope(@Nullable String scope) {
        List<String> values = new ArrayList<>();
        if (scope != null) {
            for (String part : scope.trim().split("\\s+")) {
                if (!part.isEmpty()) {
                    values.add(part);
                }
            }
        }
        if (!values.contains("openid")) {
            values.add(0, "openid");
        }
        return String.join(" ", new LinkedHashSet<>(values));
    }

    private String requireOidcClientId() {
        if (oidcClientId == null || oidcClientId.isBlank()) {
            throw new AuthError("this OIDC operation requires Builder.oidcClientId(...) to be configured at "
                    + "AxiamClient construction time (CONTRACT.md §12).");
        }
        return oidcClientId;
    }

    // -----------------------------------------------------------------------
    // §14 Device Authorization Grant (RFC 8628)
    // -----------------------------------------------------------------------

    /** {@code grant_type} of the device access-token request (RFC 8628 §3.4). */
    private static final String DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

    /**
     * Polling interval used when the authorization response omits
     * {@code interval} (RFC 8628 §3.2, §14.2 rule 2). An SDK MUST NOT
     * hard-code a faster floor.
     */
    static final int DEFAULT_DEVICE_POLL_INTERVAL_SECONDS = 5;

    /**
     * Seconds added to the polling interval on each {@code slow_down}
     * (§14.2 rule 1). The increase is permanent and cumulative.
     */
    static final int SLOW_DOWN_INCREMENT_SECONDS = 5;

    @Override
    public DeviceAuthorization deviceAuthorize(@Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        String endpoint = preferredEndpointOrNull(config, MtlsEndpointAliases::device_authorization_endpoint,
                config.device_authorization_endpoint());
        if (endpoint == null || endpoint.isEmpty()) {
            throw new AuthError("the authorization server's discovery document advertises no "
                    + "device_authorization_endpoint: this server does not support the device grant "
                    + "(CONTRACT.md §14.1)");
        }

        // Contract 1.62, §14.1 rule 2: a client CONFIGURED with a credential sends it here as
        // at its other token requests -- the secret as `client_secret` in the form body (never
        // `Authorization: Basic`, §12.1 rule 3, whichever of client_secret_post and
        // client_secret_basic the client is registered for), or the §6.1 certificate on the
        // connection. A public client (no secret configured) sends none and is not refused:
        // appendOidcClientSecret adds nothing for it. The SDK never borrows a secret from
        // another configuration and never invents one.
        FormBody.Builder form = new FormBody.Builder().add("client_id", requireOidcClientId());
        appendOidcClientSecret(form);
        if (scope != null) {
            form.add("scope", scope);
        }

        String url = oauth2Url("device_authorization_endpoint", endpoint, tenantId);
        try (Response response = executeFormPost(url, form.build())) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response,
                        "device authorization request failed");
            }
            JsonNode wire = readJson(response);
            int interval = wire.path("interval").asInt(0);
            return new DeviceAuthorization(
                    Sensitive.of(wire.path("device_code").asText()),
                    wire.path("user_code").asText(),
                    wire.path("verification_uri").asText(),
                    wire.hasNonNull("verification_uri_complete")
                            ? wire.get("verification_uri_complete").asText() : null,
                    wire.path("expires_in").asInt(),
                    // §14.2 rule 2: the interval comes from the response; only
                    // its absence falls back to the RFC default. A server-sent
                    // 0 is treated as absent — polling with no delay is never
                    // what the server meant.
                    interval > 0 ? interval : DEFAULT_DEVICE_POLL_INTERVAL_SECONDS);
        }
    }

    /** {@link #deviceAuthorize(String, UUID, OidcConfiguration)} with every optional argument defaulted.
     *
     * @return the code pair the device shows its user
     */
    public DeviceAuthorization deviceAuthorize() {
        return deviceAuthorize(null, null, null);
    }

    /**
     * {@code POST /api/v1/auth/device} — the mTLS device login (CONTRACT.md
     * &sect;6.1 rules 6-10, contract 1.51). Not to be confused with
     * {@link #deviceLogin} (RFC 8628's device AUTHORIZATION grant, an unrelated
     * flow with its own polling loop) — this is the single-call login a device
     * makes once it already holds the client certificate {@link Builder#clientCertificate}
     * configured.
     *
     * <p><strong>Rule 7 — reachable only with a certificate.</strong> On a
     * client built without {@link Builder#clientCertificate}, this refuses
     * client-side, with <strong>zero wire calls</strong>: going to the wire
     * would only earn the server's own {@code 401} for the same reason, so this
     * turns a configuration mistake into an immediate, local one instead of an
     * authentication failure a caller has to interpret.
     *
     * <p><strong>Adoption (rule 6).</strong> The returned {@link DeviceToken#accessToken()}
     * is adopted as this client's credential exactly as a completed login's is —
     * every subsequent same-host request carries it as {@code Authorization:
     * Bearer}. The server sets no cookie on this route, and this SDK has
     * otherwise always authenticated through the cookie jar, so every such
     * request ALSO carries an explicit empty {@code Cookie} header: the server
     * reads {@code axiam_access} before {@code Authorization}, and a cookie left
     * over from an earlier session would otherwise silently outrank the device
     * token this call means to authenticate as. The previous credential (of any
     * kind) is cleared first, the &sect;17 decision memo is dropped, and the
     * &sect;5.2 acting-tenant gate resets to "no login result held" — a device
     * holds none.
     *
     * <p><strong>Rules 6 and 8 — never the refresh guard.</strong> There is no
     * refresh token for this credential. A {@code 401} on THIS call, and a
     * later {@code 401} on the token it returns, are both surfaced as
     * {@link io.axiam.sdk.errors.AuthError} verbatim, with no refresh attempt — the caller's
     * recovery is calling this method again. A {@code 429} is not an
     * authentication failure (&sect;16).
     *
     * <p>Every refusal from the server is a {@code 401} (&sect;6.1 rule 8): an
     * unknown, untrusted, expired, revoked or unbound certificate, and a
     * {@code Server}-type certificate, all answer this way — the message
     * differs by case and this SDK surfaces it verbatim.
     *
     * <p><strong>The returned token is certificate-bound</strong> (&sect;10.1
     * rule 9): a resource server accepting it must verify the sender
     * constraint against the SAME connection's certificate, e.g. via
     * {@code JwksVerifier#verifySenderConstrained} — accepting it through a
     * plain {@code verifyAccessToken} call is refused by design (the contract
     * 1.51 fix this SDK ships).
     *
     * @return the device token, already adopted as this client's credential
     * @throws AuthError if this client was built with no client certificate
     *                    (zero wire calls), or if the server refused the
     *                    certificate presented (rule 8)
     */
    public DeviceToken authenticateDevice() {
        ensureOpen();
        if (!presentsClientCertificate) {
            throw new AuthError(
                    "authenticateDevice() requires a client certificate — configure one via "
                            + "AxiamClient.builder(...).clientCertificate(certPem, keyPem) before "
                            + "calling it (CONTRACT.md §6.1 rule 7); refusing client-side rather "
                            + "than making a request the server would only 401 for the same reason");
        }
        SignIn signIn = session.beginSignIn();
        Request request = new Request.Builder()
                .url(baseUrl + io.axiam.sdk.internal.SessionState.DEVICE_AUTH_PATH)
                .tag(SignIn.class, signIn)
                .post(RequestBody.create(new byte[0], JSON))
                .build();
        try (Response response = session.withDeadline(transportFor(request), request).execute()) {
            if (!response.isSuccessful()) {
                // CONTRACT 1.52 N4.2 (C-12): a refused device login changes NO
                // client state — the previous credential (of any kind), the
                // §17 decision memo and the §5.2 acting-tenant gate are all
                // left exactly as they were. Adoption therefore
                // runs only below, after this response is known successful,
                // never before the request like this used to.
                // Rule 8: every refusal is a 401, mapped to AuthError like any
                // other; §16's 429 is not an authentication failure and
                // ErrorMapper already keeps the two apart.
                throw ErrorMapper.fromHttpStatus(
                        response.code(), "authenticateDevice failed", response);
            }
            JsonNode wire = readJson(response);
            String accessToken = wire.path("access_token").asText();
            // §6.1 rules 6/9: this call changes the subject (from whatever this
            // session held, if anything, to the device) exactly as login() does
            // — but only now that the server has actually confirmed it (N4.2).
            session.adopt(signIn, accessToken, () -> { });
            return new DeviceToken(
                    Sensitive.of(accessToken),
                    wire.path("token_type").asText("Bearer"),
                    wire.path("expires_in").asLong(900));
        } catch (IOException e) {
            throw new NetworkError("authenticateDevice request failed: " + e.getMessage(), e);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #authenticateDevice()}.
     *
     * @return a future resolving to the device token
     */
    public CompletableFuture<DeviceToken> authenticateDeviceAsync() {
        return CompletableFuture.supplyAsync(this::authenticateDevice);
    }

    /** The jitter of the polls' in-attempt backoff; a test pins it (package-private). */
    private volatile java.util.Random pollJitter = new java.security.SecureRandom();

    void setPollJitterForTesting(java.util.Random random) {
        this.pollJitter = random;
    }

    /**
     * The pace of a poll's &sect;16 retry. With a clock and a deadline (a device or CIBA loop,
     * &sect;14.2 rule 4, &sect;34.2 P10) a retry whose full wait (jittered backoff floored at
     * {@code Retry-After}) reaches the deadline is not sent, and waits are slept on the clock;
     * a bare poll admits every retry and sleeps for real.
     */
    private io.axiam.sdk.internal.Retry.Pacer pollPacer(io.axiam.sdk.oidc.@Nullable CibaClock clock,
                                                         java.time.@Nullable Instant deadline) {
        if (clock == null || deadline == null) {
            return new io.axiam.sdk.internal.Retry.Pacer() {
                @Override
                public boolean admits(long delayMillis) {
                    return true;
                }

                @Override
                public void sleep(long delayMillis) throws InterruptedException {
                    Thread.sleep(delayMillis);
                }

                @Override
                public java.util.Random random() {
                    return pollJitter;
                }
            };
        }
        return new io.axiam.sdk.internal.Retry.Pacer() {
            @Override
            public boolean admits(long delayMillis) {
                // No request follows the deadline, so a retry whose full wait would reach it is not
                // sent; the error surfaces and the loop reports expired_token.
                return clock.now().plusMillis(delayMillis).isBefore(deadline);
            }

            @Override
            public void sleep(long delayMillis) throws InterruptedException {
                clock.sleep(Duration.ofMillis(delayMillis));
            }

            @Override
            public java.util.Random random() {
                return pollJitter;
            }
        };
    }

    @Override
    public OidcTokenSet devicePoll(Sensitive deviceCode, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration) {
        return devicePoll(deviceCode, tenantId, configuration, null, null);
    }

    /**
     * A device or CIBA poll belongs to the session in effect when it started, or to "no
     * session": a sign-in, logout or close since then abandons it, and nothing more is sent.
     */
    private void requirePollSession(long askedUnder) {
        if (session.sessionGeneration() != askedUnder) {
            throw new AuthError("the session changed (login, logout or close) while polling; the poll "
                    + "is abandoned");
        }
    }

    /**
     * {@link #devicePoll(Sensitive, UUID, OidcConfiguration)} as {@code deviceLogin} calls it: the
     * &sect;16 retry inside the poll never waits past {@code deadline} (&sect;14.2 rule 4) and
     * sleeps on {@code clock}. A bare poll ({@code null}, {@code null}) keeps the unbounded
     * &sect;16 behaviour.
     */
    OidcTokenSet devicePoll(Sensitive deviceCode, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration, io.axiam.sdk.oidc.@Nullable CibaClock clock,
            java.time.@Nullable Instant deadline) {
        return devicePoll(deviceCode, tenantId, configuration, clock, deadline, session.sessionGeneration());
    }

    /** A poll of the grant that belongs to the session {@code askedUnder} (§9 rule 8). */
    private OidcTokenSet devicePoll(Sensitive deviceCode, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration, io.axiam.sdk.oidc.@Nullable CibaClock clock,
            java.time.@Nullable Instant deadline, long askedUnder) {
        OidcConfiguration config = configured(configuration);
        // §14.1 rule 3: the poll names its client on EVERY poll (the server reads the client
        // before it looks at the device code), and rule 2: it sends the client's credential by
        // the rules of its other token requests -- `client_secret` in the body for a client
        // configured with a secret, the certificate on the connection for an mTLS client,
        // nothing for a public client. Never `Authorization: Basic`.
        FormBody.Builder builder = new FormBody.Builder()
                .add("grant_type", DEVICE_CODE_GRANT_TYPE)
                .add("device_code", deviceCode.expose())
                .add("client_id", requireOidcClientId());
        appendOidcClientSecret(builder);
        // A 401 {"error":"invalid_client"} (§14.2 rule 5) is an OAuthProtocolError from
        // ErrorMapper.fromOAuth2Response: it never enters the §9 refresh guard (this path does
        // not touch the session) and is not retried -- deviceLogin treats it as terminal.
        // This SDK implements the §21.7 verifier half only and generates no DPoP proof, so a
        // client registered for DPoP cannot be driven from here and meets that 401 (§21.7.3).
        String url = oauth2Url("token_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::token_endpoint, config.token_endpoint()),
                tenantId);
        FormBody form = builder.build();
        // §14.2 rule 6, §16.2: a 5xx or a transport failure is retried within the poll under §16
        // (at most three attempts) and then surfaced; a 429 is never retried here -- it is rule 9's
        // wait, which belongs to the loop (C164-25).
        io.axiam.sdk.internal.Retry.Pacer pacer = pollPacer(clock, deadline);
        JsonNode wire = io.axiam.sdk.internal.StatusRetry.run(retryEnabled, telemetry, "device_poll", pacer, n -> {
            ensureOpen();
            requirePollSession(askedUnder);
            Response response;
            try {
                response = executeFormPost(pollHttpClient, url, form);
            } catch (NetworkError e) {
                throw new io.axiam.sdk.internal.StatusRetry.Transient(e, 0);
            }
            try (response) {
                if (!response.isSuccessful()) {
                    int code = response.code();
                    RuntimeException err = ErrorMapper.fromDevicePollResponse(code, response, "token request failed");
                    if (code >= 500 && err instanceof NetworkError) {
                        throw new io.axiam.sdk.internal.StatusRetry.Transient(err,
                                io.axiam.sdk.internal.StatusRetry.retryAfterMillis(response));
                    }
                    throw err;
                }
                return readJson(response);
            }
        });
        requirePollSession(askedUnder);
        // No nonce: the device grant has no authorization request to carry one.
        return buildTokenSet(wire, config, null);
    }

    @Override
    public OidcTokenSet deviceLogin(@Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration, Consumer<DeviceAuthorization> onUserCode) {
        return deviceLogin(scope, tenantId, configuration, onUserCode, io.axiam.sdk.oidc.CibaClock.system());
    }

    /**
     * {@link #deviceLogin(String, UUID, OidcConfiguration, Consumer)} on a caller-supplied clock:
     * the deadline is measured on it (request time counts, §14.2 rule 4) and every wait is slept
     * on it, which is how the &sect;14.6 tests record the waits without a wall clock.
     */
    OidcTokenSet deviceLogin(@Nullable String scope, @Nullable UUID tenantId,
            @Nullable OidcConfiguration configuration, Consumer<DeviceAuthorization> onUserCode,
            io.axiam.sdk.oidc.CibaClock clock) {
        Objects.requireNonNull(onUserCode, "onUserCode");
        ensureOpen();
        long askedUnder = session.sessionGeneration();
        OidcConfiguration config = configured(configuration);
        requirePollSession(askedUnder);
        DeviceAuthorization authorization = deviceAuthorize(scope, tenantId, config);
        java.time.Instant deadline = clock.now().plusSeconds(authorization.expiresIn());

        // §14.3 rule 2 — before any polling.
        onUserCode.accept(authorization);

        int intervalSeconds = authorization.interval();
        // §14.2 rule 9 (contract 1.64): a 429's Retry-After, a minimum for the next wait.
        long retryAfterSeconds = 0;

        while (true) {
            // The 429's wait counts as the interval, not on top of it, and never raises it.
            Duration wait = Duration.ofSeconds(Math.max(intervalSeconds, retryAfterSeconds));
            retryAfterSeconds = 0;
            // §14.2 rule 4: the deadline is authoritative and measured on the clock, so the time
            // a poll took counts. Checking before sleeping keeps the SDK from issuing a request
            // that can only be refused, and reports it under the same expired_token code the
            // server would have used — so a caller's branch does not care which side noticed first.
            if (!clock.now().plus(wait).isBefore(deadline)) {
                throw new OAuthProtocolError("expired_token",
                        "the device authorization expired before the user completed it "
                                + "(client-side deadline from expires_in; CONTRACT.md §14.2 rule 4)");
            }

            try {
                clock.sleep(wait);
            } catch (InterruptedException e) {
                // Restore the flag rather than swallowing it: a caller
                // shutting the device down must be able to observe the
                // interrupt, and a swallowed one would leave this loop as the
                // only thing that noticed.
                Thread.currentThread().interrupt();
                throw new NetworkError("device polling was interrupted", e);
            }
            // outside the catches below, which wait out a NetworkError: a closed client stops here
            ensureOpen();
            requirePollSession(askedUnder);

            try {
                return devicePoll(authorization.deviceCode(), tenantId, config, clock, deadline, askedUnder);
            } catch (OAuthProtocolError e) {
                switch (e.error()) {
                    case "authorization_pending" -> {
                        continue;
                    }
                    case "slow_down" -> {
                        // §14.2 rule 1: cumulative, never reset. Only the 400 gets here: a 429 is
                        // mapped to rate_limit_exceeded whatever its body names (rule 9).
                        intervalSeconds += SLOW_DOWN_INCREMENT_SECONDS;
                        continue;
                    }
                    case "rate_limit_exceeded" -> {
                        // §14.2 rule 9 (contract 1.64): not terminal, and not a slow_down --
                        // the interval is unchanged; Retry-After is a minimum for the next wait.
                        retryAfterSeconds = e.retryAfterSeconds();
                        continue;
                    }
                    // expired_token / access_denied / invalid_grant — terminal.
                    default -> throw e;
                }
            } catch (NetworkError e) {
                // §14.2 rule 6: transport and 5xx failures are not among the
                // five protocol answers and are not terminal — a server
                // restart must not lose a grant the user has already approved.
                continue;
            }
        }
    }

    // -----------------------------------------------------------------------
    // §15 Token Exchange (RFC 8693)
    // -----------------------------------------------------------------------

    /** {@code grant_type} of an RFC 8693 exchange. */
    private static final String TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";

    @Override
    public ExchangedToken tokenExchange(Sensitive subjectToken,
            String subjectTokenType, @Nullable Sensitive actorToken,
            @Nullable List<String> scopes, @Nullable String audience, @Nullable String resource,
            @Nullable UUID tenantId, @Nullable OidcConfiguration configuration) {
        return tokenExchange(subjectToken, subjectTokenType, actorToken, scopes, audience, resource,
                tenantId, configuration, null);
    }

    @Override
    public ExchangedToken tokenExchange(Sensitive subjectToken,
            String subjectTokenType, @Nullable Sensitive actorToken,
            @Nullable List<String> scopes, @Nullable String audience, @Nullable String resource,
            @Nullable UUID tenantId, @Nullable OidcConfiguration configuration,
            @Nullable String clientIp) {
        // §15.1: subjectTokenType is required and has no default. Java cannot
        // demand a non-null argument at compile time, so the demand lands here —
        // client-side, with no wire call, rather than sending …:access_token on
        // the caller's behalf and letting the server refuse a token they never
        // described (§15.7).
        if (subjectTokenType == null || subjectTokenType.isBlank()) {
            throw new AuthError("tokenExchange requires subjectTokenType (§15.1): pass "
                    + "OidcOperations.ACCESS_TOKEN_TYPE for an AXIAM access token, or "
                    + "OidcOperations.JWT_TOKEN_TYPE for a trusted external issuer's JWT");
        }
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", TOKEN_EXCHANGE_GRANT_TYPE)
                .add("subject_token", subjectToken.expose())
                // Whatever the caller named, verbatim. The subject token is
                // NEVER decoded to pick this (§15.7): which kind of token the
                // caller holds is the caller's to know, and a guess here is
                // the difference between a request that is refused and one
                // that is silently reinterpreted.
                .add("subject_token_type", subjectTokenType);
        if (actorToken != null) {
            form.add("actor_token", actorToken.expose());
            // Sent exactly when actor_token is: RFC 8693 §2.1 requires the
            // pair, and the type alone is a malformed request.
            form.add("actor_token_type", ACCESS_TOKEN_TYPE);
        }
        if (scopes != null && !scopes.isEmpty()) {
            form.add("scope", String.join(" ", scopes));
        }
        if (audience != null) {
            form.add("audience", audience);
        }
        if (resource != null) {
            form.add("resource", resource);
        }
        if (clientIp != null) {
            form.add("axiam_client_ip", clientIp);
        }
        form.add("client_id", requireOidcClientId());
        form.add("client_secret", requireOidcClientSecret("tokenExchange"));

        String url = oauth2Url("token_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::token_endpoint, config.token_endpoint()),
                tenantId);
        try (Response response = executeFormPost(url, form.build())) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response,
                        "token exchange request failed");
            }
            JsonNode wire = readJson(response);
            return new ExchangedToken(
                    Sensitive.of(wire.path("access_token").asText()),
                    wire.path("issued_token_type").asText(),
                    wire.path("token_type").asText(),
                    wire.path("expires_in").asInt(),
                    wire.hasNonNull("scope") ? wire.get("scope").asText() : null);
        }
    }

    /** {@link #tokenExchange} with every <em>optional</em> argument defaulted.
     *
     * <p>{@code subjectTokenType} is not among them. It was, through contract
     * 1.12, and this overload took only the subject token — which made it the
     * shortest path to the very default &sect;15.1 removed, since a caller
     * reaching for the convenience form would have had the type chosen for
     * them. It now takes both required arguments and nothing else.
     *
     * @param subjectToken     the token being exchanged
     * @param subjectTokenType what kind of token it is — {@link OidcOperations#ACCESS_TOKEN_TYPE}
     *                         or {@link OidcOperations#JWT_TOKEN_TYPE} (&sect;15.1)
     * @return the issued, narrower token
     */
    public ExchangedToken tokenExchange(Sensitive subjectToken, String subjectTokenType) {
        return tokenExchange(subjectToken, subjectTokenType, null, null, null, null, null, null);
    }

    // -----------------------------------------------------------------------
    // §20 UMA 2.0 — Protection API and ticket grant
    // -----------------------------------------------------------------------

    /** {@code grant_type} of the UMA ticket grant (UMA 2.0 §3.3.1). */
    private static final String UMA_TICKET_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:uma-ticket";

    /** The only {@code claim_token_format} AXIAM v1 accepts (§20.2 rule 2). */
    private static final String UMA_CLAIM_TOKEN_FORMAT = "urn:ietf:params:oauth:token-type:access_token";

    private static final String RREG_PATH = "/uma2/rreg/resource_set";

    @Override
    public ResourceSet umaRegisterResource(Sensitive pat, ResourceSet resource) {
        JsonNode wire = umaProtectionJson("POST", RREG_PATH, pat, umaResourcePayload(resource),
                "uma resource registration failed");
        return resourceSetFromWire(wire);
    }

    @Override
    public ResourceSet umaReadResource(Sensitive pat, UUID resourceId) {
        JsonNode wire = umaProtectionJson("GET", RREG_PATH + "/" + resourceId, pat, null,
                "uma resource read failed");
        return resourceSetFromWire(wire);
    }

    @Override
    public ResourceSet umaUpdateResource(Sensitive pat, UUID resourceId, ResourceSet resource) {
        JsonNode wire = umaProtectionJson("PUT", RREG_PATH + "/" + resourceId, pat,
                umaResourcePayload(resource), "uma resource update failed");
        return resourceSetFromWire(wire);
    }

    @Override
    public void umaDeleteResource(Sensitive pat, UUID resourceId) {
        umaProtectionJson("DELETE", RREG_PATH + "/" + resourceId, pat, null,
                "uma resource delete failed");
    }

    @Override
    public List<UUID> umaListResources(Sensitive pat) {
        JsonNode wire = umaProtectionJson("GET", RREG_PATH, pat, null, "uma resource list failed");
        List<UUID> ids = new ArrayList<>();
        if (wire != null && wire.isArray()) {
            for (JsonNode id : wire) {
                ids.add(UUID.fromString(id.asText()));
            }
        }
        return List.copyOf(ids);
    }

    @Override
    public Sensitive umaRequestTicket(Sensitive pat, List<RequestedPermission> permissions) {
        ArrayNode body = MAPPER.createArrayNode();
        for (RequestedPermission permission : permissions) {
            ObjectNode entry = body.addObject();
            entry.put("resource_id", permission.resourceId().toString());
            ArrayNode scopes = entry.putArray("resource_scopes");
            permission.resourceScopes().forEach(scopes::add);
        }
        JsonNode wire = umaProtectionJson("POST", "/uma2/perm", pat, body,
                "uma ticket request failed");
        return Sensitive.of(wire.path("ticket").asText());
    }

    @Override
    public RequestingPartyToken umaExchangeTicket(Sensitive ticket, Sensitive claimToken,
            @Nullable UUID tenantId, @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", UMA_TICKET_GRANT_TYPE)
                .add("ticket", ticket.expose())
                .add("claim_token", claimToken.expose())
                .add("claim_token_format", UMA_CLAIM_TOKEN_FORMAT)
                .add("client_id", requireOidcClientId())
                .add("client_secret", requireOidcClientSecret("umaExchangeTicket"));

        String url = oauth2Url("token_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::token_endpoint, config.token_endpoint()),
                tenantId);
        // One POST, no retry wrapper. See the interface's rule-6 note — this is
        // the §16 exception, and it is load-bearing rather than stylistic.
        try (Response response = executeFormPost(url, form.build())) {
            if (!response.isSuccessful()) {
                throw mapUmaGrantError(response, "uma ticket exchange request failed");
            }
            JsonNode wire = readJson(response);
            return new RequestingPartyToken(
                    Sensitive.of(wire.path("access_token").asText()),
                    wire.path("token_type").asText(),
                    wire.path("expires_in").asInt());
        }
    }

    /**
     * Maps an error from the <strong>uma-ticket grant</strong>, where
     * {@code access_denied} arrives as HTTP <strong>403</strong> (UMA 2.0
     * §3.3.6) rather than the 400 every other OAuth2 error uses.
     *
     * <p>§20.4 requires dispatching on the {@code error} field rather than the
     * status, so the code reaches the caller whichever status carries it. This
     * is kept local to the ticket grant on purpose:
     * {@link ErrorMapper#fromOAuth2Response} applies the OAuth2 mapping to
     * 400/401 only, and widening that globally would change how every OAuth2
     * endpoint's 403 is reported — a cross-cutting change this grant does not
     * need and did not ask for. An ordinary REST 403 keeps mapping to
     * {@code AuthzError}.
     */
    private static RuntimeException mapUmaGrantError(Response response, String fallbackMessage) {
        if (response.code() == 403 && response.body() != null) {
            try {
                String body = response.peekBody(8192).string();
                if (!body.isBlank()) {
                    JsonNode root = MAPPER.readTree(body);
                    if (root.hasNonNull("error") && root.get("error").isTextual()) {
                        String description = root.hasNonNull("error_description")
                                ? root.get("error_description").asText()
                                : fallbackMessage;
                        return new OAuthProtocolError(root.get("error").asText(), description);
                    }
                }
            } catch (IOException | RuntimeException ignored) {
                // Malformed/non-JSON body: fall through rather than let a parse
                // failure mask the real status.
            }
        }
        return ErrorMapper.fromOAuth2Response(response.code(), response, fallbackMessage);
    }

    /**
     * The wire body for a register/update.
     *
     * <p>{@code resource_scopes} is always sent, even when empty: an update
     * <strong>replaces</strong> the scope list, and omitting the key would
     * leave the server's copy untouched (§20.2 rule 8).
     */
    private static ObjectNode umaResourcePayload(ResourceSet resource) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("name", resource.name());
        if (resource.type() != null) {
            body.put("type", resource.type());
        }
        ArrayNode scopes = body.putArray("resource_scopes");
        resource.resourceScopes().forEach(scopes::add);
        return body;
    }

    private static ResourceSet resourceSetFromWire(JsonNode wire) {
        List<String> scopes = new ArrayList<>();
        for (JsonNode scope : wire.path("resource_scopes")) {
            scopes.add(scope.asText());
        }
        return new ResourceSet(
                wire.hasNonNull("_id") ? UUID.fromString(wire.get("_id").asText()) : null,
                wire.path("name").asText(),
                wire.hasNonNull("type") ? wire.get("type").asText() : null,
                List.copyOf(scopes));
    }

    /**
     * A PAT-authenticated Protection API request.
     *
     * <p>The PAT goes in {@code Authorization}. It is an explicit argument on
     * every Protection API call rather than this client's own session, because
     * a PAT must be a <strong>client-credentials</strong> token — a ticket
     * binds to the {@code client_id} that minted it — and this client's session
     * is usually a <em>user</em> session (§20.2 rule 1).
     */
    private @Nullable JsonNode umaProtectionJson(String method, String path, Sensitive pat,
            @Nullable JsonNode body, String fallbackMessage) {
        ensureOpen();
        RequestBody payload = null;
        if (body != null) {
            try {
                payload = RequestBody.create(MAPPER.writeValueAsBytes(body), JSON);
            } catch (IOException e) {
                throw new NetworkError("failed to encode request: " + e.getMessage(), e);
            }
        }
        Request request = new Request.Builder()
                .url(baseUrl + path)
                // §20.2 rule 1 (contract 1.77): the PAT is the only credential on the request.
                // The session adds no token, cookie or CSRF value and answers no 401 for it.
                .tag(Detached.class, new Detached())
                .header("X-Tenant-Id", session.tenantId())
                .header("Authorization", "Bearer " + pat.expose())
                .method(method, payload)
                .build();
        try (Response response = transportFor(request).newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response, fallbackMessage);
            }
            if (response.code() == 204) {
                return null;
            }
            return readJson(response);
        } catch (IOException e) {
            throw new NetworkError(fallbackMessage + ": " + e.getMessage(), e);
        }
    }

    // -----------------------------------------------------------------------
    // §12.7 Logout helpers
    // -----------------------------------------------------------------------

    /**
     * The {@code events} member that distinguishes a logout token from an ID
     * token (OIDC Back-Channel Logout 1.0 §2.4).
     */
    private static final String BACKCHANNEL_LOGOUT_EVENT =
            "http://schemas.openid.net/event/backchannel-logout";

    /**
     * Maximum accepted age for a logout token's {@code iat}, in seconds.
     * AXIAM issues them with a 120 s lifetime; this bound is the same order
     * and stops a token captured from a mis-configured RP being replayed days
     * later.
     */
    private static final long MAX_LOGOUT_TOKEN_AGE_SECONDS = 300L;

    @Override
    public String logoutUrl(Sensitive idToken, @Nullable String postLogoutRedirectUri,
            @Nullable String state, @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);
        String endpoint = config.end_session_endpoint();
        if (endpoint == null || endpoint.isEmpty()) {
            throw new AuthError("the authorization server's discovery document advertises no "
                    + "end_session_endpoint: this server does not support RP-initiated logout "
                    + "(CONTRACT.md §12.7.2 rule 1)");
        }
        HttpUrl url = HttpUrl.parse(endpoint);
        if (url == null) {
            throw new NetworkError("end_session_endpoint is not a valid URL");
        }
        HttpUrl.Builder builder = url.newBuilder().addQueryParameter("id_token_hint", idToken.expose());
        if (postLogoutRedirectUri != null) {
            builder.addQueryParameter("post_logout_redirect_uri", postLogoutRedirectUri);
        }
        if (state != null) {
            builder.addQueryParameter("state", state);
        }
        return builder.build().toString();
    }

    /** {@link #logoutUrl} with every optional argument defaulted.
     *
     * @param idToken a previously-issued ID token for {@code id_token_hint}
     * @return the absolute logout URL
     */
    public String logoutUrl(Sensitive idToken) {
        return logoutUrl(idToken, null, null, null);
    }

    @Override
    public VerifiedLogoutToken verifyLogoutToken(String logoutToken,
            @Nullable OidcConfiguration configuration) {
        OidcConfiguration config = configured(configuration);

        // Same JWKS path — and therefore the same algorithm pinning and
        // kid-required discipline — as §12.4. No second key-fetching route.
        JWTClaimsSet claims = oidcJwksVerifierFor(config.jwks_uri()).verifyForOidc(logoutToken);

        if (!config.issuer().equals(claims.getIssuer())) {
            throw new AuthError("logout token issuer does not match the discovery document");
        }
        List<String> audiences = claims.getAudience();
        if (audiences == null || !audiences.contains(requireOidcClientId())) {
            throw new AuthError("logout token audience does not match this client_id");
        }

        // Without this check the whole method is an elaborate way to accept an
        // ID token.
        Object events = claims.getClaim("events");
        if (!(events instanceof Map<?, ?> eventMap)
                || !(eventMap.get(BACKCHANNEL_LOGOUT_EVENT) instanceof Map<?, ?>)) {
            throw new AuthError("not a logout token: the events claim does not carry "
                    + BACKCHANNEL_LOGOUT_EVENT);
        }

        if (claims.getClaim("nonce") != null) {
            throw new AuthError("logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 "
                    + "forbids: this is an ID token being replayed as a logout token");
        }

        // §12.7.3 rule 5 (contract 1.75): a sid, where present, is a non-empty string too (the
        // verifier has checked sub). One good claim does not excuse the other.
        String sid = claims.getClaim("sid") instanceof String s && !s.isEmpty() ? s : null;
        if (sid == null && claims.getClaims().containsKey("sid")) {
            throw new AuthError("logout token sid is not a non-empty string");
        }
        String sub = claims.getSubject();
        if (sid == null && sub == null) {
            throw new AuthError("logout token names neither sid nor sub, so it identifies no session");
        }

        long nowSec = logoutClock.instant().getEpochSecond();
        // Resolved as for ID tokens: unset is the maximum, a negative value is zero.
        long skew = IdTokenValidator.resolveClockSkew(oidcClockSkewSec);
        Date exp = claims.getExpirationTime();
        Date iat = claims.getIssueTime();
        Date nbf = claims.getNotBeforeTime();
        if (nbf != null && (nbf.getTime() / 1000L) - skew > nowSec) {
            throw new AuthError("logout token is not yet valid (nbf)");
        }
        if (exp == null || (exp.getTime() / 1000L) + skew < nowSec) {
            throw new AuthError("logout token has expired");
        }
        if (iat == null || (iat.getTime() / 1000L) - skew > nowSec) {
            throw new AuthError("logout token was issued in the future");
        }
        if (nowSec - (iat.getTime() / 1000L) > MAX_LOGOUT_TOKEN_AGE_SECONDS + skew) {
            throw new AuthError("logout token is too old to be a live delivery");
        }

        String jti = claims.getJWTID();
        if (jti == null || jti.isEmpty()) {
            throw new AuthError("logout token carries no jti, so the RP cannot dedup redeliveries");
        }

        return new VerifiedLogoutToken(sid, sub, jti);
    }

    private String requireOidcClientSecret(String operation) {
        if (oidcClientSecret == null) {
            throw new AuthError(operation + " requires confidential-client credentials: construct the client "
                    + "with Builder.oidcClientSecret(...) (CONTRACT.md §12.1 note 4).");
        }
        return oidcClientSecret.expose();
    }

    /** Adds {@code client_secret} to a form body for a confidential client, and omits it
     * entirely for a public client — §12.1 forbids sending an empty/null value for an
     * absent optional field. */
    private void appendOidcClientSecret(FormBody.Builder form) {
        if (oidcClientSecret != null) {
            form.add("client_secret", oidcClientSecret.expose());
        }
    }

    /**
     * Resolves the tenant UUID for the {@code /oauth2/*} {@code tenant_id}
     * query parameter (CONTRACT.md &sect;12.3 rule 4): the explicit argument,
     * else the client's configured tenant identifier when it is itself
     * UUID-shaped. A slug-only client without an explicit UUID raises the
     * taxonomy error client-side, with no wire call.
     */
    private UUID resolveOauth2TenantId(@Nullable UUID explicit) {
        if (explicit != null) {
            return explicit;
        }
        if (UUID_PATTERN.matcher(tenantId).matches()) {
            return UUID.fromString(tenantId);
        }
        throw new AuthError("this operation requires a tenant_id UUID for the /oauth2 query parameter: pass "
                + "tenantId explicitly, or construct the client with the tenantId UUID form (CONTRACT.md §12.3 rule 4).");
    }

    /** Builds the final endpoint URL: the discovery document's endpoint plus the
     * mandatory {@code ?tenant_id=<uuid>} query parameter (§12.1 note 2), RFC
     * 3986-percent-encoded via {@link HttpUrl} (space becomes {@code %20}, not
     * {@code +}). Every <em>other</em> query parameter already on the endpoint is
     * preserved: RFC 6749 §3.1/§3.2 require a client to retain the endpoint's own
     * query component.
     *
     * <p><strong>The resolved tenant replaces any {@code tenant_id} the endpoint
     * already carries; it is never appended alongside it.</strong> Since contract
     * 1.42 the server's own discovery document publishes
     * {@code ?tenant_id=<uuid>} on the token, revocation, introspection,
     * device-authorization, PAR and end-session endpoints whenever the discovery
     * request named a tenant or the deployment sets
     * {@code oauth2_default_tenant_id}. {@link HttpUrl.Builder#addQueryParameter}
     * appends, so adding blindly produced {@code ?tenant_id=A&tenant_id=B} — two
     * values for a parameter that decides which tenant's users a token is minted
     * for, resolved by whichever one the server's query parser happens to pick.
     *
     * <p>The resolved value wins on disagreement: it is the tenant the caller (or
     * the live session, via {@link #resolveOauth2TenantId}) actually authenticated
     * against, and a deterministic answer beats one that depends on parser
     * ordering. */
    private String oauth2Url(String member, String endpoint, @Nullable UUID tenantId) {
        // §6 (contract 1.77): each discovered endpoint is judged by itself, before its first request.
        HttpUrl url = io.axiam.sdk.internal.HttpsOnly.require(endpoint, "discovery document " + member);
        return url.newBuilder()
                .removeAllQueryParameters("tenant_id")
                .addQueryParameter("tenant_id", resolveOauth2TenantId(tenantId).toString())
                .build()
                .toString();
    }

    private JsonNode postToken(OidcConfiguration configuration, RequestBody form, @Nullable UUID tenantId) {
        String url = oauth2Url("token_endpoint",
                preferredEndpoint(configuration, MtlsEndpointAliases::token_endpoint,
                        configuration.token_endpoint()),
                tenantId);
        try (Response response = executeFormPost(url, form)) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(response.code(), response, "token request failed");
            }
            return readJson(response);
        }
    }

    private Response executeFormPost(String url, RequestBody form) {
        // A grant, a code or a revocation is sent once: pollHttpClient is oauth2HttpClient so set.
        return executeFormPost(pollHttpClient, url, form);
    }

    private Response executeFormPost(OkHttpClient client, String url, RequestBody form) {
        Request request = new Request.Builder().url(url).post(form).build();
        try {
            return client.newCall(request).execute();
        } catch (IOException e) {
            throw new NetworkError("request failed: " + e.getMessage(), e);
        }
    }

    /**
     * Converts a raw {@code TokenResponse} JSON body into an {@link OidcTokenSet},
     * validating any {@code id_token} first (§12.4). Validation precedes
     * construction, so a failure discards the whole set — the caller never sees
     * the access or refresh token from a response whose ID token was rejected
     * (§12.4 rule 7).
     */
    /**
     * OIDC Core 3.1.3.3: a code exchange that asked for {@code openid} (the answer's
     * {@code scope} says so, or a nonce is expected) is answered with an ID token. Without one
     * nothing would be checked, so the other tokens are dropped.
     */
    private static void requireIdToken(JsonNode wire, @Nullable String nonce) {
        boolean openid = (nonce != null && !nonce.isEmpty())
                || java.util.Arrays.asList(wire.path("scope").asText("").split(" ")).contains("openid");
        if (openid && !wire.hasNonNull("id_token")) {
            throw new AuthError("the authorization server answered the code exchange without an "
                    + "id_token; its tokens are discarded", "id_token_missing");
        }
    }

    private OidcTokenSet buildTokenSet(JsonNode wire, OidcConfiguration configuration, @Nullable String nonce) {
        String idTokenRaw = wire.hasNonNull("id_token") ? wire.get("id_token").asText() : null;
        IdTokenClaims idClaims = null;
        if (idTokenRaw != null) {
            JwksVerifier verifier = oidcJwksVerifierFor(configuration.jwks_uri());
            idClaims = IdTokenValidator.validate(
                    verifier, idTokenRaw, configuration.issuer(), requireOidcClientId(), nonce, oidcClockSkewSec);
        }

        String accessToken = wire.path("access_token").asText();
        String tokenType = wire.path("token_type").asText();
        long expiresIn = wire.path("expires_in").asLong();
        String scope = wire.hasNonNull("scope") ? wire.get("scope").asText() : null;
        String refreshTokenRaw = wire.hasNonNull("refresh_token") ? wire.get("refresh_token").asText() : null;

        return new OidcTokenSet(
                Sensitive.of(accessToken),
                tokenType,
                expiresIn,
                scope,
                refreshTokenRaw != null ? Sensitive.of(refreshTokenRaw) : null,
                idTokenRaw != null ? Sensitive.of(idTokenRaw) : null,
                idClaims);
    }

    /** Lazily builds (and reuses) the JWKS verifier for a {@code jwks_uri} (§12.3 rule 6) —
     * one verifier per URI, never process-global, and never re-derived from {@code baseUrl}. */
    private JwksVerifier oidcJwksVerifierFor(String jwksUri) {
        io.axiam.sdk.internal.HttpsOnly.require(jwksUri, "discovery document jwks_uri");
        return oidcJwksVerifiers.computeIfAbsent(jwksUri, uri -> JwksVerifier.forJwksUri(uri, baseUrl, customCaPem, clientCertPem, clientKeyPem));
    }

    // ------------------------------------------------------------------
    // Shared HTTP mechanics
    // ------------------------------------------------------------------

    private Response executeJsonPost(String path, ObjectNode body) {
        return executeJsonPost(path, body, false);
    }

    /**
     * As {@link #executeJsonPost(String, ObjectNode)}, additionally tagging the request
     * with this handle's acting tenant when {@code actingTenantEligible} — CONTRACT.md
     * &sect;5.2 rule 1 / &sect;5.2.2 rule 4 (contract 1.51): every {@code /api/v1} POST
     * this client sends carries it once a login result — or an established, credential-
     * bearing call such as a self-service action — is in play, <strong>including</strong>
     * the self-service endpoints (&sect;5.2.2 rule 4: "An SDK MUST NOT work around that
     * by clearing or rewriting X-Axiam-Tenant for those calls … Send the header as
     * normal; the server decides"). {@code false} is reserved for the small set of calls
     * that establish a NEW credential and so have nothing yet to act on behalf of
     * ({@code login}, {@code verifyMfa}, the OPAQUE and SSO/federation flows,
     * {@code authenticateDevice}) and the one call &sect;24.1 forbids from carrying any
     * of this client's session state at all ({@code webauthnSetupRegisterStart}/
     * {@code Finish}).
     */
    private Response executeJsonPost(String path, ObjectNode body, boolean actingTenantEligible) {
        return executeRequest(jsonPost(path, body, actingTenantEligible).build());
    }

    /** As {@link #executeJsonPost(String, ObjectNode, boolean)}, for a call that signs in. */
    private Response executeSignIn(String path, ObjectNode body, boolean actingTenantEligible, SignIn signIn) {
        return executeRequest(jsonPost(path, body, actingTenantEligible).tag(SignIn.class, signIn).build());
    }

    private Request.Builder jsonPost(String path, ObjectNode body, boolean actingTenantEligible) {
        byte[] payload;
        try {
            payload = MAPPER.writeValueAsBytes(body);
        } catch (IOException e) {
            throw new NetworkError("failed to encode request: " + e.getMessage(), e);
        }
        Request.Builder builder = new Request.Builder()
                .url(baseUrl + path)
                .post(RequestBody.create(payload, JSON));
        if (actingTenantEligible && actingTenant != null) {
            builder.tag(io.axiam.sdk.internal.ActingTenantTag.class,
                    new io.axiam.sdk.internal.ActingTenantTag(actingTenant));
        }
        if (body.has("current_password")) {
            builder.tag(io.axiam.sdk.internal.NoReplayTag.class, new io.axiam.sdk.internal.NoReplayTag());
        }
        return builder;
    }

    /** Execute a prepared request, mapping a transport failure to {@link io.axiam.sdk.errors.NetworkError}. */
    private Response executeRequest(Request request) {
        try {
            return session.withDeadline(transportFor(request), request).execute();
        } catch (IOException e) {
            throw new NetworkError("request failed: " + e.getMessage(), e);
        }
    }

    /**
     * A read keeps OkHttp's recovery from a dropped pooled connection: {@code GET}, and the two
     * authorization checks, which change nothing. Everything else is sent once (§34.2 P11).
     */
    private OkHttpClient transportFor(Request request) {
        String path = request.url().encodedPath();
        boolean read = "GET".equals(request.method()) || path.endsWith(CHECK_PATH)
                || path.endsWith(BATCH_CHECK_PATH);
        return read ? httpClient : writeHttpClient;
    }

    private static JsonNode readJson(Response response) {
        try {
            return MAPPER.readTree(response.body().byteStream());
        } catch (IOException e) {
            // The parser's own message quotes the answer, which may hold a token.
            throw new NetworkError("failed to parse response body",
                    new IOException(e.getClass().getSimpleName()));
        }
    }

    /**
     * Reads the &sect;5.2 {@code user.organization_level} flag off a completed
     * login response, consuming the body.
     *
     * <p>Absent means {@code false}, which is what a server older than contract
     * 1.31 answers and the safe direction in both cases: the client then offers
     * no cross-tenant action rather than one that would {@code 403}. Derived
     * server-side and response-only — this SDK never sends it.
     */
    private static boolean organizationLevelOf(Response response) {
        return readJson(response).path("user").path("organization_level").asBoolean(false);
    }

    /**
     * Builds the completed-login result from a {@code 200} response, reading the
     * body exactly once.
     *
     * <p>{@link #readJson(Response)} consumes the stream, so the &sect;5.2 flag
     * and the &sect;5.2.2 scope cannot be read by two separate passes — which is
     * why this exists rather than a second {@code ...Of(response)} helper
     * alongside {@link #organizationLevelOf(Response)}.
     *
     * <p>Also caches the principal tenant, so a later
     * {@link #opaqueEnrollmentForSelf(char[])} seals against the account's own
     * tenant without a second round trip.
     */
    private LoginResult authenticatedFrom(Response response, SignIn signIn) {
        JsonNode json = readJson(response);
        boolean organizationLevel =
                json.path("user").path("organization_level").asBoolean(false);
        PrincipalScope scope = principalScopeOf(json);
        // read before adopting: an answer this cannot be read from leaves the old session whole
        AxiamUser user = buildUser(signIn.accessToken());
        // CONTRACT.md §5.2 rule 1 (contract 1.51): every path that reaches this
        // helper reports organization_level/reachable_tenant_ids in the same
        // response shape a password login does (login, verifyMfa, loginOpaque,
        // webauthnSetupRegisterFinish, mfaSetupConfirm all adopt credentials
        // through here), so each records REAL scope rather than falling back to
        // "unknown, let the server's 403 answer" — a stronger answer than the
        // reset the two paths below settle for, because it is an actual one.
        session.adopt(signIn, null, () -> {
            if (scope != null && scope.principalTenantId() != null) {
                session.recordPrincipalTenant(scope.principalTenantId());
            }
            session.recordPrincipalScope(
                    organizationLevel, scope == null ? null : scope.reachableTenantIds());
        });
        return LoginResult.authenticated(user, organizationLevel, scope);
    }

    /**
     * Reads the &sect;5.2.2/&sect;5.2.3 scope off a login response.
     *
     * <p>Returns {@code null} when the server reports none of it, which is what
     * a server older than contract 1.34 does — {@link PrincipalScope} itself
     * handles the "absent means equal" fallback for the fields it does get.
     */
    private static @Nullable PrincipalScope principalScopeOf(JsonNode json) {
        JsonNode user = json.path("user");
        UUID actingTenantId = uuidOrNull(user.path("tenant_id"));
        UUID principalTenantId = uuidOrNull(user.path("principal_tenant_id"));
        UUID orgId = uuidOrNull(user.path("org_id"));
        String principalTenantSlug =
                user.path("principal_tenant_slug").isTextual()
                        ? user.path("principal_tenant_slug").asText()
                        : null;
        List<UUID> reachable = null;
        JsonNode reachableNode = user.path("reachable_tenant_ids");
        if (reachableNode.isArray()) {
            reachable = new ArrayList<>();
            for (JsonNode entry : reachableNode) {
                UUID parsed = uuidOrNull(entry);
                if (parsed != null) {
                    reachable.add(parsed);
                }
            }
        }
        if (actingTenantId == null
                && principalTenantId == null
                && orgId == null
                && principalTenantSlug == null
                && reachable == null) {
            return null;
        }
        return new PrincipalScope(
                actingTenantId, principalTenantId, principalTenantSlug, orgId, reachable);
    }

    /** A UUID from a JSON node, or {@code null} when it is absent or unparseable. */
    private static @Nullable UUID uuidOrNull(JsonNode node) {
        if (!node.isTextual()) {
            return null;
        }
        try {
            return UUID.fromString(node.asText());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static void consumeBody(Response response) {
        ResponseBody body = response.body();
        if (body != null) {
            body.close();
        }
    }



    // ------------------------------------------------------------------
    // §28.12 RFC 7592 client configuration (contract 1.53)
    // ------------------------------------------------------------------

    /**
     * {@code GET registration_client_uri} (RFC 7592 &sect;2.1, CONTRACT.md
     * &sect;28.12) &mdash; read this client's own registration.
     *
     * <p>The result carries neither the token nor the client secret (the server
     * never returns them on a read), and every member an update needs, so the
     * usual update is "read, change a field, update".
     *
     * <p>{@code registrationClientUri} is used verbatim, query included, and
     * <strong>only at this client's configured AXIAM origin</strong>: a URI whose
     * scheme, host or port differs from the base URL &mdash; or an {@code http}
     * URI unless the base URL is itself {@code http} on a loopback host &mdash; is
     * refused before any request (&sect;28.12.2 rule 1). The token is a bearer,
     * and a helper that followed a URI elsewhere would hand it to whoever wrote
     * the URI.
     *
     * <p>The request carries {@code Authorization: Bearer <token>} and nothing
     * of this client's session: no cookie, no SDK access token, no CSRF header,
     * no redirect followed, and a {@code 401} never enters the &sect;9 refresh
     * guard (rules 2&ndash;3). Retried per &sect;16 on a transport failure, a
     * {@code 5xx}, a {@code 408} or a {@code 429}, never on another {@code 4xx}.
     *
     * @param registrationClientUri   the {@code registration_client_uri} the registration returned
     * @param registrationAccessToken the registration's bearer token
     * @return the registration
     * @throws io.axiam.sdk.errors.ValidationError if the URI is refused by rule 1 (no request sent)
     * @throws OAuthProtocolError on any answer carrying an {@code error} member &mdash;
     *         {@code invalid_token} for an unknown client, a wrong or rotated-away token,
     *         another tenant's client or a client with no token (the server never says which)
     * @throws NetworkError on a transport failure, {@code 429} or {@code 5xx}
     */
    public io.axiam.sdk.oidc.ClientRegistration readClientRegistration(
            String registrationClientUri, Sensitive registrationAccessToken) {
        ensureOpen();
        HttpUrl url = checkRegistrationUri(registrationClientUri, "read_client_registration");
        return io.axiam.sdk.internal.StatusRetry.run(retryEnabled, telemetry, "read_client_registration", n -> {
            Request request = new Request.Builder().url(url).get()
                    .header("Authorization", "Bearer " + registrationAccessToken.expose())
                    .header("Accept", "application/json")
                    .build();
            Response response;
            try {
                response = sessionlessHttpClient.newCall(request).execute();
            } catch (IOException e) {
                throw new io.axiam.sdk.internal.StatusRetry.Transient(
                        new NetworkError("read_client_registration request failed: " + e.getMessage(), e), 0);
            }
            try (response) {
                if (!response.isSuccessful()) {
                    RuntimeException err = ErrorMapper.fromOAuth2ErrorAtAnyStatus(response.code(), response,
                            "read_client_registration failed");
                    if (!(err instanceof OAuthProtocolError)
                            && io.axiam.sdk.internal.StatusRetry.retryableStatus(response.code())) {
                        throw new io.axiam.sdk.internal.StatusRetry.Transient(err,
                                io.axiam.sdk.internal.StatusRetry.retryAfterMillis(response));
                    }
                    throw err;
                }
                return io.axiam.sdk.oidc.ClientRegistration.fromJson(readJson(response));
            }
        });
    }

    /** {@code CompletableFuture} async twin of {@link #readClientRegistration(String, Sensitive)}.
     *
     * @param registrationClientUri   the {@code registration_client_uri}
     * @param registrationAccessToken the registration's bearer token
     * @return a future resolving to the registration
     */
    public CompletableFuture<io.axiam.sdk.oidc.ClientRegistration> readClientRegistrationAsync(
            String registrationClientUri, Sensitive registrationAccessToken) {
        return CompletableFuture.supplyAsync(
                () -> readClientRegistration(registrationClientUri, registrationAccessToken));
    }

    /**
     * {@code PUT registration_client_uri} (RFC 7592 &sect;2.2, CONTRACT.md
     * &sect;28.12) &mdash; <strong>replace</strong> this client's registration, and
     * receive a <strong>rotated</strong> token.
     *
     * <p>{@code metadata} is the <strong>whole</strong> registration: a member it
     * omits is a member the server deletes. Start from
     * {@link #readClientRegistration}'s result, which carries every member
     * ({@code jwks}/{@code jwks_uri} and members this SDK does not name included),
     * and change what you mean to change ({@link io.axiam.sdk.oidc.ClientRegistration#toBuilder()}).
     * The SDK sets {@code client_id} to {@code metadata.clientId()} and never sends
     * {@code registration_access_token}, {@code registration_client_uri},
     * {@code client_secret_expires_at}, {@code client_id_issued_at} or
     * {@code client_secret} (rule 4).
     *
     * <p><strong>Persist the returned {@code registrationAccessToken()} before doing
     * anything else.</strong> From the moment the server answers it is the only
     * valid token: the one you presented is dead for every operation (rule 5).
     *
     * <p><strong>Never retried</strong> &mdash; not on a transport error, not on a
     * {@code 5xx}. An update that reached the server and lost its response has
     * already rotated the token; repeating it with the old one is a {@code 401}
     * that locks you out of your own registration. On a lost answer, read the
     * registration with the token you hold: a {@code 401} means the update landed.
     *
     * <p>Same origin rule and same session-free request as {@link #readClientRegistration}.
     *
     * @param registrationClientUri   the {@code registration_client_uri}
     * @param registrationAccessToken the registration's current bearer token
     * @param metadata                the whole replacement registration
     * @return the registration as stored, carrying the rotated token
     * @throws io.axiam.sdk.errors.ValidationError if the URI is refused by rule 1 (no request sent)
     * @throws OAuthProtocolError on any answer carrying an {@code error} member, e.g.
     *         {@code invalid_client_metadata}, {@code invalid_redirect_uri}, {@code invalid_token}
     * @throws NetworkError on a transport failure, {@code 429} or {@code 5xx}
     */
    public io.axiam.sdk.oidc.ClientRegistration updateClientRegistration(
            String registrationClientUri, Sensitive registrationAccessToken,
            io.axiam.sdk.oidc.ClientRegistration metadata) {
        ensureOpen();
        HttpUrl url = checkRegistrationUri(registrationClientUri, "update_client_registration");
        byte[] body;
        try {
            body = MAPPER.writeValueAsBytes(metadata.updateBody());
        } catch (IOException e) {
            throw new NetworkError("update_client_registration: could not encode the request body", e);
        }
        Request request = new Request.Builder().url(url).put(RequestBody.create(body, JSON))
                .header("Authorization", "Bearer " + registrationAccessToken.expose())
                .header("Accept", "application/json")
                .build();
        try (Response response = sessionlessHttpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2ErrorAtAnyStatus(response.code(), response,
                        "update_client_registration failed");
            }
            return io.axiam.sdk.oidc.ClientRegistration.fromJson(readJson(response));
        } catch (IOException e) {
            throw new NetworkError("update_client_registration request failed: " + e.getMessage(), e);
        }
    }

    /** {@code CompletableFuture} async twin of
     * {@link #updateClientRegistration(String, Sensitive, io.axiam.sdk.oidc.ClientRegistration)}.
     * Never retried, like its twin: persist the rotated token it resolves to.
     *
     * @param registrationClientUri   the {@code registration_client_uri}
     * @param registrationAccessToken the registration's current bearer token
     * @param metadata                the whole replacement registration
     * @return a future resolving to the stored registration, carrying the rotated token
     */
    public CompletableFuture<io.axiam.sdk.oidc.ClientRegistration> updateClientRegistrationAsync(
            String registrationClientUri, Sensitive registrationAccessToken,
            io.axiam.sdk.oidc.ClientRegistration metadata) {
        return CompletableFuture.supplyAsync(
                () -> updateClientRegistration(registrationClientUri, registrationAccessToken, metadata));
    }

    /**
     * {@code DELETE registration_client_uri} (RFC 7592 &sect;2.3, CONTRACT.md
     * &sect;28.12) &mdash; delete this client's registration. A {@code 204} returns
     * normally.
     *
     * <p><strong>Never retried</strong>: a retry after a lost {@code 204} would read
     * {@code 401} and report a successful deletion as a failure (rule 5). Same
     * origin rule and same session-free request as {@link #readClientRegistration};
     * no body is sent.
     *
     * @param registrationClientUri   the {@code registration_client_uri}
     * @param registrationAccessToken the registration's bearer token
     * @throws io.axiam.sdk.errors.ValidationError if the URI is refused by rule 1 (no request sent)
     * @throws OAuthProtocolError on any answer carrying an {@code error} member
     * @throws NetworkError on a transport failure, {@code 429} or {@code 5xx}
     */
    public void deleteClientRegistration(String registrationClientUri, Sensitive registrationAccessToken) {
        ensureOpen();
        HttpUrl url = checkRegistrationUri(registrationClientUri, "delete_client_registration");
        Request request = new Request.Builder().url(url).delete()
                .header("Authorization", "Bearer " + registrationAccessToken.expose())
                .build();
        try (Response response = sessionlessHttpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2ErrorAtAnyStatus(response.code(), response,
                        "delete_client_registration failed");
            }
        } catch (IOException e) {
            throw new NetworkError("delete_client_registration request failed: " + e.getMessage(), e);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #deleteClientRegistration(String, Sensitive)}.
     *
     * @param registrationClientUri   the {@code registration_client_uri}
     * @param registrationAccessToken the registration's bearer token
     * @return a future completing when the registration is deleted
     */
    public CompletableFuture<Void> deleteClientRegistrationAsync(
            String registrationClientUri, Sensitive registrationAccessToken) {
        return CompletableFuture.runAsync(
                () -> deleteClientRegistration(registrationClientUri, registrationAccessToken));
    }

    /**
     * &sect;28.12.2 rule 1: accept {@code uri} only at this client's configured
     * origin (scheme, lower-cased host, port-or-default), and {@code http} only
     * when the base URL is itself {@code http} on a loopback host. The refusal
     * names no part of the URI: it is caller input, and an error message is the
     * line most often logged.
     */
    private HttpUrl checkRegistrationUri(String uri, String operation) {
        URI parsed;
        try {
            parsed = new URI(uri);
        } catch (java.net.URISyntaxException | NullPointerException e) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "registration_client_uri",
                    "not an absolute URL (CONTRACT.md §28.12.2 rule 1)");
        }
        String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme) || parsed.getHost() == null) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "registration_client_uri",
                    "must be an absolute https URL (CONTRACT.md §28.12.2 rule 1)");
        }
        if (!normalizeOrigin(uri).equals(normalizeOrigin(baseUrl))) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "registration_client_uri",
                    "not at the configured AXIAM origin: scheme, host and port must match the client's "
                            + "base URL (CONTRACT.md §28.12.2 rule 1)");
        }
        HttpUrl url = HttpUrl.parse(uri);
        if (url == null) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, "registration_client_uri",
                    "not an absolute URL (CONTRACT.md §28.12.2 rule 1)");
        }
        return url;
    }

    // ------------------------------------------------------------------
    // §33 CIBA — client-initiated backchannel authentication (contract 1.58)
    // ------------------------------------------------------------------

    /** {@code grant_type} of the CIBA token request (CIBA Core &sect;10.1). */
    public static final String CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";

    /** The interval used when the initiate response carries none (CONTRACT.md &sect;33.7 rule 2). */
    static final int DEFAULT_CIBA_INTERVAL_SECONDS = 5;

    /** Seconds added to the interval per {@code slow_down}, permanently (&sect;33.7 rule 3). */
    static final int CIBA_SLOW_DOWN_INCREMENT_SECONDS = 5;

    /**
     * The client's credential for a CIBA call (&sect;33.1): {@code client_secret_post},
     * or the &sect;6.1 client certificate the transport presents ({@code tls_client_auth},
     * {@code client_id} only). A CIBA client is never public, so neither is refused
     * here, before any request.
     */
    private void appendCibaClientAuth(FormBody.Builder form, String operation) {
        form.add("client_id", requireOidcClientId());
        if (oidcClientSecret != null) {
            form.add("client_secret", oidcClientSecret.expose());
        } else if (!presentsClientCertificate) {
            throw new AuthError(operation + " requires client authentication: a CIBA client is never public "
                    + "— build the client with Builder.oidcClientSecret(...) or a §6.1 client certificate "
                    + "(CONTRACT.md §33.1)");
        }
    }

    /**
     * {@code POST /oauth2/bc-authorize} (CIBA Core &sect;7, CONTRACT.md &sect;33.1)
     * &mdash; ask AXIAM to authenticate a user <strong>on another device</strong>.
     *
     * <p>The client authenticates by the credential this SDK was built with
     * ({@code client_secret_post}, or the &sect;6.1 certificate for a
     * {@code tls_client_auth} client, preferring
     * {@code mtls_endpoint_aliases.backchannel_authentication_endpoint}); a client
     * with neither is refused locally. {@code tenant_id} is a query parameter,
     * never a body member. With {@link io.axiam.sdk.oidc.CibaInitiateRequest#signer()}
     * set, the form carries only the client authentication and {@code request}.
     *
     * <p><strong>Never retried</strong> &mdash; not on a transport error, a
     * {@code 5xx} or a {@code 429} (&sect;33.7 rule 1): every accepted call stores a
     * request and may notify a person. On a lost answer, let it expire and ask
     * again deliberately.
     *
     * <p><strong>A success proves nothing about the user</strong> (&sect;33.3 rule
     * 4): AXIAM answers an unknown, locked or ineligible user exactly like a real
     * one, and the only signal that nobody answered is {@code expired_token}.
     *
     * @param request what to send
     * @return the request's id, lifetime and polling interval
     * @throws AuthError when the client has no credential, or the server advertises no CIBA endpoint
     * @throws io.axiam.sdk.errors.ValidationError for a ping-mode request without a
     *         {@code client_notification_token} (no request sent)
     * @throws OAuthProtocolError for any answer carrying an {@code error} member &mdash;
     *         e.g. {@code invalid_binding_message} with its description, or a {@code 429}
     *         {@code rate_limit_exceeded}
     * @throws NetworkError on a transport failure or a bodiless {@code 5xx}
     */
    public io.axiam.sdk.oidc.CibaInitiateResponse cibaInitiate(io.axiam.sdk.oidc.CibaInitiateRequest request) {
        ensureOpen();
        FormBody.Builder form = new FormBody.Builder();
        appendCibaClientAuth(form, "cibaInitiate");
        Sensitive notification = request.clientNotificationToken();
        if (request.pingMode() && (notification == null || notification.expose().isEmpty())) {
            throw io.axiam.sdk.internal.LocalRefusal.of("ciba_initiate", "client_notification_token",
                    "a ping-mode request needs a client_notification_token: without one AXIAM has nothing "
                            + "to ping with (CONTRACT.md §33.2)");
        }
        OidcConfiguration config = request.configuration() != null ? request.configuration() : oidcDiscover();
        String endpoint = preferredEndpointOrNull(config,
                MtlsEndpointAliases::backchannel_authentication_endpoint,
                config.backchannel_authentication_endpoint());
        if (endpoint == null || endpoint.isEmpty()) {
            throw new AuthError("the authorization server's discovery document advertises no "
                    + "backchannel_authentication_endpoint: this server does not support CIBA "
                    + "(CONTRACT.md §33.1)");
        }
        String url = oauth2Url("backchannel_authentication_endpoint", endpoint, request.tenantId());
        io.axiam.sdk.oidc.CibaRequestSigner signer = request.signer();
        if (signer != null) {
            form.add("request", signer.sign(requireOidcClientId(), config.issuer(), request.members()).expose());
        } else {
            request.members().forEach((member, value) -> form.add(member,
                    value instanceof Sensitive secret ? secret.expose() : String.valueOf(value)));
        }
        Request http = new Request.Builder().url(url).post(form.build()).build();
        try (Response response = sendOnceHttpClient.newCall(http).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2ErrorAtAnyStatus(response.code(), response, "cibaInitiate failed");
            }
            JsonNode wire = readJson(response);
            if (!wire.path("auth_req_id").isTextual()) {
                throw new NetworkError("cibaInitiate: the response carries no auth_req_id");
            }
            // §33.2: expires_in is required. Read as 0 it was an immediate local
            // expired_token for a request the user may be about to approve; refuse it.
            JsonNode expiresIn = wire.path("expires_in");
            if (!expiresIn.isIntegralNumber() || !expiresIn.canConvertToLong() || expiresIn.asLong() <= 0) {
                throw new NetworkError("cibaInitiate: the response carries no positive expires_in "
                        + "(CONTRACT.md §33.2)");
            }
            long interval = wire.path("interval").asLong(0);
            return new io.axiam.sdk.oidc.CibaInitiateResponse(
                    Sensitive.of(wire.get("auth_req_id").asText()),
                    expiresIn.asLong(),
                    interval > 0 ? interval : DEFAULT_CIBA_INTERVAL_SECONDS,
                    java.time.Instant.now());
        } catch (IOException e) {
            throw new NetworkError("cibaInitiate request failed: " + e.getMessage(), e);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #cibaInitiate(io.axiam.sdk.oidc.CibaInitiateRequest)};
     * never retried, like its twin.
     *
     * @param request what to send
     * @return a future resolving to the initiate response
     */
    public CompletableFuture<io.axiam.sdk.oidc.CibaInitiateResponse> cibaInitiateAsync(
            io.axiam.sdk.oidc.CibaInitiateRequest request) {
        return CompletableFuture.supplyAsync(() -> cibaInitiate(request));
    }

    /**
     * {@code POST /oauth2/token} with {@code grant_type=urn:openid:params:grant-type:ciba}
     * (CIBA Core &sect;10.1, CONTRACT.md &sect;33.1) &mdash; <strong>one</strong> token
     * request.
     *
     * <p>The answers of &sect;33.3 rule 6 surface as {@link OAuthProtocolError}:
     * {@code authorization_pending} and {@code slow_down} (non-terminal),
     * {@code access_denied} and {@code expired_token} (terminal and distinct &mdash;
     * {@link OAuthProtocolError#isAccessDenied()}, {@link OAuthProtocolError#isExpiredToken()}),
     * {@code invalid_grant}; none is retried. A transport failure, a {@code 5xx} &mdash;
     * whatever its body, {@code 500 {"error":"server_error"}} included (&sect;34.2 P8)
     * &mdash; a {@code 408} or a bodiless {@code 429} is retried per &sect;16 within the call.
     * A {@code 200} is the &sect;12 token set, its ID token validated (no nonce).
     *
     * <p><strong>Store the returned tokens before anything else</strong>: a request
     * is redeemed once, and a second {@code cibaPoll} for it is {@code invalid_grant}
     * (&sect;33.7 rule 7). The token set is not adopted as this client's credential.
     *
     * @param authReqId     the {@code auth_req_id} from the initiate response or a ping
     * @param tenantId      the tenant for the {@code tenant_id} query parameter, or {@code null}
     * @param configuration a pre-fetched discovery document, or {@code null} to discover
     * @return the token set
     * @throws AuthError when the client has no credential (no request sent)
     * @throws OAuthProtocolError for the protocol answers above
     * @throws NetworkError when a transient failure outlived &sect;16's retries
     */
    public OidcTokenSet cibaPoll(Sensitive authReqId, @Nullable UUID tenantId,
                                 @Nullable OidcConfiguration configuration) {
        ensureOpen();
        long askedUnder = session.sessionGeneration();
        // The credential is checked before discovery, as before: no request without one.
        appendCibaClientAuth(new FormBody.Builder(), "cibaPoll");
        OidcConfiguration config = configured(configuration);
        JsonNode wire;
        try {
            wire = cibaRedeem(authReqId, tenantId, config, pollPacer(null, null), askedUnder);
        } catch (CibaTransientFailure t) {
            throw t.error;
        }
        return buildTokenSet(wire, config, null);
    }

    /**
     * A {@code ciba_poll} failure that outlived &sect;16 and is transient under
     * &sect;33.7 rule 5 (&sect;34.2 P9): a transport failure, a {@code 408}, a
     * bodiless {@code 429} or a {@code 5xx}. Never escapes this class:
     * {@link #cibaPoll} throws the {@link io.axiam.sdk.errors.NetworkError} inside it and
     * {@link #cibaAwait} polls again.
     */
    private static final class CibaTransientFailure extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /** The failure a caller of {@link #cibaPoll} sees. */
        private final transient NetworkError error;

        CibaTransientFailure(NetworkError error) {
            super(error.getMessage(), null, false, false);
            this.error = error;
        }
    }

    /**
     * One {@code ciba_poll} under &sect;16, returning the {@code 200}'s body.
     *
     * <p>A {@code 5xx} is retried whatever its body (&sect;34.2 P8: AXIAM's token
     * endpoint answers {@code 500 {"error":"server_error"}}) and maps by status, to
     * {@link io.axiam.sdk.errors.NetworkError}; a protocol answer at any other status is an
     * {@link OAuthProtocolError}. A transient failure that outlived the retries
     * leaves as {@link CibaTransientFailure}; everything else, including a
     * {@code 200} whose body does not parse, leaves as itself.
     */
    private JsonNode cibaRedeem(Sensitive authReqId, @Nullable UUID tenantId, OidcConfiguration config,
                                io.axiam.sdk.internal.Retry.Pacer pacer, long askedUnder) {
        FormBody.Builder form = new FormBody.Builder()
                .add("grant_type", CIBA_GRANT_TYPE)
                .add("auth_req_id", authReqId.expose());
        appendCibaClientAuth(form, "cibaPoll");
        FormBody body = form.build();
        String url = oauth2Url("token_endpoint",
                preferredEndpoint(config, MtlsEndpointAliases::token_endpoint,
                config.token_endpoint()), tenantId);
        JsonNode answer = io.axiam.sdk.internal.StatusRetry.run(retryEnabled, telemetry, "ciba_poll", pacer, n -> {
            ensureOpen();
            requirePollSession(askedUnder);
            Request request = new Request.Builder().url(url).post(body).build();
            Response response;
            try {
                response = pollHttpClient.newCall(request).execute();
            } catch (IOException e) {
                throw new io.axiam.sdk.internal.StatusRetry.Transient(new CibaTransientFailure(
                        new NetworkError("cibaPoll request failed: " + e.getMessage(), e)), 0);
            }
            try (response) {
                if (!response.isSuccessful()) {
                    int code = response.code();
                    // §34.2 P8: a 5xx is transient on ciba_poll whatever its body.
                    RuntimeException err = code >= 500
                            ? ErrorMapper.fromHttpResponse(code, "cibaPoll failed", response)
                            : ErrorMapper.fromOAuth2ErrorAtAnyStatus(code, response, "cibaPoll failed");
                    // The protocol answers are decisive, and so is any other 4xx but 408/429.
                    if (err instanceof NetworkError network
                            && io.axiam.sdk.internal.StatusRetry.retryableStatus(code)) {
                        throw new io.axiam.sdk.internal.StatusRetry.Transient(new CibaTransientFailure(network),
                                io.axiam.sdk.internal.StatusRetry.retryAfterMillis(response));
                    }
                    throw err;
                }
                // §33.7 rule 7: a 200 whose body does not parse is not retried —
                // the server may already have redeemed the request.
                return readJson(response);
            }
        });
        requirePollSession(askedUnder);
        return answer;
    }

    /** {@link #cibaPoll(Sensitive, UUID, OidcConfiguration)} with the client's tenant and a discovered document.
     *
     * @param authReqId the {@code auth_req_id}
     * @return the token set
     */
    public OidcTokenSet cibaPoll(Sensitive authReqId) {
        return cibaPoll(authReqId, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #cibaPoll(Sensitive, UUID, OidcConfiguration)}.
     *
     * @param authReqId     the {@code auth_req_id}
     * @param tenantId      the tenant for the {@code tenant_id} query parameter, or {@code null}
     * @param configuration a pre-fetched discovery document, or {@code null} to discover
     * @return a future resolving to the token set
     */
    public CompletableFuture<OidcTokenSet> cibaPollAsync(Sensitive authReqId, @Nullable UUID tenantId,
                                                         @Nullable OidcConfiguration configuration) {
        return CompletableFuture.supplyAsync(() -> cibaPoll(authReqId, tenantId, configuration));
    }

    /**
     * Polls for {@code initiated}'s outcome until it is decided or expires
     * (CONTRACT.md &sect;33.1, &sect;33.7). Surfaces nothing to the user &mdash; AXIAM
     * notified them.
     *
     * <ul>
     *   <li>The first poll waits one {@code interval}; polling earlier only earns
     *       {@code slow_down} and a longer wait.</li>
     *   <li>{@code slow_down} adds 5 s to the interval, cumulatively and permanently;
     *       {@code authorization_pending} never lowers it.</li>
     *   <li>A transport failure, a {@code 5xx} (whatever its body), a {@code 408} or a
     *       {@code 429} ({@code rate_limit_exceeded}) that outlived {@link #cibaPoll}'s own
     *       &sect;16 retries is not terminal: the loop waits one interval and polls
     *       again. Anything else ends the loop: a {@code 4xx} without an {@code error}
     *       member, and anything that fails after the {@code 200} &mdash; a body that
     *       does not decode, an ID token that does not validate or whose key cannot be
     *       fetched &mdash; because the redemption is spent (&sect;33.7 rule 7, &sect;34.2
     *       P9). Start a new request then.</li>
     *   <li>Polling stops at {@code receivedAt + expiresIn}, even if the server has
     *       not said {@code expired_token}; the same {@code expired_token}
     *       ({@link OAuthProtocolError#isExpiredToken()}) is then raised locally,
     *       without a request.</li>
     * </ul>
     *
     * <p>Returns the token set without adopting it as this client's credential
     * &mdash; the posture of {@code deviceLogin} and {@code loginClientCredentials}.
     *
     * <p><strong>Ping mode</strong>: do not loop. Call {@link #cibaPoll} once from the
     * handler that received the ping ({@link #cibaHandlePing}), once more at
     * {@code interval} if that answered {@code slow_down} or
     * {@code authorization_pending}, and fall back to this loop only once half of
     * {@code expiresIn} has passed without a ping (&sect;33.7 rule 6).
     *
     * @param initiated     what {@link #cibaInitiate} returned
     * @param tenantId      the tenant for the {@code tenant_id} query parameter, or {@code null}
     * @param configuration a pre-fetched discovery document, or {@code null} to discover
     * @param clock         the clock to wait on, or {@code null} for {@link io.axiam.sdk.oidc.CibaClock#system()}
     * @return the token set
     * @throws OAuthProtocolError on a terminal answer &mdash; {@code access_denied},
     *         {@code expired_token} (also the local deadline), {@code invalid_grant}, &hellip;
     * @throws NetworkError if the wait is interrupted, on a bodiless {@code 4xx}, or
     *         when the {@code 200} cannot be read
     */
    public OidcTokenSet cibaAwait(io.axiam.sdk.oidc.CibaInitiateResponse initiated, @Nullable UUID tenantId,
                                  @Nullable OidcConfiguration configuration,
                                  io.axiam.sdk.oidc.@Nullable CibaClock clock) {
        ensureOpen();
        long askedUnder = session.sessionGeneration();
        io.axiam.sdk.oidc.CibaClock waitOn = clock != null ? clock : io.axiam.sdk.oidc.CibaClock.system();
        OidcConfiguration config = configured(configuration);
        java.time.Instant deadline = initiated.receivedAt().plusSeconds(initiated.expiresIn());
        long interval = initiated.interval() > 0 ? initiated.interval() : DEFAULT_CIBA_INTERVAL_SECONDS;
        while (true) {
            Duration wait = Duration.ofSeconds(interval);
            if (!waitOn.now().plus(wait).isBefore(deadline)) {
                throw new OAuthProtocolError("expired_token",
                        "the CIBA request expired before it was decided (client-side deadline from "
                                + "expires_in; CONTRACT.md §33.7 rule 4)");
            }
            try {
                waitOn.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new NetworkError("CIBA polling was interrupted", e);
            }
            ensureOpen();
            requirePollSession(askedUnder);
            JsonNode wire;
            try {
                // §34.2 P10: the in-poll §16 retry never waits past the deadline, and sleeps on the clock.
                wire = cibaRedeem(initiated.authReqId(), tenantId, config, pollPacer(waitOn, deadline), askedUnder);
            } catch (OAuthProtocolError e) {
                switch (e.error()) {
                    case "authorization_pending", "rate_limit_exceeded" -> {
                        // §33.3 rule 13: a 429's rate_limit_exceeded is never terminal.
                    }
                    case "slow_down" -> interval += CIBA_SLOW_DOWN_INCREMENT_SECONDS;
                    default -> throw e;
                }
                continue;
            } catch (CibaTransientFailure e) {
                // §33.7 rule 5: an approved request must survive a server restart.
                continue;
            }
            // §34.2 P9: a bodiless 4xx left above as itself, and anything failing after
            // the 200 — the ID token's validation, its key fetch — is terminal: the
            // redemption is spent, and polling again can only answer invalid_grant.
            return buildTokenSet(wire, config, null);
        }
    }

    /** {@link #cibaAwait(io.axiam.sdk.oidc.CibaInitiateResponse, UUID, OidcConfiguration, io.axiam.sdk.oidc.CibaClock)}
     * with the client's tenant, a discovered document and the system clock.
     *
     * @param initiated what {@link #cibaInitiate} returned
     * @return the token set
     */
    public OidcTokenSet cibaAwait(io.axiam.sdk.oidc.CibaInitiateResponse initiated) {
        return cibaAwait(initiated, null, null, null);
    }

    /** {@code CompletableFuture} async twin of {@link #cibaAwait(io.axiam.sdk.oidc.CibaInitiateResponse)}.
     *
     * @param initiated what {@link #cibaInitiate} returned
     * @return a future resolving to the token set
     */
    public CompletableFuture<OidcTokenSet> cibaAwaitAsync(io.axiam.sdk.oidc.CibaInitiateResponse initiated) {
        return CompletableFuture.supplyAsync(() -> cibaAwait(initiated));
    }

    /**
     * Checks a ping AXIAM delivered to your notification endpoint and returns the
     * {@code auth_req_id} it names (CIBA Core &sect;10.2, CONTRACT.md &sect;33.1).
     * <strong>No I/O</strong>, synchronous.
     *
     * <ol>
     *   <li>Exactly one {@code Authorization} header (name matched in any case):
     *       {@code Bearer} (any case), one space, and {@code expectedToken} &mdash;
     *       compared in constant time ({@link java.security.MessageDigest#isEqual}).
     *       Anything else is an {@link io.axiam.sdk.errors.AuthError} whose message names no value.</li>
     *   <li>A JSON object with a non-empty string {@code auth_req_id}; any other
     *       member is ignored. Anything else is a local
     *       {@link io.axiam.sdk.errors.ValidationError}.</li>
     * </ol>
     *
     * <p>It neither answers the HTTP request nor calls the token endpoint: answer
     * {@code 204} as soon as this returns, <strong>then</strong> {@link #cibaPoll}
     * &mdash; AXIAM retries a ping that is not answered quickly, and the ping says
     * only that the request was decided, never how. Nor does it check that the
     * {@code auth_req_id} is one you issued: the token endpoint answers
     * {@code invalid_grant} for any other.
     *
     * @param headers       the request's headers as name/value pairs, repeats included
     * @param body          the request's raw body
     * @param expectedToken the {@code client_notification_token} you sent with the request
     * @return the {@code auth_req_id}, wrapped
     * @throws AuthError when the bearer is not exactly the expected one
     * @throws io.axiam.sdk.errors.ValidationError when the body is not a ping body
     */
    public Sensitive cibaHandlePing(List<Map.Entry<String, String>> headers, byte[] body, Sensitive expectedToken) {
        AuthError refused = new AuthError("CIBA ping refused: the Authorization header is not the expected "
                + "bearer (CONTRACT.md §33.1)");
        String value = null;
        int found = 0;
        for (Map.Entry<String, String> header : headers) {
            if (header.getKey() != null && "authorization".equalsIgnoreCase(header.getKey())) {
                found++;
                value = header.getValue();
            }
        }
        if (found != 1 || value == null) {
            throw refused;
        }
        int space = value.indexOf(' ');
        if (space < 0 || !"bearer".equalsIgnoreCase(value.substring(0, space))) {
            throw refused;
        }
        byte[] presented = value.substring(space + 1).getBytes(StandardCharsets.UTF_8);
        byte[] expected = expectedToken.expose().getBytes(StandardCharsets.UTF_8);
        if (expected.length == 0 || presented.length == 0
                || !java.security.MessageDigest.isEqual(presented, expected)) {
            throw refused;
        }
        JsonNode parsed;
        try {
            parsed = MAPPER.readTree(body);
        } catch (IOException e) {
            throw io.axiam.sdk.internal.LocalRefusal.of("ciba_handle_ping", "body", "the ping body is not JSON");
        }
        JsonNode id = parsed == null ? null : parsed.get("auth_req_id");
        if (parsed == null || !parsed.isObject() || id == null || !id.isTextual() || id.asText().isEmpty()) {
            throw io.axiam.sdk.internal.LocalRefusal.of("ciba_handle_ping", "auth_req_id",
                    "the ping body carries no non-empty auth_req_id string");
        }
        return Sensitive.of(id.asText());
    }

    /**
     * {@link #cibaHandlePing(List, byte[], Sensitive)} over a multi-valued header map
     * &mdash; the shape a servlet container or Spring's {@code HttpHeaders} hands you.
     *
     * @param headers       the request's headers, each name to its values
     * @param body          the request's raw body
     * @param expectedToken the {@code client_notification_token} you sent with the request
     * @return the {@code auth_req_id}, wrapped
     */
    public Sensitive cibaHandlePing(Map<String, List<String>> headers, byte[] body, Sensitive expectedToken) {
        List<Map.Entry<String, String>> pairs = new ArrayList<>();
        headers.forEach((name, values) -> {
            for (String v : values) {
                pairs.add(new java.util.AbstractMap.SimpleImmutableEntry<>(name, v));
            }
        });
        return cibaHandlePing(pairs, body, expectedToken);
    }

    // ------------------------------------------------------------------
    // §26 Pushed Authorization Requests (RFC 9126)
    // ------------------------------------------------------------------

    /**
     * {@code POST /oauth2/par} (CONTRACT.md &sect;26.1) — push the authorization
     * request over the back channel and get an opaque handle to redirect with.
     *
     * <p>PAR moves the authorization request off the browser. Instead of
     * putting {@code scope}, {@code redirect_uri}, {@code state} and the PKCE
     * challenge into a URL the user agent carries, the client POSTs them
     * straight to AXIAM over an authenticated channel and puts an opaque
     * {@code request_uri} in the redirect. What travels through the browser is
     * then a random string that cannot be edited into meaning something else.
     *
     * <p><strong>Required for a FAPI 2.0 client</strong>: {@code profile:
     * "fapi2"} refuses a registration that does not set {@code require_par}, so
     * such a client cannot authorize any other way (&sect;21.1).
     *
     * <p>Not retried on a {@code 5xx} or a transport failure — it is a POST
     * that creates server state, so it falls outside &sect;16.2's read-only
     * eligibility exactly as {@code oidcExchange} does. The safe recovery is a
     * fresh push, which costs one round trip and cannot double-consume anything
     * (&sect;26.2 rule 4).
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope; {@code openid} is added when absent
     * @param tenantId      a tenant override for the {@code ?tenant_id=} query parameter
     * @return the opaque handle and the URL to redirect the browser to
     */
    public PushedAuthorizationRequest oidcPar(@Nullable OidcConfiguration configuration,
            AuthorizationRequest request, String redirectUri, @Nullable String scope,
            @Nullable UUID tenantId) {
        return oidcPar(configuration, request, redirectUri, scope, tenantId, null);
    }

    /**
     * {@link #oidcPar(OidcConfiguration, AuthorizationRequest, String, String, UUID)} carrying
     * an RFC 9449 &sect;10.1 {@code dpop_jkt} — the JWK thumbprint of the DPoP key the client
     * will present at the token endpoint (contract 1.42).
     *
     * <p>Pushing the thumbprint binds the authorization code to the key at the moment the
     * request is created, before the browser ever sees it. Without it the binding is only
     * established at redemption, so an authorization code intercepted in the front channel can
     * be redeemed by whoever holds <em>a</em> DPoP key rather than only by the client that
     * started the flow (RFC 9449 &sect;10).
     *
     * <p><strong>Caller-supplied, and it has to be.</strong> This SDK implements the
     * resource-server half of DPoP ({@link io.axiam.sdk.internal.DpopVerifier}, CONTRACT.md
     * &sect;21.7.2) and ships no client-side proof generator, so it holds no DPoP key to derive
     * a thumbprint from. Pass the RFC 7638 SHA-256 thumbprint of the same public key whose
     * proofs will accompany the token request; the value is sent verbatim and only when
     * non-{@code null}, never synthesised and never defaulted.
     *
     * <p>Note what is deliberately <em>not</em> here: {@code request_uri}. RFC 9126 &sect;2.1
     * makes it the one authorization parameter a client MUST NOT push, because a pushed
     * {@code request_uri} chains one PAR record to another. The wire schema models it so the
     * server can refuse it, not so a client can send it.
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope; {@code openid} is added when absent
     * @param tenantId      a tenant override for the {@code ?tenant_id=} query parameter
     * @param dpopJkt       the RFC 7638 thumbprint of the client's DPoP public key, or
     *                      {@code null} to push no {@code dpop_jkt} at all
     * @return the opaque handle and the URL to redirect the browser to
     */
    public PushedAuthorizationRequest oidcPar(@Nullable OidcConfiguration configuration,
            AuthorizationRequest request, String redirectUri, @Nullable String scope,
            @Nullable UUID tenantId, @Nullable String dpopJkt) {
        return oidcPar(configuration, request, redirectUri, scope, tenantId, dpopJkt, null);
    }

    /** The first {@code axiam_idp_hint} the begin URL carries, or {@code null} (§26.2 rule 8). */
    private static @Nullable String idpHintFromBeginUrl(@Nullable String url) {
        HttpUrl parsed = url == null ? null : HttpUrl.parse(url);
        return parsed == null ? null : parsed.queryParameter(IDP_HINT_PARAM);
    }

    /**
     * {@link #oidcPar(OidcConfiguration, AuthorizationRequest, String, String, UUID, String)} carrying
     * the optional {@code idp_hint} (CONTRACT.md &sect;26.2 rule 8, contract 1.65): pushed as
     * {@code axiam_idp_hint} in the form body, exactly once, and absent when {@code null}.
     *
     * <p>The pushed hint is the authoritative one (RFC 9126 &sect;4), so the redirect URL stays
     * exactly {@code client_id} and {@code request_uri} and never carries it. Validation is
     * &sect;12.1's &mdash; emptiness and 256 UTF-8 bytes, nothing else &mdash; and there is no
     * {@code kc_idp_hint}.
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope; {@code openid} is added when absent
     * @param tenantId      a tenant override for the {@code ?tenant_id=} query parameter
     * @param dpopJkt       the RFC 7638 thumbprint of the client's DPoP public key, or {@code null}
     * @param idpHint       the provider hint; when {@code null}, the {@code axiam_idp_hint} the
     *                      {@code oidcBegin} URL carries is pushed (if any); the argument wins when both are set
     * @return the opaque handle and the URL to redirect the browser to
     * @throws io.axiam.sdk.errors.ValidationError if {@code idpHint} is empty or longer than 256 bytes (nothing is pushed)
     */
    public PushedAuthorizationRequest oidcPar(@Nullable OidcConfiguration configuration,
            AuthorizationRequest request, String redirectUri, @Nullable String scope,
            @Nullable UUID tenantId, @Nullable String dpopJkt, @Nullable String idpHint) {
        ensureOpen();
        // §26.2 rule 8 (C165-11, D-N36): an unset argument falls back to the hint the begin URL
        // carries; a set argument wins, so exactly one value is pushed.
        if (idpHint == null) {
            idpHint = idpHintFromBeginUrl(request.url());
        }
        checkIdpHint("oidc_par", idpHint);
        OidcConfiguration config = configured(configuration);
        String endpoint = preferredEndpointOrNull(config, MtlsEndpointAliases::pushed_authorization_request_endpoint,
                config.pushed_authorization_request_endpoint());
        if (endpoint == null || endpoint.isEmpty()) {
            throw new AuthError("the authorization server's discovery document advertises no "
                    + "pushed_authorization_request_endpoint: this server does not support RFC 9126 "
                    + "(CONTRACT.md §26.1)");
        }

        // §26.2 rule 1: everything below was computed by oidcBegin. There is no
        // second generator here, and there must not be — two sources for state
        // or the PKCE pair are two things that can disagree.
        FormBody.Builder form = new FormBody.Builder()
                .add("client_id", requireOidcClientId())
                .add("response_type", "code")
                .add("redirect_uri", redirectUri)
                .add("scope", normalizeScope(scope))
                .add("state", request.state())
                .add("nonce", request.nonce())
                .add("code_challenge", OidcPkce.computeCodeChallenge(request.codeVerifier().expose()))
                .add("code_challenge_method", OidcPkce.CODE_CHALLENGE_METHOD_S256);
        if (oidcClientSecret != null) {
            form.add("client_secret", oidcClientSecret.expose());
        }
        // RFC 9449 §10.1: present only when the caller has a DPoP key. An
        // empty or absent dpop_jkt is not "no binding requested" to the
        // server — it is a *different* request — so it is omitted rather
        // than sent blank.
        if (dpopJkt != null && !dpopJkt.isEmpty()) {
            form.add("dpop_jkt", dpopJkt);
        }
        // §26.2 rule 8: the hint rides the pushed body, once, and never the redirect below.
        if (idpHint != null) {
            form.add(IDP_HINT_PARAM, idpHint);
        }

        String url = oauth2Url("pushed_authorization_request_endpoint", endpoint, tenantId);
        JsonNode wire;
        // 201, not 200. RFC 9126 §2.2 specifies Created, and this is the one
        // thing an implementation of this section gets wrong: a success
        // predicate written == 200 treats every successful push as a failure
        // while passing every other assertion.
        try (Response response = executeFormPost(url, form.build())) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromOAuth2Response(
                        response.code(), response, "pushed authorization request failed");
            }
            wire = readJson(response);
        }
        String requestUri = wire.path("request_uri").asText();

        // §26.2 rule 2: exactly two query parameters. The server REFUSES a
        // request carrying both a request_uri and any inline authorization
        // parameter rather than merging them: an attacker supplies the inline
        // value they want and lets the pushed copy satisfy whichever check
        // reads the other one. Re-adding them "for compatibility" restores the
        // attack.
        HttpUrl authorizationEndpoint = HttpUrl.parse(config.authorization_endpoint());
        if (authorizationEndpoint == null) {
            throw new NetworkError("discovery document authorization_endpoint is not a valid URL: "
                    + config.authorization_endpoint());
        }
        String authorizationUrl = authorizationEndpoint.newBuilder()
                .query(null)
                .addQueryParameter("client_id", requireOidcClientId())
                .addQueryParameter("request_uri", requestUri)
                .build()
                .toString();

        return new PushedAuthorizationRequest(
                authorizationUrl,
                Sensitive.of(requestUri),
                wire.path("expires_in").asLong(),
                request.state(),
                request.nonce(),
                request.codeVerifier());
    }

    /** {@code CompletableFuture} async twin of {@link #oidcPar}.
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope
     * @param tenantId      a tenant override for the query parameter
     * @return a future resolving to the pushed request
     */
    public CompletableFuture<PushedAuthorizationRequest> oidcParAsync(
            @Nullable OidcConfiguration configuration, AuthorizationRequest request,
            String redirectUri, @Nullable String scope, @Nullable UUID tenantId) {
        return oidcParAsync(configuration, request, redirectUri, scope, tenantId, null);
    }

    /** {@code CompletableFuture} async twin of
     * {@link #oidcPar(OidcConfiguration, AuthorizationRequest, String, String, UUID, String)}.
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope
     * @param tenantId      a tenant override for the query parameter
     * @param dpopJkt       the RFC 7638 thumbprint of the client's DPoP public key, or {@code null}
     * @return a future resolving to the pushed request
     */
    public CompletableFuture<PushedAuthorizationRequest> oidcParAsync(
            @Nullable OidcConfiguration configuration, AuthorizationRequest request,
            String redirectUri, @Nullable String scope, @Nullable UUID tenantId,
            @Nullable String dpopJkt) {
        return oidcParAsync(configuration, request, redirectUri, scope, tenantId, dpopJkt, null);
    }

    /** {@code CompletableFuture} async twin of
     * {@link #oidcPar(OidcConfiguration, AuthorizationRequest, String, String, UUID, String, String)}.
     *
     * @param configuration the discovery document, or {@code null} to discover
     * @param request       what {@code oidcBegin} returned
     * @param redirectUri   the same redirect URI that will be sent at exchange
     * @param scope         the requested scope
     * @param tenantId      a tenant override for the query parameter
     * @param dpopJkt       the RFC 7638 thumbprint of the client's DPoP public key, or {@code null}
     * @param idpHint       the provider hint, or {@code null}
     * @return a future resolving to the pushed request
     */
    public CompletableFuture<PushedAuthorizationRequest> oidcParAsync(
            @Nullable OidcConfiguration configuration, AuthorizationRequest request,
            String redirectUri, @Nullable String scope, @Nullable UUID tenantId,
            @Nullable String dpopJkt, @Nullable String idpHint) {
        return CompletableFuture.supplyAsync(
                () -> oidcPar(configuration, request, redirectUri, scope, tenantId, dpopJkt, idpHint));
    }

    // ------------------------------------------------------------------
    // §24 WebAuthn / passkeys — the relying-party layer
    //
    // The JVM has no authenticator, so §24.6b's linked-API helper is
    // deliberately absent: §24.6b rule 2 forbids emulating one in software,
    // and a "credential" held in process memory is not a second factor. What
    // is here is the half that talks to AXIAM, plus §24.6a's JSON bridge —
    // which is what lets an Android app pass requestJson straight into
    // CreatePublicKeyCredentialRequest and the response straight back.
    // ------------------------------------------------------------------

    /**
     * {@code POST /api/v1/auth/webauthn/register/start} (CONTRACT.md &sect;24.1).
     *
     * <p>Enrolling a passkey is something a signed-in user does to their own
     * account, so this requires a session and fails <strong>client-side with no
     * wire call</strong> when there is none.
     *
     * <p>A {@code 503} means the tenant's attestation policy requires
     * attestation and the FIDO metadata service has no usable snapshot. That is
     * a server configuration state, not a transient failure, so &sect;24.4
     * rule 2 deliberately does not retry it.
     *
     * @return the server's challenge and the state token binding a response to it
     */
    public WebauthnChallenge webauthnRegisterStart() {
        ensureOpen();
        requireWebauthnSession("webauthnRegisterStart");
        return webauthnStart(WEBAUTHN_REGISTER_START_PATH, MAPPER.createObjectNode(), true);
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnRegisterStart}.
     *
     * @return a future resolving to the challenge
     */
    public CompletableFuture<WebauthnChallenge> webauthnRegisterStartAsync() {
        return CompletableFuture.supplyAsync(this::webauthnRegisterStart);
    }

    /**
     * {@code POST /api/v1/auth/webauthn/step-up/start} (contract 1.77): a challenge for a passkey
     * or security key of the signed-in account. It signs nobody in: run the ceremony and give the
     * answer, with the {@code stateToken}, to {@link SecondFactorProof#passkey}.
     *
     * @return the challenge and its state token
     * @throws AuthError without a session, or when the account has no passkey or security key
     */
    public WebauthnChallenge webauthnStepUpStart() {
        ensureOpen();
        requireWebauthnSession("webauthnStepUpStart");
        return webauthnStart(WEBAUTHN_STEP_UP_START_PATH, MAPPER.createObjectNode(), true);
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnStepUpStart}.
     *
     * @return a future resolving to the challenge
     */
    public CompletableFuture<WebauthnChallenge> webauthnStepUpStartAsync() {
        return CompletableFuture.supplyAsync(this::webauthnStepUpStart);
    }

    /**
     * {@code POST /api/v1/auth/webauthn/register/finish} (CONTRACT.md &sect;24.1).
     *
     * <p>{@code response} is the authenticator's answer — pass the platform's
     * own JSON string (&sect;24.6a rule 2): Android's
     * {@code registrationResponseJson}, a browser's {@code credential.toJSON()}.
     * It reaches the server unchanged, because it is the input to a signature
     * check over bytes this SDK did not produce.
     *
     * <p>A {@code 403} is the tenant's attestation policy refusing
     * <strong>this authenticator</strong> — an AAGUID that is not allow-listed,
     * a missing FIDO certification, a revoked status — not a permission problem
     * with the user. The server's message is surfaced verbatim (&sect;24.4
     * rule 1), because it is the only way the person holding the key learns a
     * different one would work.
     *
     * @param stateToken     the token from {@link #webauthnRegisterStart}
     * @param credentialName the label to store the credential under
     * @param response       the authenticator's response JSON, verbatim
     * @return the credential just enrolled
     */
    public WebauthnCredential webauthnRegisterFinish(
            Sensitive stateToken, String credentialName, String response) {
        return webauthnRegisterFinish(stateToken, credentialName, response, null);
    }

    /**
     * {@link #webauthnRegisterFinish(Sensitive, String, String)} with the account's current
     * password (CONTRACT.md &sect;5.2 rule 4, contract 1.74).
     *
     * <p>The server requires the password ({@code 400 validation_error} otherwise) when the
     * account already has a confirmed second factor, and refuses a wrong one with {@code 401},
     * which counts toward lockout. The SDK sends it only when given, omits the member otherwise,
     * and does not re-send a request carrying it after a {@code 401}.
     *
     * @param stateToken      the token from {@link #webauthnRegisterStart}
     * @param credentialName  the label to store the credential under
     * @param response        the authenticator's response JSON, verbatim
     * @param currentPassword the caller's current password, or {@code null} to omit it
     * @return the credential just enrolled
     */
    public WebauthnCredential webauthnRegisterFinish(
            Sensitive stateToken, String credentialName, String response,
            @Nullable Sensitive currentPassword) {
        return webauthnRegisterFinish(stateToken, credentialName, response,
                currentPassword == null ? null : LinkProof.password(currentPassword), null);
    }

    /**
     * {@link #webauthnRegisterFinish(Sensitive, String, String, Sensitive)} with a step-up token
     * instead of the password where the account has none, and the second factor it already has
     * (&sect;5.2 rule 4, contract 1.77). Sent once.
     *
     * @param stateToken     the token {@code webauthnRegisterStart} returned
     * @param credentialName the name to store the credential under
     * @param response       the platform's response JSON, verbatim
     * @param proof          the password or step-up token, or {@code null}
     * @param factor         the second factor, or {@code null}
     * @return the registered credential
     */
    public WebauthnCredential webauthnRegisterFinish(
            Sensitive stateToken, String credentialName, String response,
            @Nullable LinkProof proof, @Nullable SecondFactorProof factor) {
        ensureOpen();
        requireWebauthnSession("webauthnRegisterFinish");

        ObjectNode body = MAPPER.createObjectNode();
        body.put("state_token", stateToken.expose());
        body.put("credential_name", credentialName);
        body.set("response", parseAuthenticatorResponse(response, "webauthnRegisterFinish"));
        confirm(body, proof, factor);

        try (Response http = executeJsonPost(WEBAUTHN_REGISTER_FINISH_PATH, body, true)) {
            if (http.code() != 200 && http.code() != 201) {
                throw registerFinishError(http, "webauthnRegisterFinish");
            }
            JsonNode wire = readJson(http);
            String lastUsed = wire.path("last_used_at").asText("");
            return new WebauthnCredential(
                    UUID.fromString(wire.path("id").asText()),
                    wire.path("credential_id").asText(),
                    wire.path("name").asText(),
                    wire.path("credential_type").asText(),
                    wire.path("created_at").asText(),
                    lastUsed.isEmpty() ? null : lastUsed,
                    wire.hasNonNull("algorithm") ? wire.get("algorithm").asText() : null);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnRegisterFinish}.
     *
     * @param stateToken     the token from {@link #webauthnRegisterStart}
     * @param credentialName the label to store the credential under
     * @param response       the authenticator's response JSON, verbatim
     * @return a future resolving to the enrolled credential
     */
    public CompletableFuture<WebauthnCredential> webauthnRegisterFinishAsync(
            Sensitive stateToken, String credentialName, String response) {
        return CompletableFuture.supplyAsync(
                () -> webauthnRegisterFinish(stateToken, credentialName, response));
    }

    /** {@code CompletableFuture} async twin of
     * {@link #webauthnRegisterFinish(Sensitive, String, String, Sensitive)}.
     *
     * @param stateToken      the token from {@link #webauthnRegisterStart}
     * @param credentialName  the label to store the credential under
     * @param response        the authenticator's response JSON, verbatim
     * @param currentPassword the caller's current password, or {@code null} to omit it
     * @return a future resolving to the enrolled credential
     */
    public CompletableFuture<WebauthnCredential> webauthnRegisterFinishAsync(
            Sensitive stateToken, String credentialName, String response,
            @Nullable Sensitive currentPassword) {
        return CompletableFuture.supplyAsync(
                () -> webauthnRegisterFinish(stateToken, credentialName, response, currentPassword));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/authenticate/start} (CONTRACT.md &sect;24.1).
     *
     * <p>The <strong>second-factor</strong> ceremony: it continues a
     * {@link #login} that answered {@code mfaRequired} with {@code "webauthn"}
     * among its methods, and {@code challengeToken} is that result's token.
     *
     * <p>A different flow from {@link #webauthnDiscoverableStart}, not the same
     * one with an optional argument — see &sect;24.2 for why they cannot be
     * merged.
     *
     * @param challengeToken the MFA challenge token from {@link #login}
     * @return the server's challenge and its state token
     */
    public WebauthnChallenge webauthnAuthenticateStart(Sensitive challengeToken) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("challenge_token", challengeToken.expose());
        return webauthnStart(WEBAUTHN_AUTH_START_PATH, body, true);
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnAuthenticateStart}.
     *
     * @param challengeToken the MFA challenge token from {@link #login}
     * @return a future resolving to the challenge
     */
    public CompletableFuture<WebauthnChallenge> webauthnAuthenticateStartAsync(Sensitive challengeToken) {
        return CompletableFuture.supplyAsync(() -> webauthnAuthenticateStart(challengeToken));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/authenticate/finish} (CONTRACT.md &sect;24.1).
     *
     * <p>Leaves this client authenticated (&sect;24.3 rule 1). That is not
     * &sect;14.3's "MAY adopt" posture: {@code deviceLogin} mints tokens a
     * caller may want to route elsewhere, and this is the SDK's own primary
     * authentication — returning a token set without adopting it would make a
     * passkey sign-in the one way to log in that does not log you in.
     *
     * @param stateToken the token from {@link #webauthnAuthenticateStart}
     * @param response   the authenticator's response JSON, verbatim
     * @return the token set, with the session already adopted
     */
    public WebauthnLoginResult webauthnAuthenticateFinish(Sensitive stateToken, String response) {
        return webauthnFinish(WEBAUTHN_AUTH_FINISH_PATH, stateToken, response, "webauthnAuthenticateFinish");
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnAuthenticateFinish}.
     *
     * @param stateToken the token from {@link #webauthnAuthenticateStart}
     * @param response   the authenticator's response JSON, verbatim
     * @return a future resolving to the token set
     */
    public CompletableFuture<WebauthnLoginResult> webauthnAuthenticateFinishAsync(
            Sensitive stateToken, String response) {
        return CompletableFuture.supplyAsync(() -> webauthnAuthenticateFinish(stateToken, response));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/authenticate/discoverable/start}
     * (CONTRACT.md &sect;24.1).
     *
     * <p>The <strong>primary-factor</strong> ceremony: nothing precedes it, the
     * server sends an empty {@code allowCredentials}, and the assertion itself
     * identifies the user.
     *
     * <p>The workspace still has to be named — a discoverable credential is
     * resolved inside one tenant's isolation boundary — but it comes from this
     * client's own configuration unless overridden, and slugs are accepted.
     *
     * @param workspace an override, or {@code null} for the configured workspace
     * @return the server's challenge and its state token
     */
    public WebauthnChallenge webauthnDiscoverableStart(@Nullable WebauthnWorkspace workspace) {
        ensureOpen();
        return webauthnStart(WEBAUTHN_DISCOVERABLE_START_PATH, webauthnWorkspaceBody(workspace), true);
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnDiscoverableStart}.
     *
     * @param workspace an override, or {@code null} for the configured workspace
     * @return a future resolving to the challenge
     */
    public CompletableFuture<WebauthnChallenge> webauthnDiscoverableStartAsync(
            @Nullable WebauthnWorkspace workspace) {
        return CompletableFuture.supplyAsync(() -> webauthnDiscoverableStart(workspace));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/authenticate/discoverable/finish}
     * (CONTRACT.md &sect;24.1).
     *
     * <p>Leaves this client authenticated (&sect;24.3). Unlike its
     * username-bound twin, this fires the server's {@code login.post_auth}
     * reactor hook (&sect;22.5): there was no password step for the event to
     * have been fired at.
     *
     * @param stateToken the token from {@link #webauthnDiscoverableStart}
     * @param response   the authenticator's response JSON, verbatim
     * @return the token set, with the session already adopted
     */
    public WebauthnLoginResult webauthnDiscoverableFinish(Sensitive stateToken, String response) {
        return webauthnFinish(
                WEBAUTHN_DISCOVERABLE_FINISH_PATH, stateToken, response, "webauthnDiscoverableFinish");
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnDiscoverableFinish}.
     *
     * @param stateToken the token from {@link #webauthnDiscoverableStart}
     * @param response   the authenticator's response JSON, verbatim
     * @return a future resolving to the token set
     */
    public CompletableFuture<WebauthnLoginResult> webauthnDiscoverableFinishAsync(
            Sensitive stateToken, String response) {
        return CompletableFuture.supplyAsync(() -> webauthnDiscoverableFinish(stateToken, response));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/setup/register/start} (CONTRACT.md
     * &sect;24.1, contract 1.45) — the WebAuthn twin of {@link #mfaSetupEnroll}.
     *
     * <p>Reached when {@link #login} returns {@code mfaSetupRequired} and the
     * caller chooses a passkey or security key instead of an authenticator
     * app. There is no session yet: the setup token from that outcome
     * <strong>is</strong> the credential, and it travels in the request body.
     *
     * <p>Unlike {@link #webauthnRegisterStart}, this call requires
     * <strong>no</strong> session and raises nothing client-side when there is
     * none — and, symmetrically, an already-signed-in client's Authorization
     * header and cookies are withheld from this request even when a session
     * <em>is</em> configured (&sect;24.1: "an SDK MUST NOT attach its session
     * credential to these two").
     *
     * <p>A {@code 503} means the tenant's attestation policy requires
     * attestation and the FIDO metadata service has no usable snapshot — a
     * server configuration state, not retried (&sect;24.4 rule 2). A
     * {@code 400} means the account already has a factor: a setup token adds
     * the first factor, never a second (the same answer {@link #mfaSetupEnroll}
     * gives). A {@code 401} means the token is invalid, expired, or not a
     * setup token.
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @return the server's challenge and the state token binding a response to it
     */
    public WebauthnChallenge webauthnSetupRegisterStart(Sensitive setupToken) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("setup_token", setupToken.expose());
        // §5.2.2 rule 4 is about calls that carry a session; this one MUST NOT
        // (its own doc above), and the acting-tenant header travels with the
        // session concept, not independently of it — so it stays untagged,
        // exactly as webauthnSetupRegisterFinish does.
        return webauthnStart(WEBAUTHN_SETUP_REGISTER_START_PATH, body, false);
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnSetupRegisterStart}.
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @return a future resolving to the challenge
     */
    public CompletableFuture<WebauthnChallenge> webauthnSetupRegisterStartAsync(Sensitive setupToken) {
        return CompletableFuture.supplyAsync(() -> webauthnSetupRegisterStart(setupToken));
    }

    /**
     * {@code POST /api/v1/auth/webauthn/setup/register/finish} (CONTRACT.md
     * &sect;24.1, &sect;25.2 rule 2, contract 1.45) — the WebAuthn twin of
     * {@link #mfaSetupConfirm}.
     *
     * <p>Adopts credentials <strong>exactly as {@link #mfaSetupConfirm}
     * does</strong>, because it <em>is</em> the completion of a login
     * (&sect;25.2 rule 2): the two ways of finishing a forced first-login
     * enrolment must leave the client in the same state, or a caller's next
     * request succeeds or fails depending on which factor the user happened
     * to choose. Like {@link #webauthnSetupRegisterStart}, this call requires
     * no session and MUST NOT attach one even when a session is configured.
     *
     * <p>A {@code 403} is the tenant's attestation policy refusing this
     * authenticator; the server's message is surfaced verbatim (&sect;24.4
     * rule 1), exactly as {@link #webauthnRegisterFinish} does.
     *
     * @param setupToken     the token from the {@code mfaSetupRequired} outcome
     * @param stateToken     the token from {@link #webauthnSetupRegisterStart}
     * @param credentialName the label to store the credential under
     * @param response       the authenticator's response JSON, verbatim
     * @return the completed login
     */
    public LoginResult webauthnSetupRegisterFinish(
            Sensitive setupToken, Sensitive stateToken, String credentialName, String response) {
        ensureOpen();
        // §17.1 rule 9 / §24.3 rule 4: this call — like mfaSetupConfirm — changes the subject.
        SignIn signIn = session.beginSignIn();

        ObjectNode body = MAPPER.createObjectNode();
        body.put("setup_token", setupToken.expose());
        body.put("state_token", stateToken.expose());
        body.put("credential_name", credentialName);
        body.set("response", parseAuthenticatorResponse(response, "webauthnSetupRegisterFinish"));

        try (Response http = executeSignIn(WEBAUTHN_SETUP_REGISTER_FINISH_PATH, body, false, signIn)) {
            if (http.code() != 200) {
                throw registerFinishError(http, "webauthnSetupRegisterFinish");
            }
            return authenticatedFrom(http, signIn);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #webauthnSetupRegisterFinish}.
     *
     * @param setupToken     the token from the {@code mfaSetupRequired} outcome
     * @param stateToken     the token from {@link #webauthnSetupRegisterStart}
     * @param credentialName the label to store the credential under
     * @param response       the authenticator's response JSON, verbatim
     * @return a future resolving to the completed login
     */
    public CompletableFuture<LoginResult> webauthnSetupRegisterFinishAsync(
            Sensitive setupToken, Sensitive stateToken, String credentialName, String response) {
        return CompletableFuture.supplyAsync(
                () -> webauthnSetupRegisterFinish(setupToken, stateToken, credentialName, response));
    }

    /**
     * &sect;24.4 rule 1: the {@code 403} from a {@code finish} completion is
     * the one whose <em>body</em> matters — shared by {@link
     * #webauthnRegisterFinish} and {@link #webauthnSetupRegisterFinish}, the
     * two completions this rule applies to.
     *
     * <p>The generic &sect;2 mapping would raise an {@link io.axiam.sdk.errors.AuthzError} reading
     * "{@code <operation> failed}", which tells the person holding the key
     * nothing they can act on. The tenant's attestation policy rejected
     * <em>this</em> authenticator, and the server's message is the only place
     * that says which one would be accepted, so it is lifted into the
     * exception message.
     *
     * <p>Only the named {@code message} field is read — the rest of the body
     * is still discarded, exactly as {@link ErrorMapper}'s
     * {@code action}/{@code resource_id} peek does.
     *
     * @param http      the unsuccessful response
     * @param operation the calling method's name, used to build the message
     */
    private static RuntimeException registerFinishError(Response http, String operation) {
        String message = operation + " failed";
        if (http.code() == 403) {
            try {
                JsonNode body = MAPPER.readTree(http.peekBody(MAX_POLICY_MESSAGE_PEEK_BYTES).string());
                String policy = body.path("message").asText("");
                if (!policy.isEmpty()) {
                    message = message + ": " + policy;
                }
            } catch (IOException | RuntimeException ignored) {
                // A malformed body must not mask the 403 itself.
            }
        }
        return ErrorMapper.fromHttpStatus(http.code(), message, http);
    }

    /**
     * Run either {@code *_start} call and return the options untouched.
     *
     * @param actingTenantEligible whether this call carries {@code X-Axiam-Tenant} when this
     *                             handle acts on a tenant (CONTRACT.md &sect;5.2.2 rule 4) —
     *                             {@code true} for register/authenticate/discoverable, {@code
     *                             false} for the sessionless setup form, which must not carry
     *                             any of this client's session state
     */
    private WebauthnChallenge webauthnStart(String path, ObjectNode body, boolean actingTenantEligible) {
        try (Response http = executeJsonPost(path, body, actingTenantEligible)) {
            if (http.code() != 200) {
                throw ErrorMapper.fromHttpStatus(http.code(), "webauthn start failed", http);
            }
            JsonNode wire = readJson(http);
            return new WebauthnChallenge(
                    wire.path("challenge"), Sensitive.of(wire.path("state_token").asText()));
        }
    }

    /**
     * The shared tail of both authentication ceremonies.
     *
     * <p>CONTRACT.md &sect;5.2 rule 1 (contract 1.51, For-C-12 question 5): {@code
     * WebauthnLoginResponse} — what both callers parse — carries no {@code user}
     * object and so no {@code organization_level}; adoption's
     * reset is therefore the LAST word on this session's principal scope
     * after either ceremony, not a stale value from before it. A caller who needs
     * {@code actingTenant(UUID)} to gate meaningfully after a WebAuthn sign-in has
     * nothing more this SDK can read off the wire to gate it on — same as the
     * reference's choice for this pair.
     */
    private WebauthnLoginResult webauthnFinish(
            String path, Sensitive stateToken, String response, String operation) {
        ensureOpen();
        // §17.1 rule 9 / §24.3 rule 4: this call changes the subject.
        SignIn signIn = session.beginSignIn();

        ObjectNode body = MAPPER.createObjectNode();
        body.put("state_token", stateToken.expose());
        body.set("response", parseAuthenticatorResponse(response, operation));

        // §5.2.2 rule 4: sent "as normal" here too — both callers (the 2FA
        // finish and the primary passwordless finish) carry a real session
        // afterward, unlike the setup form.
        try (Response http = executeSignIn(path, body, true, signIn)) {
            if (http.code() != 200) {
                throw ErrorMapper.fromHttpStatus(http.code(), operation + " failed", http);
            }
            JsonNode wire = readJson(http);
            WebauthnLoginResult completed = new WebauthnLoginResult(
                    Sensitive.of(wire.path("access_token").asText()),
                    Sensitive.of(wire.path("refresh_token").asText()),
                    UUID.fromString(wire.path("session_id").asText()),
                    wire.path("expires_in").asLong());
            session.adopt(signIn, null, () -> { });
            return completed;
        }
    }

    /**
     * &sect;24.1: {@code register/*} needs a session, and the refusal is raised
     * client-side with <strong>no wire call</strong> — the shape &sect;1.1
     * rule 3 requires of {@code getUserInfo}.
     *
     * <p>The signal is the cached access token rather than a separate flag:
     * this SDK has never kept one, and a second source of truth for "am I
     * signed in" is a second thing to get out of step with the jar.
     */
    private void requireWebauthnSession(String operation) {
        if (session.refreshableAccessToken() == null) {
            throw new AuthError(operation
                    + " requires an authenticated session: enrol a passkey while signed in "
                    + "(CONTRACT.md §24.1)");
        }
    }

    /**
     * Accept the platform's own JSON string (&sect;24.6a rule 2).
     *
     * <p>Android's Credential Manager hands back
     * {@code registrationResponseJson} / {@code authenticationResponseJson},
     * and a browser hands back {@code credential.toJSON()}. Making a caller
     * model one of those as a Java type this SDK immediately re-serializes is
     * three chances to corrupt a signed buffer in service of nothing — so the
     * string is parsed straight into the tree that goes on the wire.
     */
    private static JsonNode parseAuthenticatorResponse(String response, String operation) {
        JsonNode parsed;
        try {
            parsed = MAPPER.readTree(response);
        } catch (IOException e) {
            throw new AuthError(operation
                    + ": the authenticator response string is not valid JSON. Pass the platform's "
                    + "response JSON verbatim (CONTRACT.md §24.6a)");
        }
        if (!parsed.isObject()) {
            throw new AuthError(operation
                    + ": the authenticator response must be a JSON object (CONTRACT.md §24.6a)");
        }
        return parsed;
    }

    /**
     * Fill the discoverable ceremony's workspace from this client's own
     * configuration when the caller passed none.
     *
     * <p>Only fields that actually have a value are emitted: the server takes
     * either form at either level, and sending {@code null} for the ones it
     * does not have is indistinguishable from asking it to resolve nothing.
     */
    private ObjectNode webauthnWorkspaceBody(@Nullable WebauthnWorkspace workspace) {
        ObjectNode body = MAPPER.createObjectNode();

        UUID orgId = workspace == null ? null : workspace.orgId();
        String orgSlug = workspace == null ? null : workspace.orgSlug();
        if (orgId == null && orgSlug == null) {
            orgId = session.configuredOrgId();
            orgSlug = session.configuredOrgSlug();
        }
        if (orgId != null) {
            body.put("org_id", orgId.toString());
        } else if (orgSlug != null) {
            body.put("org_slug", orgSlug);
        } else {
            throw new AuthError("webauthnDiscoverableStart needs an organization: construct the "
                    + "client with one, or pass it in the workspace argument (CONTRACT.md §24.1)");
        }

        UUID tenantUuid = workspace == null ? null : workspace.tenantId();
        String tenantSlug = workspace == null ? null : workspace.tenantSlug();
        if (tenantUuid != null) {
            body.put("tenant_id", tenantUuid.toString());
        } else if (tenantSlug != null) {
            body.put("tenant_slug", tenantSlug);
        } else {
            putConfiguredTenant(body);
        }
        return body;
    }

    // ------------------------------------------------------------------
    // §25 Account lifecycle and MFA enrolment
    // ------------------------------------------------------------------

    /**
     * {@code POST /api/v1/auth/mfa/enroll} (CONTRACT.md &sect;25.1) — start
     * voluntary TOTP enrolment for the signed-in user.
     *
     * <p>Changes nothing about the current session. In particular it does
     * <strong>not</strong> clear the &sect;17 decision memo: the subject has
     * not changed, and discarding a warm memo on an unrelated profile action
     * costs a round trip on every check that follows (&sect;25.2 rule 3).
     *
     * @return the secret and its {@code otpauth://} URI
     */
    public MfaEnrollment mfaEnroll() {
        ensureOpen();
        // §5.2.2 rule 4: sent "as normal" — a self-service call about the
        // caller's own id.
        try (Response http = executeJsonPost(MFA_ENROLL_PATH, MAPPER.createObjectNode(), true)) {
            return readMfaEnrollment(http, "mfaEnroll");
        }
    }

    /** {@code CompletableFuture} async twin of {@link #mfaEnroll}.
     *
     * @return a future resolving to the enrolment offer
     */
    public CompletableFuture<MfaEnrollment> mfaEnrollAsync() {
        return CompletableFuture.supplyAsync(this::mfaEnroll);
    }

    /**
     * {@code POST /api/v1/auth/mfa/confirm} (CONTRACT.md &sect;25.1) — activate
     * the factor {@link #mfaEnroll} offered.
     *
     * @param totpCode a current code derived from the enrolment secret
     * @return whether MFA is now enabled
     */
    public boolean mfaConfirm(String totpCode) {
        return mfaConfirm(totpCode, null);
    }

    /**
     * {@link #mfaConfirm(String)} with the account's current password (CONTRACT.md &sect;5.2
     * rule 4, contract 1.74).
     *
     * <p>Required by the server ({@code 400 validation_error}) when the account already has a
     * confirmed factor; a wrong one is {@code 401} and counts toward lockout. Sent only when
     * given, and never re-sent after a {@code 401}.
     *
     * @param totpCode        a current code derived from the enrolment secret
     * @param currentPassword the caller's current password, or {@code null} to omit it
     * @return whether MFA is now enabled
     */
    public boolean mfaConfirm(String totpCode, @Nullable Sensitive currentPassword) {
        return mfaConfirm(totpCode,
                currentPassword == null ? null : LinkProof.password(currentPassword), null);
    }

    /**
     * {@link #mfaConfirm(String, Sensitive)} with a step-up token instead of the password where
     * the account has none, and the second factor it already has (&sect;5.2 rule 4, contract 1.77).
     * Sent once.
     *
     * @param totpCode the code of the <em>new</em> app
     * @param proof    the password or step-up token, or {@code null}
     * @param factor   the factor the account already has, or {@code null}
     * @return whether MFA is enabled
     */
    public boolean mfaConfirm(String totpCode, @Nullable LinkProof proof,
                              @Nullable SecondFactorProof factor) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("totp_code", totpCode);
        confirm(body, proof, factor);
        try (Response http = executeJsonPost(MFA_CONFIRM_PATH, body, true)) {
            if (http.code() != 200) {
                throw ErrorMapper.fromHttpStatus(http.code(), "mfaConfirm failed", http);
            }
            return readJson(http).path("mfa_enabled").asBoolean(false);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #mfaConfirm}.
     *
     * @param totpCode a current code derived from the enrolment secret
     * @return a future resolving to whether MFA is now enabled
     */
    public CompletableFuture<Boolean> mfaConfirmAsync(String totpCode) {
        return CompletableFuture.supplyAsync(() -> mfaConfirm(totpCode));
    }

    /** {@code CompletableFuture} async twin of {@link #mfaConfirm(String, Sensitive)}.
     *
     * @param totpCode        a current code derived from the enrolment secret
     * @param currentPassword the caller's current password, or {@code null} to omit it
     * @return a future resolving to whether MFA is now enabled
     */
    public CompletableFuture<Boolean> mfaConfirmAsync(String totpCode, @Nullable Sensitive currentPassword) {
        return CompletableFuture.supplyAsync(() -> mfaConfirm(totpCode, currentPassword));
    }

    // ------------------------------------------------------------------
    // CONTRACT.md §38 — linking a sign-in provider to the signed-in account
    // ------------------------------------------------------------------

    private static final String FEDERATION_LINKS_PATH = "/api/v1/users/me/federation-links";

    /**
     * One §38 call. No retry (rule 12): a single attempt, mapped per §38.2, with the
     * {@code NoReplayTag} on every write so the §9 guard does not re-send it. Nothing about the
     * body is ever put in an error message.
     */
    private @Nullable JsonNode linkCall(String operation, String method, String path,
                                        @Nullable ObjectNode body) {
        ensureOpen();
        Request.Builder builder = new Request.Builder().url(baseUrl + path);
        if (body == null) {
            builder.method(method, null);
        } else {
            byte[] payload;
            try {
                payload = MAPPER.writeValueAsBytes(body);
            } catch (IOException e) {
                throw new NetworkError(operation + ": failed to encode request", e);
            }
            builder.method(method, RequestBody.create(payload, JSON));
        }
        // §38.1 rule 12: no write of this section is re-sent after a 401.
        if (!"GET".equals(method)) {
            builder.tag(io.axiam.sdk.internal.NoReplayTag.class,
                    new io.axiam.sdk.internal.NoReplayTag());
        }
        if (actingTenant != null) {
            builder.tag(io.axiam.sdk.internal.ActingTenantTag.class,
                    new io.axiam.sdk.internal.ActingTenantTag(actingTenant));
        }
        try (Response http = executeRequest(builder.build())) {
            if (!http.isSuccessful()) {
                if (http.code() == 404) {
                    throw ErrorMapper.notFound(operation,
                            operation + ": not found (or not visible to this tenant)", http);
                }
                throw ErrorMapper.fromHttpStatus(http.code(), operation + " failed", http);
            }
            if (http.code() == 204 || http.body() == null || http.body().contentLength() == 0) {
                return null;
            }
            return readJson(http);
        }
    }

    private static LinkedProvider linkedProviderOf(JsonNode n) {
        JsonNode email = n.get("external_email");
        return new LinkedProvider(
                UUID.fromString(n.path("id").asText()),
                UUID.fromString(n.path("federation_config_id").asText()),
                n.path("provider_name").asText(),
                n.path("provider_kind").asText(),
                n.path("external_account").asText(),
                email == null || email.isNull() ? null : email.asText(),
                n.path("created_at").asText(),
                n.path("can_step_up").isBoolean() ? n.path("can_step_up").asBoolean() : null);
    }

    private static ProviderLinkResult linkResultOf(@Nullable JsonNode wire) {
        if (wire == null) {
            throw new NetworkError("provider link: the server's answer was empty");
        }
        return new ProviderLinkResult(linkedProviderOf(wire.path("link")),
                wire.path("already_linked").asBoolean(false));
    }

    /**
     * {@code GET /api/v1/users/me/federation-links} (CONTRACT.md &sect;38, row 1): the links the
     * signed-in account holds and the providers it could link.
     *
     * <p><strong>Console sign-in only</strong> (&sect;38.1 rule 9): a token minted for an OAuth2
     * client &mdash; every token from the &sect;12, &sect;14, &sect;33 or &sect;37 flows &mdash; is
     * refused {@code 403} ({@link io.axiam.sdk.errors.AuthzError}); the SDK does not try another credential. An app
     * that signed its user in with &sect;37 sends them to the AXIAM console to link.
     *
     * @return the links and the linkable providers; unknown {@code protocol}/{@code provider_kind}
     *         values are carried verbatim
     */
    public MyProviderLinks listMyProviderLinks() {
        JsonNode wire = linkCall("listMyProviderLinks", "GET", FEDERATION_LINKS_PATH, null);
        List<LinkedProvider> links = new ArrayList<>();
        List<LinkableProvider> providers = new ArrayList<>();
        if (wire != null) {
            for (JsonNode n : wire.path("links")) {
                links.add(linkedProviderOf(n));
            }
            for (JsonNode n : wire.path("providers")) {
                providers.add(new LinkableProvider(
                        UUID.fromString(n.path("id").asText()),
                        n.path("provider_name").asText(),
                        n.path("provider_kind").asText(),
                        n.path("protocol").asText(),
                        n.path("linkable_in_browser").asBoolean(false),
                        n.path("linkable_with_native_token").asBoolean(false)));
            }
        }
        return new MyProviderLinks(List.copyOf(links), List.copyOf(providers),
                textOrNull(wire, "step_up"), textOrNull(wire, "first_password"),
                wire != null && wire.path("managed").asBoolean(false));
    }

    /** {@code CompletableFuture} async twin of {@link #listMyProviderLinks}.
     *
     * @return a future resolving to the links and linkable providers
     */
    public CompletableFuture<MyProviderLinks> listMyProviderLinksAsync() {
        return CompletableFuture.supplyAsync(this::listMyProviderLinks);
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/start} (CONTRACT.md &sect;38, row 1).
     *
     * <p>Step-up: the account's current password is required before any provider round-trip
     * (&sect;38.1 rule 2). The answer carries the {@code authorizeUrl} the <em>application</em>
     * sends the browser to; this SDK does not open it, follow redirects, or make PKCE or a nonce
     * (rule 11). The server also sets the browser-binding cookie, kept in this client's cookie
     * jar &mdash; complete the link through <strong>the same client</strong> (rule 10).
     * {@code redirectUri} is passed verbatim and not validated. No retry (rule 12). Console
     * sign-in only (rule 9).
     *
     * @param federationConfigId the provider to link
     * @param redirectUri        the callback on the deployment's SPA origin list, verbatim
     * @param currentPassword    the caller's current password
     * @param invitationToken    an administrator's invitation token, or {@code null}
     * @return the URL to send the browser to, the state, and its lifetime
     */
    public ProviderLinkStart startProviderLink(UUID federationConfigId, String redirectUri,
                                               Sensitive currentPassword,
                                               @Nullable Sensitive invitationToken) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("federation_config_id", federationConfigId.toString());
        body.put("redirect_uri", redirectUri);
        body.put("current_password", currentPassword.expose());
        if (invitationToken != null) {
            body.put("invitation_token", invitationToken.expose());
        }
        JsonNode wire = linkCall("startProviderLink", "POST", FEDERATION_LINKS_PATH + "/start", body);
        if (wire == null) {
            throw new NetworkError("startProviderLink: the server's answer was empty");
        }
        return new ProviderLinkStart(wire.path("authorize_url").asText(),
                wire.path("state").asText(), wire.path("expires_in_secs").asLong());
    }

    /** {@code CompletableFuture} async twin of {@link #startProviderLink}.
     *
     * @param federationConfigId the provider to link
     * @param redirectUri        the callback, verbatim
     * @param currentPassword    the caller's current password
     * @param invitationToken    an invitation token, or {@code null}
     * @return a future resolving to the start result
     */
    public CompletableFuture<ProviderLinkStart> startProviderLinkAsync(
            UUID federationConfigId, String redirectUri, Sensitive currentPassword,
            @Nullable Sensitive invitationToken) {
        return CompletableFuture.supplyAsync(() -> startProviderLink(
                federationConfigId, redirectUri, currentPassword, invitationToken));
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/complete} (CONTRACT.md &sect;38, row 1).
     *
     * <p>Pass the {@code state} {@link #startProviderLink} returned and the {@code code} the
     * provider redirected back with. The request must reach the server on the same cookie jar as
     * the start (rule 10); the server answers {@code 401} ({@link io.axiam.sdk.errors.AuthError}) without the binding
     * cookie. {@code alreadyLinked == true} is a success (rule 13): show
     * {@code link().externalAccount()}. A {@code 409} ({@link io.axiam.sdk.errors.AuthzError}) means the identity is
     * linked to another account; the SDK does not unlink and re-link.
     *
     * @param state the state from {@link #startProviderLink}
     * @param code  the provider's authorization code
     * @return the link and whether it already existed
     */
    public ProviderLinkResult completeProviderLink(String state, Sensitive code) {
        return completeProviderLink(state, code, null, null);
    }

    /**
     * {@link #completeProviderLink(String, Sensitive)} for an application with its own callback page: what the
     * browser came back with, passed through unchanged (&sect;12.1 rule 12e, contract 1.77).
     *
     * @param state            the {@code state} of the return
     * @param code             the {@code code} of the return
     * @param callbackConfigId the provider whose callback address the browser came back to, or
     *                         {@code null}
     * @param iss              the {@code iss} parameter of the return (RFC 9207), or {@code null}
     * @return as there
     */
    public ProviderLinkResult completeProviderLink(String state, Sensitive code, @Nullable UUID callbackConfigId,
            @Nullable String iss) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("state", state);
        body.put("code", code.expose());
        callbackReturn(body, callbackConfigId, iss);
        return linkResultOf(linkCall("completeProviderLink", "POST",
                FEDERATION_LINKS_PATH + "/complete", body));
    }

    /** {@code CompletableFuture} async twin of {@link #completeProviderLink}.
     *
     * @param state the state from {@link #startProviderLink}
     * @param code  the provider's authorization code
     * @return a future resolving to the link result
     */
    public CompletableFuture<ProviderLinkResult> completeProviderLinkAsync(String state, Sensitive code) {
        return CompletableFuture.supplyAsync(() -> completeProviderLink(state, code));
    }

    /**
     * {@code DELETE /api/v1/users/me/federation-links/{link_id}} (CONTRACT.md &sect;38, row 1),
     * with the JSON body {@code {"current_password": ...}} on the {@code DELETE}.
     *
     * <p>A {@code 409} ({@link io.axiam.sdk.errors.AuthzError}) means removing it would leave no way to sign in.
     * The server mails the account holder. Console sign-in only (rule 9); no retry (rule 12).
     *
     * @param linkId          the link to remove (from {@link #listMyProviderLinks})
     * @param currentPassword the caller's current password
     */
    public void unlinkProvider(UUID linkId, Sensitive currentPassword) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("current_password", currentPassword.expose());
        linkCall("unlinkProvider", "DELETE", FEDERATION_LINKS_PATH + "/" + linkId, body);
    }

    /** {@code CompletableFuture} async twin of {@link #unlinkProvider}.
     *
     * @param linkId          the link to remove
     * @param currentPassword the caller's current password
     * @return a future completing when the link is removed
     */
    public CompletableFuture<Void> unlinkProviderAsync(UUID linkId, Sensitive currentPassword) {
        return CompletableFuture.runAsync(() -> unlinkProvider(linkId, currentPassword));
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/native} (CONTRACT.md &sect;38, row 3): link
     * the identity of a provider ID token the app's own provider SDK produced.
     *
     * <p>{@code nonce} is the <strong>raw</strong> nonce, as for
     * {@link #loginWithProviderIdToken}: generate it with {@link #nativeNonce()}, give the
     * provider SDK {@link ProviderNonce#hashed()}, and pass {@link ProviderNonce#raw()} here.
     * {@code provider} is the provider configuration UUID or its slug. A refused token is one
     * generic {@code 400} ({@link io.axiam.sdk.errors.NetworkError}). Console sign-in only (rule 9). No retry.
     *
     * @param provider        the provider configuration UUID or {@code provider_slug}
     * @param idToken         the provider's ID token
     * @param nonce           the raw nonce
     * @param currentPassword the caller's current password
     * @return the link and whether it already existed
     */
    public ProviderLinkResult linkProviderIdToken(String provider, Sensitive idToken,
                                                  Sensitive nonce, Sensitive currentPassword) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("provider", provider);
        body.put("id_token", idToken.expose());
        body.put("nonce", nonce.expose());
        body.put("current_password", currentPassword.expose());
        return linkResultOf(linkCall("linkProviderIdToken", "POST",
                FEDERATION_LINKS_PATH + "/native", body));
    }

    /** {@code CompletableFuture} async twin of {@link #linkProviderIdToken}.
     *
     * @param provider        the provider configuration UUID or slug
     * @param idToken         the provider's ID token
     * @param nonce           the raw nonce
     * @param currentPassword the caller's current password
     * @return a future resolving to the link result
     */
    public CompletableFuture<ProviderLinkResult> linkProviderIdTokenAsync(
            String provider, Sensitive idToken, Sensitive nonce, Sensitive currentPassword) {
        return CompletableFuture.supplyAsync(
                () -> linkProviderIdToken(provider, idToken, nonce, currentPassword));
    }

    private static final String LINK_OFFER_PATH = "/api/v1/auth/federation/link-offer";

    private static @Nullable String textOrNull(@Nullable JsonNode wire, String member) {
        JsonNode value = wire == null ? null : wire.get(member);
        return value != null && value.isTextual() ? value.asText() : null;
    }

    private static JsonNode answered(String operation, @Nullable JsonNode wire) {
        if (wire == null) {
            throw new NetworkError(operation + ": the server's answer was empty");
        }
        return wire;
    }

    private static ProviderLinkStart linkStartOf(String operation, @Nullable JsonNode answer) {
        JsonNode wire = answered(operation, answer);
        return new ProviderLinkStart(wire.path("authorize_url").asText(),
                wire.path("state").asText(), wire.path("expires_in_secs").asLong());
    }

    private static void prove(ObjectNode body, LinkProof proof) {
        body.put(proof.member(), proof.value().expose());
    }

    private static void callbackReturn(ObjectNode body, @Nullable UUID callbackConfigId,
                                       @Nullable String iss) {
        if (callbackConfigId != null) {
            body.put("callback_config_id", callbackConfigId.toString());
        }
        if (iss != null) {
            body.put("iss", iss);
        }
    }

    private static void confirm(ObjectNode body, @Nullable LinkProof proof,
                                @Nullable SecondFactorProof factor) {
        if (proof != null) {
            prove(body, proof);
        }
        if (factor != null) {
            factor.writeTo(body);
        }
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/step-up/start} (contract 1.75): a new sign-in
     * at a provider that is already linked, to confirm a change without a password.
     *
     * <p>Send the browser to {@code authorizeUrl} and finish with
     * {@link #completeProviderLinkStepUp} <strong>on this same client</strong>: the start sets the
     * browser-binding cookie. Sent once. A {@code 403} with {@code step_up_unavailable} says why in
     * {@code reasonCode()}.
     *
     * @param linkId      the link whose provider to sign in at
     * @param redirectUri the callback, verbatim
     * @return the URL to send the browser to, the state, and its lifetime
     */
    public ProviderLinkStart startProviderLinkStepUp(UUID linkId, String redirectUri) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("link_id", linkId.toString());
        body.put("redirect_uri", redirectUri);
        return linkStartOf("startProviderLinkStepUp", linkCall("startProviderLinkStepUp", "POST",
                FEDERATION_LINKS_PATH + "/step-up/start", body));
    }

    /** {@code CompletableFuture} async twin of {@link #startProviderLinkStepUp}.
     *
     * @param linkId as for {@link #startProviderLinkStepUp}
     * @param redirectUri as for {@link #startProviderLinkStepUp}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkStart> startProviderLinkStepUpAsync(UUID linkId, String redirectUri) {
        return CompletableFuture.supplyAsync(() -> startProviderLinkStepUp(linkId, redirectUri));
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/step-up/complete} (contract 1.75). Returns the
     * token to pass, as {@link LinkProof#stepUpToken}, to one change. Sent once.
     *
     * @param state the state from {@link #startProviderLinkStepUp}
     * @param code  the provider's authorization code
     * @return the step-up token and its lifetime
     */
    public ProviderLinkStepUp completeProviderLinkStepUp(String state, Sensitive code) {
        return completeProviderLinkStepUp(state, code, null, null);
    }

    /**
     * {@link #completeProviderLinkStepUp(String, Sensitive)} for an application with its own callback page: what the
     * browser came back with, passed through unchanged (&sect;12.1 rule 12e, contract 1.77).
     *
     * @param state            the {@code state} of the return
     * @param code             the {@code code} of the return
     * @param callbackConfigId the provider whose callback address the browser came back to, or
     *                         {@code null}
     * @param iss              the {@code iss} parameter of the return (RFC 9207), or {@code null}
     * @return as there
     */
    public ProviderLinkStepUp completeProviderLinkStepUp(String state, Sensitive code, @Nullable UUID callbackConfigId,
            @Nullable String iss) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("state", state);
        body.put("code", code.expose());
        callbackReturn(body, callbackConfigId, iss);
        JsonNode wire = answered("completeProviderLinkStepUp", linkCall("completeProviderLinkStepUp",
                "POST", FEDERATION_LINKS_PATH + "/step-up/complete", body));
        return new ProviderLinkStepUp(Sensitive.of(wire.path("step_up_token").asText()),
                wire.path("expires_in_secs").asLong());
    }

    /** {@code CompletableFuture} async twin of {@link #completeProviderLinkStepUp}.
     *
     * @param state as for {@link #completeProviderLinkStepUp}
     * @param code as for {@link #completeProviderLinkStepUp}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkStepUp> completeProviderLinkStepUpAsync(String state, Sensitive code) {
        return CompletableFuture.supplyAsync(() -> completeProviderLinkStepUp(state, code));
    }

    /**
     * {@link #startProviderLink} with a {@link LinkProof} in place of the password (contract 1.75).
     * Sent once.
     *
     * @param federationConfigId the provider to link
     * @param redirectUri        the callback, verbatim
     * @param proof              the password or the step-up token
     * @param invitationToken    an administrator's invitation token, or {@code null}
     * @return the URL to send the browser to, the state, and its lifetime
     */
    public ProviderLinkStart startProviderLinkWithProof(UUID federationConfigId, String redirectUri,
                                                        LinkProof proof,
                                                        @Nullable Sensitive invitationToken) {
        return startProviderLinkWithProof(federationConfigId, redirectUri, proof, invitationToken, (SecondFactorProof) null);
    }

    /**
     * {@link #startProviderLinkWithProof(UUID, String, LinkProof, Sensitive)} with the second factor the account has (&sect;38.1 rule 20, contract 1.77).
     *
     * @param federationConfigId as there
     * @param redirectUri as there
     * @param proof as there
     * @param invitationToken as there
     * @param factor the second factor, or {@code null}
     * @return as there
     */
    public ProviderLinkStart startProviderLinkWithProof(UUID federationConfigId, String redirectUri, LinkProof proof, @Nullable Sensitive invitationToken,
            @Nullable SecondFactorProof factor) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("federation_config_id", federationConfigId.toString());
        body.put("redirect_uri", redirectUri);
        prove(body, proof);
        if (factor != null) {
            factor.writeTo(body);
        }
        if (invitationToken != null) {
            body.put("invitation_token", invitationToken.expose());
        }
        return linkStartOf("startProviderLinkWithProof", linkCall("startProviderLinkWithProof",
                "POST", FEDERATION_LINKS_PATH + "/start", body));
    }

    /** {@code CompletableFuture} async twin of the form with a second factor.
     *
     * @param federationConfigId as there
     * @param redirectUri as there
     * @param proof as there
     * @param invitationToken as there
     * @param factor the second factor, or {@code null}
     * @return a future of the result
     */
    public CompletableFuture<ProviderLinkStart> startProviderLinkWithProofAsync(UUID federationConfigId, String redirectUri, LinkProof proof, @Nullable Sensitive invitationToken,
            @Nullable SecondFactorProof factor) {
        return CompletableFuture.supplyAsync(() -> startProviderLinkWithProof(federationConfigId, redirectUri, proof, invitationToken, factor));
    }

    /** {@code CompletableFuture} async twin of {@link #startProviderLinkWithProof}.
     *
     * @param federationConfigId as for {@link #startProviderLinkWithProof}
     * @param redirectUri as for {@link #startProviderLinkWithProof}
     * @param proof as for {@link #startProviderLinkWithProof}
     * @param invitationToken as for {@link #startProviderLinkWithProof}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkStart> startProviderLinkWithProofAsync(UUID federationConfigId, String redirectUri, LinkProof proof, @Nullable Sensitive invitationToken) {
        return CompletableFuture.supplyAsync(() -> startProviderLinkWithProof(federationConfigId, redirectUri, proof, invitationToken));
    }

    /**
     * {@link #unlinkProvider} with a {@link LinkProof} in place of the password (contract 1.75).
     * Sent once.
     *
     * @param linkId the link to remove
     * @param proof  the password or the step-up token
     */
    public void unlinkProviderWithProof(UUID linkId, LinkProof proof) {
        unlinkProviderWithProof(linkId, proof, (SecondFactorProof) null);
    }

    /**
     * {@link #unlinkProviderWithProof(UUID, LinkProof)} with the second factor the account has (&sect;38.1 rule 20, contract 1.77).
     *
     * @param linkId as there
     * @param proof as there
     * @param factor the second factor, or {@code null}
     */
    public void unlinkProviderWithProof(UUID linkId, LinkProof proof,
            @Nullable SecondFactorProof factor) {
        ObjectNode body = MAPPER.createObjectNode();
        prove(body, proof);
        if (factor != null) {
            factor.writeTo(body);
        }
        linkCall("unlinkProviderWithProof", "DELETE", FEDERATION_LINKS_PATH + "/" + linkId, body);
    }

    /** {@code CompletableFuture} async twin of the form with a second factor.
     *
     * @param linkId as there
     * @param proof as there
     * @param factor the second factor, or {@code null}
     * @return a future of the result
     */
    public CompletableFuture<Void> unlinkProviderWithProofAsync(UUID linkId, LinkProof proof,
            @Nullable SecondFactorProof factor) {
        return CompletableFuture.runAsync(() -> unlinkProviderWithProof(linkId, proof, factor));
    }

    /** {@code CompletableFuture} async twin of {@link #unlinkProviderWithProof}.
     *
     * @param linkId as for {@link #unlinkProviderWithProof}
     * @param proof as for {@link #unlinkProviderWithProof}
     * @return a future completing when the call succeeds
     */
    public CompletableFuture<Void> unlinkProviderWithProofAsync(UUID linkId, LinkProof proof) {
        return CompletableFuture.runAsync(() -> unlinkProviderWithProof(linkId, proof));
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/native/start} (contract 1.75): begin a native
     * link. Give {@code nonceSha256} to the provider's SDK, then call
     * {@link #linkProviderIdTokenWithProof} with the {@code nonce} and {@code state}. Sent once.
     *
     * @param provider the provider configuration UUID or slug
     * @return the state, the nonce pair and the lifetime
     */
    public ProviderNativeLinkStart startNativeProviderLink(String provider) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("provider", provider);
        JsonNode wire = answered("startNativeProviderLink", linkCall("startNativeProviderLink",
                "POST", FEDERATION_LINKS_PATH + "/native/start", body));
        return new ProviderNativeLinkStart(wire.path("state").asText(),
                Sensitive.of(wire.path("nonce").asText()), wire.path("nonce_sha256").asText(),
                wire.path("expires_in_secs").asLong());
    }

    /** {@code CompletableFuture} async twin of {@link #startNativeProviderLink}.
     *
     * @param provider as for {@link #startNativeProviderLink}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderNativeLinkStart> startNativeProviderLinkAsync(String provider) {
        return CompletableFuture.supplyAsync(() -> startNativeProviderLink(provider));
    }

    /**
     * {@link #linkProviderIdToken} with a {@link LinkProof} and, after
     * {@link #startNativeProviderLink}, its {@code state} (contract 1.75). Sent once.
     *
     * @param provider the provider configuration UUID or slug
     * @param idToken  the provider's ID token
     * @param nonce    the raw nonce
     * @param proof    the password or the step-up token
     * @param state    the state of {@link #startNativeProviderLink}, or {@code null} to send none
     * @return the link and whether it already existed
     */
    public ProviderLinkResult linkProviderIdTokenWithProof(String provider, Sensitive idToken,
                                                           Sensitive nonce, LinkProof proof,
                                                           @Nullable String state) {
        return linkProviderIdTokenWithProof(provider, idToken, nonce, proof, state, (SecondFactorProof) null);
    }

    /**
     * {@link #linkProviderIdTokenWithProof(String, Sensitive, Sensitive, LinkProof, String)} with the second factor the account has (&sect;38.1 rule 20, contract 1.77).
     *
     * @param provider as there
     * @param idToken as there
     * @param nonce as there
     * @param proof as there
     * @param state as there
     * @param factor the second factor, or {@code null}
     * @return as there
     */
    public ProviderLinkResult linkProviderIdTokenWithProof(String provider, Sensitive idToken, Sensitive nonce, LinkProof proof, @Nullable String state,
            @Nullable SecondFactorProof factor) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("provider", provider);
        body.put("id_token", idToken.expose());
        body.put("nonce", nonce.expose());
        if (state != null) {
            body.put("state", state);
        }
        prove(body, proof);
        if (factor != null) {
            factor.writeTo(body);
        }
        return linkResultOf(linkCall("linkProviderIdTokenWithProof", "POST",
                FEDERATION_LINKS_PATH + "/native", body));
    }

    /** {@code CompletableFuture} async twin of the form with a second factor.
     *
     * @param provider as there
     * @param idToken as there
     * @param nonce as there
     * @param proof as there
     * @param state as there
     * @param factor the second factor, or {@code null}
     * @return a future of the result
     */
    public CompletableFuture<ProviderLinkResult> linkProviderIdTokenWithProofAsync(String provider, Sensitive idToken, Sensitive nonce, LinkProof proof, @Nullable String state,
            @Nullable SecondFactorProof factor) {
        return CompletableFuture.supplyAsync(() -> linkProviderIdTokenWithProof(provider, idToken, nonce, proof, state, factor));
    }

    /** {@code CompletableFuture} async twin of {@link #linkProviderIdTokenWithProof}.
     *
     * @param provider as for {@link #linkProviderIdTokenWithProof}
     * @param idToken as for {@link #linkProviderIdTokenWithProof}
     * @param nonce as for {@link #linkProviderIdTokenWithProof}
     * @param proof as for {@link #linkProviderIdTokenWithProof}
     * @param state as for {@link #linkProviderIdTokenWithProof}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkResult> linkProviderIdTokenWithProofAsync(String provider, Sensitive idToken, Sensitive nonce, LinkProof proof, @Nullable String state) {
        return CompletableFuture.supplyAsync(() -> linkProviderIdTokenWithProof(provider, idToken, nonce, proof, state));
    }

    /**
     * {@code POST /api/v1/auth/federation/link-offer} (contract 1.75, &sect;38.3): who the offer of
     * a refused sign-in would link. No session is needed, but the offer works only on the client
     * (cookie jar) of that sign-in.
     *
     * @param offer {@code AuthzError.linkOffer()}
     * @return who would be linked; an offer that is gone is an {@code AuthError} whose
     *         {@code reasonCode()} is {@code link_offer_invalid}
     */
    public ProviderLinkOffer getProviderLinkOffer(Sensitive offer) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("offer", offer.expose());
        JsonNode wire = answered("getProviderLinkOffer",
                linkCall("getProviderLinkOffer", "POST", LINK_OFFER_PATH, body));
        String configId = textOrNull(wire, "federation_config_id");
        UUID config;
        try {
            config = configId == null ? null : UUID.fromString(configId);
        } catch (IllegalArgumentException e) {
            throw new NetworkError("getProviderLinkOffer: the server's answer could not be read", e);
        }
        return new ProviderLinkOffer(wire.path("provider_name").asText(),
                wire.path("provider_kind").asText(),
                config,
                wire.path("external_account").asText(), textOrNull(wire, "external_name"),
                wire.path("email").asText(), wire.path("org_slug").asText(),
                textOrNull(wire, "tenant_slug"), wire.path("expires_in_secs").asLong());
    }

    /** {@code CompletableFuture} async twin of {@link #getProviderLinkOffer}.
     *
     * @param offer as for {@link #getProviderLinkOffer}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkOffer> getProviderLinkOfferAsync(Sensitive offer) {
        return CompletableFuture.supplyAsync(() -> getProviderLinkOffer(offer));
    }

    /**
     * {@code POST /api/v1/auth/federation/link-offer/decline} (contract 1.75): drop the offer.
     * Succeeds too when it is already gone. No session is needed.
     *
     * @param offer the offer
     */
    public void declineProviderLinkOffer(Sensitive offer) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("offer", offer.expose());
        linkCall("declineProviderLinkOffer", "POST", LINK_OFFER_PATH + "/decline", body);
    }

    /** {@code CompletableFuture} async twin of {@link #declineProviderLinkOffer}.
     *
     * @param offer as for {@link #declineProviderLinkOffer}
     * @return a future completing when the call succeeds
     */
    public CompletableFuture<Void> declineProviderLinkOfferAsync(Sensitive offer) {
        return CompletableFuture.runAsync(() -> declineProviderLinkOffer(offer));
    }

    /**
     * {@code POST /api/v1/users/me/federation-links/offer/complete} (contract 1.75): link the
     * offered identity to the signed-in account.
     *
     * <p>Call it after an ordinary sign-in (MFA included) on the client of the refused sign-in.
     * Pass a proof when a {@code 403} asks for it ({@code reasonCode()} {@code current_password},
     * or {@code errorCode()} {@code step_up_required}). A {@code 409} with
     * {@code signed_in_to_another_account} leaves the offer usable. Sent once; show the person
     * {@code link().externalAccount()}.
     *
     * @param offer the offer
     * @param proof the password or step-up token, or {@code null} to send none
     * @return the link and whether it already existed
     */
    public ProviderLinkResult acceptProviderLinkOffer(Sensitive offer, @Nullable LinkProof proof) {
        return acceptProviderLinkOffer(offer, proof, (SecondFactorProof) null);
    }

    /**
     * {@link #acceptProviderLinkOffer(Sensitive, LinkProof)} with the second factor the account has (&sect;38.1 rule 20, contract 1.77).
     *
     * @param offer as there
     * @param proof as there
     * @param factor the second factor, or {@code null}
     * @return as there
     */
    public ProviderLinkResult acceptProviderLinkOffer(Sensitive offer, @Nullable LinkProof proof,
            @Nullable SecondFactorProof factor) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("offer", offer.expose());
        if (proof != null) {
            prove(body, proof);
        }
        if (factor != null) {
            factor.writeTo(body);
        }
        return linkResultOf(linkCall("acceptProviderLinkOffer", "POST",
                FEDERATION_LINKS_PATH + "/offer/complete", body));
    }

    /** {@code CompletableFuture} async twin of the form with a second factor.
     *
     * @param offer as there
     * @param proof as there
     * @param factor the second factor, or {@code null}
     * @return a future of the result
     */
    public CompletableFuture<ProviderLinkResult> acceptProviderLinkOfferAsync(Sensitive offer, @Nullable LinkProof proof,
            @Nullable SecondFactorProof factor) {
        return CompletableFuture.supplyAsync(() -> acceptProviderLinkOffer(offer, proof, factor));
    }

    /** {@code CompletableFuture} async twin of {@link #acceptProviderLinkOffer}.
     *
     * @param offer as for {@link #acceptProviderLinkOffer}
     * @param proof as for {@link #acceptProviderLinkOffer}
     * @return a future resolving to the result
     */
    public CompletableFuture<ProviderLinkResult> acceptProviderLinkOfferAsync(Sensitive offer, @Nullable LinkProof proof) {
        return CompletableFuture.supplyAsync(() -> acceptProviderLinkOffer(offer, proof));
    }

    /**
     * {@code POST /api/v1/auth/mfa/setup/enroll} (CONTRACT.md &sect;25.1) —
     * start the enrolment a {@link #login} demanded.
     *
     * <p>Reached when {@code login()} returns {@code mfaSetupRequired}: the
     * tenant requires MFA and this account has none. There is no session yet —
     * the setup token <em>is</em> the credential.
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @return the secret and its {@code otpauth://} URI
     */
    public MfaEnrollment mfaSetupEnroll(Sensitive setupToken) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("setup_token", setupToken.expose());
        // §5.2.2 rule 4: sent "as normal" here too, matching the reference —
        // the setup token is the credential, not a session, but this shares
        // the same self-service POST helper's policy.
        try (Response http = executeJsonPost(MFA_SETUP_ENROLL_PATH, body, true)) {
            return readMfaEnrollment(http, "mfaSetupEnroll");
        }
    }

    /** {@code CompletableFuture} async twin of {@link #mfaSetupEnroll}.
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @return a future resolving to the enrolment offer
     */
    public CompletableFuture<MfaEnrollment> mfaSetupEnrollAsync(Sensitive setupToken) {
        return CompletableFuture.supplyAsync(() -> mfaSetupEnroll(setupToken));
    }

    /**
     * {@code POST /api/v1/auth/mfa/setup/confirm} (CONTRACT.md &sect;25.1) —
     * finish forced enrolment and, with it, the login that was interrupted.
     *
     * <p>Adopts credentials exactly as {@link #login} does, because it
     * <em>is</em> the completion of a login (&sect;25.2 rule 2).
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @param totpCode   a current code derived from the enrolment secret
     * @return the completed login
     */
    public LoginResult mfaSetupConfirm(Sensitive setupToken, String totpCode) {
        ensureOpen();
        SignIn signIn = session.beginSignIn();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("setup_token", setupToken.expose());
        body.put("totp_code", totpCode);

        // §5.2.2 rule 4: sent "as normal" here too, matching the reference.
        try (Response http = executeSignIn(MFA_SETUP_CONFIRM_PATH, body, true, signIn)) {
            if (http.code() != 200) {
                throw ErrorMapper.fromHttpStatus(http.code(), "mfaSetupConfirm failed", http);
            }
            return authenticatedFrom(http, signIn);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #mfaSetupConfirm}.
     *
     * @param setupToken the token from the {@code mfaSetupRequired} outcome
     * @param totpCode   a current code derived from the enrolment secret
     * @return a future resolving to the completed login
     */
    public CompletableFuture<LoginResult> mfaSetupConfirmAsync(Sensitive setupToken, String totpCode) {
        return CompletableFuture.supplyAsync(() -> mfaSetupConfirm(setupToken, totpCode));
    }

    /**
     * {@code POST /api/v1/auth/verify-email} (CONTRACT.md &sect;25.1).
     *
     * <p>Unauthenticated: a user whose address is unverified may have no
     * session at all. {@code tenantId} is a <strong>body</strong> field here —
     * this is not an {@code /oauth2/*} endpoint, so &sect;12.1 rule 2's
     * query-parameter convention does not reach it.
     *
     * @param token    the token from the verification mail
     * @param tenantId the tenant the account belongs to
     */
    public void verifyEmail(Sensitive token, UUID tenantId) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("token", token.expose());
        body.put("tenant_id", tenantId.toString());
        postExpectingNoContent(VERIFY_EMAIL_PATH, body, "verifyEmail");
    }

    /** {@code CompletableFuture} async twin of {@link #verifyEmail}.
     *
     * @param token    the token from the verification mail
     * @param tenantId the tenant the account belongs to
     * @return a future that completes once the address is verified
     */
    public CompletableFuture<Void> verifyEmailAsync(Sensitive token, UUID tenantId) {
        return CompletableFuture.runAsync(() -> verifyEmail(token, tenantId));
    }

    /**
     * {@code POST /api/v1/auth/resend-verification} (CONTRACT.md &sect;25.1) —
     * the <strong>unauthenticated</strong> resend, for a caller with no session.
     *
     * <p><strong>Returns normally whatever the outcome.</strong> The address may
     * not exist, may already be verified, or may be over the daily limit, and
     * this answers identically in all of them, because it takes an address from
     * an anonymous caller and anything else is an oracle for which addresses
     * have accounts (&sect;25.7).
     *
     * <p>A caller that <em>is</em> signed in wants
     * {@link #resendOwnVerification()}, which says which of those happened. Do
     * not reach for this one because it is the name you already knew.
     *
     * @param email    the address to resend to
     * @param tenantId the tenant the account belongs to
     */
    public void resendVerification(String email, UUID tenantId) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("email", email);
        body.put("tenant_id", tenantId.toString());
        postExpectingNoContent(RESEND_VERIFICATION_PATH, body, "resendVerification");
    }

    /** {@code CompletableFuture} async twin of {@link #resendVerification}.
     *
     * @param email    the address to resend to
     * @param tenantId the tenant the account belongs to
     * @return a future that completes once the mail is enqueued
     */
    public CompletableFuture<Void> resendVerificationAsync(String email, UUID tenantId) {
        return CompletableFuture.runAsync(() -> resendVerification(email, tenantId));
    }

    /**
     * {@code POST /api/v1/users/me/resend-verification} (CONTRACT.md
     * &sect;25.1, &sect;25.7) — resends the <strong>signed-in caller's own</strong>
     * verification mail, and says what happened.
     *
     * <p>Takes no address. The server reads it off the caller's own record, and
     * this signature deliberately offers no way to name a different one: a
     * parameter here would let an authenticated session mail an arbitrary
     * address.
     *
     * <p>Unlike {@link #resendVerification} this reports the outcome, because
     * the caller is signed in to the account it is asking about and none of the
     * outcomes tells it anything it did not already know:
     *
     * <ul>
     *   <li>returns — a token was minted and the mail <strong>enqueued</strong>.
     *       Delivery is asynchronous and can still fail at the provider; a queue
     *       that accepts everything in front of one that rejects it looks
     *       exactly like this succeeding.</li>
     *   <li>{@link io.axiam.sdk.errors.AuthzError} (from {@code 409}) — already
     *       verified, or the account is in a state that must not be sent a live
     *       token.</li>
     *   <li>{@link io.axiam.sdk.errors.NetworkError} (from {@code 429}) — the daily resend limit.</li>
     * </ul>
     *
     * <p>&sect;25.7 rule 2 forbids falling back to the unauthenticated endpoint
     * on either of those, and this SDK does not: the fallback would turn both
     * failures back into a normal return and restore the bug this operation
     * exists to fix, with an extra round-trip.
     */
    public void resendOwnVerification() {
        ensureOpen();
        postExpectingNoContent(
                RESEND_OWN_VERIFICATION_PATH, MAPPER.createObjectNode(), "resendOwnVerification");
    }

    /** {@code CompletableFuture} async twin of {@link #resendOwnVerification}.
     *
     * @return a future that completes once the mail is enqueued
     */
    public CompletableFuture<Void> resendOwnVerificationAsync() {
        return CompletableFuture.runAsync(this::resendOwnVerification);
    }

    /**
     * {@code POST /api/v1/auth/reset} (CONTRACT.md &sect;25.1) — ask for a
     * reset mail.
     *
     * <p><strong>Returns normally whether or not the address exists</strong>,
     * and this SDK exposes no way to tell the two apart. That is not an
     * omission to improve on: a client that surfaced a "no such user" state —
     * even one inferred from timing — would turn the endpoint into the account
     * enumeration oracle its uniform response exists to prevent (&sect;25.4).
     *
     * @param request the address, and optionally an explicit workspace
     */
    public void requestPasswordReset(PasswordResetRequest request) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("email", request.email());

        String orgSlug = request.orgSlug() != null ? request.orgSlug() : session.configuredOrgSlug();
        if (orgSlug != null) {
            body.put("org_slug", orgSlug);
        }
        if (request.tenantId() != null) {
            body.put("tenant_id", request.tenantId().toString());
        } else if (request.tenantSlug() != null) {
            body.put("tenant_slug", request.tenantSlug());
        } else {
            putConfiguredTenant(body);
        }
        postExpectingNoContent(RESET_PATH, body, "requestPasswordReset");
    }

    /** {@code CompletableFuture} async twin of {@link #requestPasswordReset}.
     *
     * @param request the address, and optionally an explicit workspace
     * @return a future that completes once the request is accepted
     */
    public CompletableFuture<Void> requestPasswordResetAsync(PasswordResetRequest request) {
        return CompletableFuture.runAsync(() -> requestPasswordReset(request));
    }

    /**
     * {@code GET /api/v1/auth/reset/context} (CONTRACT.md &sect;25.1) — the
     * OPAQUE policy for the account a reset token belongs to.
     *
     * <p>Call this before {@link #confirmPasswordReset} on any tenant that
     * might have &sect;23 enabled: the client has to build a registration
     * record, and building one needs parameters it cannot know before it has a
     * token to ask with. Sending a plaintext password to a tenant in
     * {@code opaque_mode: required} is refused, and refused late (&sect;25.4
     * rule 1).
     *
     * <p>A {@code 404} means unknown, expired <strong>or</strong>
     * already-consumed, deliberately without distinguishing them; this SDK does
     * not distinguish them either (&sect;25.4 rule 3).
     *
     * @param token the token from the reset mail
     * @return the tenant's OPAQUE policy, if it has one
     */
    public PasswordResetContext passwordResetContext(Sensitive token) {
        ensureOpen();
        HttpUrl url = Objects.requireNonNull(HttpUrl.parse(baseUrl + RESET_CONTEXT_PATH))
                .newBuilder()
                .addQueryParameter("token", token.expose())
                .build();
        Request request = new Request.Builder().url(url).get().build();

        try (Response http = httpClient.newCall(request).execute()) {
            if (http.code() != 200) {
                throw ErrorMapper.fromHttpStatus(http.code(), "passwordResetContext failed", http);
            }
            JsonNode wire = readJson(http);
            JsonNode opaque = wire.get("opaque");
            return new PasswordResetContext(opaque == null || opaque.isNull() ? null : opaque);
        } catch (IOException e) {
            throw new NetworkError("passwordResetContext request failed: " + e.getMessage(), e);
        }
    }

    /** {@code CompletableFuture} async twin of {@link #passwordResetContext}.
     *
     * @param token the token from the reset mail
     * @return a future resolving to the OPAQUE policy
     */
    public CompletableFuture<PasswordResetContext> passwordResetContextAsync(Sensitive token) {
        return CompletableFuture.supplyAsync(() -> passwordResetContext(token));
    }

    /**
     * {@code POST /api/v1/auth/reset/confirm} (CONTRACT.md &sect;25.1) — set
     * the new password.
     *
     * @param confirmation the token, the new password, the tenant, and any
     *                     &sect;23 registration record
     */
    public void confirmPasswordReset(PasswordResetConfirmation confirmation) {
        ensureOpen();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("token", confirmation.token().expose());
        body.put("new_password", confirmation.newPassword().expose());
        body.put("tenant_id", confirmation.tenantId().toString());
        if (confirmation.opaque() != null) {
            body.set("opaque", confirmation.opaque());
        }
        postExpectingNoContent(RESET_CONFIRM_PATH, body, "confirmPasswordReset");
    }

    /** {@code CompletableFuture} async twin of {@link #confirmPasswordReset}.
     *
     * @param confirmation the token, the new password, the tenant, and any record
     * @return a future that completes once the password is changed
     */
    public CompletableFuture<Void> confirmPasswordResetAsync(PasswordResetConfirmation confirmation) {
        return CompletableFuture.runAsync(() -> confirmPasswordReset(confirmation));
    }

    private MfaEnrollment readMfaEnrollment(Response http, String operation) {
        if (http.code() != 200) {
            throw ErrorMapper.fromHttpStatus(http.code(), operation + " failed", http);
        }
        JsonNode wire = readJson(http);
        return new MfaEnrollment(
                Sensitive.of(wire.path("secret_base32").asText()),
                Sensitive.of(wire.path("totp_uri").asText()));
    }

    /**
     * §5.2.2 rule 4 (contract 1.51): sent "as normal" on every self-service call this
     * shares — {@code verifyEmail}, {@code resendVerification}, {@code
     * resendOwnVerification}, {@code requestPasswordReset}, {@code confirmPasswordReset} —
     * the server decides which tenant a call about the caller's own id belongs to, and an
     * SDK MUST NOT clear or rewrite the header to work around it.
     */
    private void postExpectingNoContent(String path, ObjectNode body, String operation) {
        try (Response http = executeJsonPost(path, body, true)) {
            int code = http.code();
            if (code != 200 && code != 202 && code != 204) {
                throw ErrorMapper.fromHttpStatus(code, operation + " failed", http);
            }
            consumeBody(http);
        }
    }

    // ------------------------------------------------------------------
    // TLS setup (§6, D-27) — system trust store + optional customCa, never a
    // bypass. Composite trust manager: server certs are accepted if EITHER
    // the system trust store OR the custom CA validates the chain.
    // ------------------------------------------------------------------

    private static X509TrustManager buildTrustManager(byte @Nullable [] customCaPem) {
        try {
            TrustManagerFactory systemTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            systemTmf.init((KeyStore) null);
            X509TrustManager systemTm = firstX509(systemTmf.getTrustManagers());

            if (customCaPem == null || customCaPem.length == 0) {
                return systemTm;
            }

            // Every certificate of the bundle, via the one parser REST and JWKS share.
            KeyStore customStore = io.axiam.sdk.internal.TlsSupport.customCaStore(customCaPem);

            TrustManagerFactory customTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            customTmf.init(customStore);
            X509TrustManager customTm = firstX509(customTmf.getTrustManagers());

            return new CompositeX509TrustManager(systemTm, customTm);
        } catch (GeneralSecurityException e) {
            // §6: a non-PEM/invalid custom CA MUST return a clear error at
            // construction time.
            throw new NetworkError("invalid custom CA PEM: " + e.getMessage(), e);
        }
    }

    private static X509TrustManager firstX509(TrustManager[] tms) {
        for (TrustManager tm : tms) {
            if (tm instanceof X509TrustManager x509) {
                return x509;
            }
        }
        throw new IllegalStateException("no X509TrustManager found in the default TrustManagerFactory");
    }

    private static SSLContext buildStrictSslContext(X509TrustManager trustManager,
                                                    KeyManager @Nullable [] keyManagers) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            // keyManagers is the client-identity (mTLS) chain when configured, else
            // null (no client cert). The trust manager (server verification) is the
            // SAME composite system-trust-store + optional customCa either way — a
            // client certificate NEVER relaxes server verification (CONTRACT.md §6.1).
            ctx.init(keyManagers, new TrustManager[]{trustManager}, new SecureRandom());
            // §6.3: TLS 1.3 only on this context's own sockets; §6.2: X25519MLKEM768 first where
            // the runtime supports it, classical where it does not. Nothing global is touched.
            return io.axiam.sdk.internal.PostQuantumTls.offering(ctx);
        } catch (GeneralSecurityException e) {
            throw new NetworkError("failed to initialize TLS context: " + e.getMessage(), e);
        }
    }

    private static final class CompositeX509TrustManager implements X509TrustManager {
        private final X509TrustManager primary;
        private final X509TrustManager secondary;

        CompositeX509TrustManager(X509TrustManager primary, X509TrustManager secondary) {
            this.primary = primary;
            this.secondary = secondary;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            primary.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            try {
                primary.checkServerTrusted(chain, authType);
            } catch (CertificateException primaryFailure) {
                // Strict: only trust if the secondary (custom CA) validates —
                // never silently bypass on a first-manager failure.
                secondary.checkServerTrusted(chain, authType);
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            X509Certificate[] a = primary.getAcceptedIssuers();
            X509Certificate[] b = secondary.getAcceptedIssuers();
            X509Certificate[] combined = Arrays.copyOf(a, a.length + b.length);
            System.arraycopy(b, 0, combined, a.length, b.length);
            return combined;
        }
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
