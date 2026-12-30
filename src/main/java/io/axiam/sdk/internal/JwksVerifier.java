package io.axiam.sdk.internal;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.oidc.RptPermission;
import io.axiam.sdk.errors.AuthError;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.UUID;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

import javax.net.ssl.SSLContext;

/**
 * Local JWT verification against the organization-wide EdDSA JWKS (D-19,
 * CONTRACT.md &sect;9's local-verify companion). Sources keys from
 * {@code {baseUrl}/oauth2/jwks}, cached for {@link #JWKS_TTL} (300s) and
 * refetched on an unknown {@code kid}. Every network fetch, for an unknown
 * {@code kid}, a TTL refresh or a retry after a failure, is bounded by this class's
 * own per-verifier 60s window ({@link #UNKNOWN_KID_REFETCH_COOLDOWN}); only the
 * fetch is throttled, never the verification of a {@code kid} the last good set
 * holds, which is used even when a refresh has failed (stale-if-error) but only while it is at
 * most {@link #JWKS_TTL} + {@link #JWKS_MAX_STALE} (600 s) old; past that the verifier fails closed.
 *
 * <p><strong>Implementation note (Assumption A5 resolved against the
 * installed nimbus-jose-jwt 10.7 sources):</strong> the "obvious" nimbus
 * pipeline researched for this phase &mdash;
 * {@code DefaultJWTProcessor} + {@code JWSVerificationKeySelector(EdDSA,
 * jwkSource)} &mdash; does NOT work for OKP/Ed25519 keys in this release:
 * {@code JWSVerificationKeySelector.selectJWSKeys} converts every matched
 * {@link JWK} to a raw {@code java.security.Key} via
 * {@code KeyConverter.toJavaKeys}, which for an {@link OctetKeyPair} calls
 * {@code OctetKeyPair.toKeyPair()} &mdash; a method that unconditionally
 * throws {@code JOSEException("Export to java.security.KeyPair not
 * supported")} in nimbus-jose-jwt 10.7. That exception is silently
 * swallowed by {@code KeyConverter.toJavaKeys} ("Key conversion exceptions
 * are silently ignored"), so a correctly-signed EdDSA token is rejected
 * with a misleading {@code BadJOSEException("...no matching key(s)
 * found")} even though the JWKS fetch and key match succeeded. Separately,
 * {@code DefaultJWSVerifierFactory.createJWSVerifier} has no EdDSA/OKP
 * branch at all (only HMAC/RSA/EC) even if a converted key did exist. This
 * class therefore builds the key lookup directly over a
 * {@link com.nimbusds.jose.jwk.JWKSet} it fetches and caches itself (so the
 * fetch window and stale-if-error are exact) and constructs
 * {@link Ed25519Verifier} directly from the matched {@link OctetKeyPair},
 * which nimbus DOES support natively.
 *
 * <p><strong>Algorithm pinning (T-20-06):</strong> the header {@code alg}
 * is checked against an explicit {@code EdDSA} allowlist BEFORE any JWKS
 * lookup is attempted &mdash; the token's own {@code alg} header never
 * selects the verification algorithm (algorithm-confusion defense; the
 * same idiom the Go/Rust/Python sibling SDKs implement by hand, since
 * nimbus's own algorithm-pinning key-selector class cannot drive OKP
 * verification in this release).
 *
 * <p><strong>Two entry points, deliberately named apart (CONTRACT.md
 * &sect;10.1):</strong>
 * <ul>
 *   <li>{@link #verifyAccessToken(String, String)} is <strong>the</strong>
 *       guard entry point. It applies the complete &sect;10.1 minimum
 *       local-verification set &mdash; signature with {@code alg} pinned to
 *       EdDSA before key lookup, a <strong>required</strong> {@code exp},
 *       {@code nbf} when present, a <strong>required</strong>
 *       {@code tenant_id} asserted against the caller's configured tenant,
 *       and {@code iss}/{@code aud} whenever this verifier was configured
 *       with an expected value &mdash; all under a bounded, named clock
 *       skew.</li>
 *   <li>{@link #verifySignatureOnlyUnchecked(String)} is the raw
 *       signature-only primitive &sect;10.1 permits for integrators writing
 *       their own policy. Its name states the omission at the call site; the
 *       SDK's own guards never route through it.</li>
 * </ul>
 *
 * <p><strong>nimbus caveat this class exists to close (the {@code SEC-080}
 * defect):</strong> nimbus-jose-jwt's {@link JWTClaimsSet} accessors are
 * pure getters &mdash; {@link JWTClaimsSet#getExpirationTime()} returns
 * {@code null} for a token carrying no {@code exp} at all, and nothing in
 * the library treats that as an error. A caller that writes the natural
 * {@code if (exp != null && exp.before(now))} therefore accepts a permanent
 * credential. {@link #verifyAccessToken(String, String)} requires the claim
 * instead of merely checking it when present. (nimbus does reject a
 * <em>wrong-typed</em> {@code exp} &mdash; a string, a boolean &mdash; at
 * {@code getJWTClaimsSet()} parse time, which surfaces here as
 * "malformed claims".)
 *
 * <p><strong>Cross-tenant carry-forward (T-20-07, MUST-carry-forward
 * control, &sect;10.1 rule 4):</strong> the JWKS endpoint is
 * organization-wide, not tenant-scoped &mdash; signature validity alone does
 * NOT imply tenant authorization. {@link #verifyAccessToken(String, String)}
 * enforces this itself; a caller using the raw
 * {@link #verifySignatureOnlyUnchecked(String)} primitive MUST call
 * {@link #assertTenant(JWTClaimsSet, String)} (and every other &sect;10.1
 * rule) for itself.
 */
public final class JwksVerifier implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(JwksVerifier.class);

    /**
     * CONTRACT.md &sect;10.1 rule 7 &mdash; the RECOMMENDED clock-skew
     * leeway, in seconds, applied to BOTH {@code exp} and {@code nbf}. A
     * named constant, never an inline literal.
     */
    public static final long DEFAULT_CLOCK_SKEW_SECONDS = 60L;

    /**
     * CONTRACT.md &sect;10.1 rule 7 &mdash; the hard upper bound, in
     * seconds, on an operator-supplied clock skew. The leeway MUST NOT be
     * configurable to an unbounded value, so anything above this (or below
     * zero) is rejected when the policy is constructed rather than silently
     * widening the acceptance window.
     *
     * <p>Lowered 300 &rarr; 60 (&sect;13.4 observation 5). The old ceiling
     * satisfied rule 7 &mdash; it was named and bounded &mdash; but it was
     * 5&times; the RECOMMENDED leeway and 5&times; what every sibling SDK fixes
     * its value at, so an operator could widen the acceptance window on an
     * expired token to five minutes and still be "conformant". The ceiling now
     * equals the recommendation.
     */
    public static final long MAX_CLOCK_SKEW_SECONDS = 60L;

    /**
     * The audience a &sect;10 guard fronting a user-facing resource server
     * SHOULD expect (CONTRACT.md &sect;10.1 rule 6). Exposed for callers to
     * pass into {@link LocalVerificationPolicy}; never applied implicitly,
     * since rule 6 is conditional on the SDK being <em>configured</em> with
     * an expected value.
     */
    public static final String RECOMMENDED_RESOURCE_SERVER_AUDIENCE = "axiam:user";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final com.fasterxml.jackson.databind.ObjectMapper KEYS_MAPPER =
            new com.fasterxml.jackson.databind.ObjectMapper();

    private final URL jwksUrl;

    /** A JWKS and the monotonic time it was loaded, published together so a reader never pairs them wrongly. */
    private record Loaded(com.nimbusds.jose.jwk.JWKSet set, long atNanos) {
    }

    /** The last JWKS fetched successfully, or {@code null} if none has been (never loaded). */
    private volatile @Nullable Loaded loaded;

    /**
     * How long {@link #loaded} is served without a refresh attempt. Past it, a refresh is attempted
     * (throttled by {@link #UNKNOWN_KID_REFETCH_COOLDOWN}); if that fails the last good set is kept
     * and still used (stale-if-error), so a transient JWKS failure never refuses every token.
     */
    static final Duration JWKS_TTL = Duration.ofSeconds(300);

    /**
     * How far past {@link #JWKS_TTL} a set that could not be refreshed is still trusted (R2-1). Beyond
     * {@code JWKS_TTL + JWKS_MAX_STALE} the verifier fails closed, so a key removed upstream (a
     * rotated-out compromised key) stops verifying within 600 s even while the endpoint is unreachable.
     */
    static final Duration JWKS_MAX_STALE = Duration.ofSeconds(300);

    private final LocalVerificationPolicy policy;

    /**
     * The optional CONTRACT.md &sect;10.4 revocation feed (contract 1.44).
     *
     * <p>{@code null} &mdash; the default &mdash; means this verifier behaves
     * exactly as it did before 1.44: a revoked session's access token verifies
     * locally until it expires, which is the &sect;10.2 posture the feed
     * narrows rather than replaces.
     */
    private final @Nullable RevocationFeed revocationFeed;

    /**
     * Serializes the forced-refetch path so a concurrent burst of
     * unknown-{@code kid} verifications collapses to at most one fetch
     * per window (D-08/D-09). The lock wraps
     * only the fetch/refetch decision below; the EdDSA signature
     * verification in {@link #verifySignatureOnlyUnchecked(String)} is unaffected.
     */
    private final Object stateLock = new Object();

    /** The fetch now in flight, or {@code null}; guarded by {@link #stateLock}. */
    private java.util.concurrent.@Nullable CompletableFuture<Void> inFlight;

    /**
     * CONTRACT.md &sect;12.4 rule 2: the per-verifier window within which an unknown {@code kid}
     * causes no further JWKS fetch. A named constant.
     */
    static final Duration UNKNOWN_KID_REFETCH_COOLDOWN = Duration.ofSeconds(60);

    /** Monotonic clock for the cooldown; replaceable by tests in this package. */
    private volatile java.util.function.LongSupplier clock = System::nanoTime;

    /** Monotonic time of the last JWKS fetch this verifier started; guarded by {@link #stateLock}. */
    private volatile long lastFetchNanos;

    /** Test seam: replaces the monotonic clock behind the unknown-kid cooldown. */
    void setClockForTesting(java.util.function.LongSupplier nanoClock) {
        this.clock = nanoClock;
    }

    /**
     * Creates a verifier sourcing its JWKS from {@code {baseUrl}/oauth2/jwks}.
     *
     * @param baseUrl the AXIAM server base URL (trailing slash tolerated);
     *                the JWKS URL is derived as {@code {baseUrl}/oauth2/jwks}
     */
    public JwksVerifier(String baseUrl) {
        this(deriveJwksUrl(baseUrl), LocalVerificationPolicy.defaults(), null, null);
    }

    /**
     * Creates a verifier sourcing its JWKS from {@code {baseUrl}/oauth2/jwks}
     * and applying {@code policy}'s CONTRACT.md &sect;10.1 rule 5&ndash;7
     * settings (expected issuer, expected audience, clock skew) to every
     * {@link #verifyAccessToken(String, String)} call.
     *
     * @param baseUrl the AXIAM server base URL (trailing slash tolerated);
     *                the JWKS URL is derived as {@code {baseUrl}/oauth2/jwks}
     * @param policy  the &sect;10.1 rule 5&ndash;7 policy; use
     *                {@link LocalVerificationPolicy#defaults()} for "no
     *                issuer check, no audience check, RECOMMENDED skew"
     */
    public JwksVerifier(String baseUrl, LocalVerificationPolicy policy) {
        this(deriveJwksUrl(baseUrl), policy, null, null);
    }

    /**
     * Creates a verifier that additionally consults {@code revocationFeed}
     * (CONTRACT.md &sect;10.4, contract 1.44) after every &sect;10.1 rule has
     * passed.
     *
     * <p>It is not a control: it can only ever turn an accept into a reject,
     * it is never consulted for a token that names no session, and a feed that
     * cannot be read denies nothing. Use the two-argument constructor for the
     * pre-1.44 behaviour, which is the default everywhere else.
     *
     * @param baseUrl        the AXIAM server base URL (trailing slash tolerated)
     * @param policy         the &sect;10.1 rule 5&ndash;7 policy
     * @param revocationFeed the feed to consult, or {@code null} for none
     */
    public JwksVerifier(String baseUrl, LocalVerificationPolicy policy, @Nullable RevocationFeed revocationFeed) {
        this(deriveJwksUrl(baseUrl), policy, revocationFeed, null);
    }

    /**
     * As {@link #JwksVerifier(String, LocalVerificationPolicy, RevocationFeed)}, fetching the JWKS with the client's
     * TLS inputs (CONTRACT.md &sect;6): {@code customCaPem} is trusted in addition to the system roots, and the
     * &sect;6.1 client identity, when given, is presented, exactly as REST and gRPC do. Certificate and hostname
     * verification stay on; there is no input that relaxes them.
     *
     * @param baseUrl        the AXIAM server base URL (trailing slash tolerated)
     * @param policy         the &sect;10.1 rule 5&ndash;7 policy
     * @param revocationFeed the feed to consult, or {@code null} for none
     * @param customCaPem    PEM CA bundle to trust in addition to the system roots, or {@code null}
     * @param clientCertPem  PEM client certificate chain (all-or-nothing with the key), or {@code null}
     * @param clientKeyPem   PEM PKCS#8 client key, or {@code null}
     */
    public JwksVerifier(String baseUrl, LocalVerificationPolicy policy, @Nullable RevocationFeed revocationFeed,
            byte @Nullable [] customCaPem, byte @Nullable [] clientCertPem, byte @Nullable [] clientKeyPem) {
        this(deriveJwksUrl(baseUrl), policy, revocationFeed, fetchTls(customCaPem, clientCertPem, clientKeyPem));
    }

    /**
     * The CONTRACT.md &sect;10.1 local-verification policy: what this verifier checks of a token's
     * claims beyond the unconditional rules, and how much clock skew it tolerates.
     *
     * <p>The issuer check is optional. The audience is a decision every guard must make
     * (contract 1.75): name the expected audience(s), or set {@code acceptAnyTenantAudience}.
     * With neither, or with both, {@code AxiamAuthenticationFilter} refuses to be constructed and
     * {@link #verifyAccessToken} and {@link #verifySenderConstrained} refuse the call. No audience
     * is ever filled in by default. The ID-token and logout-token paths do not read these settings.
     *
     * @param expectedIssuer          the {@code iss} every locally-verified access token must
     *                                carry, or {@code null} to not check {@code iss}
     * @param expectedAudiences       the audiences this resource server answers to; a token passes
     *                                when its {@code aud} contains at least one. {@code null} and
     *                                blank entries are dropped, so an empty list means unset. A
     *                                user-facing resource server should name
     *                                {@link #RECOMMENDED_RESOURCE_SERVER_AUDIENCE}; one serving
     *                                machines, {@code axiam:m2m}
     * @param clockSkewSeconds        leeway in seconds applied to {@code exp} and {@code nbf},
     *                                bounded to {@code 0 .. }{@link #MAX_CLOCK_SKEW_SECONDS}
     * @param acceptAnyTenantAudience accept any audience of the configured tenant (contract 1.75);
     *                                off by default
     * @param acceptPermissionTokens  admit a permission token (RPT, &sect;10.1 rule 14) whose
     *                                permissions are well formed; off by default. Only for a
     *                                resource server that enforces those permissions
     */
    public record LocalVerificationPolicy(
            @Nullable String expectedIssuer,
            List<String> expectedAudiences,
            long clockSkewSeconds,
            boolean acceptAnyTenantAudience,
            boolean acceptPermissionTokens) {

        /**
         * Validates the &sect;10.1 rule 7 skew bound. An audience list with a null or blank member
         * counts as not configured (&sect;10.1 rule 6): it hides a setting that is missing.
         *
         * @throws IllegalArgumentException if {@code clockSkewSeconds} is negative or above
         *                                  {@link #MAX_CLOCK_SKEW_SECONDS}
         */
        public LocalVerificationPolicy {
            if (clockSkewSeconds < 0 || clockSkewSeconds > MAX_CLOCK_SKEW_SECONDS) {
                throw new IllegalArgumentException("clockSkewSeconds must be between 0 and "
                        + MAX_CLOCK_SKEW_SECONDS + " seconds (CONTRACT.md §10.1 rule 7), got " + clockSkewSeconds);
            }
            expectedAudiences = expectedAudiences == null
                    || expectedAudiences.stream().anyMatch(audience -> audience == null || audience.isBlank())
                    ? List.of() : List.copyOf(expectedAudiences);
        }

        /**
         * A policy with at most one expected audience and both opt-ins off.
         *
         * @param expectedIssuer   as above
         * @param expectedAudience the one expected audience, or {@code null} for none
         * @param clockSkewSeconds as above
         */
        public LocalVerificationPolicy(
                @Nullable String expectedIssuer, @Nullable String expectedAudience, long clockSkewSeconds) {
            this(expectedIssuer, expectedAudience == null ? List.of() : List.of(expectedAudience),
                    clockSkewSeconds, false, false);
        }

        /**
         * No issuer, no audience and no opt-in, with {@link #DEFAULT_CLOCK_SKEW_SECONDS}. A guard
         * or an access-token verification still needs an audience decision.
         *
         * @return the default policy
         */
        public static LocalVerificationPolicy defaults() {
            return new LocalVerificationPolicy(null, (String) null, DEFAULT_CLOCK_SKEW_SECONDS);
        }

        /**
         * The single expected audience.
         *
         * @return it, or {@code null} when none or several are configured
         */
        public @Nullable String expectedAudience() {
            return expectedAudiences.size() == 1 ? expectedAudiences.get(0) : null;
        }

        /**
         * A copy expecting {@code audiences}.
         *
         * @param audiences the audiences this resource server answers to
         * @return the copy
         */
        public LocalVerificationPolicy withExpectedAudiences(String... audiences) {
            return new LocalVerificationPolicy(expectedIssuer, java.util.Arrays.asList(audiences),
                    clockSkewSeconds, acceptAnyTenantAudience, acceptPermissionTokens);
        }

        /**
         * A copy with {@code acceptAnyTenantAudience} set.
         *
         * @return the copy
         */
        public LocalVerificationPolicy withAcceptAnyTenantAudience() {
            return new LocalVerificationPolicy(
                    expectedIssuer, expectedAudiences, clockSkewSeconds, true, acceptPermissionTokens);
        }

        /**
         * A copy with {@code acceptPermissionTokens} set.
         *
         * @return the copy
         */
        public LocalVerificationPolicy withAcceptPermissionTokens() {
            return new LocalVerificationPolicy(
                    expectedIssuer, expectedAudiences, clockSkewSeconds, acceptAnyTenantAudience, true);
        }

        /**
         * Refuses a configuration with no audience decision, or with two (&sect;10.1, contract 1.75).
         *
         * @param operation the guard or function that refuses
         * @throws io.axiam.sdk.errors.ValidationError naming both options
         */
        public void requireAudienceDecision(String operation) {
            if (expectedAudiences.isEmpty() != acceptAnyTenantAudience) {
                throw LocalRefusal.of(operation, "expectedAudience",
                        "set exactly one of expectedAudience (axiam.expected-audience; usually "
                                + "\"axiam:user\" for users or \"axiam:m2m\" for machines) and "
                                + "acceptAnyTenantAudience (axiam.accept-any-tenant-audience), which admits "
                                + "a token issued for any service of the tenant (CONTRACT.md §10.1)");
            }
        }
    }

    /**
     * Creates a verifier sourcing its JWKS from {@code jwksUri} directly —
     * used by the CONTRACT.md &sect;12 OIDC relying-party path, which reads
     * {@code jwks_uri} from the discovery document rather than deriving it
     * from a base URL (&sect;12.3 rule 6: the two may legitimately differ,
     * e.g. behind a proxy). Extends this class rather than forking it, per
     * &sect;12's "no SDK may fork, duplicate, or re-implement" rule.
     *
     * @param jwksUri the JWKS document URI, as advertised by the discovery
     *                document's {@code jwks_uri} field
     * @return a new verifier sourcing keys from {@code jwksUri}
     * @throws AuthError if {@code jwksUri} is not a valid URL
     */
    public static JwksVerifier forJwksUri(String jwksUri) {
        try {
            return new JwksVerifier(URI.create(jwksUri).toURL(), LocalVerificationPolicy.defaults(), null, null);
        } catch (MalformedURLException | IllegalArgumentException e) {
            throw new AuthError("invalid jwks_uri in discovery document: " + jwksUri);
        }
    }

    /**
     * As {@link #forJwksUri(String)}, fetching with the client's TLS inputs. {@code customCaPem} always applies.
     * The &sect;6.1 client identity is presented only when {@code jwksUri} has the same origin (scheme, host,
     * port) as {@code baseUrl}: &sect;12.3 rule 6 lets {@code jwks_uri} name another host, and a certificate
     * issued for AXIAM is not something to hand to it.
     *
     * @param jwksUri       the JWKS document URI, as advertised by the discovery document's {@code jwks_uri} field
     * @param baseUrl       the configured AXIAM server base URL
     * @param customCaPem   PEM CA bundle to trust in addition to the system roots, or {@code null}
     * @param clientCertPem PEM client certificate chain, or {@code null}
     * @param clientKeyPem  PEM PKCS#8 client key, or {@code null}
     * @return a new verifier sourcing keys from {@code jwksUri}
     * @throws AuthError if {@code jwksUri} is not a valid URL
     */
    public static JwksVerifier forJwksUri(String jwksUri, String baseUrl, byte @Nullable [] customCaPem,
            byte @Nullable [] clientCertPem, byte @Nullable [] clientKeyPem) {
        try {
            URL url = URI.create(jwksUri).toURL();
            boolean sameOrigin = sameOrigin(url, URI.create(baseUrl).toURL());
            SSLContext tls = fetchTls(customCaPem, sameOrigin ? clientCertPem : null, sameOrigin ? clientKeyPem : null);
            return new JwksVerifier(url, LocalVerificationPolicy.defaults(), null, tls);
        } catch (MalformedURLException | IllegalArgumentException e) {
            throw new AuthError("invalid jwks_uri in discovery document: " + jwksUri);
        }
    }

    /** The TLS context of a fetch, or {@code null} (JVM default) when the client configures neither CA nor identity. */
    private static @Nullable SSLContext fetchTls(byte @Nullable [] customCaPem, byte @Nullable [] clientCertPem,
            byte @Nullable [] clientKeyPem) {
        boolean noCa = customCaPem == null || customCaPem.length == 0;
        if (noCa && clientCertPem == null && clientKeyPem == null) {
            return null;
        }
        return TlsSupport.sslContext(TlsSupport.trustManager(customCaPem), TlsSupport.keyManagers(clientCertPem, clientKeyPem));
    }

    /** Same scheme, host (case-insensitive) and effective port. */
    static boolean sameOrigin(URL a, URL b) {
        return a.getProtocol().equalsIgnoreCase(b.getProtocol())
                && a.getHost().equalsIgnoreCase(b.getHost())
                && effectivePort(a) == effectivePort(b);
    }

    private static int effectivePort(URL u) {
        return u.getPort() != -1 ? u.getPort() : u.getDefaultPort();
    }

    /**
     * The local-verification policy this verifier was configured with.
     *
     * <p>CONTRACT.md &sect;28.5 rule 2 reads {@link LocalVerificationPolicy#expectedAudience()}
     * off this accessor: &sect;10.1 row 6's existing expected-audience
     * configuration is the one &sect;28's MCP resource-server guard reuses,
     * rather than adding a second audience option
     * ({@link io.axiam.sdk.spring.AxiamAuthenticationFilter}).
     *
     * @return the configured policy
     */
    public LocalVerificationPolicy policy() {
        return policy;
    }

    private JwksVerifier(URL jwksUrl, LocalVerificationPolicy policy, @Nullable RevocationFeed revocationFeed,
            @Nullable SSLContext sslContext) {
        this.sslContext = sslContext;
        this.policy = policy;
        this.revocationFeed = revocationFeed;
        // TTL 300s, forced-refetch cooldown 60s — matches the Rust
        // (JWKS_CACHE_TTL=300s / FORCED_REFETCH_MIN_INTERVAL=60s), Go
        // (jwx minInterval=60s / maxInterval=300s), and Python
        // (PyJWKClient lifespan=300) reference SDKs' proven defaults.
        this.jwksUrl = jwksUrl;
    }

    private static URL deriveJwksUrl(String baseUrl) {
        String trimmed = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        try {
            return URI.create(trimmed + "/oauth2/jwks").toURL();
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("invalid AXIAM base URL: " + baseUrl, e);
        }
    }

    /**
     * Applies the <strong>complete</strong> CONTRACT.md &sect;10.1 minimum
     * local-verification set to {@code token} and returns its claims. This is
     * the documented guard entry point; every SDK route guard and middleware
     * goes through it.
     *
     * <p>The rules, in order (rules 10-12, contract 1.68, are listed after the seven):
     * <ol>
     *   <li>{@code alg} pinned to {@code EdDSA} and checked BEFORE any keyset
     *       lookup, so {@code alg: none} and HS-family confusion are rejected
     *       without ever consulting a key.</li>
     *   <li>{@code exp} is REQUIRED. An absent {@code exp} is a permanent
     *       credential, never "no expiry constraint"; a wrong-typed
     *       {@code exp} fails at claims-parse time as malformed claims.</li>
     *   <li>{@code nbf} is honoured when present and may be absent.</li>
     *   <li>{@code tenant_id} is REQUIRED and must equal
     *       {@code expectedTenantId}. With no configured tenant to compare
     *       against, this fails closed — the JWKS trust anchor is
     *       organization-wide, so signature validity alone does not bound a
     *       token to a tenant.</li>
     *   <li>{@code iss} is checked only when this verifier's policy carries
     *       an expected issuer.</li>
     *   <li>{@code aud} is checked only when this verifier's policy carries
     *       an expected audience.</li>
     *   <li>Rules 2 and 3 allow the policy's bounded, named clock skew
     *       (default {@link #DEFAULT_CLOCK_SKEW_SECONDS}).</li>
     * </ol>
     * plus, because AXIAM signs its MFA-challenge, MFA-setup and WebAuthn-state tokens with
     * the access-token key (N14), the three that make the token an <em>access</em> token:
     * <ul>
     *   <li>rule 10: a present JOSE {@code typ} must be {@code at+jwt} (ASCII case-insensitive,
     *       with or without {@code application/}); a header with no {@code typ} is not refused
     *       by this rule;</li>
     *   <li>rule 11: a claim set containing a {@code purpose} member is refused, whatever its
     *       value;</li>
     *   <li>rule 12: {@code kid} is REQUIRED and selects the key; there is no fallback to "the
     *       only key in the set".</li>
     * </ul>
     *
     * <p>Fail-closed throughout: a required claim that is absent,
     * unparseable, or of the wrong JSON type causes rejection.
     *
     * @param token            the compact-serialized access token presented by the caller
     * @param expectedTenantId the tenant this resource server serves; {@code null}
     *                         or blank is a configuration error and fails closed
     * @return the token's claims, once every rule above has passed
     * @throws AuthError on any rule violation — the single failure type
     *                    callers map to HTTP 401 (CONTRACT.md &sect;2/&sect;10)
     */
    public JWTClaimsSet verifyAccessToken(String token, @Nullable String expectedTenantId) {
        JWTClaimsSet claims = verifyRules1Through8AndRevocation(token, expectedTenantId);

        // Rule 9 (contract 1.51 fix — CONTRACT.md §10.1 rule 9): this entry point has
        // no transport to ask for a peer certificate or a verified DPoP proof, so it
        // has no evidence for ANY sender constraint. A token carrying cnf is refused
        // here unconditionally — the rule 9 table's "a different certificate, or
        // none" row, applied with "none" always true at this call. Before this fix,
        // this method ignored cnf entirely, and it is what AxiamAuthenticationFilter,
        // the §11 macros and the §28 MCP guard all reach: a certificate-bound token
        // — which is what every §6.1 device login mints by default — was therefore
        // accepted as an ordinary bearer token by every route guard this SDK ships.
        // A token lifted off a device, or replayed off the wire without the device's
        // key, opened any AxiamUser-guarded route. Callers with evidence to offer use
        // {@link #verifySenderConstrained} or {@link #verifyTokenBinding} instead,
        // which apply the full table rather than always answering "none".
        if (claims.getClaim("cnf") != null) {
            throw new AuthError(
                    "token carries a cnf confirmation and cannot be accepted by this entry "
                            + "point, which has no transport evidence for any sender constraint "
                            + "(CONTRACT.md §10.1 rule 9) — use verifySenderConstrained or "
                            + "verifyTokenBinding with evidence from the connection");
        }
        return claims;
    }

    /**
     * CONTRACT.md &sect;10.1 rules 1-8, plus the &sect;10.4 revocation check — every
     * rule except rule 9 (the sender constraint), which needs transport evidence this
     * shared helper does not take. {@link #verifyAccessToken} applies rule 9 with no
     * evidence (refusing any bound token); {@link #verifySenderConstrained} applies it
     * against a presented certificate thumbprint. Neither calls the other's public
     * method, so rule 9 is applied exactly once per entry point, never twice and never
     * skipped.
     */
    private JWTClaimsSet verifyRules1Through8AndRevocation(
            String token, @Nullable String expectedTenantId) {
        // A configuration error, reported before the token is read: not a 401 and not null.
        policy.requireAudienceDecision("JwksVerifier.verifyAccessToken");
        if (expectedTenantId == null || expectedTenantId.isBlank()) {
            // Rule 4, fail-closed half: no configured tenant means there is
            // nothing to assert the token against, which is a rejection, not
            // a skipped check.
            throw new AuthError("no configured tenant to assert the token's tenant_id against");
        }

        // Rule 1 — signature, alg pinned to EdDSA before any key lookup. Rule 12
        // (kid REQUIRED) is enforced in the key lookup itself.
        SignedJWT jwt = verifySignatureAndParse(token);

        // Rules 10 and 11 (contract 1.68; N14) — the token must be an ACCESS token.
        // Each alone refuses every purpose token AXIAM mints; neither may be skipped
        // because the other is present.
        requireAccessTokenTyp(jwt.getHeader());
        requirePermissionClaim(requireAccessTokenPayload(jwt));

        JWTClaimsSet claims;
        try {
            claims = parseClaims(jwt);
        } catch (ParseException e) {
            throw new AuthError("malformed claims: " + e.getMessage());
        }

        Instant now = Instant.now();
        Duration skew = Duration.ofSeconds(policy.clockSkewSeconds());

        // Rule 2 — exp REQUIRED. nimbus's getExpirationTime() returns null
        // for an absent claim and the library treats that as fine; the
        // natural "check it if it's there" shape is exactly the SEC-080
        // defect, so require it here.
        Date expiration = claims.getExpirationTime();
        if (expiration == null) {
            throw new AuthError("token is missing the required exp claim");
        }
        if (expiration.toInstant().plus(skew).isBefore(now)) {
            throw new AuthError("token expired");
        }

        // Rule 3 — nbf honoured when present; absent is valid.
        Date notBefore = claims.getNotBeforeTime();
        if (notBefore != null && notBefore.toInstant().minus(skew).isAfter(now)) {
            throw new AuthError("token is not yet valid (nbf)");
        }

        // Rule 4 — tenant_id REQUIRED and asserted.
        assertTenant(claims, expectedTenantId);

        // Rule 5 — iss, checked only when configured.
        String expectedIssuer = policy.expectedIssuer();
        if (expectedIssuer != null && !expectedIssuer.equals(claims.getIssuer())) {
            throw new AuthError("token iss does not match the configured issuer");
        }

        // Rule 6 — aud: at least one of the expected audiences, unless the policy opted out.
        if (!policy.acceptAnyTenantAudience()
                && java.util.Collections.disjoint(claims.getAudience(), policy.expectedAudiences())) {
            throw new AuthError("token aud does not contain the configured audience");
        }

        // §10.4 (contract 1.44) — last, and only ever a rejection. Every rule
        // above has already decided the token is valid; a feed that cannot be
        // read, or a token with no session behind it, changes nothing here. The
        // message names the session rather than the credential: "the session is
        // gone" is not "this token was never valid", and a guard that conflated
        // them would report an expired credential for a logout.
        if (revocationFeed != null) {
            String sessionId = claims.getClaim("sid") instanceof String sid ? sid : null;
            if (sessionId != null && revocationFeed.isRevoked(sessionId)) {
                throw new AuthError("the session behind this token has been revoked");
            }
        }

        return claims;
    }

    /**
     * Verifies the token's signature (alg pinned to EdDSA, key sourced from
     * the cached/rotated JWKS) and returns its claims — <strong>signature
     * only</strong>.
     *
     * <p>This is the raw primitive CONTRACT.md &sect;10.1 permits for
     * integrators deliberately implementing their own policy. The
     * {@code Unchecked} suffix is the contract's reference spelling and is
     * load-bearing: this method does NOT check {@code exp}, {@code nbf},
     * {@code tenant_id}, {@code iss}, or {@code aud}, and a caller that stops
     * here has no guard at all. Route guards through
     * {@link #verifyAccessToken(String, String)} instead.
     *
     * @param token the compact-serialized JWS to verify
     * @return the token's claims, once the signature has verified successfully
     * @throws AuthError if the token is malformed, the alg is not EdDSA,
     *                    no matching key is found in the JWKS (including
     *                    after a forced refetch on an unknown {@code kid}),
     *                    or the signature is invalid
     */
    public JWTClaimsSet verifySignatureOnlyUnchecked(String token) {
        SignedJWT jwt = verifySignatureAndParse(token);
        try {
            return jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new AuthError("malformed claims: " + e.getMessage());
        }
    }

    /**
     * Signature verification shared by {@link #verifySignatureOnlyUnchecked(String)} and the
     * access-token path, which needs the verified JOSE header and the raw payload for rules 10
     * and 11 as well as the parsed claims.
     */
    private SignedJWT verifySignatureAndParse(String token) {
        // Algorithm pinning FIRST, straight off the raw JOSE header and
        // before any JWS parsing or JWKS lookup (CONTRACT.md §10.1 rule 1,
        // T-20-06): `alg: none` is a header shape nimbus's own JWS parser
        // rejects with a generic "Not a JWS header", so relying on that
        // would make the alg pin incidental to the library rather than
        // explicit here. This is the same raw-header peek verifyForOidc
        // uses, applied to the §10 path too.
        String headerAlg = peekHeaderAlg(token);
        if (!"EdDSA".equals(headerAlg)) {
            throw new AuthError("unexpected JWS algorithm "
                    + (headerAlg != null ? headerAlg : "<absent>") + ": only EdDSA is accepted");
        }

        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw new AuthError("malformed token: " + e.getMessage());
        }

        JWSHeader header = jwt.getHeader();

        // Belt-and-braces: re-assert the pin against the PARSED header, so
        // the check does not depend on the raw peek and the parsed view
        // agreeing.
        if (!JWSAlgorithm.EdDSA.equals(header.getAlgorithm())) {
            throw new AuthError("unexpected JWS algorithm " + header.getAlgorithm() + ": only EdDSA is accepted");
        }

        OctetKeyPair key = selectKey(header);

        JWSVerifier verifier;
        try {
            verifier = new Ed25519Verifier(key);
        } catch (JOSEException e) {
            throw new AuthError("failed to construct EdDSA verifier: " + e.getMessage());
        }

        boolean valid;
        try {
            valid = jwt.verify(verifier);
        } catch (JOSEException e) {
            throw new AuthError("signature verification failed: " + e.getMessage());
        }
        if (!valid) {
            throw new AuthError("invalid token signature");
        }
        return jwt;
    }

    /**
     * {@link #verifyAccessToken} plus CONTRACT.md §10.1 <b>rule 9</b> — the sender
     * constraint (RFC 8705 §3 / RFC 7800, contract 1.15).
     *
     * <p>This is the guard entry point for a resource server that accepts
     * <b>certificate-bound</b> access tokens. Pass the {@code x5t#S256} thumbprint of the
     * client certificate on the current connection, or {@code null} if there is none;
     * {@link #certificateThumbprintS256} computes it from DER bytes.
     *
     * <p>A separate method rather than a parameter on {@link #verifyAccessToken} because
     * the two have different <i>inputs</i>: most integrations have no transport-level
     * certificate to offer, and folding the thumbprint in would force every caller to
     * thread a {@code null} they do not have — which reads as "no certificate" and rejects
     * every bound token.
     *
     * <p><b>An unbound token is still accepted</b> here, with or without a certificate.
     * Rule 9 constrains tokens that claim a constraint; it does not make certificates
     * mandatory.
     *
     * @param token the caller's access token
     * @param expectedTenantId as {@link #verifyAccessToken}
     * @param presentedThumbprint the RFC 8705 §3.1 {@code x5t#S256} of the peer
     *     certificate on this connection, or {@code null}
     * @return the token's claims, once rules 1-9 have all passed
     * @throws AuthError on any rule violation, rules 1–8 and 9 alike
     */
    public JWTClaimsSet verifySenderConstrained(
            String token, @Nullable String expectedTenantId, @Nullable String presentedThumbprint) {
        // Rules 1-8 only — NOT the public verifyAccessToken, which (as of the
        // contract 1.51 fix) refuses every bound token unconditionally because IT
        // has no evidence to offer. This entry point has evidence: presentedThumbprint,
        // applied immediately below via verifyCertificateBinding, is rule 9's evidence.
        JWTClaimsSet claims = verifyRules1Through8AndRevocation(token, expectedTenantId);
        verifyCertificateBinding(claims, presentedThumbprint);
        return claims;
    }

    /**
     * CONTRACT.md §10.1 <b>rule 9</b> — enforce a token's sender constraint against the
     * certificate the caller presented on <b>this</b> connection.
     *
     * <p>A token carrying {@code cnf} is <b>not</b> a bearer token. Accepting one without
     * proving the caller holds the named key converts it straight back into one,
     * discarding the whole protection the operator turned on — which is why this is a rule
     * and not a recommendation.
     *
     * <p>The four cases:
     *
     * <table>
     *   <caption>Rule 9 decision table</caption>
     *   <tr><th>token's {@code cnf}</th><th>presented</th><th>result</th></tr>
     *   <tr><td>absent</td><td>anything</td><td>returns — an ordinary bearer token</td></tr>
     *   <tr><td>{@code x5t#S256}</td><td>equal</td><td>returns</td></tr>
     *   <tr><td>{@code x5t#S256}</td><td>different, or null</td><td>throws</td></tr>
     *   <tr><td>present, no {@code x5t#S256}</td><td>anything</td><td>throws</td></tr>
     * </table>
     *
     * <p>The first row is why adopting this rule breaks nothing. The last row is the one
     * that is easy to get wrong — a {@code cnf} naming a method this SDK cannot check is an
     * <i>unverifiable constraint</i>, never <i>no constraint</i>. Read the other way, a
     * sender-constrained token silently degrades to a bearer token the day a newer AXIAM
     * issues a confirmation this SDK predates.
     *
     * <p><b>The thumbprint must come from the transport</b> — the TLS peer certificate
     * (under a servlet container, {@code jakarta.servlet.request.X509Certificate}), or a
     * value a <i>trusted</i> terminating proxy forwarded over a channel your application
     * controls. Never from a caller-settable request header: a forgeable input makes the
     * whole mechanism decorative.
     *
     * @param claims the verified claims of the token being guarded
     * @param presentedThumbprint the RFC 8705 §3.1 {@code x5t#S256} of the peer
     *     certificate on this connection, or {@code null} when there is none
     * @throws AuthError on any of the three rejecting rows
     */
    public static void verifyCertificateBinding(
            JWTClaimsSet claims, @Nullable String presentedThumbprint) {
        Object cnf = claims.getClaim("cnf");
        if (cnf == null) {
            return;
        }
        if (!(cnf instanceof Map<?, ?> cnfMap)) {
            throw new AuthError("token cnf claim is malformed");
        }

        Object expected = cnfMap.get("x5t#S256");
        if (!(expected instanceof String expectedThumbprint) || expectedThumbprint.isEmpty()) {
            // Includes the DPoP case: this entry point has no proof to check, so a
            // jkt-bound token is refused rather than silently downgraded.
            throw new AuthError(
                    "token carries a cnf confirmation naming a method this entry point cannot "
                            + "verify (CONTRACT.md §10.1 rule 9 — an unverifiable constraint is "
                            + "not an absent one; use verifyTokenBinding for DPoP)");
        }
        // A token naming BOTH methods is a conjunction (contract 1.16): this method can
        // establish one half and must not answer for the whole. Refusing here is what
        // stops "check whichever we can".
        if (cnfMap.get("jkt") instanceof String jkt && !jkt.isEmpty()) {
            throw new AuthError(
                    "token names both a certificate and a DPoP key; both must hold "
                            + "(CONTRACT.md §10.1 rule 9) — use verifyTokenBinding");
        }
        if (presentedThumbprint == null || presentedThumbprint.isEmpty()) {
            throw new AuthError(
                    "token is certificate-bound but no client certificate was presented");
        }
        // Constant-time. The thumbprint is usually public — it derives from a certificate
        // sent in the clear during the handshake — so this is defence in depth. It matters
        // most for a self-signed client, where the registered thumbprint is the whole
        // credential.
        if (!MessageDigest.isEqual(
                expectedThumbprint.getBytes(StandardCharsets.UTF_8),
                presentedThumbprint.getBytes(StandardCharsets.UTF_8))) {
            throw new AuthError(
                    "token is bound to a different client certificate than the one presented");
        }
    }

    /**
     * What the caller proved about <b>this</b> connection and <b>this</b> request, for
     * {@link #verifyTokenBinding}.
     *
     * <p>A record rather than two string parameters on purpose: two same-typed nullable
     * thumbprints are exactly the pair a positional call transposes silently, and
     * transposing them would check each proof against the wrong confirmation.
     *
     * @param certificateThumbprint the peer certificate's RFC 8705 {@code x5t#S256}, taken
     *     from the TLS connection or from a trusted terminating proxy over a channel the
     *     application controls — <b>never</b> from a caller-settable header, which would
     *     make the whole mechanism decorative
     * @param dpopThumbprint the {@code jkt} of an <b>already verified</b> DPoP proof.
     *     Supply it only after checking the proof's signature, {@code htm}, {@code htu},
     *     {@code iat} and {@code jti} for this request — {@link DpopVerifier#verifyProof}
     *     does all ten §21.7.2 checks and returns exactly this value. A thumbprint lifted
     *     off an unverified proof would let a proof captured from any other endpoint
     *     authorize this one.
     */
    public record PresentedProofs(
            @Nullable String certificateThumbprint, @Nullable String dpopThumbprint) {

        /**
         * Neither proof — the ordinary bearer case.
         *
         * @return a pair with both thumbprints absent
         */
        public static PresentedProofs none() {
            return new PresentedProofs(null, null);
        }

        /**
         * Only a client certificate was presented.
         *
         * @param thumbprint the peer certificate's {@code x5t#S256}
         * @return a pair carrying only the certificate thumbprint
         */
        public static PresentedProofs certificate(String thumbprint) {
            return new PresentedProofs(thumbprint, null);
        }

        /**
         * Only a verified DPoP proof was presented.
         *
         * @param thumbprint the {@code jkt} of an already verified proof
         * @return a pair carrying only the DPoP thumbprint
         */
        public static PresentedProofs dpop(String thumbprint) {
            return new PresentedProofs(null, thumbprint);
        }
    }

    /**
     * CONTRACT.md §10.1 <b>rule 9</b> in full — enforce a token's sender constraint against
     * <b>every</b> proof the caller presented (contract 1.16).
     *
     * <p>This is the complete rule, and the one to use unless your transport genuinely
     * cannot produce a DPoP thumbprint.
     *
     * <p>The ten cases:
     *
     * <table>
     *   <caption>Rule 9 decision table, extended for DPoP</caption>
     *   <tr><th>token's {@code cnf}</th><th>certificate</th><th>DPoP</th><th>result</th></tr>
     *   <tr><td>absent</td><td>anything</td><td>anything</td><td>returns</td></tr>
     *   <tr><td>{@code x5t#S256}</td><td>equal</td><td>ignored</td><td>returns</td></tr>
     *   <tr><td>{@code x5t#S256}</td><td>different</td><td>ignored</td><td>throws</td></tr>
     *   <tr><td>{@code x5t#S256}</td><td>null</td><td>ignored</td><td>throws</td></tr>
     *   <tr><td>{@code jkt}</td><td>ignored</td><td>equal</td><td>returns</td></tr>
     *   <tr><td>{@code jkt}</td><td>ignored</td><td>different</td><td>throws</td></tr>
     *   <tr><td>{@code jkt}</td><td>ignored</td><td>null</td><td>throws</td></tr>
     *   <tr><td>both</td><td>equal</td><td>equal</td><td>returns</td></tr>
     *   <tr><td>both</td><td>wrong/missing</td><td>—</td><td>throws</td></tr>
     *   <tr><td>present, names neither</td><td>anything</td><td>anything</td><td>throws</td></tr>
     * </table>
     *
     * <p>Two rows carry the weight. <b>Both named is a conjunction</b>: an operator who
     * turned on two constraints asked for two, and satisfying the more convenient one is
     * not compliance. <b>Names neither is a refusal</b>: a confirmation this SDK cannot
     * interpret is an unverifiable constraint, and reading it as "unconstrained" is the
     * exact downgrade rule 9 exists to prevent. That includes an <i>empty</i> {@code cnf},
     * which is also how proto3 delivers an empty {@code CnfClaim} over gRPC (§10.3 rule 3).
     *
     * @param claims the verified claims of the token being guarded
     * @param proofs what the caller proved on this connection and request
     * @throws AuthError on any rejecting row
     */
    public static void verifyTokenBinding(JWTClaimsSet claims, PresentedProofs proofs) {
        Object cnf = claims.getClaim("cnf");
        // The fast path, and the common one. First on purpose: an unbound token is
        // accepted with no proofs at all, which is what keeps existing deployments working
        // when a guard adopts this rule.
        if (cnf == null) {
            return;
        }
        if (!(cnf instanceof Map<?, ?> cnfMap)) {
            throw new AuthError("token cnf claim is malformed");
        }

        String expectedCert =
                cnfMap.get("x5t#S256") instanceof String s && !s.isEmpty() ? s : null;
        String expectedJkt = cnfMap.get("jkt") instanceof String s && !s.isEmpty() ? s : null;

        if (expectedCert == null && expectedJkt == null) {
            throw new AuthError(
                    "token carries a cnf confirmation naming no method this SDK can verify "
                            + "(CONTRACT.md §10.1 rule 9 — an unverifiable constraint is not an "
                            + "absent one)");
        }

        // Each arm that applies must pass. Two independent checks rather than a branch on
        // the pair, precisely so "both named" needs no case of its own — it is simply
        // where both run.
        if (expectedCert != null) {
            if (proofs.certificateThumbprint() == null
                    || proofs.certificateThumbprint().isEmpty()) {
                throw new AuthError(
                        "token is certificate-bound but no client certificate was presented");
            }
            if (!MessageDigest.isEqual(
                    expectedCert.getBytes(StandardCharsets.UTF_8),
                    proofs.certificateThumbprint().getBytes(StandardCharsets.UTF_8))) {
                throw new AuthError(
                        "token is bound to a different client certificate than the one "
                                + "presented");
            }
        }

        if (expectedJkt != null) {
            if (proofs.dpopThumbprint() == null || proofs.dpopThumbprint().isEmpty()) {
                throw new AuthError(
                        "token is DPoP-bound but no verified DPoP proof was presented");
            }
            if (!MessageDigest.isEqual(
                    expectedJkt.getBytes(StandardCharsets.UTF_8),
                    proofs.dpopThumbprint().getBytes(StandardCharsets.UTF_8))) {
                throw new AuthError(
                        "token is bound to a different DPoP key than the one presented");
            }
        }
    }

    /**
     * Compute the RFC 8705 §3.1 {@code x5t#S256} thumbprint of a DER client certificate:
     * base64url-encoded SHA-256, <b>without</b> padding.
     *
     * <p>Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as omitting
     * {@code =}, and a padded value will not compare equal to what AXIAM put in the token.
     *
     * @param der the DER encoding of the peer's leaf certificate
     *     ({@code X509Certificate.getEncoded()})
     * @return the 43-character base64url thumbprint
     */
    public static String certificateThumbprintS256(byte[] der) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(der);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandatory in every conforming JRE (JCA standard names).
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }


    /**
     * CONTRACT.md &sect;12.4 rules 1&ndash;2 entry point for OIDC ID-token
     * validation: verifies {@code token}'s EdDSA signature using the SAME
     * cache + single-forced-refetch-then-fail key lookup {@link #verifySignatureOnlyUnchecked}
     * uses (never forked), but raises {@link AuthError} carrying a stable
     * &sect;12.3 rule 3 reason code ({@code invalid_alg}, {@code unknown_kid},
     * {@code invalid_signature}) distinguishing which rule failed &mdash;
     * unlike {@link #verifySignatureOnlyUnchecked}'s generic messages, which the resource-server
     * path (with no reason-code contract) does not need.
     *
     * <p>The header {@code alg} is read directly from the token's raw JOSE
     * header (before any JWS parsing is attempted) and checked against an
     * exact {@code "EdDSA"} allowlist: {@code alg: none} and every other
     * algorithm are rejected by the same equality test, with no special
     * case, so the token can never select its own verification algorithm. A
     * missing or unparsable {@code kid} is treated as {@code unknown_kid}
     * (port-brief-addendum item 12), matching an unmatched {@code kid} after
     * the single forced refetch.
     *
     * <p>This method does NOT check expiry, issuer, audience, or nonce
     * (&sect;12.4 rules 3&ndash;6) &mdash; callers apply those separately
     * over the returned claims.
     *
     * @param token the compact-serialized ID token to verify
     * @return the token's claims, once the signature has verified successfully
     * @throws AuthError with reason {@code invalid_alg}, {@code unknown_kid},
     *                    or {@code invalid_signature} on the matching failure
     */
    public JWTClaimsSet verifyForOidc(String token) {
        String headerAlg = peekHeaderAlg(token);
        if (!"EdDSA".equals(headerAlg)) {
            throw oidcAuthError("invalid_alg", "expected alg \"EdDSA\", got "
                    + (headerAlg != null ? "\"" + headerAlg + "\"" : "no alg header"));
        }

        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw oidcAuthError("invalid_signature", "malformed ID token: " + e.getMessage());
        }

        JWSHeader header = jwt.getHeader();
        if (header.getKeyID() == null) {
            throw oidcAuthError("unknown_kid", "ID token has no kid header");
        }

        OctetKeyPair key;
        try {
            key = selectKey(header);
        } catch (RuntimeException e) {
            throw oidcAuthError("unknown_kid", "no JWKS key matches the token's kid");
        }

        JWSVerifier verifier;
        try {
            verifier = new Ed25519Verifier(key);
        } catch (JOSEException e) {
            throw oidcAuthError("invalid_signature", "failed to construct EdDSA verifier: " + e.getMessage());
        }

        boolean valid;
        try {
            valid = jwt.verify(verifier);
        } catch (JOSEException e) {
            throw oidcAuthError("invalid_signature", "signature verification failed: " + e.getMessage());
        }
        if (!valid) {
            throw oidcAuthError("invalid_signature", "invalid ID token signature");
        }

        String outOfRange = outOfRangeTimeClaim(jwt);
        if (outOfRange != null) {
            throw oidcAuthError("token_expired", outOfRange + " is out of range");
        }

        // §12.4 rule 8 and §12.7.3 rule 5 (contract 1.75): a sub, where present, is a non-empty
        // string. Read from the raw payload: the claims model turns a number into a string.
        Map<String, Object> raw = jwt.getPayload().toJSONObject();
        if (raw != null && raw.containsKey("sub") && !(raw.get("sub") instanceof String s && !s.isEmpty())) {
            throw oidcAuthError("invalid_signature", "sub is not a non-empty string");
        }

        try {
            return parseClaims(jwt);
        } catch (ParseException e) {
            throw oidcAuthError("invalid_signature", "malformed claims: " + e.getMessage());
        }
    }

    /**
     * CONTRACT.md &sect;10.1 rule 10: when the JOSE header carries {@code typ} it MUST be
     * {@code at+jwt} (RFC 9068 &sect;2.1), compared ASCII case-insensitively with or without the
     * {@code application/} prefix (RFC 7515 &sect;4.1.9). A header with no {@code typ} is not
     * refused by this rule.
     */
    private static void requireAccessTokenTyp(JWSHeader header) {
        JOSEObjectType typ = header.getType();
        if (typ == null) {
            return;
        }
        String value = typ.getType().toLowerCase(java.util.Locale.ROOT);
        if (value.startsWith("application/")) {
            value = value.substring("application/".length());
        }
        if (!"at+jwt".equals(value)) {
            throw new AuthError("token typ is not an access token type (CONTRACT.md §10.1 rule 10)");
        }
    }

    /**
     * CONTRACT.md &sect;10.1 rule 11: a token whose claim set contains a {@code purpose} member
     * is refused whatever its value ({@code null} included). Read from the verified payload
     * itself, not from the claims model, which would drop an unknown or null member.
     */
    private static JsonNode requireAccessTokenPayload(SignedJWT jwt) {
        JsonNode payload;
        try {
            payload = MAPPER.readTree(jwt.getPayload().toBytes());
        } catch (IOException e) {
            throw new AuthError("malformed claims: payload is not JSON");
        }
        if (payload == null || !payload.isObject()) {
            throw new AuthError("malformed claims: payload is not a JSON object");
        }
        if (payload.has("purpose")) {
            throw new AuthError("token carries a purpose claim and is not an access token "
                    + "(CONTRACT.md §10.1 rule 11)");
        }
        // Rule 13 — sub REQUIRED, a non-empty string: an identity with no subject is nobody. Read
        // from the raw payload, where a number is still a number.
        JsonNode subject = payload.get("sub");
        if (subject == null || !subject.isTextual() || subject.textValue().isEmpty()) {
            throw new AuthError("token has no usable sub claim (CONTRACT.md §10.1 rule 13)");
        }
        String outOfRange = outOfRangeTimeClaim(jwt);
        if (outOfRange != null) {
            throw new AuthError(outOfRange + " is out of range");
        }
        return payload;
    }

    /**
     * The first of {@code exp}, {@code nbf} and {@code iat} that is present and not a time
     * (&sect;10.1 "Time claims"), or {@code null}. Nimbus multiplies these by 1000 into a
     * {@code Date} without an overflow check, so a huge {@code nbf} would otherwise wrap into the
     * past and admit the token.
     */
    private static @Nullable String outOfRangeTimeClaim(SignedJWT jwt) {
        Map<String, Object> raw = jwt.getPayload().toJSONObject();
        if (raw == null) {
            return null; // not a JSON object: the claim parsing refuses it
        }
        for (String claim : new String[] {"exp", "nbf", "iat"}) {
            if (raw.containsKey(claim) && !TimeClaims.isNumericDate(raw.get(claim))) {
                return claim;
            }
        }
        return null;
    }

    /**
     * The claims of {@code jwt}, with a fractional {@code nbf} or {@code iat} rounded up to the
     * next second (nimbus rounds every time claim down, which is right for {@code exp} alone), so
     * that a token never lives longer than it says.
     */
    private static JWTClaimsSet parseClaims(SignedJWT jwt) throws ParseException {
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        Map<String, Object> raw = jwt.getPayload().toJSONObject();
        JWTClaimsSet.Builder rounded = new JWTClaimsSet.Builder(claims);
        if (raw != null && raw.get("nbf") instanceof Number nbf) {
            rounded.notBeforeTime(new Date((long) Math.ceil(nbf.doubleValue()) * 1000L));
        }
        if (raw != null && raw.get("iat") instanceof Number iat) {
            rounded.issueTime(new Date((long) Math.ceil(iat.doubleValue()) * 1000L));
        }
        return rounded.build();
    }

    private static final java.util.regex.Pattern UUID_TEXT = java.util.regex.Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    /**
     * &sect;10.1 rule 14 (contract 1.75): a payload with a {@code permissions} member, whatever its
     * value, is a permission token (RPT). It is refused unless the policy admits it, and admitted
     * only when the member has the documented shape.
     */
    private void requirePermissionClaim(JsonNode payload) {
        JsonNode permissions = payload.get("permissions");
        if (permissions == null) {
            return;
        }
        if (!policy.acceptPermissionTokens()) {
            throw new AuthError("token is a permission token (RPT) and this resource server does not "
                    + "enforce its permissions; see acceptPermissionTokens (CONTRACT.md §10.1 rule 14)");
        }
        boolean wellFormed = permissions.isArray();
        for (JsonNode entry : permissions) {
            JsonNode scopes = entry.path("resource_scopes");
            wellFormed &= UUID_TEXT.matcher(entry.path("resource_id").asText("")).matches()
                    && scopes.isArray()
                    && java.util.stream.StreamSupport.stream(scopes.spliterator(), false).allMatch(JsonNode::isTextual)
                    && entry.path("exp").isNumber() && TimeClaims.isNumericDate(entry.path("exp").numberValue());
        }
        if (!wellFormed) {
            throw new AuthError("malformed permissions claim (CONTRACT.md §10.1 rule 14)");
        }
    }

    /**
     * The permissions of a token this verifier has admitted, without the entries past their
     * {@code exp} (within the policy's clock skew).
     *
     * @param claims the claims returned by {@link #verifyAccessToken} or
     *               {@link #verifySenderConstrained}
     * @return {@code null} when the token is not a permission token; otherwise its unexpired
     *         entries, possibly none
     */
    public @Nullable List<RptPermission> permissions(JWTClaimsSet claims) {
        if (!(claims.getClaim("permissions") instanceof List<?> entries)) {
            return null;
        }
        long now = Instant.now().getEpochSecond() - policy.clockSkewSeconds();
        List<RptPermission> permissions = new java.util.ArrayList<>();
        for (Object raw : entries) {
            Map<?, ?> entry = (Map<?, ?>) raw;
            long exp = ((Number) entry.get("exp")).longValue(); // a fraction rounds down
            if (exp > now) {
                permissions.add(new RptPermission(UUID.fromString((String) entry.get("resource_id")),
                        ((List<?>) entry.get("resource_scopes")).stream().map(String.class::cast).toList(), exp));
            }
        }
        return List.copyOf(permissions);
    }

    private static AuthError oidcAuthError(String reason, String message) {
        return new AuthError("id_token validation failed (" + reason + "): " + message, reason);
    }

    /**
     * Reads the {@code alg} field out of {@code token}'s raw JOSE header —
     * decoded and JSON-parsed directly, WITHOUT going through
     * {@link SignedJWT#parse}, so the check runs even for a header shape
     * (e.g. {@code alg: "none"}) that nimbus's own JWS parser rejects before
     * ever constructing a {@link JWSHeader} (&sect;12.4 rule 1: {@code alg}
     * MUST be read from the header and checked before any signature work).
     *
     * @param token the compact-serialized token whose header is inspected
     * @return the header's {@code alg} value, or {@code null} if absent,
     *         non-string, or the header segment could not be decoded/parsed
     */
    private static @Nullable String peekHeaderAlg(String token) {
        int dot = token.indexOf('.');
        if (dot <= 0) {
            return null;
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(padBase64Url(token.substring(0, dot)));
            JsonNode node = MAPPER.readTree(decoded);
            JsonNode alg = node.get("alg");
            return alg != null && alg.isTextual() ? alg.asText() : null;
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static String padBase64Url(String s) {
        int rem = s.length() % 4;
        return rem == 0 ? s : s + "====".substring(rem);
    }

    /**
     * Looks up the EdDSA/Ed25519 signing key matching {@code header}'s {@code kid} in the loaded
     * JWKS.
     *
     * <p>D-08/D-09, L-1: the fast path matches against the loaded set while it is within
     * {@link #JWKS_TTL}, without the lock and without the network. Otherwise (unknown {@code kid},
     * expired set, nothing loaded) the lock is taken, the set re-checked, and at most one fetch is
     * made per {@link #UNKNOWN_KID_REFETCH_COOLDOWN}, failures included. When the fetch is refused
     * or fails, the last good set (however old) still answers for the kids it holds; only a
     * verifier that has never loaded a set has nothing to verify against.
     */
    private OctetKeyPair selectKey(JWSHeader header) {
        // CONTRACT.md §10.1 rule 12 (contract 1.68; N14): the key is selected by the
        // header's kid and by nothing else. A JWKMatcher built with a null key id
        // matches EVERY key, which is the "fall back to the only key in the set"
        // behaviour the rule removes: the MFA-challenge and WebAuthn-state tokens
        // AXIAM signs with the access-token key carry no kid.
        if (header.getKeyID() == null || header.getKeyID().isEmpty()) {
            throw new AuthError("token has no kid header; the signing key is selected by kid only "
                    + "(CONTRACT.md §10.1 rule 12)");
        }
        JWKMatcher matcher = new JWKMatcher.Builder()
                .keyType(KeyType.OKP)
                .keyID(header.getKeyID())
                .keyUses(KeyUse.SIGNATURE, null)
                .algorithms(JWSAlgorithm.EdDSA, null)
                .curves(Curve.Ed25519)
                .build();
        JWKSelector selector = new JWKSelector(matcher);

        // §12.4 rule 2 and the fetch-concurrency rules (contract 1.69; D-10). No lock is held across network
        // I/O and the fetch runs detached from the caller on its own deadline:
        //  - a set within the TTL answers a kid it holds, with no fetch;
        //  - a set past the TTL but within TTL + JWKS_MAX_STALE (the held set is "usable") answers a kid it holds
        //    too, and never waits: if a refresh is due it is started in the background and, whether it succeeds or
        //    not, this verification is answered from the held set;
        //  - only a caller whose kid the usable set does not hold (an unknown kid, a cold cache, a set past the
        //    bound) waits for the single in-flight fetch, bounded by FETCH_DEADLINE.
        // At most ONE fetch per UNKNOWN_KID_REFETCH_COOLDOWN window, whether the cache is warm, expired or cold,
        // and EVERY failed attempt counts (the window is stamped when the attempt starts).
        long now = clock.getAsLong();
        com.nimbusds.jose.jwk.JWKSet usable = usableSet(now, true);
        OctetKeyPair held = usable == null ? null : firstOctetKeyPair(selector.select(usable));
        if (held != null) {
            if (usableSet(now, false) == null) {
                startFetchIfDue(now); // stale: refresh in the background; this verification does not wait
            }
            return held;
        }

        java.util.concurrent.CompletableFuture<Void> fetch = startFetchIfDue(now);
        boolean throttled = fetch == null;
        if (fetch != null) {
            try {
                fetch.get(FETCH_DEADLINE.toMillis() + 500, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (InterruptedException interrupted) {
                // The caller's own cancellation: nothing is recorded; the fetch (not ours to cancel) carries on.
                Thread.currentThread().interrupt();
                throw new AuthError("JWKS verification interrupted");
            } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException e) {
                // The fetch itself records its own failure; fall through to whatever is held.
            }
        }

        // The set is trusted only within TTL + the stale bound (R2-1); past that, fail closed.
        com.nimbusds.jose.jwk.JWKSet set = usableSet(clock.getAsLong(), true);
        if (set == null) {
            // Never loaded, or too old to trust: nothing to verify against.
            throw new AuthError(throttled
                    ? "JWKS unavailable: the last fetch failed and the next attempt is not yet due "
                            + "(CONTRACT.md §12.4 rule 2)"
                    : "JWKS fetch failed");
        }
        OctetKeyPair key = firstOctetKeyPair(selector.select(set));
        if (key == null) {
            throw new AuthError("no matching EdDSA key found in JWKS (kid=" + header.getKeyID() + ")");
        }
        return key;
    }

    /** Test seam: blocks until the fetch in flight, if any, has finished and recorded its outcome. */
    void awaitInFlightForTesting() {
        java.util.concurrent.CompletableFuture<Void> f;
        synchronized (stateLock) {
            f = inFlight;
        }
        if (f != null) {
            try {
                f.get(FETCH_DEADLINE.toMillis() + 2000, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException ignored) {
                // the fetch records its own outcome
            }
        }
    }

    /** Total deadline of one JWKS fetch, connect to last byte; the fetch is abandoned (cancelled) past it. */
    static final Duration FETCH_DEADLINE = Duration.ofSeconds(4);

    private static final int MAX_JWKS_BYTES = 50 * 1024;

    /**
     * This verifier's own fetch client: built per instance so the TLS context it was given applies, and so the
     * system proxy selector and authenticator are read at construction, not frozen at class load.
     */
    private final @Nullable SSLContext sslContext;
    private final Object clientLock = new Object();
    private java.net.http.@Nullable HttpClient fetchClient; // guarded by clientLock; built on first fetch
    private boolean closed; // guarded by clientLock

    /**
     * The fetch client, built on first use: an {@code HttpClient} starts a selector thread, so a verifier that never
     * fetches must not own one. Only the build is under the lock, never any I/O.
     */
    private java.net.http.HttpClient fetchClient() {
        synchronized (clientLock) {
            if (closed) {
                throw new IllegalStateException("JwksVerifier is closed");
            }
            if (fetchClient == null) {
                fetchClient = newFetchClient(sslContext);
            }
            return fetchClient;
        }
    }

    /** Test seam: the lazily built fetch client, or {@code null} when none has been built (or after close). */
    java.net.http.@Nullable HttpClient fetchClientForTesting() {
        synchronized (clientLock) {
            return fetchClient;
        }
    }

    /**
     * Releases the fetch client and its selector thread, abandoning any exchange in flight. Idempotent. After this
     * every refresh fails (the verifier fails closed once its held keys are stale); it never reopens.
     */
    @Override
    public void close() {
        java.net.http.HttpClient client;
        synchronized (clientLock) {
            closed = true;
            client = fetchClient;
            fetchClient = null;
        }
        if (client != null) {
            client.shutdownNow();
        }
    }

    private static SSLContext defaultTlsContext() {
        try {
            return SSLContext.getDefault();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("no default TLS context in this runtime", e);
        }
    }

    private static java.net.http.HttpClient newFetchClient(@Nullable SSLContext sslContext) {
        java.net.http.HttpClient.Builder builder = java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(2))
                .followRedirects(java.net.http.HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext); // adds trust anchors / identity; the client's hostname check stays on
        }
        // §6.3: TLS 1.3 only, on this client's own parameters, with or without an SDK-built context. The SDK
        // context's defaults carry its §6.2 group order; the JVM default context's carry the runtime's.
        javax.net.ssl.SSLParameters params = (sslContext != null ? sslContext : defaultTlsContext())
                .getDefaultSSLParameters();
        params.setProtocols(TlsSupport.tls13Only());
        builder.sslParameters(params);
        if (java.net.ProxySelector.getDefault() != null) {
            builder.proxy(java.net.ProxySelector.getDefault()); // system proxy settings keep applying
        }
        if (java.net.Authenticator.getDefault() != null) {
            builder.authenticator(java.net.Authenticator.getDefault()); // so do authenticating proxies
        }
        return builder.build();
    }

    /**
     * Reads at most {@link #MAX_JWKS_BYTES} of a {@code 200} body, counting BYTES; a body past the cap, or one
     * whose declared {@code Content-Length} is above it, is refused by cancelling the subscription, which closes
     * the connection, so a huge response is neither buffered nor fully received. Any other status is refused
     * without reading the body. The body future completes with {@code null} for a refused response.
     */
    private static java.net.http.HttpResponse.BodyHandler<byte[]> boundedBody() {
        return info -> {
            boolean refuse = info.statusCode() != 200
                    || info.headers().firstValueAsLong("Content-Length").orElse(0L) > MAX_JWKS_BYTES;
            return new java.net.http.HttpResponse.BodySubscriber<byte[]>() {
                private final java.util.concurrent.CompletableFuture<byte[]> result =
                        new java.util.concurrent.CompletableFuture<>();
                private final java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
                private java.util.concurrent.Flow.Subscription subscription;
                private long count;

                @Override
                public void onSubscribe(java.util.concurrent.Flow.Subscription s) {
                    subscription = s;
                    if (refuse) {
                        s.cancel();
                        result.complete(null);
                    } else {
                        s.request(Long.MAX_VALUE);
                    }
                }

                @Override
                public void onNext(List<java.nio.ByteBuffer> items) {
                    for (java.nio.ByteBuffer item : items) {
                        count += item.remaining();
                        if (count > MAX_JWKS_BYTES) {
                            subscription.cancel(); // closes the connection
                            result.complete(null);
                            return;
                        }
                        byte[] bytes = new byte[item.remaining()];
                        item.get(bytes);
                        buffer.write(bytes, 0, bytes.length);
                    }
                }

                @Override
                public void onError(Throwable t) {
                    result.completeExceptionally(t);
                }

                @Override
                public void onComplete() {
                    result.complete(buffer.toByteArray());
                }

                @Override
                public java.util.concurrent.CompletionStage<byte[]> getBody() {
                    return result;
                }
            };
        };
    }

    /**
     * Starts a fetch if the window allows one and none is in flight; returns the future of the fetch now in flight
     * (started here or already running), or {@code null} when the window forbids a new one. Single-flight: the small
     * state lock guards only the stamp and the future, never any I/O.
     */
    private java.util.concurrent.@Nullable CompletableFuture<Void> startFetchIfDue(long nowNanos) {
        java.util.concurrent.CompletableFuture<Void> started;
        synchronized (stateLock) {
            if (inFlight != null) {
                return inFlight;
            }
            if (!fetchDue(nowNanos)) {
                return null;
            }
            lastFetchNanos = nowNanos == 0L ? 1L : nowNanos; // stamped at the start: a failure counts, however it ends
            started = new java.util.concurrent.CompletableFuture<>();
            inFlight = started;
        }
        java.util.concurrent.CompletableFuture<java.net.http.HttpResponse<byte[]>> request = null;
        try {
            java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(jwksUrl.toURI())
                    .timeout(FETCH_DEADLINE).header("Accept", "application/json").GET().build();
            request = fetchClient().sendAsync(req, boundedBody());
            final java.util.concurrent.CompletableFuture<java.net.http.HttpResponse<byte[]>> sent = request;
            // The timeout goes on a COPY: orTimeout completes the future it is applied to, and cancelling an
            // already-completed future is a no-op, so the exchange would never be abandoned.
            sent.copy().orTimeout(FETCH_DEADLINE.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS)
                    .whenComplete((response, failure) -> {
                        Loaded before = loaded;
                        try {
                            if (failure != null) {
                                sent.cancel(true); // abandon a drip-fed or stalled exchange at the deadline
                            } else {
                                adopt(response, nowNanos);
                            }
                        } catch (RuntimeException ignored) {
                            // a failed refresh: the held keys stay, the anchor does not move
                        } finally {
                            if (loaded == before) {
                                logFetchFailure(failure != null ? failure.getClass().getName()
                                        : "http status " + response.statusCode());
                            }
                            synchronized (stateLock) {
                                inFlight = null;
                            }
                            started.complete(null);
                        }
                    });
        } catch (RuntimeException | java.net.URISyntaxException e) {
            logFetchFailure(e.getClass().getName());
            synchronized (stateLock) {
                inFlight = null;
            }
            started.complete(null);
        }
        return started;
    }

    /** A trace for the operator: a guard's caller is only told that the token was refused. */
    private void logFetchFailure(String cause) {
        LOG.warn("axiam_sdk.jwks: the signing keys could not be fetched from {}: {}", jwksUrl, cause);
    }

    /**
     * Adopts a fetched JWKS. Only a {@code 200} is a successful fetch (no conditional request is sent, so no
     * {@code 304}); the entries are read one by one: a JWKS "holding at least one key" has an entry that is a JWK
     * object with a string {@code kty}, usable by this SDK or not (an unusable one is skipped). No such entry
     * ({@code {"keys":[]}}, {@code {"keys":[{}]}}, {@code [0]}) is a FAILED refresh: the held keys stay and the
     * anchor does not move.
     */
    private void adopt(java.net.http.HttpResponse<byte[]> response, long nowNanos) {
        if (response.statusCode() != 200) {
            return;
        }
        byte[] bytes = response.body(); // null: refused by the bounded handler (over the cap)
        if (bytes == null || bytes.length > MAX_JWKS_BYTES) {
            return;
        }
        String body = new String(bytes, StandardCharsets.UTF_8);
        try {
            JsonNode doc = KEYS_MAPPER.readTree(body);
            JsonNode keys = doc == null ? null : doc.get("keys");
            if (keys == null || !keys.isArray()) {
                return;
            }
            List<JWK> usable = new java.util.ArrayList<>();
            int wellFormed = 0;
            for (JsonNode entry : keys) {
                if (!entry.isObject() || !entry.path("kty").isTextual()) {
                    continue;
                }
                wellFormed++;
                // §12.4 rule 1 (b), (c): only a MISSING alg is unspecified. Nimbus reads a null one
                // as missing, so the raw member is checked before it parses the key.
                if (entry.has("alg") && !"EdDSA".equals(entry.get("alg").textValue())) {
                    continue;
                }
                try {
                    usable.add(JWK.parse(entry.toString()));
                } catch (ParseException | RuntimeException skipped) {
                    // well-formed but not usable here: counts, is not kept
                }
            }
            if (wellFormed > 0) {
                loaded = new Loaded(new com.nimbusds.jose.jwk.JWKSet(usable), nowNanos);
            }
        } catch (IOException e) {
            // not a JWKS document
        }
    }

    /** Whether the window allows a JWKS fetch now (the first fetch of a verifier's life always does). */
    private boolean fetchDue(long nowNanos) {
        long last = lastFetchNanos;
        // A clock that moved backwards (negative elapsed time) means a refresh is due, never fresh.
        long elapsed = nowNanos - last;
        return last == 0L || elapsed < 0 || elapsed >= UNKNOWN_KID_REFETCH_COOLDOWN.toNanos();
    }

    /**
     * The loaded JWKS if it is within {@link #JWKS_TTL}; or, when {@code allowStale}, within
     * {@code JWKS_TTL + }{@link #JWKS_MAX_STALE}; else {@code null}.
     */
    private com.nimbusds.jose.jwk.@Nullable JWKSet usableSet(long nowNanos, boolean allowStale) {
        Loaded snapshot = loaded; // one read: the set and its load time cannot be paired from two loads
        if (snapshot == null) {
            return null;
        }
        com.nimbusds.jose.jwk.JWKSet set = snapshot.set();
        long age = nowNanos - snapshot.atNanos();
        long limit = allowStale ? JWKS_TTL.toNanos() + JWKS_MAX_STALE.toNanos() : JWKS_TTL.toNanos();
        return age >= 0 && age < limit ? set : null; // negative age: refresh due, never fresh
    }

    private static OctetKeyPair firstOctetKeyPair(List<JWK> jwks) {
        for (JWK jwk : jwks) {
            if (jwk instanceof OctetKeyPair okp) {
                return okp;
            }
        }
        return null;
    }

    /**
     * The MUST-carry-forward cross-tenant control (T-20-07): the JWKS
     * endpoint is organization-wide, so signature validity alone does not
     * imply the token belongs to the caller's configured tenant. Throws if
     * the token's {@code tenant_id} claim is absent or does not match
     * {@code configuredTenantId}.
     *
     * @param claims             the verified token's claims (see {@link #verifySignatureOnlyUnchecked(String)})
     * @param configuredTenantId the caller's configured tenant identifier to check against
     * @throws AuthError if {@code tenant_id} is missing or mismatched
     */
    public static void assertTenant(JWTClaimsSet claims, String configuredTenantId) {
        String tenantId;
        try {
            tenantId = claims.getStringClaim("tenant_id");
        } catch (ParseException e) {
            throw new AuthError("token tenant_id claim is malformed");
        }
        if (tenantId == null || !tenantId.equals(configuredTenantId)) {
            throw new AuthError("token tenant_id does not match the configured tenant");
        }
    }
}
