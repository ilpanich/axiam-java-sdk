package io.axiam.sdk.grpc;

import io.axiam.sdk.internal.HttpsOnly;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.internal.RefreshGuard;

import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ForwardingClientCall;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.MethodDescriptor;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.DelegatingSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.JdkSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.OpenSslContextOption;
import io.grpc.netty.shaded.io.netty.handler.ssl.OpenSslSession;
import io.grpc.netty.shaded.io.netty.handler.ssl.ReferenceCountedOpenSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;

import org.jspecify.annotations.Nullable;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

import java.io.ByteArrayInputStream;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Non-blocking {@code authorization}/{@code x-tenant-id} metadata injection
 * on every outgoing gRPC call (CONTRACT.md &sect;5, D-11/D-12) plus the
 * strict-TLS {@code ManagedChannel} construction seam
 * ({@link #channelBuilder(String, byte[])}) shared by {@link GrpcAuthzClient}.
 *
 * <p>The token accessor is a caller-supplied, non-blocking {@link Supplier}
 * (mirrors {@code sdks/go/grpc/interceptor.go}'s {@code TokenFunc}) — this
 * class NEVER calls {@link RefreshGuard#refreshIfNeeded} synchronously on
 * the {@code interceptCall}/{@code start} hot path. {@link GrpcAuthzClient}
 * wires this to a fallback of {@code RefreshGuard.cachedAccessToken()} then
 * {@code SessionState.cachedAccessToken()} — the guard's cache is empty
 * until the first refresh ever happens, so a call made immediately after
 * {@code login()} (before any refresh) still needs to fall back to the
 * cookie-jar-backed session token, exactly as the REST {@code AuthInterceptor}
 * does.
 */
public final class AuthClientInterceptor implements ClientInterceptor {

    /** Default {@code CheckAccess} per-call deadline (Assumption A4, D-12) — overridable via
     * {@code stub.withDeadlineAfter(...)} at the call site. */
    public static final Duration CHECK_ACCESS_DEADLINE = Duration.ofMillis(3000);

    /** Default {@code BatchCheckAccess} per-call deadline (Assumption A4, D-12) — overridable via
     * {@code stub.withDeadlineAfter(...)} at the call site. */
    public static final Duration BATCH_CHECK_ACCESS_DEADLINE = Duration.ofMillis(10_000);

    /** Default {@code GetUserInfo} per-call deadline (CONTRACT.md &sect;1.1, D-12) — a small
     * single-lookup RPC like {@code CheckAccess}, overridable via
     * {@code stub.withDeadlineAfter(...)} at the call site. */
    public static final Duration USER_INFO_DEADLINE = Duration.ofMillis(3000);

    private static final Metadata.Key<String> AUTHORIZATION_KEY =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
    private static final Metadata.Key<String> TENANT_KEY =
            Metadata.Key.of("x-tenant-id", Metadata.ASCII_STRING_MARSHALLER);

    /**
     * Whether the session the message's ids came from is still current (CONTRACT.md &sect;27.4
     * rule 3); when it is not, the call is refused here. Asked after the token is read, so a token
     * of a later session is never sent with an earlier session's ids.
     */
    static final CallOptions.Key<java.util.function.BooleanSupplier> SAME_SESSION =
            CallOptions.Key.create("io.axiam.sdk.same-session");

    private final Supplier<@Nullable String> tokenAccessor;
    private final String tenantId;

    /**
     * Creates an interceptor that injects the {@code authorization} bearer token
     * and {@code x-tenant-id} metadata on every outgoing gRPC call.
     *
     * @param tokenAccessor a non-blocking accessor for the currently cached access token
     *                      ({@code null} when none is available yet) — MUST NOT acquire
     *                      {@link RefreshGuard}'s lock or perform I/O
     * @param tenantId      the client's configured tenant identifier
     *                      (CONTRACT.md &sect;5), injected as {@code x-tenant-id}
     *                      metadata on every call — mirrors the REST
     *                      {@code X-Tenant-Id} header's use of the raw
     *                      configured value
     */
    public AuthClientInterceptor(Supplier<@Nullable String> tokenAccessor, String tenantId) {
        this.tokenAccessor = tokenAccessor;
        this.tenantId = tenantId;
    }

    @Override
    public <ReqT, RespT> ClientCall<ReqT, RespT> interceptCall(
            MethodDescriptor<ReqT, RespT> method, CallOptions callOptions, Channel next) {
        ClientCall<ReqT, RespT> call = next.newCall(method, callOptions);
        return new ForwardingClientCall.SimpleForwardingClientCall<>(call) {
            // set when the call was refused here: the wrapped call is never started
            private volatile boolean refused;

            @Override
            public void start(Listener<RespT> responseListener, Metadata headers) {
                // Non-blocking read — NEVER refreshGuard.refreshIfNeeded()
                // synchronously on this hot path (mirrors the REST AuthInterceptor and
                // sdks/go/grpc/interceptor.go's TokenFunc discipline).
                String token = tokenAccessor.get();
                java.util.function.BooleanSupplier same = callOptions.getOption(SAME_SESSION);
                if (same != null && !same.getAsBoolean()) {
                    refused = true;
                    responseListener.onClose(Status.UNAUTHENTICATED.withDescription(
                            "the session changed; the call was not sent"), new Metadata());
                    return;
                }
                if (token != null) {
                    headers.put(AUTHORIZATION_KEY, "Bearer " + token);
                } else if (!headers.containsKey(AUTHORIZATION_KEY)) {
                    // The server refuses every call without a bearer token, with a client
                    // certificate too: fail here and send nothing.
                    refused = true;
                    responseListener.onClose(Status.UNAUTHENTICATED.withDescription(
                            "no access token is available; the call was not sent"), new Metadata());
                    return;
                }
                headers.put(TENANT_KEY, tenantId);
                super.start(responseListener, headers);
            }

            @Override
            public void request(int numMessages) {
                if (!refused) {
                    super.request(numMessages);
                }
            }

            @Override
            public void sendMessage(ReqT message) {
                if (!refused) {
                    super.sendMessage(message);
                }
            }

            @Override
            public void halfClose() {
                if (!refused) {
                    super.halfClose();
                }
            }

            @Override
            public void cancel(@Nullable String message, @Nullable Throwable cause) {
                if (!refused) {
                    super.cancel(message, cause);
                }
            }
        };
    }

    // ------------------------------------------------------------------
    // Strict-TLS ManagedChannel construction (D-11, T-20-01) — system trust
    // store + optional customCa, never a bypass. Mirrors
    // io.axiam.sdk.AxiamClient's composite trust-manager approach (&sect;6);
    // duplicated here (rather than shared) so the grpc/ package stays
    // independently buildable without a REST-package dependency, matching
    // the same isolation sdks/go/grpc and sdks/python's grpc subpackage keep
    // from their respective REST transports.
    // ------------------------------------------------------------------

    /**
     * Returns a {@code NettyChannelBuilder} for {@code target} (a plain
     * {@code host:port} gRPC target, e.g. {@code "dns:///localhost:9443"} —
     * distinct from the SDK's REST {@code baseUrl}, since AXIAM's gRPC
     * {@code AuthorizationService} listens on its own port) configured with
     * strict TLS (system trust store, plus {@code customCaPem} when
     * supplied). Callers still need to call {@code .intercept(...)} and
     * {@code .build()} themselves.
     *
     * @param target      a plain {@code host:port} gRPC target (e.g.
     *                    {@code "dns:///localhost:9443"})
     * @param customCaPem optional PEM-encoded custom CA (&sect;6) to trust in
     *                    addition to the system trust store, or {@code null}
     * @return a {@code NettyChannelBuilder} configured with strict TLS, not yet
     *         built (caller still adds the interceptor and calls {@code .build()})
     */
    public static NettyChannelBuilder channelBuilder(String target, byte @Nullable [] customCaPem) {
        return channelBuilder(target, customCaPem, null, null);
    }

    /**
     * mTLS overload of {@link #channelBuilder(String, byte[])} (CONTRACT.md
     * &sect;6.1): identical strict-TLS server verification, additionally
     * presenting a client-side X.509 identity (PEM cert chain + PKCS#8 private
     * key) so the gRPC transport authenticates by client certificate, matching
     * the REST transport of the same {@code AxiamClient}. When
     * {@code clientCertPem}/{@code clientKeyPem} are {@code null} this behaves
     * exactly like {@link #channelBuilder(String, byte[])}.
     *
     * @param target        a plain {@code host:port} gRPC target (e.g.
     *                      {@code "dns:///localhost:9443"})
     * @param customCaPem   optional PEM-encoded custom CA (&sect;6) to trust in
     *                      addition to the system trust store, or {@code null}
     * @param clientCertPem optional PEM-encoded client certificate chain for
     *                      mTLS (leaf first), or {@code null} for no client cert
     * @param clientKeyPem  the PEM-encoded PKCS#8 private key matching
     *                      {@code clientCertPem}, or {@code null}
     * @return a {@code NettyChannelBuilder} configured with strict TLS (and the
     *         client identity when supplied), not yet built (caller still adds
     *         the interceptor and calls {@code .build()})
     */
    public static NettyChannelBuilder channelBuilder(String target, byte @Nullable [] customCaPem,
                                                     byte @Nullable [] clientCertPem,
                                                     byte @Nullable [] clientKeyPem) {
        SslContext sslContext = buildSslContext(customCaPem, clientCertPem, clientKeyPem).context();
        return NettyChannelBuilder.forTarget(HttpsOnly.grpcTarget(target))
                .sslContext(sslContext);
    }

    // ------------------------------------------------------------------
    // CONTRACT.md §6.2 (contract 1.70): post-quantum key exchange.
    //
    // grpc-netty-shaded runs TLS over its bundled BoringSSL wherever the native library loads
    // (Linux, macOS and Windows on x86-64 and ARM64), and over the JDK's JSSE elsewhere.
    // BoringSSL supports X25519MLKEM768 but does not offer it by default, so the group list is set
    // on THIS SslContext (OpenSslContextOption.GROUPS), never process-wide. Should a BoringSSL
    // build refuse the list, the context is rebuilt with BoringSSL's own defaults: classical,
    // and the capability query says so. On the JDK provider the group is put first per engine,
    // where the JDK supports it.
    // ------------------------------------------------------------------

    /** The group list offered over BoringSSL: the hybrid group first, then BoringSSL's own defaults. */
    private static final String[] PQ_GROUPS = {"X25519MLKEM768", "X25519", "P-256", "P-384"};

    /**
     * CONTRACT.md &sect;6.2 rule 4, gRPC: whether a channel built by {@link #channelBuilder} offers
     * the hybrid post-quantum group {@code X25519MLKEM768} first in this runtime.
     *
     * <p>Derived from the TLS stack Netty actually uses here: true over the bundled BoringSSL when
     * it accepts the group list, and over the JDK provider when the JDK's JSSE supports the group
     * (JDK 27 and later, and the JDK 25 updates that carry the backport). False otherwise, in which
     * case the channel's handshakes are classical and nothing fails. A channel the caller built
     * themselves is the caller's and is not described here. No network I/O; the answer is computed
     * once, by building (not connecting) a context.
     *
     * @return true when SDK-built gRPC channels offer the group
     */
    public static boolean postQuantumKexAvailable() {
        return PostQuantumKexHolder.AVAILABLE;
    }

    /** Computed once: the native library and the JDK do not change under a running process. */
    private static final class PostQuantumKexHolder {
        static final boolean AVAILABLE = buildSslContext(null, null, null).offersPostQuantumKex();
    }

    /**
     * The key-exchange group a gRPC call's TLS session negotiated, as its IANA {@code NamedGroup}
     * name ({@code "X25519MLKEM768"}, {@code "x25519"}, {@code "secp256r1"}, ...), or
     * {@code "unknown"} when the TLS stack does not name it (the JDK provider has no API for it).
     * CONTRACT.md &sect;6.2 rule 5; diagnostic only.
     *
     * @param session the call's TLS session ({@code Grpc.TRANSPORT_ATTR_SSL_SESSION}), or null
     * @return the negotiated group, or null when there is no session
     */
    static @Nullable String negotiatedGroup(@Nullable SSLSession session) {
        if (session == null) {
            return null;
        }
        String group = session instanceof OpenSslSession openSsl ? openSsl.getNamedGroup() : null;
        if (group == null || group.isEmpty()) {
            return "unknown";
        }
        // BoringSSL names the classical groups its own way; the contract speaks IANA names.
        return switch (group.toUpperCase(Locale.ROOT)) {
            case "X25519" -> "x25519";
            case "X448" -> "x448";
            case "P-256", "SECP256R1", "PRIME256V1" -> "secp256r1";
            case "P-384", "SECP384R1" -> "secp384r1";
            case "P-521", "SECP521R1" -> "secp521r1";
            case "X25519MLKEM768" -> "X25519MLKEM768";
            default -> group;
        };
    }

    /** A built context and whether it offers the hybrid group. */
    private record BuiltContext(SslContext context, boolean offersPostQuantumKex) {
    }

    private static BuiltContext buildSslContext(byte @Nullable [] customCaPem,
                                                byte @Nullable [] clientCertPem,
                                                byte @Nullable [] clientKeyPem) {
        X509TrustManager trustManager = buildTrustManager(customCaPem);
        SslContext offering = null;
        try {
            offering = newSslContextBuilder(trustManager, clientCertPem, clientKeyPem)
                    .option(OpenSslContextOption.GROUPS, PQ_GROUPS.clone())
                    .build();
        } catch (SSLException | RuntimeException e) {
            // This BoringSSL refused the group list (or the material is bad, which the classical
            // build below reports with its own error): fall back to the provider's defaults.
        }
        if (offering instanceof ReferenceCountedOpenSslContext) {
            return new BuiltContext(offering, true);
        }
        if (offering instanceof JdkSslContext jdk
                && io.axiam.sdk.internal.PostQuantumTls.offers(jdk.context())) {
            // The JDK provider ignores OpenSslContextOption.GROUPS; set the groups per engine.
            return new BuiltContext(new JdkOfferingSslContext(jdk), true);
        }
        if (offering != null) {
            return new BuiltContext(offering, false);
        }
        try {
            return new BuiltContext(newSslContextBuilder(trustManager, clientCertPem, clientKeyPem).build(), false);
        } catch (SSLException | RuntimeException e) {
            // SSLException from context build; RuntimeException (e.g. Netty's
            // IllegalArgumentException) from parsing a malformed client cert/key
            // PEM — §6.1 rule 1: surface either as a clear error at construction.
            throw new NetworkError("failed to initialize gRPC TLS context: " + e.getMessage(), e);
        }
    }

    private static SslContextBuilder newSslContextBuilder(X509TrustManager trustManager,
                                                          byte @Nullable [] clientCertPem,
                                                          byte @Nullable [] clientKeyPem) throws SSLException {
        var sslBuilder = GrpcSslContexts.forClient()
                .trustManager(trustManager)
                // §6.3: TLS 1.3 only, on this context (BoringSSL or the JDK provider alike).
                .protocols(io.axiam.sdk.internal.TlsSupport.tls13Only());
        // §6.1: add the client identity (PEM cert chain + PKCS#8 key) as a
        // Netty keyManager when configured — server verification (above) is
        // unchanged. Kept separate from the trust-manager path so CI
        // TLS-bypass gates are not tripped.
        if (clientCertPem != null && clientKeyPem != null) {
            sslBuilder.keyManager(new ByteArrayInputStream(clientCertPem),
                    new ByteArrayInputStream(clientKeyPem));
        }
        return sslBuilder;
    }

    /** Netty's JDK provider: puts X25519MLKEM768 first on each engine this context creates. */
    private static final class JdkOfferingSslContext extends DelegatingSslContext {
        private final String @Nullable [] supported;

        JdkOfferingSslContext(JdkSslContext ctx) {
            super(ctx);
            this.supported = ctx.context().getSupportedSSLParameters().getNamedGroups();
        }

        @Override
        protected void initEngine(SSLEngine engine) {
            io.axiam.sdk.internal.PostQuantumTls.configure(engine, supported);
        }
    }

    private static X509TrustManager buildTrustManager(byte @Nullable [] customCaPem) {
        try {
            TrustManagerFactory systemTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            systemTmf.init((KeyStore) null);
            X509ExtendedTrustManager systemTm = firstX509(systemTmf.getTrustManagers());

            if (customCaPem == null || customCaPem.length == 0) {
                return systemTm;
            }

            // Every certificate of the bundle, via the one parser REST, JWKS and gRPC share.
            KeyStore customStore = io.axiam.sdk.internal.TlsSupport.customCaStore(customCaPem);

            TrustManagerFactory customTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            customTmf.init(customStore);
            X509ExtendedTrustManager customTm = firstX509(customTmf.getTrustManagers());

            return new CompositeX509TrustManager(systemTm, customTm);
        } catch (GeneralSecurityException e) {
            // §6: a non-PEM/invalid custom CA MUST return a clear error at construction time.
            throw new NetworkError("invalid custom CA PEM: " + e.getMessage(), e);
        }
    }

    // Netty's OpenSSL provider (with gRPC >= 1.85 enabling HTTPS endpoint identification) rejects
    // a plain X509TrustManager on JDKs where its reflective wrapper no longer works (JDK 25+), so
    // only X509ExtendedTrustManager instances are accepted — SunJSSE's default always is one.
    private static X509ExtendedTrustManager firstX509(TrustManager[] tms) {
        for (TrustManager tm : tms) {
            if (tm instanceof X509ExtendedTrustManager x509) {
                return x509;
            }
        }
        throw new IllegalStateException("no X509ExtendedTrustManager found in the default TrustManagerFactory");
    }

    /** Server certs are accepted if EITHER the system trust store OR the custom CA validates
     * the chain — strict: never silently bypasses on a first-manager failure. Extends
     * {@link X509ExtendedTrustManager} so the Socket/SSLEngine overloads reach the delegates,
     * which then also enforce endpoint identification (hostname verification). */
    private static final class CompositeX509TrustManager extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager primary;
        private final X509ExtendedTrustManager secondary;

        CompositeX509TrustManager(X509ExtendedTrustManager primary, X509ExtendedTrustManager secondary) {
            this.primary = primary;
            this.secondary = secondary;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            primary.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            primary.checkClientTrusted(chain, authType, socket);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            primary.checkClientTrusted(chain, authType, engine);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            checkEither(tm -> tm.checkServerTrusted(chain, authType));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkEither(tm -> tm.checkServerTrusted(chain, authType, socket));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkEither(tm -> tm.checkServerTrusted(chain, authType, engine));
        }

        private void checkEither(ServerCheck check) throws CertificateException {
            try {
                check.run(primary);
            } catch (CertificateException primaryFailure) {
                check.run(secondary);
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

        @FunctionalInterface
        private interface ServerCheck {
            void run(X509ExtendedTrustManager tm) throws CertificateException;
        }
    }
}
