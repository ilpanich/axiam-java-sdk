package io.axiam.sdk.internal;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import org.jspecify.annotations.Nullable;

/**
 * CONTRACT.md &sect;6.2 (contract 1.70): offer the hybrid post-quantum group
 * {@value #HYBRID_GROUP} first on the JDK (JSSE) TLS contexts this SDK creates.
 *
 * <p>Used by the REST transport ({@code AxiamClient}'s OkHttp client), the JWKS fetch and the AMQP
 * broker connection ({@code ReactorConnections}, through {@link TlsSupport#sslContext}). The gRPC
 * transport runs on Netty, usually over BoringSSL, and is configured in
 * {@code grpc.AuthClientInterceptor}; when Netty falls back to the JDK provider it uses
 * {@link #configure(SSLEngine, String[])} from here.
 *
 * <p>The same wrapper also carries the CONTRACT.md &sect;6.3 (contract 1.73) floor: every socket and
 * engine it hands out has its {@link SSLParameters#setProtocols protocols} set to
 * {@link TlsSupport#TLS_1_3} alone, whether or not the runtime offers the hybrid group, so a peer that
 * speaks only TLS 1.2 or older fails the handshake.
 *
 * <h2>Only the SDK's own contexts</h2>
 *
 * <p>Nothing here touches process-global TLS state (&sect;6.2 rule 3): no {@code jdk.tls.namedGroups}
 * or any other system or security property, no {@code SSLContext.setDefault}, no provider
 * registration. {@link #offering(SSLContext)} wraps a context the SDK has just built, and every
 * socket and engine that wrapper hands out has its own {@link SSLParameters#setNamedGroups named
 * groups} set: {@value #HYBRID_GROUP} first, then {@code SecP256r1MLKEM768} and
 * {@code SecP384r1MLKEM1024} where the provider supports them, then the runtime's own enabled
 * groups in their own order (X25519, P-256, P-384, ...), so the classical groups stay offered as fallbacks (rule 1) and a
 * server that does not pick the hybrid group still completes the handshake (rule 2).
 *
 * <h2>Where the runtime cannot</h2>
 *
 * <p>Whether the group is offered is read from the context itself: its provider must list
 * {@value #HYBRID_GROUP} among its supported named groups. SunJSSE does on JDK 27 and later, and on
 * the JDK 25 updates that carry the backport; it does not on JDK 21 or 26. Where it is absent,
 * {@link #offering(SSLContext)} leaves the named groups as they are (the TLS 1.3 floor still
 * applies), the handshake is classical, and {@link #offers(SSLContext)} answers {@code false}.
 * Nothing fails.
 */
public final class PostQuantumTls {

    /** The hybrid key-exchange group (IANA {@code NamedGroup} 0x11EC), by its JSSE and IANA name. */
    public static final String HYBRID_GROUP = "X25519MLKEM768";

    /**
     * The further hybrid groups (&sect;6.2 rule 7, contract 1.75), for a peer limited to the NIST
     * curves; offered after {@link #HYBRID_GROUP} where the provider supports them (JDK 27).
     */
    private static final List<String> FURTHER_HYBRID_GROUPS = List.of("SecP256r1MLKEM768", "SecP384r1MLKEM1024");

    private PostQuantumTls() {
    }

    /**
     * Whether TLS connections made from {@code context} by this SDK offer {@value #HYBRID_GROUP}.
     *
     * <p>Derived from the context's provider, not from a version table: true exactly when the
     * provider lists the group among its supported named groups. No network I/O.
     *
     * @param context an initialized TLS context
     * @return true when the group is offered (first) on this context's connections
     */
    public static boolean offers(SSLContext context) {
        if (context instanceof Offering offering) {
            return offering.groups != null;
        }
        return supports(context);
    }

    /**
     * Returns a context whose sockets and engines speak TLS 1.3 only (&sect;6.3) and offer
     * {@value #HYBRID_GROUP} first where the context's provider supports the group (&sect;6.2).
     *
     * <p>{@code context} is not modified, and nothing global is: the returned wrapper configures
     * each socket or engine it creates, and only those. Below the runtime floor for the hybrid group
     * the wrapper leaves the named groups as they are and still enforces the protocol floor.
     *
     * @param context an initialized TLS context the SDK created itself
     * @return the wrapper ({@code context} itself when it already is one)
     */
    public static SSLContext offering(SSLContext context) {
        if (context instanceof Offering) {
            return context;
        }
        return wrap(context, supports(context)
                ? preferredGroups(context.getDefaultSSLParameters().getNamedGroups(),
                        context.getSupportedSSLParameters().getNamedGroups())
                : null);
    }

    /**
     * The wrapper itself, with an explicit group list ({@code null}: the provider's own groups);
     * {@link #offering} decides which.
     */
    static SSLContext wrap(SSLContext context, String @Nullable [] groups) {
        String[] copy = groups == null ? null : groups.clone();
        return new Offering(new OfferingSpi(context, copy), context, copy);
    }

    /**
     * Puts {@value #HYBRID_GROUP} first on one engine, when the engine's provider supports it.
     *
     * <p>For an engine created by a context the SDK does not otherwise wrap (Netty's JDK provider).
     * An engine whose enabled groups do not include the group is left as it is.
     *
     * @param engine    a client engine the SDK created, before its handshake
     * @param supported the named groups the engine's provider supports, or {@code null} if unknown
     * @return true when the group is now offered first on {@code engine}
     */
    public static boolean configure(SSLEngine engine, String @Nullable [] supported) {
        SSLParameters params = engine.getSSLParameters();
        String[] enabled = params.getNamedGroups();
        if (!contains(enabled, HYBRID_GROUP)) {
            return false;
        }
        params.setNamedGroups(preferredGroups(enabled, supported));
        engine.setSSLParameters(params);
        return true;
    }

    private static boolean supports(SSLContext context) {
        String[] supported;
        try {
            supported = context.getSupportedSSLParameters().getNamedGroups();
        } catch (RuntimeException e) {
            return false; // a provider that cannot say is a provider we cannot vouch for (rule 4)
        }
        return contains(supported, HYBRID_GROUP);
    }

    /**
     * {@link #HYBRID_GROUP}, then the further hybrid groups {@code supported} lists, then
     * {@code enabled} in its own order. Every classical group stays; a pure ML-KEM group, which has
     * no classical half, is never offered.
     */
    static String[] preferredGroups(String @Nullable [] enabled, String @Nullable [] supported) {
        List<String> out = new ArrayList<>();
        out.add(HYBRID_GROUP);
        FURTHER_HYBRID_GROUPS.stream().filter(group -> contains(supported, group)).forEach(out::add);
        if (enabled == null || enabled.length == 0) {
            // A provider that lists the group as supported but reports no enabled list: name the
            // classical fallbacks explicitly rather than offer the hybrid group alone (rule 1).
            out.addAll(List.of("x25519", "secp256r1", "secp384r1"));
            return out.toArray(new String[0]);
        }
        for (String g : enabled) {
            if (!contains(out.toArray(new String[0]), g) && !g.toUpperCase(Locale.ROOT).startsWith("MLKEM")) {
                out.add(g);
            }
        }
        return out.toArray(new String[0]);
    }

    private static boolean contains(String @Nullable [] groups, String wanted) {
        if (groups == null) {
            return false;
        }
        String w = wanted.toLowerCase(Locale.ROOT);
        return Arrays.stream(groups).anyMatch(g -> g.toLowerCase(Locale.ROOT).equals(w));
    }

    /** &sect;6.3: TLS 1.3 only; &sect;6.2: the hybrid group first, when this wrapper offers it. */
    private static void apply(SSLParameters params, String @Nullable [] groups) {
        params.setProtocols(TlsSupport.tls13Only());
        if (groups != null) {
            params.setNamedGroups(groups.clone());
        }
    }

    /** The wrapper type, so {@link #offers} and {@link #offering} recognise their own output. */
    private static final class Offering extends SSLContext {
        private final String @Nullable [] groups;

        Offering(OfferingSpi spi, SSLContext delegate, String @Nullable [] groups) {
            super(spi, delegate.getProvider(), delegate.getProtocol());
            this.groups = groups;
        }
    }

    /** Delegates to the SDK-built context, setting the protocols and named groups on everything it creates. */
    private static final class OfferingSpi extends SSLContextSpi {
        private final SSLContext delegate;
        private final String @Nullable [] groups;

        OfferingSpi(SSLContext delegate, String @Nullable [] groups) {
            this.delegate = delegate;
            this.groups = groups;
        }

        @Override
        protected void engineInit(KeyManager @Nullable [] km, TrustManager @Nullable [] tm,
                                  @Nullable SecureRandom sr) throws KeyManagementException {
            delegate.init(km, tm, sr);
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return new OfferingSocketFactory(delegate.getSocketFactory(), groups);
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return delegate.getServerSocketFactory();
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return configured(delegate.createSSLEngine());
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            return configured(delegate.createSSLEngine(host, port));
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return delegate.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return delegate.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            SSLParameters params = delegate.getDefaultSSLParameters();
            apply(params, groups);
            return params;
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }

        private SSLEngine configured(SSLEngine engine) {
            SSLParameters params = engine.getSSLParameters();
            apply(params, groups);
            engine.setSSLParameters(params);
            return engine;
        }
    }

    /** Sets the protocols and named groups on every client socket, before its (lazy) handshake. */
    private static final class OfferingSocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        private final String @Nullable [] groups;

        OfferingSocketFactory(SSLSocketFactory delegate, String @Nullable [] groups) {
            this.delegate = delegate;
            this.groups = groups;
        }

        private Socket configured(Socket socket) {
            if (socket instanceof SSLSocket ssl) {
                SSLParameters params = ssl.getSSLParameters();
                apply(params, groups);
                ssl.setSSLParameters(params);
            }
            return socket;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket() throws IOException {
            return configured(delegate.createSocket());
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
            return configured(delegate.createSocket(s, host, port, autoClose));
        }

        @Override
        public Socket createSocket(Socket s, InputStream consumed, boolean autoClose) throws IOException {
            return delegate.createSocket(s, consumed, autoClose); // server-side layering: not ours to shape
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return configured(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
            return configured(delegate.createSocket(host, port, localHost, localPort));
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            return configured(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
                throws IOException {
            return configured(delegate.createSocket(address, port, localAddress, localPort));
        }
    }
}
