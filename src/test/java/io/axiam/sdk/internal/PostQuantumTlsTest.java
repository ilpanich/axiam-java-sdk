package io.axiam.sdk.internal;

import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;6.2 and &sect;6.3: the JSSE wrapper behind the REST, JWKS and AMQP transports, exercised in
 * every runtime. {@link PostQuantumTls#wrap} is driven with classical group names so the per-socket
 * and per-engine plumbing is covered on a JDK without ML-KEM too; the runtime-dependent decision
 * ({@link PostQuantumTls#offering}) is covered end to end by {@code PostQuantumKexTest}.
 */
class PostQuantumTlsTest {

    private static final String[] GROUPS = {"secp384r1", "x25519"};
    private static final String[] TLS13 = {"TLSv1.3"};

    private static SSLContext jsse() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, null, null);
        return ctx;
    }

    private static boolean runtimeSupportsHybrid(SSLContext ctx) {
        return Arrays.asList(ctx.getSupportedSSLParameters().getNamedGroups()).contains(PostQuantumTls.HYBRID_GROUP);
    }

    @Test
    void preferredGroupsPutTheHybridFirstAndKeepTheClassicalOnes() {
        assertArrayEquals(new String[] {"X25519MLKEM768", "x25519", "secp256r1"},
                PostQuantumTls.preferredGroups(new String[] {"x25519", "X25519MLKEM768", "secp256r1"}, null));
        assertArrayEquals(new String[] {"X25519MLKEM768", "x25519", "secp256r1", "secp384r1"},
                PostQuantumTls.preferredGroups(null, null));
        assertArrayEquals(new String[] {"X25519MLKEM768", "x25519", "secp256r1", "secp384r1"},
                PostQuantumTls.preferredGroups(new String[0], new String[0]));
    }

    /** §6.2 rule 7 (contract 1.75): the default order where the provider has the further groups. */
    @Test
    void theFurtherHybridGroupsFollowTheFirstAndNoPureMlKemIsOffered() {
        String[] supported = {"x25519", "MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"};
        assertArrayEquals(
                new String[] {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1"},
                PostQuantumTls.preferredGroups(
                        new String[] {"X25519MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "x25519", "secp256r1"},
                        supported));
    }

    @Test
    void offeringFollowsTheRuntime() throws Exception {
        SSLContext ctx = jsse();
        SSLContext offering = PostQuantumTls.offering(ctx);
        assertEquals(runtimeSupportsHybrid(ctx), PostQuantumTls.offers(ctx));
        assertEquals(runtimeSupportsHybrid(ctx), PostQuantumTls.offers(offering));
        assertSame(offering, PostQuantumTls.offering(offering), "never wrapped twice");
        // §6.3: TLS 1.3 only in every runtime, whether or not the hybrid group is offered.
        assertArrayEquals(TLS13, offering.getDefaultSSLParameters().getProtocols());
        assertArrayEquals(TLS13, ((SSLSocket) offering.getSocketFactory().createSocket()).getSSLParameters().getProtocols());
        assertArrayEquals(TLS13, offering.createSSLEngine("localhost", 443).getSSLParameters().getProtocols());
        if (PostQuantumTls.offers(offering)) {
            assertEquals(PostQuantumTls.HYBRID_GROUP, offering.getDefaultSSLParameters().getNamedGroups()[0]);
            assertEquals(PostQuantumTls.HYBRID_GROUP,
                    ((SSLSocket) offering.getSocketFactory().createSocket()).getSSLParameters().getNamedGroups()[0]);
        }
    }

    @Test
    void configureEngineFollowsTheRuntime() throws Exception {
        SSLContext ctx = jsse();
        SSLEngine engine = ctx.createSSLEngine("localhost", 443);
        boolean configured = PostQuantumTls.configure(engine, ctx.getSupportedSSLParameters().getNamedGroups());
        assertEquals(runtimeSupportsHybrid(ctx), configured);
        if (configured) {
            assertEquals(PostQuantumTls.HYBRID_GROUP, engine.getSSLParameters().getNamedGroups()[0]);
        }
    }

    @Test
    void theWrapperSetsTheGroupsOnEverySocketAndEngineItCreates() throws Exception {
        SSLContext delegate = jsse();
        SSLContext wrapped = PostQuantumTls.wrap(delegate, GROUPS);
        assertTrue(PostQuantumTls.offers(wrapped));
        assertEquals(delegate.getProvider(), wrapped.getProvider());
        assertEquals(delegate.getProtocol(), wrapped.getProtocol());

        assertArrayEquals(GROUPS, wrapped.getDefaultSSLParameters().getNamedGroups());
        assertArrayEquals(GROUPS, wrapped.createSSLEngine().getSSLParameters().getNamedGroups());
        assertArrayEquals(GROUPS, wrapped.createSSLEngine("localhost", 443).getSSLParameters().getNamedGroups());
        assertArrayEquals(TLS13, wrapped.createSSLEngine().getSSLParameters().getProtocols());
        assertNotNull(wrapped.getSupportedSSLParameters().getNamedGroups());
        assertSame(delegate.getClientSessionContext(), wrapped.getClientSessionContext());
        assertSame(delegate.getServerSessionContext(), wrapped.getServerSessionContext());
        assertNotNull(wrapped.getServerSocketFactory());

        SSLSocketFactory factory = wrapped.getSocketFactory();
        assertArrayEquals(delegate.getSocketFactory().getDefaultCipherSuites(), factory.getDefaultCipherSuites());
        assertArrayEquals(delegate.getSocketFactory().getSupportedCipherSuites(), factory.getSupportedCipherSuites());

        try (ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            InetAddress loopback = InetAddress.getLoopbackAddress();
            int port = listener.getLocalPort();
            for (Socket s : List.of(
                    factory.createSocket(),
                    factory.createSocket(loopback.getHostAddress(), port),
                    factory.createSocket(loopback.getHostAddress(), port, loopback, 0),
                    factory.createSocket(loopback, port),
                    factory.createSocket(loopback, port, loopback, 0),
                    factory.createSocket(new Socket(loopback, port), "localhost", port, true))) {
                try (s) {
                    assertArrayEquals(GROUPS, ((SSLSocket) s).getSSLParameters().getNamedGroups());
                    assertArrayEquals(TLS13, ((SSLSocket) s).getSSLParameters().getProtocols());
                }
            }
        }
    }

    @Test
    void withoutTheHybridGroupTheWrapperKeepsTheProvidersGroupsAndTheTls13Floor() throws Exception {
        SSLContext delegate = jsse();
        SSLContext wrapped = PostQuantumTls.wrap(delegate, null);
        assertFalse(PostQuantumTls.offers(wrapped));
        assertArrayEquals(delegate.getDefaultSSLParameters().getNamedGroups(),
                wrapped.getDefaultSSLParameters().getNamedGroups());
        assertArrayEquals(TLS13, wrapped.getDefaultSSLParameters().getProtocols());
        assertArrayEquals(TLS13, ((SSLSocket) wrapped.getSocketFactory().createSocket()).getSSLParameters().getProtocols());
        assertArrayEquals(TLS13, wrapped.createSSLEngine().getSSLParameters().getProtocols());
    }

    @Test
    void reInitialisingTheWrapperReachesTheDelegate() throws Exception {
        SSLContext delegate = SSLContext.getInstance("TLS");
        SSLContext wrapped = PostQuantumTls.wrap(delegate, GROUPS);
        wrapped.init(null, null, null);
        assertNotNull(delegate.getSocketFactory(), "the delegate is initialised through the wrapper");
    }
}
