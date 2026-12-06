package io.axiam.sdk;

import axiam.v1.AuthorizationServiceGrpc;
import axiam.v1.Authorization.CheckAccessRequest;
import io.axiam.sdk.grpc.AuthClientInterceptor;
import io.axiam.sdk.internal.TlsSupport;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslProvider;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract 1.71, CONTRACT.md &sect;34.15 clauses (d) and (e): ECDSA P-384 and P-521.
 *
 * <p>(d) A PEM PKCS#8 P-384 (MUST) or P-521 (SHOULD) private key loads as a &sect;6.1 client
 * identity and is <em>presented</em>: on REST (JDK TLS), on gRPC (Netty, the SDK's own
 * {@code channelBuilder}) and through {@link TlsSupport} (the AMQP path). (e) A server whose own
 * certificate is P-384 or P-521 under a CA of the same curve, trusted through {@code customCa},
 * is verified on REST; on gRPC a P-384 chain is, and a P-521 one is not (see
 * {@link #grpcVerifiesAP384ServerChainButNotAP521One()}). Each handshake runs against a local
 * server that requires a client certificate issued by that CA, so it completes only when the SDK
 * signs with the ECDSA key.
 *
 * <p>The PKI is generated at test time into a JUnit temporary directory (deleted afterwards) with
 * the {@code openssl} binary, so the PEM PKCS#8 keys are exactly what an operator's tooling
 * writes and the SDK's PEM-loading path is exercised; no key material is committed. For each
 * curve: a CA, and under it a client leaf (clientAuth) and a server leaf (serverAuth, SAN
 * {@code DNS:localhost, IP:127.0.0.1}), signed with SHA-384 (P-384) or SHA-512 (P-521). Without
 * {@code openssl} on the PATH the class is skipped.
 */
class Contract171EcdsaTlsTest {

    @TempDir
    static Path pki;

    @BeforeAll
    static void generatePki() throws Exception {
        Assumptions.assumeTrue(opensslAvailable(), "the openssl binary is not on the PATH");
        for (String curve : new String[] {"384", "521"}) {
            String digest = curve.equals("384") ? "-sha384" : "-sha512";
            String ca = "ca-p" + curve;
            genKey(curve, ca + ".key");
            openssl("req", "-x509", "-new", "-key", ca + ".key", digest, "-days", "2",
                    "-subj", "/CN=axiam-test-ca-p" + curve,
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", ca + ".crt");
            for (String role : new String[] {"client", "server"}) {
                String leaf = role + "-p" + curve;
                genKey(curve, leaf + ".key");
                openssl("req", "-new", "-key", leaf + ".key", "-subj", "/CN=axiam-test-" + leaf,
                        "-out", leaf + ".csr");
                String ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                        + (role.equals("server")
                                ? "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
                                : "extendedKeyUsage=clientAuth\n");
                Files.writeString(pki.resolve(leaf + ".ext"), ext);
                openssl("x509", "-req", "-in", leaf + ".csr", "-CA", ca + ".crt", "-CAkey", ca + ".key",
                        "-CAcreateserial", "-days", "2", digest, "-extfile", leaf + ".ext", "-out", leaf + ".crt");
            }
        }
    }

    private static void genKey(String curve, String out) throws Exception {
        // genpkey writes PKCS#8 (-----BEGIN PRIVATE KEY-----), the form §6.1 specifies.
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-" + curve, "-out", out);
    }

    private static boolean opensslAvailable() {
        try {
            Process p = new ProcessBuilder("openssl", "version").redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            return p.waitFor() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static void openssl(String... args) throws Exception {
        String[] cmd = new String[args.length + 1];
        cmd[0] = "openssl";
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).directory(pki.toFile()).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IOException("openssl " + args[0] + " failed: " + output);
        }
    }

    @ParameterizedTest(name = "P-{0}")
    @ValueSource(strings = {"384", "521"})
    void restPresentsAnEcdsaClientIdentityAndVerifiesAnEcdsaServerChain(String curve) throws Exception {
        byte[] ca = fixture("ca-p" + curve + ".crt");
        try (MockWebServer mockServer = new MockWebServer()) {
            mockServer.useHttps(serverContext(curve).getSocketFactory(), false);
            mockServer.requireClientAuth();
            mockServer.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "application/json")
                    .setBody("{\"allowed\":true}"));

            try (AxiamClient client = AxiamClient.builder("https://127.0.0.1:" + mockServer.getPort(), "acme")
                    .customCa(ca)
                    .clientCertificate(fixture("client-p" + curve + ".crt"), fixture("client-p" + curve + ".key"))
                    .build()) {
                assertTrue(client.checkAccess("read", "documents/1").allowed());
            }

            RecordedRequest seen = mockServer.takeRequest(5, TimeUnit.SECONDS);
            assertNotNull(seen);
            assertNotNull(seen.getHandshake());
            X509Certificate presented = (X509Certificate) seen.getHandshake().peerCertificates().get(0);
            assertEquals("CN=axiam-test-client-p" + curve, presented.getSubjectX500Principal().getName(),
                    "the server must have seen the P-" + curve + " client certificate");
        }
    }

    /**
     * gRPC presents a P-384 or P-521 client identity (d). The server chain is P-384 in both cases,
     * because the gRPC stack cannot verify a P-521 one (below).
     */
    @ParameterizedTest(name = "P-{0} client")
    @ValueSource(strings = {"384", "521"})
    void grpcPresentsAnEcdsaClientIdentity(String curve) throws Exception {
        assertEquals(Status.Code.UNIMPLEMENTED, grpcHandshake("384", curve).getCode(),
                "the mutual-TLS handshake must complete");
    }

    /**
     * (e) on gRPC: a P-384 server chain verifies; a P-521 one does not. The gRPC transport runs on
     * Netty's OpenSSL engine, which grpc-netty-shaded backs with BoringSSL, and BoringSSL's
     * ClientHello does not offer {@code ecdsa_secp521r1_sha512}: a P-521 server has nothing it can
     * sign its CertificateVerify with, and the handshake fails. Netty exposes no option to change
     * BoringSSL's verification preferences. This pins the limitation the README records, so a
     * dependency update that lifts it turns this test red and the README can be corrected.
     */
    @org.junit.jupiter.api.Test
    void grpcVerifiesAP384ServerChainButNotAP521One() throws Exception {
        assertEquals(Status.Code.UNIMPLEMENTED, grpcHandshake("384", "384").getCode());
        assertEquals(Status.Code.UNAVAILABLE, grpcHandshake("521", "384").getCode(),
                "BoringSSL is not expected to verify a P-521 server; if it now does, update the README");
    }

    /**
     * One call through the SDK's own gRPC {@code channelBuilder} to a server that requires a client
     * certificate. The server registers no service, so a completed handshake answers
     * UNIMPLEMENTED; a refused identity or an unverified server chain is UNAVAILABLE. The test
     * server runs on the JDK provider, which signs and verifies P-521, so the result measures the
     * SDK's side alone.
     */
    private static Status grpcHandshake(String serverCurve, String clientCurve) throws Exception {
        Server server;
        try (InputStream chain = stream("server-p" + serverCurve + ".crt");
             InputStream key = stream("server-p" + serverCurve + ".key");
             InputStream trusted = stream("ca-p" + clientCurve + ".crt")) {
            server = NettyServerBuilder.forPort(0)
                    .sslContext(GrpcSslContexts.configure(SslContextBuilder.forServer(chain, key), SslProvider.JDK)
                            .trustManager(trusted)
                            .clientAuth(ClientAuth.REQUIRE)
                            .build())
                    .build()
                    .start();
        }
        ManagedChannel channel = AuthClientInterceptor.channelBuilder(
                        "dns:///localhost:" + server.getPort(),
                        fixture("ca-p" + serverCurve + ".crt"),
                        fixture("client-p" + clientCurve + ".crt"),
                        fixture("client-p" + clientCurve + ".key"))
                .build();
        try {
            StatusRuntimeException e = org.junit.jupiter.api.Assertions.assertThrows(
                    StatusRuntimeException.class,
                    () -> AuthorizationServiceGrpc.newBlockingStub(channel)
                            .withDeadlineAfter(10, TimeUnit.SECONDS)
                            .checkAccess(CheckAccessRequest.getDefaultInstance()));
            return e.getStatus();
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
            server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @ParameterizedTest(name = "P-{0}")
    @ValueSource(strings = {"384", "521"})
    void theAmqpPathLoadsAnEcdsaClientIdentity(String curve) throws Exception {
        KeyManager[] managers = TlsSupport.keyManagers(
                fixture("client-p" + curve + ".crt"), fixture("client-p" + curve + ".key"));
        assertNotNull(managers);
        javax.net.ssl.X509KeyManager x509 = (javax.net.ssl.X509KeyManager) managers[0];
        String[] aliases = x509.getClientAliases("EC", null);
        assertNotNull(aliases, "the key manager must offer the identity for an EC handshake");
        PrivateKey key = x509.getPrivateKey(aliases[0]);
        assertTrue(key instanceof ECPrivateKey, "an EC key, not a fallback: " + key);
        assertEquals(Integer.parseInt(curve), ((ECPrivateKey) key).getParams().getCurve().getField().getFieldSize());
    }

    // ------------------------------------------------------------------

    /** The local server: the curve's server leaf, and trust in only that curve's CA. */
    private static SSLContext serverContext(String curve) throws Exception {
        char[] pw = "changeit".toCharArray();
        Certificate leaf = cert(fixture("server-p" + curve + ".crt"));
        Certificate ca = cert(fixture("ca-p" + curve + ".crt"));

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("server", ecKey(fixture("server-p" + curve + ".key")), pw,
                new Certificate[] {leaf, ca});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, pw);

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);
        trustStore.setCertificateEntry("client-ca", ca);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    private static Certificate cert(byte[] pem) throws Exception {
        return CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem));
    }

    private static PrivateKey ecKey(byte[] pem) throws Exception {
        String body = new String(pem, java.nio.charset.StandardCharsets.US_ASCII)
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(body)));
    }

    private static InputStream stream(String name) throws IOException {
        return Files.newInputStream(pki.resolve(name));
    }

    private static byte[] fixture(String name) throws IOException {
        return Files.readAllBytes(pki.resolve(name));
    }
}
