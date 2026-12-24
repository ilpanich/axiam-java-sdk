package io.axiam.sdk;

import io.axiam.sdk.grpc.GrpcAuthzClient;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.internal.TlsSupport;
import io.axiam.sdk.reactor.ReactorConnections;
import io.axiam.sdk.testutil.OidcTestSupport;

import com.nimbusds.jwt.JWTClaimsSet;
import com.rabbitmq.client.ConnectionFactory;

import okhttp3.Request;
import okhttp3.Response;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * CONTRACT.md &sect;6.3 (contract 1.73): TLS 1.3 minimum, on every transport the SDK builds.
 *
 * <p>Per transport (REST over OkHttp/JSSE, gRPC over Netty, AMQP over the RabbitMQ client/JSSE, and
 * the JWKS fetch over {@code java.net.http}), against a local {@link GoTlsServer} trusted through
 * {@code customCa}: a server capped at TLS 1.2 is refused, and a TLS 1.3 server is accepted. The
 * server's own handshake report is the oracle. The &sect;6.2 "no global state" test in
 * {@link PostQuantumKexTest} covers rule 2, since the floor is set on the same per-client contexts.
 */
class Tls13MinimumTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000001";

    @BeforeAll
    static void buildServer() throws Exception {
        io.axiam.sdk.grpc.AuthClientInterceptor.postQuantumKexAvailable(); // load BoringSSL outside a deadline
        GoTlsServer.build();
    }

    // ------------------------------------------------------------------
    // REST
    // ------------------------------------------------------------------

    @Test
    void restRefusesATls12Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519", true);
             AxiamClient client = restClient(server)) {
            assertFalse(restGet(client, server), "the REST request must not complete over TLS 1.2");
            assertFalse(server.handshakeOutcome(), server.describe());
        }
    }

    @Test
    void restAcceptsATls13Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519");
             AxiamClient client = restClient(server)) {
            assertTrue(restGet(client, server));
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    private static AxiamClient restClient(GoTlsServer server) {
        return AxiamClient.builder("https://localhost:" + server.port, TENANT).customCa(server.caPem).build();
    }

    private static boolean restGet(AxiamClient client, GoTlsServer server) {
        Request request = new Request.Builder().url("https://localhost:" + server.port + "/").build();
        try (Response response = client.okHttpClient().newCall(request).execute()) {
            return response.code() == 200 && "ok".equals(response.body().string());
        } catch (IOException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------
    // gRPC
    // ------------------------------------------------------------------

    @Test
    void grpcRefusesATls12Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519", true);
             AxiamClient client = restClient(server);
             GrpcAuthzClient grpc = grpcClient(server, client)) {
            grpcCall(grpc);
            assertFalse(server.handshakeOutcome(), server.describe());
        }
    }

    @Test
    void grpcAcceptsATls13Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519");
             AxiamClient client = restClient(server);
             GrpcAuthzClient grpc = grpcClient(server, client)) {
            grpcCall(grpc);
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    private static GrpcAuthzClient grpcClient(GoTlsServer server, AxiamClient client) {
        client.session().adoptAccessToken(fakeAccessToken());
        return new GrpcAuthzClient("localhost:" + server.port, client.refreshGuard(), client.session(),
                server.caPem);
    }

    /** The server answers every call UNIMPLEMENTED; only the handshake is under test. */
    private static void grpcCall(GrpcAuthzClient grpc) {
        try {
            grpc.checkAccess("read", "11111111-1111-1111-1111-111111111111");
            fail("the test server answers every call UNIMPLEMENTED");
        } catch (RuntimeException expected) {
            // UNIMPLEMENTED after a completed handshake, UNAVAILABLE after a refused one: the server says which
        }
    }

    private static String fakeAccessToken() {
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        String header = b64.encodeToString("{\"alg\":\"EdDSA\"}".getBytes(StandardCharsets.UTF_8));
        String payload = b64.encodeToString(("{\"sub\":\"22222222-2222-2222-2222-222222222222\",\"tenant_id\":\""
                + TENANT + "\",\"org_id\":\"33333333-3333-3333-3333-333333333333\",\"exp\":"
                + (System.currentTimeMillis() / 1000 + 900) + "}").getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".fake-signature";
    }

    // ------------------------------------------------------------------
    // AMQP (the broker connection ReactorConnections builds)
    // ------------------------------------------------------------------

    @Test
    void amqpRefusesATls12Broker() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519", true)) {
            amqpConnect(server);
            assertFalse(server.handshakeOutcome(), server.describe());
        }
    }

    @Test
    void amqpAcceptsATls13Broker() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519")) {
            amqpConnect(server);
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    /** The server is not a broker: the AMQP exchange after the handshake fails either way. */
    private static void amqpConnect(GoTlsServer server) {
        ConnectionFactory factory =
                ReactorConnections.connectionFactory("amqps://localhost:" + server.port, server.caPem);
        factory.setAutomaticRecoveryEnabled(false);
        factory.setConnectionTimeout(5_000);
        factory.setHandshakeTimeout(5_000);
        try (var connection = factory.newConnection()) {
            fail("the test server is not an AMQP broker");
        } catch (Exception expected) {
            // a TLS failure, or a protocol failure after a completed handshake: the server says which
        }
    }

    // ------------------------------------------------------------------
    // JWKS fetch
    // ------------------------------------------------------------------

    @Test
    void jwksFetchRefusesATls12Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519", true)) {
            jwksFetch(server);
            assertFalse(server.handshakeOutcome(), server.describe());
        }
    }

    @Test
    void jwksFetchAcceptsATls13Server() throws Exception {
        try (GoTlsServer server = GoTlsServer.start("x25519")) {
            jwksFetch(server);
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    /** The server answers {@code ok}, not a JWKS: verification fails either way, after or without a handshake. */
    private static void jwksFetch(GoTlsServer server) throws Exception {
        String token = OidcTestSupport.signEdDsa(OidcTestSupport.generateEd25519KeyPair("k1"),
                new JWTClaimsSet.Builder().subject("user-1").claim("tenant_id", TENANT)
                        .expirationTime(new Date(System.currentTimeMillis() + 900_000)).build());
        try (JwksVerifier verifier = new JwksVerifier("https://localhost:" + server.port,
                JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience(), null, server.caPem, null, null)) {
            assertThrows(RuntimeException.class, () -> verifier.verifySignatureOnlyUnchecked(token));
        }
    }

    @Test
    void theTestServerReallyServesTls12WhenAsked() throws Exception {
        // Guards the refusal tests: a client without the SDK's floor completes the TLS 1.2 handshake.
        try (GoTlsServer server = GoTlsServer.start("x25519", true)) {
            SSLContext plain = SSLContext.getInstance("TLS");
            plain.init(null, new TrustManager[] {TlsSupport.trustManager(server.caPem)}, null);
            try (SSLSocket socket = (SSLSocket) plain.getSocketFactory().createSocket("localhost", server.port)) {
                socket.startHandshake();
                assertEquals("TLSv1.2", socket.getSession().getProtocol());
            }
            assertTrue(server.handshakeOutcome(), server.describe());

            SSLContext sdk = TlsSupport.sslContext(TlsSupport.trustManager(server.caPem), null);
            try (SSLSocket socket = (SSLSocket) sdk.getSocketFactory().createSocket("localhost", server.port)) {
                assertThrows(SSLException.class, socket::startHandshake);
            }
        }
    }
}
