package io.axiam.sdk;

import io.axiam.sdk.grpc.GrpcAuthzClient;
import io.axiam.sdk.reactor.ReactorConnections;

import com.rabbitmq.client.ConnectionFactory;

import io.grpc.netty.shaded.io.netty.handler.ssl.OpenSsl;

import okhttp3.Request;
import okhttp3.Response;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * CONTRACT.md &sect;6.2 (contract 1.70): post-quantum key exchange, on all three transports.
 *
 * <p>The three required tests, per transport (REST over OkHttp/JSSE, gRPC over Netty, AMQP over
 * the RabbitMQ client/JSSE), each against a local TLS 1.3 server trusted through {@code customCa}:
 *
 * <ol>
 *   <li><b>Hybrid-only server</b> (accepts only {@code X25519MLKEM768}): asserted <em>according to
 *       the capability query</em>. Where the query says the transport offers the group, the
 *       handshake completes (and on gRPC the negotiated group reads {@code X25519MLKEM768}); where
 *       it says it does not, the handshake fails. The same test is therefore correct on JDK 21
 *       (no ML-KEM in JSSE) and on JDK 27, which is what keeps the query honest.</li>
 *   <li><b>X25519-only server</b>: the handshake completes in every runtime.</li>
 *   <li><b>No global state</b>: the JVM's TLS-related system and security properties, its security
 *       providers, the default {@link SSLContext} and the default HTTPS socket factory are the same
 *       after the SDK has built its clients and completed handshake 1 as before.</li>
 * </ol>
 *
 * <p>The server is {@code src/test/go/pqtls/main.go}, built here with the Go toolchain (1.24 or
 * newer, for {@code tls.X25519MLKEM768}). It generates its PKI in memory and writes only the CA
 * certificate, so no key material is committed or written. It reports each handshake's outcome on
 * stdout, which is the oracle: an AMQP or REST error after the handshake cannot be mistaken for a
 * key-exchange failure. Without a Go toolchain the server-backed tests are skipped, with that
 * reason; CI installs one.
 */
class PostQuantumKexTest {

    private static final String HYBRID = "X25519MLKEM768";
    private static final String TENANT = "00000000-0000-0000-0000-000000000001";

    @TempDir
    static Path work;

    private static Path serverBinary;
    private static String serverUnavailable;

    /** Taken before any SDK client exists in this class. */
    private static Map<String, String> globalTlsStateBefore;

    @BeforeAll
    static void buildServer() throws Exception {
        globalTlsStateBefore = globalTlsState();
        // Load Netty's native BoringSSL now, so the first gRPC test's deadline is not spent on it.
        io.axiam.sdk.grpc.AuthClientInterceptor.postQuantumKexAvailable();
        Path source = Path.of(System.getProperty("user.dir"), "src", "test", "go", "pqtls", "main.go");
        Path binary = work.resolve("pqtls");
        try {
            ProcessBuilder pb = new ProcessBuilder("go", "build", "-o", binary.toString(), source.toString())
                    .redirectErrorStream(true);
            pb.environment().put("GOTOOLCHAIN", "local"); // never download a toolchain mid-test
            pb.environment().put("CGO_ENABLED", "0");
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!p.waitFor(180, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                serverUnavailable = "go build of the test TLS server timed out";
            } else if (p.exitValue() != 0) {
                serverUnavailable = "the Go toolchain could not build the test TLS server (Go 1.24 or newer is "
                        + "needed for tls.X25519MLKEM768): " + out.strip();
            } else {
                serverBinary = binary;
            }
        } catch (IOException e) {
            serverUnavailable = "no Go toolchain on the PATH, so the local X25519MLKEM768-only / X25519-only "
                    + "TLS server cannot be started (" + e.getMessage() + ")";
        }
    }

    // ------------------------------------------------------------------
    // The capability query (rule 4)
    // ------------------------------------------------------------------

    @Test
    void capabilityQueryIsDerivedFromTheStackInUse() throws Exception {
        try (AxiamClient client = AxiamClient.builder("https://localhost:1", TENANT).build()) {
            PostQuantumKexAvailability pq = client.postQuantumKexAvailable();
            SSLContext jsse = SSLContext.getInstance("TLS");
            jsse.init(null, null, null);
            boolean jsseSupports = Arrays.asList(jsse.getSupportedSSLParameters().getNamedGroups()).contains(HYBRID);

            assertEquals(jsseSupports, pq.rest(), "REST runs over JSSE: offered exactly when JSSE supports the group");
            assertEquals(jsseSupports, pq.amqp(), "AMQP runs over JSSE: offered exactly when JSSE supports the group");
            assertEquals(pq.amqp(), ReactorConnections.postQuantumKexAvailable());
            if (OpenSsl.isAvailable()) {
                // grpc-netty-shaded's bundled BoringSSL has ML-KEM, whatever the JDK.
                assertTrue(pq.grpc(), "gRPC over the bundled BoringSSL offers the group");
            } else {
                assertEquals(jsseSupports, pq.grpc(), "gRPC over Netty's JDK provider follows JSSE");
            }
            // An acting-tenant handle shares the same transport and so the same answer.
            assertEquals(pq, client.actingTenant(java.util.UUID.randomUUID()).postQuantumKexAvailable());
        }
    }

    // ------------------------------------------------------------------
    // REST
    // ------------------------------------------------------------------

    @Test
    void restAgainstAHybridOnlyServerFollowsTheCapabilityQuery() throws Exception {
        try (TlsServer server = TlsServer.start(HYBRID);
             AxiamClient client = restClient(server)) {
            boolean offered = client.postQuantumKexAvailable().rest();
            boolean completed = restGet(client, server);
            assertEquals(offered, server.handshakeOutcome(), server.describe());
            assertEquals(offered, completed, "the REST request succeeds exactly when the group is offered");
        }
    }

    @Test
    void restAgainstAnX25519OnlyServerSucceedsEverywhere() throws Exception {
        try (TlsServer server = TlsServer.start("x25519");
             AxiamClient client = restClient(server)) {
            assertTrue(restGet(client, server), "X25519 stays offered as a fallback");
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    private static AxiamClient restClient(TlsServer server) {
        return AxiamClient.builder("https://localhost:" + server.port, TENANT).customCa(server.caPem).build();
    }

    private static boolean restGet(AxiamClient client, TlsServer server) {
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
    void grpcAgainstAHybridOnlyServerFollowsTheCapabilityQuery() throws Exception {
        try (TlsServer server = TlsServer.start(HYBRID);
             AxiamClient client = restClient(server);
             GrpcAuthzClient grpc = grpcClient(server, client)) {
            boolean offered = grpc.postQuantumKexAvailable();
            assertEquals(client.postQuantumKexAvailable().grpc(), offered);
            grpcCall(grpc);
            assertEquals(offered, server.handshakeOutcome(), server.describe());
            if (offered && OpenSsl.isAvailable()) {
                assertEquals(Optional.of(HYBRID), grpc.negotiatedKeyExchangeGroup());
            }
        }
    }

    @Test
    void grpcAgainstAnX25519OnlyServerSucceedsEverywhere() throws Exception {
        try (TlsServer server = TlsServer.start("x25519");
             AxiamClient client = restClient(server);
             GrpcAuthzClient grpc = grpcClient(server, client)) {
            grpcCall(grpc);
            assertTrue(server.handshakeOutcome(), server.describe());
            if (OpenSsl.isAvailable()) {
                assertEquals(Optional.of("x25519"), grpc.negotiatedKeyExchangeGroup());
            }
        }
    }

    private static GrpcAuthzClient grpcClient(TlsServer server, AxiamClient client) {
        client.session().adoptAccessToken(fakeAccessToken());
        return new GrpcAuthzClient("localhost:" + server.port, client.refreshGuard(), client.session(),
                server.caPem);
    }

    /**
     * The server answers every gRPC call UNIMPLEMENTED; only the handshake is under test. A first
     * call can outlive its deadline on a loaded machine while the channel is still connecting; such
     * a call is repeated (at most three times) so the negotiated group has a completed call to read.
     */
    private static void grpcCall(GrpcAuthzClient grpc) {
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                grpc.checkAccess("read", "11111111-1111-1111-1111-111111111111");
                fail("the test server answers every call UNIMPLEMENTED");
            } catch (RuntimeException expected) {
                // UNIMPLEMENTED after a completed handshake, UNAVAILABLE after a refused one.
                if (!String.valueOf(expected.getMessage()).contains("deadline exceeded")) {
                    return;
                }
            }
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
    void amqpAgainstAHybridOnlyServerFollowsTheCapabilityQuery() throws Exception {
        try (TlsServer server = TlsServer.start(HYBRID)) {
            boolean offered = ReactorConnections.postQuantumKexAvailable();
            amqpConnect(server);
            assertEquals(offered, server.handshakeOutcome(), server.describe());
        }
    }

    @Test
    void amqpAgainstAnX25519OnlyServerSucceedsEverywhere() throws Exception {
        try (TlsServer server = TlsServer.start("x25519")) {
            amqpConnect(server);
            assertTrue(server.handshakeOutcome(), server.describe());
        }
    }

    /** The server is not a broker: the AMQP exchange after the handshake fails either way. */
    private static void amqpConnect(TlsServer server) {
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
    // No global state (rule 3)
    // ------------------------------------------------------------------

    @Test
    void buildingClientsAndHandshakingLeavesGlobalTlsStateUnchanged() throws Exception {
        Map<String, String> before = globalTlsState();
        assertEquals(globalTlsStateBefore, before, "nothing earlier in this class changed global TLS state");
        try (AxiamClient client = AxiamClient.builder("https://localhost:1", TENANT).build()) {
            client.postQuantumKexAvailable();
            ReactorConnections.connectionFactory("amqps://localhost:1", null);
            if (serverBinary != null) {
                try (TlsServer server = TlsServer.start(HYBRID);
                     AxiamClient tls = restClient(server);
                     GrpcAuthzClient grpc = grpcClient(server, tls)) {
                    restGet(tls, server);
                    grpcCall(grpc);
                    amqpConnect(server);
                }
            }
        }
        assertEquals(before, globalTlsState());
    }

    /** Every piece of process-wide TLS configuration the SDK could have reached for. */
    private static Map<String, String> globalTlsState() throws Exception {
        Map<String, String> state = new TreeMap<>();
        System.getProperties().forEach((k, v) -> {
            String key = String.valueOf(k);
            String lower = key.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("tls") || lower.contains("ssl") || lower.contains("jsse")
                    || lower.startsWith("https.") || lower.contains("namedgroups")) {
                state.put("system:" + key, String.valueOf(v));
            }
        });
        for (String prop : new String[] {"jdk.tls.disabledAlgorithms", "jdk.tls.legacyAlgorithms",
                "jdk.tls.keyLimits", "jdk.certpath.disabledAlgorithms", "jdk.tls.namedGroups",
                "ssl.SocketFactory.provider", "ssl.KeyManagerFactory.algorithm",
                "ssl.TrustManagerFactory.algorithm"}) {
            state.put("security:" + prop, String.valueOf(Security.getProperty(prop)));
        }
        List<String> providers = new ArrayList<>();
        for (Provider p : Security.getProviders()) {
            providers.add(p.getName());
        }
        state.put("providers", String.join(",", providers));
        SSLContext def = SSLContext.getDefault();
        state.put("default-context", def.getClass().getName() + "@" + System.identityHashCode(def));
        state.put("default-context-groups", String.join(",", def.getDefaultSSLParameters().getNamedGroups()));
        SSLSocketFactory https = HttpsURLConnection.getDefaultSSLSocketFactory();
        state.put("default-https-factory", https.getClass().getName() + "@" + System.identityHashCode(https));
        return state;
    }

    // ------------------------------------------------------------------
    // The Go test server
    // ------------------------------------------------------------------

    private static final class TlsServer implements AutoCloseable {
        final Process process;
        final int port;
        final byte[] caPem;
        final String group;
        final BlockingQueue<String> handshakes = new LinkedBlockingQueue<>();
        final List<String> transcript = java.util.Collections.synchronizedList(new ArrayList<>());

        private TlsServer(Process process, int port, byte[] caPem, String group, BufferedReader out) {
            this.process = process;
            this.port = port;
            this.caPem = caPem;
            this.group = group;
            Thread pump = new Thread(() -> {
                try {
                    for (String line; (line = out.readLine()) != null; ) {
                        transcript.add(line);
                        if (line.startsWith("HANDSHAKE ")) {
                            handshakes.add(line);
                        }
                    }
                } catch (IOException ignored) {
                    // the process ended
                }
            }, "pqtls-stdout");
            pump.setDaemon(true);
            pump.start();
        }

        static TlsServer start(String group) throws Exception {
            Assumptions.assumeTrue(serverBinary != null, () -> "skipping the server-backed §6.2 test: "
                    + serverUnavailable);
            Path ca = Files.createTempFile(work, "ca-", ".pem");
            Process p = new ProcessBuilder(serverBinary.toString(), "-group", group, "-ca", ca.toString())
                    .redirectError(ProcessBuilder.Redirect.INHERIT)
                    .start();
            BufferedReader out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
            String first = out.readLine();
            if (first == null || !first.startsWith("LISTENING ")) {
                p.destroyForcibly();
                throw new IllegalStateException("the test TLS server did not start: " + first);
            }
            int port = Integer.parseInt(first.substring("LISTENING ".length()).trim());
            byte[] caPem = Files.readAllBytes(ca);
            assertNotNull(caPem);
            return new TlsServer(p, port, caPem, group, out);
        }

        /** The first handshake's outcome as the server saw it: true when it completed. */
        boolean handshakeOutcome() throws InterruptedException {
            String line = handshakes.poll(15, TimeUnit.SECONDS);
            assertNotNull(line, "the client never reached the " + group + "-only server");
            return line.startsWith("HANDSHAKE OK");
        }

        String describe() {
            return "server accepting only " + group + "; transcript " + transcript;
        }

        @Override
        public void close() {
            process.destroy();
            try {
                if (!process.waitFor(5, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
            }
        }
    }
}
