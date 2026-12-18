package io.axiam.sdk;

import org.junit.jupiter.api.Assumptions;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * The local TLS test server {@code src/test/go/pqtls/main.go}, shared by the &sect;6.2
 * ({@link PostQuantumKexTest}) and &sect;6.3 ({@link Tls13MinimumTest}) tests.
 *
 * <p>Built once per test JVM with the Go toolchain (1.24 or newer, for {@code tls.X25519MLKEM768}).
 * It generates its PKI in memory and writes only the CA certificate, so no key material is committed
 * or written. It reports each handshake's outcome on stdout, which is the oracle: an AMQP or REST
 * error after the handshake cannot be mistaken for a TLS failure. Without a Go toolchain the
 * server-backed tests are skipped, with that reason; CI installs one.
 */
final class GoTlsServer implements AutoCloseable {

    private static Path work;
    private static Path serverBinary;
    private static String serverUnavailable;

    final Process process;
    final int port;
    final byte[] caPem;
    final String description;
    final BlockingQueue<String> handshakes = new LinkedBlockingQueue<>();
    final List<String> transcript = java.util.Collections.synchronizedList(new ArrayList<>());

    private GoTlsServer(Process process, int port, byte[] caPem, String description, BufferedReader out) {
        this.process = process;
        this.port = port;
        this.caPem = caPem;
        this.description = description;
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

    /** Builds the server binary, once; afterwards {@link #available()} says whether it exists. */
    static synchronized void build() throws Exception {
        if (work != null) {
            return;
        }
        work = Files.createTempDirectory("axiam-pqtls-");
        work.toFile().deleteOnExit();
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
                binary.toFile().deleteOnExit();
            }
        } catch (IOException e) {
            serverUnavailable = "no Go toolchain on the PATH, so the local TLS test server cannot be started ("
                    + e.getMessage() + ")";
        }
    }

    static synchronized boolean available() {
        return serverBinary != null;
    }

    /** A TLS 1.3-only server accepting only {@code group}. */
    static GoTlsServer start(String group) throws Exception {
        return start(group, false);
    }

    /** A server accepting only {@code group}, speaking TLS 1.2 only when {@code tls12}, else TLS 1.3 only. */
    static GoTlsServer start(String group, boolean tls12) throws Exception {
        build();
        Assumptions.assumeTrue(available(), () -> "skipping the server-backed TLS test: " + serverUnavailable);
        Path ca = Files.createTempFile(work, "ca-", ".pem");
        List<String> cmd = new ArrayList<>(List.of(serverBinary.toString(), "-group", group, "-ca", ca.toString()));
        if (tls12) {
            cmd.add("-tls12");
        }
        Process p = new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        BufferedReader out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        String first = out.readLine();
        if (first == null || !first.startsWith("LISTENING ")) {
            p.destroyForcibly();
            throw new IllegalStateException("the test TLS server did not start: " + first);
        }
        int port = Integer.parseInt(first.substring("LISTENING ".length()).trim());
        byte[] caPem = Files.readAllBytes(ca);
        Files.delete(ca);
        assertNotNull(caPem);
        return new GoTlsServer(p, port, caPem, (tls12 ? "TLS 1.2" : "TLS 1.3") + ", " + group + " only", out);
    }

    /** The first handshake's outcome as the server saw it: true when it completed. */
    boolean handshakeOutcome() throws InterruptedException {
        String line = handshakes.poll(15, TimeUnit.SECONDS);
        assertNotNull(line, "the client never reached the " + description + " server");
        return line.startsWith("HANDSHAKE OK");
    }

    String describe() {
        return "server accepting " + description + "; transcript " + transcript;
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
