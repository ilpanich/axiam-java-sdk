package io.axiam.example.springboot;

import okhttp3.mockwebserver.MockResponse;
import org.springframework.test.context.DynamicPropertyRegistry;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Base64;

/** A throwaway service-account certificate, made with the JDK's keytool, and the sign-in answer. */
final class ServiceAccountStub {

    static final String TOKEN = "service-account-token";

    private ServiceAccountStub() {
    }

    /** Points {@code axiam.service-account.*} at a fresh certificate and key. */
    static void register(DynamicPropertyRegistry registry) throws Exception {
        Path[] pem = certificateAndKey();
        registry.add("axiam.service-account.cert-path", pem[0]::toString);
        registry.add("axiam.service-account.key-path", pem[1]::toString);
    }

    static Path[] certificateAndKey() throws Exception {
        Path dir = Files.createTempDirectory("axiam-sa");
        dir.toFile().deleteOnExit();
        Path store = dir.resolve("id.p12");
        Process keytool = new ProcessBuilder(System.getProperty("java.home") + "/bin/keytool",
                "-genkeypair", "-alias", "sa", "-keyalg", "RSA", "-keysize", "2048", "-validity", "1",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", "changeit",
                "-dname", "CN=example-service-account").inheritIO().start();
        if (keytool.waitFor() != 0) {
            throw new IOException("keytool failed");
        }
        KeyStore keys = KeyStore.getInstance(store.toFile(), "changeit".toCharArray());
        Path certificate = pem(dir.resolve("sa.crt"), "CERTIFICATE", keys.getCertificate("sa").getEncoded());
        Path key = pem(dir.resolve("sa.key"), "PRIVATE KEY",
                keys.getKey("sa", "changeit".toCharArray()).getEncoded());
        store.toFile().deleteOnExit();
        return new Path[] {certificate, key};
    }

    static MockResponse signedIn() {
        return new MockResponse().setHeader("Content-Type", "application/json")
                .setBody("{\"access_token\":\"" + TOKEN + "\",\"token_type\":\"Bearer\",\"expires_in\":900}");
    }

    private static Path pem(Path file, String type, byte[] der) throws IOException {
        file.toFile().deleteOnExit();
        return Files.writeString(file, "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n");
    }
}
