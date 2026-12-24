package io.axiam.example.springboot;

import io.axiam.sdk.AxiamClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The client that asks for the &sect;11 decisions, signed in as a service account whose role
 * grants {@code authz:check_as}. The bean is named {@code axiamClient}, so it replaces the
 * auto-configured one, which never signs in.
 *
 * <p>This SDK does not adopt a client-credentials token, so the service account signs in with its
 * certificate ({@code authenticateDevice()}), over the server's mTLS endpoint. A failed sign-in
 * stops the start-up, before the port is opened. A device token has no refresh token: it is
 * renewed before it expires, and if that keeps failing it runs out and requests are refused.
 */
@Configuration
public class ServiceAccountConfig {

    private static final Logger LOG = LoggerFactory.getLogger(ServiceAccountConfig.class);

    @Bean(destroyMethod = "shutdownNow")
    public ScheduledExecutorService axiamSignInTimer() {
        return Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "axiam-sign-in");
            thread.setDaemon(true);
            return thread;
        });
    }

    @Bean
    public AxiamClient axiamClient(
            @Value("${axiam.base-url}") String baseUrl,
            @Value("${axiam.tenant-id}") String tenantId,
            @Value("${axiam.service-account.cert-path}") Path certificate,
            @Value("${axiam.service-account.key-path}") Path key,
            ScheduledExecutorService axiamSignInTimer) throws IOException {
        AxiamClient client = AxiamClient.builder(baseUrl, tenantId)
                .clientCertificate(Files.readAllBytes(certificate), Files.readAllBytes(key))
                .build();
        renewIn(client, axiamSignInTimer, client.authenticateDevice().expiresIn() * 4 / 5);
        return client;
    }

    private static void renewIn(AxiamClient client, ScheduledExecutorService timer, long seconds) {
        timer.schedule(() -> {
            long next = 30; // retry soon; the held token stays until it expires
            try {
                next = client.authenticateDevice().expiresIn() * 4 / 5;
            } catch (RuntimeException e) {
                LOG.warn("service account sign-in failed: {}", e.getClass().getSimpleName());
            }
            renewIn(client, timer, next);
        }, Math.max(seconds, 1), TimeUnit.SECONDS);
    }
}
