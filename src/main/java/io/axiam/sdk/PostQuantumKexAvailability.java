package io.axiam.sdk;

/**
 * The answer of {@link AxiamClient#postQuantumKexAvailable()} (CONTRACT.md &sect;6.2 rule 4): for
 * each TLS transport this SDK ships, whether it will offer the hybrid post-quantum key-exchange
 * group {@code X25519MLKEM768} first in this runtime, as configured.
 *
 * <p>{@code true} means the group is offered, not that it will be negotiated: the server (or a
 * broker or proxy in front of it) picks. {@code false} means that transport's handshakes use
 * classical key exchange (X25519, P-256, ...) and nothing fails.
 *
 * @param rest the REST transport (OkHttp over the JDK's JSSE)
 * @param grpc the gRPC transport (Netty, over BoringSSL or the JDK's JSSE)
 * @param amqp the AMQP broker connection built by {@link io.axiam.sdk.reactor.ReactorConnections}
 *             (the RabbitMQ client over the JDK's JSSE)
 */
public record PostQuantumKexAvailability(boolean rest, boolean grpc, boolean amqp) {
}
