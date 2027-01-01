package io.axiam.sdk.reactor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.Delivery;
import com.rabbitmq.client.Envelope;

import io.axiam.sdk.Sensitive;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;22.2, &sect;22.3 and &sect;22.10 rules 5 and 6 (contract 1.77): the
 * {@code reactor_events} group of {@code conformance-vectors.json} through
 * {@link ReactorServer#reactorServe}, and the runtime surviving all of it.
 */
class ReactorEventVectorsTest {

    private static final UUID REACTOR = UUID.fromString("cccccccc-cccc-4ccc-8ccc-cccccccccccc");

    private final List<String> settled = new ArrayList<>();
    private final List<byte[]> published = new ArrayList<>();

    @Test
    void reactorEvents() throws Exception {
        JsonNode group = group();
        byte[] key = HexFormat.of().parseHex(group.path("subkey_hex").asText());
        List<String> handled = new ArrayList<>();
        try (ReactorServer server = serve(group, event -> {
            handled.add(event.event());
            return ReactorDecision.allow();
        })) {
            for (JsonNode c : group.path("cases")) {
                String expect = c.path("expect").asText();
                assertTrue(expect.equals("handle") || expect.equals("refuse"), "unknown expect: " + expect);
                byte[] body = body(c);
                settled.clear();
                handled.clear();
                published.clear();
                deliver(server, body);
                String name = c.path("name").asText();
                boolean handle = expect.equals("handle");
                assertEquals(handle ? 1 : 0, handled.size(), name);
                assertEquals(handle ? 1 : 0, published.size(), name);
                assertEquals(List.of(handle ? "ack" : "nack requeue=false"), settled, name);
                if (handle) {
                    assertTrue(ReactorProtocol.verifyEvent(key, body), name);
                }
                if (c.path("refused_at").asText().matches("size|depth|signature")) {
                    assertFalse(ReactorProtocol.verifyEvent(key, body), name);
                }
            }
        }
    }

    @Test
    void theRuntimeSurvivesAHandlerThatThrowsOrHangs() throws Exception {
        JsonNode group = group();
        List<ReactorEvent> seen = new ArrayList<>();
        try (ReactorServer server = serve(group, event -> {
            seen.add(event);
            switch (seen.size()) {
                case 1 -> throw new AssertionError("an Error, not only an exception");
                case 2 -> {
                    try {
                        Thread.sleep(60_000);
                    } catch (InterruptedException stopped) {
                        Thread.currentThread().interrupt();
                    }
                }
                default -> {
                }
            }
            return ReactorDecision.allow();
        })) {
            byte[] key = HexFormat.of().parseHex(group.path("subkey_hex").asText());
            Instant now = Instant.ofEpochSecond(group.path("now").asLong());
            UUID tenant = UUID.fromString(group.path("tenant_id").asText());
            long started = System.nanoTime();
            for (int i = 0; i < 3; i++) {
                deliver(server, ReactorServerTestSupport.signEvent(key, tenant, "token.pre_issue",
                        UUID.randomUUID(), now, 300));
            }
            assertTrue(System.nanoTime() - started < Duration.ofSeconds(20).toNanos());
        }
        assertEquals(List.of("nack requeue=false", "ack", "ack"), settled);
        assertEquals(1, published.size(), "only the third is answered");
    }

    @Test
    void aUuidHasOneSpelling() {
        assertNull(ReactorProtocol.parseUuid("1-1-1-1-1"));
    }

    private static JsonNode group() throws Exception {
        try (InputStream in = ReactorEventVectorsTest.class.getResourceAsStream("/conformance-vectors.json")) {
            return new ObjectMapper().readTree(in).path("groups").path("reactor_events");
        }
    }

    private static byte[] body(JsonNode c) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (JsonNode part : c.path("body_parts")) {
            byte[] bytes = Base64.getDecoder().decode(part.path("b64").asText());
            for (int i = 0; i < part.path("repeat").asInt(1); i++) {
                out.writeBytes(bytes);
            }
        }
        return out.toByteArray();
    }

    private ReactorServer serve(JsonNode group, ReactorHandler handler) throws Exception {
        Channel channel = (Channel) Proxy.newProxyInstance(Channel.class.getClassLoader(),
                new Class<?>[] {Channel.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "basicAck" -> settled.add("ack");
                        case "basicNack" -> settled.add("nack requeue=" + args[2]);
                        case "basicPublish" -> published.add((byte[]) args[args.length - 1]);
                        case "basicConsume" -> {
                            return "tag";
                        }
                        default -> {
                        }
                    }
                    return null;
                });
        return ReactorServer.reactorServe(ReactorServeOptions
                .builder(channel, UUID.fromString(group.path("tenant_id").asText()),
                        Sensitive.of(group.path("subkey_hex").asText()))
                .reactorId(REACTOR)
                .logger(LoggerFactory.getLogger(ReactorEventVectorsTest.class))
                .clock(Clock.fixed(Instant.ofEpochSecond(group.path("now").asLong()), ZoneOffset.UTC))
                .handler(handler)
                .build());
    }

    private static void deliver(ReactorServer server, byte[] body) throws Exception {
        server.deliverCallback().handle("tag", new Delivery(
                new Envelope(1L, false, ReactorProtocol.EXCHANGE,
                        "k"),
                new AMQP.BasicProperties.Builder().replyTo("reply").build(), body));
    }
}
