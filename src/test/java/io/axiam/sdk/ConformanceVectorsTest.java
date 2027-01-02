package io.axiam.sdk;

import java.util.stream.IntStream;
import java.util.Collections;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.errors.NetworkError;
import java.util.UUID;
import java.util.Map;
import java.util.LinkedHashMap;
import io.axiam.sdk.oidc.IntrospectionResult;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.internal.DpopVerifier;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.oidc.IdTokenValidator;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.ssf.SetVerificationError;
import io.axiam.sdk.ssf.SsfKeySource;
import io.axiam.sdk.ssf.SsfReceiver;
import io.axiam.sdk.ssf.SsfReceiverConfig;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CONTRACT.md &sect;34.21: every case of every group of {@code conformance-vectors.json} that binds
 * this SDK, through its public entry points. An unknown group or {@code expect} fails the test. The
 * keys of the file exist for tests only.
 */
class ConformanceVectorsTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final JsonNode VECTORS = load();

    /** The groups this class or a sibling conformance test runs. */
    // possession: this SDK has no helper that answers from a gRPC verdict (§10.3 rule 5), and
    // mailed_links: it ships no parser of a mailed link. Neither group binds it.
    // management_ids: every UUID path parameter is a java.util.UUID, so no case can be passed in.
    private static final Set<String> HANDLED = Set.of("jws", "dpop_algorithms", "url_policy", "authz_limits",
            "manifest_grants", "reactor_events", "management_ids", "second_factor", "introspection",
            "possession", "revocation_feed", "guard_input", "mailed_links");

    static JsonNode group(String name) {
        return VECTORS.path("groups").path(name);
    }

    private static JsonNode load() {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/conformance-vectors.json")) {
            return JSON.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** {@code true} for {@code accept}, {@code false} for {@code refuse}; anything else fails. */
    static boolean accepts(JsonNode testCase) {
        String expect = testCase.path("expect").asText();
        if (!expect.equals("accept") && !expect.equals("refuse")) {
            throw new AssertionError("unknown expect: " + expect);
        }
        return expect.equals("accept");
    }

    @Test
    void everyGroupIsKnown() {
        Set<String> names = new TreeSet<>();
        VECTORS.path("groups").fieldNames().forEachRemaining(names::add);
        assertEquals(new TreeSet<>(HANDLED), names);
    }

    // ── jws ──────────────────────────────────────────────────────────────────

    @TestFactory
    Stream<DynamicTest> jws() {
        JsonNode group = group("jws");
        String issuer = group.path("issuer").asText();
        Clock clock = Clock.fixed(Instant.ofEpochSecond(group.path("now").asLong()), ZoneOffset.UTC);
        return stream(group, c -> {
            String kind = c.path("kind").asText();
            String token = c.path("token").asText();
            try (MockWebServer server = jwksServer(c.path("jwks"))) {
                String base = server.url("/").toString();
                Runnable call = switch (kind) {
                    case "access_token" -> () -> {
                        try (JwksVerifier v = new JwksVerifier(base)) {
                            v.verifySignatureOnlyUnchecked(token);
                        }
                    };
                    case "id_token" -> () -> {
                        try (JwksVerifier v = new JwksVerifier(base)) {
                            IdTokenValidator.checkClaims(v.verifyForOidc(token), issuer,
                                    group.path("audience").path("id_token").asText(),
                                    group.path("nonce").asText(), null, clock.instant().getEpochSecond());
                        }
                    };
                    case "logout_token" -> () -> {
                        AxiamClient client = AxiamClient.builder(base, group.path("tenant_id").asText())
                                .oidcClientId(group.path("audience").path("logout_token").asText())
                                .build();
                        client.logoutClock = clock;
                        client.verifyLogoutToken(token, discovery(issuer, base));
                    };
                    case "set" -> () -> new SsfReceiver(
                            AxiamClient.builder(base, group.path("tenant_id").asText()).build(),
                            SsfReceiverConfig.builder(issuer, group.path("audience").path("set").asText(),
                                    SsfKeySource.jwksUri(base + "oauth2/jwks")).clock(clock).build())
                            .verifySet(token);
                    default -> throw new AssertionError("unknown kind: " + kind);
                };
                if (accepts(c)) {
                    call.run();
                } else {
                    Class<? extends RuntimeException> error =
                            kind.equals("set") ? SetVerificationError.class : AuthError.class;
                    assertThrows(error, call::run);
                    if (c.path("why").asText().endsWith("no JWKS fetch")) {
                        assertEquals(0, server.getRequestCount());
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    private static OidcConfiguration discovery(String issuer, String base) {
        try {
            return JSON.readValue("{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + base
                    + "a\",\"introspection_endpoint\":\"" + base + "i\",\"token_endpoint\":\"" + base + "t\",\"jwks_uri\":\"" + base + "oauth2/jwks\","
                    + "\"response_types_supported\":[],\"subject_types_supported\":[],"
                    + "\"id_token_signing_alg_values_supported\":[],\"scopes_supported\":[],"
                    + "\"token_endpoint_auth_methods_supported\":[],\"claims_supported\":[],"
                    + "\"grant_types_supported\":[]}",
                    OidcConfiguration.class);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static MockWebServer jwksServer(JsonNode jwks) throws IOException {
        MockWebServer server = new MockWebServer();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setBody(jwks.toString());
            }
        });
        server.start();
        return server;
    }

    // ── dpop_algorithms ──────────────────────────────────────────────────────

    @TestFactory
    Stream<DynamicTest> dpopAlgorithms() {
        JsonNode group = group("dpop_algorithms");
        DpopVerifier.DpopRequest request = new DpopVerifier.DpopRequest(group.path("method").asText(),
                group.path("url").asText(), group.path("access_token").asText(), null, DpopVerifier.IAT_LEEWAY,
                Instant.ofEpochSecond(group.path("now").asLong()));
        return stream(group, c -> {
            Runnable call = () -> assertEquals(c.path("jkt").asText(), DpopVerifier.verifyProof(
                    c.path("proof").asText(), request, new DpopVerifier.InMemoryJtiStore()));
            if (accepts(c)) {
                call.run();
            } else {
                assertThrows(AuthError.class, call::run);
            }
        });
    }

    // ── introspection ────────────────────────────────────────────────────────

    @TestFactory
    Stream<DynamicTest> introspection() {
        return stream(group("introspection"), c -> {
            try (MockWebServer server = new MockWebServer()) {
                server.enqueue(new MockResponse().setHeader("Content-Type", "application/json")
                        .setBody(c.path("body").toString()));
                server.start();
                String base = server.url("/").toString();
                AxiamClient client = AxiamClient.builder(base, "11111111-1111-1111-1111-111111111111")
                        .oidcClientId("portal").oidcClientSecret("s3cret").build();
                IntrospectionResult result = client.introspect(Sensitive.of("opaque"), null,
                        UUID.fromString("11111111-1111-1111-1111-111111111111"),
                        discovery(base.replaceAll("/$", ""), base));
                assertEquals(c.path("body").path("active").asBoolean(), result.active());
                JsonNode present = c.path("present");
                Map<String, Object> got = new LinkedHashMap<>();
                if (result.cnf() != null) {
                    Map<String, String> cnf = new LinkedHashMap<>();
                    if (result.cnf().x5tS256() != null) {
                        cnf.put("x5t#S256", result.cnf().x5tS256());
                    }
                    if (result.cnf().jkt() != null) {
                        cnf.put("jkt", result.cnf().jkt());
                    }
                    got.put("cnf", cnf);
                }
                if (result.aud() != null) {
                    got.put("aud", result.aud());
                }
                if (result.permissions() != null) {
                    got.put("permissions", result.permissions().stream().map(p -> Map.of(
                            "resource_id", p.resourceId().toString(),
                            "resource_scopes", p.resourceScopes(), "exp", p.exp())).toList());
                }
                assertEquals(present, JSON.readTree(JSON.writeValueAsString(got)));
                for (JsonNode absent : c.path("absent")) {
                    assertFalse(got.containsKey(absent.asText()), absent.asText());
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    @Test
    void aBatchAnswerShorterThanTheQuestionIsRefused() throws IOException {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setHeader("Content-Type", "application/json")
                    .setBody("{\"results\":[{\"allowed\":true}]}"));
            server.start();
            AxiamClient client = AxiamClient.builder(server.url("/").toString(),
                    "11111111-1111-1111-1111-111111111111").build();
            assertThrows(NetworkError.class, () -> client.batchCheck(List.of(
                    new AxiamClient.AccessCheck("read", "a", null), new AxiamClient.AccessCheck("read", "b", null))));
        }
    }

    // ── second_factor ────────────────────────────────────────────────────────

    @TestFactory
    Stream<DynamicTest> secondFactor() {
        return stream(group("second_factor"), c -> {
            try (MockWebServer server = new MockWebServer()) {
                server.enqueue(new MockResponse().setResponseCode(c.path("status").asInt())
                        .setHeader("Content-Type", "application/json").setBody(c.path("body").toString()));
                server.start();
                AxiamClient client = AxiamClient.builder(server.url("/").toString(),
                        "11111111-1111-1111-1111-111111111111").build();
                RuntimeException error = assertThrows(RuntimeException.class,
                        () -> client.mfaConfirm("123456"));
                assertEquals("io.axiam.sdk.errors." + c.path("expect").asText(),
                        error.getClass().getName());
                assertEquals(1, server.getRequestCount());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    @Test
    void theSecondFactorIsSentBesideTheFirstProof() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setBody("{\"mfa_enabled\":true}"));
            server.start();
            AxiamClient client = AxiamClient.builder(server.url("/").toString(),
                    "11111111-1111-1111-1111-111111111111").build();
            client.mfaConfirm("123456", LinkProof.stepUpToken(Sensitive.of("step")),
                    SecondFactorProof.totp(Sensitive.of("654321")));
            assertEquals(JSON.readTree("{\"totp_code\":\"123456\",\"step_up_token\":\"step\","
                    + "\"factor_proof\":{\"totp_code\":\"654321\"}}"),
                    JSON.readTree(server.takeRequest().getBody().readUtf8()));

        }
    }

    // ── authz_limits ─────────────────────────────────────────────────────────

    /** This SDK splits a long batch, in order (§11.2 rule 15). */
    @TestFactory
    Stream<DynamicTest> authzBatches() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode batch : group("authz_limits").path("batches")) {
            int items = batch.path("items").asInt();
            tests.add(DynamicTest.dynamicTest(items + " items", () -> {
                try (MockWebServer server = new MockWebServer()) {
                    for (JsonNode size : batch.path("split_into")) {
                        server.enqueue(new MockResponse().setBody("{\"results\":[" + String.join(",",
                                Collections.nCopies(size.asInt(), "{\"allowed\":true}")) + "]}"));
                    }
                    server.start();
                    AxiamClient client = AxiamClient.builder(server.url("/").toString(),
                            "11111111-1111-1111-1111-111111111111").build();
                    List<AxiamClient.AccessCheck> checks = IntStream.range(0, items)
                            .mapToObj(i -> new AxiamClient.AccessCheck("read", "r" + i, null)).toList();
                    assertEquals(items, client.batchCheck(checks).size());
                    int next = 0;
                    for (JsonNode size : batch.path("split_into")) {
                        JsonNode sent = JSON.readTree(server.takeRequest().getBody().readUtf8()).path("checks");
                        assertEquals(size.asInt(), sent.size());
                        assertEquals("r" + next, sent.path(0).path("resource_id").asText());
                        next += size.asInt();
                    }
                    assertEquals(batch.path("split_into").size(), server.getRequestCount());
                }
            }));
        }
        assertFalse(tests.isEmpty());
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> authzNames() {
        return stream(group("authz_limits"), c -> {
            try (MockWebServer server = new MockWebServer()) {
                server.enqueue(new MockResponse().setBody("{\"allowed\":true}"));
                server.enqueue(new MockResponse().setBody("{\"allowed\":true}"));
                server.start();
                AxiamClient client = AxiamClient.builder(server.url("/").toString(),
                        "11111111-1111-1111-1111-111111111111").build();
                String value = c.path("value").asText();
                if (accepts(c)) {
                    client.checkAccess(value, "r");
                    client.checkAccess("read", "r", value);
                } else {
                    assertThrows(ValidationError.class, () -> client.checkAccess(value, "r"));
                    assertThrows(ValidationError.class, () -> client.checkAccess("read", "r", value));
                    assertThrows(ValidationError.class, () -> client.batchCheck(
                            List.of(new AxiamClient.AccessCheck(value, "r", null))));
                }
                assertEquals(accepts(c) ? 2 : 0, server.getRequestCount());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    private static Stream<DynamicTest> stream(JsonNode group, Consumer<JsonNode> test) {
        List<DynamicTest> tests = new ArrayList<>();
        int i = 0;
        for (JsonNode c : group.path("cases")) {
            String name = c.has("name") ? c.path("name").asText() : "#" + i;
            i++;
            tests.add(DynamicTest.dynamicTest(name, () -> test.accept(c)));
        }
        assertEquals(group.path("cases").size(), tests.size());
        if (tests.isEmpty()) {
            throw new AssertionError("a group with no case");
        }
        return tests.stream();
    }
}
