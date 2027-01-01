package io.axiam.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.grpc.AuthClientInterceptor;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.internal.RevocationFeed;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.ssf.SsfKeySource;
import io.axiam.sdk.ssf.SsfReceiver;
import io.axiam.sdk.ssf.SsfReceiverConfig;

import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;6 "{@code https} only" (contract 1.77): the {@code url_policy} group of
 * {@code conformance-vectors.json} against every option that takes an address. Building sends
 * nothing, so an accepted address is one whose object builds.
 */
class HttpsOnlyVectorsTest {

    @TestFactory
    List<DynamicTest> urlPolicy() throws Exception {
        Map<String, Consumer<String>> options = new LinkedHashMap<>();
        options.put("baseUrl", url -> AxiamClient.builder(url, "acme").build().close());
        options.put("local verifier", url -> new JwksVerifier(url,
                JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience()));
        options.put("jwks_uri", JwksVerifier::forJwksUri);
        options.put("revocation feed", url -> new RevocationFeed(new OkHttpClient(), url));
        options.put("grpc target", url -> AuthClientInterceptor.channelBuilder(url, null));

        JsonNode cases;
        try (InputStream in = getClass().getResourceAsStream("/conformance-vectors.json")) {
            cases = new ObjectMapper().readTree(in).path("groups").path("url_policy").path("cases");
        }
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : cases) {
            String url = c.path("url").asText();
            String expect = c.path("expect").asText();
            assertTrue(expect.equals("accept") || expect.equals("refuse"), "unknown expect: " + expect);
            options.forEach((name, build) -> {
                // a scheme-less host:port is a gRPC target, opened with TLS
                boolean grpcTls = name.equals("grpc target") && c.path("scheme_less").asBoolean();
                // the channel parses its own target; only what this SDK refuses is asserted there
                boolean grpcOther = name.equals("grpc target") && expect.equals("refuse")
                        && !url.matches("(?i)^(http|https|ftp|ws)://.*|^//.*|^$");
                if (grpcOther) {
                    return;
                }
                tests.add(DynamicTest.dynamicTest(name + " <" + url + ">", () -> {
                    if (expect.equals("accept") || grpcTls) {
                        assertDoesNotThrow(() -> build.accept(url));
                    } else {
                        assertThrows(RuntimeException.class, () -> build.accept(url));
                    }
                }));
            });
        }
        return tests;
    }

    @Test
    void aDiscoveredHttpEndpointIsRefusedBeforeItsFirstRequest() {
        try (AxiamClient client = AxiamClient.builder("https://iam.example.test",
                "11111111-1111-1111-1111-111111111111").oidcClientId("c").oidcClientSecret("s").build()) {
            String bad = "http://iam.example.test/x";
            OidcConfiguration config = new OidcConfiguration("https://iam.example.test", bad, bad, bad, bad, bad,
                    bad, List.of(), List.of(), List.of(), List.of(), List.of(), List.of(), List.of(), null, null,
                    null, false, false, null, null, null, null, null, null, null);
            ValidationError refused = assertThrows(ValidationError.class,
                    () -> client.introspect(Sensitive.of("t"), null, null, config));
            assertTrue(refused.getMessage().contains("introspection_endpoint"));
        }
    }

    @Test
    void theSsfReceiverRefusesAnHttpKeySourceWhenItIsBuilt() {
        try (AxiamClient client = AxiamClient.builder("https://iam.example.test", "acme").build()) {
            for (SsfKeySource source : List.of(SsfKeySource.jwksUri("http://iam.example.test/jwks"),
                    SsfKeySource.discoveryUrl("http://iam.example.test/.well-known/ssf-configuration"))) {
                SsfReceiverConfig config = SsfReceiverConfig.builder("https://iam.example.test", "a", source).build();
                assertThrows(ValidationError.class, () -> new SsfReceiver(client, config));
            }
        }
    }

    @Test
    void aDocumentNamingAnotherIssuerThanTheConfiguredOneIsRefused() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setBody("{\"issuer\":\"https://other.example.test\"}"));
            server.enqueue(new MockResponse().setBody("{\"issuer\":\"https://other.example.test\"}"));
            server.start();
            String base = server.url("/").toString();
            try (AxiamClient strict = AxiamClient.builder(base, "acme")
                    .oidcExpectedIssuer("https://iam.example.test").build();
                    AxiamClient unconfigured = AxiamClient.builder(base, "acme").build()) {
                assertThrows(AuthError.class, strict::oidcDiscover);
                assertDoesNotThrow(unconfigured::oidcDiscover);
            }
        }
    }

    @Test
    void aSuppliedClientDoesNotKeepItsHostnameVerifier() {
        OkHttpClient lax = new OkHttpClient.Builder().hostnameVerifier((host, session) -> true).build();
        try (AxiamClient client = AxiamClient.builder("https://iam.example.test", "acme").httpClient(lax).build()) {
            assertNotSame(lax.hostnameVerifier(), client.okHttpClient().hostnameVerifier());
        }
    }
}
