package io.axiam.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.ssf.SetVerificationError;
import io.axiam.sdk.ssf.SsfKeySource;
import io.axiam.sdk.ssf.SsfReceiver;
import io.axiam.sdk.ssf.SsfReceiverConfig;
import io.axiam.sdk.testing.GuardTokens;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CONTRACT.md &sect;12.4 rule 1 (a)&ndash;(e) (contract 1.75): the algorithm comes from a fixed
 * list and from the key, never from the token, on the access-token, ID-token/logout and SET paths.
 */
class JwksAlgorithmTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ISSUER = "https://iam.example.test";

    @Test
    void anEd25519KeyDeclaringEs256VerifiesNothing() throws Exception {
        OctetKeyPair key = key();
        try (Jwks jwks = new Jwks(jwk(key, "ES256"))) {
            assertThrows(AuthError.class, () -> jwks.verifier().verifyAccessToken(token(key, "at+jwt"), "tenant-a"));
            assertThrows(AuthError.class, () -> jwks.verifier().verifyForOidc(token(key, "JWT")));
            assertThrows(SetVerificationError.class, () -> jwks.receiver().verifySet(set(key)));
        }
    }

    @Test
    void anEd25519KeyWithNoAlgVerifies() throws Exception {
        OctetKeyPair key = key();
        try (Jwks jwks = new Jwks(jwk(key, null))) {
            assertDoesNotThrow(() -> jwks.verifier().verifyAccessToken(token(key, "at+jwt"), "tenant-a"));
            assertDoesNotThrow(() -> jwks.verifier().verifyForOidc(token(key, "JWT")));
            assertDoesNotThrow(() -> jwks.receiver().verifySet(set(key)));
        }
    }

    /** Only a missing {@code alg} is "unspecified"; an empty, null or non-string one is not. */
    @Test
    void aPresentButUnusableAlgVerifiesNothingAndDoesNotBreakTheKeySet() throws Exception {
        for (Object alg : new Object[] {"", null, 7}) {
            OctetKeyPair bad = key();
            OctetKeyPair good = new OctetKeyPairGenerator(Curve.Ed25519).keyID("k2").generate();
            Map<String, Object> jwk = new LinkedHashMap<>(bad.toPublicJWK().toJSONObject());
            jwk.put("alg", alg);
            try (Jwks jwks = new Jwks(jwk, new LinkedHashMap<>(good.toPublicJWK().toJSONObject()))) {
                String what = "alg " + (alg == null ? "null" : "'" + alg + "'");
                assertThrows(AuthError.class,
                        () -> jwks.verifier().verifyAccessToken(token(bad, "at+jwt"), "tenant-a"), what);
                assertThrows(AuthError.class, () -> jwks.verifier().verifyForOidc(token(bad, "JWT")), what);
                assertThrows(SetVerificationError.class, () -> jwks.receiver().verifySet(set(bad)), what);
                assertDoesNotThrow(() -> jwks.verifier().verifyAccessToken(
                        sign(good, "at+jwt", GuardTokens.claims(), "k2"), "tenant-a"), what);
            }
        }
    }

    @Test
    void anUnknownKeyTypeBesideItChangesNothingAndItsAlgorithmIsRefusedUnfetched() throws Exception {
        OctetKeyPair key = key();
        Map<String, Object> akp = Map.of("kty", "AKP", "alg", "ML-DSA-65", "kid", "pq", "pub", "AAAA");
        try (Jwks jwks = new Jwks(akp, jwk(key, "EdDSA"))) {
            String header = "{\"alg\":\"ML-DSA-65\",\"kid\":\"pq\",\"typ\":\"secevent+jwt\"}";
            String forged = java.util.Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(header.getBytes(java.nio.charset.StandardCharsets.UTF_8)) + ".e30.AAAA";
            assertThrows(AuthError.class, () -> jwks.verifier().verifyAccessToken(forged, "tenant-a"));
            assertThrows(AuthError.class, () -> jwks.verifier().verifyForOidc(forged));
            assertThrows(SetVerificationError.class, () -> jwks.receiver().verifySet(forged));
            assertEquals(0, jwks.fetches.get());

            assertDoesNotThrow(() -> jwks.verifier().verifyAccessToken(token(key, "at+jwt"), "tenant-a"));
            assertDoesNotThrow(() -> jwks.receiver().verifySet(set(key)));
        }
    }

    private static OctetKeyPair key() throws Exception {
        return new OctetKeyPairGenerator(Curve.Ed25519).keyID("k1").generate();
    }

    private static Map<String, Object> jwk(OctetKeyPair key, String alg) {
        Map<String, Object> jwk = new LinkedHashMap<>(key.toPublicJWK().toJSONObject());
        if (alg != null) {
            jwk.put("alg", alg);
        }
        return jwk;
    }

    private static String sign(OctetKeyPair key, String typ, Map<String, Object> claims) throws Exception {
        return sign(key, typ, claims, "k1");
    }

    private static String sign(OctetKeyPair key, String typ, Map<String, Object> claims, String kid)
            throws Exception {
        JWSObject jws = new JWSObject(
                new JWSHeader.Builder(JWSAlgorithm.EdDSA).type(new JOSEObjectType(typ)).keyID(kid).build(),
                new Payload(MAPPER.writeValueAsString(claims)));
        jws.sign(new Ed25519Signer(key));
        return jws.serialize();
    }

    private static String token(OctetKeyPair key, String typ) throws Exception {
        return sign(key, typ, GuardTokens.claims());
    }

    private static String set(OctetKeyPair key) throws Exception {
        return sign(key, "secevent+jwt", Map.of("iss", ISSUER, "aud", "rp",
                "iat", System.currentTimeMillis() / 1000, "jti", java.util.UUID.randomUUID().toString(),
                "sub_id", Map.of("format", "opaque", "id", "x"),
                "events", Map.of("https://example.test/event", Map.of())));
    }

    private static final class Jwks implements AutoCloseable {
        private final MockWebServer server = new MockWebServer();
        private final AxiamClient client;
        private final List<AutoCloseable> opened = new ArrayList<>();
        final AtomicInteger fetches = new AtomicInteger();

        @SafeVarargs
        Jwks(Map<String, Object>... keys) throws Exception {
            String body = MAPPER.writeValueAsString(Map.of("keys", List.of(keys)));
            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    fetches.incrementAndGet();
                    return new MockResponse().setHeader("Content-Type", "application/json").setBody(body);
                }
            });
            server.start();
            client = AxiamClient.builder(server.url("/").toString(), "acme").build();
        }

        JwksVerifier verifier() {
            JwksVerifier verifier = new JwksVerifier(server.url("/").toString(),
                    JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience());
            opened.add(verifier);
            return verifier;
        }

        SsfReceiver receiver() {
            return new SsfReceiver(client, SsfReceiverConfig.builder(ISSUER, "rp",
                    SsfKeySource.jwksUri(server.url("/oauth2/jwks").toString())).build());
        }

        @Override
        public void close() throws Exception {
            for (AutoCloseable verifier : opened) {
                verifier.close();
            }
            client.close();
            server.shutdown();
        }
    }
}
