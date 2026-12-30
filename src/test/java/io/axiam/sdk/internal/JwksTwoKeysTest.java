package io.axiam.sdk.internal;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import io.axiam.sdk.errors.AuthError;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;12.4 rule 2 (contract 1.76): a JWKS with several keys, selected by {@code kid}. */
class JwksTwoKeysTest {

    private static final String TENANT = "tenant-a";

    @Test
    void eitherListedKeyIsAcceptedAndAnUnlistedOneIsRefused() throws Exception {
        OctetKeyPair first = key("key-1");
        OctetKeyPair second = key("key-2");
        OctetKeyPair unlisted = key("key-3");
        String jwks = new JWKSet(List.of(first.toPublicJWK(), second.toPublicJWK())).toString();
        AtomicInteger fetches = new AtomicInteger();
        try (MockWebServer server = new MockWebServer()) {
            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    fetches.incrementAndGet();
                    return new MockResponse().setHeader("Content-Type", "application/json").setBody(jwks);
                }
            });
            server.start();
            JwksVerifier verifier = new JwksVerifier(server.url("/").toString(),
                    JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience());

            assertEquals("user-1", verifier.verifyAccessToken(sign(second), TENANT).getSubject());
            assertEquals("user-1", verifier.verifyAccessToken(sign(first), TENANT).getSubject());
            assertEquals(1, fetches.get(), "both keys come from the one set");

            String foreign = sign(unlisted);
            assertThrows(AuthError.class, () -> verifier.verifyAccessToken(foreign, TENANT));
            assertTrue(fetches.get() <= 2, "at most one re-fetch for an unknown kid, saw " + fetches.get());
        }
    }

    private static OctetKeyPair key(String kid) throws Exception {
        return new OctetKeyPairGenerator(Curve.Ed25519).keyID(kid).generate();
    }

    private static String sign(OctetKeyPair key) throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.EdDSA).type(new JOSEObjectType("at+jwt")).keyID(key.getKeyID())
                        .build(),
                new JWTClaimsSet.Builder().subject("user-1").claim("tenant_id", TENANT)
                        .expirationTime(new Date(System.currentTimeMillis() + 900_000)).build());
        jwt.sign(new Ed25519Signer(key));
        return jwt.serialize();
    }
}
