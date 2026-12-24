package io.axiam.sdk.testing;

import com.fasterxml.jackson.databind.ObjectMapper;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** An Ed25519 signer, its JWKS endpoint and raw-payload access tokens, shared by the guard tests. */
public final class GuardTokens implements AutoCloseable {

    public static final String TENANT = "tenant-a";
    public static final String KID = "key-1";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final OctetKeyPair key;
    private final MockWebServer server = new MockWebServer();

    public GuardTokens() throws Exception {
        this.key = new OctetKeyPairGenerator(Curve.Ed25519).keyID(KID).generate();
        String jwks = new JWKSet(List.of(key.toPublicJWK())).toString();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setHeader("Content-Type", "application/json").setBody(jwks);
            }
        });
        server.start();
    }

    public String baseUrl() {
        return server.url("/").toString();
    }

    /** The payload of an otherwise valid access token for {@link #TENANT}; mutate it, then {@link #sign}. */
    public static Map<String, Object> claims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "user-1");
        claims.put("tenant_id", TENANT);
        claims.put("exp", System.currentTimeMillis() / 1000 + 900);
        return claims;
    }

    public String sign(Map<String, Object> claims) throws Exception {
        return sign(claims, null);
    }

    public String sign(Map<String, Object> claims, String typ) throws Exception {
        JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.EdDSA).keyID(KID);
        if (typ != null) {
            header.type(new com.nimbusds.jose.JOSEObjectType(typ));
        }
        JWSObject jws = new JWSObject(header.build(),
                new Payload(MAPPER.writeValueAsString(claims)));
        jws.sign(new Ed25519Signer(key));
        return jws.serialize();
    }

    @Override
    public void close() throws Exception {
        server.shutdown();
    }
}
