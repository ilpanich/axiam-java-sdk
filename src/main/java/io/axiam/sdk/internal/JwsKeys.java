package io.axiam.sdk.internal;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;

import com.fasterxml.jackson.databind.JsonNode;

import org.jspecify.annotations.Nullable;

import java.text.ParseException;

/**
 * CONTRACT.md &sect;12.4 rule 1 (contract 1.77), for every verifier of a token AXIAM signs: the
 * list is {@code EdDSA} and {@code ES384}, each bound to one key type, and the JWK decides which of
 * the two it is. The header is only held against it.
 */
public final class JwsKeys {

    private static final String EDDSA = "EdDSA";
    private static final String ES384 = "ES384";
    /** RFC 7518 &sect;3.4: {@code r || s}, 48 bytes each. */
    private static final int ES384_SIGNATURE_BYTES = 96;

    private JwsKeys() {
    }

    /**
     * Whether {@code alg} is on the list. Checked before any key lookup.
     *
     * @param alg a JOSE header's {@code alg}, or {@code null}
     * @return {@code true} for {@code EdDSA} and {@code ES384}
     */
    public static boolean listed(@Nullable String alg) {
        return EDDSA.equals(alg) || ES384.equals(alg);
    }

    /**
     * The algorithm a key verifies: {@code EdDSA} for an Ed25519 key, {@code ES384} for a P-384
     * key, nothing else. A key whose {@code alg} member says otherwise verifies nothing.
     */
    private static @Nullable String algorithmOf(JWK key) {
        String alg = null;
        if (key instanceof OctetKeyPair okp && Curve.Ed25519.equals(okp.getCurve())) {
            alg = EDDSA;
        } else if (key instanceof ECKey ec && Curve.P_384.equals(ec.getCurve())) {
            alg = ES384;
        }
        return alg != null && (key.getAlgorithm() == null || alg.equals(key.getAlgorithm().getName()))
                ? alg : null;
    }

    /**
     * One JWKS entry as a verification key, or {@code null} for an entry this SDK does not use.
     *
     * @param entry the raw JWKS array member
     * @return the key, or {@code null} to skip the entry
     */
    public static @Nullable JWK parse(JsonNode entry) {
        // Only a MISSING alg is unspecified. Nimbus reads a null one as missing, so the raw
        // member is checked before it parses the key.
        if (entry.has("alg") && !listed(entry.get("alg").textValue())) {
            return null;
        }
        try {
            JWK key = JWK.parse(entry.toString()); // refuses an EC point that is not on its curve
            return algorithmOf(key) != null ? key : null;
        } catch (ParseException | RuntimeException unusable) {
            return null; // one unusable entry does not stop the others
        }
    }

    /**
     * Verifies {@code jws} under {@code key}, which must be of the type the header's {@code alg}
     * is bound to.
     *
     * @param jws the parsed token
     * @param key a key {@link #parse} returned
     * @return {@code true} if header, key and signature agree
     * @throws JOSEException if the key cannot be used or the signature cannot be checked
     */
    public static boolean verify(JWSObject jws, JWK key) throws JOSEException {
        String alg = algorithmOf(key);
        if (alg == null || !alg.equals(jws.getHeader().getAlgorithm().getName())) {
            return false;
        }
        JWSVerifier verifier;
        if (key instanceof OctetKeyPair okp) {
            verifier = new Ed25519Verifier(okp.toPublicJWK());
        } else {
            if (jws.getSignature().decode().length != ES384_SIGNATURE_BYTES) {
                return false;
            }
            verifier = new ECDSAVerifier(((ECKey) key).toECPublicKey());
        }
        return jws.verify(verifier);
    }
}
