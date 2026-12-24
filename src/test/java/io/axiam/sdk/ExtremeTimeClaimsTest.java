package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.oidc.IdTokenValidator;
import io.axiam.sdk.testing.GuardTokens;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** A signed time claim too large for a date is refused, never wrapped into an ordinary one. */
class ExtremeTimeClaimsTest {

    private static final Object[] EXTREMES = {Long.MAX_VALUE, Long.MIN_VALUE, 1e300, -1e300,
        new BigInteger("99999999999999999999999"),
        // times 1000 wraps a long round to a small positive or far-future value
        18_446_744_073_709_552L, 1L << 61};

    @Test
    void hugeExpNbfAndIatAreTypedRefusals() throws Exception {
        List<String> admitted = new ArrayList<>();
        try (GuardTokens tokens = new GuardTokens();
             JwksVerifier verifier = new JwksVerifier(tokens.baseUrl(),
                     JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience())) {
            for (String claim : new String[] {"exp", "nbf", "iat"}) {
                for (Object value : EXTREMES) {
                    long now = System.currentTimeMillis() / 1000;
                    Map<String, Object> access = GuardTokens.claims();
                    access.put(claim, value);
                    refused(admitted, "access " + claim + "=" + value,
                            () -> verifier.verifyAccessToken(sign(tokens, access, "at+jwt"), GuardTokens.TENANT));
                    Map<String, Object> id = GuardTokens.claims();
                    id.put("iss", "https://iam.example.test");
                    id.put("aud", "rp");
                    id.put("iat", now);
                    id.put(claim, value);
                    refused(admitted, "id " + claim + "=" + value, () -> IdTokenValidator.validate(
                            verifier, sign(tokens, id, "JWT"), "https://iam.example.test", "rp", null, null));
                }
            }
        }
        org.junit.jupiter.api.Assertions.assertEquals(List.of(), admitted);
    }

    private static String sign(GuardTokens tokens, Map<String, Object> claims, String typ) {
        try {
            return tokens.sign(claims, typ);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void refused(List<String> admitted, String what, Runnable verification) {
        try {
            verification.run();
            admitted.add(what + " admitted");
        } catch (AuthError expected) {
            // the typed refusal
        } catch (RuntimeException e) {
            admitted.add(what + " threw " + e.getClass().getName());
        }
    }
}
