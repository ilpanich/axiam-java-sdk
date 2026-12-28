package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.oidc.IdTokenValidator;
import io.axiam.sdk.testing.GuardTokens;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** CONTRACT.md &sect;10.1 "Time claims" (contract 1.75): 0..253402300799, fractions allowed. */
class TimeClaimRangeTest {

    private static final long PERMISSION_EXP = 4_000_000_000L;

    @Test
    void valuesOutsideTheRangeOrNotNumbersAreRefused() throws Exception {
        List<String> admitted = new ArrayList<>();
        try (GuardTokens tokens = new GuardTokens(); JwksVerifier verifier = verifier(tokens)) {
            for (String claim : new String[] {"exp", "nbf", "iat"}) {
                for (Object value : new Object[] {"1", -1, -0.5, 253_402_300_800L, null}) {
                    Map<String, Object> access = GuardTokens.claims();
                    access.put(claim, value);
                    refused(admitted, "access " + claim + "=" + value,
                            () -> verifier.verifyAccessToken(sign(tokens, access, "at+jwt"), GuardTokens.TENANT));
                    Map<String, Object> id = idClaims();
                    id.put(claim, value);
                    refused(admitted, "id " + claim + "=" + value, () -> IdTokenValidator.validate(
                            verifier, sign(tokens, id, "JWT"), "https://iam.example.test", "rp", null, null));
                }
            }
            for (Object value : new Object[] {-1, 253_402_300_800L}) {
                Map<String, Object> rpt = permissionClaims(value);
                refused(admitted, "permission exp=" + value,
                        () -> verifier.verifyAccessToken(sign(tokens, rpt, "at+jwt"), GuardTokens.TENANT));
            }
        }
        assertEquals(List.of(), admitted);
    }

    @Test
    void fractionsAreAcceptedAndRoundedSoThatATokenNeverLivesLonger() throws Exception {
        try (GuardTokens tokens = new GuardTokens(); JwksVerifier verifier = verifier(tokens)) {
            Map<String, Object> claims = idClaims();
            claims.put("exp", 4_000_000_000.9);
            claims.put("nbf", 1_000.2);
            claims.put("iat", 1_000.2);
            for (com.nimbusds.jwt.JWTClaimsSet seen : List.of(
                    verifier.verifyAccessToken(tokens.sign(claims, "at+jwt"), GuardTokens.TENANT),
                    verifier.verifyForOidc(tokens.sign(claims, "JWT")))) {
                assertEquals(4_000_000_000_000L, seen.getExpirationTime().getTime());
                assertEquals(1_001_000L, seen.getNotBeforeTime().getTime());
                assertEquals(1_001_000L, seen.getIssueTime().getTime());
            }
        }
    }

    @Test
    void aPermissionExpMayBeAFractionOrAnExponent() throws Exception {
        try (GuardTokens tokens = new GuardTokens(); JwksVerifier verifier = verifier(tokens)) {
            for (Object value : new Object[] {PERMISSION_EXP + 0.9, 1e10, 4_000_000_000.0}) {
                var claims = verifier.verifyAccessToken(
                        tokens.sign(permissionClaims(value), "at+jwt"), GuardTokens.TENANT);
                assertEquals((long) Math.floor((Double) value), verifier.permissions(claims).get(0).exp());
            }
        }
    }

    private static JwksVerifier verifier(GuardTokens tokens) {
        return new JwksVerifier(tokens.baseUrl(), JwksVerifier.LocalVerificationPolicy.defaults()
                .withAcceptAnyTenantAudience().withAcceptPermissionTokens());
    }

    private static Map<String, Object> idClaims() {
        Map<String, Object> id = GuardTokens.claims();
        id.put("iss", "https://iam.example.test");
        id.put("aud", "rp");
        id.put("iat", System.currentTimeMillis() / 1000);
        return id;
    }

    private static Map<String, Object> permissionClaims(Object exp) {
        Map<String, Object> claims = GuardTokens.claims();
        claims.put("permissions", List.of(Map.of(
                "resource_id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "resource_scopes", List.of("read"), "exp", exp)));
        return claims;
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
            admitted.add(what);
        } catch (AuthError expected) {
            // the typed refusal
        }
    }
}
