package io.axiam.sdk.spring;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.testing.GuardTokens;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;10.1 (contract 1.75): the audience decision and rule 14, as the defaults. */
class GuardDefaultsTest {

    @Test
    void aGuardWithNoAudienceDecisionDoesNotStart() throws Exception {
        try (GuardTokens tokens = new GuardTokens()) {
            for (String audience : new String[] {null, "", "   "}) {
                JwksVerifier verifier = new JwksVerifier(tokens.baseUrl(),
                        new JwksVerifier.LocalVerificationPolicy(null, audience, 60));
                ValidationError e = assertThrows(ValidationError.class,
                        () -> new AxiamAuthenticationFilter(verifier, GuardTokens.TENANT), "audience=" + audience);
                assertTrue(e.getMessage().contains("expectedAudience"), e.getMessage());
                assertTrue(e.getMessage().contains("acceptAnyTenantAudience"), e.getMessage());
                String token = tokens.sign(GuardTokens.claims());
                assertThrows(ValidationError.class,
                        () -> verifier.verifyAccessToken(token, GuardTokens.TENANT));
                assertThrows(ValidationError.class,
                        () -> verifier.verifySenderConstrained(token, GuardTokens.TENANT, null));
            }
        }
    }

    @Test
    void aPermissionTokenIsRefusedByDefault() throws Exception {
        try (GuardTokens tokens = new GuardTokens();
                JwksVerifier verifier = new JwksVerifier(tokens.baseUrl(),
                        new JwksVerifier.LocalVerificationPolicy(null, "api", 60))) {
            for (Object permissions : new Object[] {
                List.of(Map.of("resource_id", "11111111-1111-1111-1111-111111111111",
                        "resource_scopes", List.of("read"), "exp", 4_000_000_000L)),
                List.of(), null, "read", List.of("read")}) {
                Map<String, Object> claims = GuardTokens.claims();
                claims.put("aud", "api");
                claims.put("permissions", permissions);
                String token = tokens.sign(claims);
                assertThrows(AuthError.class,
                        () -> verifier.verifyAccessToken(token, GuardTokens.TENANT), "" + permissions);
            }
        }
    }
}
