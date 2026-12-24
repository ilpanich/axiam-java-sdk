package io.axiam.sdk.internal;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.testing.GuardTokens;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** CONTRACT.md &sect;10.1 rule 13: {@code sub} is required and is a non-empty string. */
class JwksVerifierSubjectTest {

    @Test
    void aTokenWithNoUsableSubjectIsRefusedByEveryEntryPoint() throws Exception {
        try (GuardTokens tokens = new GuardTokens();
                JwksVerifier verifier = new JwksVerifier(tokens.baseUrl(), JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience())) {
            for (Object sub : new Object[] {null, "", 7}) {
                Map<String, Object> claims = GuardTokens.claims();
                claims.remove("sub");
                if (sub != null) {
                    claims.put("sub", sub);
                }
                String token = tokens.sign(claims);
                assertThrows(AuthError.class, () -> verifier.verifyAccessToken(token, GuardTokens.TENANT), "" + sub);
                assertThrows(AuthError.class,
                        () -> verifier.verifySenderConstrained(token, GuardTokens.TENANT, null), "" + sub);
            }
            assertEquals("user-1", verifier
                    .verifyAccessToken(tokens.sign(GuardTokens.claims()), GuardTokens.TENANT).getSubject());
        }
    }
}
