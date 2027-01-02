package io.axiam.sdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Proof of a second factor the account already has, sent as {@code factor_proof} beside the first
 * proof when a sign-in factor or a provider link changes (CONTRACT.md &sect;5.2 rule 4, &sect;38.1
 * rule 20; contract 1.77). Without it such a change is refused with
 * {@link io.axiam.sdk.errors.SecondFactorRequired}.
 *
 * <p>It is exactly one of the code of an authenticator app ({@link #totp}) and the answer of a
 * passkey or security key to {@link AxiamClient#webauthnStepUpStart} ({@link #passkey}). Every
 * proof works once.
 */
public final class SecondFactorProof {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final @Nullable Sensitive totpCode;
    private final @Nullable Sensitive stateToken;
    private final @Nullable JsonNode response;

    private SecondFactorProof(@Nullable Sensitive totpCode, @Nullable Sensitive stateToken,
                              @Nullable JsonNode response) {
        this.totpCode = totpCode;
        this.stateToken = stateToken;
        this.response = response;
    }

    /**
     * The current code of the account's authenticator app.
     *
     * @param code the code
     * @return the proof
     */
    public static SecondFactorProof totp(Sensitive code) {
        return new SecondFactorProof(Objects.requireNonNull(code, "code"), null, null);
    }

    /**
     * A passkey or security key's answer to {@code webauthnStepUpStart}.
     *
     * @param stateToken the {@code state_token} that call returned
     * @param response   the platform's response JSON, verbatim (&sect;24.6a rule 2)
     * @return the proof
     * @throws IllegalArgumentException when {@code response} is not a JSON object
     */
    public static SecondFactorProof passkey(Sensitive stateToken, String response) {
        JsonNode parsed;
        try {
            parsed = JSON.readTree(Objects.requireNonNull(response, "response"));
        } catch (JsonProcessingException e) {
            // the parser's message quotes the input
            parsed = null;
        }
        if (parsed == null || !parsed.isObject()) {
            throw new IllegalArgumentException("the authenticator response must be a JSON object");
        }
        return new SecondFactorProof(null, Objects.requireNonNull(stateToken, "stateToken"), parsed);
    }

    /**
     * The request body of a change that takes both proofs, or {@code null} when neither is given.
     * The management operations use it.
     *
     * @param first  the password or step-up token, or {@code null}
     * @param factor the second factor, or {@code null}
     * @return the body's members, or {@code null}
     */
    public static @Nullable Map<String, Object> confirmation(@Nullable LinkProof first,
                                                             @Nullable SecondFactorProof factor) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (first != null) {
            body.put(first.member(), first.value());
        }
        if (factor != null) {
            body.put("factor_proof", factor.totpCode != null
                    ? Map.of("totp_code", factor.totpCode)
                    : Map.of("state_token", Objects.requireNonNull(factor.stateToken),
                            "response", Objects.requireNonNull(factor.response)));
        }
        return body.isEmpty() ? null : body;
    }

    /** Puts {@code factor_proof} into a request body. */
    void writeTo(ObjectNode body) {
        ObjectNode proof = body.putObject("factor_proof");
        if (totpCode != null) {
            proof.put("totp_code", totpCode.expose());
        } else {
            proof.put("state_token", Objects.requireNonNull(stateToken).expose());
            proof.set("response", Objects.requireNonNull(response));
        }
    }

    @Override
    public String toString() {
        return "SecondFactorProof[SENSITIVE]";
    }
}
