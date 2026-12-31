package io.axiam.sdk.webauthn;

import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * A credential the user just enrolled — the {@code 201} body of
 * {@code register/finish} (CONTRACT.md &sect;24.1).
 *
 * @param id             the AXIAM record id
 * @param credentialId   base64url credential id, as the authenticator reported it
 * @param name           the caller-supplied label
 * @param credentialType {@code "passkey"} or {@code "security_key"}, as the
 *                       server classified it
 * @param createdAt      RFC 3339 timestamp of enrolment
 * @param lastUsedAt     RFC 3339 timestamp of the last successful assertion,
 *                       {@code null} when the credential has never produced one
 * @param algorithm      the signature algorithm by name ({@code ES256}, {@code EdDSA}, …), an
 *                       open set; {@code null} while the server has not recorded it
 *                       (contract 1.76, &sect;27.18 (d))
 */
public record WebauthnCredential(
        UUID id,
        String credentialId,
        String name,
        String credentialType,
        String createdAt,
        @Nullable String lastUsedAt,
        @Nullable String algorithm) {

    /**
     * A credential whose algorithm is not recorded.
     *
     * @param id             see the record component
     * @param credentialId   see the record component
     * @param name           see the record component
     * @param credentialType see the record component
     * @param createdAt      see the record component
     * @param lastUsedAt     see the record component
     */
    public WebauthnCredential(UUID id, String credentialId, String name, String credentialType,
            String createdAt, @Nullable String lastUsedAt) {
        this(id, credentialId, name, credentialType, createdAt, lastUsedAt, null);
    }
}
