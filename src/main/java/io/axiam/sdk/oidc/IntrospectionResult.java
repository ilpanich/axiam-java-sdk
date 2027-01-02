package io.axiam.sdk.oidc;

import io.axiam.sdk.grpc.GrpcAuthzClient;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The RFC 7662 introspection result (wire schema {@code IntrospectionResponse},
 * CONTRACT.md &sect;12.1), returned by {@code introspect}. Only
 * {@link #active()} is guaranteed; the server omits the metadata fields for
 * an inactive token.
 *
 * @param active    whether the token is currently active
 * @param sub       subject the token was issued to
 * @param clientId  client the token was issued to
 * @param scope     scope granted to the token
 * @param tokenType token type ({@code Bearer})
 * @param exp       expiry time, epoch seconds
 * @param iat       issued-at time, epoch seconds
 * @param cnf       the sender constraint, or {@code null} when the token is unbound. Present, even
 *                  naming no method this SDK knows, it MUST be applied (CONTRACT.md &sect;10.1
 *                  rule 9): an {@code active} bound token is usable only with the matching proof
 * @param aud       who the token is for, or {@code null}; compare it with your own audience
 * @param permissions the entries of a permission token, or {@code null} when the server sent none;
 *                  an empty list is not the same as none
 */
public record IntrospectionResult(
        boolean active,
        @Nullable String sub,
        @Nullable String clientId,
        @Nullable String scope,
        @Nullable String tokenType,
        @Nullable Long exp,
        @Nullable Long iat,
        GrpcAuthzClient.@Nullable CnfConfirmation cnf,
        @Nullable String aud,
        @Nullable List<RptPermission> permissions) {

    /**
     * The members this type had before contract 1.77; the three new ones are absent.
     *
     * @param active    whether the token is currently active
     * @param sub       subject the token was issued to
     * @param clientId  client the token was issued to
     * @param scope     scope granted to the token
     * @param tokenType token type
     * @param exp       expiry time, epoch seconds
     * @param iat       issued-at time, epoch seconds
     */
    public IntrospectionResult(boolean active, @Nullable String sub, @Nullable String clientId,
                               @Nullable String scope, @Nullable String tokenType, @Nullable Long exp,
                               @Nullable Long iat) {
        this(active, sub, clientId, scope, tokenType, exp, iat, null, null, null);
    }
}
