package io.axiam.sdk.oidc;

import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * The OIDC Discovery 1.0 metadata document served by
 * {@code GET /.well-known/openid-configuration} (wire schema
 * {@code OidcDiscoveryDocument}, CONTRACT.md &sect;12.1). Every field is
 * required by the server's schema.
 *
 * <p>Field names keep their wire (snake_case) spelling deliberately: this
 * type IS a protocol document, cross-referenced against OIDC Discovery 1.0 /
 * RFC 8414 by name (CONTRACT.md &sect;12 T1 reference judgment call 3).
 *
 * <p>{@link #issuer()} is the <strong>authoritative</strong> issuer for
 * ID-token validation (CONTRACT.md &sect;12.4 rule 3). It may legitimately
 * differ from the client's base URL when AXIAM runs behind a proxy, so this
 * SDK never rejects a document on an issuer/base-URL mismatch (&sect;12.3
 * rule 6). Likewise {@link #jwks_uri()} is read from here rather than
 * hardcoded.
 *
 * @param issuer                                   the authorization server's issuer identifier — the value an ID token's {@code iss} claim must equal exactly
 * @param authorization_endpoint                   the authorization endpoint {@code oidcBegin} builds its redirect URL from
 * @param token_endpoint                           the token endpoint used by {@code oidcExchange}, {@code oidcRefresh}, and {@code loginClientCredentials}
 * @param userinfo_endpoint                        the userinfo endpoint; advertised by the server but deliberately never called by this SDK (CONTRACT.md &sect;12.3 rule 5)
 * @param jwks_uri                                 URI of the JWKS document whose keys verify ID-token signatures (CONTRACT.md &sect;12.4 rule 2)
 * @param revocation_endpoint                      the RFC 7009 revocation endpoint used by {@code revoke}
 * @param introspection_endpoint                   the RFC 7662 introspection endpoint used by {@code introspect}
 * @param response_types_supported                 OAuth2 {@code response_type} values the server supports
 * @param subject_types_supported                  subject identifier types the server supports
 * @param id_token_signing_alg_values_supported     ID-token signing algorithms the server advertises; informational only — CONTRACT.md &sect;12.4 rule 1 pins verification to {@code EdDSA} and {@code ES384} regardless of what appears here
 * @param scopes_supported                         scopes the server supports
 * @param token_endpoint_auth_methods_supported     client-authentication methods the token endpoint supports ({@code client_secret_post}, CONTRACT.md &sect;12.1 note 3)
 * @param claims_supported                         claims the server may include in an ID token
 * @param grant_types_supported                    grant types the token endpoint supports
 * @param device_authorization_endpoint            the RFC 8628 device authorization endpoint used by {@code deviceAuthorize} (CONTRACT.md &sect;14.1); {@code null} when the server does not implement the device grant — its absence is an error at call time, never a cue to build the URL by concatenation
 * @param pushed_authorization_request_endpoint    the RFC 9126 pushed authorization request endpoint used by {@code oidcPar} (CONTRACT.md &sect;26.1); {@code null} when the server does not implement PAR — its absence is an error at call time, never a cue to build {@code <issuer>/oauth2/par} by concatenation
 * @param end_session_endpoint                     the OIDC RP-Initiated Logout 1.0 endpoint used by {@code logoutUrl} (CONTRACT.md &sect;12.7.2 rule 1); {@code null} when unsupported, and never synthesised from the issuer — code that concatenates works against AXIAM and breaks against every other OP the same application is pointed at
 * @param backchannel_logout_supported             whether the OP sends back-channel logout tokens
 * @param backchannel_logout_session_supported     whether those logout tokens carry {@code sid}; AXIAM always sends it
 * @param mtls_endpoint_aliases                    the RFC 8705 &sect;5 endpoint aliases for a deployment that terminates mutual TLS on a host other than the issuer's own (contract 1.40, CONTRACT.md &sect;21.3 rule 2); {@code null} means "no separate host", <strong>not</strong> "mTLS unsupported" — a deployment running {@code client_auth = optional} on one listener serves both populations at the conventional endpoints and correctly publishes nothing here, so a client treating absence as an error would refuse the most common mTLS topology AXIAM ships
 * @param code_challenge_methods_supported         the PKCE {@code code_challenge_method} values the server supports (RFC 8414 / RFC 7636), added to the wire schema as REQUIRED in contract 1.42 but modelled here as optional: RFC 8414 defines no default for this member, so its absence does not mean {@code S256} (CONTRACT.md &sect;21.5). A document from a non-AXIAM OP that omits it must still parse. Informational only — CONTRACT.md &sect;12 pins this SDK to {@code S256} regardless of what appears here
 * @param token_endpoint_auth_signing_alg_values_supported the JWS algorithms the token endpoint accepts for {@code private_key_jwt} / {@code client_secret_jwt} client assertions (RFC 8414, CONTRACT.md &sect;21.8), added to the wire schema as REQUIRED in contract 1.42 but modelled here as optional for the same reason as {@code code_challenge_methods_supported}
 * @param backchannel_authentication_endpoint     the CIBA Core &sect;4 backchannel authentication endpoint used by {@code cibaInitiate} (contract 1.58, CONTRACT.md &sect;33.1); {@code null} when the server does not implement CIBA — never synthesised from the issuer
 * @param backchannel_token_delivery_modes_supported the CIBA delivery modes the server supports ({@code poll}, {@code ping}), or {@code null}; a statement about the server, never about a given client's registration
 * @param backchannel_user_code_parameter_supported whether the server accepts a CIBA {@code user_code} ({@code false} at AXIAM), or {@code null} when absent; this SDK never sends one either way
 * @param backchannel_authentication_request_signing_alg_values_supported the algorithms a signed CIBA request may use ({@code PS256}, {@code ES256}, {@code EdDSA}), or {@code null}
 */
public record OidcConfiguration(
        String issuer,
        String authorization_endpoint,
        String token_endpoint,
        String userinfo_endpoint,
        String jwks_uri,
        String revocation_endpoint,
        String introspection_endpoint,
        List<String> response_types_supported,
        List<String> subject_types_supported,
        List<String> id_token_signing_alg_values_supported,
        List<String> scopes_supported,
        List<String> token_endpoint_auth_methods_supported,
        List<String> claims_supported,
        List<String> grant_types_supported,
        @Nullable String device_authorization_endpoint,
        @Nullable String pushed_authorization_request_endpoint,
        @Nullable String end_session_endpoint,
        boolean backchannel_logout_supported,
        boolean backchannel_logout_session_supported,
        @Nullable MtlsEndpointAliases mtls_endpoint_aliases,
        @Nullable List<String> code_challenge_methods_supported,
        @Nullable List<String> token_endpoint_auth_signing_alg_values_supported,
        @Nullable String backchannel_authentication_endpoint,
        @Nullable List<String> backchannel_token_delivery_modes_supported,
        @Nullable Boolean backchannel_user_code_parameter_supported,
        @Nullable List<String> backchannel_authentication_request_signing_alg_values_supported) {

    /**
     * Defensively copies every list component so a caller cannot mutate this
     * (otherwise fully immutable) record's collections after construction.
     *
     * @param issuer the authorization server's issuer identifier
     * @param authorization_endpoint the authorization endpoint
     * @param token_endpoint the token endpoint
     * @param userinfo_endpoint the userinfo endpoint
     * @param jwks_uri the JWKS document URI
     * @param revocation_endpoint the revocation endpoint
     * @param introspection_endpoint the introspection endpoint
     * @param response_types_supported supported {@code response_type} values
     * @param subject_types_supported supported subject identifier types
     * @param id_token_signing_alg_values_supported advertised ID-token signing algorithms
     * @param scopes_supported supported scopes
     * @param token_endpoint_auth_methods_supported supported client-authentication methods
     * @param claims_supported claims the server may include in an ID token
     * @param grant_types_supported supported grant types
     * @param device_authorization_endpoint the RFC 8628 device authorization endpoint, or {@code null}
     * @param pushed_authorization_request_endpoint the RFC 9126 PAR endpoint, or {@code null}
     * @param end_session_endpoint the RP-initiated logout endpoint, or {@code null}
     * @param backchannel_logout_supported whether the OP sends logout tokens
     * @param backchannel_logout_session_supported whether those tokens carry {@code sid}
     * @param mtls_endpoint_aliases the RFC 8705 &sect;5 endpoint aliases, or {@code null}
     * @param code_challenge_methods_supported supported PKCE {@code code_challenge_method} values, or {@code null} when the document carries none
     * @param token_endpoint_auth_signing_alg_values_supported supported client-assertion signing algorithms, or {@code null} when the document carries none
     * @param backchannel_authentication_endpoint the CIBA endpoint, or {@code null}
     * @param backchannel_token_delivery_modes_supported the CIBA delivery modes, or {@code null}
     * @param backchannel_user_code_parameter_supported whether a CIBA {@code user_code} is accepted, or {@code null}
     * @param backchannel_authentication_request_signing_alg_values_supported the signed-request algorithms, or {@code null}
     */
    public OidcConfiguration {
        response_types_supported = List.copyOf(response_types_supported);
        subject_types_supported = List.copyOf(subject_types_supported);
        id_token_signing_alg_values_supported = List.copyOf(id_token_signing_alg_values_supported);
        scopes_supported = List.copyOf(scopes_supported);
        token_endpoint_auth_methods_supported = List.copyOf(token_endpoint_auth_methods_supported);
        claims_supported = List.copyOf(claims_supported);
        grant_types_supported = List.copyOf(grant_types_supported);
        // Absent stays absent. Substituting an empty list here would erase the
        // distinction RFC 8414 turns on: "the OP published no value" is not
        // "the OP supports nothing", and §21.5 is explicit that absence must
        // not be read as a default.
        code_challenge_methods_supported = code_challenge_methods_supported == null
                ? null : List.copyOf(code_challenge_methods_supported);
        token_endpoint_auth_signing_alg_values_supported =
                token_endpoint_auth_signing_alg_values_supported == null
                        ? null : List.copyOf(token_endpoint_auth_signing_alg_values_supported);
        backchannel_token_delivery_modes_supported = backchannel_token_delivery_modes_supported == null
                ? null : List.copyOf(backchannel_token_delivery_modes_supported);
        backchannel_authentication_request_signing_alg_values_supported =
                backchannel_authentication_request_signing_alg_values_supported == null
                        ? null : List.copyOf(backchannel_authentication_request_signing_alg_values_supported);
    }

    /**
     * The pre-contract-1.40 arity, for source compatibility: a document with
     * no RFC 8705 &sect;5 aliases.
     *
     * <p>{@code mtls_endpoint_aliases} was added as a component in contract
     * 1.40, which would otherwise have stopped every existing
     * {@code new OidcConfiguration(...)} call from compiling. The change is
     * additive and server-side — no deployment publishes the member until an
     * operator configures an mTLS host — so an existing caller means exactly
     * this: no separate mTLS host (CONTRACT.md &sect;21.3 rule 2).
     *
     * @param issuer the authorization server's issuer identifier
     * @param authorization_endpoint the authorization endpoint
     * @param token_endpoint the token endpoint
     * @param userinfo_endpoint the userinfo endpoint
     * @param jwks_uri the JWKS document URI
     * @param revocation_endpoint the revocation endpoint
     * @param introspection_endpoint the introspection endpoint
     * @param response_types_supported supported {@code response_type} values
     * @param subject_types_supported supported subject identifier types
     * @param id_token_signing_alg_values_supported advertised ID-token signing algorithms
     * @param scopes_supported supported scopes
     * @param token_endpoint_auth_methods_supported supported client-authentication methods
     * @param claims_supported claims the server may include in an ID token
     * @param grant_types_supported supported grant types
     * @param device_authorization_endpoint the RFC 8628 device authorization endpoint, or {@code null}
     * @param pushed_authorization_request_endpoint the RFC 9126 PAR endpoint, or {@code null}
     * @param end_session_endpoint the RP-initiated logout endpoint, or {@code null}
     * @param backchannel_logout_supported whether the OP sends logout tokens
     * @param backchannel_logout_session_supported whether those tokens carry {@code sid}
     */
    public OidcConfiguration(
            String issuer,
            String authorization_endpoint,
            String token_endpoint,
            String userinfo_endpoint,
            String jwks_uri,
            String revocation_endpoint,
            String introspection_endpoint,
            List<String> response_types_supported,
            List<String> subject_types_supported,
            List<String> id_token_signing_alg_values_supported,
            List<String> scopes_supported,
            List<String> token_endpoint_auth_methods_supported,
            List<String> claims_supported,
            List<String> grant_types_supported,
            @Nullable String device_authorization_endpoint,
            @Nullable String pushed_authorization_request_endpoint,
            @Nullable String end_session_endpoint,
            boolean backchannel_logout_supported,
            boolean backchannel_logout_session_supported) {
        this(issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri,
                revocation_endpoint, introspection_endpoint, response_types_supported,
                subject_types_supported, id_token_signing_alg_values_supported, scopes_supported,
                token_endpoint_auth_methods_supported, claims_supported, grant_types_supported,
                device_authorization_endpoint, pushed_authorization_request_endpoint,
                end_session_endpoint, backchannel_logout_supported,
                backchannel_logout_session_supported, null);
    }

    /**
     * The pre-contract-1.42 arity, for source compatibility: a document
     * carrying no {@code code_challenge_methods_supported} and no
     * {@code token_endpoint_auth_signing_alg_values_supported}.
     *
     * <p>Both were added as components in contract 1.42, which would
     * otherwise have stopped every existing 20-argument
     * {@code new OidcConfiguration(...)} call from compiling. Both are
     * modelled {@code @Nullable} rather than defaulted, and this constructor
     * passes {@code null} for exactly that reason: RFC 8414 defines no
     * default for either member, so "the caller did not supply one" must
     * stay distinguishable from "the OP advertises {@code S256}"
     * (CONTRACT.md &sect;21.5).
     *
     * @param issuer the authorization server's issuer identifier
     * @param authorization_endpoint the authorization endpoint
     * @param token_endpoint the token endpoint
     * @param userinfo_endpoint the userinfo endpoint
     * @param jwks_uri the JWKS document URI
     * @param revocation_endpoint the revocation endpoint
     * @param introspection_endpoint the introspection endpoint
     * @param response_types_supported supported {@code response_type} values
     * @param subject_types_supported supported subject identifier types
     * @param id_token_signing_alg_values_supported advertised ID-token signing algorithms
     * @param scopes_supported supported scopes
     * @param token_endpoint_auth_methods_supported supported client-authentication methods
     * @param claims_supported claims the server may include in an ID token
     * @param grant_types_supported supported grant types
     * @param device_authorization_endpoint the RFC 8628 device authorization endpoint, or {@code null}
     * @param pushed_authorization_request_endpoint the RFC 9126 PAR endpoint, or {@code null}
     * @param end_session_endpoint the RP-initiated logout endpoint, or {@code null}
     * @param backchannel_logout_supported whether the OP sends logout tokens
     * @param backchannel_logout_session_supported whether those tokens carry {@code sid}
     * @param mtls_endpoint_aliases the RFC 8705 &sect;5 endpoint aliases, or {@code null}
     */
    public OidcConfiguration(
            String issuer,
            String authorization_endpoint,
            String token_endpoint,
            String userinfo_endpoint,
            String jwks_uri,
            String revocation_endpoint,
            String introspection_endpoint,
            List<String> response_types_supported,
            List<String> subject_types_supported,
            List<String> id_token_signing_alg_values_supported,
            List<String> scopes_supported,
            List<String> token_endpoint_auth_methods_supported,
            List<String> claims_supported,
            List<String> grant_types_supported,
            @Nullable String device_authorization_endpoint,
            @Nullable String pushed_authorization_request_endpoint,
            @Nullable String end_session_endpoint,
            boolean backchannel_logout_supported,
            boolean backchannel_logout_session_supported,
            @Nullable MtlsEndpointAliases mtls_endpoint_aliases) {
        this(issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri,
                revocation_endpoint, introspection_endpoint, response_types_supported,
                subject_types_supported, id_token_signing_alg_values_supported, scopes_supported,
                token_endpoint_auth_methods_supported, claims_supported, grant_types_supported,
                device_authorization_endpoint, pushed_authorization_request_endpoint,
                end_session_endpoint, backchannel_logout_supported,
                backchannel_logout_session_supported, mtls_endpoint_aliases, null, null);
    }

    /**
     * The pre-contract-1.58 arity, for source compatibility: a document
     * carrying none of the four CIBA members (CONTRACT.md &sect;21.5, &sect;33),
     * i.e. a server that does not advertise CIBA.
     *
     * @param issuer the authorization server's issuer identifier
     * @param authorization_endpoint the authorization endpoint
     * @param token_endpoint the token endpoint
     * @param userinfo_endpoint the userinfo endpoint
     * @param jwks_uri the JWKS document URI
     * @param revocation_endpoint the revocation endpoint
     * @param introspection_endpoint the introspection endpoint
     * @param response_types_supported supported {@code response_type} values
     * @param subject_types_supported supported subject identifier types
     * @param id_token_signing_alg_values_supported advertised ID-token signing algorithms
     * @param scopes_supported supported scopes
     * @param token_endpoint_auth_methods_supported supported client-authentication methods
     * @param claims_supported claims the server may include in an ID token
     * @param grant_types_supported supported grant types
     * @param device_authorization_endpoint the RFC 8628 device authorization endpoint, or {@code null}
     * @param pushed_authorization_request_endpoint the RFC 9126 PAR endpoint, or {@code null}
     * @param end_session_endpoint the RP-initiated logout endpoint, or {@code null}
     * @param backchannel_logout_supported whether the OP sends logout tokens
     * @param backchannel_logout_session_supported whether those tokens carry {@code sid}
     * @param mtls_endpoint_aliases the RFC 8705 &sect;5 endpoint aliases, or {@code null}
     * @param code_challenge_methods_supported supported PKCE methods, or {@code null}
     * @param token_endpoint_auth_signing_alg_values_supported supported client-assertion algorithms, or {@code null}
     */
    public OidcConfiguration(
            String issuer,
            String authorization_endpoint,
            String token_endpoint,
            String userinfo_endpoint,
            String jwks_uri,
            String revocation_endpoint,
            String introspection_endpoint,
            List<String> response_types_supported,
            List<String> subject_types_supported,
            List<String> id_token_signing_alg_values_supported,
            List<String> scopes_supported,
            List<String> token_endpoint_auth_methods_supported,
            List<String> claims_supported,
            List<String> grant_types_supported,
            @Nullable String device_authorization_endpoint,
            @Nullable String pushed_authorization_request_endpoint,
            @Nullable String end_session_endpoint,
            boolean backchannel_logout_supported,
            boolean backchannel_logout_session_supported,
            @Nullable MtlsEndpointAliases mtls_endpoint_aliases,
            @Nullable List<String> code_challenge_methods_supported,
            @Nullable List<String> token_endpoint_auth_signing_alg_values_supported) {
        this(issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri,
                revocation_endpoint, introspection_endpoint, response_types_supported,
                subject_types_supported, id_token_signing_alg_values_supported, scopes_supported,
                token_endpoint_auth_methods_supported, claims_supported, grant_types_supported,
                device_authorization_endpoint, pushed_authorization_request_endpoint,
                end_session_endpoint, backchannel_logout_supported,
                backchannel_logout_session_supported, mtls_endpoint_aliases,
                code_challenge_methods_supported, token_endpoint_auth_signing_alg_values_supported,
                null, null, null, null);
    }
}
