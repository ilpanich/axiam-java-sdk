package io.axiam.sdk;

import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.OAuthProtocolError;
import io.axiam.sdk.oidc.ExchangedToken;
import io.axiam.sdk.oidc.OidcOperations;
import io.axiam.sdk.testutil.OidcTestSupport;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Token Exchange (RFC 8693) — CONTRACT.md &sect;15.
 *
 * <p>Most of &sect;15 is a list of things an SDK must <em>not</em> helpfully
 * do, so most of these tests assert an absence: no defaulted
 * {@code actorToken}, no auto-narrow after {@code invalid_scope}, no
 * synthesised refresh token, no adoption.
 */
class AxiamClientTokenExchangeTest {

    private static final String TENANT_ID = "33333333-3333-3333-3333-333333333333";
    private static final String SUBJECT_TOKEN = "subject-token-value";
    private static final String ACTOR_TOKEN = "actor-token-value";
    private static final String ISSUED_TOKEN = "issued-narrow-token";

    private static MockResponse exchangeResponse(String scope, boolean withRefreshToken) {
        StringBuilder body = new StringBuilder("{")
                .append("\"access_token\":\"").append(ISSUED_TOKEN).append("\",")
                .append("\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\",")
                .append("\"token_type\":\"Bearer\",")
                .append("\"expires_in\":300");
        if (scope != null) {
            body.append(",\"scope\":\"").append(scope).append("\"");
        }
        if (withRefreshToken) {
            body.append(",\"refresh_token\":\"should-not-exist\"");
        }
        body.append("}");
        return new MockResponse()
                .setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(body.toString());
    }

    private static AxiamClient.Builder confidential(String base) {
        return AxiamClient.builder(base, TENANT_ID)
                .oidcClientId("api-gateway")
                .oidcClientSecret("gateway-secret");
    }

    /**
     * §15.2 rule 11 (contract 1.75): {@code client_ip} is sent once, unchanged, as
     * {@code axiam_client_ip}, and not at all when the caller gives none.
     */
    @Test
    void clientIpIsSentOnceAndOnlyWhenGiven() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                OidcOperations operations = client;
                for (String address : new String[] {null, "2001:db8::1"}) {
                    operations.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE,
                            null, null, null, null, null, null, address);
                }
            }
            List<String> forms = new java.util.ArrayList<>();
            for (int i = server.getRequestCount(); i > 0; i--) {
                String body = server.takeRequest().getBody().readUtf8();
                if (body.contains("grant_type=")) {
                    forms.add(body);
                }
            }
            assertEquals(2, forms.size());
            assertFalse(forms.get(0).contains("axiam_client_ip"), forms.get(0));
            assertEquals(2, forms.get(1).split("axiam_client_ip=2001%3Adb8%3A%3A1", -1).length, forms.get(1));
        }
    }

    @Test
    void exchangeSendsTheRfc8693GrantAndAuthenticates() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE, null,
                        List.of("orders:read", "orders:write"), "orders-service", null, null, null);

                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();

                assertTrue(body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"));
                assertTrue(body.contains("subject_token=" + SUBJECT_TOKEN));
                assertTrue(body.contains("subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"));
                assertTrue(body.contains("scope=orders%3Aread+orders%3Awrite"));
                assertTrue(body.contains("audience=orders-service"));
                assertTrue(body.contains("client_secret=gateway-secret"),
                        "§15.1: the exchanging client is confidential and authenticates");

                assertEquals(ISSUED_TOKEN, result.accessToken().expose());
                assertEquals("urn:ietf:params:oauth:token-type:access_token", result.issuedTokenType(),
                        "§15.2 rule 6: issued_token_type is surfaced, not dropped");
            }
        }
    }

    @Test
    void aPublicClientFailsBeforeAnyWireCall() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.start();

            try (AxiamClient client = AxiamClient.builder(base, TENANT_ID).oidcClientId("api-gateway").build()) {
                assertThrows(AuthError.class,
                        () -> client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE));
                // Only discovery went out.
                assertEquals(1, server.getRequestCount());
            }
        }
    }

    @Test
    void absentActorTokenIsNeverDefaulted() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE);

                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();

                // §15.2 rule 1: passing no actor token asks for IMPERSONATION.
                // An SDK that helpfully substituted its own session token would
                // silently turn that into a delegation — a different operation
                // with different risk.
                assertFalse(body.contains("actor_token"));
            }
        }
    }

    @Test
    void actorTokenAndTypeAreSentAsAPair() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse(null, false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE,
                                Sensitive.of(ACTOR_TOKEN),
                        null, null, null, null, null);

                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();

                assertTrue(body.contains("actor_token=" + ACTOR_TOKEN));
                // RFC 8693 §2.1 requires the pair; the type alone is a
                // malformed request.
                assertTrue(body.contains("actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"));
            }
        }
    }

    /**
     * &sect;15.6, contract 1.60 (&sect;15.2 rule 9): an {@code actor_token} the mock answers with
     * {@code 400 invalid_request} (<q>actor_token was not issued to the exchanging client</q>)
     * surfaces that error unchanged, with exactly one request and no rewriting.
     */
    @Test
    void s156ActorTokenNotIssuedToTheExchangingClientSurfacesUnchanged() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(oauthErrorWithDescription("invalid_request",
                    "actor_token was not issued to the exchanging client"));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                OAuthProtocolError error = assertThrows(OAuthProtocolError.class,
                        () -> client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE,
                                Sensitive.of(ACTOR_TOKEN), List.of("orders:read"), null, null, null, null));

                assertEquals("invalid_request", error.error());
                assertEquals("actor_token was not issued to the exchanging client", error.errorDescription());
                assertEquals(2, server.getRequestCount(), "discovery + exactly one exchange: no retry");
                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();
                assertTrue(body.contains("actor_token=" + ACTOR_TOKEN),
                        "sent as written: not dropped into an impersonation, not replaced by a token of the SDK's own");
                assertTrue(body.contains("scope=orders%3Aread"), "the scope is not rewritten either");
            }
        }
    }

    /**
     * &sect;15.2 rule 9, the documented usage: the actor is the same client's own
     * {@code client_credentials} token, which the caller obtains and passes (the SDK supplies no
     * default). The README example is this sequence.
     */
    @Test
    void theActorIsTheSameClientsClientCredentialsTokenPassedByTheCaller() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(OidcTestSupport.tokenResponse("cc-token-of-this-client", null, null));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                Sensitive actor = client.loginClientCredentials().accessToken();
                client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE,
                        actor, List.of("orders:read"), "orders-service", null, null, null);

                server.takeRequest();
                String cc = server.takeRequest().getBody().readUtf8();
                assertTrue(cc.contains("grant_type=client_credentials"));
                assertTrue(cc.contains("client_id=api-gateway"));
                String exchange = server.takeRequest().getBody().readUtf8();
                assertTrue(exchange.contains("actor_token=cc-token-of-this-client"));
                assertTrue(exchange.contains("client_id=api-gateway"), "the exchange authenticates as the same client");
            }
        }
    }

    @Test
    void theSixErrorCodesReachTheCallerUnchanged() throws Exception {
        // Including cross-tenant, which the server deliberately collapses into
        // invalid_grant — the SDK must not re-derive the distinction it
        // withheld (that is a tenant-enumeration signal).
        for (String code : List.of("invalid_request", "invalid_grant", "invalid_scope",
                "invalid_target", "unauthorized_client")) {
            try (MockWebServer server = new MockWebServer()) {
                String base = server.url("/").toString();
                server.enqueue(OidcTestSupport.discoveryResponse(base));
                server.enqueue(OidcTestSupport.oauthError(400, code));
                server.start();

                try (AxiamClient client = confidential(base).build()) {
                    OAuthProtocolError error = assertThrows(OAuthProtocolError.class,
                            () -> client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE, null,
                                    List.of("orders:read", "orders:admin"), null, null, null, null));

                    assertEquals(code, error.error());
                    // §15.2 rules 2-3: no retry, no downgrade, no
                    // auto-narrowing. The server refuses rather than silently
                    // narrowing precisely so the caller finds out HERE.
                    assertEquals(2, server.getRequestCount());
                }
            }
        }
    }

    @Test
    void aServerSentRefreshTokenIsNotSurfaced() throws Exception {
        // Deliberately hostile fixture: RFC 8693 issues no refresh token, so
        // the record has no component for one and there is nothing to
        // synthesise.
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", true));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE);
                assertFalse(result.toString().contains("should-not-exist"));
                assertEquals(ISSUED_TOKEN, result.accessToken().expose());
            }
        }
    }

    @Test
    void theGrantedScopeIsReadableWhenNarrowerThanRequested() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE, null,
                        List.of("orders:read", "orders:write"), null, null, null, null);

                // §15.2 rule 7: the response scope is the GRANTED set and may
                // be narrower than requested even on success.
                assertEquals("orders:read", result.scope());
            }
        }
    }

    @Test
    void anAbsentScopeIsNull() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse(null, false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                assertNull(client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE).scope());
            }
        }
    }

    @Test
    void theIssuedTokenIsRedacted() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE);
                assertFalse(result.toString().contains(ISSUED_TOKEN),
                        "§15.5: the issued token is a bearer credential and must not render");
                assertFalse(result.accessToken().toString().contains(ISSUED_TOKEN));
            }
        }
    }

    @Test
    void aFailedExchangeNeverEchoesTheSubjectToken() throws Exception {
        // §15.5 calls this out specifically: an exchange failure is exactly
        // when a naive implementation logs the request body.
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(OidcTestSupport.oauthError(400, "invalid_grant"));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                OAuthProtocolError error = assertThrows(OAuthProtocolError.class,
                        () -> client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), OidcOperations.ACCESS_TOKEN_TYPE,
                                Sensitive.of(ACTOR_TOKEN),
                                null, null, null, null, null));

                assertFalse(error.getMessage().contains(SUBJECT_TOKEN));
                assertFalse(error.getMessage().contains(ACTOR_TOKEN));
            }
        }
    }

    // -----------------------------------------------------------------------
    // §15.7 — external-IdP subject tokens (X4)
    //
    // No new operation: the same tokenExchange carries a partner IdP's token.
    // What changes is which subject tokens the server accepts and what its
    // refusals mean, so these tests are about not getting in the way of
    // either.
    // -----------------------------------------------------------------------

    /**
     * A token minted by a partner's IdP. Opaque to the SDK — deliberately not
     * a well-formed JWT, because nothing here may decode it.
     */
    private static final String EXTERNAL_SUBJECT_TOKEN = "partner-idp-subject-token";

    /**
     * The one normative {@code error_description} (&sect;15.7). It means "fix
     * the AXIAM trust configuration", not "fix your token".
     */
    private static final String ISSUER_NOT_CONFIGURED =
            "the subject token's issuer is not configured for token exchange";

    private static MockResponse oauthErrorWithDescription(String code, String description) {
        return new MockResponse()
                .setResponseCode(400)
                .setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"" + code + "\",\"error_description\":\"" + description + "\"}");
    }

    @Test
    void anExternalSubjectTokenTypeIsSentVerbatim() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("read:orders", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(
                        Sensitive.of(EXTERNAL_SUBJECT_TOKEN), OidcOperations.JWT_TOKEN_TYPE,
                        null, List.of("read:orders"), "https://orders.internal", null, null, null);

                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();
                // The caller named …:jwt, so …:jwt goes on the wire. §15.7:
                // the SDK must not inspect the subject token to pick this,
                // and must not override it.
                assertTrue(body.contains("subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt"),
                        "the caller's …:jwt must reach the wire, got: " + body);
                assertTrue(body.contains("subject_token=" + EXTERNAL_SUBJECT_TOKEN));
                // Delegation across a trust boundary is unsupported; nothing
                // may add one.
                assertFalse(body.contains("actor_token"),
                        "§15.7: no actor_token may be invented for an external exchange");

                // The cross-domain path is not a different result shape, and
                // §15.2 rules 6-7 still hold.
                assertEquals(ISSUED_TOKEN, result.accessToken().expose());
                assertEquals("urn:ietf:params:oauth:token-type:access_token",
                        result.issuedTokenType());
                assertEquals("read:orders", result.scope());
            }
        }
    }

    @Test
    void theSubjectTokenTypeIsNeverInferredFromTheToken() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("orders:read", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                // A subject token that *looks* exactly like a JWT, presented as
                // an access token. An SDK that sniffed the token would
                // "correct" this to …:jwt; §15.7 says it must not look, so what
                // the caller named is what goes out. Being able to hold this
                // wrong is the point: only the caller knows.
                String jwtShaped =
                        "eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJodHRwczovL3BhcnRuZXIuZXhhbXBsZS8ifQ.sig";
                client.tokenExchange(Sensitive.of(jwtShaped), OidcOperations.ACCESS_TOKEN_TYPE);

                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();
                assertTrue(body.contains(
                        "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"),
                        "§15.7: the token's shape must not override the caller, got: " + body);
            }
        }
    }

    @Test
    void anOmittedSubjectTokenTypeNeverReachesTheWire() throws Exception {
        // §15.1: the type is REQUIRED and has no default. Java cannot demand a
        // non-null argument at compile time, so the demand lands at the call —
        // client-side, with no wire call. Sending …:access_token instead would
        // be the SDK choosing on the caller's behalf, which §15.7 forbids; and
        // for a caller who actually held a refresh token it would trade the
        // invalid_request that NAMES the type for a generic invalid_grant.
        for (String omitted : new String[] {null, "", "   "}) {
            try (MockWebServer server = new MockWebServer()) {
                String base = server.url("/").toString();
                server.enqueue(OidcTestSupport.discoveryResponse(base));
                server.start();

                try (AxiamClient client = confidential(base).build()) {
                    AuthError error = assertThrows(AuthError.class,
                            () -> client.tokenExchange(Sensitive.of(SUBJECT_TOKEN), omitted));

                    assertEquals(0, server.getRequestCount(),
                            "not even discovery: the refusal precedes every wire call");
                    // The message has to name the way out, or the caller has to
                    // go read §15.1 to find it.
                    assertTrue(error.getMessage().contains("subjectTokenType"),
                            "the error should name the missing argument, got: " + error.getMessage());
                }
            }
        }
    }

    @Test
    void anActorTokenWithAnExternalSubjectTokenIsRefusedWithoutRetry() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(oauthErrorWithDescription("invalid_request",
                    "actor_token is not supported for an external subject token"));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                OAuthProtocolError error = assertThrows(OAuthProtocolError.class,
                        () -> client.tokenExchange(Sensitive.of(EXTERNAL_SUBJECT_TOKEN),
                                OidcOperations.JWT_TOKEN_TYPE, Sensitive.of(ACTOR_TOKEN),
                                null, null, null, null, null));

                assertEquals("invalid_request", error.error());
                // §15.7: no retry, and no rewriting. Dropping the actor token
                // and re-sending would turn a delegation the caller asked for
                // into an impersonation they did not.
                assertEquals(2, server.getRequestCount(), "discovery + exactly one exchange");
                server.takeRequest();
                String body = server.takeRequest().getBody().readUtf8();
                assertTrue(body.contains("actor_token=" + ACTOR_TOKEN),
                        "the request must be sent as written, actor token included");
                assertTrue(body.contains("subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt"),
                        "subject_token_type must not be rewritten");
            }
        }
    }

    @Test
    void aRefusedSubjectTokenTypeIsNeverRetriedAsAnother() throws Exception {
        // A refresh token is a re-authentication credential and an ID token is
        // an assertion to a client about a login; neither is a bearer
        // credential for an API, so both are refused BY NAME. Retrying as
        // …:jwt would present one as if it were.
        for (String refused : List.of("urn:ietf:params:oauth:token-type:refresh_token",
                "urn:ietf:params:oauth:token-type:id_token")) {
            try (MockWebServer server = new MockWebServer()) {
                String base = server.url("/").toString();
                server.enqueue(OidcTestSupport.discoveryResponse(base));
                server.enqueue(oauthErrorWithDescription("invalid_request",
                        "unsupported subject_token_type"));
                server.start();

                try (AxiamClient client = confidential(base).build()) {
                    assertThrows(OAuthProtocolError.class,
                            () -> client.tokenExchange(Sensitive.of(EXTERNAL_SUBJECT_TOKEN),
                                    refused, null, null, null, null, null, null));

                    assertEquals(2, server.getRequestCount(), "no retry after a refused type");
                    server.takeRequest();
                    String body = server.takeRequest().getBody().readUtf8();
                    assertTrue(body.contains("subject_token_type="
                                    + java.net.URLEncoder.encode(refused, "UTF-8")),
                            "§15.7: the refused type must be sent as named, not swapped");
                }
            }
        }
    }

    @Test
    void theIssuerNotConfiguredDescriptionReachesTheCallerIntact() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(oauthErrorWithDescription("invalid_grant", ISSUER_NOT_CONFIGURED));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                OAuthProtocolError error = assertThrows(OAuthProtocolError.class,
                        () -> client.tokenExchange(Sensitive.of(EXTERNAL_SUBJECT_TOKEN),
                                OidcOperations.JWT_TOKEN_TYPE, null, null, null, null, null, null));

                assertEquals("invalid_grant", error.error());
                // This is the ONLY distinguishable external failure, and the
                // whole point of it is that an integrator can tell "fix the
                // AXIAM trust config" from "fix your token". Truncating or
                // rewording it destroys that.
                assertEquals(ISSUER_NOT_CONFIGURED, error.errorDescription());
            }
        }
    }

    @Test
    void noHelperReExchangesAnExternallyExchangedToken() throws Exception {
        // Tokens minted from an external subject token carry ext_exchange, and
        // BOTH exchange paths refuse a subject token bearing it: exchanges do
        // not compose. The SDK's part is to never feed a result back in by
        // itself.
        try (MockWebServer server = new MockWebServer()) {
            String base = server.url("/").toString();
            server.enqueue(OidcTestSupport.discoveryResponse(base));
            server.enqueue(exchangeResponse("read:orders", false));
            server.start();

            try (AxiamClient client = confidential(base).build()) {
                ExchangedToken result = client.tokenExchange(
                        Sensitive.of(EXTERNAL_SUBJECT_TOKEN), OidcOperations.JWT_TOKEN_TYPE,
                        null, null, null, null, null, null);

                assertEquals(ISSUED_TOKEN, result.accessToken().expose());
                // Exactly one exchange happened (plus discovery): nothing
                // looped the result back in. §15.2 rule 5 is what stops it —
                // had the result been adopted, the next exchange would carry
                // it as a *subject* token, which is exactly the re-exchange
                // §15.7 forbids, arrived at by accident rather than by
                // decision.
                assertEquals(2, server.getRequestCount(),
                        "discovery + exactly one exchange — nothing re-exchanged the result");
            }
        }
    }
}
