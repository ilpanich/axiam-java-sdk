package io.axiam.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.account.MyProviderLinks;
import io.axiam.sdk.account.ProviderLinkOffer;
import io.axiam.sdk.account.ProviderLinkStepUp;
import io.axiam.sdk.account.ProviderNativeLinkStart;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.AuthzError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract 1.75, provider linking: confirming with a provider (&sect;38), the choice of proof, and
 * the link offer a refused sign-in carries (&sect;38.3).
 */
class ProviderLinkStepUpTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final UUID CONFIG = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID LINK = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final String LINKS = "/api/v1/users/me/federation-links";
    private static final String OFFERS = "/api/v1/auth/federation/link-offer";
    private static final String PW = secret();
    private static final String TOKEN = secret();
    private static final String CODE = secret();
    private static final String OFFER = secret();
    private static final String ID_TOKEN = secret();
    private static final String NONCE = secret();
    private static final List<String> SECRETS = List.of(PW, TOKEN, CODE, OFFER, ID_TOKEN, NONCE);

    private static final String LINK_JSON = "{\"id\":\"" + LINK + "\",\"federation_config_id\":\"" + CONFIG
            + "\",\"provider_name\":\"Google\",\"provider_kind\":\"google\","
            + "\"external_account\":\"ann@example.com\",\"created_at\":\"2026-12-27T00:00:00Z\"}";
    private static final String RESULT = "{\"link\":" + LINK_JSON + ",\"already_linked\":false}";
    private static final String START = "{\"authorize_url\":\"https://idp/a\",\"state\":\"st\",\"expires_in_secs\":600}";
    private static final String DESCRIBED = "{\"provider_name\":\"Google\",\"provider_kind\":\"later\","
            + "\"federation_config_id\":\"" + CONFIG + "\",\"external_account\":\"ann@example.com\","
            + "\"external_name\":\"Ann\",\"email\":\"ann@example.com\",\"org_slug\":\"globex\","
            + "\"tenant_slug\":\"acme\",\"expires_in_secs\":900}";

    private MockWebServer server;
    private AxiamClient client;

    private static String secret() {
        byte[] raw = new byte[18];
        new java.security.SecureRandom().nextBytes(raw);
        return java.util.HexFormat.of().formatHex(raw);
    }

    @BeforeEach
    void start() throws Exception {
        server = new MockWebServer();
        server.start();
        client = AxiamClient.builder(server.url("/").toString(), "acme").orgSlug("globex").build();
    }

    @AfterEach
    void stop() throws Exception {
        client.close();
        server.shutdown();
    }

    private void answer(int code, String body) {
        server.enqueue(new MockResponse().setResponseCode(code)
                .setHeader("Content-Type", "application/json").setBody(body));
    }

    private static MockResponse session() {
        return new MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
                .setBody("{\"session_id\":\"" + UUID.randomUUID() + "\",\"expires_in\":900}")
                .addHeader("Set-Cookie", "axiam_access=" + OidcTestTokens.unsignedAccessToken() + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=refresh-cookie; Path=/")
                .addHeader("X-CSRF-Token", "csrf-tok");
    }

    private void signIn() throws Exception {
        server.enqueue(session());
        client.login("alice@example.com", secret());
        server.takeRequest();
    }

    private RecordedRequest sent(String method, String path) throws Exception {
        RecordedRequest request = server.takeRequest();
        assertEquals(method, request.getMethod());
        assertEquals(path, request.getPath());
        return request;
    }

    private static JsonNode body(RecordedRequest request) throws Exception {
        return MAPPER.readTree(request.getBody().clone().readUtf8());
    }

    private static JsonNode json(String text) throws Exception {
        return MAPPER.readTree(text);
    }

    @Test
    void theStepUpOperationsHaveTheirExactShapes() throws Exception {
        signIn();
        answer(200, START);
        var started = client.startProviderLinkStepUp(LINK, "https://app/cb?x=1");
        assertEquals(json("{\"link_id\":\"" + LINK + "\",\"redirect_uri\":\"https://app/cb?x=1\"}"),
                body(sent("POST", LINKS + "/step-up/start")));
        assertEquals("https://idp/a", started.authorizeUrl());

        answer(200, "{\"step_up_token\":\"" + TOKEN + "\",\"expires_in_secs\":300}");
        ProviderLinkStepUp done = client.completeProviderLinkStepUp(started.state(), Sensitive.of(CODE));
        assertEquals(json("{\"state\":\"st\",\"code\":\"" + CODE + "\"}"),
                body(sent("POST", LINKS + "/step-up/complete")));
        assertEquals(TOKEN, done.stepUpToken().expose());
        assertEquals(300, done.expiresInSecs());
        assertFalse(done.toString().contains(TOKEN));
        assertFalse(MAPPER.writeValueAsString(done).contains(TOKEN));
    }

    @Test
    void aProofSendsExactlyOneMember() throws Exception {
        signIn();
        Map<LinkProof, String> proofs = new LinkedHashMap<>();
        proofs.put(LinkProof.password(Sensitive.of(PW)), "\"current_password\":\"" + PW + "\"");
        proofs.put(LinkProof.stepUpToken(Sensitive.of(TOKEN)), "\"step_up_token\":\"" + TOKEN + "\"");
        for (var entry : proofs.entrySet()) {
            LinkProof proof = entry.getKey();
            String member = entry.getValue();
            String start = "{\"federation_config_id\":\"" + CONFIG + "\",\"redirect_uri\":\"r\"," + member;

            answer(200, START);
            client.startProviderLinkWithProof(CONFIG, "r", proof, null);
            assertEquals(json(start + "}"), body(sent("POST", LINKS + "/start")));
            answer(200, START);
            client.startProviderLinkWithProofAsync(CONFIG, "r", proof, Sensitive.of("invite")).join();
            assertEquals(json(start + ",\"invitation_token\":\"invite\"}"), body(sent("POST", LINKS + "/start")));

            server.enqueue(new MockResponse().setResponseCode(204));
            client.unlinkProviderWithProof(LINK, proof);
            assertEquals(json("{" + member + "}"), body(sent("DELETE", LINKS + "/" + LINK)));

            String native_ = "{\"provider\":\"google\",\"id_token\":\"" + ID_TOKEN + "\",\"nonce\":\""
                    + NONCE + "\"," + member;
            answer(200, RESULT);
            client.linkProviderIdTokenWithProof("google", Sensitive.of(ID_TOKEN), Sensitive.of(NONCE),
                    proof, null);
            assertEquals(json(native_ + "}"), body(sent("POST", LINKS + "/native")));
            answer(200, RESULT);
            client.linkProviderIdTokenWithProof("google", Sensitive.of(ID_TOKEN), Sensitive.of(NONCE),
                    proof, "s1");
            assertEquals(json(native_ + ",\"state\":\"s1\"}"), body(sent("POST", LINKS + "/native")));

            answer(200, RESULT);
            var accepted = client.acceptProviderLinkOffer(Sensitive.of(OFFER), proof);
            assertEquals(json("{\"offer\":\"" + OFFER + "\"," + member + "}"),
                    body(sent("POST", LINKS + "/offer/complete")));
            assertEquals("ann@example.com", accepted.link().externalAccount());

            assertFalse(proof.toString().contains(PW) || proof.toString().contains(TOKEN));
        }
        answer(200, RESULT);
        client.acceptProviderLinkOffer(Sensitive.of(OFFER), null);
        assertEquals(json("{\"offer\":\"" + OFFER + "\"}"), body(sent("POST", LINKS + "/offer/complete")));
        assertEquals(0, LinkProof.class.getFields().length, "no public field");
    }

    @Test
    void theNativeStartHasItsShape() throws Exception {
        signIn();
        answer(200, "{\"state\":\"s1\",\"nonce\":\"" + NONCE + "\",\"nonce_sha256\":\"ab12\","
                + "\"expires_in_secs\":600}");
        ProviderNativeLinkStart started = client.startNativeProviderLink("google");
        assertEquals(json("{\"provider\":\"google\"}"), body(sent("POST", LINKS + "/native/start")));
        assertEquals("s1", started.state());
        assertEquals(NONCE, started.nonce().expose());
        assertEquals("ab12", started.nonceSha256());
        assertEquals(600, started.expiresInSecs());
        assertFalse(started.toString().contains(NONCE));
    }

    @Test
    void theReleasedOperationsSendTheSameBytes() throws Exception {
        signIn();
        answer(200, START);
        client.startProviderLink(CONFIG, "r", Sensitive.of("pw"), null);
        assertEquals("{\"federation_config_id\":\"" + CONFIG + "\",\"redirect_uri\":\"r\",\"current_password\":\"pw\"}",
                server.takeRequest().getBody().readUtf8());
        answer(200, RESULT);
        client.completeProviderLink("s", Sensitive.of("c"));
        assertEquals("{\"state\":\"s\",\"code\":\"c\"}", server.takeRequest().getBody().readUtf8());
        server.enqueue(new MockResponse().setResponseCode(204));
        client.unlinkProvider(LINK, Sensitive.of("pw"));
        assertEquals("{\"current_password\":\"pw\"}", server.takeRequest().getBody().readUtf8());
    }

    @Test
    void theOfferIsDescribedAndDeclinedWithoutASession() throws Exception {
        answer(200, DESCRIBED);
        ProviderLinkOffer offer = client.getProviderLinkOffer(Sensitive.of(OFFER));
        assertEquals(json("{\"offer\":\"" + OFFER + "\"}"), body(sent("POST", OFFERS)));
        assertEquals(new ProviderLinkOffer("Google", "later", CONFIG, "ann@example.com", "Ann",
                "ann@example.com", "globex", "acme", 900), offer);
        server.enqueue(new MockResponse().setResponseCode(204));
        client.declineProviderLinkOffer(Sensitive.of(OFFER));
        assertEquals(json("{\"offer\":\"" + OFFER + "\"}"), body(sent("POST", OFFERS + "/decline")));
        answer(200, DESCRIBED.replace("\"external_name\":\"Ann\",", "").replace("\"tenant_slug\":\"acme\",", ""));
        offer = client.getProviderLinkOffer(Sensitive.of(OFFER));
        assertNull(offer.externalName());
        assertNull(offer.tenantSlug());
        answer(200, DESCRIBED.replace("\"federation_config_id\":\"" + CONFIG, "\"federation_config_id\":\"nope"));
        assertThrows(NetworkError.class, () -> client.getProviderLinkOffer(Sensitive.of(OFFER)));
    }

    @Test
    void theListingDecodesWithAndWithoutTheNewMembers() throws Exception {
        signIn();
        String listing = "{\"links\":[" + LINK_JSON + "],\"providers\":[]";
        answer(200, listing + "}");
        MyProviderLinks old = client.listMyProviderLinks();
        assertNull(old.stepUp());
        assertNull(old.firstPassword());
        assertNull(old.links().get(0).canStepUp());
        assertFalse(old.managed());
        for (String[] row : new String[][] {{"password", "reset_mail", "true"},
                {"a_method_added_later", "a_route_added_later", "false"}}) {
            answer(200, listing.replace("\"created_at\"", "\"can_step_up\":" + row[2] + ",\"created_at\"")
                    + ",\"step_up\":\"" + row[0] + "\",\"first_password\":\"" + row[1] + "\"}");
            MyProviderLinks now = client.listMyProviderLinks();
            assertEquals(row[0], now.stepUp());
            assertEquals(row[1], now.firstPassword());
            assertEquals(Boolean.valueOf(row[2]), now.links().get(0).canStepUp());
        }
    }

    private Map<String, Consumer<AxiamClient>> operations() {
        LinkProof password = LinkProof.password(Sensitive.of(PW));
        Map<String, Consumer<AxiamClient>> all = new LinkedHashMap<>();
        all.put("startProviderLinkStepUp", c -> c.startProviderLinkStepUp(LINK, "r"));
        all.put("completeProviderLinkStepUp", c -> c.completeProviderLinkStepUp("s", Sensitive.of(CODE)));
        all.put("startProviderLinkWithProof", c -> c.startProviderLinkWithProof(CONFIG, "r", password, null));
        all.put("unlinkProviderWithProof",
                c -> c.unlinkProviderWithProof(LINK, LinkProof.stepUpToken(Sensitive.of(TOKEN))));
        all.put("startNativeProviderLink", c -> c.startNativeProviderLink("google"));
        all.put("linkProviderIdTokenWithProof", c -> c.linkProviderIdTokenWithProof("google",
                Sensitive.of(ID_TOKEN), Sensitive.of(NONCE), password, "s"));
        all.put("getProviderLinkOffer", c -> c.getProviderLinkOffer(Sensitive.of(OFFER)));
        all.put("declineProviderLinkOffer", c -> c.declineProviderLinkOffer(Sensitive.of(OFFER)));
        all.put("acceptProviderLinkOffer", c -> c.acceptProviderLinkOffer(Sensitive.of(OFFER), password));
        all.put("completeProviderLink", c -> c.completeProviderLink("s", Sensitive.of(CODE)));
        return all;
    }

    @Test
    void aRefusalIsSentOnceAndNamesItsReason() throws Exception {
        signIn();
        record Refusal(int status, String error, String reason, Class<? extends RuntimeException> type) {
        }
        List<Refusal> refusals = List.of(
                new Refusal(400, "validation_error", null, NetworkError.class),
                new Refusal(401, "authentication_failed", null, AuthError.class),
                new Refusal(401, "x", "link_offer_invalid", AuthError.class),
                new Refusal(403, "step_up_required", null, AuthzError.class),
                new Refusal(403, "step_up_required", "current_password", AuthzError.class),
                new Refusal(403, "step_up_unavailable", "provider_cannot_prove_sign_in", AuthzError.class),
                new Refusal(403, "step_up_unavailable", "sign_in_time_missing", AuthzError.class),
                new Refusal(403, "step_up_unavailable", "sign_in_too_old", AuthzError.class),
                new Refusal(404, "not_found", null, NotFoundError.class),
                new Refusal(409, "conflict", "signed_in_to_another_account", AuthzError.class));
        for (var operation : operations().entrySet()) {
            for (Refusal refusal : refusals) {
                String where = operation.getKey() + " " + refusal.status() + " " + refusal.reason();
                answer(refusal.status(), "{\"error\":\"" + refusal.error() + "\",\"message\":\"said\""
                        + (refusal.reason() == null ? "" : ",\"reason_code\":\"" + refusal.reason() + "\"") + "}");
                int before = server.getRequestCount();
                RuntimeException thrown = assertThrows(refusal.type(),
                        () -> operation.getValue().accept(client), where);
                assertEquals(before + 1, server.getRequestCount(), where);
                if (thrown instanceof AuthError auth) {
                    assertEquals(refusal.reason(), auth.reasonCode(), where);
                    assertEquals(refusal.error(), auth.errorCode(), where);
                    assertEquals("said", auth.serverMessage(), where);
                } else if (thrown instanceof AuthzError authz) {
                    assertEquals(refusal.reason(), authz.reasonCode(), where);
                    assertEquals(refusal.error(), authz.errorCode(), where);
                    assertEquals("said", authz.serverMessage(), where);
                }
                assertNoSecret(thrown);
            }
        }
    }

    /** §38.5 test 11. */
    @Test
    void anAccountWhoseLinksAProviderManages() throws Exception {
        signIn();
        String managed = "{\"links\":[],\"providers\":[],\"managed\":true}";
        answer(200, managed);
        assertTrue(client.listMyProviderLinks().managed());

        for (String name : List.of("startProviderLinkWithProof", "unlinkProviderWithProof",
                "linkProviderIdTokenWithProof", "acceptProviderLinkOffer")) {
            answer(403, "{\"error\":\"step_up_unavailable\",\"message\":\"said\","
                    + "\"reason_code\":\"managed_by_provider\"}");
            int before = server.getRequestCount();
            AuthzError refused = assertThrows(AuthzError.class, () -> operations().get(name).accept(client), name);
            assertEquals("step_up_unavailable", refused.errorCode(), name);
            assertEquals("managed_by_provider", refused.reasonCode(), name);
            assertEquals("said", refused.serverMessage(), name);
            assertEquals(before + 1, server.getRequestCount(), name);
        }

        // Nothing is refused locally: an administrator's invitation still works.
        answer(200, START);
        int before = server.getRequestCount();
        client.startProviderLinkWithProof(CONFIG, "r", LinkProof.password(Sensitive.of(PW)),
                Sensitive.of("invitation"));
        assertEquals(before + 1, server.getRequestCount());
    }

    private static void assertNoSecret(Throwable thrown) {
        StringWriter trace = new StringWriter();
        thrown.printStackTrace(new PrintWriter(trace));
        for (String secret : SECRETS) {
            assertFalse(trace.toString().contains(secret), trace.toString());
        }
    }

    private Map<String, Consumer<AxiamClient>> signIns() {
        Map<String, Consumer<AxiamClient>> all = new LinkedHashMap<>();
        all.put("ssoComplete", c -> c.ssoComplete("s", "c"));
        all.put("ssoCompleteOauth2", c -> c.ssoCompleteOauth2("s", "c"));
        all.put("ssoCompleteHandoff", c -> c.ssoCompleteHandoff("c"));
        return all;
    }

    @Test
    void aRefusedSignInCarriesTheLinkOffer() throws Exception {
        for (var signIn : signIns().entrySet()) {
            answer(409, "{\"error\":\"conflict\",\"message\":\"An account exists.\",\"link_offer\":\""
                    + OFFER + "\"}");
            int before = server.getRequestCount();
            AuthzError refused = assertThrows(AuthzError.class, () -> signIn.getValue().accept(client));
            assertEquals(before + 1, server.getRequestCount(), signIn.getKey());
            assertNotNull(refused.linkOffer(), signIn.getKey());
            assertEquals(OFFER, refused.linkOffer().expose());
            assertEquals("An account exists.", refused.serverMessage());
            assertNoSecret(refused);
            answer(409, "{\"error\":\"conflict\",\"message\":\"m\"}");
            assertNull(assertThrows(AuthzError.class, () -> signIn.getValue().accept(client)).linkOffer());
        }
    }

    @Test
    void theBindingCookieSurvivesTheSignInBetween() throws Exception {
        server.enqueue(new MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
                .setBody(START).addHeader("Set-Cookie", "axiam_fed_bind=bind-1; Path=/; HttpOnly"));
        client.ssoStart(CONFIG.toString(), "https://app/cb");
        server.takeRequest();
        answer(409, "{\"error\":\"conflict\",\"message\":\"m\",\"link_offer\":\"" + OFFER + "\"}");
        AuthzError refused = assertThrows(AuthzError.class, () -> client.ssoComplete("st", "c"));
        server.takeRequest();
        Sensitive offer = refused.linkOffer();

        answer(200, DESCRIBED);
        client.getProviderLinkOffer(offer);
        assertBound(server.takeRequest());
        signIn();
        answer(200, RESULT);
        client.acceptProviderLinkOffer(offer, null);
        RecordedRequest accept = server.takeRequest();
        assertBound(accept);
        assertTrue(accept.getHeader("Cookie").contains("axiam_access="));
        assertEquals("csrf-tok", accept.getHeader("X-CSRF-Token"));
        server.enqueue(new MockResponse().setResponseCode(204));
        client.declineProviderLinkOffer(offer);
        assertBound(server.takeRequest());
    }

    private static void assertBound(RecordedRequest request) {
        String cookie = request.getHeader("Cookie");
        assertTrue(cookie != null && cookie.contains("axiam_fed_bind=bind-1"),
                request.getPath() + " " + cookie);
    }
}
