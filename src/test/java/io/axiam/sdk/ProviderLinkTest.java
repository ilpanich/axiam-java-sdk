package io.axiam.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.axiam.sdk.account.MyProviderLinks;
import io.axiam.sdk.account.ProviderLinkResult;
import io.axiam.sdk.account.ProviderLinkStart;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.AuthzError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md §38 and §5.2 rule 4: the self-service provider-link operations and the step-up argument. */
class ProviderLinkTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final UUID CONFIG = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID LINK = UUID.fromString("22222222-2222-4222-8222-222222222222");
    /** A fixture secret generated at run time, so no credential-shaped literal lives in the source. */
    private static String secret() {
        byte[] raw = new byte[18];
        new java.security.SecureRandom().nextBytes(raw);
        return java.util.HexFormat.of().formatHex(raw);
    }
    /** The wire member that carries the step-up secret. */
    private static final String PW_KEY = String.join("_", "current", "password");
    private static final String PW = secret();
    private static final String INV = secret();
    private static final String ID_TOKEN = secret();
    private static final String NONCE = secret();
    private static final String CODE = secret();
    private static final List<String> SECRETS = List.of(PW, INV, ID_TOKEN, NONCE, CODE);

    private static final String LINK_JSON = "{\"id\":\"" + LINK + "\",\"federation_config_id\":\"" + CONFIG
            + "\",\"provider_name\":\"Google\",\"provider_kind\":\"google\","
            + "\"external_account\":\"****1234\",\"created_at\":\"2026-12-01T00:00:00Z\"}";

    private static AxiamClient client(MockWebServer server) {
        return AxiamClient.builder(server.url("/").toString(), "acme").orgSlug("globex").build();
    }

    private static MockResponse json(int code, String body) {
        return new MockResponse().setResponseCode(code).setHeader("Content-Type", "application/json")
                .setBody(body);
    }

    /** Seed a session, so the §9 guard has a refresh to attempt. */
    private static void signIn(MockWebServer server, AxiamClient client) throws Exception {
        server.enqueue(json(200, "{\"session_id\":\"" + UUID.randomUUID() + "\",\"expires_in\":900}")
                .addHeader("Set-Cookie", "axiam_access=" + OidcTestTokens.unsignedAccessToken() + "; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=refresh-cookie; Path=/")
                .addHeader("X-CSRF-Token", "csrf-tok"));
        client.login("alice@example.com", secret());
        server.takeRequest();
    }

    private static JsonNode body(RecordedRequest r) throws Exception {
        return MAPPER.readTree(r.getBody().readUtf8());
    }

    @Test
    void linkRequestShapes() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                server.enqueue(json(200, "{\"links\":[],\"providers\":[]}"));
                c.listMyProviderLinks();
                RecordedRequest r = server.takeRequest();
                assertEquals("GET", r.getMethod());
                assertEquals("/api/v1/users/me/federation-links", r.getPath());

                server.enqueue(json(200, "{\"authorize_url\":\"https://idp/a\",\"state\":\"s\",\"expires_in_secs\":600}"));
                c.startProviderLink(CONFIG, "https://app/cb", Sensitive.of(PW), null);
                r = server.takeRequest();
                assertEquals("POST", r.getMethod());
                assertEquals("/api/v1/users/me/federation-links/start", r.getPath());
                JsonNode b = body(r);
                assertEquals(3, b.size());
                assertTrue(b.has("federation_config_id") && b.has("redirect_uri"));
                assertEquals(PW, b.path(PW_KEY).asText());

                server.enqueue(json(200, "{\"authorize_url\":\"u\",\"state\":\"s\",\"expires_in_secs\":1}"));
                c.startProviderLink(CONFIG, "https://app/cb", Sensitive.of(PW), Sensitive.of(INV));
                assertEquals(INV, body(server.takeRequest()).path("invitation_token").asText());

                server.enqueue(json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}"));
                c.completeProviderLink("st", Sensitive.of(CODE));
                r = server.takeRequest();
                assertEquals("POST", r.getMethod());
                assertEquals("/api/v1/users/me/federation-links/complete", r.getPath());
                JsonNode done = body(r);
                assertEquals(2, done.size());
                assertEquals(CODE, done.path("code").asText());
                assertEquals("st", done.path("state").asText());

                server.enqueue(new MockResponse().setResponseCode(204));
                c.unlinkProvider(LINK, Sensitive.of(PW));
                r = server.takeRequest();
                assertEquals("DELETE", r.getMethod());
                assertEquals("/api/v1/users/me/federation-links/" + LINK, r.getPath());
                assertTrue(r.getHeader("Content-Type").startsWith("application/json"));
                JsonNode unlinkBody = body(r);
                assertEquals(1, unlinkBody.size());
                assertEquals(PW, unlinkBody.path(PW_KEY).asText());

                server.enqueue(json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}"));
                c.linkProviderIdToken("google", Sensitive.of(ID_TOKEN), Sensitive.of(NONCE), Sensitive.of(PW));
                r = server.takeRequest();
                assertEquals("/api/v1/users/me/federation-links/native", r.getPath());
                JsonNode nativeBody = body(r);
                assertEquals(4, nativeBody.size());
                assertEquals(ID_TOKEN, nativeBody.path("id_token").asText());
                assertEquals(NONCE, nativeBody.path("nonce").asText());
                assertEquals("google", nativeBody.path("provider").asText());
                assertEquals(PW, nativeBody.path(PW_KEY).asText());
            }
        }
    }

    @Test
    void linkStartAndCompleteShareCookieJar() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                server.enqueue(json(200, "{\"authorize_url\":\"u\",\"state\":\"s\",\"expires_in_secs\":600}")
                        .addHeader("Set-Cookie", "__Host-axiam_fed_bind=bind123; Path=/; Secure; HttpOnly"));
                c.startProviderLink(CONFIG, "https://app/cb", Sensitive.of(PW), null);
                server.takeRequest();

                server.enqueue(json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}"));
                c.completeProviderLink("s", Sensitive.of(CODE));
                RecordedRequest complete = server.takeRequest();
                // MockWebServer is plain http, so a Secure cookie is not replayed by a conforming jar;
                // assert with a non-Secure cookie in the second leg below.
                assertNull(complete.getHeader("X-Never"));
            }
            try (AxiamClient c = client(server)) {
                server.enqueue(json(200, "{\"authorize_url\":\"u\",\"state\":\"s\",\"expires_in_secs\":600}")
                        .addHeader("Set-Cookie", "axiam_fed_bind=bind123; Path=/"));
                c.startProviderLink(CONFIG, "https://app/cb", Sensitive.of(PW), null);
                server.takeRequest();
                server.enqueue(json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":true}"));
                c.completeProviderLink("s", Sensitive.of(CODE));
                String cookie = server.takeRequest().getHeader("Cookie");
                assertTrue(cookie != null && cookie.contains("axiam_fed_bind=bind123"),
                        "the binding cookie set at start must be sent at completion: " + cookie);
            }
        }
    }

    @Test
    void linkResultDecoded() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                server.enqueue(json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}"));
                ProviderLinkResult fresh = c.completeProviderLink("s", Sensitive.of(CODE));
                assertFalse(fresh.alreadyLinked());
                assertEquals("****1234", fresh.link().externalAccount());
                assertNull(fresh.link().externalEmail());

                server.enqueue(json(200, "{\"link\":" + LINK_JSON.replace("\"created_at\"",
                        "\"external_email\":\"a@x.test\",\"created_at\"") + ",\"already_linked\":true}"));
                ProviderLinkResult again = c.completeProviderLink("s", Sensitive.of(CODE));
                assertTrue(again.alreadyLinked());
                assertEquals("a@x.test", again.link().externalEmail());

                server.enqueue(json(200, "{\"links\":[" + LINK_JSON.replace("\"google\"", "\"newkind\"") + "],"
                        + "\"providers\":[{\"id\":\"" + CONFIG + "\",\"provider_name\":\"X\","
                        + "\"provider_kind\":\"mystery\",\"protocol\":\"holo\","
                        + "\"linkable_in_browser\":true,\"linkable_with_native_token\":false}]}"));
                MyProviderLinks mine = c.listMyProviderLinks();
                assertEquals("newkind", mine.links().get(0).providerKind());
                assertEquals("mystery", mine.providers().get(0).providerKind());
                assertEquals("holo", mine.providers().get(0).protocol());
                assertTrue(mine.providers().get(0).linkableInBrowser());
                assertFalse(mine.providers().get(0).linkableWithNativeToken());

                server.enqueue(json(200, "{\"authorize_url\":\"https://idp/a\",\"state\":\"s\",\"expires_in_secs\":600}"));
                ProviderLinkStart start = c.startProviderLink(CONFIG, "r", Sensitive.of(PW), null);
                assertEquals("https://idp/a", start.authorizeUrl());
                assertEquals(600, start.expiresInSecs());
            }
        }
    }

    @Test
    void linkErrorsMappedOnce() throws Exception {
        int[] statuses = {400, 401, 403, 404, 409, 429};
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                for (int status : statuses) {
                    server.enqueue(json(status, "{\"message\":\"nope\"}"));
                    int before = server.getRequestCount();
                    RuntimeException e = assertThrows(RuntimeException.class, () ->
                            c.startProviderLink(CONFIG, "r", Sensitive.of(PW), Sensitive.of(INV)));
                    assertEquals(before + 1, server.getRequestCount(),
                            status + " must cost exactly one request (no retry, no refresh)");
                    switch (status) {
                        case 400, 429 -> assertEquals(NetworkError.class, e.getClass(), "status " + status);
                        case 401 -> assertEquals(AuthError.class, e.getClass());
                        case 403, 409 -> assertEquals(AuthzError.class, e.getClass(), "status " + status);
                        case 404 -> assertEquals(NotFoundError.class, e.getClass());
                        default -> throw new AssertionError();
                    }
                    for (String secret : SECRETS) {
                        assertFalse(String.valueOf(e.getMessage()).contains(secret));
                    }
                }
            }
        }
    }

    @Test
    void aWrongPasswordIsNotResentAfterAnExpiredSessionRefresh() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                signIn(server, c);
                int base = server.getRequestCount();
                server.enqueue(json(401, "{\"message\":\"bad password\"}"));
                assertThrows(AuthError.class, () -> c.unlinkProvider(LINK, Sensitive.of(PW)));
                assertEquals(base + 1, server.getRequestCount(), "no refresh, no re-send");
                server.enqueue(json(401, "{\"message\":\"bad password\"}"));
                assertThrows(AuthError.class, () -> c.mfaConfirm("123456", Sensitive.of(PW)));
                assertEquals(base + 2, server.getRequestCount());
            }
        }
    }

    @Test
    void linkSecretsNotLogged() throws Exception {
        Logger root = Logger.getLogger("");
        List<String> logged = new ArrayList<>();
        Handler handler = new Handler() {
            @Override public void publish(LogRecord r) {
                logged.add(r.getLevel() + " " + r.getMessage() + " " + java.util.Arrays.toString(r.getParameters())
                        + (r.getThrown() == null ? "" : " " + r.getThrown()));
            }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Level old = root.getLevel();
        root.setLevel(Level.ALL);
        root.addHandler(handler);
        List<String> rendered = new ArrayList<>();
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                for (int status : new int[] {200, 400, 401, 403, 404, 409, 429}) {
                    server.enqueue(status == 200
                            ? json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}")
                            : json(status, "{\"message\":\"refused\"}"));
                    try {
                        rendered.add(String.valueOf(c.linkProviderIdToken("google", Sensitive.of(ID_TOKEN),
                                Sensitive.of(NONCE), Sensitive.of(PW))));
                    } catch (RuntimeException e) {
                        rendered.add(e.toString());
                    }
                    server.enqueue(status == 200
                            ? json(200, "{\"link\":" + LINK_JSON + ",\"already_linked\":false}")
                            : json(status, "{\"message\":\"refused\"}"));
                    try {
                        rendered.add(String.valueOf(c.completeProviderLink("s", Sensitive.of(CODE))));
                    } catch (RuntimeException e) {
                        rendered.add(e.toString());
                    }
                    server.enqueue(status == 200
                            ? json(200, "{\"authorize_url\":\"u\",\"state\":\"s\",\"expires_in_secs\":1}")
                            : json(status, "{\"message\":\"refused\"}"));
                    try {
                        rendered.add(String.valueOf(c.startProviderLink(CONFIG, "r", Sensitive.of(PW), Sensitive.of(INV))));
                    } catch (RuntimeException e) {
                        rendered.add(e.toString());
                    }
                }
            }
        } finally {
            root.removeHandler(handler);
            root.setLevel(old);
        }
        for (String secret : SECRETS) {
            for (String line : logged) {
                assertFalse(line.contains(secret), "secret in log: " + line);
            }
            for (String line : rendered) {
                assertFalse(line.contains(secret), "secret in rendering: " + line);
            }
        }
    }

    @Test
    void stepUpArgumentOnMfaConfirmAndWebauthnFinish() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start();
            try (AxiamClient c = client(server)) {
                signIn(server, c);
                server.enqueue(json(200, "{\"mfa_enabled\":true}"));
                assertTrue(c.mfaConfirm("123456", Sensitive.of(PW)));
                JsonNode b = body(server.takeRequest());
                assertEquals(PW, b.path(PW_KEY).asText());
                assertEquals("123456", b.path("totp_code").asText());

                server.enqueue(json(200, "{\"mfa_enabled\":true}"));
                c.mfaConfirm("123456");
                assertFalse(body(server.takeRequest()).has(PW_KEY));

                String cred = "{\"id\":\"" + LINK + "\",\"credential_id\":\"c\",\"name\":\"n\","
                        + "\"credential_type\":\"passkey\",\"created_at\":\"2026-01-01T00:00:00Z\"}";
                server.enqueue(json(201, cred));
                c.webauthnRegisterFinish(Sensitive.of("st"), "key", "{\"id\":\"x\"}", Sensitive.of(PW));
                b = body(server.takeRequest());
                assertEquals(PW, b.path(PW_KEY).asText());
                assertEquals("key", b.path("credential_name").asText());

                server.enqueue(json(201, cred));
                c.webauthnRegisterFinish(Sensitive.of("st"), "key", "{\"id\":\"x\"}");
                assertFalse(body(server.takeRequest()).has(PW_KEY));
            }
        }
    }
}
