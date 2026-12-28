package io.axiam.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.axiam.sdk.account.PasswordResetRequest;
import io.axiam.sdk.opaque.OpaqueTestSupport;
import java.util.UUID;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** CONTRACT.md &sect;5.1: a tenant configured by UUID is sent as {@code tenant_id}, not as a slug. */
class TenantFormTest {

    private static final String TENANT = "6f8f5771-5090-4a26-b245-3988d9a1501b";

    @BeforeEach
    void installFake() {
        OpaqueTestSupport.installFake();
    }

    @AfterEach
    void reset() {
        OpaqueTestSupport.reset();
    }

    private interface Call {
        void run(AxiamClient client);
    }

    private static JsonNode sentBy(String tenant, Call call) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setResponseCode(400));
            server.start();
            try (AxiamClient client = AxiamClient.builder(server.url("/").toString(), tenant)
                    .orgId(UUID.fromString("44444444-4444-4444-4444-444444444444")).build()) {
                try {
                    call.run(client);
                } catch (RuntimeException refused) {
                    // Only the request body is under test.
                }
            }
            RecordedRequest request = server.takeRequest();
            return new ObjectMapper().readTree(request.getBody().readUtf8());
        }
    }

    @Test
    void aTenantUuidTravelsAsTenantId() throws Exception {
        for (Call call : new Call[] {
                client -> client.login("a@example.com", "pw"),
                client -> client.loginOpaque("a@example.com", "pw".toCharArray()),
                client -> client.opaqueEnrollment("pw".toCharArray()),
                client -> client.webauthnDiscoverableStart(null),
                client -> client.requestPasswordReset(new PasswordResetRequest("a@example.com")),
        }) {
            JsonNode body = sentBy(TENANT, call);
            assertEquals(TENANT, body.path("tenant_id").asText(), body.toString());
            assertFalse(body.has("tenant_slug"), body.toString());
        }
    }

    @Test
    void anEnrolmentConvertsForTheManagementRequests() {
        var model = new io.axiam.sdk.opaque.OpaqueEnrollment("session", "0a1b").toManagementModel();
        assertEquals("session", model.opaqueSession());
        assertEquals("0a1b", model.registrationRecord());
    }

    @Test
    void aSlugStillTravelsAsTenantSlug() throws Exception {
        JsonNode body = sentBy("acme", client -> client.login("a@example.com", "pw"));
        assertEquals("acme", body.path("tenant_slug").asText());
        assertFalse(body.has("tenant_id"));
    }
}
