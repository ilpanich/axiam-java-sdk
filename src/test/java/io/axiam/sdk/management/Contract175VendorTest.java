package io.axiam.sdk.management;

import com.fasterxml.jackson.databind.node.ObjectNode;

import io.axiam.sdk.errors.ConflictError;
import io.axiam.sdk.management.models.AccountLockReport;
import io.axiam.sdk.management.models.FederationConfigResponse;
import io.axiam.sdk.management.models.UserStatus;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Contract 1.75, final spec: revoking a registration token (H-063), the status an account
 * had before a lock report, and the decoding of a body from a server up to 1.7.1.
 */
class Contract175VendorTest extends ManagementTestBase {

    private static final String TOKENS = "/api/v1/oauth2-clients/registration-tokens";

    @Test
    void aRegistrationTokenIsRevoked() throws Exception {
        UUID id = UUID.randomUUID();
        Route route = mount("DELETE", TOKENS + "/" + id, 204, "");
        client.oauth2Clients().revokeRegistrationToken(id);
        assertEquals(1, route.calls());
    }

    @Test
    void aUsedRegistrationTokenIsAConflictSentOnce() {
        UUID id = UUID.randomUUID();
        Route route = mount("DELETE", TOKENS + "/" + id, 409,
                "{\"error\":\"conflict\",\"message\":\"The token has already been used\"}");
        assertThrows(ConflictError.class, () -> client.oauth2Clients().revokeRegistrationToken(id));
        assertEquals(1, route.calls());
    }

    @Test
    void aRevokedTokenListsWhenItWasRevoked() throws Exception {
        UUID id = UUID.randomUUID();
        mount("GET", TOKENS, 200, "[{\"id\":\"" + id + "\",\"tenant_id\":\"" + TENANT_ID
                + "\",\"name\":\"ci\",\"created_by\":\"" + id + "\",\"expires_at\":\"2026-12-28T00:00:00Z\","
                + "\"created_at\":\"2026-12-27T00:00:00Z\",\"revoked_at\":\"2026-12-27T01:00:00Z\"}]");
        assertEquals("2026-12-27T01:00Z", client.oauth2Clients().listRegistrationTokens().get(0)
                .revokedAt().toString());
    }

    @Test
    void aLockReportSaysTheStatusTheAccountHad() throws Exception {
        String base = "{\"previous_status\":\"PendingVerification\"}";
        assertEquals(UserStatus.PENDING_VERIFICATION,
                JSON.readValue(base, AccountLockReport.class).previousStatus());
        assertNull(JSON.readValue("{}", AccountLockReport.class).previousStatus());
    }

    @Test
    void aFederationListingFromAServerUpTo171Decodes() throws Exception {
        ObjectNode config = JSON.createObjectNode();
        config.put("id", UUID.randomUUID().toString());
        config.put("tenant_id", TENANT_ID.toString());
        config.put("provider", "corp-idp");
        config.put("protocol", "Saml");
        config.put("client_id", "axiam");
        ObjectNode exchange = config.putObject("token_exchange");
        exchange.put("enabled", false);
        exchange.putArray("accepted_audiences");
        exchange.put("max_token_age_secs", 300);
        exchange.putObject("scope_map");
        exchange.put("subject_mapping", "email");
        mount("GET", "/api/v1/federation-configs", 200,
                "{\"items\":[" + config + "],\"total\":1,\"offset\":0,\"limit\":50}");

        FederationConfigResponse got = client.federation().listConfigs(null).items().get(0);
        assertEquals(Boolean.FALSE, got.managesAccounts());
        assertEquals(List.of(), got.tokenExchange().allowedClientIds());
        assertEquals(Boolean.FALSE, got.tokenExchange().singleUse());
    }
}
