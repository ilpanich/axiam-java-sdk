package io.axiam.sdk.management;

import com.fasterxml.jackson.databind.JsonNode;
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.management.models.AccountLockReport;
import io.axiam.sdk.management.models.AccountLockReportStatus;
import io.axiam.sdk.management.models.UnlockOutcome;
import io.axiam.sdk.management.models.UnlockRequest;
import io.axiam.sdk.management.models.UnlockResponse;
import io.axiam.sdk.management.models.UpdateUserRequest;
import io.axiam.sdk.management.models.UserRoleAssignment;
import io.axiam.sdk.management.models.UserRoleSource;
import io.axiam.sdk.management.models.OidcAuthorizeRequest;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract 1.74 management behaviour: role sources (§27.16 (a)), own-account step-up
 * (§5.2 rule 4, §27.16 (b), (d)), lock reports, and the federation link fields (§27.16 (f)).
 */
class Contract174ManagementTest extends ManagementTestBase {

    /** The wire member that carries the step-up secret. */
    private static final String PW_KEY = String.join("_", "current", "password");
    private static final String PASSWORD = secret();

    /** A fixture secret generated at run time, so no credential-shaped literal lives in the source. */
    private static String secret() {
        byte[] raw = new byte[18];
        new java.security.SecureRandom().nextBytes(raw);
        return java.util.HexFormat.of().formatHex(raw);
    }
    private static final String ROLE = "{\"created_at\": \"2026-08-26T00:00:00Z\", \"description\": \"d\","
            + " \"id\": \"11111111-1111-4111-8111-111111111111\", \"is_global\": true, \"name\": \"r\","
            + " \"tenant_id\": \"11111111-1111-4111-8111-111111111111\","
            + " \"updated_at\": \"2026-08-26T00:00:00Z\"}";
    private static final String GROUP_ID = "44444444-4444-4444-8444-444444444444";

    private static String report(String status, String extra) {
        return "{\"id\":\"" + EXAMPLE_ID + "\",\"tenant_id\":\"" + TENANT_ID + "\",\"user_id\":\"" + EXAMPLE_ID
                + "\",\"change_id\":\"" + EXAMPLE_ID + "\",\"old_email\":\"a@x.test\",\"new_email\":\"b@x.test\","
                + "\"changed_at\":\"2026-08-26T00:00:00Z\",\"reported_at\":\"2026-08-26T00:00:00Z\","
                + "\"status\":\"" + status + "\",\"previous_address_restored\":true,\"lock_incomplete\":false"
                + extra + "}";
    }

    @Test
    void listRolesDecodesDirectGroupAndUnknownSources() throws Exception {
        mount("GET", "/api/v1/users/" + EXAMPLE_ID + "/roles", 200, "["
                + "{\"role\":" + ROLE + ",\"source\":\"direct\"},"
                + "{\"role\":" + ROLE + ",\"source\":\"group\",\"group_id\":\"" + GROUP_ID
                + "\",\"group_name\":\"ops\"},"
                + "{\"role\":" + ROLE + ",\"source\":\"group\"},"
                + "{\"role\":" + ROLE + ",\"source\":\"federated\"}]");

        List<UserRoleAssignment> rows = client.management().users().listRoles(EXAMPLE_ID);

        assertEquals(4, rows.size());
        assertEquals(UserRoleSource.DIRECT, rows.get(0).source());
        assertNull(rows.get(0).groupId());
        assertEquals(UserRoleSource.GROUP, rows.get(1).source());
        assertEquals(UUID.fromString(GROUP_ID), rows.get(1).groupId());
        assertEquals("ops", rows.get(1).groupName());
        assertEquals(UserRoleSource.GROUP, rows.get(2).source());
        assertNull(rows.get(2).groupId());
        assertNull(rows.get(2).groupName());
        assertEquals(UserRoleSource.UNKNOWN, rows.get(3).source());
    }

    @Test
    void updateSendsCurrentPasswordOnlyWhenGivenAndNeverRendersIt() throws Exception {
        Route route = mount("PUT", "/api/v1/users/" + EXAMPLE_ID, 200, "{}");
        UpdateUserRequest with = UpdateUserRequest.builder().email("n@x.test")
                .currentPassword(Sensitive.of(PASSWORD)).build();
        UpdateUserRequest without = UpdateUserRequest.builder().email("n@x.test").build();

        assertFalse(with.toString().contains(PASSWORD), "the password leaked into toString()");
        assertFalse(JSON.writeValueAsString(with).contains(PASSWORD), "the password leaked into Jackson");

        client.management().users().update(EXAMPLE_ID, with);
        client.management().users().update(EXAMPLE_ID, without);

        assertEquals(2, route.calls());
        assertEquals(PASSWORD, route.requests().get(0).json().path(PW_KEY).asText());
        assertFalse(route.requests().get(1).json().has(PW_KEY));
    }

    /** §20.2 rule 1 (contract 1.77): while signed in, the server sees exactly the PAT. */
    @Test
    void theProtectionApiCarriesThePatAndNothingElse() throws Exception {
        Route delete = mount("DELETE", "/uma2/rreg/resource_set/" + EXAMPLE_ID, 401, "{}");

        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.AuthError.class,
                () -> client.umaDeleteResource(Sensitive.of(PASSWORD), EXAMPLE_ID));

        assertEquals(1, delete.calls(), "a 401 refreshes nothing and is not replayed");
        var sent = delete.requests().get(0);
        assertEquals("Bearer " + PASSWORD, sent.headers().get("Authorization"));
        assertNull(sent.headers().get("Cookie"));
        assertNull(sent.headers().get("X-CSRF-Token"));
    }

    /** Contract 1.77: a second factor goes beside the first proof, and the request is sent once. */
    @Test
    void resetMfaSendsTheSecondFactorAndIsNotSentAgain() throws Exception {
        Route reset = mount("POST", "/api/v1/users/" + EXAMPLE_ID + "/reset-mfa", 401, "{}");

        org.junit.jupiter.api.Assertions.assertThrows(io.axiam.sdk.errors.AuthError.class,
                () -> client.management().users().resetMfa(EXAMPLE_ID, null,
                        io.axiam.sdk.SecondFactorProof.passkey(Sensitive.of(PASSWORD), "{\"id\":\"k\"}")));

        assertEquals(1, reset.calls());
        assertEquals(PASSWORD, reset.requests().get(0).json().path("factor_proof").path("state_token").asText());
        assertEquals("k", reset.requests().get(0).json().path("factor_proof").path("response").path("id").asText());
        assertFalse(reset.requests().get(0).json().has(PW_KEY));
    }

    @Test
    void deleteMfaMethodAndResetMfaSendTheStepUpBodyOnlyWhenGiven() throws Exception {
        Route del = mount("DELETE", "/api/v1/users/" + EXAMPLE_ID + "/mfa-methods/m1", 204, "");
        Route reset = mount("POST", "/api/v1/users/" + EXAMPLE_ID + "/reset-mfa", 204, "");

        client.management().users().deleteMfaMethod(EXAMPLE_ID, "m1", Sensitive.of(PASSWORD));
        client.management().users().deleteMfaMethod(EXAMPLE_ID, "m1");
        client.management().users().resetMfa(EXAMPLE_ID, Sensitive.of(PASSWORD));
        client.management().users().resetMfa(EXAMPLE_ID);

        assertEquals(2, del.calls());
        assertEquals(1, del.requests().get(0).json().size());
        assertEquals(PASSWORD, del.requests().get(0).json().path(PW_KEY).asText());
        assertEquals("application/json", del.requests().get(0).headers().get("Content-Type").split(";")[0]);
        assertEquals("", del.requests().get(1).body());
        assertFalse(del.requests().get(1).headers().containsKey("Content-Type"),
                "a step-up-less DELETE carries no Content-Type");

        assertEquals(2, reset.calls());
        assertEquals(1, reset.requests().get(0).json().size());
        assertEquals(PASSWORD, reset.requests().get(0).json().path(PW_KEY).asText());
        assertEquals("", reset.requests().get(1).body());
        assertFalse(reset.requests().get(1).headers().containsKey("Content-Type"),
                "a step-up-less POST carries no Content-Type");
    }

    @Test
    void oidcAuthorizeWrapsThePasswordAndDecodesTheServersState() throws Exception {
        Route route = mount("POST", "/api/v1/federation/oidc/authorize", 200,
                "{\"state\":\"srv-state\",\"url\":\"https://idp.test/a\"}");
        OidcAuthorizeRequest request = new OidcAuthorizeRequest(EXAMPLE_ID, Sensitive.of(PASSWORD), null,
                "n", "https://app.test/cb", null);
        assertFalse(request.toString().contains(PASSWORD));

        var response = client.management().federation().oidcAuthorize(request);

        assertEquals("srv-state", response.state());
        JsonNode sent = route.last().json();
        assertEquals(PASSWORD, sent.path(PW_KEY).asText());
        assertFalse(sent.has("state"), "the server ignores a request state; none is sent when unset");
    }

    @Test
    void oidcCallbackDecodesExternalAccount() throws Exception {
        mount("POST", "/api/v1/federation/oidc/callback", 200,
                "{\"external_account\":\"****1234\",\"federation_link_id\":\"" + EXAMPLE_ID
                        + "\",\"newly_provisioned\":false,\"user_id\":\"" + EXAMPLE_ID + "\"}");
        var response = client.management().federation().oidcCallback(
                new io.axiam.sdk.management.models.OidcCallbackRequest(null, "c", EXAMPLE_ID, null, "n", "r", "s"));
        assertEquals("****1234", response.externalAccount());
        assertFalse(response.newlyProvisioned());
    }

    @Test
    void resolveLockReportSendsTheOutcomeAndDecodesTheResponseOpenly() throws Exception {
        Route route = mount("POST", "/api/v1/account-lock-reports/" + EXAMPLE_ID + "/unlock", 200,
                "{\"report\":" + report("resolved", ",\"outcome\":\"reject_report\"")
                        + ",\"account_status\":\"Active\",\"password_reset_sent\":true}");

        UnlockResponse resolved = client.management().users().resolveLockReport(EXAMPLE_ID,
                new UnlockRequest(UnlockOutcome.RESTORE_PREVIOUS, "checked by phone"));

        JsonNode sent = route.last().json();
        assertEquals("restore_previous", sent.path("outcome").asText());
        assertEquals("checked by phone", sent.path("resolution_note").asText());
        assertEquals(AccountLockReportStatus.RESOLVED, resolved.report().status());
        assertEquals(UnlockOutcome.REJECT_REPORT, resolved.report().outcome());
        assertTrue(resolved.passwordResetSent());

        client.management().users().resolveLockReport(EXAMPLE_ID,
                new UnlockRequest(UnlockOutcome.REJECT_REPORT, null));
        assertFalse(route.last().json().has("resolution_note"));

        // an outcome and a status the SDK does not know decode, rather than failing the response
        mount("POST", "/api/v1/account-lock-reports/" + EXAMPLE_ID + "/unlock", 200,
                "{\"report\":" + report("escalated", ",\"outcome\":\"quarantine\"")
                        + ",\"account_status\":\"Active\",\"password_reset_sent\":false}");
        UnlockResponse open = client.management().users().resolveLockReport(EXAMPLE_ID,
                new UnlockRequest(UnlockOutcome.REJECT_REPORT, null));
        assertEquals(AccountLockReportStatus.UNKNOWN, open.report().status());
        assertEquals(UnlockOutcome.UNKNOWN, open.report().outcome());
    }

    @Test
    void listAndGetLockReports() throws Exception {
        Route list = mountDynamic("GET", "/api/v1/account-lock-reports", 200, r ->
                "{\"items\":[" + report("open", "") + "],\"total\":1,\"offset\":0,\"limit\":50}");
        mount("GET", "/api/v1/account-lock-reports/" + EXAMPLE_ID, 200, report("open", ""));

        var page = client.management().users().listLockReports("open", null);
        AccountLockReport one = client.management().users().getLockReport(EXAMPLE_ID);

        assertEquals("open", list.last().query().get("status"));
        assertEquals(1, page.items().size());
        assertEquals(AccountLockReportStatus.OPEN, one.status());
        assertNull(one.currentEmail());
    }

    @Test
    void inviteProviderLinkSendsTheProviderAndDecodesTheInvitation() throws Exception {
        Route route = mount("POST", "/api/v1/users/" + EXAMPLE_ID + "/federation-link-invitations", 201,
                "{\"id\":\"" + EXAMPLE_ID + "\",\"user_id\":\"" + EXAMPLE_ID + "\",\"federation_config_id\":\""
                        + EXAMPLE_ID + "\",\"expires_at\":\"2026-08-26T00:00:00Z\",\"mail_sent\":true}");
        var response = client.management().users().inviteProviderLink(EXAMPLE_ID,
                new io.axiam.sdk.management.models.CreateFederationLinkInvitationRequest(EXAMPLE_ID));
        assertEquals(List.of("federation_config_id"), route.last().keys());
        assertTrue(response.mailSent());
    }
}
