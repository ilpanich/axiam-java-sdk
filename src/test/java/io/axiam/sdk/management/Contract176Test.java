package io.axiam.sdk.management;

import io.axiam.sdk.management.models.AccountLockReport;
import io.axiam.sdk.management.models.AddressChange;
import io.axiam.sdk.management.models.DirectoryConfig;
import io.axiam.sdk.management.models.DirectoryKind;
import io.axiam.sdk.management.models.EmailTemplateView;
import io.axiam.sdk.management.models.MfaMethodResponse;
import io.axiam.sdk.management.models.SetDirectoryConfig;
import io.axiam.sdk.management.models.ServiceAccountResponse;
import io.axiam.sdk.management.models.TemplateKind;
import io.axiam.sdk.management.models.TemplateSource;
import io.axiam.sdk.management.models.UpdateDirectoryConfig;
import io.axiam.sdk.oidc.OidcConfiguration;
import io.axiam.sdk.testutil.OidcTestSupport;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 1.76: the optional members, the email templates and the consent client. */
class Contract176Test extends ManagementTestBase {

    private static final String REPORT_WITHOUT_HISTORY = "{\"old_email\":\"old@example.test\","
            + "\"new_email\":\"new@example.test\",\"current_email\":\"now@example.test\"}";

    @Test
    void anAbsentAddressHistoryReadsAsEmpty() throws Exception {
        assertEquals(List.of(), JSON.readValue(REPORT_WITHOUT_HISTORY, AccountLockReport.class).addressHistory());
    }

    @Test
    void noAddressOfALockReportIsPrinted() throws Exception {
        AccountLockReport report = JSON.readValue(REPORT_WITHOUT_HISTORY.replace("}",
                ",\"address_history\":[{\"changed_at\":\"2026-12-01T00:00:00Z\","
                        + "\"old_email\":\"first@example.test\",\"new_email\":\"second@example.test\"}]}"),
                AccountLockReport.class);

        AddressChange change = report.addressHistory().get(0);
        assertEquals("first@example.test", change.oldEmail());
        String printed = report + " " + change;
        assertTrue(!printed.contains("@example.test"), printed);
        assertTrue(printed.startsWith("AccountLockReport["), printed);
    }

    @Test
    void theOptionalMembersDecodeWhenAbsentAndWhenPresent() throws Exception {
        assertNull(JSON.readValue("{}", ServiceAccountResponse.class).tokensValidAfter());
        assertNull(JSON.readValue("{}", DirectoryConfig.class).linkDeletionGraceDays());
        assertNull(JSON.readValue("{}", MfaMethodResponse.class).algorithm());
        assertEquals("ES999", JSON.readValue("{\"algorithm\":\"ES999\"}", MfaMethodResponse.class).algorithm());
        EmailTemplateView view = JSON.readValue("{\"kind\":\"later_kind\",\"source\":\"later\"}",
                EmailTemplateView.class);
        assertEquals(TemplateKind.UNKNOWN, view.kind());
        assertEquals(TemplateSource.UNKNOWN, view.source());
    }

    @Test
    void theGracePeriodIsSentOnlyWhenStatedAndSurvivesAReadModifyWrite() throws Exception {
        assertEquals("{\"link_deletion_grace_days\":0}",
                JSON.writeValueAsString(UpdateDirectoryConfig.builder().linkDeletionGraceDays(0).build()));
        SetDirectoryConfig without = new SetDirectoryConfig("dc=corp", "cn=svc", null, true, null, null, null,
                null, null, null, DirectoryKind.ACTIVE_DIRECTORY, null, false, null, null, "ldaps://dc", null,
                "(uid={username})");
        assertTrue(!JSON.writeValueAsString(without).contains("link_deletion_grace_days"));

        DirectoryConfig read = JSON.readValue("{\"base_dn\":\"dc=corp\",\"bind_dn\":\"cn=svc\",\"enabled\":true,"
                + "\"kind\":\"active_directory\",\"start_tls\":false,\"url\":\"ldaps://dc\","
                + "\"user_filter\":\"(uid={username})\",\"link_deletion_grace_days\":30}", DirectoryConfig.class);
        assertEquals(30, ReplacementBodies.from(read).linkDeletionGraceDays());
    }

    /** An answer that does not decode must not put any of itself into the error. */
    @Test
    void anUndecodableAnswerQuotesNothing() {
        java.util.UUID id = java.util.UUID.randomUUID();
        String secret = "s3cr3t-" + java.util.UUID.randomUUID();
        mount("POST", "/api/v1/service-accounts/" + id + "/rotate-secret", 200, "{\"client_secret\":\"x\"," + secret);
        assertQuotesNothing(() -> client.serviceAccounts().rotateSecret(id), secret);
        mount("POST", "/api/v1/service-accounts/" + id + "/rotate-secret", 200, "{\"client_secret\":{\"" + secret + "\":1}}");
        assertQuotesNothing(() -> client.serviceAccounts().rotateSecret(id), secret);
        mount("GET", "/api/v1/service-accounts/" + id, 200, "{\"created_at\":\"" + secret + "\"}");
        assertQuotesNothing(() -> client.serviceAccounts().get(id), secret);
    }

    private static void assertQuotesNothing(Runnable call, String secret) {
        RuntimeException failure = org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, call::run);
        for (Throwable at = failure; at != null; at = at.getCause()) {
            assertTrue(!String.valueOf(at.getMessage()).contains(secret), at.toString());
        }
    }

    @Test
    void theRedirectUriIsLeftOutOfTheQueryWhenNotGiven() {
        Route route = mount("GET", "/api/v1/account/consents/oidc-client", 200,
                "{\"client_id\":\"c\",\"name\":\"App\",\"redirect_origins\":[],\"verified\":false}");

        assertEquals("App", client.privacy().getOidcConsentClient("c", null).name());
        assertEquals(java.util.Map.of("client_id", "c"), route.last().query());
    }

    @Test
    void discoveryDecodesWithoutTheSigningAlgorithmMembers() {
        String document = OidcTestSupport.discoveryResponse(server.url("/").toString()).getBody().readUtf8();
        mount("GET", "/.well-known/openid-configuration", 200, document);

        OidcConfiguration configuration = client.oidcDiscover();

        assertNull(configuration.token_endpoint_auth_signing_alg_values_supported());
        assertNull(configuration.backchannel_authentication_request_signing_alg_values_supported());
    }
}
