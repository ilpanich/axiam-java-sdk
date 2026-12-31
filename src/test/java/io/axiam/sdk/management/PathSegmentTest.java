package io.axiam.sdk.management;

import io.axiam.sdk.errors.ValidationError;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A string path parameter of a management call is one percent-encoded segment: it can never name
 * another route.
 */
class PathSegmentTest extends ManagementTestBase {

    @Test
    void aKindStaysOnePathSegment() throws Exception {
        String templates = "/api/v1/organizations/" + ORG_ID + "/email-templates";
        client.okHttpClient().connectionPool().evictAll();
        int before = server.getRequestCount();

        for (String kind : List.of("", ".", "..")) {
            ValidationError refused = assertThrows(ValidationError.class,
                    () -> client.emailTemplates().getOrg(kind), kind);
            assertEquals("kind", refused.fields().get(0).field());
        }
        assertEquals(before, server.getRequestCount(), "nothing was sent");

        Route route = mount("GET", templates + "/a%2F..%2Fb%3Fc%23d%20e", 404,
                "{\"error\":\"not_found\",\"message\":\"no such kind\"}");
        assertThrows(RuntimeException.class, () -> client.emailTemplates().getOrg("a/../b?c#d e"));
        assertEquals(1, route.calls(), "the value is one encoded segment");
    }

    /** CONTRACT &sect;27 "Identifiers are UUIDs", "Three are text". */
    @Test
    void totpAUrlClientIdAndAnOpaqueTokenReachTheWire() {
        java.util.UUID user = java.util.UUID.randomUUID();
        Route factor = mount("DELETE", "/api/v1/users/" + user + "/mfa-methods/totp", 204, "");
        Route consent = mount("DELETE",
                "/api/v1/account/consents/oidc-scopes/https%3A%2F%2Fapp.example.test%2Fclient.json", 204, "");
        Route export = mount("GET", "/api/v1/account/export/ab-c_d.ef", 200, "{}");

        client.users().deleteMfaMethod(user, "totp");
        client.privacy().withdrawScopeConsent("https://app.example.test/client.json");
        client.privacy().downloadExport("ab-c_d.ef");

        assertEquals(List.of(1, 1, 1), List.of(factor.calls(), consent.calls(), export.calls()));
    }
}
