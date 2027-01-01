package io.axiam.sdk.management;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * CONTRACT.md &sect;27.6.1 item 5 (contract 1.77): the {@code manifest_grants} group of
 * {@code conformance-vectors.json} through {@code manifest().plan} and {@code apply}.
 * {@code GrantSpec} cannot tell an empty scope list from an omitted one, so the case that needs
 * that is skipped.
 */
class ManifestGrantVectorsTest extends ManagementTestBase {

    private static final String RESOURCE = "99999999-9999-4999-8999-999999999999";
    private static final String STAMPS = "\"tenant_id\":\"" + TENANT_ID + "\","
            + "\"created_at\":\"2026-08-26T00:00:00Z\",\"updated_at\":\"2026-08-26T00:00:00Z\"";

    @TestFactory
    List<DynamicTest> manifestGrants() throws Exception {
        JsonNode group;
        try (InputStream in = getClass().getResourceAsStream("/conformance-vectors.json")) {
            group = JSON.readTree(in).path("groups").path("manifest_grants");
        }
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : group.path("cases")) {
            String needs = c.path("needs").asText("");
            if (needs.equals("an empty list that differs from none")) {
                continue;
            }
            assertEquals(true, needs.isEmpty() || needs.equals("scopes"), "unknown needs: " + needs);
            tests.add(DynamicTest.dynamicTest(c.path("name").asText(), () -> {
                startServer();
                try {
                    run(group, c);
                } finally {
                    stopServer();
                }
            }));
        }
        return tests;
    }

    private void run(JsonNode group, JsonNode c) throws Exception {
        String role = group.path("role_id").asText();
        String permission = group.path("permission_id").asText();
        String read = group.path("scopes").path("read").asText();
        String write = group.path("scopes").path("write").asText();

        mount("GET", "/api/v1/resources", 200, page("{\"id\":\"" + RESOURCE + "\",\"name\":\"docs\","
                + "\"resource_type\":\"folder\",\"metadata\":{}," + STAMPS + "}"));
        mount("GET", "/api/v1/resources/" + RESOURCE + "/scopes", 200,
                "[" + scope(read, "read") + "," + scope(write, "write") + "]");
        mount("GET", "/api/v1/permissions", 200, page("{\"id\":\"" + permission
                + "\",\"action\":\"doc:read\",\"description\":\"d\"," + STAMPS + "}"));
        mount("GET", "/api/v1/roles", 200, page("{\"id\":\"" + role
                + "\",\"name\":\"editor\",\"description\":\"d\",\"is_global\":false," + STAMPS + "}"));
        mount("GET", "/api/v1/groups", 200, page(""));
        mount("GET", "/api/v1/users", 200, page(""));
        mount("GET", "/api/v1/roles/" + role + "/users", 200, "[]");
        mount("GET", "/api/v1/roles/" + role + "/groups", 200, "[]");

        JsonNode held = c.path("held");
        String grants = held.isNull() ? "[]" : "[{\"effect\":\"" + held.path("effect").asText()
                + "\",\"scope_ids\":" + held.path("scope_ids") + ",\"scopes\":[],\"permission\":{\"id\":\""
                + permission + "\",\"action\":\"doc:read\",\"description\":\"d\"," + STAMPS + "}}]";
        mount("GET", "/api/v1/roles/" + role + "/permissions", 200, grants);

        List<Route> writes = new ArrayList<>();
        for (JsonNode request : c.path("requests")) {
            int answer = request.path("answer").asInt();
            String body = answer == 204 ? ""
                    : answer == 404 ? "{\"error\":\"not_found\",\"message\":\"gone\"}"
                    : "{\"error\":\"authorization_denied\",\"message\":\"no\"}";
            writes.add(mount(request.path("method").asText(), request.path("path").asText(), answer, body));
        }

        JsonNode stated = c.path("stated");
        List<String> scopes = new ArrayList<>();
        stated.path("scopes").forEach(s -> scopes.add(s.asText()));
        ManagementManifest manifest = new ManagementManifest(
                List.of(new ManagementManifest.ResourceSpec("docs", "docs", "folder", null,
                        List.of(new ManagementManifest.ScopeSpec("read", "read", "d"),
                                new ManagementManifest.ScopeSpec("write", "write", "d")))),
                List.of(new ManagementManifest.PermissionSpec("p", "doc:read", "d")),
                List.of(new ManagementManifest.RoleSpec("editor", "editor", "d", false,
                        List.of(new ManagementManifest.GrantSpec("p",
                                stated.has("effect") ? stated.path("effect").asText() : null, scopes)))),
                List.of(), List.of(), List.of());

        ManagementPlan plan = client.management().manifest().plan(manifest);
        ManagementPlan.PlannedAction action = plan.actions().stream()
                .filter(a -> a.target() == ManagementPlan.Target.ROLE_GRANT).findFirst().orElseThrow();
        String expected = c.path("plan").asText();
        assertEquals(switch (expected) {
            case "NoChange" -> ManagementPlan.Change.NO_CHANGE;
            case "Update" -> ManagementPlan.Change.UPDATE;
            case "Create" -> ManagementPlan.Change.CREATE;
            default -> throw new AssertionError("unknown plan: " + expected);
        }, action.change());
        assertEquals(plan.actions().size() - (expected.equals("NoChange") ? 0 : 1),
                plan.actions().stream().filter(a -> a.change() == ManagementPlan.Change.NO_CHANGE).count());

        ApplyReport report = client.management().manifest().apply(manifest);
        for (int i = 0; i < writes.size(); i++) {
            JsonNode request = c.path("requests").get(i);
            assertEquals(1, writes.get(i).calls(), request.path("method").asText());
            if (request.has("body")) {
                JsonNode sent = writes.get(i).last().json();
                JsonNode body = request.path("body");
                assertEquals(body.path("permission_id"), sent.path("permission_id"));
                assertEquals(body.path("effect").asText(), sent.path("effect").asText("allow"));
                assertEquals(set(body.path("scope_ids")), set(sent.path("scope_ids")));
            }
        }
        ApplyReport.AppliedStep step = report.steps().stream()
                .filter(s -> s.action().target() == ManagementPlan.Target.ROLE_GRANT).findFirst().orElseThrow();
        String holds = c.path("role_holds").asText();
        switch (holds) {
            case "neither" -> {
                assertEquals(ApplyReport.Status.FAILED, step.outcome().status());
                assertEquals(Boolean.FALSE, step.outcome().restored());
            }
            case "held", "stated" -> {
                assertNull(step.outcome().restored());
                assertEquals(holds.equals("stated") || expected.equals("NoChange"), report.isComplete());
            }
            default -> throw new AssertionError("unknown role_holds: " + holds);
        }
    }

    private static String page(String item) {
        return "{\"items\":[" + item + "],\"total\":" + (item.isEmpty() ? 0 : 1) + ",\"offset\":0,\"limit\":100}";
    }

    private static String scope(String id, String name) {
        return "{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"description\":\"d\",\"resource_id\":\""
                + RESOURCE + "\"," + STAMPS + "}";
    }

    private static Set<String> set(JsonNode array) {
        Set<String> out = new HashSet<>();
        array.forEach(v -> out.add(v.asText()));
        return out;
    }
}
