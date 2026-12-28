package io.axiam.sdk.management;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.axiam.sdk.errors.NetworkError;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

/**
 * CONTRACT.md &sect;27.6 rule 2: a resource is identified by its name <em>within a parent</em>.
 * Never matched by name alone, and never picked from two that carry the same identity.
 */
class ManifestResourceIdentityTest extends ManagementTestBase {

    private static final UUID PARENT = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    private static final UUID CHILD = UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
    private static final UUID OTHER = UUID.fromString("cccccccc-cccc-4ccc-8ccc-cccccccccccc");

    private static String resource(UUID id, String name, UUID parent) {
        return "{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"resource_type\":\"folder\","
                + "\"parent_id\":" + (parent == null ? "null" : "\"" + parent + "\"") + ",\"metadata\":{},"
                + "\"tenant_id\":\"" + TENANT_ID + "\",\"created_at\":\"2026-01-01T00:00:00Z\","
                + "\"updated_at\":\"2026-01-01T00:00:00Z\"}";
    }

    private void tenantHolds(String... resources) {
        for (String path : List.of("permissions", "roles", "groups", "users")) {
            mount("GET", "/api/v1/" + path, 200, pageOf(null));
        }
        mount("GET", "/api/v1/resources", 200, "{\"items\":[" + String.join(",", resources) + "],\"total\":"
                + resources.length + ",\"offset\":0,\"limit\":200}");
        for (UUID id : List.of(PARENT, CHILD, OTHER)) {
            mount("GET", "/api/v1/resources/" + id + "/scopes", 200, "[]");
        }
    }

    private List<ManagementPlan.Change> changes(ManagementManifest manifest) {
        return client.management().manifest().plan(manifest).actions().stream()
                .map(ManagementPlan.PlannedAction::change).toList();
    }

    @Test
    void aRootIsNotTheResourceOfThatNameUnderAParent() {
        tenantHolds(resource(PARENT, "projects", null), resource(CHILD, "docs", PARENT));

        assertEquals(List.of(ManagementPlan.Change.CREATE), changes(ManagementManifest.builder()
                .resource("docs", "docs", "folder").build()));
    }

    @Test
    void aChildOfAParentThatDoesNotExistYetIsACreate() {
        tenantHolds(resource(CHILD, "docs", null));

        assertEquals(List.of(ManagementPlan.Change.CREATE, ManagementPlan.Change.CREATE),
                changes(ManagementManifest.builder()
                        .resource("p", "projects", "folder")
                        .childResource("docs", "docs", "folder", "p").build()));
    }

    @Test
    void twoResourcesOfOneNameUnderOneParentAreRefused() {
        tenantHolds(resource(CHILD, "docs", null), resource(OTHER, "docs", null));
        ManagementManifest manifest = ManagementManifest.builder().resource("docs", "docs", "folder").build();

        NetworkError planned = assertThrows(NetworkError.class,
                () -> client.management().manifest().plan(manifest));
        assertTrue(planned.getMessage().contains("docs"), planned.getMessage());
        // nothing is mounted for a write, so one would fail differently
        assertThrows(NetworkError.class, () -> client.management().manifest().apply(manifest));
    }

    @Test
    void twoResourcesOfOneNameUnderTheSameParentKeyAreRefused() {
        tenantHolds(resource(PARENT, "projects", null), resource(CHILD, "docs", PARENT),
                resource(OTHER, "docs", PARENT));

        assertThrows(NetworkError.class, () -> client.management().manifest().plan(ManagementManifest.builder()
                .resource("p", "projects", "folder")
                .childResource("docs", "docs", "folder", "p").build()));
    }

    @Test
    void twoEntriesOfOneNameUnderOneParentAreRefusedWithNoRequest() {
        // refused where the manifest is built, so plan and apply never see it
        int before = server.getRequestCount();
        for (ManagementManifest.Builder manifest : List.of(
                ManagementManifest.builder().resource("one", "docs", "folder")
                        .resource("two", "docs", "folder"),
                ManagementManifest.builder().resource("p", "projects", "folder")
                        .childResource("one", "docs", "folder", "p")
                        .childResource("two", "docs", "folder", "p"))) {
            NetworkError refused = assertThrows(NetworkError.class, manifest::build);
            assertTrue(refused.getMessage().contains("docs"), refused.getMessage());
        }
        assertEquals(before, server.getRequestCount());
    }
}
