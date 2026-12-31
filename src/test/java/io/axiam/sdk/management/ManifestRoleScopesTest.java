package io.axiam.sdk.management;

import com.fasterxml.jackson.databind.JsonNode;

import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;
import io.axiam.sdk.errors.ValidationError;

import org.jspecify.annotations.Nullable;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Test;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.RecordedRequest;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONTRACT.md &sect;27.6.1 and &sect;27.9 (contract 1.75, RS-1): one role on several scopes. */
class ManifestRoleScopesTest extends ManagementTestBase {

    private static final UUID A = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    private static final UUID B = UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
    private static final UUID ROLE = UUID.fromString("66666666-6666-4666-8666-666666666666");
    private static final UUID OTHER_ROLE = UUID.fromString("55555555-5555-4555-8555-555555555555");
    private static final UUID SUBJECT = UUID.fromString("00000000-1111-4111-8111-111111111111");
    private static final String STAMPS =
            "\"created_at\":\"2026-08-26T00:00:00Z\",\"updated_at\":\"2026-08-26T00:00:00Z\"";

    enum Kind {
        GROUP("groups", "group", "group_id", ManagementPlan.Target.GROUP_ROLE),
        USER("users", "user", "user_id", ManagementPlan.Target.USER_ROLE),
        SERVICE_ACCOUNT("service-accounts", "service_account", "service_account_id",
                ManagementPlan.Target.SERVICE_ACCOUNT_ROLE);

        private final String path;
        private final String member;
        private final String idField;
        private final ManagementPlan.Target target;

        Kind(String path, String member, String idField, ManagementPlan.Target target) {
            this.path = path;
            this.member = member;
            this.idField = idField;
            this.target = target;
        }
    }

    /** One direct assignment the fake tenant holds. */
    private record Row(@Nullable UUID resource, boolean inherit, @Nullable String tenantScope) {
    }

    private final List<Row> held = new ArrayList<>();
    /** Every request after login, in order. */
    private final List<String> log = new ArrayList<>();
    private final List<JsonNode> assigned = new ArrayList<>();
    private int assignStatus = 204;
    private int unassignStatus = 204;
    /** The first write of this method interrupts {@link #applier} while its answer is held back. */
    private @Nullable String interruptOn;
    private @Nullable Thread applier;
    /** Run after a DELETE removed the row, before it is answered. */
    private volatile @Nullable Runnable onDelete;
    /** With a refused unassign: a body that is not AXIAM's own. */
    private @Nullable String unassignPage;

    private void tenant(Kind kind) {
        get("/api/v1/resources", pages(resource(A, "site-a"), resource(B, "site-b")));
        get("/api/v1/resources/" + A + "/scopes", pages());
        get("/api/v1/resources/" + B + "/scopes", pages());
        get("/api/v1/permissions", pages());
        get("/api/v1/roles", pages(roleBody(ROLE, "Editor", "Edits"), roleBody(OTHER_ROLE, "Other", "Other")));
        get("/api/v1/roles/" + ROLE + "/permissions", "[]");
        for (Kind other : Kind.values()) {
            String subject = switch (other) {
                case GROUP -> "{\"id\":\"" + SUBJECT + "\",\"name\":\"Staff\",\"description\":\"Everyone\","
                        + "\"metadata\":{},\"tenant_id\":\"" + TENANT_ID + "\"," + STAMPS + "}";
                case USER -> userBody(0);
                case SERVICE_ACCOUNT -> "{\"id\":\"" + SUBJECT + "\",\"client_id\":\"c\",\"name\":\"bot\","
                        + "\"description\":null,\"status\":\"Active\",\"tenant_id\":\"" + TENANT_ID + "\","
                        + STAMPS + "}";
            };
            get("/api/v1/" + other.path, pages(subject));
            String rows = "/api/v1/roles/" + ROLE + "/" + other.path;
            dynamic("GET", rows, 200, r -> other != kind ? "[]" : "[" + String.join(",", held.stream()
                    .map(row -> "{\"" + other.member + "\":" + subject
                            + ",\"resource_id\":" + (row.resource() == null ? "null" : "\"" + row.resource() + "\"")
                            + ",\"inherit\":" + row.inherit()
                            + (row.tenantScope() == null ? "" : ",\"tenant_scope\":" + row.tenantScope()) + "}")
                    .toList()) + "]");
        }
        get("/api/v1/groups/" + SUBJECT + "/members", pages());
    }

    private void writes(Kind kind) {
        String rows = "/api/v1/roles/" + ROLE + "/" + kind.path;
        dynamic("POST", rows, assignStatus, r -> {
            JsonNode body;
            try {
                body = r.json();
            } catch (java.io.IOException e) {
                throw new AssertionError(e);
            }
            assigned.add(body);
            if (assignStatus == 204) {
                held.add(new Row(body.hasNonNull("resource_id")
                        ? UUID.fromString(body.get("resource_id").asText()) : null,
                        body.path("inherit").asBoolean(true),
                        body.hasNonNull("tenant_scope") ? body.get("tenant_scope").toString() : null));
                return "";
            }
            return "{\"message\":\"already_exists\"}";
        });
        dynamic("DELETE", rows + "/" + SUBJECT, unassignStatus, r -> {
            String at = r.query().get("resource_id");
            if (unassignStatus == 204) {
                held.removeIf(row -> Objects.equals(at, row.resource() == null ? null : row.resource().toString()));
                Runnable hook = onDelete;
                if (hook != null) {
                    hook.run();
                }
                interrupted("DELETE");
                return "";
            }
            if (unassignPage != null) {
                return unassignPage;
            }
            return unassignStatus == 404
                    ? "{\"error\":\"not_found\",\"message\":\"refused\"}"
                    : "{\"message\":\"refused\"}";
        });
    }

    private boolean interrupted(String method) {
        if (!method.equals(interruptOn)) {
            return false;
        }
        interruptOn = null;
        applier.interrupt();
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return true;
    }

    /** §27.6.1: an interrupt while either half of a rebind is unanswered, for every subject kind. */
    @ParameterizedTest
    @CsvSource({"GROUP,DELETE", "GROUP,POST", "USER,DELETE", "USER,POST",
        "SERVICE_ACCOUNT,DELETE", "SERVICE_ACCOUNT,POST"})
    void anInterruptedRebindKeepsTheBinding(Kind kind, String heldMethod) {
        held.add(new Row(A, true, null));
        tenant(kind);
        writes(kind);
        applier = Thread.currentThread();
        if (heldMethod.equals("POST")) {
            failTheFirstAssignAfterInterrupting();
        } else {
            interruptOn = heldMethod;
        }
        try {
            apply(manifest(kind, ManagementManifest.RoleBinding.scoped("editor", "a", false)));
            assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
        } finally {
            Thread.interrupted();
        }

        assertEquals(List.of(new Row(A, true, null)), held);
    }

    /**
     * The first assign is not carried out, and answers {@code 500}: whether or not the interrupt
     * reaches the caller before that answer does, the caller has no new assignment.
     */
    private void failTheFirstAssignAfterInterrupting() {
        Dispatcher mounted = server.getDispatcher();
        AtomicBoolean first = new AtomicBoolean(true);
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                if (request.getMethod().equals("POST") && request.getPath().startsWith("/api/v1/roles/")
                        && first.getAndSet(false)) {
                    applier.interrupt();
                    Thread.sleep(100);
                    return new MockResponse().setResponseCode(500);
                }
                return mounted.dispatch(request);
            }
        });
    }

    /**
     * §27.6.1: a cancelled {@code supplyAsync(apply)} returns while the pair runs on; the next
     * apply waits for it, or it would plan a {@code Create} without the binding's tenant scope.
     */
    @Test
    void theNextApplyWaitsForAPairThatIsStillRunning() throws Exception {
        String scope = "[\"" + UUID.randomUUID() + "\"]";
        held.add(new Row(A, true, scope));
        tenant(Kind.USER);
        writes(Kind.USER);
        java.util.concurrent.CountDownLatch removed = new java.util.concurrent.CountDownLatch(1);
        onDelete = () -> {
            removed.countDown();
            onDelete = null;
            try {
                Thread.sleep(1_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        ManagementManifest manifest = manifest(Kind.USER, ManagementManifest.RoleBinding.scoped("editor", "a", false));

        java.util.concurrent.CompletableFuture<ApplyReport> first =
                java.util.concurrent.CompletableFuture.supplyAsync(() -> apply(manifest));
        assertTrue(removed.await(10, java.util.concurrent.TimeUnit.SECONDS));
        first.cancel(true);
        apply(manifest);

        assertEquals(List.of(new Row(A, false, scope)), held);
    }

    /** §27.6.1, two runs on one client: the second reads nothing while the first is running. */
    @Test
    void aSecondRunWaitsForTheWholeFirstOne() throws Exception {
        held.add(new Row(A, true, null));
        tenant(Kind.USER);
        writes(Kind.USER);
        Dispatcher mounted = server.getDispatcher();
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.CountDownLatch reading = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                if (request.getPath().startsWith("/api/v1/resources?") && reads.incrementAndGet() == 1) {
                    reading.countDown();
                    answer.await(10, java.util.concurrent.TimeUnit.SECONDS);
                }
                return mounted.dispatch(request);
            }
        });
        ManagementManifest manifest = manifest(Kind.USER, ManagementManifest.RoleBinding.scoped("editor", "a", false));

        java.util.concurrent.CompletableFuture<ApplyReport> first =
                java.util.concurrent.CompletableFuture.supplyAsync(() -> apply(manifest));
        assertTrue(reading.await(10, java.util.concurrent.TimeUnit.SECONDS));
        java.util.concurrent.CompletableFuture<ManagementPlan> second = java.util.concurrent.CompletableFuture
                .supplyAsync(() -> client.management().manifest().plan(manifest));
        Thread.sleep(500);
        assertEquals(1, reads.get(), "the second run has read nothing yet");
        answer.countDown();

        assertTrue(first.get(10, java.util.concurrent.TimeUnit.SECONDS).isComplete());
        second.get(10, java.util.concurrent.TimeUnit.SECONDS);
        assertEquals(2, reads.get());
    }

    private static ManagementManifest manifest(Kind kind, ManagementManifest.RoleBinding... bindings) {
        ManagementManifest.Builder builder = ManagementManifest.builder()
                .resource("a", "site-a", "collection")
                .resource("b", "site-b", "collection")
                .role("editor", "Editor", "Edits");
        switch (kind) {
            case GROUP -> {
                builder.group("s", "Staff", "Everyone");
                for (ManagementManifest.RoleBinding binding : bindings) {
                    builder.groupRole("s", binding);
                }
            }
            case USER -> {
                builder.user("s", "user0", "user0@example.test", null);
                for (ManagementManifest.RoleBinding binding : bindings) {
                    builder.assignRole("s", binding);
                }
            }
            case SERVICE_ACCOUNT -> {
                builder.serviceAccount("s", "bot", null);
                for (ManagementManifest.RoleBinding binding : bindings) {
                    builder.assignServiceAccountRole("s", binding);
                }
            }
        }
        return builder.build();
    }

    private static ManagementManifest.RoleBinding on(String resource) {
        return ManagementManifest.RoleBinding.scoped("editor", resource);
    }

    private static ManagementManifest.RoleBinding wide() {
        return ManagementManifest.RoleBinding.role("editor");
    }

    private List<ManagementPlan.Change> plan(ManagementManifest manifest) {
        return client.management().manifest().plan(manifest).actions().stream()
                .filter(a -> a.summary().contains("editor") && a.target().name().endsWith("_ROLE"))
                .map(ManagementPlan.PlannedAction::change).toList();
    }

    private ApplyReport apply(ManagementManifest manifest) {
        return client.management().manifest().apply(manifest);
    }

    private List<String> writesLogged() {
        return log.stream().filter(line -> !line.startsWith("GET")).toList();
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void severalScopesAreThreeCreatesAndThenNoChange(Kind kind) {
        tenant(kind);
        writes(kind);
        ManagementManifest manifest = manifest(kind, on("a"), on("b"), wide());

        assertEquals(List.of(ManagementPlan.Change.CREATE, ManagementPlan.Change.CREATE,
                ManagementPlan.Change.CREATE), plan(manifest));
        assertTrue(apply(manifest).isComplete());
        assertEquals(3, assigned.size());
        assertEquals(List.of(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Change.NO_CHANGE,
                ManagementPlan.Change.NO_CHANGE), plan(manifest));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void movingARoleAssignsFirstAndThenUnassignsNamingTheOldResource(Kind kind) {
        held.add(new Row(A, true, null));
        tenant(kind);
        writes(kind);
        ManagementManifest manifest = manifest(kind, on("b"));

        assertEquals(List.of(ManagementPlan.Change.CREATE, ManagementPlan.Change.REMOVE), plan(manifest));
        assertEquals(List.of(), writesLogged(), "plan reads only");

        ApplyReport report = apply(manifest);

        assertTrue(report.isComplete(), () -> "" + report.failure());
        String rows = "/api/v1/roles/" + ROLE + "/" + kind.path;
        assertEquals(List.of("POST " + rows, "DELETE " + rows + "/" + SUBJECT + " " + A), writesLogged());
        assertFalse(assigned.get(0).has("tenant_scope"));
        assertEquals(List.of(new Row(B, true, null)), held);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aRefusedAssignLeavesTheOldAssignmentAndSaysWhatServerIsNeeded(Kind kind) {
        held.add(new Row(A, true, null));
        assignStatus = 409;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind, on("b")));

        assertEquals(1, writesLogged().size(), "no unassign after a refused assign: " + log);
        assertTrue(report.failure().orElseThrow().outcome().message().contains("AXIAM 1.8.0 or later"),
                () -> "" + report.failure());
        assertEquals(List.of(new Row(A, true, null)), held);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aRefusedUnassignStopsAndNamesWhatRemains(Kind kind) {
        held.add(new Row(A, true, null));
        unassignStatus = 403;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind, on("b")));

        assertEquals(2, writesLogged().size(), "" + log);
        String message = report.failure().orElseThrow().outcome().message();
        assertTrue(message.contains("resource 'a' remains"), message);
    }

    // S2-R6: AXIAM 1.8.0 or later answers 404 for a role the subject does not hold on that scope. For
    // apply that is "already removed": the step is done and the run goes on.
    @ParameterizedTest
    @EnumSource(Kind.class)
    void a404OnARemoveCountsAsRemovedAndTheRunGoesOn(Kind kind) {
        held.add(new Row(B, true, null));
        held.add(new Row(A, true, null));
        held.add(new Row(null, true, null));
        unassignStatus = 404;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind, on("b")));

        assertTrue(report.isComplete(), () -> "" + report.failure());
        assertEquals(2, writesLogged().size(), "" + log);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void a404OnTheUnassignOfAChangedInheritGoesOnToAssign(Kind kind) {
        held.add(new Row(A, true, null));
        unassignStatus = 404;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind,
                ManagementManifest.RoleBinding.scoped("editor", "a", false)));

        assertTrue(report.isComplete(), () -> "" + report.failure());
        assertEquals(1, assigned.size());
    }

    // The run removed nothing, so a failed assign has nothing to put back.
    @ParameterizedTest
    @EnumSource(Kind.class)
    void aFailedAssignAfterA404RestoresNothing(Kind kind) {
        held.add(new Row(A, true, null));
        unassignStatus = 404;
        assignStatus = 409;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind,
                ManagementManifest.RoleBinding.scoped("editor", "a", false)));

        assertFalse(report.isComplete());
        assertEquals(1, assigned.size(), "" + log);
    }

    // Review F1: only AXIAM's own 404 (a JSON object whose "error" is "not_found") says the
    // assignment is gone. A proxy's or an ingress's 404 removed nothing.
    @ParameterizedTest
    @EnumSource(Kind.class)
    void aForeign404DoesNotCountAsRemoved(Kind kind) {
        List<String> pages = List.of("<html>default backend - 404</html>", "",
                "{\"error\":\"no_route\"}", "[\"not_found\"]", "{\"error\":404}");
        unassignStatus = 404;
        tenant(kind);
        writes(kind);
        for (String page : pages) {
            unassignPage = page;
            held.clear();
            held.add(new Row(A, true, null));
            held.add(new Row(B, true, null));
            ApplyReport remove = apply(manifest(kind, on("b")));
            assertFalse(remove.isComplete(), page);

            held.clear();
            held.add(new Row(A, true, null));
            assigned.clear();
            ApplyReport update = apply(manifest(kind,
                    ManagementManifest.RoleBinding.scoped("editor", "a", false)));
            assertFalse(update.isComplete(), page);
            assertEquals(List.of(), assigned, page);
        }
    }

    // Review F7: after a 404 the run removed nothing, so a failed assign leaves the subject
    // with neither binding, and the failure says so.
    @ParameterizedTest
    @EnumSource(Kind.class)
    void aFailedAssignAfterA404SaysNeitherBindingIsHeld(Kind kind) {
        held.add(new Row(A, true, null));
        unassignStatus = 404;
        assignStatus = 409;
        tenant(kind);
        writes(kind);

        ApplyReport report = apply(manifest(kind,
                ManagementManifest.RoleBinding.scoped("editor", "a", false)));

        String message = report.failure().orElseThrow().outcome().message();
        assertTrue(message.contains(
                "the previous assignment was already gone; the subject holds no such binding"), message);
    }

    @Test
    void aDirectUnassignStillReportsA404() {
        unassignStatus = 404;
        writes(Kind.GROUP);

        assertThrows(NotFoundError.class,
                () -> client.management().roles().unassignFromGroup(ROLE, SUBJECT, A.toString()));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void theListIsCompleteAndTheTenantWideOneGoesFirst(Kind kind) {
        held.add(new Row(B, true, null));
        held.add(new Row(A, true, null));
        held.add(new Row(null, true, null));
        tenant(kind);
        writes(kind);
        ManagementManifest manifest = manifest(kind, on("b"));

        assertEquals(List.of(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Change.REMOVE,
                ManagementPlan.Change.REMOVE), plan(manifest));
        assertTrue(apply(manifest).isComplete());
        String unassign = "DELETE /api/v1/roles/" + ROLE + "/" + kind.path + "/" + SUBJECT + " ";
        assertEquals(List.of(unassign + "null", unassign + A), writesLogged());
        assertEquals(List.of(new Row(B, true, null)), held);
        assertTrue(log.stream().noneMatch(line -> line.contains(OTHER_ROLE.toString())), "" + log);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aSubjectWithNoRolesLosesNothing(Kind kind) {
        held.add(new Row(A, true, null));
        tenant(kind);
        writes(kind);

        assertEquals(List.of(), plan(manifest(kind)));
        assertTrue(apply(manifest(kind)).isComplete());
        assertEquals(List.of(), writesLogged());
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aChangedInheritOnOneScopeIsOneUpdate(Kind kind) {
        held.add(new Row(A, true, "[\"" + A + "\"]"));
        held.add(new Row(B, true, null));
        tenant(kind);
        writes(kind);
        ManagementManifest manifest = manifest(kind,
                ManagementManifest.RoleBinding.scoped("editor", "a", false), on("b"));

        assertEquals(List.of(ManagementPlan.Change.UPDATE, ManagementPlan.Change.NO_CHANGE), plan(manifest));
        assertTrue(apply(manifest).isComplete());
        assertEquals("[\"" + A + "\"]", assigned.get(0).path("tenant_scope").toString(), "its own scope");
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aNewScopeCarriesTheCommonTenantScope(Kind kind) {
        held.add(new Row(A, true, "[\"" + A + "\",\"" + B + "\"]"));
        held.add(new Row(null, true, "[\"" + B + "\",\"" + A + "\"]"));
        tenant(kind);
        writes(kind);

        assertTrue(apply(manifest(kind, on("a"), wide(), on("b"))).isComplete());

        assertEquals(2, assigned.get(0).path("tenant_scope").size(), "" + assigned);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void anEmptyTenantScopeHeldByTheServerIsNeverCarriedAsAbsent(Kind kind) {
        // Carrying it as absent would reach every tenant; sending it would be refused.
        held.add(new Row(A, true, "[]"));
        tenant(kind);
        writes(kind);

        // A new assignment of the role, and a rebind of this one: both refused at plan.
        assertThrows(RuntimeException.class, () -> apply(manifest(kind, on("a"), on("b"))));
        assertThrows(RuntimeException.class,
                () -> plan(manifest(kind, ManagementManifest.RoleBinding.scoped("editor", "a", false))));
        assertEquals(List.of(), writesLogged());
        assertEquals(List.of(ManagementPlan.Change.NO_CHANGE), plan(manifest(kind, on("a"))));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void differingTenantScopesRefuseAnAdditionAtPlanButNotARemoval(Kind kind) {
        held.add(new Row(A, true, "[\"" + A + "\"]"));
        held.add(new Row(null, true, null));
        tenant(kind);
        writes(kind);

        ValidationError e = assertThrows(ValidationError.class,
                () -> apply(manifest(kind, on("a"), wide(), on("b"))));
        assertTrue(e.getMessage().contains("editor"), e.getMessage());
        assertTrue(e.getMessage().contains("s.roles"), e.getMessage());
        assertEquals(List.of(), writesLogged());
        assertEquals(List.of(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Change.REMOVE),
                plan(manifest(kind, on("a"))));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void aBindingOnAResourceNotCreatedYetNeverMatchesTheTenantWideOne(Kind kind) {
        held.add(new Row(null, true, null));
        tenant(kind);
        ManagementManifest.Builder builder = ManagementManifest.builder()
                .resource("new", "site-new", "collection")
                .role("editor", "Editor", "Edits");
        ManagementManifest.RoleBinding binding = on("new");
        switch (kind) {
            case GROUP -> builder.group("s", "Staff", "Everyone").groupRole("s", binding);
            case USER -> builder.user("s", "user0", "user0@example.test", null).assignRole("s", binding);
            case SERVICE_ACCOUNT -> builder.serviceAccount("s", "bot", null).assignServiceAccountRole("s", binding);
        }

        assertEquals(List.of(ManagementPlan.Change.CREATE, ManagementPlan.Change.REMOVE), plan(builder.build()));
    }

    @Test
    void theSameSubjectRoleAndResourceTwiceIsRefusedNamingAllThree() {
        for (ManagementManifest.RoleBinding[] twice : List.of(
                new ManagementManifest.RoleBinding[] {wide(), wide()},
                new ManagementManifest.RoleBinding[] {on("a"),
                    ManagementManifest.RoleBinding.scoped("editor", "a", false)})) {
            NetworkError e = assertThrows(NetworkError.class, () -> manifest(Kind.USER, twice));
            assertTrue(e.getMessage().contains("user 's' is bound to role 'editor'"), e.getMessage());
        }
        assertEquals(List.of(), log);
    }

    private void get(String path, String body) {
        dynamic("GET", path, 200, r -> body);
    }

    private void dynamic(String method, String path, int status, Function<Recorded, String> answer) {
        mountDynamic(method, path, status, r -> {
            log.add(method + " " + path + (method.equals("DELETE") ? " " + r.query().get("resource_id") : ""));
            return answer.apply(r);
        });
    }

    private static String pages(String... items) {
        return "{\"items\":[" + String.join(",", items) + "],\"total\":" + items.length
                + ",\"offset\":0,\"limit\":200}";
    }

    private static String resource(UUID id, String name) {
        return "{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"resource_type\":\"collection\","
                + "\"parent_id\":null,\"metadata\":{},\"tenant_id\":\"" + TENANT_ID + "\"," + STAMPS + "}";
    }
}
