package io.axiam.sdk.management;

import io.axiam.sdk.internal.OperationPin;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.axiam.sdk.internal.LocalRefusal;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.errors.ConflictError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;
import io.axiam.sdk.management.models.AddMemberRequest;
import io.axiam.sdk.management.models.AssignRoleToGroupRequest;
import io.axiam.sdk.management.models.AssignRoleToServiceAccountRequest;
import io.axiam.sdk.management.models.AssignRoleToUserRequest;
import io.axiam.sdk.management.models.CreateGroupRequest;
import io.axiam.sdk.management.models.CreatePermissionRequest;
import io.axiam.sdk.management.models.CreateResourceRequest;
import io.axiam.sdk.management.models.CreateRoleRequest;
import io.axiam.sdk.management.models.CreateScopeRequest;
import io.axiam.sdk.management.models.CreateServiceAccountRequest;
import io.axiam.sdk.management.models.CreateUserRequest;
import io.axiam.sdk.management.models.Group;
import io.axiam.sdk.management.models.GrantPermissionRequest;
import io.axiam.sdk.management.models.CreateNetworkReplyProfileRequest;
import io.axiam.sdk.management.models.CreateNetworkSegmentRequest;
import io.axiam.sdk.management.models.NetworkPolicyResponse;
import io.axiam.sdk.management.models.NetworkReplyProfile;
import io.axiam.sdk.management.models.NetworkReplyProfileInput;
import io.axiam.sdk.management.models.NetworkSegmentResponse;
import io.axiam.sdk.management.models.RadiusServiceType;
import io.axiam.sdk.management.models.RadiusTerminationAction;
import io.axiam.sdk.management.models.ReplaceNetworkPolicyRequest;
import io.axiam.sdk.management.models.ReplaceNetworkReplyProfileRequest;
import io.axiam.sdk.management.models.ReplaceNetworkSegmentRequest;
import io.axiam.sdk.management.models.Permission;
import io.axiam.sdk.management.models.PermissionEffect;
import io.axiam.sdk.management.models.Resource;
import io.axiam.sdk.management.models.Role;
import io.axiam.sdk.management.models.RoleGroupAssignment;
import io.axiam.sdk.management.models.RoleServiceAccountAssignment;
import io.axiam.sdk.management.models.RoleUserAssignment;
import io.axiam.sdk.management.models.Scope;
import io.axiam.sdk.management.models.ServiceAccountCreatedResponse;
import io.axiam.sdk.management.models.ServiceAccountResponse;
import io.axiam.sdk.management.models.UpdateGroup;
import io.axiam.sdk.management.models.UpdatePermissionRequest;
import io.axiam.sdk.management.models.UpdateResourceRequest;
import io.axiam.sdk.management.models.UpdateRole;
import io.axiam.sdk.management.models.UpdateServiceAccount;
import io.axiam.sdk.management.models.UpdateUserRequest;
import io.axiam.sdk.management.models.UserResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.function.Supplier;
import java.util.concurrent.locks.ReentrantLock;
import java.util.Set;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.function.Function;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Reconciling a manifest against a live tenant — CONTRACT.md &sect;27.6.
 *
 * <p>The split here is deliberate. Everything that <em>decides</em> — matching
 * specs against the tenant's current state, ordering the work, resolving
 * manifest keys to server identifiers — is pure and lives in {@code compute},
 * so {@link #plan} and {@link #apply} cannot disagree about what would happen:
 * apply runs exactly the steps plan reported. Only reading the snapshot and
 * running a step touch the network.
 */
public final class ManifestApi {

    private static final Logger LOG = LoggerFactory.getLogger(ManifestApi.class);

    /** How many items a planning read asks for per page. */
    private static final PageRequest PLAN_PAGE = PageRequest.of(200);

    private final ManagementApi api;

    /**
     * Binds the handle to a management surface.
     *
     * @param api the surface whose namespaces this reconciler drives
     */
    ManifestApi(ManagementApi api) {
        this.api = api;
    }

    /**
     * Reports what reconciling {@code manifest} would do. Issues <em>no</em> writes.
     *
     * @param manifest the shape the tenant should have
     * @return the ordered set of actions that would reconcile it
     * @throws NetworkError if the manifest cannot be reconciled, or a planning
     *                      read fails
     */
    public ManagementPlan plan(ManagementManifest manifest) {
        // §9 rule 8: stops before the next request once the session has changed
        return OperationPin.run(() -> oneRunAtATime(() -> planPinned(manifest)));
    }

    private ManagementPlan planPinned(ManagementManifest manifest) {
        ManifestValidation.validate(manifest);
        Snapshot snapshot = readKeepingInterrupt(manifest);
        List<Step> steps = compute(manifest, snapshot, new Resolved());
        requirePasswords(steps);
        return new ManagementPlan(steps.stream().map(Step::action).toList());
    }

    /**
     * Reconciles {@code manifest}, stopping at the first failure.
     *
     * <p>Re-running after fixing the cause is the recovery path, and is safe:
     * applying twice converges (&sect;27.6 rule 6).
     *
     * <p>A change of only {@code inherit} unassigns and then assigns (&sect;27.6.1). An
     * interrupt does not stop that pair. {@code close()}, {@code logout()} or a new sign-in do:
     * what is left of it is refused locally. So wait for {@code apply} to return before you
     * close the client or change who is signed in.
     *
     * @param manifest the shape the tenant should have
     * @return every planned step paired with what became of it
     * @throws NetworkError if the manifest cannot be reconciled, or a planning
     *                      read fails
     */
    public ApplyReport apply(ManagementManifest manifest) {
        // §9 rule 8: stops before the next request once the session has changed
        return OperationPin.run(() -> oneRunAtATime(() -> applyPinned(manifest)));
    }

    private ApplyReport applyPinned(ManagementManifest manifest) {
        ManifestValidation.validate(manifest);
        Snapshot snapshot = readKeepingInterrupt(manifest);
        Resolved resolved = new Resolved();
        List<Step> steps = compute(manifest, snapshot, resolved);
        requirePasswords(steps);
        return execute(steps, resolved);
    }

    // ------------------------------------------------------------------
    // Read
    // ------------------------------------------------------------------

    /**
     * One plan or apply of a client at a time (&sect;27.6.1, two runs on one client). A second run
     * that read while the first was in a rebind would see the gap and plan a {@code Create}
     * without the binding's {@code tenant_scope}; a caller that only stopped waiting for a run
     * overlaps it just as well. The wait can be interrupted.
     */
    private <T> T oneRunAtATime(Supplier<T> run) {
        ReentrantLock gate = api.manifestGate();
        try {
            gate.lockInterruptibly();
        } catch (InterruptedException e) {
            throw keepInterrupt(e);
        }
        try {
            return run.get();
        } finally {
            gate.unlock();
        }
    }

    /** {@link #read}, with an {@code InterruptedException} made an ordinary failure. */
    private Snapshot readKeepingInterrupt(ManagementManifest manifest) {
        try {
            return read(manifest);
        } catch (Exception e) {
            throw keepInterrupt(e);
        }
    }

    /** The current tenant state a plan is computed against. */
    private static final class Snapshot {
        private List<Resource> resources = List.of();
        private final Map<UUID, List<Scope>> scopes = new HashMap<>();
        private List<Permission> permissions = List.of();
        private List<Role> roles = List.of();
        private List<Group> groups = List.of();
        private List<UserResponse> users = List.of();
        private List<ServiceAccountResponse> serviceAccounts = List.of();
        // by permission id: effect and scopes are fields that drift (§27.6.1 item 5)
        private final Map<UUID, Map<UUID, HeldGrant>> roleGrants = new HashMap<>();
        // Full assignment objects, not just subject ids: a role binding's UPDATE
        // decision (contract 1.51, §27.6.1 item 2) needs the server's resourceId
        // and inherits() too, and the restore-on-failed-rebind path needs the
        // server's tenantScope.
        private final Map<UUID, List<RoleUserAssignment>> roleUsers = new HashMap<>();
        private final Map<UUID, List<RoleGroupAssignment>> roleGroups = new HashMap<>();
        private final Map<UUID, List<RoleServiceAccountAssignment>> roleServiceAccounts = new HashMap<>();
        private final Map<UUID, List<UUID>> groupMembers = new HashMap<>();
        // §27.6.2: read only when the manifest has a `network` section; the policy always exists
        // (the default, version 0, until the tenant first writes one).
        private @Nullable NetworkPolicyResponse networkPolicy;
        private List<NetworkSegmentResponse> networkSegments = List.of();
        private final Map<UUID, NetworkReplyProfile> networkProfiles = new HashMap<>();
        // The spellings the list-profiles JSON carried, by segment id (§27.6.2 item 4, contract
        // 1.64): the decoded enumeration cannot hold an unrecognised one, the refusal quotes it.
        private final Map<UUID, String> rawTerminationActions = new HashMap<>();
        private final Map<UUID, String> rawServiceTypes = new HashMap<>();
    }

    /** Manifest keys resolved to server identifiers. */
    private static final class Resolved {
        private final Map<String, UUID> resources = new HashMap<>();
        private final Map<String, UUID> scopes = new HashMap<>();
        private final Map<String, UUID> permissions = new HashMap<>();
        private final Map<String, UUID> roles = new HashMap<>();
        private final Map<String, UUID> groups = new HashMap<>();
        private final Map<String, UUID> users = new HashMap<>();
        private final Map<String, UUID> serviceAccounts = new HashMap<>();
        // §27.6.2 item 4: a profile's segment_version is the version of the segment's most recent
        // write in THIS apply, not the one plan read, so the map is moved by every segment write.
        private final Map<String, UUID> networkSegments = new HashMap<>();
        private final Map<String, Long> networkSegmentVersions = new HashMap<>();
    }

    /** The effect and scope ids a role's grant of one permission carries on the server. */
    private record HeldGrant(PermissionEffect effect, Set<UUID> scopeIds) {
    }

    /** One grant write: what to send, and for a drifted grant what the server holds now. */
    private record GrantChange(String permissionKey, @Nullable PermissionEffect effect, List<String> scopeKeys,
                               @Nullable HeldGrant held) {
    }

    /**
     * A binding actually present on the server for one (role, subject) pair —
     * what an UPDATE step needs to restore if its rebind fails.
     *
     * @param resourceId the server's resource_id, or {@code null} for a plain binding
     * @param tenantScope the server's tenant_scope, carried across a rebind unchanged
     *                    (CONTRACT.md &sect;27.6.1 item 2: dropping it would silently
     *                    widen an organization-level account's reach)
     */
    private record ExistingBinding(@Nullable UUID resourceId, boolean inherits,
                                   @Nullable List<UUID> tenantScope) {
    }

    private Snapshot read(ManagementManifest manifest) {
        Snapshot snapshot = new Snapshot();
        snapshot.resources = api.resources().listAll(PLAN_PAGE);
        snapshot.permissions = api.permissions().listAll(PLAN_PAGE);
        snapshot.roles = api.roles().listAll(PLAN_PAGE);
        snapshot.groups = api.groups().listAll(PLAN_PAGE);
        snapshot.users = api.users().listAll(PLAN_PAGE);
        // Only when the manifest names one (§27.6.1 item 3): a manifest with no
        // service_accounts section makes no new request over what 1.50 already made.
        snapshot.serviceAccounts = manifest.serviceAccounts().isEmpty()
                ? List.of() : api.serviceAccounts().listAll(PLAN_PAGE);

        // Only the resources, roles and groups the manifest could match: a
        // tenant with a thousand resources should not cost a thousand scope
        // reads to plan five.
        List<String> wantedResources = manifest.resources().stream()
                .map(ManagementManifest.ResourceSpec::name).toList();
        for (Resource r : snapshot.resources) {
            if (wantedResources.contains(r.name())) {
                snapshot.scopes.put(r.id(), api.scopes().list(r.id()));
            }
        }
        List<String> wantedRoles = manifest.roles().stream()
                .map(ManagementManifest.RoleSpec::name).toList();
        boolean wantsServiceAccountRoles = !manifest.serviceAccounts().isEmpty();
        for (Role r : snapshot.roles) {
            if (!wantedRoles.contains(r.name())) {
                continue;
            }
            snapshot.roleGrants.put(r.id(), api.roles().listPermissions(r.id()).stream()
                    .collect(Collectors.toMap(g -> g.permission().id(),
                            g -> new HeldGrant(g.effect(), Set.copyOf(g.scopeIds())), (a, b) -> a)));
            snapshot.roleUsers.put(r.id(), api.roles().listUsers(r.id()));
            snapshot.roleGroups.put(r.id(), api.roles().listGroups(r.id()));
            if (wantsServiceAccountRoles) {
                snapshot.roleServiceAccounts.put(r.id(), api.roles().listServiceAccounts(r.id()));
            }
        }
        List<String> wantedGroups = manifest.groups().stream()
                .map(ManagementManifest.GroupSpec::name).toList();
        for (Group g : snapshot.groups) {
            if (wantedGroups.contains(g.name())) {
                snapshot.groupMembers.put(g.id(), api.groups().listMembersAll(g.id(), PLAN_PAGE)
                        .stream().map(UserResponse::id).toList());
            }
        }
        readNetwork(manifest.network(), snapshot);
        return snapshot;
    }

    /**
     * Reads the network state the manifest's {@code network} section is reconciled against
     * (CONTRACT.md &sect;27.6.2 item 3): {@code get_policy}, {@code list_segments} and
     * {@code list_profiles}, each walked to exhaustion, and only the ones the section needs
     * &mdash; a manifest without one makes no network request. {@code GET}s only.
     */
    private void readNetwork(ManagementManifest.NetworkSpec network, Snapshot snapshot) {
        if (!network.policies().isEmpty()) {
            snapshot.networkPolicy = api.network().getPolicy();
        }
        if (!network.segments().isEmpty()) {
            snapshot.networkSegments = api.network().listSegmentsAll(null, PLAN_PAGE);
        }
        if (!network.profiles().isEmpty()) {
            readProfiles(snapshot);
        }
    }

    /**
     * Walks {@code network.list_profiles} as {@code listProfilesAll} does, keeping each item's raw
     * {@code termination_action} and {@code service_type} beside the decoded profile (the
     * non-breaking internal addition contract 1.64 allows: C163-10).
     */
    private void readProfiles(Snapshot snapshot) {
        PageRequest request = PLAN_PAGE;
        while (true) {
            Map<String, @Nullable String> query = new LinkedHashMap<>();
            ManagementSupport.pageQuery(query, request);
            JsonNode node = api.transport().send("network.list_profiles", "GET",
                    "/api/v1/network/profiles", "/api/v1/network/profiles", query, null);
            Page<NetworkReplyProfile> page = ManagementSupport.convertPage(
                    node, NetworkReplyProfile.class, "network.list_profiles");
            JsonNode items = node == null ? null : node.get("items");
            for (int i = 0; i < page.items().size(); i++) {
                NetworkReplyProfile profile = page.items().get(i);
                snapshot.networkProfiles.put(profile.segmentId(), profile);
                JsonNode raw = items != null && items.isArray() ? items.get(i) : null;
                if (raw != null) {
                    putRaw(snapshot.rawTerminationActions, profile.segmentId(), raw.get("termination_action"));
                    putRaw(snapshot.rawServiceTypes, profile.segmentId(), raw.get("service_type"));
                }
            }
            int next = page.offset() + page.items().size();
            if (page.items().isEmpty() || next >= page.total()) {
                return;
            }
            request = request.atOffset(next);
        }
    }

    private static void putRaw(Map<UUID, String> into, UUID segmentId, @Nullable JsonNode value) {
        if (value != null && value.isTextual()) {
            into.put(segmentId, value.asText());
        }
    }

    /** Longest raw value a refusal quotes. */
    private static final int RAW_QUOTE_CAP = 64;

    /** The raw value quoted for a message: control characters replaced, length-capped. */
    private static String quote(String raw) {
        StringBuilder out = new StringBuilder("'");
        int i = 0;
        for (; i < raw.length() && i < RAW_QUOTE_CAP; i++) {
            char c = raw.charAt(i);
            out.append(Character.isISOControl(c) ? '?' : c);
        }
        if (i < raw.length()) {
            out.append("...");
        }
        return out.append('\'').toString();
    }

    // ------------------------------------------------------------------
    // Plan
    // ------------------------------------------------------------------

    /** One executable step, carrying manifest keys rather than identifiers. */
    private record Step(ManagementPlan.PlannedAction action, Kind kind, String key,
                        @Nullable Object spec, @Nullable String related) {
    }

    /** Which operation a step runs. */
    private enum Kind {
        NOOP, CREATE_RESOURCE, UPDATE_RESOURCE, CREATE_SCOPE, CREATE_PERMISSION,
        UPDATE_PERMISSION, CREATE_ROLE, UPDATE_ROLE, GRANT_PERMISSION, UPDATE_GRANT, CREATE_GROUP,
        UPDATE_GROUP, ASSIGN_ROLE_TO_GROUP, REBIND_ROLE_ON_GROUP, CREATE_USER, UPDATE_USER,
        ASSIGN_ROLE_TO_USER, REBIND_ROLE_ON_USER, ADD_GROUP_MEMBER, CREATE_SERVICE_ACCOUNT,
        UPDATE_SERVICE_ACCOUNT, ASSIGN_ROLE_TO_SERVICE_ACCOUNT, REBIND_ROLE_ON_SERVICE_ACCOUNT,
        REMOVE_ROLE_FROM_GROUP, REMOVE_ROLE_FROM_USER, REMOVE_ROLE_FROM_SERVICE_ACCOUNT,
        UPDATE_NETWORK_POLICY, CREATE_NETWORK_SEGMENT, UPDATE_NETWORK_SEGMENT,
        CREATE_NETWORK_PROFILE, UPDATE_NETWORK_PROFILE
    }

    /** The policy replacement: the cap to send and the version plan read (§27.6.2 item 4). */
    private record PolicyChange(int sessionTimeoutMaxSecs, long version) {
    }

    /** A segment write: the spec and, for an update, the segment as read. */
    private record SegmentChange(ManagementManifest.SegmentSpec spec,
                                 @Nullable NetworkSegmentResponse existing) {
    }

    /** A profile write: the spec and, for an update, the effective profile as read. */
    private record ProfileChange(ManagementManifest.ProfileSpec spec,
                                 @Nullable NetworkReplyProfile existing) {
    }

    /**
     * The desired state of one role binding, resolved against manifest keys, plus
     * enough of the server's existing assignment (when there is one) to restore it if
     * a rebind's re-assign fails (CONTRACT.md &sect;27.6.1 item 2, contract 1.51).
     *
     * @param roleKey the role's manifest key
     * @param resourceKey the resource's manifest key, or {@code null} for a plain binding
     * @param inherit the stated {@code inherit}, or {@code null} to mean "inheriting,
     *                say nothing"
     * @param existing the server's current assignment for this (role, subject) pair,
     *                 or {@code null} when there is none
     */
    /**
     * One step on one (subject, role, resource) assignment. {@code existing} is set for an
     * {@code Update} and a {@code Remove}; {@code tenantScope} is what a {@code Create} carries;
     * {@code label} names the role and resource for an error message; {@code holdsRole} says the
     * subject already had the role somewhere when a {@code Create} was planned.
     */
    private record BindingChange(String roleKey, @Nullable String resourceKey,
                                 @Nullable Boolean inherit, @Nullable ExistingBinding existing,
                                 @Nullable List<UUID> tenantScope, String label, boolean holdsRole) {
    }

    private static List<Step> compute(ManagementManifest m, Snapshot snap, Resolved res) {
        List<Step> out = new ArrayList<>();
        Map<String, ManagementManifest.ResourceSpec> specs = new HashMap<>();
        for (ManagementManifest.ResourceSpec r : m.resources()) {
            specs.put(r.key(), r);
        }

        for (String key : ManifestValidation.topologicalOrder(m)) {
            ManagementManifest.ResourceSpec spec = specs.get(key);
            boolean parentPending = spec.parent() != null && !res.resources.containsKey(spec.parent());
            UUID parentId = spec.parent() == null ? null : res.resources.get(spec.parent());
            // A child whose parent is itself pending cannot already exist, so
            // matching it against a root of the same name would be wrong.
            List<Resource> matches = parentPending ? List.of() : snap.resources.stream()
                    .filter(r -> r.name().equals(spec.name()) && Objects.equals(r.parentId(), parentId))
                    .toList();
            if (matches.size() > 1) {
                // §27.6 rule 2: the identity is the name within the parent; picking one of two
                // would change, or bind a role on, a resource the manifest may not mean
                throw new NetworkError("manifest resource '" + key + "' matches " + matches.size()
                        + " resources named '" + spec.name() + "' under the same parent: "
                        + matches.stream().map(r -> r.id().toString()).sorted().toList()
                        + "; rename or remove all but one");
            }
            Resource existing = matches.isEmpty() ? null : matches.get(0);
            String summary = "resource '" + spec.name() + "' (" + spec.resourceType() + ")";
            if (existing != null) {
                res.resources.put(key, existing.id());
                // §27.6.1 item 1 (contract 1.51): metadata is silent unless stated
                // (rule 3), and drift is JSON value equality of the whole object —
                // never a key-by-key merge, and never compared at all when the
                // manifest said nothing about it.
                boolean metadataDrifted = spec.metadata() != null
                        && !metadataEquals(spec.metadata(), existing.metadata());
                boolean drifted = !existing.resourceType().equals(spec.resourceType()) || metadataDrifted;
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.RESOURCE, key, summary,
                        drifted ? Kind.UPDATE_RESOURCE : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.RESOURCE, key,
                        summary, Kind.CREATE_RESOURCE, spec, null));
            }
        }

        for (ManagementManifest.ResourceSpec spec : m.resources()) {
            UUID resourceId = res.resources.get(spec.key());
            List<Scope> current = resourceId == null ? List.of()
                    : snap.scopes.getOrDefault(resourceId, List.of());
            for (ManagementManifest.ScopeSpec sc : spec.scopes()) {
                String summary = "scope '" + sc.name() + "' under resource '" + spec.name() + "'";
                Scope found = current.stream().filter(s -> s.name().equals(sc.name()))
                        .findFirst().orElse(null);
                if (found != null) {
                    res.scopes.put(sc.key(), found.id());
                    out.add(step(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Target.SCOPE,
                            sc.key(), summary, Kind.NOOP, sc, spec.key()));
                } else {
                    out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.SCOPE,
                            sc.key(), summary, Kind.CREATE_SCOPE, sc, spec.key()));
                }
            }
        }

        for (ManagementManifest.PermissionSpec spec : m.permissions()) {
            String summary = "permission '" + spec.action() + "'";
            Permission found = snap.permissions.stream()
                    .filter(p -> p.action().equals(spec.action())).findFirst().orElse(null);
            if (found != null) {
                res.permissions.put(spec.key(), found.id());
                boolean drifted = !found.description().equals(spec.description());
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.PERMISSION, spec.key(), summary,
                        drifted ? Kind.UPDATE_PERMISSION : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.PERMISSION,
                        spec.key(), summary, Kind.CREATE_PERMISSION, spec, null));
            }
        }

        for (ManagementManifest.RoleSpec spec : m.roles()) {
            String summary = "role '" + spec.name() + "'";
            Role found = snap.roles.stream().filter(r -> r.name().equals(spec.name()))
                    .findFirst().orElse(null);
            if (found != null) {
                res.roles.put(spec.key(), found.id());
                boolean drifted = !found.description().equals(spec.description())
                        || found.isGlobal() != spec.global();
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.ROLE, spec.key(), summary,
                        drifted ? Kind.UPDATE_ROLE : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.ROLE, spec.key(),
                        summary, Kind.CREATE_ROLE, spec, null));
            }
        }

        for (ManagementManifest.RoleSpec role : m.roles()) {
            UUID roleId = res.roles.get(role.key());
            Map<UUID, HeldGrant> granted = roleId == null ? Map.of()
                    : snap.roleGrants.getOrDefault(roleId, Map.of());
            for (ManagementManifest.GrantSpec grant : role.grants()) {
                String summary = "grant '" + grant.permission() + "' to role '" + role.name() + "'";
                UUID permissionId = res.permissions.get(grant.permission());
                HeldGrant held = permissionId == null ? null : granted.get(permissionId);
                PermissionEffect effect = grant.effect() == null ? null : PermissionEffect.fromWire(grant.effect());
                if (held == null) {
                    out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.ROLE_GRANT, role.key(), summary,
                            Kind.GRANT_PERMISSION,
                            new GrantChange(grant.permission(), effect, grant.scopes(), null), role.key()));
                    continue;
                }
                List<String> drift = new ArrayList<>();
                if (effect != null && effect != held.effect()) {
                    drift.add("effect " + held.effect().wire() + " -> " + effect.wire());
                }
                // an empty list is an omitted one: GrantSpec cannot tell them apart
                boolean scopesDrift = !grant.scopes().isEmpty() && !held.scopeIds().equals(
                        grant.scopes().stream().map(res.scopes::get).collect(Collectors.toSet()));
                if (scopesDrift) {
                    drift.add("scopes " + held.scopeIds() + " -> " + grant.scopes());
                }
                if (drift.isEmpty()) {
                    out.add(step(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Target.ROLE_GRANT,
                            role.key(), summary, Kind.NOOP, grant, role.key()));
                    continue;
                }
                // an omitted effect carries the held one; one this SDK cannot send is refused before any write
                if (effect == null && held.effect() == PermissionEffect.UNKNOWN) {
                    throw LocalRefusal.of("manifest.plan", role.key() + ".grants",
                            "the grant of '" + grant.permission() + "' holds an effect this SDK does not know; "
                                    + "state the effect (CONTRACT.md §27.6.1)");
                }
                out.add(step(ManagementPlan.Change.UPDATE, ManagementPlan.Target.ROLE_GRANT, role.key(),
                        summary + ": " + String.join(", ", drift), Kind.UPDATE_GRANT,
                        new GrantChange(grant.permission(), effect == null ? held.effect() : effect,
                                grant.scopes(), held), role.key()));
            }
        }

        for (ManagementManifest.GroupSpec spec : m.groups()) {
            String summary = "group '" + spec.name() + "'";
            Group found = snap.groups.stream().filter(g -> g.name().equals(spec.name()))
                    .findFirst().orElse(null);
            if (found != null) {
                res.groups.put(spec.key(), found.id());
                boolean drifted = !found.description().equals(spec.description());
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.GROUP, spec.key(), summary,
                        drifted ? Kind.UPDATE_GROUP : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.GROUP, spec.key(),
                        summary, Kind.CREATE_GROUP, spec, null));
            }
        }

        for (ManagementManifest.GroupSpec group : m.groups()) {
            UUID groupId = res.groups.get(group.key());
            addBindingSteps(out, ManagementPlan.Target.GROUP_ROLE, group.key(),
                    "on group '" + group.name() + "'", group.roles(), res,
                    roleId -> snap.roleGroups.getOrDefault(roleId, List.of()).stream()
                            .filter(a -> a.group().id().equals(groupId))
                            .map(a -> new ExistingBinding(a.resourceId(), a.inherits(), a.tenantScope()))
                            .toList(),
                    new BindingKinds(Kind.ASSIGN_ROLE_TO_GROUP, Kind.REBIND_ROLE_ON_GROUP,
                            Kind.REMOVE_ROLE_FROM_GROUP));
        }

        for (ManagementManifest.UserSpec spec : m.users()) {
            String summary = "user '" + spec.username() + "'";
            UserResponse found = snap.users.stream()
                    .filter(u -> u.username().equals(spec.username())).findFirst().orElse(null);
            if (found != null) {
                res.users.put(spec.key(), found.id());
                boolean drifted = !found.email().equals(spec.email());
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.USER, spec.key(), summary,
                        drifted ? Kind.UPDATE_USER : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.USER, spec.key(),
                        summary, Kind.CREATE_USER, spec, null));
            }
        }

        for (ManagementManifest.UserSpec user : m.users()) {
            UUID userId = res.users.get(user.key());
            addBindingSteps(out, ManagementPlan.Target.USER_ROLE, user.key(),
                    "on user '" + user.username() + "'", user.roles(), res,
                    roleId -> snap.roleUsers.getOrDefault(roleId, List.of()).stream()
                            .filter(a -> a.user().id().equals(userId))
                            .map(a -> new ExistingBinding(a.resourceId(), a.inherits(), a.tenantScope()))
                            .toList(),
                    new BindingKinds(Kind.ASSIGN_ROLE_TO_USER, Kind.REBIND_ROLE_ON_USER,
                            Kind.REMOVE_ROLE_FROM_USER));
        }

        for (ManagementManifest.UserSpec user : m.users()) {
            for (String groupKey : user.groups()) {
                String summary = "user '" + user.username() + "' in group '" + groupKey + "'";
                UUID groupId = res.groups.get(groupKey);
                UUID userId = res.users.get(user.key());
                boolean already = groupId != null && userId != null
                        && snap.groupMembers.getOrDefault(groupId, List.of()).contains(userId);
                out.add(step(already ? ManagementPlan.Change.NO_CHANGE : ManagementPlan.Change.CREATE,
                        ManagementPlan.Target.GROUP_MEMBER, user.key(), summary,
                        already ? Kind.NOOP : Kind.ADD_GROUP_MEMBER, groupKey, user.key()));
            }
        }

        // §27.6 rule 5: accounts and their bindings are ordered last. §27.6.1 item 3:
        // read only when the manifest names one (read() above already made that call).
        for (ManagementManifest.ServiceAccountSpec spec : m.serviceAccounts()) {
            List<ServiceAccountResponse> matches = snap.serviceAccounts.stream()
                    .filter(a -> a.name().equals(spec.name())).toList();
            if (matches.size() > 1) {
                // §27.6.1 item 3: the server's only unique index is client_id, so a
                // stated name matching more than one existing account is refused
                // before any write — picking one would reconcile an account the
                // manifest did not clearly identify.
                throw new NetworkError("manifest names service account '" + spec.key()
                        + "' (name '" + spec.name() + "'), which matches " + matches.size()
                        + " existing service accounts — plan cannot pick one");
            }
            String summary = "service account '" + spec.name() + "'";
            ServiceAccountResponse found = matches.isEmpty() ? null : matches.get(0);
            if (found != null) {
                res.serviceAccounts.put(spec.key(), found.id());
                boolean drifted = spec.description() != null
                        && !spec.description().equals(found.description());
                out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                        ManagementPlan.Target.SERVICE_ACCOUNT, spec.key(), summary,
                        drifted ? Kind.UPDATE_SERVICE_ACCOUNT : Kind.NOOP, spec, null));
            } else {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.SERVICE_ACCOUNT,
                        spec.key(), summary, Kind.CREATE_SERVICE_ACCOUNT, spec, null));
            }
        }

        for (ManagementManifest.ServiceAccountSpec sa : m.serviceAccounts()) {
            UUID accountId = res.serviceAccounts.get(sa.key());
            addBindingSteps(out, ManagementPlan.Target.SERVICE_ACCOUNT_ROLE, sa.key(),
                    "on service account '" + sa.name() + "'", sa.roles(), res,
                    roleId -> snap.roleServiceAccounts.getOrDefault(roleId, List.of()).stream()
                            .filter(a -> a.serviceAccount().id().equals(accountId))
                            .map(a -> new ExistingBinding(a.resourceId(), a.inherits(), a.tenantScope()))
                            .toList(),
                    new BindingKinds(Kind.ASSIGN_ROLE_TO_SERVICE_ACCOUNT,
                            Kind.REBIND_ROLE_ON_SERVICE_ACCOUNT, Kind.REMOVE_ROLE_FROM_SERVICE_ACCOUNT));
        }
        computeNetwork(m.network(), snap, res, out);
        return out;
    }

    /**
     * The {@code network} namespace (CONTRACT.md &sect;27.6.2): the policy, then the segments,
     * then the profiles, appended after everything &sect;27.6 rule 5 already orders so that a
     * manifest without a {@code network} section plans exactly as it did before 1.62.
     *
     * <p>Drift is judged on the read: every stated member is compared with the value as the
     * read returns it (a profile's, the effective one), {@code filter_ids} as a set, and no
     * hidden or stored value is compared. A stated {@code session_timeout_secs} above the
     * tenant's cap therefore differs from a read that was clamped to it and plans an
     * {@code Update}, whose {@code apply} the server refuses with {@code 403}.
     */
    private static void computeNetwork(ManagementManifest.NetworkSpec network, Snapshot snap,
                                       Resolved res, List<Step> out) {
        if (!network.policies().isEmpty()) {
            ManagementManifest.PolicySpec spec = network.policies().get(0);
            NetworkPolicyResponse read = snap.networkPolicy;
            String summary = "network policy (session_timeout_max_secs " + spec.sessionTimeoutMaxSecs() + ")";
            // The tenant's policy always exists, so it is never a Create (§27.6.2 item 3).
            boolean drifted = read == null || read.sessionTimeoutMaxSecs() != spec.sessionTimeoutMaxSecs();
            out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.NETWORK_POLICY, "network.policy", summary,
                    drifted ? Kind.UPDATE_NETWORK_POLICY : Kind.NOOP,
                    new PolicyChange(spec.sessionTimeoutMaxSecs(), read == null ? 0L : read.version()),
                    null));
        }

        Map<String, ManagementManifest.SegmentSpec> bySegmentKey = new HashMap<>();
        for (ManagementManifest.SegmentSpec spec : network.segments()) {
            bySegmentKey.put(spec.key(), spec);
            String summary = "network segment '" + ManifestValidation.naturalKey(spec) + "'";
            NetworkSegmentResponse found = snap.networkSegments.stream()
                    .filter(r -> r.siteKey().equals(spec.site()) && r.kind() == spec.kind()
                            && r.name().equals(spec.name()))
                    .findFirst().orElse(null);
            if (found == null) {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.NETWORK_SEGMENT,
                        spec.key(), summary, Kind.CREATE_NETWORK_SEGMENT,
                        new SegmentChange(spec, null), null));
                continue;
            }
            res.networkSegments.put(spec.key(), found.id());
            res.networkSegmentVersions.put(spec.key(), found.version());
            boolean drifted = spec.vlanId() != found.vlanId()
                    || (spec.rank() != null && !spec.rank().equals(found.rank()))
                    || (spec.enabled() != null && !spec.enabled().equals(found.enabled()))
                    || (spec.filterIds() != null
                        && !new HashSet<>(spec.filterIds()).equals(new HashSet<>(found.filterIds())));
            out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.NETWORK_SEGMENT, spec.key(), summary,
                    drifted ? Kind.UPDATE_NETWORK_SEGMENT : Kind.NOOP,
                    new SegmentChange(spec, found), null));
        }

        // A profile follows its segment: the profiles' order is the segments' (rule 8).
        for (ManagementManifest.SegmentSpec segment : network.segments()) {
            ManagementManifest.ProfileSpec spec = network.profiles().stream()
                    .filter(p -> p.segment().equals(segment.key())).findFirst().orElse(null);
            if (spec == null) {
                continue;
            }
            String summary = "network reply profile of segment '"
                    + ManifestValidation.naturalKey(segment) + "'";
            UUID segmentId = res.networkSegments.get(segment.key());
            NetworkReplyProfile found = segmentId == null ? null : snap.networkProfiles.get(segmentId);
            if (found == null) {
                out.add(step(ManagementPlan.Change.CREATE, ManagementPlan.Target.NETWORK_PROFILE,
                        segment.key(), summary, Kind.CREATE_NETWORK_PROFILE,
                        new ProfileChange(spec, null), segment.key()));
                continue;
            }
            boolean drifted = spec.sessionTimeoutSecs() != found.sessionTimeoutSecs()
                    || (spec.terminationAction() != null
                        && spec.terminationAction() != found.terminationAction())
                    || (spec.idleTimeoutSecs() != null
                        && !Objects.equals(spec.idleTimeoutSecs().get(), found.idleTimeoutSecs()))
                    || (spec.filterId() != null
                        && !Objects.equals(spec.filterId().get(), found.filterId()))
                    || (spec.serviceType() != null
                        && spec.serviceType().get() != found.serviceType());
            if (drifted) {
                // §27.6.2 item 4 (contract 1.62, refusal at plan by 1.63): an update carries every unstated member from the
                // read, and a value decoded as unknown is never re-sent (§27.13). So the refusal
                // is here, at plan, before any write, and not half-way through apply.
                refuseUnknownCarried("termination_action", spec.terminationAction() == null
                        && found.terminationAction() == RadiusTerminationAction.UNKNOWN, segment.key(),
                        snap.rawTerminationActions.get(segmentId));
                refuseUnknownCarried("service_type", spec.serviceType() == null
                        && found.serviceType() == RadiusServiceType.UNKNOWN, segment.key(),
                        snap.rawServiceTypes.get(segmentId));
            }
            out.add(step(drifted ? ManagementPlan.Change.UPDATE : ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.NETWORK_PROFILE, segment.key(), summary,
                    drifted ? Kind.UPDATE_NETWORK_PROFILE : Kind.NOOP,
                    new ProfileChange(spec, found), segment.key()));
        }
    }

    /**
     * Refuses a profile update that would carry a member this SDK decoded as unknown.
     *
     * <p>A Java enum constant cannot hold the spelling it was decoded from, so the raw value the
     * read captured is quoted (length-capped) when there is one, and otherwise the message says
     * the value is one this SDK does not know (§27.6.2 item 4, contract 1.64).
     */
    private static void refuseUnknownCarried(String member, boolean carriesUnknown, String segmentKey,
                                             @Nullable String raw) {
        if (carriesUnknown) {
            throw LocalRefusal.of("manifest.plan", "network.profiles[" + segmentKey + "]." + member,
                    "the stored value " + (raw == null ? "is one this SDK does not know" : quote(raw)
                            + " is one this SDK does not know")
                            + " and the manifest does not state it; it is not re-sent "
                            + "(CONTRACT.md §27.6.2 item 4, §27.13). State "
                            + member + " to update this profile");
        }
    }

    /** The three step kinds of one subject kind. */
    private record BindingKinds(Kind create, Kind update, Kind remove) {
    }

    /**
     * Plans one subject's role bindings (CONTRACT.md &sect;27.6.1, contract 1.75). The key is
     * (subject, role, resource): for each role the subject's {@code roles[]} names, the scopes
     * listed are the complete list, compared with <em>all</em> the direct assignments of that role.
     * Within one role the creates come first, then the updates, then the removes, so a moved role
     * is assigned at its new place before it is unassigned from the old one.
     *
     * @param out      the step list to append to
     * @param target   which kind of binding this is
     * @param subject  the subject's manifest key
     * @param onWhat   "on group 'g'" / "on user 'u'" / "on service account 's'"
     * @param bindings the subject's stated bindings
     * @param res      manifest keys resolved so far
     * @param heldOf   the subject's current assignments of a role id
     * @param kinds    the step kinds for this subject kind
     */
    private static void addBindingSteps(List<Step> out, ManagementPlan.Target target, String subject,
            String onWhat, List<ManagementManifest.RoleBinding> bindings, Resolved res,
            Function<UUID, List<ExistingBinding>> heldOf, BindingKinds kinds) {
        Map<String, List<ManagementManifest.RoleBinding>> byRole = new LinkedHashMap<>();
        for (ManagementManifest.RoleBinding binding : bindings) {
            byRole.computeIfAbsent(binding.role(), key -> new ArrayList<>()).add(binding);
        }
        byRole.forEach((roleKey, stated) -> {
            UUID roleId = res.roles.get(roleKey);
            List<ExistingBinding> held = roleId == null ? List.of() : heldOf.apply(roleId);
            List<ExistingBinding> unlisted = new ArrayList<>(held);
            List<Step> creates = new ArrayList<>();
            List<Step> updates = new ArrayList<>();
            for (ManagementManifest.RoleBinding binding : stated) {
                UUID resourceId = binding.resource() == null ? null : res.resources.get(binding.resource());
                // A resource not created yet has no id, and matches no assignment at all.
                ExistingBinding existing = binding.resource() != null && resourceId == null ? null
                        : held.stream().filter(a -> Objects.equals(a.resourceId(), resourceId))
                                .findFirst().orElse(null);
                // CONTRACT 1.52 N6.2: only a stated `false` ever reaches the wire.
                Boolean wireInherit = Boolean.FALSE.equals(binding.inherit()) ? Boolean.FALSE : null;
                String label = "role '" + roleKey + "' "
                        + (binding.resource() == null ? "tenant-wide" : "on resource '" + binding.resource() + "'");
                String summary = "role '" + roleKey + "' " + onWhat
                        + (binding.resource() == null ? "" : " at resource '" + binding.resource() + "'");
                if (existing == null) {
                    List<UUID> carried = commonTenantScope(held, subject, onWhat, roleKey);
                    if (carried != null) {
                        summary += " (tenant_scope " + carried + ")";
                    }
                    creates.add(step(ManagementPlan.Change.CREATE, target, subject, summary, kinds.create(),
                            new BindingChange(roleKey, binding.resource(), wireInherit, null, carried,
                                    label, !held.isEmpty()), subject));
                    continue;
                }
                unlisted.remove(existing);
                boolean same = existing.inherits() == (binding.inherit() == null || binding.inherit());
                if (!same) {
                    requireCarriable(existing, subject, onWhat, roleKey);
                }
                updates.add(step(same ? ManagementPlan.Change.NO_CHANGE : ManagementPlan.Change.UPDATE,
                        target, subject, summary, same ? Kind.NOOP : kinds.update(),
                        new BindingChange(roleKey, binding.resource(), wireInherit, existing,
                                existing.tenantScope(), label, true), subject));
            }
            out.addAll(creates);
            out.addAll(updates);
            // Tenant-wide first, then ascending resource id, so plans are stable (§27.6 rule 8).
            unlisted.sort(Comparator.comparing((ExistingBinding a) -> a.resourceId() == null
                    ? "" : a.resourceId().toString()));
            for (ExistingBinding extra : unlisted) {
                String at = extra.resourceId() == null ? "tenant-wide" : "on resource '"
                        + res.resources.entrySet().stream()
                                .filter(e -> e.getValue().equals(extra.resourceId()))
                                .map(Map.Entry::getKey).findFirst()
                                .orElseGet(() -> extra.resourceId().toString()) + "'";
                out.add(step(ManagementPlan.Change.REMOVE, target, subject,
                        "remove role '" + roleKey + "' " + onWhat + " " + at, kinds.remove(),
                        new BindingChange(roleKey, null, null, extra, null, "role '" + roleKey + "' " + at,
                                true), subject));
            }
        });
    }

    /**
     * The {@code tenant_scope} a new assignment of a role carries: the one every assignment the
     * subject already holds of it has, or {@code null} when it holds none. When they differ there
     * is no right value, and the plan is refused before any write.
     */
    private static @Nullable List<UUID> commonTenantScope(
            List<ExistingBinding> held, String subject, String onWhat, String roleKey) {
        held.forEach(a -> requireCarriable(a, subject, onWhat, roleKey));
        if (held.stream().map(a -> a.tenantScope() == null ? null : new HashSet<>(a.tenantScope()))
                .distinct().count() > 1) {
            throw LocalRefusal.of("manifest.plan", subject + ".roles",
                    "the assignments of role '" + roleKey + "' " + onWhat + " have different tenant_scope "
                            + "values, so none can be carried to a new one; make that assignment with "
                            + "roles.assignTo*, stating tenant_scope (CONTRACT.md §27.6.1)");
        }
        return held.isEmpty() ? null : held.get(0).tenantScope();
    }

    /**
     * An assignment the server holds with an empty {@code tenant_scope} cannot be carried to a new
     * one: left out it would reach every tenant, and an empty list is refused (§5.2.3 rule 1).
     */
    private static void requireCarriable(ExistingBinding held, String subject, String onWhat, String roleKey) {
        List<UUID> scope = held.tenantScope();
        if (scope != null && scope.isEmpty()) {
            throw LocalRefusal.of("manifest.plan", subject + ".roles",
                    "an assignment of role '" + roleKey + "' " + onWhat + " has an empty tenant_scope, "
                            + "which cannot be carried to a new one; remove or replace that assignment first "
                            + "(CONTRACT.md §5.2.3 rule 1)");
        }
    }

    /** JSON value equality of a stated metadata object against the server's own (never {@code null}). */
    private static boolean metadataEquals(JsonNode stated, @Nullable JsonNode serverSide) {
        JsonNode server = serverSide == null || serverSide.isNull() ? EMPTY_OBJECT : serverSide;
        return stated.equals(server);
    }

    private static final ObjectNode EMPTY_OBJECT = com.fasterxml.jackson.databind.node.JsonNodeFactory
            .instance.objectNode();

    private static Step step(ManagementPlan.Change change, ManagementPlan.Target target,
                             String key, String summary, Kind kind, @Nullable Object spec,
                             @Nullable String related) {
        return new Step(new ManagementPlan.PlannedAction(change, target, key, summary),
                kind, key, spec, related);
    }

    /**
     * Refuses, before any request, when a user must be created with no password.
     *
     * <p>&sect;27.6 rule 1: discovering this halfway through an apply leaves the
     * tenant part-reconciled, and the fix — supply the password — is one a
     * caller could have been told about before anything was written.
     */
    private static void requirePasswords(List<Step> steps) {
        List<String> missing = new ArrayList<>();
        for (Step s : steps) {
            if (s.kind() == Kind.CREATE_USER
                    && ((ManagementManifest.UserSpec) s.spec()).initialPassword() == null) {
                missing.add(s.key());
            }
        }
        if (!missing.isEmpty()) {
            throw new NetworkError("manifest would create " + missing.size()
                    + " user(s) with no initialPassword: " + missing + ". A user cannot be "
                    + "created without one, and this is refused before any request rather than "
                    + "part-way through an apply (§27.6 rule 1).");
        }
    }

    // ------------------------------------------------------------------
    // Apply
    // ------------------------------------------------------------------

    private ApplyReport execute(List<Step> steps, Resolved res) {
        List<ApplyReport.AppliedStep> applied = new ArrayList<>();
        boolean stopped = false;
        for (Step s : steps) {
            if (stopped) {
                applied.add(new ApplyReport.AppliedStep(s.action(),
                        new ApplyReport.StepOutcome(ApplyReport.Status.NOT_ATTEMPTED, null)));
                continue;
            }
            if (s.kind() == Kind.NOOP) {
                applied.add(new ApplyReport.AppliedStep(s.action(),
                        new ApplyReport.StepOutcome(ApplyReport.Status.UNCHANGED, null)));
                continue;
            }
            RunOutcome outcome;
            try {
                outcome = run(s, res);
            } catch (BindingRebindFailedException e) {
                // CONTRACT.md §27.6.1 item 2: unassign-then-assign is not atomic. The
                // restore (re-assigning the PREVIOUS binding) has already been
                // attempted inside run(); e.restored() says whether it held.
                applied.add(new ApplyReport.AppliedStep(s.action(),
                        new ApplyReport.StepOutcome(ApplyReport.Status.FAILED, e.getMessage(),
                                null, e.restored(), null, e.restoreError())));
                stopped = true;
                continue;
            } catch (GrantUpdateFailedException e) {
                applied.add(new ApplyReport.AppliedStep(s.action(), new ApplyReport.StepOutcome(
                        ApplyReport.Status.FAILED,
                        e.getMessage() + " -- the role holds neither the old nor the new grant",
                        null, false, e.getCause() instanceof ConflictError conflict ? conflict.reasonCode() : null)));
                stopped = true;
                continue;
            } catch (Exception thrown) {
                RuntimeException e = keepInterrupt(thrown);
                // §27.6.2 item 5: a 409 is that action's failure, and its reason_code is surfaced
                // verbatim for the caller to branch on, never parsed out of the message.
                String reasonCode = e instanceof ConflictError conflict ? conflict.reasonCode() : null;
                applied.add(new ApplyReport.AppliedStep(s.action(),
                        new ApplyReport.StepOutcome(ApplyReport.Status.FAILED, failureMessage(s, e),
                                null, null, reasonCode)));
                stopped = true;
                continue;
            }
            // §27.5 rule 5: the created service account's one-time secret is carried
            // on THIS step's outcome, even if a later step of the same apply fails —
            // execute() only marks LATER steps NOT_ATTEMPTED, never this one.
            ApplyReport.Status status = s.kind().name().startsWith("UPDATE")
                    || s.kind().name().startsWith("REBIND") || s.kind().name().startsWith("REMOVE")
                    ? ApplyReport.Status.UPDATED : ApplyReport.Status.CREATED;
            applied.add(new ApplyReport.AppliedStep(s.action(),
                    new ApplyReport.StepOutcome(status, null, outcome.createdServiceAccount(), null)));
        }
        return new ApplyReport(applied);
    }

    /** What a failed step reports: the server's refusal, and what it leaves behind for a binding. */
    private static @Nullable String failureMessage(Step s, RuntimeException e) {
        if (s.spec() instanceof BindingChange change) {
            if (s.action().change() == ManagementPlan.Change.REMOVE) {
                return e.getMessage() + " -- the assignment of " + change.label() + " remains";
            }
            if (s.action().change() == ManagementPlan.Change.CREATE && change.holdsRole()
                    && e instanceof ConflictError) {
                return e.getMessage() + " -- giving a subject one role on several scopes needs AXIAM "
                        + "1.8.0 or later";
            }
        }
        for (Throwable note : e.getSuppressed()) {
            if (note instanceof NothingHeld) {
                return e.getMessage() + " -- the previous assignment was already gone; the subject "
                        + "holds no such binding";
            }
        }
        return e.getMessage();
    }

    /** Notes on an assign failure that the unassign before it found nothing to remove. */
    private static final class NothingHeld extends RuntimeException {
        NothingHeld() {
            super("nothing held", null, false, false);
        }
    }

    /** What {@link #run} produced, beyond "it did not throw". */
    private record RunOutcome(@Nullable ServiceAccountCreatedResponse createdServiceAccount) {
        static final RunOutcome NONE = new RunOutcome(null);
    }

    /**
     * Marks a rebind (unassign-then-assign) whose assign half failed, carrying whether
     * the best-effort restore of the previous binding held.
     */
    private static final class BindingRebindFailedException extends RuntimeException {
        /** What refused the restore, or {@code null} when it held. */
        private final @Nullable RuntimeException restoreError;

        BindingRebindFailedException(String message, @Nullable RuntimeException restoreError) {
            super(message);
            this.restoreError = restoreError;
        }

        boolean restored() {
            return restoreError == null;
        }

        @Nullable RuntimeException restoreError() {
            return restoreError;
        }
    }

    private RunOutcome run(Step s, Resolved res) {
        switch (s.kind()) {
            case CREATE_RESOURCE -> {
                ManagementManifest.ResourceSpec spec = (ManagementManifest.ResourceSpec) s.spec();
                UUID parent = spec.parent() == null ? null : res.resources.get(spec.parent());
                Resource created = api.resources().create(new CreateResourceRequest(
                        spec.metadata(), spec.name(), parent, spec.resourceType()));
                res.resources.put(s.key(), created.id());
            }
            case UPDATE_RESOURCE -> {
                ManagementManifest.ResourceSpec spec = (ManagementManifest.ResourceSpec) s.spec();
                UpdateResourceRequest.Builder update =
                        UpdateResourceRequest.builder().resourceType(spec.resourceType());
                if (spec.metadata() != null) {
                    // §27.6.1 item 1: stated, so carried — whether or not metadata
                    // itself was the field that drifted, exactly as resourceType
                    // above is carried whenever THIS step fires at all.
                    update.metadata(spec.metadata());
                }
                api.resources().update(res.resources.get(s.key()), update.build());
            }
            case CREATE_SCOPE -> {
                ManagementManifest.ScopeSpec spec = (ManagementManifest.ScopeSpec) s.spec();
                Scope created = api.scopes().create(res.resources.get(s.related()),
                        new CreateScopeRequest(spec.description(), spec.name()));
                res.scopes.put(s.key(), created.id());
            }
            case CREATE_PERMISSION -> {
                ManagementManifest.PermissionSpec spec = (ManagementManifest.PermissionSpec) s.spec();
                Permission created = api.permissions().create(
                        new CreatePermissionRequest(spec.action(), spec.description()));
                res.permissions.put(s.key(), created.id());
            }
            case UPDATE_PERMISSION -> {
                ManagementManifest.PermissionSpec spec = (ManagementManifest.PermissionSpec) s.spec();
                api.permissions().update(res.permissions.get(s.key()),
                        UpdatePermissionRequest.builder().description(spec.description()).build());
            }
            case CREATE_ROLE -> {
                ManagementManifest.RoleSpec spec = (ManagementManifest.RoleSpec) s.spec();
                Role created = api.roles().create(new CreateRoleRequest(
                        spec.description(), spec.global(), spec.name()));
                res.roles.put(s.key(), created.id());
            }
            case UPDATE_ROLE -> {
                ManagementManifest.RoleSpec spec = (ManagementManifest.RoleSpec) s.spec();
                api.roles().update(res.roles.get(s.key()), UpdateRole.builder()
                        .description(spec.description()).isGlobal(spec.global()).build());
            }
            case GRANT_PERMISSION -> {
                GrantChange change = (GrantChange) s.spec();
                api.roles().grantPermission(res.roles.get(s.related()), grantRequest(change, res));
            }
            case UPDATE_GRANT -> {
                GrantChange change = (GrantChange) s.spec();
                regrant(res.roles.get(s.related()), grantRequest(change, res), change.held(),
                        api.restoreLimitMillis());
            }
            case CREATE_GROUP -> {
                ManagementManifest.GroupSpec spec = (ManagementManifest.GroupSpec) s.spec();
                Group created = api.groups().create(
                        new CreateGroupRequest(spec.description(), null, spec.name()));
                res.groups.put(s.key(), created.id());
            }
            case UPDATE_GROUP -> {
                ManagementManifest.GroupSpec spec = (ManagementManifest.GroupSpec) s.spec();
                api.groups().update(res.groups.get(s.key()),
                        UpdateGroup.builder().description(spec.description()).build());
            }
            // CONTRACT.md §27.6.1: a manifest cannot state tenant_scope. A new assignment of a
            // role the subject holds carries the common one (commonTenantScope), any other
            // sends none; a REBIND (an inherit change) carries its own.
            case ASSIGN_ROLE_TO_GROUP -> {
                BindingChange c = (BindingChange) s.spec();
                api.roles().assignToGroup(res.roles.get(c.roleKey()),
                        new AssignRoleToGroupRequest(res.groups.get(s.related()), c.inherit(),
                                c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                c.tenantScope()));
            }
            case REBIND_ROLE_ON_GROUP -> {
                BindingChange c = (BindingChange) s.spec();
                UUID roleId = res.roles.get(c.roleKey());
                UUID groupId = res.groups.get(s.related());
                rebind(bindingName(roleId, "group", groupId, c, res),
                        () -> api.roles().unassignFromGroup(roleId, groupId,
                                strOrNull(c.existing().resourceId())),
                        () -> api.roles().assignToGroup(roleId, new AssignRoleToGroupRequest(
                                groupId, c.inherit(),
                                c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                c.existing().tenantScope())),
                        () -> api.roles().assignToGroup(roleId, new AssignRoleToGroupRequest(
                                groupId, c.existing().inherits() ? null : false,
                                c.existing().resourceId(), c.existing().tenantScope())),
                        api.restoreLimitMillis());
            }
            case CREATE_USER -> {
                ManagementManifest.UserSpec spec = (ManagementManifest.UserSpec) s.spec();
                UserResponse created = api.users().create(new CreateUserRequest(
                        spec.email(), null, null, spec.initialPassword(), spec.username()));
                res.users.put(s.key(), created.id());
            }
            case UPDATE_USER -> {
                ManagementManifest.UserSpec spec = (ManagementManifest.UserSpec) s.spec();
                api.users().update(res.users.get(s.key()),
                        UpdateUserRequest.builder().email(spec.email()).build());
            }
            // §5.2.3 — see ASSIGN_ROLE_TO_GROUP above.
            case ASSIGN_ROLE_TO_USER -> {
                BindingChange c = (BindingChange) s.spec();
                api.roles().assignToUser(res.roles.get(c.roleKey()),
                        new AssignRoleToUserRequest(c.inherit(),
                                c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                c.tenantScope(), res.users.get(s.related())));
            }
            case REBIND_ROLE_ON_USER -> {
                BindingChange c = (BindingChange) s.spec();
                UUID roleId = res.roles.get(c.roleKey());
                UUID userId = res.users.get(s.related());
                rebind(bindingName(roleId, "user", userId, c, res),
                        () -> api.roles().unassignFromUser(roleId, userId,
                                strOrNull(c.existing().resourceId())),
                        () -> api.roles().assignToUser(roleId, new AssignRoleToUserRequest(
                                c.inherit(),
                                c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                c.existing().tenantScope(), userId)),
                        () -> api.roles().assignToUser(roleId, new AssignRoleToUserRequest(
                                c.existing().inherits() ? null : false,
                                c.existing().resourceId(), c.existing().tenantScope(), userId)),
                        api.restoreLimitMillis());
            }
            case ADD_GROUP_MEMBER -> api.groups().addMember(
                    res.groups.get((String) s.spec()),
                    new AddMemberRequest(res.users.get(s.related())));
            case CREATE_SERVICE_ACCOUNT -> {
                ManagementManifest.ServiceAccountSpec spec = (ManagementManifest.ServiceAccountSpec) s.spec();
                ServiceAccountCreatedResponse created = api.serviceAccounts().create(
                        new CreateServiceAccountRequest(spec.description(), spec.name()));
                res.serviceAccounts.put(s.key(), created.id());
                return new RunOutcome(created);
            }
            case UPDATE_SERVICE_ACCOUNT -> {
                ManagementManifest.ServiceAccountSpec spec = (ManagementManifest.ServiceAccountSpec) s.spec();
                // §27.6.1 item 3: description is the only field Update reconciles;
                // status is not a manifest field in 1.51 (never sent from here).
                api.serviceAccounts().update(res.serviceAccounts.get(s.key()),
                        UpdateServiceAccount.builder().description(spec.description()).build());
            }
            case ASSIGN_ROLE_TO_SERVICE_ACCOUNT -> {
                BindingChange c = (BindingChange) s.spec();
                api.roles().assignToServiceAccount(res.roles.get(c.roleKey()),
                        new AssignRoleToServiceAccountRequest(c.inherit(),
                                c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                res.serviceAccounts.get(s.related()), c.tenantScope()));
            }
            case REBIND_ROLE_ON_SERVICE_ACCOUNT -> {
                BindingChange c = (BindingChange) s.spec();
                UUID roleId = res.roles.get(c.roleKey());
                UUID saId = res.serviceAccounts.get(s.related());
                rebind(bindingName(roleId, "service account", saId, c, res),
                        () -> api.roles().unassignFromServiceAccount(roleId, saId,
                                strOrNull(c.existing().resourceId())),
                        () -> api.roles().assignToServiceAccount(roleId,
                                new AssignRoleToServiceAccountRequest(c.inherit(),
                                        c.resourceKey() == null ? null : res.resources.get(c.resourceKey()),
                                        saId, c.existing().tenantScope())),
                        () -> api.roles().assignToServiceAccount(roleId,
                                new AssignRoleToServiceAccountRequest(
                                        c.existing().inherits() ? null : false,
                                        c.existing().resourceId(), saId, c.existing().tenantScope())),
                        api.restoreLimitMillis());
            }
            case REMOVE_ROLE_FROM_GROUP -> {
                BindingChange c = (BindingChange) s.spec();
                unassigned(() -> api.roles().unassignFromGroup(res.roles.get(c.roleKey()), res.groups.get(s.related()),
                        strOrNull(c.existing().resourceId())));
            }
            case REMOVE_ROLE_FROM_USER -> {
                BindingChange c = (BindingChange) s.spec();
                unassigned(() -> api.roles().unassignFromUser(res.roles.get(c.roleKey()), res.users.get(s.related()),
                        strOrNull(c.existing().resourceId())));
            }
            case REMOVE_ROLE_FROM_SERVICE_ACCOUNT -> {
                BindingChange c = (BindingChange) s.spec();
                unassigned(() -> api.roles().unassignFromServiceAccount(res.roles.get(c.roleKey()),
                        res.serviceAccounts.get(s.related()), strOrNull(c.existing().resourceId())));
            }
            case UPDATE_NETWORK_POLICY -> {
                PolicyChange c = (PolicyChange) s.spec();
                api.network().replacePolicy(
                        new ReplaceNetworkPolicyRequest(c.sessionTimeoutMaxSecs(), c.version()));
            }
            case CREATE_NETWORK_SEGMENT -> {
                ManagementManifest.SegmentSpec spec = ((SegmentChange) s.spec()).spec();
                NetworkSegmentResponse created = api.network().createSegment(
                        new CreateNetworkSegmentRequest(spec.enabled(), spec.filterIds(), spec.kind(),
                                spec.name(), spec.rank(), spec.site(), spec.vlanId()));
                res.networkSegments.put(s.key(), created.id());
                res.networkSegmentVersions.put(s.key(), created.version());
            }
            case UPDATE_NETWORK_SEGMENT -> {
                SegmentChange c = (SegmentChange) s.spec();
                ManagementManifest.SegmentSpec spec = c.spec();
                NetworkSegmentResponse read = c.existing();
                // §27.6.2 item 4: every stated member replaces the read's, every unstated one is
                // carried from the read, and the body has no kind, site_key or name. The
                // filter_ids go in the order the manifest states (the read's when it states none).
                NetworkSegmentResponse written = api.network().replaceSegment(read.id(),
                        new ReplaceNetworkSegmentRequest(
                                spec.enabled() != null ? spec.enabled() : read.enabled(),
                                spec.filterIds() != null ? spec.filterIds() : read.filterIds(),
                                spec.rank() != null ? spec.rank() : read.rank(),
                                read.version(), spec.vlanId()));
                res.networkSegmentVersions.put(s.key(), written.version());
            }
            case CREATE_NETWORK_PROFILE -> {
                ManagementManifest.ProfileSpec spec = ((ProfileChange) s.spec()).spec();
                api.network().createProfile(new CreateNetworkReplyProfileRequest(
                        new NetworkReplyProfileInput(null,
                                stated(spec.filterId()), stated(spec.idleTimeoutSecs()),
                                stated(spec.serviceType()), spec.sessionTimeoutSecs(),
                                spec.terminationAction()),
                        res.networkSegments.get(s.related()),
                        res.networkSegmentVersions.get(s.related())));
            }
            case UPDATE_NETWORK_PROFILE -> {
                ProfileChange c = (ProfileChange) s.spec();
                ManagementManifest.ProfileSpec spec = c.spec();
                NetworkReplyProfile read = c.existing();
                // An unknown value carried from the read was refused at plan (computeNetwork).
                RadiusTerminationAction termination = spec.terminationAction() != null
                        ? spec.terminationAction() : read.terminationAction();
                RadiusServiceType serviceType = spec.serviceType() != null
                        ? spec.serviceType().get() : read.serviceType();
                api.network().replaceProfile(read.segmentId(), new ReplaceNetworkReplyProfileRequest(
                        new NetworkReplyProfileInput(read.dictionary(),
                                spec.filterId() != null ? spec.filterId().get() : read.filterId(),
                                spec.idleTimeoutSecs() != null
                                        ? spec.idleTimeoutSecs().get() : read.idleTimeoutSecs(),
                                serviceType, spec.sessionTimeoutSecs(), termination),
                        res.networkSegmentVersions.get(s.related()), read.version()));
            }
            case NOOP -> {
                // Never reached: execute() short-circuits a no-op before here.
            }
            default -> throw new NetworkError("unknown manifest step " + s.kind());
        }
        return RunOutcome.NONE;
    }

    /** The body of a grant write; omitted scopes carry the held ones (§27.6.1 item 5). */
    private static GrantPermissionRequest grantRequest(GrantChange change, Resolved res) {
        List<UUID> scopeIds = change.scopeKeys().isEmpty() && change.held() != null
                ? List.copyOf(change.held().scopeIds())
                : change.scopeKeys().stream().map(res.scopes::get).toList();
        return new GrantPermissionRequest(change.effect(), res.permissions.get(change.permissionKey()),
                scopeIds.isEmpty() ? null : scopeIds);
    }

    /**
     * Updates a drifted grant as revoke-then-grant (CONTRACT.md &sect;27.6.1 item 5). A revoke
     * answered {@code 404} counts as done; a refused one leaves the old grant. Neither request is
     * aborted by an interrupt once the revoke has been sent. An interrupted caller whose revoke
     * ended with an unknown outcome gets the previous grant again.
     *
     * @throws GrantUpdateFailedException when the grant fails: the role holds neither
     */
    private void regrant(UUID roleId, GrantPermissionRequest wanted, HeldGrant held, long limitMillis) {
        if (Thread.currentThread().isInterrupted()) {
            throw new NetworkError("the request was not sent: the thread is interrupted");
        }
        UUID permissionId = wanted.permissionId();
        RuntimeException refused = runUninterrupted(
                () -> unassigned(() -> api.roles().revokePermission(roleId, permissionId)), limitMillis);
        if (refused != null) {
            if (Thread.currentThread().isInterrupted() && outcomeUnknown(refused)) {
                List<UUID> scopeIds = held.scopeIds().isEmpty() ? null : List.copyOf(held.scopeIds());
                logIfNotGranted(roleId, permissionId, runUninterrupted(() -> api.roles().grantPermission(roleId,
                        new GrantPermissionRequest(held.effect(), permissionId, scopeIds)), limitMillis));
            }
            throw refused;
        }
        RuntimeException failed = runUninterrupted(
                () -> api.roles().grantPermission(roleId, wanted), limitMillis);
        if (failed != null) {
            logIfNotGranted(roleId, permissionId, failed);
            throw new GrantUpdateFailedException(failed);
        }
    }

    private static void logIfNotGranted(UUID roleId, UUID permissionId, @Nullable RuntimeException error) {
        if (error != null && !(error instanceof ConflictError)) {
            LOG.error("axiam_sdk.manifest: a grant update ended and the role may hold no grant of the "
                    + "permission: role {}, permission {}", roleId, permissionId);
        }
    }

    /** A grant that failed after its revoke: the role holds neither the old nor the new one. */
    private static final class GrantUpdateFailedException extends RuntimeException {
        GrantUpdateFailedException(RuntimeException cause) {
            super(cause.getMessage(), cause);
        }
    }

    /**
     * Reconciles one drifted role binding as unassign-then-assign (CONTRACT.md
     * &sect;27.6.1 item 2, contract 1.51). Not atomic: if {@code assignNew} fails after
     * {@code unassign} removed the binding, {@code restore} re-applies it on a
     * best-effort basis before the failure propagates. An {@code unassign} answered
     * {@code 404} removed nothing, so there is nothing to restore.
     *
     * <p>Interrupting the thread does not stop the restore (see
     * {@link #runUninterrupted}); nor does it abort an {@code unassign} that has been sent, whose
     * answer decides what follows. The thread stays interrupted afterwards. An interrupted
     * caller whose {@code unassign} ended with an unknown outcome gets the restore too; one
     * whose {@code unassign} was refused does not, since nothing was removed.
     *
     * <p>A pair that ends without a binding in place, or without knowing, is logged once as an
     * error: the caller may not be there to read the report.
     *
     * @param binding names the role, subject and resource, for that log line
     * @param unassign removes the server's current binding
     * @param assignNew applies the manifest's desired binding
     * @param restore re-applies the previous binding
     * @param limitMillis how long to wait for {@code unassign} and for {@code restore}
     * @throws BindingRebindFailedException wrapping {@code assignNew}'s failure, naming
     *                                       whether {@code restore} held and, if not, its error
     */
    private static void rebind(String binding, Runnable unassign, Runnable assignNew, Runnable restore,
            long limitMillis) {
        if (Thread.currentThread().isInterrupted()) {
            throw new NetworkError("the request was not sent: the thread is interrupted");
        }
        // The unassign is not aborted by an interrupt: the server would go on with it, and a
        // restore sent meanwhile would overtake it.
        AtomicBoolean removedByThisCall = new AtomicBoolean();
        RuntimeException failure = runUninterrupted(
                () -> removedByThisCall.set(unassigned(unassign)), limitMillis);
        if (failure != null) {
            // An interrupted caller reads no report: restore what may have been removed. A
            // 409 to that restore says the binding was there then, not that it stays.
            if (Thread.currentThread().isInterrupted() && outcomeUnknown(failure)) {
                logIfUnbound(binding, runUninterrupted(restore, limitMillis), false);
            }
            throw failure;
        }
        boolean removed = removedByThisCall.get();
        try {
            assignNew.run();
        } catch (Exception e) {
            RuntimeException assignFailure = keepInterrupt(e);
            if (!removed) {
                logIfUnbound(binding, assignFailure, false);
                assignFailure.addSuppressed(new NothingHeld());
                throw assignFailure;
            }
            RuntimeException restoreError = runUninterrupted(restore, limitMillis);
            logIfUnbound(binding, restoreError, true);
            throw new BindingRebindFailedException(assignFailure.getMessage(), restoreError);
        }
    }

    /**
     * Whether a failed write may have been carried out: no answer, an answer that could not be
     * read, {@code 408} or a {@code 5xx}. A refusal of the server or of this SDK is definite.
     */
    private static boolean outcomeUnknown(RuntimeException e) {
        Throwable cause = e.getCause();
        if (!(e instanceof NetworkError) || e instanceof ValidationError || cause == null) {
            return false;
        }
        // ErrorMapper's redacted summary of an answer: "http status NNN, headers: ..."
        String summary = String.valueOf(cause.getMessage());
        if (!summary.startsWith("http status ")) {
            return true;
        }
        return summary.startsWith("408", 12) || summary.startsWith("5", 12);
    }

    /**
     * One error, with identifiers only. A {@code 409} to the assign says something is bound at
     * that scope, which is enough only when the removal is known to have happened.
     */
    private static void logIfUnbound(String binding, @Nullable RuntimeException error,
            boolean removalKnown) {
        if (error != null && !(removalKnown && error instanceof ConflictError)) {
            LOG.error("axiam_sdk.manifest: a role rebind ended and the subject may hold no such "
                    + "binding: {}", binding);
        }
    }

    private static String bindingName(UUID roleId, String subjectKind, UUID subjectId, BindingChange change,
            Resolved res) {
        UUID resource = change.resourceKey() == null ? null : res.resources.get(change.resourceKey());
        return "role " + roleId + ", " + subjectKind + " " + subjectId + ", resource "
                + (resource == null ? "none (tenant-wide)" : resource);
    }

    /**
     * The HTTP client can let an {@code InterruptedException}, which no signature here declares,
     * out of a call. Keeps the thread interrupted and makes it an ordinary failure.
     */
    private static RuntimeException keepInterrupt(Exception e) {
        if (e instanceof RuntimeException runtime) {
            return runtime;
        }
        if (e instanceof InterruptedException) {
            Thread.currentThread().interrupt();
        }
        return new NetworkError("the request was not completed: " + e.getClass().getSimpleName(), e);
    }

    /**
     * Runs one request of a rebind on a thread of its own, which an interrupt of the caller does
     * not reach, and waits at most {@code limitMillis} for it, so a server that never answers
     * does not hold the caller. An interrupt that arrives meanwhile is kept for the caller.
     *
     * @return why the request failed, or {@code null} when it succeeded
     */
    static @Nullable RuntimeException runUninterrupted(Runnable request, long limitMillis) {
        FutureTask<Void> task = new FutureTask<>(OperationPin.carry(request), null);
        Thread thread = new Thread(task, "axiam-rebind");
        thread.setDaemon(true);
        boolean interrupted = Thread.interrupted();
        thread.start();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limitMillis);
        try {
            while (true) {
                try {
                    task.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
                    return null;
                } catch (InterruptedException e) {
                    interrupted = true;
                } catch (ExecutionException e) {
                    if (e.getCause() instanceof Error error) {
                        throw error;
                    }
                    return keepInterrupt((Exception) e.getCause());
                } catch (TimeoutException e) {
                    task.cancel(true);
                    // With a cause: the server may still carry the request out.
                    return new NetworkError("the request did not answer within " + limitMillis + " ms", e);
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Unassigns for the apply, returning whether THIS call removed the assignment. AXIAM's own
     * {@code 404} says the subject no longer holds what the plan wanted gone (contract 1.75,
     * S2-R6), so it counts as done. Its body does not tell an unknown role or subject from an
     * assignment already removed; either way nothing is left to remove. Every other failure
     * propagates, a {@code 404} without AXIAM's {@code not_found} body (a proxy's or an
     * ingress's) included.
     */
    private static boolean unassigned(Runnable unassign) {
        try {
            unassign.run();
            return true;
        } catch (NotFoundError e) {
            if (!"not_found".equals(e.errorCode())) {
                throw e;
            }
            return false;
        }
    }

    /** A stated optional profile member's value; "none" (stated {@code null}) leaves the key out. */
    private static <T> @Nullable T stated(@Nullable JsonNullable<T> member) {
        return member == null ? null : member.get();
    }

    private static @Nullable String strOrNull(@Nullable UUID id) {
        return id == null ? null : id.toString();
    }
}
