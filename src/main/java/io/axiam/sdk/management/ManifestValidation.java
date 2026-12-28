package io.axiam.sdk.management;

import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.management.models.RadiusServiceType;
import io.axiam.sdk.management.models.RadiusTerminationAction;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Rejects a manifest that cannot be reconciled, before any request is made.
 *
 * <p>CONTRACT.md &sect;27.6 rules 2 and 5 both land here. Every failure this
 * catches would otherwise surface halfway through an apply, with part of the
 * tenant already changed — which is the expensive moment to learn that a role
 * refers to a permission nobody declared. Every problem is reported, not just
 * the first: fixing them one at a time is a slow way to learn about four.
 */
final class ManifestValidation {

    private ManifestValidation() {
    }

    /**
     * Validates {@code manifest}, throwing if it cannot be reconciled.
     *
     * @throws NetworkError naming every problem found
     */
    static void validate(ManagementManifest manifest) {
        List<String> problems = new ArrayList<>();
        ManagementManifest.Keys keys = ManagementManifest.Keys.of(manifest);

        duplicates("resource", manifest.resources().stream().map(
                ManagementManifest.ResourceSpec::key).toList(), problems);
        // §27.6.1: two entries of one name under one parent would create one resource twice.
        Set<List<String>> named = new HashSet<>();
        for (ManagementManifest.ResourceSpec r : manifest.resources()) {
            if (!named.add(java.util.Arrays.asList(r.parent(), r.name()))) {
                problems.add("resource name '" + r.name() + "' is declared more than once under "
                        + (r.parent() == null ? "no parent" : "parent '" + r.parent() + "'"));
            }
        }
        duplicates("scope", manifest.resources().stream()
                .flatMap(r -> r.scopes().stream())
                .map(ManagementManifest.ScopeSpec::key).toList(), problems);
        duplicates("permission", manifest.permissions().stream().map(
                ManagementManifest.PermissionSpec::key).toList(), problems);
        duplicates("role", manifest.roles().stream().map(
                ManagementManifest.RoleSpec::key).toList(), problems);
        duplicates("group", manifest.groups().stream().map(
                ManagementManifest.GroupSpec::key).toList(), problems);
        duplicates("user", manifest.users().stream().map(
                ManagementManifest.UserSpec::key).toList(), problems);

        for (ManagementManifest.ResourceSpec r : manifest.resources()) {
            if (r.parent() != null && !keys.resources().contains(r.parent())) {
                problems.add("resource '" + r.key() + "' names parent '" + r.parent()
                        + "', which no resource declares");
            }
        }
        for (ManagementManifest.RoleSpec role : manifest.roles()) {
            for (ManagementManifest.GrantSpec grant : role.grants()) {
                if (!keys.permissions().contains(grant.permission())) {
                    problems.add("role '" + role.key() + "' grants permission '"
                            + grant.permission() + "', which no permission declares");
                }
                for (String scope : grant.scopes()) {
                    if (!keys.scopes().contains(scope)) {
                        problems.add("role '" + role.key() + "' scopes a grant to '" + scope
                                + "', which no scope declares");
                    }
                }
            }
        }
        duplicates("service account", manifest.serviceAccounts().stream().map(
                ManagementManifest.ServiceAccountSpec::key).toList(), problems);

        // §27.6.1 item 4 (contract 1.75): one natural name, one spec. Two would each remove the
        // role assignments only the other lists, so access would alternate between runs.
        uniqueNames("role", manifest.roles(), ManagementManifest.RoleSpec::name,
                ManagementManifest.RoleSpec::key, problems);
        uniqueNames("group", manifest.groups(), ManagementManifest.GroupSpec::name,
                ManagementManifest.GroupSpec::key, problems);
        uniqueNames("user", manifest.users(), ManagementManifest.UserSpec::username,
                ManagementManifest.UserSpec::key, problems);
        uniqueNames("service account", manifest.serviceAccounts(), ManagementManifest.ServiceAccountSpec::name,
                ManagementManifest.ServiceAccountSpec::key, problems);

        for (ManagementManifest.GroupSpec group : manifest.groups()) {
            checkBindings("group '" + group.key() + "'", group.roles(), keys, problems);
        }
        for (ManagementManifest.UserSpec user : manifest.users()) {
            checkBindings("user '" + user.key() + "'", user.roles(), keys, problems);
            for (String group : user.groups()) {
                if (!keys.groups().contains(group)) {
                    problems.add("user '" + user.key() + "' is in group '" + group
                            + "', which no group declares");
                }
            }
        }
        for (ManagementManifest.ServiceAccountSpec sa : manifest.serviceAccounts()) {
            checkBindings("service account '" + sa.key() + "'", sa.roles(), keys, problems);
        }

        validateNetwork(manifest.network(), problems);

        try {
            topologicalOrder(manifest);
        } catch (NetworkError e) {
            problems.add(e.getMessage());
        }

        if (!problems.isEmpty()) {
            throw new NetworkError("manifest is not reconcilable (" + problems.size()
                    + " problem(s)): " + String.join("; ", problems));
        }
    }

    /**
     * CONTRACT.md &sect;27.6.2 item 1: the {@code network} section is refused, before any request,
     * when it names one natural key twice, lists one Filter-Id twice in a segment, carries two
     * policies or a profile whose segment no spec declares.
     */
    private static void validateNetwork(ManagementManifest.NetworkSpec network, List<String> problems) {
        if (network.policies().size() > 1) {
            problems.add("manifest carries " + network.policies().size() + " network policies; "
                    + "the tenant has exactly one, so a manifest carries at most one");
        }
        duplicates("network segment", network.segments().stream()
                .map(ManagementManifest.SegmentSpec::key).toList(), problems);
        Set<String> naturalKeys = new HashSet<>();
        Set<String> segmentKeys = new HashSet<>();
        for (ManagementManifest.SegmentSpec segment : network.segments()) {
            segmentKeys.add(segment.key());
            if (segment.kind() == io.axiam.sdk.management.models.NetworkSegmentKind.UNKNOWN) {
                problems.add("network segment '" + segment.key() + "' has no kind: it is "
                        + "'access' or 'quarantine', the wire spelling");
            }
            String natural = naturalKey(segment);
            if (!naturalKeys.add(natural)) {
                problems.add("network segment natural key " + natural
                        + " (site/kind/name) is declared more than once");
            }
            if (segment.filterIds() != null) {
                Set<String> seen = new HashSet<>();
                for (String id : segment.filterIds()) {
                    if (!seen.add(id)) {
                        problems.add("network segment '" + segment.key() + "' lists Filter-Id '"
                                + id + "' more than once; filter_ids compares as a set");
                    }
                }
            }
        }
        Set<String> profiled = new HashSet<>();
        for (ManagementManifest.ProfileSpec profile : network.profiles()) {
            if (!segmentKeys.contains(profile.segment())) {
                problems.add("network profile names segment '" + profile.segment()
                        + "', which no segment declares");
            } else if (!profiled.add(profile.segment())) {
                problems.add("network segment '" + profile.segment()
                        + "' has more than one profile; a profile is identified by its segment");
            }
            // §27.13: an UNKNOWN is a decoded value, never a sendable one. Stated, it would fail
            // at apply; refused here it fails before any request, as a stated unknown `kind` does.
            if (profile.terminationAction() == RadiusTerminationAction.UNKNOWN) {
                problems.add("network profile of segment '" + profile.segment()
                        + "' states an unknown termination_action: state one of the wire "
                        + "spellings the enumeration lists");
            }
            if (profile.serviceType() != null
                    && profile.serviceType().get() == RadiusServiceType.UNKNOWN) {
                problems.add("network profile of segment '" + profile.segment()
                        + "' states an unknown service_type: state one of the wire spellings "
                        + "the enumeration lists, or null");
            }
        }
    }

    /**
     * A segment's natural key: site + kind (the wire spelling) + name.
     *
     * @param segment the segment spec
     * @return the key, as {@code site/kind/name}
     */
    static String naturalKey(ManagementManifest.SegmentSpec segment) {
        return segment.site() + "/" + segment.kind().wire() + "/" + segment.name();
    }

    /** Refuses two specs of one kind with one natural name and different keys, naming both. */
    private static <T> void uniqueNames(String kind, List<T> specs, Function<T, String> name,
            Function<T, String> key, List<String> problems) {
        Map<String, String> seen = new HashMap<>();
        for (T spec : specs) {
            String first = seen.putIfAbsent(name.apply(spec), key.apply(spec));
            if (first != null && !first.equals(key.apply(spec))) {
                problems.add(kind + " '" + name.apply(spec) + "' is declared by keys '" + first
                        + "' and '" + key.apply(spec) + "'");
            }
        }
    }

    private static void duplicates(String kind, List<String> keys, List<String> problems) {
        Set<String> seen = new HashSet<>();
        for (String key : keys) {
            if (!seen.add(key)) {
                problems.add(kind + " key '" + key + "' is declared more than once");
            }
        }
    }

    /**
     * CONTRACT.md &sect;27.6.1 item 2 (contract 1.51) checks common to every subject's
     * role bindings — group, user or service account. Every problem found is reported,
     * never just the first.
     *
     * @param subject the subject naming these bindings, for the message ("group 'g'")
     * @param bindings the subject's role bindings, plain or resource-scoped
     * @param keys the manifest's key sets
     * @param problems every problem found is appended here
     */
    private static void checkBindings(String subject, List<ManagementManifest.RoleBinding> bindings,
            ManagementManifest.Keys keys, List<String> problems) {
        Set<List<String>> bound = new HashSet<>();
        for (ManagementManifest.RoleBinding binding : bindings) {
            if (!keys.roles().contains(binding.role())) {
                problems.add(subject + " is bound to role '" + binding.role()
                        + "', which no role declares");
            }
            if (binding.resource() != null && !keys.resources().contains(binding.resource())) {
                problems.add(subject + "'s binding of role '" + binding.role() + "' names resource '"
                        + binding.resource() + "', which no resource declares");
            }
            if (binding.resource() == null && binding.inherit() != null) {
                problems.add(subject + "'s binding of role '" + binding.role()
                        + "' states inherit with no resource — inherit has nothing to stop at "
                        + "without a resource-scoped binding");
            }
            // CONTRACT 1.52 N6.2 (C-12): a stated `inherit: true` is ACCEPTED and
            // planned like an omitted one — it is the wire-sending side
            // (ManifestApi's BindingChange construction) that must never let it
            // reach the wire as a literal `true`, not this client-side refusal.
            // This validation used to reject a stated true outright, which
            // refused a value the contract requires this SDK to accept.
            // §27.6.1 item 2, last bullet, C-12 item 6: a role the manifest itself
            // declares is_global bound with inherit: false is refused by the server
            // with 400 — a global role applies everywhere by definition, so there is
            // no resource for a non-inheriting binding to stop at. Checked here,
            // client-side, whenever the role is in this manifest to check it against.
            if (Boolean.FALSE.equals(binding.inherit()) && keys.globalRoles().contains(binding.role())) {
                problems.add(subject + "'s binding of role '" + binding.role()
                        + "' states inherit: false, but that role is declared global in this "
                        + "manifest — a global role applies everywhere and has no resource to "
                        + "stop at (the server refuses this with 400)");
            }
            // §27.6.1 (contract 1.75): the server keys an assignment on (subject, role,
            // resource), tenant-wide being a resource of its own.
            if (!bound.add(java.util.Arrays.asList(binding.role(), binding.resource()))) {
                problems.add(subject + " is bound to role '" + binding.role() + "' "
                        + (binding.resource() == null ? "tenant-wide" : "on resource '" + binding.resource() + "'")
                        + " more than once");
            }
        }
    }

    /**
     * Resource keys ordered so a parent always precedes its children.
     *
     * <p>Throws on a cycle rather than looping: a resource graph with a cycle
     * has no valid creation order, and discovering that by hanging is worse than
     * discovering it by message.
     *
     * @throws NetworkError when the parent graph has a cycle
     */
    static List<String> topologicalOrder(ManagementManifest manifest) {
        Map<String, String> parents = new HashMap<>();
        for (ManagementManifest.ResourceSpec r : manifest.resources()) {
            parents.put(r.key(), r.parent());
        }
        List<String> order = new ArrayList<>();
        Set<String> placed = new HashSet<>();

        // Iterate the manifest's own order so the result is stable run to run
        // (§27.6 rule 8), rather than a map traversal order that is not.
        for (ManagementManifest.ResourceSpec r : manifest.resources()) {
            List<String> chain = new ArrayList<>();
            Set<String> guard = new HashSet<>();
            String cursor = r.key();
            while (cursor != null && !placed.contains(cursor)) {
                if (!guard.add(cursor)) {
                    throw new NetworkError("resource parent graph has a cycle through '"
                            + cursor + "'; there is no order in which these can be created");
                }
                chain.add(cursor);
                cursor = parents.get(cursor);
            }
            for (int i = chain.size() - 1; i >= 0; i--) {
                if (placed.add(chain.get(i))) {
                    order.add(chain.get(i));
                }
            }
        }
        return order;
    }
}
