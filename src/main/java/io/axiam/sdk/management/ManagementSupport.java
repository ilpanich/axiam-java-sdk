package io.axiam.sdk.management;

import com.fasterxml.jackson.databind.JsonNode;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.internal.ManagementTransport;
import io.axiam.sdk.internal.ScopeId;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

/**
 * The pieces every generated namespace handle leans on.
 *
 * <p>Package-private on purpose: the generated handles live in this package, so
 * nothing here needs to be public, and none of it is API a caller should reach
 * for.
 */
final class ManagementSupport {

    private ManagementSupport() {
    }

    /**
     * The §5.2 rule 4 step-up body for {@code users.delete_mfa_method} and
     * {@code users.reset_mfa}: {@code {"current_password": ...}} when a password is given and
     * <em>no body at all</em> otherwise (§27.16 (d)).
     *
     * @param currentPassword the caller's current password, or {@code null}
     * @return the body, or {@code null} to send none
     */
    static @Nullable Object stepUpBody(io.axiam.sdk.@Nullable Sensitive currentPassword) {
        if (currentPassword == null) {
            return null;
        }
        return java.util.Map.of("current_password", currentPassword);
    }

    /**
     * A string path parameter as one percent-encoded segment, so it can never name another
     * route. An empty value, {@code "."} and {@code ".."} are refused before any request:
     * URL normalisation would drop or climb them.
     */
    static String pathSegment(String operation, String name, String value) {
        if (value.isEmpty() || ".".equals(value) || "..".equals(value)) {
            throw io.axiam.sdk.internal.LocalRefusal.of(operation, name,
                    "a path parameter must not be empty, \".\" or \"..\"");
        }
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8)
                .replace("+", "%20");
    }

    /**
     * Resolves {@code {org_id}}: the handle's override, else the client's.
     *
     * <p>A client that was built with an organization <em>slug</em> and has not
     * logged in fails HERE, with no wire call. &sect;27.4 rule 3 forbids
     * resolving the slug behind the caller's back: a silent extra round-trip on
     * an admin path is what &sect;12.1 rule 2 refuses for {@code /oauth2/*}, and
     * for the same reason — the caller cannot see it, cannot cache it, and pays
     * for it on every call.
     *
     * <p>The result says which session named it; the request goes out through
     * {@link ManagementTransport#under(ScopeId)}.
     */
    static ScopeId resolveOrg(ManagementTransport transport, NamespaceScope scope, String operation) {
        if (scope.orgId() != null) {
            return new ScopeId(scope.orgId(), null);
        }
        ScopeId resolved = transport.session().orgScope();
        if (resolved != null) {
            return resolved;
        }
        throw new NetworkError(operation
                + ": this route needs an organization UUID and the client has none. Build the "
                + "client with orgId(...), log in so the access token's org_id claim resolves "
                + "one, or name one on the handle with inOrg(...).");
    }

    /**
     * Resolves {@code {tenant_id}} where it names the <em>context</em>, not the
     * object.
     *
     * <p>Namespaces where {@code {tenant_id}} names the thing being acted on —
     * {@code tenants}, and the signing CAs under {@code ca_certificates} — take
     * it as an ordinary argument instead and never reach this.
     */
    static ScopeId resolveTenant(ManagementTransport transport, NamespaceScope scope, String operation) {
        if (scope.tenantId() != null) {
            return new ScopeId(scope.tenantId(), null);
        }
        ScopeId resolved = transport.session().tenantScope();
        if (resolved != null) {
            return resolved;
        }
        throw new NetworkError(operation
                + ": this route needs a tenant UUID, but none has been resolved yet. Call "
                + "login() so the access token's tenant_id claim resolves one, or name one on "
                + "the handle with forTenant(...).");
    }

    /**
     * The query contribution of a {@link PageRequest}.
     *
     * <p>{@code limit} is omitted entirely when unset rather than sent as
     * {@code 0} — the server reads {@code limit=0} as "none", which would
     * return an empty page.
     */
    static java.util.Map<String, @Nullable String> pageQuery(
            java.util.Map<String, @Nullable String> query, @Nullable PageRequest page) {
        PageRequest request = page == null ? PageRequest.first() : page;
        query.put("offset", Integer.toString(request.offset()));
        query.put("limit", request.limit() == null ? null : Integer.toString(request.limit()));
        query.put("search", normalizeSearch(request.search()));
        return query;
    }

    /**
     * The trimmed term, or {@code null} when there is nothing to filter on.
     *
     * <p>Mirrors the server's own normalisation minus the length cap, which is
     * the server's to apply. A {@code null} value here is dropped before the
     * request is built, so an unfiltered read and a read whose search box was
     * cleared are the same request on the wire (&sect;27.4 rule 4).
     */
    static @Nullable String normalizeSearch(@Nullable String term) {
        if (term == null) {
            return null;
        }
        String trimmed = term.strip();
        return trimmed.isEmpty() ? null : trimmed;
    }

    /** Converts a response node into a model, or throws a {@link NetworkError}. */
    static <T> T convert(@Nullable JsonNode node, Class<T> type, String operation) {
        try {
            return ManagementTransport.reader().treeToValue(
                    node == null ? ManagementTransport.reader().createObjectNode() : node, type);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            // The decoder's own message quotes the body, which may hold a secret or an address.
            throw new NetworkError(operation + ": the server's response did not match "
                    + type.getSimpleName(), new java.io.IOException(e.getClass().getSimpleName()));
        }
    }

    /** Converts a bare-array response into a list of models. */
    static <T> List<T> convertList(@Nullable JsonNode node, Class<T> type, String operation) {
        List<T> out = new ArrayList<>();
        if (node == null || !node.isArray()) {
            return List.copyOf(out);
        }
        for (JsonNode item : node) {
            out.add(convert(item, type, operation));
        }
        return List.copyOf(out);
    }

    /**
     * Converts a {@code {items, total, offset, limit}} envelope into a page.
     *
     * <p>{@code total} is read from the envelope and never inferred from the
     * item count: the whole point of the type is that the two differ.
     */
    static <T> Page<T> convertPage(@Nullable JsonNode node, Class<T> type, String operation) {
        if (node == null) {
            return new Page<>(List.of(), 0, 0, 0);
        }
        return new Page<>(convertList(node.get("items"), type, operation),
                node.path("total").asInt(0), node.path("offset").asInt(0),
                node.path("limit").asInt(0));
    }

    /**
     * Walks a paginated read to exhaustion, concatenating every page.
     *
     * <p>The {@code listAll} shape &sect;27.4 rule 4 requires. The walk stops on
     * an empty page even when {@code total} disagrees, so a misreporting server
     * costs one wasted request rather than an unbounded loop.
     */
    static <T> List<T> collectPages(@Nullable PageRequest start, Function<PageRequest, Page<T>> fetch) {
        // §9 rule 8: every page is of the same session, or the walk stops
        return io.axiam.sdk.internal.OperationPin.run(() -> {
            PageRequest request = start == null ? PageRequest.first() : start;
            List<T> out = new ArrayList<>();
            while (true) {
                Page<T> page = fetch.apply(request);
                out.addAll(page.items());
                int next = page.offset() + page.items().size();
                if (page.items().isEmpty() || next >= page.total()) {
                    return List.copyOf(out);
                }
                request = request.atOffset(next);
            }
        });
    }
}
