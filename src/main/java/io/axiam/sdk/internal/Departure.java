package io.axiam.sdk.internal;

import okhttp3.Cookie;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * What a logout takes with it (CONTRACT.md &sect;9 rule 9): the credentials of the session it ends,
 * detached from the client before anything is sent. Nothing here is ever stored in the client.
 *
 * <p>Internal plumbing; public only because the callers live in other packages.
 *
 * @param access         the access token held, or {@code null}
 * @param usable         whether that token has not expired
 * @param csrfToken      the CSRF token held, or {@code null}
 * @param logoutCookies  the cookies a logout request carries
 * @param refreshCookies the cookies a refresh request carries
 * @param tenantId       the session's {@code tenant_id} claim, or {@code null}
 * @param orgId          the organization to refresh in, or {@code null}
 * @param inFlight       the answer of a refresh of this session already on the wire, or {@code null}
 */
public record Departure(
        @Nullable String access,
        boolean usable,
        @Nullable String csrfToken,
        List<Cookie> logoutCookies,
        List<Cookie> refreshCookies,
        @Nullable String tenantId,
        @Nullable String orgId,
        @Nullable CompletableFuture<Answer> inFlight) {

    /**
     * A refresh's answer, read from its headers.
     *
     * @param status    the HTTP status
     * @param cookies   the cookies it set
     * @param csrfToken its {@code X-CSRF-Token}, or {@code null}
     */
    public record Answer(int status, List<Cookie> cookies, @Nullable String csrfToken) {
    }

    /**
     * Whether a refresh credential is held.
     *
     * @return {@code true} if a refresh can be sent for this session
     */
    public boolean canRefresh() {
        return tenantId != null && orgId != null && refreshCookies.stream()
                .anyMatch(cookie -> cookie.name().equals(SessionState.REFRESH_COOKIE));
    }

    /**
     * These credentials with a successful refresh's result, for this logout only.
     *
     * @param answer the refresh's answer
     * @return the renewed credentials, or {@code null} if the answer set no access token
     */
    public @Nullable Departure renewedBy(Answer answer) {
        String renewed = null;
        List<Cookie> cookies = new ArrayList<>(logoutCookies);
        String csrf = answer.csrfToken() != null ? answer.csrfToken() : csrfToken;
        for (Cookie set : answer.cookies()) {
            if (set.name().equals(SessionState.ACCESS_COOKIE)) {
                renewed = set.value();
            }
            if (set.name().equals(SessionState.ACCESS_COOKIE) || set.name().equals("axiam_csrf")) {
                cookies.removeIf(held -> held.name().equals(set.name()));
                cookies.add(set);
            }
        }
        if (renewed == null) {
            return null;
        }
        return new Departure(renewed, true, csrf, cookies, List.of(), tenantId, orgId, null);
    }
}
