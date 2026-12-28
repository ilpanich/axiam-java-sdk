package io.axiam.sdk.internal;

import okhttp3.Cookie;
import okhttp3.HttpUrl;
import okhttp3.Response;

import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * One sign-in in progress (CONTRACT.md &sect;9 rule 8), tagged on its request. The response's
 * cookies and CSRF token are held here rather than stored on arrival, and become the session in
 * one step ({@link SessionState#adopt}) once the body has been read, or never.
 *
 * <p>Internal plumbing; public only because the callers live in other packages.
 */
public final class SignIn {

    private final long endings;
    private final long order;
    private @Nullable HttpUrl url;
    private List<Cookie> cookies = List.of();
    private @Nullable String csrfToken;

    SignIn(long endings, long order) {
        this.endings = endings;
        this.order = order;
    }

    /** This sign-in's place in the order in which sign-ins were started. */
    long order() {
        return order;
    }

    long endings() {
        return endings;
    }

    void hold(Response response) {
        url = response.request().url();
        cookies = Cookie.parseAll(url, response.headers());
        csrfToken = response.header("X-CSRF-Token");
    }

    @Nullable HttpUrl url() {
        return url;
    }

    /** Whether the answer set an {@code axiam_access} cookie that has a value and has not expired. */
    boolean hasLiveAccessCookie() {
        long now = System.currentTimeMillis();
        return cookies.stream().anyMatch(cookie -> cookie.name().equals(SessionState.ACCESS_COOKIE)
                && !cookie.value().isEmpty() && cookie.expiresAt() > now);
    }

    List<Cookie> cookies() {
        return cookies;
    }

    @Nullable String csrfToken() {
        return csrfToken;
    }

    /**
     * The access token the held response carries, before anything is adopted.
     *
     * @return the {@code axiam_access} cookie's value, or {@code null} if the response set none
     */
    public @Nullable String accessToken() {
        for (Cookie cookie : cookies) {
            if (cookie.name().equals(SessionState.ACCESS_COOKIE)) {
                return cookie.value();
            }
        }
        return null;
    }
}
