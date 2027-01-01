package io.axiam.sdk.internal;

import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import org.jspecify.annotations.Nullable;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;

/**
 * CONTRACT.md &sect;34.2 P11: the answers OkHttp follows up by sending the same request again,
 * body and all, are not followed for a request that is not a read. A network interceptor, so it
 * runs below OkHttp's follow-up logic: it takes away what that logic acts on and leaves the status
 * to reach the caller.
 *
 * <p>A redirect answering anything but a {@code GET} or {@code HEAD} loses its
 * {@code Location}, and a {@code 503} its {@code Retry-After: 0}. A {@code 408} needs nothing here: OkHttp repeats one only when
 * {@code retryOnConnectionFailure} is on, which it is not for these requests.
 */
public final class NoResend implements Interceptor {

    /** The POSTs that change nothing and are retried anyway (&sect;16.2). */
    private static final String[] READS = {"/api/v1/authz/check", "/api/v1/authz/check/batch",
            "/oauth2/introspect"};

    /** Creates the interceptor. */
    public NoResend() {
    }

    @Override
    public Response intercept(Chain chain) throws IOException {
        Request request = chain.request();
        // §6: this interceptor also sees every redirect hop, before anything is written to it.
        HttpsOnly.require(request.url().toString(), "request URL");
        Response response = chain.proceed(request);
        boolean getOrHead = "GET".equals(request.method()) || "HEAD".equals(request.method());
        // no redirect is followed for any other method, whatever the host
        // and a read is followed within the origin only (§12.1 rule 3, "Reads"): a redirect
        // elsewhere would take the tenant header, the session cookie or a token in the path along
        if (response.isRedirect() && (!getOrHead || !sameOrigin(request, response.header("Location")))) {
            return response.newBuilder().removeHeader("Location").build();
        }
        if (isRead(request)) {
            return response;
        }
        String retryAfter = response.header("Retry-After");
        if (response.code() == 503 && retryAfter != null && retryAfter.matches("0+")) {
            return response.newBuilder().removeHeader("Retry-After").build();
        }
        return response;
    }

    /** Scheme, host and port of the request, or the upgrade of http:80 to https:443. */
    private static boolean sameOrigin(Request request, @Nullable String location) {
        HttpUrl from = request.url();
        HttpUrl to = location == null ? null : from.resolve(location);
        if (to == null || !to.host().equals(from.host())) {
            return false;
        }
        boolean upgrade = !from.isHttps() && to.isHttps() && from.port() == 80 && to.port() == 443;
        return upgrade || (to.scheme().equals(from.scheme()) && to.port() == from.port());
    }

    private static boolean isRead(Request request) {
        if ("GET".equals(request.method()) || "HEAD".equals(request.method())) {
            return true;
        }
        String path = request.url().encodedPath();
        for (String read : READS) {
            if (path.endsWith(read)) {
                return true;
            }
        }
        return false;
    }
}
