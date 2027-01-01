package io.axiam.sdk.internal;

import io.axiam.sdk.errors.ValidationError;

import okhttp3.HttpUrl;

import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * CONTRACT.md &sect;6 "{@code https} only" (contract 1.77): every HTTP and gRPC address the SDK sends
 * a request to is {@code https}. {@code http} is accepted for a loopback host only: {@code localhost},
 * {@code 127.0.0.0/8} or {@code [::1]}. There is no opt-out.
 */
public final class HttpsOnly {

    private static final Pattern LOOPBACK_V4 =
            Pattern.compile("127(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}");

    private HttpsOnly() {
    }

    /**
     * Whether a request may go to {@code url}: it is {@code https}, or its host is loopback.
     *
     * @param url a parsed request URL
     * @return {@code true} if the address is allowed
     */
    public static boolean allowed(HttpUrl url) {
        String host = url.host(); // lower-cased, IPv6 without brackets, never the user information
        return url.isHttps() || "localhost".equals(host) || "::1".equals(host)
                || LOOPBACK_V4.matcher(host).matches();
    }

    /**
     * Refuses an address that does not parse, has no host, or is not allowed.
     *
     * @param address the configured or discovered address
     * @param name    the option or document member the address came from
     * @return the parsed URL
     * @throws ValidationError naming {@code name}; no request has been sent
     */
    public static HttpUrl require(@Nullable String address, String name) {
        HttpUrl url = parse(address);
        if (url == null || !allowed(url)) {
            throw LocalRefusal.of("https_only", name,
                    "must be an https URL; http is accepted for a loopback host only (CONTRACT.md §6)");
        }
        return url;
    }

    /** OkHttp skips extra slashes and takes a path segment for the host, so URI judges that first. */
    private static @Nullable HttpUrl parse(@Nullable String address) {
        if (address == null) {
            return null;
        }
        try {
            URI uri = new URI(address);
            if (uri.getScheme() == null || uri.getRawAuthority() == null) {
                return null;
            }
        } catch (URISyntaxException unparsable) {
            return null;
        }
        return HttpUrl.parse(address);
    }

    /**
     * A gRPC target as the channel takes it. The channel is always TLS, so a target without a
     * scheme, or of a name resolver's scheme, is passed on as it is. An {@code http} or
     * {@code https} URL is held to {@link #require} and reduced to its {@code host:port}; any other
     * scheme is refused.
     *
     * @param target the configured gRPC target
     * @return the target to open
     * @throws ValidationError for a refused target
     */
    public static String grpcTarget(String target) {
        int scheme = target.indexOf("://");
        String prefix = scheme < 0 ? "" : target.substring(0, scheme).toLowerCase(Locale.ROOT);
        if (scheme < 0 ? !target.isEmpty() && !target.startsWith("//")
                : prefix.equals("dns") || prefix.equals("unix") || prefix.equals("xds")) {
            return target;
        }
        HttpUrl url = require(target, "grpc target");
        String host = url.host().contains(":") ? "[" + url.host() + "]" : url.host();
        return host + ":" + url.port();
    }
}
