package io.axiam.sdk.errors;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.axiam.sdk.Sensitive;
import okhttp3.Headers;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Locale;
import java.util.Set;

/**
 * Central status&rarr;error mapper (CONTRACT.md &sect;2, D-18). The single
 * source of truth for both REST and gRPC transports so the two cannot drift
 * on the error taxonomy — transcribes CONTRACT.md &sect;2's HTTP and gRPC
 * tables exactly.
 *
 * <p>{@link #sanitize(Response)} is the SINGLE and ONLY path from a live
 * {@code okhttp3.Response} into a {@link NetworkError}: it redacts every
 * header that is not on a small ALLOWLIST of known-safe headers and
 * returns a lightweight, redacted STRING summary — it never retains a
 * reference to the live {@code Response} object itself, which would keep
 * the unredacted headers reachable (D-18, CR-04 carry-forward: redact
 * BEFORE wrap, never after).
 */
public final class ErrorMapper {

    // ALLOWLIST (X-3): only these response headers are preserved verbatim in a
    // NetworkError summary; every other header's value is redacted to a
    // placeholder, so a custom sensitive header (e.g. X-Auth-Token) can never
    // survive into a thrown error — unlike a small denylist, which only catches
    // the headers it happens to enumerate. Compared case-insensitively (all
    // entries lower-case). Keep small and strictly non-secret: standard
    // diagnostic response headers plus this SDK's own non-secret request
    // headers (e.g. x-tenant-id).
    private static final Set<String> SAFE_HEADERS = Set.of(
            "content-type", "content-length", "date", "server", "retry-after", "x-request-id", "x-tenant-id");

    /** Placeholder substituted for the value of any non-allowlisted header. */
    private static final String REDACTED_HEADER = "[REDACTED]";

    /** Only the first few KB of a 403/409 body are needed to find {@code action}/{@code resource_id}. */
    private static final long MAX_AUTHZ_BODY_PEEK_BYTES = 8192;

    private static final ObjectMapper JSON = new ObjectMapper();

    private ErrorMapper() {
    }

    /**
     * Maps an HTTP status code to an {@link AuthError}/{@link AuthzError}/
     * {@link NetworkError} per CONTRACT.md &sect;2's HTTP status table:
     * 401&rarr;AuthError, 403/409&rarr;AuthzError, everything else
     * (400/408/429/5xx/other)&rarr;NetworkError via {@link #fromHttpResponse}.
     *
     * @param status   the HTTP response status code
     * @param message  a human-readable description of the failure
     * @param response the live response, used to build a redacted summary
     *                 ({@link NetworkError} path) or parse the authz-denied
     *                 body ({@link AuthzError} path), or {@code null}
     * @return the mapped exception, ready to throw
     */
    public static RuntimeException fromHttpStatus(int status, String message, @Nullable Response response) {
        if (status == 401) {
            AuthError error = new AuthError(message);
            JsonNode body = peekBody(response);
            error.attach(text(body, "error"), text(body, "reason_code"), text(body, "message"));
            return error;
        }
        if (status == 403 || status == 409) {
            JsonNode body = peekBody(response);
            // §2 (contract 1.77): both members, and only both, name the missing second factor.
            AuthzError error = status == 403 && "step_up_required".equals(text(body, "error"))
                    && "second_factor".equals(text(body, "reason_code"))
                    ? new SecondFactorRequired(message)
                    : authzErrorFromBody(message, response);
            error.attach(text(body, "error"), text(body, "reason_code"), text(body, "message"));
            return error;
        }
        return fromHttpResponse(status, message, response);
    }

    /**
     * The mapping of a refused sign-in through a provider: {@link #fromHttpStatus}, with the link
     * offer of a {@code 409} (CONTRACT.md &sect;38.3).
     *
     * @param status   the HTTP status
     * @param message  the caller-facing message
     * @param response the refused response
     * @return the error to throw
     */
    public static RuntimeException fromFederationSignIn(int status, String message,
                                                        @Nullable Response response) {
        RuntimeException error = fromHttpStatus(status, message, response);
        if (status == 409 && error instanceof AuthzError refused) {
            String offer = text(peekBody(response), "link_offer");
            if (offer != null && !offer.isEmpty()) {
                refused.attachLinkOffer(Sensitive.of(offer));
            }
        }
        return error;
    }

    /**
     * The {@code 404} of a call outside the management registry, with the body's {@code error},
     * {@code reason_code} and {@code message} when it carries them.
     *
     * @param operation the operation that found nothing
     * @param message   the caller-facing message
     * @param response  the refused response
     * @return the error to throw
     */
    public static NotFoundError notFound(String operation, String message, @Nullable Response response) {
        NotFoundError error = new NotFoundError(operation, message);
        JsonNode body = peekBody(response);
        ((AuthzError) error).attach(text(body, "error"), text(body, "reason_code"), text(body, "message"));
        return error;
    }

    private static @Nullable JsonNode peekBody(@Nullable Response response) {
        if (response == null || response.body() == null) {
            return null;
        }
        try {
            return JSON.readTree(response.peekBody(MAX_AUTHZ_BODY_PEEK_BYTES).string());
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static @Nullable String text(@Nullable JsonNode body, String member) {
        JsonNode value = body == null ? null : body.get(member);
        return value != null && value.isTextual() ? value.asText() : null;
    }

    /**
     * Builds the {@link AuthzError} for a 403/409 response, parsing the
     * server's structured authorization-denied body (CONTRACT.md &sect;2
     * "Error Construction Rules"):
     * {@code {"error":"authorization_denied","message":"...","action":"users:get","resource_id":"<uuid>"}}.
     * {@code action} is present when known; {@code resource_id} is present
     * only for a resource-scoped denial. Non-authz 403/409 bodies (or a
     * missing/unparsable body) simply yield the message-only
     * {@link AuthzError}, since {@code action}/{@code resource_id} are
     * SHOULD-carry, not MUST-carry, fields.
     *
     * <p>Uses {@link Response#peekBody} — a non-destructive read — so this
     * (unlike {@link #sanitize}) never consumes/closes the live response
     * body as a side effect of error mapping, leaving it exactly as the
     * caller received it.
     */
    private static AuthzError authzErrorFromBody(String message, @Nullable Response response) {
        if (response == null || response.body() == null) {
            return new AuthzError(message);
        }
        try {
            ResponseBody peeked = response.peekBody(MAX_AUTHZ_BODY_PEEK_BYTES);
            String bodyString = peeked.string();
            if (bodyString.isBlank()) {
                return new AuthzError(message);
            }
            JsonNode root = JSON.readTree(bodyString);
            String action = root.hasNonNull("action") ? root.get("action").asText() : null;
            String resourceId = root.hasNonNull("resource_id") ? root.get("resource_id").asText() : null;
            return new AuthzError(message, action, resourceId);
        } catch (IOException | RuntimeException e) {
            // Malformed/non-JSON body: fall back to the message-only ctor
            // rather than let a parse failure mask the real 403/409.
            return new AuthzError(message);
        }
    }

    /**
     * Maps an HTTP status code from an {@code /oauth2/*} endpoint
     * (CONTRACT.md &sect;12.1/&sect;12.3 rule 3): a {@code 400} or
     * {@code 401} response carrying an {@code OAuth2ErrorResponse} body
     * (a non-empty string {@code error}; {@code error_description} is
     * optional, as RFC 6749 &sect;5.2 makes it) becomes
     * {@link OAuthProtocolError} instead of the
     * generic &sect;2 row for that status. Any other status, or a
     * {@code 400}/{@code 401} whose body is not an
     * {@code OAuth2ErrorResponse}, falls through to {@link #fromHttpStatus}.
     *
     * <p>Uses {@link Response#peekBody} — a non-destructive read — so the
     * live response is left exactly as the caller received it, mirroring
     * {@link #fromHttpStatus}'s 403/409 body-peek path.
     *
     * @param status   the HTTP response status code
     * @param response the live response, used to look for an
     *                 {@code OAuth2ErrorResponse} body, or {@code null}
     * @param message  a human-readable description of the failure, used only
     *                 when the response does not carry an
     *                 {@code OAuth2ErrorResponse} body
     * @return the mapped exception, ready to throw
     */
    public static RuntimeException fromOAuth2Response(int status, @Nullable Response response, String message) {
        if (isRedirect(status)) {
            return fromHttpResponse(status, message, response);
        }
        if (status == 400 || status == 401) {
            OAuthProtocolError protocolError = oauth2ErrorBody(response);
            if (protocolError != null) {
                return protocolError;
            }
        }
        return fromHttpStatus(status, message, response);
    }

    /**
     * Maps a failed response from an RFC 6749-family endpoint whose contract
     * section dispatches on the {@code error} member <em>at any status</em>
     * (CONTRACT.md &sect;2's {@code /oauth2/*} row as &sect;28.12.3 and
     * &sect;33.4 apply it): a body carrying a non-empty string {@code error}
     * is an {@link OAuthProtocolError} &mdash; a {@code 401}
     * {@code invalid_token}, a {@code 429} {@code rate_limit_exceeded}
     * included &mdash; with {@code error_description} optional. Anything else
     * falls through to {@link #fromHttpStatus}, so a bodiless {@code 429} or
     * {@code 5xx} is a {@link NetworkError}.
     *
     * <p>Kept apart from {@link #fromOAuth2Response}, whose callers predate
     * contract 1.12 and pin its {@code 400}/{@code 401} scope in their tests.
     *
     * @param status   the HTTP response status code
     * @param response the live response, or {@code null}
     * @param message  a human-readable description, used only on fall-through
     * @return the mapped exception, ready to throw
     */
    public static RuntimeException fromOAuth2ErrorAtAnyStatus(int status, @Nullable Response response,
                                                              String message) {
        if (isRedirect(status)) {
            // CONTRACT.md §12.1 rule 3: a 3xx is a NetworkError whatever its body carries.
            return fromHttpResponse(status, message, response);
        }
        OAuthProtocolError protocolError = oauth2ErrorBody(response);
        if (protocolError != null) {
            if (status == 429 && retryAfterSeconds(response) > 0) {
                // The server's own Retry-After, kept where the SDK exposes it on this error
                // (contract 1.65 §37.3: the 429 row exposes it).
                return new OAuthProtocolError(protocolError.error(), protocolError.errorDescription(),
                        retryAfterSeconds(response));
            }
            return protocolError;
        }
        return fromHttpStatus(status, message, response);
    }

    private static boolean isRedirect(int status) {
        return status >= 300 && status <= 399;
    }

    /**
     * Maps a failed device-grant poll (CONTRACT.md &sect;14.2): as {@link #fromOAuth2Response}
     * &mdash; so a {@code 5xx} is a transport failure whatever its body (rule 6) &mdash; except
     * that <em>any</em> {@code 429} is the rule-9 wait, decided by the status and not by the body
     * (contract 1.64, amended): an {@link OAuthProtocolError} {@code rate_limit_exceeded} holding
     * its delta-seconds {@code Retry-After}, even when the body names another code
     * ({@code slow_down}) or has none.
     *
     * @param status   the HTTP response status code
     * @param response the live response, or {@code null}
     * @param message  a human-readable description, used only on fall-through
     * @return the mapped exception, ready to throw
     */
    public static RuntimeException fromDevicePollResponse(int status, @Nullable Response response,
                                                          String message) {
        if (status == 429) {
            OAuthProtocolError body = oauth2ErrorBody(response);
            return new OAuthProtocolError("rate_limit_exceeded",
                    body == null ? null : body.errorDescription(), retryAfterSeconds(response));
        }
        return fromOAuth2Response(status, response, message);
    }

    /** Largest {@code Retry-After}, in seconds, a device poll keeps. */
    private static final long MAX_RETRY_AFTER_SECONDS = 86_400L;

    private static long retryAfterSeconds(@Nullable Response response) {
        String value = response == null ? null : response.header("Retry-After");
        if (value == null) {
            return 0;
        }
        try {
            // Clamped to a day: the loop adds it to an Instant, and a hostile value must reach the
            // deadline check (the typed expired_token) rather than overflow (C164-30).
            return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(0, Long.parseLong(value.trim())));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * Reads an {@code OAuth2ErrorResponse} body without consuming it: a JSON
     * object whose {@code error} is a non-empty string, with an optional
     * string {@code error_description}. {@code null} for anything else,
     * including a malformed body &mdash; a parse failure must never mask the
     * real status.
     */
    private static @Nullable OAuthProtocolError oauth2ErrorBody(@Nullable Response response) {
        if (response == null || response.body() == null) {
            return null;
        }
        try {
            String bodyString = response.peekBody(MAX_AUTHZ_BODY_PEEK_BYTES).string();
            if (bodyString.isBlank()) {
                return null;
            }
            JsonNode root = JSON.readTree(bodyString);
            JsonNode error = root.get("error");
            if (error == null || !error.isTextual() || error.asText().isEmpty()) {
                return null;
            }
            JsonNode description = root.get("error_description");
            return new OAuthProtocolError(error.asText(),
                    description != null && description.isTextual() ? description.asText() : null);
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    /**
     * Builds a {@link NetworkError} from a live {@code okhttp3.Response}.
     * This is the ONLY entry point through which a live {@code Response}
     * may become a {@link NetworkError} (single choke point, D-18) — every
     * other constructor path in this SDK accepts only an already-sanitized
     * {@code String} summary or no response at all.
     *
     * @param status   the HTTP response status code
     * @param message  a human-readable description of the failure
     * @param response the live response to redact and summarize, or {@code null}
     * @return a {@link NetworkError} carrying the redacted summary as its cause
     */
    public static NetworkError fromHttpResponse(int status, String message, @Nullable Response response) {
        String sanitizedSummary = sanitize(response);
        return new NetworkError(message, sanitizedSummary);
    }

    /**
     * Maps a gRPC status code to an {@link AuthError}/{@link AuthzError}/
     * {@link NetworkError} per CONTRACT.md &sect;2's gRPC status table:
     * UNAUTHENTICATED&rarr;AuthError, PERMISSION_DENIED&rarr;AuthzError,
     * everything else (UNAVAILABLE/DEADLINE_EXCEEDED/INTERNAL/
     * RESOURCE_EXHAUSTED/other)&rarr;NetworkError.
     *
     * @param code    the gRPC status code
     * @param message a human-readable description of the failure
     * @return the mapped exception, ready to throw
     */
    public static RuntimeException fromGrpcStatus(io.grpc.Status.Code code, String message) {
        return switch (code) {
            case UNAUTHENTICATED -> new AuthError(message);
            // gRPC PERMISSION_DENIED carries no response body to parse action/resource_id
            // from (unlike the HTTP 403/409 path), so this stays message-only.
            case PERMISSION_DENIED -> new AuthzError(message);
            default -> new NetworkError(message);
        };
    }

    /**
     * Redacts every header not on {@link #SAFE_HEADERS} (case-insensitively)
     * from {@code response}'s headers to a placeholder and returns a
     * lightweight, redacted {@code String} summary — never the live
     * {@code Response} object, whose {@code headers()} would still retain
     * the unredacted values.
     */
    private static @Nullable String sanitize(@Nullable Response response) {
        if (response == null) {
            return null;
        }
        Headers.Builder safe = new Headers.Builder();
        for (String name : response.headers().names()) {
            if (SAFE_HEADERS.contains(name.toLowerCase(Locale.ROOT))) {
                for (String value : response.headers().values(name)) {
                    safe.add(name, value);
                }
            } else {
                safe.add(name, REDACTED_HEADER);
            }
        }
        return "http status " + response.code() + ", headers: " + safe.build();
    }
}
