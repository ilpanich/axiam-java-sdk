package io.axiam.sdk.internal;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.ConflictError;
import io.axiam.sdk.errors.ErrorMapper;
import io.axiam.sdk.errors.FieldError;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.telemetry.TelemetryEvent;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.function.Function;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The one request path every CONTRACT.md &sect;27 management operation goes
 * through.
 *
 * <p>&sect;27.8 is explicit that the generated layer MUST sit on the SDK's
 * existing request path and MUST NOT build its own. That is what this class is:
 * 147 generated operations all funnel into {@link #send}, so they inherit
 * &sect;3 (CSRF), &sect;4 (the cookie jar), &sect;5 ({@code X-Tenant-ID}),
 * &sect;6 (TLS), &sect;16 (retry) and &sect;19 (telemetry) by construction
 * rather than by 147 opportunities to forget one — the first four because every
 * request goes through the same decorated {@link OkHttpClient}.
 *
 * <p>Internal plumbing. It is public only because the generated
 * {@code io.axiam.sdk.management} surface lives in another package; it is not
 * part of this SDK's supported API and may change without notice.
 */
public final class ManagementTransport {

    /** The media type every management request body is sent as. */
    private static final MediaType JSON_MEDIA = MediaType.get("application/json; charset=utf-8");

    /** Reads responses. Secrets deserialize into {@link Sensitive} normally. */
    private static final ObjectMapper READER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    /**
     * The ONE writer that serializes a {@link Sensitive} in the clear.
     *
     * <p>{@code Sensitive} is annotated to serialize as {@code "[SENSITIVE]"},
     * which is exactly right everywhere except the moment a secret is genuinely
     * being sent to the server — serializing a request body with the default
     * mapper would put the placeholder on the wire and the server would reject
     * a password nobody could ever get right.
     *
     * <p>Registering the exposing serializer on a single writer, rather than
     * giving fourteen request types a hand-written wire twin, keeps "a &sect;27
     * secret goes on the socket here" one greppable place (&sect;7 rule 4).
     */
    private static final ObjectMapper WIRE = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .registerModule(new com.fasterxml.jackson.databind.module.SimpleModule("refuse-unknown-values")
                    .setSerializerModifier(new RefuseUnknownValues()))
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .addMixIn(Sensitive.class, ExposeSensitiveMixin.class);

    /** The package whose open enums decode an unrecognised value as {@code UNKNOWN}. */
    private static final String MODELS_PACKAGE = "io.axiam.sdk.management.models";

    /**
     * CONTRACT.md &sect;29.2, &sect;31.2, &sect;32.2 ("MUST NOT send one it does not
     * know") and &sect;34.2 P12.2: an SDK refuses a value it does not know locally,
     * before sending &mdash; never as {@code ""}, never by leaving the refusal to the
     * server. A generated open enum decodes an unrecognised value as {@code UNKNOWN},
     * whose wire spelling is {@code ""}; on this writer, and only here, serializing it
     * throws. Every other rendering (toString, a log mapper) is unaffected.
     */
    private static final class RefuseUnknownValues
            extends com.fasterxml.jackson.databind.ser.BeanSerializerModifier {
        private static final long serialVersionUID = 1L;

        @Override
        @SuppressWarnings("unchecked")
        public com.fasterxml.jackson.databind.JsonSerializer<?> modifySerializer(
                com.fasterxml.jackson.databind.SerializationConfig config,
                com.fasterxml.jackson.databind.BeanDescription description,
                com.fasterxml.jackson.databind.JsonSerializer<?> serializer) {
            Class<?> type = description.getBeanClass();
            if (type.isEnum() && MODELS_PACKAGE.equals(type.getPackageName())) {
                return new UnknownRefusing((com.fasterxml.jackson.databind.JsonSerializer<Object>) serializer);
            }
            return serializer;
        }
    }

    /** Delegates every known constant; refuses {@code UNKNOWN}, naming the member. */
    private static final class UnknownRefusing extends com.fasterxml.jackson.databind.JsonSerializer<Object>
            implements com.fasterxml.jackson.databind.ser.ContextualSerializer {
        private final com.fasterxml.jackson.databind.JsonSerializer<Object> delegate;

        UnknownRefusing(com.fasterxml.jackson.databind.JsonSerializer<Object> delegate) {
            this.delegate = delegate;
        }

        @Override
        @SuppressWarnings("unchecked")
        public com.fasterxml.jackson.databind.JsonSerializer<?> createContextual(
                com.fasterxml.jackson.databind.SerializerProvider provider,
                com.fasterxml.jackson.databind.@Nullable BeanProperty property)
                throws com.fasterxml.jackson.databind.JsonMappingException {
            if (delegate instanceof com.fasterxml.jackson.databind.ser.ContextualSerializer contextual) {
                return new UnknownRefusing((com.fasterxml.jackson.databind.JsonSerializer<Object>)
                        contextual.createContextual(provider, property));
            }
            return this;
        }

        @Override
        public void serialize(Object value, com.fasterxml.jackson.core.JsonGenerator gen,
                              com.fasterxml.jackson.databind.SerializerProvider provider) throws IOException {
            if (value instanceof Enum<?> constant && "UNKNOWN".equals(constant.name())) {
                com.fasterxml.jackson.core.JsonStreamContext context = gen.getOutputContext();
                String field = context.getCurrentName();
                if (field == null && context.getParent() != null) {
                    field = context.getParent().getCurrentName(); // an item of a list member
                }
                throw new UnknownValueRefused(field == null ? "body" : field);
            }
            delegate.serialize(value, gen, provider);
        }
    }

    /** Carries the refused member's name out of Jackson's exception wrapping. */
    private static final class UnknownValueRefused extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String field;

        UnknownValueRefused(String field) {
            super(field, null, false, false);
            this.field = field;
        }
    }

    /**
     * Overrides {@code Sensitive}'s own {@code @JsonSerialize} for this writer.
     *
     * <p>A mixin rather than a module-registered serializer, because a
     * class-level annotation WINS over {@code SimpleModule.addSerializer} — the
     * first cut of this used a module, and the effect was that every password
     * and private key went to the server as the literal string
     * {@code "[SENSITIVE]"}. Jackson resolves a mixin's annotations ahead of the
     * target class's own, which is the documented way to say "not here".
     */
    @JsonSerialize(using = SensitiveExposer.class)
    private abstract static class ExposeSensitiveMixin {
    }

    /**
     * Renders a &sect;27 request body exactly as it goes on the socket.
     *
     * <p>Exposed rather than inlined into {@link #send} so the generated
     * sparse-body conformance test can assert &sect;27.4 rule 5 — a field you
     * did not set is <em>absent</em>, not sent as null — against the writer
     * that actually serializes it, rather than against a second mapper
     * configured to resemble it. A rule proved on a lookalike is not proved.
     *
     * @param operation the canonical {@code namespace.operation} name, for the error message
     * @param body the request body to encode; must not be {@code null}
     * @return the UTF-8 JSON bytes to send
     * @throws ValidationError if the body carries a value this SDK does not know
     *         (an open enum's {@code UNKNOWN}) &mdash; refused locally, nothing sent
     * @throws NetworkError if the body cannot be encoded
     */
    public static byte[] encodeBody(String operation, Object body) {
        try {
            return WIRE.writeValueAsBytes(body);
        } catch (IOException | RuntimeException e) {
            for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                if (cause instanceof UnknownValueRefused refused) {
                    throw LocalRefusal.of(operation, refused.field,
                            "a value this SDK does not know (decoded as UNKNOWN) is never sent; "
                            + "set a known value before writing it back (CONTRACT.md §34.2 P12.2)");
                }
            }
            if (e instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new NetworkError(operation + ": could not encode the request body: "
                    + e.getMessage(), e);
        }
    }

    private final OkHttpClient http;
    /**
     * {@link #http} with OkHttp's transparent connection-failure retry off, for every
     * write. CONTRACT.md &sect;34.2 P11: "MUST NOT be retried" (&sect;27.4 rule 8,
     * &sect;29.7, &sect;30.7, &sect;31.7, &sect;32's writes) includes the HTTP
     * library's own re-send after a dropped connection — with it on, a pooled
     * connection that fails after the server read a {@code PUT} sends the {@code PUT}
     * again. Built with {@code newBuilder()}, so it shares {@link #http}'s connection
     * pool, dispatcher, interceptors and authenticator.
     */
    private final OkHttpClient writeHttp;
    private final String baseUrl;
    private final SessionState session;
    private final TelemetryDispatcher telemetry;
    private final boolean retryEnabled;
    private final Runnable ensureOpen;
    private final @Nullable UUID actingTenant;
    /** The session an id of this request was taken from, or {@code null} for none (&sect;27.4 rule 3). */
    private final @Nullable Long madeUnder;

    /**
     * Builds the transport from the pieces its owning client already holds.
     *
     * @param http the client's decorated OkHttp client, which carries the
     *             &sect;3/&sect;4/&sect;5 interceptors every request must go through
     * @param baseUrl the client's base URL
     * @param session the client's session state, for the &sect;27.4 rule 1
     *                authentication precondition and the resolved identifiers
     * @param telemetry the client's &sect;19 dispatcher
     * @param retryEnabled whether the &sect;16 retry policy is on
     * @param ensureOpen the client's use-after-close check (&sect;18.1 rule 4)
     */
    public ManagementTransport(OkHttpClient http, String baseUrl, SessionState session,
                               TelemetryDispatcher telemetry, boolean retryEnabled,
                               Runnable ensureOpen) {
        this(http, baseUrl, session, telemetry, retryEnabled, ensureOpen, null);
    }

    /**
     * Builds the transport, additionally carrying the owning handle's acting tenant
     * (CONTRACT.md &sect;5.2 rule 1, contract 1.51).
     *
     * @param http the client's decorated OkHttp client, which carries the
     *             &sect;3/&sect;4/&sect;5 interceptors every request must go through
     * @param baseUrl the client's base URL
     * @param session the client's session state, for the &sect;27.4 rule 1
     *                authentication precondition and the resolved identifiers
     * @param telemetry the client's &sect;19 dispatcher
     * @param retryEnabled whether the &sect;16 retry policy is on
     * @param ensureOpen the client's use-after-close check (&sect;18.1 rule 4)
     * @param actingTenant the tenant this specific handle acts on, or {@code null}
     *                     when none was set — every request this transport sends is
     *                     tagged with it, and {@code AuthInterceptor} is what turns
     *                     the tag into the wire header
     */
    public ManagementTransport(OkHttpClient http, String baseUrl, SessionState session,
                               TelemetryDispatcher telemetry, boolean retryEnabled,
                               Runnable ensureOpen, @Nullable UUID actingTenant) {
        this.http = http;
        this.writeHttp = http.retryOnConnectionFailure()
                ? http.newBuilder().retryOnConnectionFailure(false).build()
                : http;
        this.baseUrl = baseUrl;
        this.session = session;
        this.telemetry = telemetry;
        this.retryEnabled = retryEnabled;
        this.ensureOpen = ensureOpen;
        this.actingTenant = actingTenant;
        this.madeUnder = null;
    }

    private ManagementTransport(ManagementTransport of, @Nullable Long madeUnder) {
        this.http = of.http;
        this.writeHttp = of.writeHttp;
        this.baseUrl = of.baseUrl;
        this.session = of.session;
        this.telemetry = of.telemetry;
        this.retryEnabled = of.retryEnabled;
        this.ensureOpen = of.ensureOpen;
        this.actingTenant = of.actingTenant;
        this.madeUnder = madeUnder;
    }

    /**
     * This transport for a request that names {@code id}: when the id was taken from the session,
     * the request goes out only under the credentials of that session (&sect;27.4 rule 3).
     *
     * @param id the id the request names
     * @return the transport to send that request with
     */
    public ManagementTransport under(ScopeId id) {
        Long from = id.generation();
        // generations only grow: when two ids are of different sessions, the earlier one is gone
        return from == null || (madeUnder != null && madeUnder <= from) ? this
                : new ManagementTransport(this, from);
    }

    /**
     * The client's deadline for one request; 30 seconds when its timeouts set none.
     *
     * @return the deadline in milliseconds
     */
    public long restoreLimitMillis() {
        long millis = SessionState.totalTimeoutMillis(http);
        return millis > 0 ? millis : 30_000L;
    }

    /**
     * Returns the session state this transport reads its context from.
     *
     * @return the owning client's session state
     */
    public SessionState session() {
        return session;
    }

    /**
     * Issues one management call and returns its parsed body.
     *
     * <p>Only {@code GET} is routed through the &sect;16 retry runner
     * (&sect;27.4 rule 8). No write here is retriable, not even the ones that
     * look idempotent — generating a certificate twice mints two, and rotating
     * a secret twice invalidates the one the caller already stored.
     *
     * @param operation the registry's namespace-qualified name, e.g. {@code "users.create"}
     * @param method the HTTP verb
     * @param pathTemplate the path with identifiers NOT substituted — the
     *                     &sect;19.1 telemetry label, which must not carry identifiers
     * @param path the same path with identifiers substituted, ready to send
     * @param query the query parameters; entries with a {@code null} value are dropped
     * @param body the request body, or {@code null} for a bodyless request
     * @return the parsed response body, or {@code null} for a 204
     * @throws AuthError when there is no active session (&sect;27.4 rule 1)
     * @throws NotFoundError on 404
     * @throws ConflictError on 409
     * @throws ValidationError on 400 or 422
     * @throws NetworkError on a transport failure or any other unsuccessful status
     */
    public @Nullable JsonNode send(String operation, String method, String pathTemplate,
                                   String path, Map<String, @Nullable String> query,
                                   @Nullable Object body) {
        return exchange(operation, method, pathTemplate, path, query, body, true,
                response -> readBody(operation, response));
    }

    /**
     * As {@link #send}, for an operation the registry marks {@code authenticated: false}
     * (&sect;27.4 rule 1): without a session it goes out with no session credential.
     *
     * @param operation the registry operation
     * @param method the HTTP verb
     * @param pathTemplate the telemetry label
     * @param path the path to send
     * @param query the query parameters
     * @param body the request body, or {@code null}
     * @return the parsed body, or {@code null}
     */
    public @Nullable JsonNode sendPublic(String operation, String method, String pathTemplate,
                                         String path, Map<String, @Nullable String> query,
                                         @Nullable Object body) {
        return exchange(operation, method, pathTemplate, path, query, body, false,
                response -> readBody(operation, response));
    }

    /**
     * As {@link #send}, for an operation whose answer is data for the caller (&sect;27.8, "Raw
     * bodies"): the body is returned exactly as received. It is never retried by &sect;16: the
     * download link is spent once the server has answered, and a second request would report a
     * {@code 404} in place of the cause.
     *
     * @param operation the registry operation
     * @param method the HTTP verb
     * @param pathTemplate the telemetry label
     * @param path the path to send
     * @param query the query parameters
     * @param body the request body, or {@code null}
     * @return the response body, empty when there is none
     */
    public byte[] sendBytes(String operation, String method, String pathTemplate, String path,
                            Map<String, @Nullable String> query, @Nullable Object body) {
        ensureOpen.run();
        requireSession(operation);
        return attempt(operation, method, pathTemplate, path, query, body, 1, onceClient(), false, response -> {
            try {
                return response.body().bytes();
            } catch (IOException e) {
                throw new NetworkError(operation + ": the server's answer broke off",
                        new IOException(e.getClass().getSimpleName()));
            }
        });
    }

    /**
     * As {@link #send}, for a {@code GET} that spends a single-use token in its URL
     * (&sect;16.2): sent once, and no transport error quotes the URL.
     *
     * @param operation the registry operation
     * @param method the HTTP verb
     * @param pathTemplate the telemetry label
     * @param path the path to send
     * @param query the query parameters
     * @param body the request body, or {@code null}
     */
    public void sendOnce(String operation, String method, String pathTemplate, String path,
                         Map<String, @Nullable String> query, @Nullable Object body) {
        ensureOpen.run();
        requireSession(operation);
        attempt(operation, method, pathTemplate, path, query, body, 1, onceClient(), false,
                response -> readBody(operation, response));
    }

    /**
     * As {@link #sendOnce}, for an operation the registry marks {@code authenticated: false}
     * (&sect;27.4 rule 1): without a session it goes out with no session credential.
     *
     * @param operation the registry operation
     * @param method the HTTP verb
     * @param pathTemplate the telemetry label
     * @param path the path to send
     * @param query the query parameters
     * @param body the request body, or {@code null}
     */
    public void sendPublicOnce(String operation, String method, String pathTemplate, String path,
                               Map<String, @Nullable String> query, @Nullable Object body) {
        ensureOpen.run();
        attempt(operation, method, pathTemplate, path, query, body, 1, onceClient(), withoutSession(),
                response -> readBody(operation, response));
    }

    private boolean withoutSession() {
        return session.refreshableAccessToken() == null && !session.hasAdoptedAccessToken();
    }

    /**
     * A client that sends a request once. OkHttp re-sends a 503 that says
     * {@code Retry-After: 0} by itself, so that header is dropped.
     */
    private OkHttpClient onceClient() {
        return writeHttp.newBuilder().addNetworkInterceptor(chain -> {
            Response answer = chain.proceed(chain.request());
            return answer.code() == 503 ? answer.newBuilder().removeHeader("Retry-After").build() : answer;
        }).build();
    }

    private <T> T exchange(String operation, String method, String pathTemplate, String path,
                           Map<String, @Nullable String> query, @Nullable Object body,
                           boolean authenticated, Function<Response, T> read) {
        ensureOpen.run();
        boolean anonymous = !authenticated && withoutSession();
        if (!anonymous) {
            requireSession(operation);
        }

        if (!"GET".equals(method)) {
            return attempt(operation, method, pathTemplate, path, query, body, 1, writeHttp, anonymous, read);
        }
        // §9 rule 8: a retry waiting out its backoff does not go out under another session
        return OperationPin.run(() -> Retry.withRetry(
                retryEnabled ? Retry.DEFAULT_MAX_ATTEMPTS : 1,
                n -> {
                    try {
                        ensureOpen.run();
                    } catch (NetworkError closed) {
                        // close() during a backoff abandons the retry like any change of session
                        throw new AuthError("the client was closed; the retry is abandoned");
                    }
                    return attempt(operation, method, pathTemplate, path, query, body, n, http, anonymous, read);
                },
                e -> e instanceof NetworkError && !(e instanceof ValidationError),
                telemetry,
                operation));
    }

    /**
     * Refuses a management call with no session (&sect;27.4 rule 1).
     *
     * <p>Letting the request go out trades a clear local error for a 401 the
     * caller must then interpret, two indirections from the actual mistake.
     *
     * @param operation the registry operation being attempted
     * @throws AuthError when no access token is present
     */
    private void requireSession(String operation) {
        // refreshable, not cached: an expired access cookie is renewed by the 401 it leads to
        if (session.refreshableAccessToken() == null) {
            throw new AuthError(operation
                    + ": no active session — call login() before using the management API");
        }
    }

    /** One &sect;16 attempt, with its &sect;19 request pair. */
    private <T> T attempt(String operation, String method, String pathTemplate,
                                       String path, Map<String, @Nullable String> query,
                                       @Nullable Object body, int attemptNumber,
                                       OkHttpClient client, boolean anonymous,
                                       Function<Response, T> read) {
        HttpUrl.Builder url = HttpUrl.get(baseUrl + path).newBuilder();
        // TreeMap so the encoded query is stable run to run, which makes a
        // failing request reproducible from its telemetry.
        for (Map.Entry<String, @Nullable String> entry : new TreeMap<>(query).entrySet()) {
            if (entry.getValue() != null) {
                url.addQueryParameter(entry.getKey(), entry.getValue());
            }
        }

        Request.Builder request = new Request.Builder().url(url.build());
        if (anonymous) {
            // Neither bearer nor cookie, and so no refresh on a 401.
            request.tag(Detached.class, new Detached()).header("X-Tenant-Id", session.tenantId());
        }
        if (madeUnder != null) {
            SessionTag pinned = OperationPin.tag(session, madeUnder);
            request.tag(SessionTag.class, pinned != null ? pinned : new SessionTag(madeUnder, true));
        }
        if (body == null) {
            request.method(method, "GET".equals(method) || "DELETE".equals(method)
                    ? null : RequestBody.create(new byte[0], (okhttp3.MediaType) null));
        } else {
            byte[] payload = encodeBody(operation, body);
            request.method(method, RequestBody.create(payload, JSON_MEDIA));
            // §5.2 rule 4: a request carrying current_password or a single-use
            // proof is sent once. A 401 there is a
            // wrong password, which a refresh does not cure and which counts toward lockout.
            if (carriesSingleUseProof(payload)) {
                request.tag(NoReplayTag.class, new NoReplayTag());
            }
        }
        // CONTRACT.md §5.2 rule 1 (contract 1.51): tagged only when this handle was
        // built/rebound with one — AuthInterceptor reads the tag and adds
        // X-Axiam-Tenant; a management call from a handle with none carries no such
        // tag and the header stays byte-for-byte absent, as it always was.
        if (actingTenant != null) {
            request.tag(ActingTenantTag.class, new ActingTenantTag(actingTenant));
        }

        // §19.1: the label is the TEMPLATE, never the substituted path — a
        // label carrying a tenant's user identifiers is a cardinality explosion
        // and a disclosure at once.
        TelemetryDispatcher.Span span = telemetry.startRequest(
                operation, method, pathTemplate, attemptNumber);

        try (Response response = execute(operation, client, request.build())) {
            if (!response.isSuccessful()) {
                span.end(response.code(), TelemetryEvent.Outcome.FAILURE);
                throw mapFailure(operation, response);
            }
            span.end(response.code(), TelemetryEvent.Outcome.SUCCESS);
            return read.apply(response);
        }
    }

    private static boolean carriesSingleUseProof(byte[] payload) {
        try {
            JsonNode body = WIRE.readTree(payload);
            return body.has("current_password") || body.has("step_up_token") || body.has("factor_proof");
        } catch (IOException e) {
            throw new IllegalStateException("an encoded request body does not read back", e);
        }
    }

    private Response execute(String operation, OkHttpClient client, Request request) {
        try {
            // A write goes out exactly once, a dropped connection included (§34.2 P11);
            // a GET keeps OkHttp's transparent retry under §16's own runner.
            return client.newCall(request).execute();
        } catch (IOException e) {
            // Only a download has its own client: its path holds the token, and the library's
            // text can quote the URL.
            if (client != http && client != writeHttp) {
                throw new NetworkError(operation + ": the request failed or its answer broke off",
                        new IOException(e.getClass().getSimpleName()));
            }
            throw new NetworkError(operation + ": request failed: " + e.getMessage(), e);
        }
    }

    private @Nullable JsonNode readBody(String operation, Response response) {
        if (response.code() == 204) {
            return null;
        }
        try {
            byte[] raw = response.body().bytes();
            return raw.length == 0 ? null : READER.readTree(raw);
        } catch (IOException e) {
            // The parser's own message quotes the body, which may hold a secret or an address.
            throw new NetworkError(operation + ": could not parse the server's response",
                    new IOException(e.getClass().getSimpleName()));
        }
    }

    /**
     * Maps a failed management response onto the &sect;2 taxonomy.
     *
     * <p>Delegates to the shared {@link ErrorMapper} for everything &sect;27
     * does not classify, so the two mappers cannot drift: this method's whole
     * job is the three statuses &sect;27.4 rule 7 names, and 404 is the one
     * &sect;2 genuinely lacks.
     */
    private RuntimeException mapFailure(String operation, Response response) {
        String peeked = peek(response);
        String detail = describe(peeked);
        return switch (response.code()) {
            case 404 -> new NotFoundError(operation,
                    operation + ": not found (or not visible to this tenant)" + detail,
                    textMember(peeked, "error"));
            case 409 -> new ConflictError(operation, operation + ": conflict" + detail,
                    reasonCode(peeked));
            case 400, 422 -> new ValidationError(operation, response.code(),
                    operation + ": request rejected" + detail, parseFieldErrors(peeked));
            default -> ErrorMapper.fromHttpStatus(response.code(), operation + detail, response);
        };
    }

    /**
     * The {@code reason_code} of a 409 body (CONTRACT.md &sect;36.4), verbatim, or {@code null}
     * when the body is not JSON or names none. Never read out of {@code message}.
     */
    private static @Nullable String reasonCode(String body) {
        return textMember(body, "reason_code");
    }

    /** A string member of an error body, or {@code null} when the body is not JSON or lacks it. */
    private static @Nullable String textMember(String body, String member) {
        if (body.isEmpty()) {
            return null;
        }
        try {
            JsonNode code = READER.readTree(body).path(member);
            return code.isTextual() ? code.asText() : null;
        } catch (IOException e) {
            return null;
        }
    }

    /** At most a few KB of an error body is needed to explain the refusal. */
    private static String peek(Response response) {
        try {
            ResponseBody responseBody = response.peekBody(8192);
            return responseBody.string();
        } catch (IOException e) {
            return "";
        }
    }

    private static String describe(String body) {
        if (body.isEmpty()) {
            return "";
        }
        try {
            JsonNode node = READER.readTree(body);
            if (node.hasNonNull("message")) {
                return ": " + node.get("message").asText();
            }
            if (node.hasNonNull("error")) {
                return ": " + node.get("error").asText();
            }
            return "";
        } catch (IOException e) {
            return ": " + (body.length() > 200 ? body.substring(0, 200) : body);
        }
    }

    /**
     * Pulls field-level detail out of an error body, on a best-effort basis.
     *
     * <p>Two shapes are recognised — an array of {@code {field, message}} and
     * an object keyed by field name. A body in neither shape yields no fields
     * rather than an error: failing to parse an error body would replace a
     * useful message with a useless one.
     */
    private static List<FieldError> parseFieldErrors(String body) {
        List<FieldError> out = new ArrayList<>();
        if (body.isEmpty()) {
            return out;
        }
        JsonNode errors;
        try {
            errors = READER.readTree(body).path("errors");
        } catch (IOException e) {
            return out;
        }
        if (errors.isArray()) {
            for (JsonNode item : errors) {
                if (item.hasNonNull("field")) {
                    out.add(new FieldError(item.get("field").asText(),
                            item.path("message").asText("")));
                }
            }
            return out;
        }
        if (errors.isObject()) {
            errors.properties().stream()
                    .filter(e -> e.getValue().isTextual())
                    .sorted(Map.Entry.comparingByKey())
                    .forEach(e -> out.add(new FieldError(e.getKey(), e.getValue().asText())));
        }
        return out;
    }

    /**
     * Returns the mapper used to read management responses.
     *
     * @return the response {@link ObjectMapper}, for the generated layer to
     *         convert a {@link JsonNode} into a model
     */
    public static ObjectMapper reader() {
        return READER;
    }

    /** Serializes a {@link Sensitive} as its raw value, for outbound bodies only. */
    private static final class SensitiveExposer
            extends com.fasterxml.jackson.databind.ser.std.StdSerializer<Sensitive> {

        SensitiveExposer() {
            super(Sensitive.class);
        }

        @Override
        public void serialize(Sensitive value, com.fasterxml.jackson.core.JsonGenerator gen,
                              com.fasterxml.jackson.databind.SerializerProvider provider)
                throws IOException {
            gen.writeString(value.expose());
        }
    }
}
