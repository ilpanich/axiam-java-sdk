package io.axiam.sdk.ssf;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.jwk.JWK;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.errors.AuthError;
import io.axiam.sdk.errors.AuthzError;
import io.axiam.sdk.errors.ConflictError;
import io.axiam.sdk.errors.ErrorMapper;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.errors.NotFoundError;
import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.internal.HttpsOnly;
import io.axiam.sdk.internal.JwsKeys;
import io.axiam.sdk.internal.LocalRefusal;
import io.axiam.sdk.internal.Sessionless;
import io.axiam.sdk.internal.StatusRetry;
import io.axiam.sdk.internal.TelemetryDispatcher;
import io.axiam.sdk.internal.TimeClaims;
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
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * The SSF receiver helper (CONTRACT.md &sect;32.7): verifies Security Event
 * Tokens and polls a stream.
 *
 * <p>Built over an {@link AxiamClient}: its &sect;6 TLS policy fetches the JWKS,
 * its base URL is the transmitter root {@link #poll} calls, and its &sect;16
 * setting decides whether {@link #poll} retries. Neither operation carries the
 * client's session (no cookie, no SDK access token, no redirect followed).
 *
 * <pre>{@code
 * SsfReceiver receiver = new SsfReceiver(client, SsfReceiverConfig
 *         .builder(issuer, audience, SsfKeySource.jwksUri(issuer + "/oauth2/jwks"))
 *         .accessTokenProvider(() -> client.loginClientCredentials("ssf.manage", null, null).accessToken())
 *         .build());
 * SecurityEvent event = receiver.verifySet(pushedBody);   // push (RFC 8935)
 * SsfPollResult page = receiver.poll(streamId, SsfPollOptions.none());  // poll (RFC 8936)
 * }</pre>
 */
public final class SsfReceiver {

    /**
     * The once-a-minute limit (&sect;32.7 step 4, &sect;34.2 P6): it counts every
     * unknown-{@code kid} refetch and every failed fetch, never a successful fill.
     */
    private static final long FORCED_REFETCH_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(60);

    /**
     * How long a fetched JWKS is used before an ordinary refresh &mdash; within the
     * ten minutes &sect;34.2 P6 allows (contract 1.60).
     */
    private static final long JWKS_TTL_NANOS = TimeUnit.SECONDS.toNanos(300);

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");

    private final OkHttpClient http;
    private final String baseUrl;
    private final boolean retryEnabled;
    private final TelemetryDispatcher telemetry;
    private final SsfReceiverConfig config;

    /** Guards the key cache below. */
    private final Object keyLock = new Object();
    private @Nullable String jwksUri;
    private @Nullable Map<String, JWK> keys;
    private long keysFetchedAt;
    /** When the last fetch the once-a-minute limit counts was made. */
    private long lastCountedFetch;
    private boolean countedFetchMade;
    /** The fetch under way, if any; guarded by {@code keyLock}. */
    private @Nullable CompletableFuture<Map<String, JWK>> flight;

    /**
     * Builds a receiver over {@code client}'s transport.
     *
     * @param client the client whose TLS policy, base URL, retry setting and telemetry hook are used
     * @param config the receiver configuration
     */
    public SsfReceiver(AxiamClient client, SsfReceiverConfig config) {
        this.http = Sessionless.of(client.okHttpClient());
        this.baseUrl = client.baseUrl();
        this.retryEnabled = client.retryEnabled();
        // §16.5: poll's retries are reported to the client's own §19 hook.
        this.telemetry = new TelemetryDispatcher(client.telemetryHook());
        this.config = Objects.requireNonNull(config, "config");
        HttpsOnly.require(config.keySource().url(), config.keySource().isDiscovery() ? "discovery_url" : "jwks_uri");
    }

    @Override
    public String toString() {
        return "SsfReceiver[" + config + "]";
    }

    // ------------------------------------------------------------------
    // verifySet
    // ------------------------------------------------------------------

    /**
     * Verifies one compact SET (CONTRACT.md &sect;32.7), in this order, refusing
     * at the first failure with the {@link SetFailureReason} in brackets:
     *
     * <ol>
     *   <li>three base64url parts, a JSON header and payload object [{@code malformed}];</li>
     *   <li>{@code typ} {@code secevent+jwt} or {@code application/secevent+jwt}, any case [{@code invalid_type}];</li>
     *   <li>{@code alg} exactly {@code EdDSA} or {@code ES384}, as the key's type says
     *       [{@code invalid_key}];</li>
     *   <li>the {@code kid} in the configured JWKS &mdash; on a miss, one refetch, at most once a
     *       minute [{@code invalid_key}];</li>
     *   <li>the signature [{@code invalid_key}];</li>
     *   <li>{@code iss} equal to the configured issuer [{@code invalid_issuer}];</li>
     *   <li>{@code aud} equal to, or an array containing, the audience [{@code invalid_audience}];</li>
     *   <li>no {@code exp}, no {@code sub}; a non-empty string {@code jti}, a numeric {@code iat}, an
     *       object {@code sub_id}; exactly one {@code events} member [{@code invalid_request}];</li>
     *   <li>a {@code jti} not seen within the replay window [{@code replayed}] &mdash; recorded only
     *       once steps 1&ndash;8 passed.</li>
     * </ol>
     *
     * <p><strong>A SET that verifies has been recorded</strong>: verifying it again
     * is {@code replayed}. Acknowledge a polled SET once you have processed it. A
     * push endpoint answers a refusal with {@code 400} and
     * {@link SetErr#fromReason(SetFailureReason)}. No {@code jwk} or {@code x5c}
     * header member is ever honoured.
     *
     * @param set the compact SET
     * @return the verified event
     * @throws SetVerificationError when the SET is refused
     * @throws NetworkError when the JWKS (or the configuration document) could not be fetched, or
     *         the {@link ReplayStore} could not answer &mdash; neither is a verdict on the SET, which
     *         stays unrecorded (&sect;34.2 P3, P4)
     */
    public SecurityEvent verifySet(String set) {
        return record(verify(set, null));
    }

    private static SetVerificationError refuse(SetFailureReason reason, String detail) {
        return new SetVerificationError(reason, detail);
    }

    private static @Nullable ObjectNode b64Json(String part) {
        try {
            JsonNode node = MAPPER.readTree(Base64.getUrlDecoder().decode(part));
            return node instanceof ObjectNode object ? object : null;
        } catch (IllegalArgumentException | IOException e) {
            return null;
        }
    }

    private SecurityEvent verify(String set, @Nullable String expectedJti) {
        // 1.
        String[] parts = set.split("\\.", -1);
        if (parts.length != 3) {
            throw refuse(SetFailureReason.MALFORMED, "not three base64url parts");
        }
        try {
            Base64.getUrlDecoder().decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw refuse(SetFailureReason.MALFORMED, "the signature part is not base64url");
        }
        ObjectNode header = b64Json(parts[0]);
        ObjectNode claims = b64Json(parts[1]);
        if (header == null || claims == null) {
            throw refuse(SetFailureReason.MALFORMED, "header or payload is not a JSON object");
        }
        // 2.
        String typ = header.path("typ").isTextual() ? header.get("typ").asText() : "";
        if (!typ.equalsIgnoreCase("secevent+jwt") && !typ.equalsIgnoreCase("application/secevent+jwt")) {
            throw refuse(SetFailureReason.INVALID_TYPE, "typ is not secevent+jwt");
        }
        // 3.
        if (!header.path("alg").isTextual() || !JwsKeys.listed(header.get("alg").asText())) {
            throw refuse(SetFailureReason.INVALID_KEY, "alg is not EdDSA or ES384");
        }
        // 4.
        if (!header.path("kid").isTextual()) {
            throw refuse(SetFailureReason.INVALID_KEY, "no kid");
        }
        JWK key = keyFor(header.get("kid").asText());
        if (key == null) {
            throw refuse(SetFailureReason.INVALID_KEY, "no key for kid in the JWKS");
        }
        // 5.
        boolean valid;
        try {
            valid = JwsKeys.verify(JWSObject.parse(set), key);
        } catch (ParseException | JOSEException | RuntimeException e) {
            valid = false;
        }
        if (!valid) {
            throw refuse(SetFailureReason.INVALID_KEY, "signature does not verify");
        }
        // 6.
        String iss = claims.path("iss").isTextual() ? claims.get("iss").asText() : "";
        if (!iss.equals(config.issuer())) {
            throw refuse(SetFailureReason.INVALID_ISSUER, "iss is not the configured issuer");
        }
        // 7.
        JsonNode aud = claims.path("aud");
        boolean audOk = false;
        if (aud.isTextual()) {
            audOk = aud.asText().equals(config.audience());
        } else if (aud.isArray()) {
            for (JsonNode a : aud) {
                audOk |= a.isTextual() && a.asText().equals(config.audience());
            }
        }
        if (!audOk) {
            throw refuse(SetFailureReason.INVALID_AUDIENCE, "aud does not name this receiver");
        }
        // 8.
        if (claims.has("exp") || claims.has("sub")) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "a SET carries no exp and no sub");
        }
        JsonNode jtiNode = claims.path("jti");
        if (!jtiNode.isTextual() || jtiNode.asText().isEmpty()) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "no jti");
        }
        JsonNode iat = claims.path("iat");
        // §10.1 "Time claims" (contract 1.75): a fraction is allowed and rounds up.
        if (!iat.isNumber() || !TimeClaims.isNumericDate(iat.numberValue())) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "no numeric iat");
        }
        long issuedAt = (long) Math.ceil(iat.doubleValue());
        // §32.7: an nbf, where present, is honoured with the same 300 s.
        JsonNode nbf = claims.path("nbf");
        if (claims.has("nbf") && (!nbf.isNumber() || !TimeClaims.isNumericDate(nbf.numberValue())
                || Math.ceil(nbf.doubleValue()) > config.clock().instant().getEpochSecond()
                        + SsfReceiverConfig.MAX_IAT_AHEAD.toSeconds())) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "the SET is not yet valid (nbf)");
        }
        // §32.7 (contract 1.75, H-116): the replay store forgets a jti after the window, so a SET
        // older than that could be played again. Refused before the jti is recorded.
        long now = config.clock().instant().getEpochSecond();
        if (issuedAt < now - Math.min(config.replayWindow().toSeconds(), Long.MAX_VALUE / 2)) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "iat is older than the replay window");
        }
        if (issuedAt > now + SsfReceiverConfig.MAX_IAT_AHEAD.toSeconds()) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "iat is too far in the future");
        }
        JsonNode subId = claims.path("sub_id");
        if (!subId.isObject()) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "no sub_id object");
        }
        JsonNode events = claims.path("events");
        if (!events.isObject() || events.size() != 1) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "events must have exactly one member");
        }
        String jti = jtiNode.asText();
        if (expectedJti != null && !expectedJti.equals(jti)) {
            throw refuse(SetFailureReason.INVALID_REQUEST, "the poll key is not the SET's jti");
        }
        Map.Entry<String, JsonNode> event = events.properties().iterator().next();
        // Step 9 is record(), run once every SET of a poll has passed steps 1–8.
        return new SecurityEvent(jti, issuedAt, iss, aud.deepCopy(),
                claims.path("txn").isTextual() ? claims.get("txn").asText() : null,
                event.getKey(), event.getValue().deepCopy(), subId.deepCopy());
    }

    /**
     * Step 9: records {@code event}'s {@code jti}, or refuses it as {@code replayed}.
     * A store that cannot answer is no verdict, and never an acceptance (&sect;34.2 P3, P4):
     * what it throws reaches the caller as a {@link NetworkError} (a {@code NetworkError},
     * {@code AuthError} or {@code AuthzError} it threw itself passes through), with no reason code.
     */
    private SecurityEvent record(SecurityEvent event) {
        boolean first;
        try {
            first = config.replayStore().checkAndRecord(event.jti(), retention(config.replayWindow()));
        } catch (NetworkError | AuthzError e) {
            throw e; // already a §2 type: not a verdict on the SET
        } catch (SetVerificationError e) {
            // A store has no business refusing a SET; whatever it threw, it did not answer.
            throw new NetworkError("the replay store could not answer", e);
        } catch (AuthError e) {
            throw e;
        } catch (RuntimeException e) {
            // §34.2 P3/P4: a store that cannot answer is no verdict. It is never read as
            // "replayed" (which a poll acknowledges) and never as "first seen" (accepted); the
            // SET stays unjudged and unrecorded, and the failure is the §2 NetworkError.
            throw new NetworkError("the replay store could not answer", e);
        }
        if (!first) {
            throw refuse(SetFailureReason.REPLAYED, "jti already seen");
        }
        return event;
    }

    /**
     * How long a {@code jti} is recorded: the window, plus the {@code iat} allowance twice over, so
     * that a SET dated ahead is still remembered for as long as its {@code iat} is acceptable.
     */
    private static Duration retention(Duration window) {
        Duration margin = SsfReceiverConfig.MAX_IAT_AHEAD.multipliedBy(2);
        return window.getSeconds() > Long.MAX_VALUE - margin.getSeconds() ? window : window.plus(margin);
    }

    // ------------------------------------------------------------------
    // Keys
    // ------------------------------------------------------------------

    /**
     * The key for {@code kid}: from the cache; on a miss, one forced refetch,
     * at most once per minute across every lookup; {@code null} when still
     * missing. Lookups that need a fetch at the same time join one flight, which
     * runs on a thread of its own: an interrupted caller neither fails it nor
     * opens the limit (CONTRACT.md &sect;32.7, contract 1.77).
     */
    private @Nullable JWK keyFor(String kid) {
        CompletableFuture<Map<String, JWK>> running;
        synchronized (keyLock) {
            long now = System.nanoTime();
            boolean limited = countedFetchMade && now - lastCountedFetch < FORCED_REFETCH_INTERVAL_NANOS;
            boolean expired = keys == null || now - keysFetchedAt > JWKS_TTL_NANOS;
            if (!expired) {
                JWK key = keys.get(kid);
                if (key != null || flight == null && limited) {
                    return key;
                }
            }
            if (flight == null) {
                // §34.2 P6 (contract 1.60): a fill, or a refresh of an expired cache, that
                // succeeds is not counted; one that fails is, so a JWKS outage costs one
                // fetch a minute rather than one per SET. Within the minute after it the SET
                // gets no fetch and no verdict. The one refetch an unknown kid triggers counts
                // whether or not it succeeds; when it fails the cached keys stay in use.
                if (expired && limited) {
                    throw new NetworkError("the JWKS fetch failed less than a minute ago; not "
                            + "fetching it again yet (CONTRACT.md §34.2 P6)");
                }
                if (!expired) {
                    countedFetchMade = true;
                    lastCountedFetch = now;
                }
                flight = startFetch(expired, now);
            }
            running = flight;
        }
        try {
            return running.get().get(kid);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NetworkError("interrupted while waiting for the JWKS fetch", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof RuntimeException failure) {
                throw failure;
            }
            throw new NetworkError("the JWKS fetch failed", e);
        }
    }

    /** Called with {@code keyLock} held. */
    private CompletableFuture<Map<String, JWK>> startFetch(boolean countFailure, long startedAt) {
        CompletableFuture<Map<String, JWK>> done = new CompletableFuture<>();
        Thread thread = new Thread(() -> {
            try {
                Map<String, JWK> fetched = fetchKeys();
                synchronized (keyLock) {
                    keys = fetched;
                    keysFetchedAt = startedAt;
                    flight = null;
                }
                done.complete(fetched);
            } catch (Throwable failure) {
                synchronized (keyLock) {
                    if (countFailure) {
                        countedFetchMade = true;
                        lastCountedFetch = startedAt;
                    }
                    flight = null;
                }
                done.completeExceptionally(failure);
            }
        }, "axiam-ssf-jwks");
        thread.setDaemon(true);
        thread.start();
        return done;
    }

    private Map<String, JWK> fetchKeys() {
        if (jwksUri == null) {
            jwksUri = config.keySource().isDiscovery()
                    ? discoverJwksUri(config.keySource().url())
                    : config.keySource().url();
        }
        JsonNode document = getJson(HttpsOnly.require(jwksUri, "jwks_uri"), "JWKS");
        JsonNode entries = document.path("keys");
        if (!entries.isArray()) {
            throw new NetworkError("the JWKS document could not be parsed: no keys array", (String) null);
        }
        Map<String, JWK> out = new HashMap<>();
        for (JsonNode entry : entries) {
            JWK key = JwsKeys.parse(entry);
            if (key != null && key.getKeyID() != null) {
                out.put(key.getKeyID(), key);
            }
        }
        return out;
    }

    private String discoverJwksUri(String discoveryUrl) {
        JsonNode doc = getJson(HttpsOnly.require(discoveryUrl, "discovery_url"), "SSF configuration");
        if (!doc.path("issuer").isTextual() || !doc.get("issuer").asText().equals(config.issuer())) {
            throw new NetworkError("the SSF configuration's issuer is not the configured issuer");
        }
        if (!doc.path("jwks_uri").isTextual()) {
            throw new NetworkError("the SSF configuration carries no jwks_uri");
        }
        return doc.get("jwks_uri").asText();
    }

    private JsonNode getJson(HttpUrl url, String what) {
        Request request = new Request.Builder().url(url).get().header("Accept", "application/json").build();
        try (Response response = http.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw ErrorMapper.fromHttpResponse(response.code(), what + " fetch failed", response);
            }
            return MAPPER.readTree(response.body().string());
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            // The parser's own message quotes the answer.
            throw new NetworkError(what + " fetch failed: the answer is not JSON",
                    new IOException(e.getClass().getSimpleName()));
        } catch (IOException e) {
            throw new NetworkError(what + " fetch failed: " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------
    // poll
    // ------------------------------------------------------------------

    /**
     * Polls the stream's RFC 8936 endpoint, {@code {root}/ssf/v1/poll/{stream_id}}
     * (CONTRACT.md &sect;32.7), with a bearer from the configured
     * {@code accessTokenProvider}, and verifies every SET it returns.
     *
     * <p>{@code ack} and {@code setErrs} are sent exactly as given; a member left
     * unset is not sent, so {@link SsfPollOptions#none()} sends {@code {}}.
     * <strong>Nothing is acknowledged on your behalf</strong>: acknowledge, on the
     * next call, the {@code jti}s you processed, and pass each refused one in
     * {@code setErrs} ({@link SetErr#fromReason(SetFailureReason)}) &mdash; except a
     * {@code replayed} one, which this receiver accepted earlier: acknowledge that
     * (&sect;34.2 P2). A SET you neither acknowledge nor refuse is re-offered, and
     * &mdash; having been recorded when it verified &mdash; then reads as
     * {@code replayed}.
     *
     * <p><strong>A {@code jti} this call does not return is never recorded</strong>
     * (&sect;34.2 P1). Every SET of the batch is checked (steps 1&ndash;8) before any is
     * recorded, so a JWKS or discovery fetch that fails raises that
     * {@code NetworkError} having recorded nothing, and the transmitter offers the
     * whole batch again. A replay store that cannot answer raises a {@link NetworkError}
     * when nothing was recorded yet; part-way through, the SETs already recorded
     * are returned and the rest are listed in {@link SsfPollResult#unjudged()},
     * unrecorded &mdash; neither acknowledge nor refuse those.
     *
     * <p>Retried per &sect;16 on a transport failure, a {@code 5xx}, a
     * {@code 408} or a {@code 429}; never on another {@code 4xx}, which maps as
     * the management surface maps it ({@code 400} &rarr; {@code ValidationError},
     * {@code 404} &rarr; {@code NotFoundError}, {@code 401} &rarr;
     * {@code AuthError}, {@code 403} &rarr; {@code AuthzError}). A SET that is
     * not a string, or whose verified {@code jti} differs from the key it came
     * under, is refused; a JWKS fetch failure aborts the poll with that error,
     * recording nothing, rather than refusing SETs it could not judge.
     *
     * @param streamId the stream's id
     * @param options  what to send
     * @return the verified events, whether more are held, and the refused SETs
     * @throws AuthError when no access token provider is configured (no request sent)
     */
    public SsfPollResult poll(String streamId, SsfPollOptions options) {
        Objects.requireNonNull(streamId, "streamId");
        Objects.requireNonNull(options, "options");
        // Empty, "." and ".." would be dropped or climbed by URL normalisation: another route.
        if (streamId.isEmpty() || ".".equals(streamId) || "..".equals(streamId)) {
            throw LocalRefusal.of("ssf.poll", "stream_id",
                    "a path parameter must not be empty, \".\" or \"..\"");
        }
        if (config.accessTokenProvider() == null) {
            throw new AuthError("ssf.poll needs an accessTokenProvider (a client-credentials token "
                    + "with ssf.manage; CONTRACT.md §32.7)");
        }
        HttpUrl base = HttpUrl.parse(baseUrl);
        if (base == null) {
            throw new NetworkError("the client's base URL is not a valid URL");
        }
        HttpUrl url = base.newBuilder().addPathSegment("ssf").addPathSegment("v1").addPathSegment("poll")
                .addPathSegment(streamId).build();
        ObjectNode body = MAPPER.createObjectNode();
        if (options.maxEvents() != null) {
            body.put("maxEvents", options.maxEvents());
        }
        if (options.returnImmediately() != null) {
            body.put("returnImmediately", options.returnImmediately());
        }
        if (options.ack() != null) {
            options.ack().forEach(body.putArray("ack")::add);
        }
        if (options.setErrs() != null) {
            body.set("setErrs", MAPPER.valueToTree(options.setErrs()));
        }
        byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
        Sensitive token = Objects.requireNonNull(config.accessTokenProvider().get(), "access token");

        JsonNode reply = StatusRetry.run(retryEnabled, telemetry, "ssf.poll", n -> {
            Request request = new Request.Builder().url(url).post(RequestBody.create(payload, JSON))
                    .header("Authorization", "Bearer " + token.expose())
                    .header("Accept", "application/json")
                    .build();
            Response response;
            try {
                response = http.newCall(request).execute();
            } catch (IOException e) {
                throw new StatusRetry.Transient(new NetworkError("ssf.poll request failed: " + e.getMessage(), e), 0);
            }
            try (response) {
                if (!response.isSuccessful()) {
                    RuntimeException err = mapFailure(response);
                    if (StatusRetry.retryableStatus(response.code())) {
                        throw new StatusRetry.Transient(err, StatusRetry.retryAfterMillis(response));
                    }
                    throw err;
                }
                ResponseBody responseBody = response.body();
                try {
                    return MAPPER.readTree(responseBody == null ? "{}" : responseBody.string());
                } catch (IOException e) {
                    throw new NetworkError("ssf.poll: the response could not be parsed", e);
                }
            }
        });

        // CONTRACT.md §34.2 P1: poll never keeps a jti it does not return. Steps 1–8 run
        // over the WHOLE batch first, recording nothing, so a failure that is no verdict
        // (a JWKS or discovery fetch, P3) raises with nothing recorded: every SET of the
        // batch is offered again. A SET whose verdict depends on nothing but itself is
        // refused here as before.
        List<SecurityEvent> verified = new ArrayList<>();
        List<RefusedSet> refused = new ArrayList<>();
        JsonNode sets = reply.path("sets");
        if (sets.isObject()) {
            for (Map.Entry<String, JsonNode> entry : sets.properties()) {
                if (!entry.getValue().isTextual()) {
                    refused.add(new RefusedSet(entry.getKey(), SetFailureReason.MALFORMED));
                    continue;
                }
                try {
                    verified.add(verify(entry.getValue().asText(), entry.getKey()));
                } catch (SetVerificationError e) {
                    refused.add(new RefusedSet(entry.getKey(), e.failureReason()));
                }
            }
        }
        // Step 9, in order. A store that cannot answer before anything was recorded raises
        // (still nothing recorded); one that fails part-way leaves the rest unjudged and
        // unrecorded, and the SETs already recorded are returned (P1's second form).
        List<SecurityEvent> events = new ArrayList<>();
        List<String> unjudged = new ArrayList<>();
        for (SecurityEvent event : verified) {
            if (!unjudged.isEmpty()) {
                unjudged.add(event.jti());
                continue;
            }
            try {
                events.add(record(event));
            } catch (SetVerificationError e) {
                refused.add(new RefusedSet(event.jti(), e.failureReason()));
            } catch (RuntimeException storeFailure) {
                if (events.isEmpty()) {
                    throw storeFailure; // nothing recorded yet: raise, as for a key fetch
                }
                unjudged.add(event.jti());
            }
        }
        if (!unjudged.isEmpty()) {
            // §19.1 / P1 (contract 1.60): a poll that returns normally leaving SETs unjudged
            // is otherwise silent about the store outage behind it.
            telemetry.emit(new TelemetryEvent.SsfUnjudged("ssf.poll", unjudged.size(),
                    TelemetryEvent.UnjudgedCause.REPLAY_STORE));
        }
        return new SsfPollResult(events, reply.path("moreAvailable").asBoolean(false), refused, unjudged);
    }

    /**
     * {@code CompletableFuture} async twin of {@link #poll(String, SsfPollOptions)}.
     *
     * @param streamId the stream's id
     * @param options  what to send
     * @return a future resolving to the poll result
     */
    public CompletableFuture<SsfPollResult> pollAsync(String streamId, SsfPollOptions options) {
        return CompletableFuture.supplyAsync(() -> poll(streamId, options));
    }

    /** The management surface's &sect;2 mapping, for the poll endpoint's answers. */
    private static RuntimeException mapFailure(Response response) {
        String detail = describe(response);
        return switch (response.code()) {
            case 400, 422 -> new ValidationError("ssf.poll", response.code(),
                    "ssf.poll: the transmitter refused the poll" + detail, List.of());
            case 401 -> new AuthError("ssf.poll: the access token was refused" + detail);
            case 403 -> new AuthzError("ssf.poll: forbidden" + detail);
            case 404 -> new NotFoundError("ssf.poll", "ssf.poll: no such stream for this receiver" + detail);
            case 409 -> new ConflictError("ssf.poll", "ssf.poll: conflict" + detail);
            default -> ErrorMapper.fromHttpResponse(response.code(), "ssf.poll failed" + detail, response);
        };
    }

    private static String describe(Response response) {
        try {
            String body = response.peekBody(8192).string();
            if (body.isBlank()) {
                return "";
            }
            JsonNode node = MAPPER.readTree(body);
            for (String member : List.of("message", "error_description", "error")) {
                if (node.path(member).isTextual()) {
                    return ": " + node.get(member).asText();
                }
            }
            return "";
        } catch (IOException | RuntimeException e) {
            return "";
        }
    }
}
