package io.axiam.sdk.management;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.errors.NetworkError;
import io.axiam.sdk.telemetry.TelemetryEvent;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.RecordedRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.slf4j.LoggerFactory;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CONTRACT.md &sect;27.6.1: a thread interrupted in the middle of a role rebind. The fake applies a
 * write when it receives it, unless the step says it refuses it; {@code held} is the
 * {@code inherit} of each assignment the user holds.
 */
class ManifestRebindInterruptTest extends ManagementTestBase {

    private static final UUID RESOURCE_ID = UUID.fromString("77777777-7777-4777-8777-777777777777");
    private static final UUID ROLE_ID = UUID.fromString("66666666-6666-4666-8666-666666666666");
    private static final String STAMPS =
            "\"created_at\":\"2026-08-26T00:00:00Z\",\"updated_at\":\"2026-08-26T00:00:00Z\"";

    private final List<Boolean> held = new ArrayList<>(List.of(true));
    private final Deque<String> posts = new ArrayDeque<>();
    private boolean interruptOnDelete;
    /** A DELETE is answered with this status and removes nothing, unless 0. */
    private int refusedDelete;
    /** A DELETE is answered with this status after removing, unless 0. */
    private int lostDelete;
    private boolean closeOnDelete;
    private boolean holdDelete;
    /** How many assigns had arrived while the held DELETE was still unanswered. */
    private int postsDuringHold = -1;
    private final java.util.concurrent.atomic.AtomicInteger sentPosts = new java.util.concurrent.atomic.AtomicInteger();
    private Thread applier;

    @AfterEach
    void clearInterrupt() {
        Thread.interrupted();
    }

    @Test
    void interruptedWhileTheUnassignIsInFlightRestores() throws Exception {
        interruptOnDelete = true;
        assertInterruptedApplyKeepsTheBinding();
    }

    /** The server goes on with an aborted request: a restore sent meanwhile would overtake it. */
    @Test
    void nothingIsSentUntilTheHeldUnassignIsAnswered() throws Exception {
        holdDelete = true;
        assertInterruptedApplyKeepsTheBinding();
        assertEquals(0, postsDuringHold, "no request before the unassign is answered");
        assertEquals(1, sentPosts.get(), "then the pair goes on");
    }

    /** A 409 to a restore made without knowing says the binding was there then, not that it stays. */
    @Test
    void aConflictToARestoreMadeWithoutKnowingIsLogged() throws Exception {
        lostDelete = 500;
        posts.add("conflict");
        List<ILoggingEvent> log = recordLog();
        AxiamClient applying = interruptingAfterTheDelete();

        applyTheRebind(applying);

        assertEquals(1, sentPosts.get());
        assertOneError(log);
    }

    @Test
    void interruptedAfterTheRemovalRestores() throws Exception {
        posts.add("interrupt-refuse");
        assertInterruptedApplyKeepsTheBinding();
    }

    /** The first restore is answered 401, so it has a refresh and a replay left to do. */
    @Test
    void interruptedWhileTheRestoreRunsStillRestores() throws Exception {
        posts.add("refuse");
        posts.add("interrupt-401");
        assertInterruptedApplyKeepsTheBinding();
    }

    /** A definite refusal removed nothing: a restore could grant again what somebody else took. */
    @ParameterizedTest
    @ValueSource(ints = {400, 403, 409, 429})
    void interruptedAfterARefusedUnassignDoesNotRestore(int status) throws Exception {
        refusedDelete = status;
        assertInterruptedApplyKeepsTheBinding(interruptingAfterTheDelete());
        assertEquals(0, sentPosts.get(), "no assign follows a refused unassign");
    }

    @ParameterizedTest
    @ValueSource(ints = {408, 500, 503})
    void interruptedAfterAnUnassignOfUnknownOutcomeRestores(int status) throws Exception {
        lostDelete = status;
        assertInterruptedApplyKeepsTheBinding(interruptingAfterTheDelete());
        assertEquals(1, sentPosts.get());
    }

    @Test
    void closeDuringTheUnassignSendsNothingMoreAndLogsOneError() throws Exception {
        closeOnDelete = true;
        List<ILoggingEvent> log = recordLog();

        ApplyReport report = applyTheRebind(client);

        assertEquals(0, sentPosts.get(), "close() wins: nothing more is sent");
        assertTrue(report.failure().isPresent());
        assertOneError(log);
    }

    @Test
    void aPairThatLeavesNothingBoundIsLoggedOnce() throws Exception {
        posts.add("interrupt-refuse");
        posts.add("refuse");
        List<ILoggingEvent> log = recordLog();

        applyTheRebind(client);

        assertOneError(log);
    }

    private static List<ILoggingEvent> recordLog() {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        ((Logger) LoggerFactory.getLogger(ManifestApi.class)).addAppender(appender);
        return appender.list;
    }

    private static void assertOneError(List<ILoggingEvent> log) {
        assertEquals(1, log.size(), String.valueOf(log));
        String line = log.get(0).getFormattedMessage();
        assertEquals(Level.ERROR, log.get(0).getLevel());
        for (UUID id : List.of(ROLE_ID, EXAMPLE_ID, RESOURCE_ID)) {
            assertTrue(line.contains(id.toString()), line);
        }
        assertTrue(!line.contains("Bearer") && !line.contains("eyJ"), "no token in the log");
    }

    /** A second client over the same fake, whose caller is interrupted once the DELETE is answered. */
    private AxiamClient interruptingAfterTheDelete() {
        AxiamClient interrupted = AxiamClient
                .builder(server.url("/").toString().replaceAll("/$", ""), TENANT_SLUG)
                .telemetryHook(event -> {
                    if (event instanceof TelemetryEvent.RequestEnd end && end.method().equals("DELETE")) {
                        applier.interrupt();
                    }
                })
                .build();
        interrupted.login("admin@example.test", "hunter2hunter2");
        return interrupted;
    }

    @Test
    void aRestoreThatNeverEndsIsGivenUp() {
        RuntimeException failure = ManifestApi.runUninterrupted(() -> {
            try {
                Thread.sleep(60_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, 200);

        assertTrue(failure != null && failure.getMessage().contains("did not answer"), String.valueOf(failure));
    }

    @Test
    void interruptedDuringAnotherStepIsReportedAndKeepsTheInterrupt() {
        for (String path : List.of("resources", "permissions", "groups", "users", "service-accounts", "roles")) {
            mount("GET", "/api/v1/" + path, 200, pageOf(null));
        }
        mount("POST", "/api/v1/roles", 201, "{\"id\":\"" + ROLE_ID + "\",\"name\":\"Editor\","
                + "\"description\":\"Edits\",\"is_global\":false,\"tenant_id\":\"" + TENANT_ID + "\","
                + STAMPS + "}");
        closeAfterEachWrite();
        applier = Thread.currentThread();
        // The interrupt lands just before the second create is sent.
        java.util.concurrent.atomic.AtomicInteger creates = new java.util.concurrent.atomic.AtomicInteger();
        try (AxiamClient interrupted = AxiamClient
                .builder(server.url("/").toString().replaceAll("/$", ""), TENANT_SLUG)
                .telemetryHook(event -> {
                    if (event instanceof TelemetryEvent.RequestStart start && start.method().equals("POST")
                            && start.pathTemplate().equals("/api/v1/roles") && creates.incrementAndGet() == 2) {
                        applier.interrupt();
                    }
                })
                .build()) {
            interrupted.login("admin@example.test", "hunter2hunter2");
            ManagementManifest manifest = ManagementManifest.builder()
                    .role("editor", "Editor", "Edits")
                    .role("viewer", "Viewer", "Views")
                    .build();

            ApplyReport report = interrupted.management().manifest().apply(manifest);

            assertTrue(report.failure().isPresent(), "the interrupted step is that step's failure");
            assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
            Thread.interrupted();
        }
    }

    @Test
    void interruptedBeforeTheReadsIsANetworkErrorAndKeepsTheInterrupt() {
        ManagementManifest manifest = ManagementManifest.builder().role("editor", "Editor", "Edits").build();
        // With no pooled connection the HTTP client has to connect, which is where it lets an
        // InterruptedException out.
        client.okHttpClient().connectionPool().evictAll();
        Thread.currentThread().interrupt();

        assertThrows(NetworkError.class, () -> client.management().manifest().apply(manifest));
        assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
    }

    @Test
    void interruptedPlanIsANetworkErrorAndKeepsTheInterrupt() {
        ManagementManifest manifest = ManagementManifest.builder().role("editor", "Editor", "Edits").build();
        client.okHttpClient().connectionPool().evictAll();
        Thread.currentThread().interrupt();

        assertThrows(NetworkError.class, () -> client.management().manifest().plan(manifest));
        assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
    }

    /** So that the request after a write has to connect again. */
    private void closeAfterEachWrite() {
        Dispatcher mounted = server.getDispatcher();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                MockResponse response = mounted.dispatch(request);
                return request.getMethod().equals("GET") ? response : response.addHeader("Connection", "close");
            }
        });
    }

    private void assertInterruptedApplyKeepsTheBinding() throws Exception {
        assertInterruptedApplyKeepsTheBinding(client);
    }

    private void assertInterruptedApplyKeepsTheBinding(AxiamClient applying) throws Exception {
        applyTheRebind(applying);

        assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
        synchronized (held) {
            assertEquals(List.of(true), held, "the previous assignment, and only it, must be held");
        }
    }

    private ApplyReport applyTheRebind(AxiamClient applying) {
        String user = "{\"id\":\"" + EXAMPLE_ID + "\",\"username\":\"user0\",\"email\":\"user0@example.test\","
                + "\"email_verified\":true,\"failed_login_attempts\":0,\"is_locked\":false,\"metadata\":{},"
                + "\"mfa_enabled\":false,\"status\":\"Active\",\"tenant_id\":\"" + TENANT_ID + "\"," + STAMPS + "}";
        for (String path : List.of("permissions", "groups", "service-accounts")) {
            mount("GET", "/api/v1/" + path, 200, pageOf(null));
        }
        mount("GET", "/api/v1/users", 200, pageOf(user));
        mount("GET", "/api/v1/resources", 200, pageOf("{\"id\":\"" + RESOURCE_ID + "\",\"name\":\"documents\","
                + "\"resource_type\":\"collection\",\"parent_id\":null,\"metadata\":{},\"tenant_id\":\""
                + TENANT_ID + "\"," + STAMPS + "}"));
        mount("GET", "/api/v1/resources/" + RESOURCE_ID + "/scopes", 200, "[]");
        mount("GET", "/api/v1/roles", 200, pageOf("{\"id\":\"" + ROLE_ID + "\",\"name\":\"Editor\","
                + "\"description\":\"Edits\",\"is_global\":false,\"tenant_id\":\"" + TENANT_ID + "\","
                + STAMPS + "}"));
        mount("GET", "/api/v1/roles/" + ROLE_ID + "/permissions", 200, "[]");
        mount("GET", "/api/v1/roles/" + ROLE_ID + "/groups", 200, "[]");
        mount("GET", "/api/v1/roles/" + ROLE_ID + "/service-accounts", 200, "[]");
        mount("GET", "/api/v1/roles/" + ROLE_ID + "/users", 200,
                "[{\"user\":" + user + ",\"resource_id\":\"" + RESOURCE_ID + "\",\"inherit\":true}]");
        Dispatcher reads = server.getDispatcher();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                if (request.getPath().startsWith("/api/v1/auth/refresh")) {
                    return reads.dispatch(new RecordedRequest("POST /api/v1/auth/login HTTP/1.1",
                            request.getHeaders(), List.of(), 0, new okio.Buffer(), 0,
                            new java.net.Socket(), null));
                }
                if (request.getMethod().equals("GET") || !request.getPath().startsWith("/api/v1/roles/")) {
                    return reads.dispatch(request);
                }
                return write(request);
            }
        });
        ManagementManifest manifest = ManagementManifest.builder()
                .resource("docs", "documents", "collection")
                .role("editor", "Editor", "Edits")
                .user("alice", "user0", "user0@example.test", null)
                .assignRole("alice", ManagementManifest.RoleBinding.scoped("editor", "docs", false))
                .build();

        applier = Thread.currentThread();
        return applying.management().manifest().apply(manifest);
    }

    private MockResponse write(RecordedRequest request) throws InterruptedException {
        String step = request.getMethod().equals("POST") ? posts.poll() : null;
        boolean interrupt = step == null ? request.getMethod().equals("DELETE") && interruptOnDelete
                : step.startsWith("interrupt");
        int status = 204;
        if (request.getMethod().equals("POST")) {
            sentPosts.incrementAndGet();
        }
        if (holdDelete && request.getMethod().equals("DELETE")) {
            applier.interrupt();
            Thread.sleep(500);
            postsDuringHold = sentPosts.get();
        }
        synchronized (held) {
            if (request.getMethod().equals("DELETE")) {
                if (closeOnDelete) {
                    client.close();
                }
                if (refusedDelete != 0) {
                    status = refusedDelete;
                } else {
                    held.clear();
                    status = lostDelete != 0 ? lostDelete : 204;
                }
            } else if (step == null) {
                held.add(!request.getBody().readUtf8().contains("\"inherit\":false"));
            } else {
                status = step.endsWith("401") ? 401 : step.equals("conflict") ? 409 : 500;
            }
        }
        if (interrupt) {
            applier.interrupt();
            Thread.sleep(100);
        }
        return new MockResponse().setResponseCode(status);
    }
}
