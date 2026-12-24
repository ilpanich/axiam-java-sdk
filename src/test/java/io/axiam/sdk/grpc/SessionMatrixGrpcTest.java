package io.axiam.sdk.grpc;

import axiam.v1.AuthorizationServiceGrpc;
import axiam.v1.Authorization.BatchCheckAccessRequest;
import axiam.v1.Authorization.BatchCheckAccessResponse;
import axiam.v1.Authorization.CheckAccessRequest;
import axiam.v1.Authorization.CheckAccessResponse;
import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.errors.AuthError;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import okhttp3.OkHttpClient;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The rows of the session matrix (CONTRACT.md &sect;9 rules 8 and 9) that a gRPC call can produce:
 * gRPC signs nobody in and its answers set no credential, but it starts refreshes and replays.
 * Every row runs with the blocking and the asynchronous method.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SessionMatrixGrpcTest {

    private static final String TENANT = "33333333-3333-3333-3333-333333333333";
    private static final String ORG = "44444444-4444-4444-4444-444444444444";
    private static final String RESOURCE = "22222222-2222-2222-2222-222222222222";
    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REFRESH = "/api/v1/auth/refresh";

    private static String token(String who) {
        return token(who, 900);
    }

    private static String token(String who, int lifetime) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"" + who + "\",\"tenant_id\":\"" + TENANT + "\",\"org_id\":\"" + ORG
                + "\",\"jti\":\"j-" + who + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + lifetime) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private static final class Gate {
        final CountDownLatch arrived = new CountDownLatch(1);
        final CountDownLatch released = new CountDownLatch(1);

        void await() throws InterruptedException {
            assertTrue(arrived.await(10, TimeUnit.SECONDS), "the held request never arrived");
        }

        void pass() {
            arrived.countDown();
            try {
                released.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private final class Rest extends Dispatcher {
        final List<String> paths = new CopyOnWriteArrayList<>();
        final AtomicReference<Gate> refreshGate = new AtomicReference<>();
        volatile String who = "a";
        volatile String maxAge = "";
        volatile int lifetime = 900;

        @Override
        public MockResponse dispatch(RecordedRequest request) {
            String path = request.getRequestUrl().encodedPath();
            paths.add(path);
            String user = who;
            if (path.equals(REFRESH)) {
                user = String.valueOf(request.getHeader("Cookie")).contains("axiam_refresh=r-b") ? "b" : "a";
                Gate gate = refreshGate.getAndSet(null);
                if (gate != null) {
                    gate.pass();
                }
            }
            if (path.equals(LOGIN) || path.equals(REFRESH)) {
                return new MockResponse()
                        .addHeader("Set-Cookie", "axiam_access=" + token(user, lifetime) + "; Path=/" + maxAge)
                        .addHeader("Set-Cookie", "axiam_refresh=r-" + user + "; Path=" + REFRESH)
                        .addHeader("X-CSRF-Token", "c-" + user)
                        .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900}");
            }
            return new MockResponse().setResponseCode(204);
        }

        long count(String path) {
            return paths.stream().filter(path::equals).count();
        }
    }

    private static final class Authz extends AuthorizationServiceGrpc.AuthorizationServiceImplBase {
        final List<String> subjects = new CopyOnWriteArrayList<>();
        volatile boolean refuseNext;
        volatile Gate gate;

        @Override
        public void checkAccess(CheckAccessRequest request, StreamObserver<CheckAccessResponse> observer) {
            subjects.add(request.getSubjectId());
            boolean refuse = refuseNext;
            refuseNext = false;
            Gate held = gate;
            gate = null;
            Runnable answer = () -> {
                if (refuse) {
                    observer.onError(Status.UNAUTHENTICATED.asRuntimeException());
                } else {
                    observer.onNext(CheckAccessResponse.newBuilder().setAllowed(true).build());
                    observer.onCompleted();
                }
            };
            if (held == null) {
                answer.run();
            } else {
                new Thread(() -> {
                    held.pass();
                    answer.run();
                }).start();
            }
        }

        @Override
        public void batchCheckAccess(BatchCheckAccessRequest request,
                                     StreamObserver<BatchCheckAccessResponse> observer) {
            observer.onError(Status.UNIMPLEMENTED.asRuntimeException());
        }
    }

    private MockWebServer http;
    private final Rest rest = new Rest();
    private final Authz authz = new Authz();
    private Server grpcServer;
    private ManagedChannel channel;
    /** Run on the refresh's caller after its answer was received, before the refresh returns. */
    private final AtomicReference<Runnable> afterRefresh = new AtomicReference<>();
    private AxiamClient client;
    private GrpcAuthzClient grpc;

    @BeforeEach
    void start() throws Exception {
        http = new MockWebServer();
        http.setDispatcher(rest);
        http.start();
    }

    private void signInAsA() {
        rest.who = "a";
        OkHttpClient transport = new OkHttpClient.Builder()
                .addInterceptor(chain -> {
                    okhttp3.Response response = chain.proceed(chain.request());
                    Runnable then = chain.request().url().encodedPath().equals(REFRESH)
                            ? afterRefresh.getAndSet(null) : null;
                    if (then != null) {
                        then.run();
                    }
                    return response;
                })
                .build();
        client = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
                .httpClient(transport).build();
        client.login("a@example.com", "pw");
    }

    @AfterEach
    void stop() throws Exception {
        if (channel != null) {
            channel.shutdownNow();
        }
        if (grpcServer != null) {
            grpcServer.shutdownNow();
        }
        if (client != null) {
            client.close();
        }
        http.shutdown();
    }

    private void open() {
        signInAsA();
        String name = InProcessServerBuilder.generateName();
        try {
            if (channel != null) {
                channel.shutdownNow();
                grpcServer.shutdownNow();
            }
            grpcServer = InProcessServerBuilder.forName(name).directExecutor().addService(authz).build().start();
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        channel = InProcessChannelBuilder.forName(name).directExecutor()
                .intercept(new AuthClientInterceptor(
                        () -> GrpcAuthzClient.currentAccessToken(client.refreshGuard(), client.session()), "acme"))
                .build();
        grpc = new GrpcAuthzClient(channel, client.refreshGuard(), client.session());
    }

    private void reset() {
        if (client != null) {
            client.close();
        }
        rest.paths.clear();
        authz.subjects.clear();
    }

    private CompletableFuture<GrpcAuthzClient.AccessResult> check(boolean async) {
        if (async) {
            return grpc.checkAccessAsync("read", RESOURCE);
        }
        return CompletableFuture.supplyAsync(() -> grpc.checkAccess("read", RESOURCE),
                task -> new Thread(task).start());
    }

    private void signInAsB() {
        rest.who = "b";
        client.login("b@example.com", "pw");
    }

    private static Throwable failureOf(CompletableFuture<?> future) throws Exception {
        try {
            future.get(15, TimeUnit.SECONDS);
            return null;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            return cause instanceof java.util.concurrent.CompletionException ? cause.getCause() : cause;
        }
    }

    private Gate holdRefresh() {
        Gate gate = new Gate();
        rest.refreshGate.set(gate);
        return gate;
    }

    @Test
    void row1_aSignInWhileAGrpcCallsRefreshIsInFlight() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            reset();
            open();
            authz.refuseNext = true;
            Gate gate = holdRefresh();
            CompletableFuture<?> call = check(async);
            gate.await();
            signInAsB();
            gate.released.countDown();

            assertInstanceOf(AuthError.class, failureOf(call), "async=" + async);
            assertEquals(1, authz.subjects.size(), "no replay, async=" + async);
            assertTrue(client.session().cachedAccessToken().equals(client.session().refreshableAccessToken()));
            assertEquals("c-b", client.session().csrfToken(), "async=" + async);
        }
    }

    @Test
    void row3_logoutOrCloseWhileAGrpcCallsRefreshIsInFlight() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            for (boolean close : new boolean[] {false, true}) {
                reset();
                open();
                authz.refuseNext = true;
                Gate gate = holdRefresh();
                CompletableFuture<?> call = check(async);
                gate.await();
                CompletableFuture<Void> ending = CompletableFuture.runAsync(() -> {
                    if (close) {
                        client.close();
                    } else {
                        client.logout();
                    }
                });
                Thread.sleep(200); // a logout waits for the refresh in flight
                gate.released.countDown();
                ending.get(10, TimeUnit.SECONDS);

                assertInstanceOf(AuthError.class, failureOf(call), "async=" + async + " close=" + close);
                assertEquals(1, authz.subjects.size());
                assertEquals(null, client.session().refreshableAccessToken(), "a session was restored");
                assertThrows(AuthError.class, () -> grpc.checkAccess("read", RESOURCE));
                assertEquals(1, authz.subjects.size(), "a signed-out call reached the wire");
                assertEquals(1, rest.count(REFRESH));
            }
        }
    }

    @Test
    void row4_aLateUnauthenticatedIsNeitherRefreshedNorReplayed() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            reset();
            open();
            authz.refuseNext = true;
            Gate gate = new Gate();
            authz.gate = gate;
            CompletableFuture<?> call = check(async);
            gate.await();
            signInAsB();
            gate.released.countDown();

            assertInstanceOf(AuthError.class, failureOf(call), "async=" + async);
            assertEquals(0, rest.count(REFRESH), "async=" + async);
            assertEquals(1, authz.subjects.size(), "async=" + async);
        }
    }

    @Test
    void row5_aSignInBetweenTheRefreshAndTheReplayStopsTheReplay() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            reset();
            open();
            authz.refuseNext = true;
            afterRefresh.set(this::signInAsB);
            CompletableFuture<?> call = check(async);

            assertInstanceOf(AuthError.class, failureOf(call), "async=" + async);
            assertEquals(1, authz.subjects.size(), "the call was repeated as B, async=" + async);
            assertEquals("c-b", client.session().csrfToken());
        }
    }

    @Test
    void row13_anExpiredAccessCookieStillLetsAGrpcCallRefresh() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            reset();
            rest.maxAge = "; Max-Age=2";
            open();
            rest.maxAge = "";
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (client.session().cachedAccessToken() != null) {
                assertTrue(System.nanoTime() < deadline, "the access cookie never expired");
                Thread.sleep(100);
            }
            authz.refuseNext = true;

            assertEquals(null, failureOf(check(async)), "async=" + async);
            assertEquals(1, rest.count(REFRESH));
        }
    }

    @Test
    void row15_aCancelledGrpcCallLeavesTheSharedRefreshToTheOthers() throws Exception {
        reset();
        open();
        authz.refuseNext = true;
        Gate gate = holdRefresh();
        CompletableFuture<?> cancelled = check(true);
        gate.await();
        CompletableFuture<Void> other = CompletableFuture.runAsync(client::refresh);
        Thread.sleep(200);
        cancelled.cancel(true);
        gate.released.countDown();

        other.get(10, TimeUnit.SECONDS);
        assertEquals(1, rest.count(REFRESH));
        client.refresh();
        assertEquals(2, rest.count(REFRESH));
    }

    @Test
    void row16_aRefusedRefreshIsNotReused() throws Exception {
        reset();
        open();
        rest.who = "a";
        Gate gate = holdRefresh();
        authz.refuseNext = true;
        CompletableFuture<?> call = check(false);
        gate.await();
        signInAsB();
        gate.released.countDown();
        assertInstanceOf(AuthError.class, failureOf(call));

        authz.refuseNext = true;
        assertEquals(null, failureOf(check(false)));
        assertEquals(2, rest.count(REFRESH), "the discarded refresh was reused");
        assertEquals(List.of("a", "b", "b"), authz.subjects);
    }

    /** Contract 9 rule 6(d): an UNAUTHENTICATED for an earlier token refreshes nothing. */
    @Test
    void aLateUnauthenticatedForAnEarlierTokenIsReplayedWithoutASecondRefresh() throws Exception {
        for (boolean async : new boolean[] {false, true}) {
            reset();
            open();
            Gate gate = new Gate();
            authz.gate = gate;
            authz.refuseNext = true;
            CompletableFuture<GrpcAuthzClient.AccessResult> call = check(async);
            gate.await();
            rest.lifetime = 1200; // the refresh answers with another token
            client.refresh();
            gate.released.countDown();

            call.get(15, TimeUnit.SECONDS);
            assertEquals(1, rest.count(REFRESH), "async=" + async);
            assertEquals(2, authz.subjects.size(), "async=" + async);
            rest.lifetime = 900;
        }
    }

    /** A gRPC call with no access token fails here and is not sent. */
    @Test
    void aCallWithoutAnAccessTokenIsRefusedLocally() throws Exception {
        String name = InProcessServerBuilder.generateName();
        grpcServer = InProcessServerBuilder.forName(name).directExecutor().addService(authz).build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor()
                .intercept(new AuthClientInterceptor(() -> null, "acme"))
                .build();

        io.grpc.StatusRuntimeException failure = assertThrows(io.grpc.StatusRuntimeException.class,
                () -> AuthorizationServiceGrpc.newBlockingStub(channel)
                        .checkAccess(CheckAccessRequest.getDefaultInstance()));

        assertEquals(Status.Code.UNAUTHENTICATED, failure.getStatus().getCode());
        assertEquals(0, authz.subjects.size());
    }
}

