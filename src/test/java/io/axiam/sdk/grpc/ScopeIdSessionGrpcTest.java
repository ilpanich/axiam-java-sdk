package io.axiam.sdk.grpc;

import axiam.v1.Authorization.BatchCheckAccessRequest;
import axiam.v1.Authorization.BatchCheckAccessResponse;
import axiam.v1.Authorization.CheckAccessRequest;
import axiam.v1.Authorization.CheckAccessResponse;
import axiam.v1.AuthorizationServiceGrpc;
import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.errors.AuthError;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ManagedChannel;
import io.grpc.MethodDescriptor;
import io.grpc.Server;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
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
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CONTRACT.md &sect;27.4 rule 3 over gRPC: the tenant and subject of a check come from the session,
 * so the check goes out only under that session's token. The session changes in an interceptor that
 * runs after the message is built and before the token is read.
 */
@Timeout(60)
class ScopeIdSessionGrpcTest {

    private static final String RESOURCE = "22222222-2222-2222-2222-222222222222";

    private static final String TENANT_OF = "33333333-3333-3333-3333-33333333333";

    private final List<String> tenants = new CopyOnWriteArrayList<>();
    private final AtomicReference<Runnable> between = new AtomicReference<>();
    private MockWebServer http;
    private Server grpcServer;
    private ManagedChannel channel;
    private AxiamClient client;
    private GrpcAuthzClient grpc;

    private static String tenantOf(String who) {
        return TENANT_OF + who;
    }

    private static String token(String who) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"sub\":\"" + who + "\",\"tenant_id\":\"" + tenantOf(who) + "\",\"org_id\":\"" + RESOURCE + "\",\"jti\":\"j-" + who
                + "\",\"exp\":" + (System.currentTimeMillis() / 1000 + 900) + "}";
        return b64.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    private final class Authz extends AuthorizationServiceGrpc.AuthorizationServiceImplBase {
        @Override
        public void checkAccess(CheckAccessRequest request, StreamObserver<CheckAccessResponse> observer) {
            tenants.add(request.getTenantId());
            observer.onNext(CheckAccessResponse.newBuilder().setAllowed(true).build());
            observer.onCompleted();
        }

        @Override
        public void batchCheckAccess(BatchCheckAccessRequest request,
                                     StreamObserver<BatchCheckAccessResponse> observer) {
            BatchCheckAccessResponse.Builder answer = BatchCheckAccessResponse.newBuilder();
            tenants.add(request.getRequests(0).getTenantId());
            for (int i = 0; i < request.getRequestsCount(); i++) {
                answer.addResults(CheckAccessResponse.newBuilder().setAllowed(true));
            }
            observer.onNext(answer.build());
            observer.onCompleted();
        }
    }

    @BeforeEach
    void start() throws Exception {
        http = new MockWebServer();
        http.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                String path = request.getRequestUrl().encodedPath();
                if (path.endsWith("/logout")) {
                    return new MockResponse().setResponseCode(204);
                }
                String who = request.getBody().readUtf8().contains("b@example.com") ? "b" : "a";
                return new MockResponse()
                        .addHeader("Set-Cookie", "axiam_access=" + token(who) + "; Path=/")
                        .addHeader("Set-Cookie", "axiam_refresh=r-" + who + "; Path=/api/v1/auth/refresh")
                        .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900}");
            }
        });
        http.start();
        client = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme").build();
        client.login("a@example.com", "pw");
        String name = InProcessServerBuilder.generateName();
        grpcServer = InProcessServerBuilder.forName(name).directExecutor().addService(new Authz()).build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor()
                // the interceptor added last runs first
                .intercept(new AuthClientInterceptor(
                        () -> GrpcAuthzClient.currentAccessToken(client.refreshGuard(), client.session()), "acme"))
                .intercept(new ClientInterceptor() {
                    @Override
                    public <Q, R> ClientCall<Q, R> interceptCall(
                            MethodDescriptor<Q, R> method, CallOptions options, Channel next) {
                        Runnable then = between.getAndSet(null);
                        if (then != null) {
                            then.run();
                        }
                        return next.newCall(method, options);
                    }
                })
                .build();
        grpc = new GrpcAuthzClient(channel, client.refreshGuard(), client.session());
    }

    @AfterEach
    void stop() throws Exception {
        channel.shutdownNow();
        grpcServer.shutdownNow();
        client.close();
        http.shutdown();
    }

    private static Throwable failureOf(CompletableFuture<?> future) {
        Throwable cause = assertThrows(ExecutionException.class, () -> future.get(15, TimeUnit.SECONDS)).getCause();
        return cause instanceof java.util.concurrent.CompletionException ? cause.getCause() : cause;
    }

    @Test
    void aCheckIsNotSentUnderAnotherSession() {
        List<GrpcAuthzClient.AccessCheck> checks =
                List.of(new GrpcAuthzClient.AccessCheck(null, "read", RESOURCE, null));
        List<Runnable> changes = List.of(
                () -> client.login("b@example.com", "pw"),
                () -> {
                    client.logout();
                    client.login("b@example.com", "pw");
                },
                () -> client.logout());
        for (Runnable change : changes) {
            client.login("a@example.com", "pw");
            between.set(change);
            assertThrows(AuthError.class, () -> grpc.checkAccess("read", RESOURCE));
            client.login("a@example.com", "pw");
            between.set(change);
            assertInstanceOf(AuthError.class, failureOf(grpc.checkAccessAsync("read", RESOURCE)));
            client.login("a@example.com", "pw");
            between.set(change);
            assertThrows(AuthError.class, () -> grpc.batchCheck(checks));
            client.login("a@example.com", "pw");
            between.set(change);
            assertInstanceOf(AuthError.class, failureOf(grpc.batchCheckAsync(checks)));
        }
        assertEquals(List.of(), tenants);
    }

    @Test
    void aBatchOfSeveralRequestsStaysWithItsSession() {
        List<GrpcAuthzClient.AccessCheck> checks = Collections.nCopies(
                101, new GrpcAuthzClient.AccessCheck(null, "read", RESOURCE, null));
        Runnable beforeTheSecond = () -> between.set(() -> client.login("b@example.com", "pw"));
        between.set(beforeTheSecond);
        assertThrows(AuthError.class, () -> grpc.batchCheck(checks));
        client.login("a@example.com", "pw");
        between.set(beforeTheSecond);
        assertInstanceOf(AuthError.class, failureOf(grpc.batchCheckAsync(checks)));
        assertEquals(List.of(tenantOf("a"), tenantOf("a")), tenants);
    }

    @Test
    void aRefreshInBetweenIsNoChange() {
        between.set(() -> client.refresh());
        grpc.checkAccess("read", RESOURCE);
        assertEquals(List.of(tenantOf("a")), tenants);
    }
}
