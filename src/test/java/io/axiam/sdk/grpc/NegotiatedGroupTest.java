package io.axiam.sdk.grpc;

import io.axiam.sdk.grpc.GrpcAuthzClient.NegotiatedGroupRecorder;

import io.grpc.Attributes;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;

import axiam.v1.AuthorizationServiceGrpc;

import io.grpc.netty.shaded.io.netty.handler.ssl.OpenSslSession;

import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLSession;

import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** CONTRACT.md &sect;6.2 rule 5: what the group of the latest gRPC connection reads as. */
class NegotiatedGroupTest {

    private final NegotiatedGroupRecorder recorder = new NegotiatedGroupRecorder();

    @Test
    void aGroupTheStackCannotNameIsUnknownAndReplacesAName() {
        assertNull(recorder.last);
        call(session(SSLSession.class, null));
        assertEquals("unknown", recorder.last, "Netty's JDK provider has no API for the group");
        call(session(OpenSslSession.class, "X25519"));
        assertEquals("x25519", recorder.last);
        call(session(OpenSslSession.class, null));
        assertEquals("unknown", recorder.last);
        call(session(OpenSslSession.class, "X25519MLKEM768"));
        call(session(OpenSslSession.class, ""));
        assertEquals("unknown", recorder.last);
    }

    @Test
    void aCallWithoutATlsSessionIsNoConnection() {
        call(null);
        assertNull(recorder.last);
        call(session(OpenSslSession.class, "P-256"));
        call(null);
        assertEquals("secp256r1", recorder.last);
    }

    private static SSLSession session(Class<? extends SSLSession> type, String group) {
        return (SSLSession) Proxy.newProxyInstance(NegotiatedGroupTest.class.getClassLoader(), new Class<?>[] {type},
                (proxy, method, args) -> {
                    assertEquals("getNamedGroup", method.getName());
                    return group;
                });
    }

    /** One call through the recorder, on a connection with {@code session}, that ends at once. */
    private void call(SSLSession session) {
        Channel channel = new Channel() {
            @Override
            public String authority() {
                return "localhost";
            }

            @Override
            public <Q, A> ClientCall<Q, A> newCall(MethodDescriptor<Q, A> method, CallOptions options) {
                return new ClientCall<>() {
                    @Override
                    public void start(Listener<A> listener, Metadata headers) {
                        listener.onClose(Status.UNIMPLEMENTED, new Metadata());
                    }

                    @Override
                    public Attributes getAttributes() {
                        return session == null ? Attributes.EMPTY
                                : Attributes.newBuilder().set(Grpc.TRANSPORT_ATTR_SSL_SESSION, session).build();
                    }

                    @Override
                    public void request(int numMessages) {
                    }

                    @Override
                    public void cancel(String message, Throwable cause) {
                    }

                    @Override
                    public void halfClose() {
                    }

                    @Override
                    public void sendMessage(Q message) {
                    }
                };
            }
        };
        recorder.interceptCall(AuthorizationServiceGrpc.getCheckAccessMethod(), CallOptions.DEFAULT, channel)
                .start(new ClientCall.Listener<>() { }, new Metadata());
    }
}
