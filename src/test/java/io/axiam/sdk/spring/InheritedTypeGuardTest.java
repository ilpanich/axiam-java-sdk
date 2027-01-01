package io.axiam.sdk.spring;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.annotations.AxiamRequireAccess;
import io.axiam.sdk.annotations.AxiamRequireAuth;
import io.axiam.sdk.annotations.AxiamRequireRole;
import io.axiam.sdk.annotations.AxiamRequireScope;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * CONTRACT.md &sect;11.2 rule 14: a guard on a type holds for its sub-types and implementers, and
 * through a composed annotation, exactly as the direct declaration does.
 */
class InheritedTypeGuardTest {

    private static final String RESOURCE = "11111111-1111-4111-8111-111111111111";

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    static Stream<Object[]> guarded() {
        return Stream.of(
                // require_auth: no identity at all is 401
                new Object[] {new DirectAuth(), false, 401}, new Object[] {new ViaBaseAuth(), false, 401},
                new Object[] {new ViaInterfaceAuth(), false, 401}, new Object[] {new ViaComposedAuth(), false, 401},
                // require_role, require_scope, require_access: a caller with none of them is 403
                new Object[] {new DirectRole(), true, 403}, new Object[] {new ViaBaseRole(), true, 403},
                new Object[] {new ViaInterfaceRole(), true, 403}, new Object[] {new ViaComposedRole(), true, 403},
                new Object[] {new DirectScope(), true, 403}, new Object[] {new ViaBaseScope(), true, 403},
                new Object[] {new ViaInterfaceScope(), true, 403}, new Object[] {new ViaComposedScope(), true, 403},
                new Object[] {new DirectAccess(), true, 403}, new Object[] {new ViaBaseAccess(), true, 403},
                new Object[] {new ViaInterfaceAccess(), true, 403}, new Object[] {new ViaComposedAccess(), true, 403});
    }

    @ParameterizedTest
    @MethodSource("guarded")
    void refusesWhatTheDirectDeclarationRefuses(Object controller, boolean signedIn, int status) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setHeader("Content-Type", "application/json")
                    .setBody("{\"allowed\":false}"));
            server.start();
            if (signedIn) {
                SecurityContextHolder.getContext().setAuthentication(
                        new AxiamAuthentication("user-1", List.of(), null, List.of(), null));
            }
            try (AxiamClient client = AxiamClient.builder(server.url("/").toString(), "acme").build()) {
                MockHttpServletResponse response = new MockHttpServletResponse();
                boolean admitted = new AxiamAuthorizationInterceptor(client).preHandle(new MockHttpServletRequest(),
                        response, new HandlerMethod(controller, controller.getClass().getMethod("handle")));
                assertFalse(admitted);
                assertEquals(status, response.getStatus());
            }
        }
    }

    public static class Handler {
        public void handle() {
        }
    }

    @AxiamRequireAuth public static class DirectAuth extends Handler { }
    @AxiamRequireRole("admin") public static class DirectRole extends Handler { }
    @AxiamRequireScope("s") public static class DirectScope extends Handler { }
    @AxiamRequireAccess(action = "read", resourceId = RESOURCE) public static class DirectAccess extends Handler { }

    // A base class, one level removed, whose handler the sub-type does not redeclare.
    public static class MidAuth extends DirectAuth { }
    public static class MidRole extends DirectRole { }
    public static class MidScope extends DirectScope { }
    public static class MidAccess extends DirectAccess { }
    public static class ViaBaseAuth extends MidAuth { }
    public static class ViaBaseRole extends MidRole { }
    public static class ViaBaseScope extends MidScope { }
    public static class ViaBaseAccess extends MidAccess { }

    @AxiamRequireAuth public interface GuardsAuth { }
    @AxiamRequireRole("admin") public interface GuardsRole { }
    @AxiamRequireScope("s") public interface GuardsScope { }
    @AxiamRequireAccess(action = "read", resourceId = RESOURCE) public interface GuardsAccess { }
    public static class ViaInterfaceAuth extends Handler implements GuardsAuth { }
    public static class ViaInterfaceRole extends Handler implements GuardsRole { }
    public static class ViaInterfaceScope extends Handler implements GuardsScope { }
    public static class ViaInterfaceAccess extends Handler implements GuardsAccess { }

    @Retention(RetentionPolicy.RUNTIME) @Target(ElementType.TYPE) @AxiamRequireAuth @interface Signed { }
    @Retention(RetentionPolicy.RUNTIME) @Target(ElementType.TYPE) @AxiamRequireRole("admin") @interface Admin { }
    @Retention(RetentionPolicy.RUNTIME) @Target(ElementType.TYPE) @AxiamRequireScope("s") @interface Scoped { }
    @Retention(RetentionPolicy.RUNTIME) @Target(ElementType.TYPE)
    @AxiamRequireAccess(action = "read", resourceId = RESOURCE) @interface Readable { }
    @Signed public static class ViaComposedAuth extends Handler { }
    @Admin public static class ViaComposedRole extends Handler { }
    @Scoped public static class ViaComposedScope extends Handler { }
    @Readable public static class ViaComposedAccess extends Handler { }
}
