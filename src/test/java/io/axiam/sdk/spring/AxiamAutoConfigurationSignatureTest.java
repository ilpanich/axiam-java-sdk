package io.axiam.sdk.spring;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.oidc.OidcStateStore;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The public bean methods keep the signatures of the last release: an application that calls them,
 * or overrides them in a subclass, keeps compiling and keeps having its override used.
 */
class AxiamAutoConfigurationSignatureTest {

    private static final AtomicBoolean MVC_OVERRIDE = new AtomicBoolean();
    private static final AtomicBoolean OIDC_OVERRIDE = new AtomicBoolean();

    @Configuration(proxyBeanMethods = false)
    static class OwnMvc extends AxiamAutoConfiguration.AxiamAuthorizationMvcConfiguration {
        @Override
        public WebMvcConfigurer axiamAuthorizationWebMvcConfigurer(
                // parameter annotations are not inherited: an override states them again
                @Qualifier("axiamClient") ObjectProvider<AxiamClient> axiamClient,
                ObjectProvider<AxiamClient> anyClient) {
            MVC_OVERRIDE.set(true);
            return super.axiamAuthorizationWebMvcConfigurer(axiamClient, anyClient);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnOidc extends AxiamAutoConfiguration.AxiamOidcMvcConfiguration {
        @Override
        public RouterFunction<ServerResponse> axiamOidcLoginRoutes(
                @Qualifier("axiamOidcClient") AxiamClient client, OidcStateStore store,
                @Value("${axiam.oidc.login-path:/oidc/login}") String loginPath,
                @Value("${axiam.oidc.callback-path:/oidc/callback}") String callbackPath,
                @Value("${axiam.oidc.redirect-uri}") String redirectUri,
                @Value("${axiam.oidc.scope:}") String scope,
                @Value("${axiam.oidc.success-redirect:}") String successRedirect) {
            OIDC_OVERRIDE.set(true);
            return super.axiamOidcLoginRoutes(
                    client, store, loginPath, callbackPath, redirectUri, scope, successRedirect);
        }
    }

    @Test
    void overridesOfTheReleasedSignaturesAreStillTheBeans() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "axiam.base-url", "http://localhost:8080",
                    "axiam.tenant-id", "tenant-a",
                    "axiam.oidc.client-id", "my-app",
                    "axiam.oidc.redirect-uri", "http://localhost:8080/oidc/callback")));
            context.register(OwnMvc.class, OwnOidc.class);
            context.refresh();

            assertNotNull(context.getBean("axiamAuthorizationWebMvcConfigurer"));
            assertNotNull(context.getBean("axiamOidcLoginRoutes"));
            assertTrue(MVC_OVERRIDE.get(), "the MVC override was not called");
            assertTrue(OIDC_OVERRIDE.get(), "the OIDC routes override was not called");
        }
    }
}
