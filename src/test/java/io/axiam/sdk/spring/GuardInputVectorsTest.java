package io.axiam.sdk.spring;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.axiam.sdk.AxiamClient;
import io.axiam.sdk.annotations.AxiamRequireAccess;
import io.axiam.sdk.internal.JwksVerifier;
import io.axiam.sdk.mcp.Mcp;
import io.axiam.sdk.mcp.McpGuardChallenges;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequestWrapper;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * CONTRACT.md &sect;11.2 rule 16 and &sect;3 (contract 1.77): the {@code guard_input} group of
 * {@code conformance-vectors.json} through the Spring guard, and the method that decides the CSRF
 * check. A servlet container hands a header's bytes on as ISO-8859-1.
 */
class GuardInputVectorsTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @TestFactory
    List<DynamicTest> guardInput() throws Exception {
        JsonNode cases;
        try (InputStream in = getClass().getResourceAsStream("/conformance-vectors.json")) {
            cases = new ObjectMapper().readTree(in).path("groups").path("guard_input").path("cases");
        }
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : cases) {
            tests.add(DynamicTest.dynamicTest(c.path("name").asText(), () -> run(c)));
        }
        assertEquals(cases.size(), tests.size());
        return tests;
    }

    private void run(JsonNode c) throws Exception {
        String value = new String(Base64.getDecoder().decode(c.path("value_b64").asText()),
                StandardCharsets.ISO_8859_1);
        String where = c.path("where").asText();
        MockHttpServletResponse response = new MockHttpServletResponse();
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setBody("{\"keys\":[]}"));
            server.start();
            String base = server.url("/").toString();
            if (where.equals("resource_id")) {
                SecurityContextHolder.getContext().setAuthentication(
                        new AxiamAuthentication("user-1", List.of(), null, List.of(), null));
                MockHttpServletRequest request = new MockHttpServletRequest("GET", "/documents/x");
                request.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, Map.of("id", value));
                try (AxiamClient client = AxiamClient.builder(base, "acme").build()) {
                    new AxiamAuthorizationInterceptor(client).preHandle(request, response,
                            new HandlerMethod(new Documents(), Documents.class.getMethod("read")));
                }
                assertEquals(0, server.getRequestCount());
            } else {
                MockHttpServletRequest request = new MockHttpServletRequest("GET", "/x");
                if (where.equals("bearer_token")) {
                    request.addHeader("Authorization", "Bearer " + value);
                } else if (where.equals("session_cookie")) {
                    request.setCookies(new Cookie("axiam_access", value));
                } else {
                    throw new AssertionError("unknown where: " + where);
                }
                MockFilterChain chain = new MockFilterChain();
                filter(base).doFilter(request, response, chain);
                assertNull(chain.getRequest(), "the application was not reached");
            }
        }
        assertEquals(c.path("status").asInt(), response.getStatus());
        assertEquals(c.path("error").asText(),
                new ObjectMapper().readTree(response.getContentAsString()).path("error").asText());
    }

    @Test
    void anOverriddenMethodNeverMakesARequestSafe() throws Exception {
        MockHttpServletRequest onTheWire = new MockHttpServletRequest("POST", "/x");
        onTheWire.setCookies(new Cookie("axiam_access", "t"));
        var overridden = new HttpServletRequestWrapper(onTheWire) {
            @Override
            public String getMethod() {
                return "GET";
            }
        };
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter("http://127.0.0.1:1").doFilter(overridden, response, chain);
        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void onlyAWellKnownMetadataPathIsExemptFromAuthentication() {
        String prefix = Mcp.PROTECTED_RESOURCE_METADATA_PREFIX;
        for (String path : List.of(prefix, prefix + "/mcp")) {
            assertTrue(Mcp.isMetadataDocumentRequest(challenges(path), "GET", path));
        }
        for (String path : List.of("/admin", prefix + "x")) {
            McpGuardChallenges announced = challenges(path);
            assertTrue(announced.noCredential().contains(path));
            assertFalse(Mcp.isMetadataDocumentRequest(announced, "GET", path));
        }
    }

    private static McpGuardChallenges challenges(String path) {
        return new McpGuardChallenges("Bearer resource_metadata=\"https://api.example.test" + path + "\"",
                "x", null, path);
    }

    private static AxiamAuthenticationFilter filter(String base) {
        return new AxiamAuthenticationFilter(
                new JwksVerifier(base, JwksVerifier.LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience()),
                "acme");
    }

    public static class Documents {
        @AxiamRequireAccess(action = "read", resourceParam = "id")
        public void read() {
        }
    }
}
