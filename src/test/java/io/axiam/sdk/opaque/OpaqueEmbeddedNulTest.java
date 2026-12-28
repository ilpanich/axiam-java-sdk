package io.axiam.sdk.opaque;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.axiam.sdk.errors.NetworkError;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The C ABI takes NUL-terminated strings, so a password with an embedded NUL
 * would reach the library shortened. It is refused before any native call.
 */
class OpaqueEmbeddedNulTest {

    private static final char[] TRUNCATABLE = "abc\u0000def".toCharArray();

    private FakeOpaqueNative lib;

    @BeforeEach
    void installFake() {
        lib = OpaqueTestSupport.installFake();
    }

    @AfterEach
    void restoreLoader() {
        OpaqueTestSupport.reset();
    }

    private static KsfParams argon2id() {
        ObjectNode wire = new ObjectMapper().createObjectNode();
        wire.put("ksf", "argon2id");
        wire.put("memory_kib", 19456);
        wire.put("iterations", 2);
        wire.put("parallelism", 1);
        return KsfParams.fromWire(wire);
    }

    private static void assertRefused(Runnable call) {
        NetworkError refused = assertThrows(NetworkError.class, call::run);
        assertTrue(refused.getMessage().contains("NUL"), refused.getMessage());
        assertFalse(refused.getMessage().contains("abc"), "the error must not echo the password");
        assertFalse(refused.getMessage().contains("def"), "the error must not echo the password");
    }

    @Test
    void startRefusesAnEmbeddedNul() {
        assertRefused(() -> Opaque.startLogin(TRUNCATABLE));
        assertRefused(() -> Opaque.startRegistration(TRUNCATABLE));
        assertEquals(0, lib.statesAlive());
    }

    @Test
    void finishRefusesAnEmbeddedNulAndSpendsNothing() {
        try (LoginExchange login = Opaque.startLogin("abc".toCharArray());
                RegistrationExchange registration = Opaque.startRegistration("abc".toCharArray())) {
            assertRefused(() -> login.finish(TRUNCATABLE, "00", argon2id()));
            assertRefused(() -> registration.finish(TRUNCATABLE, "00", argon2id()));
            assertEquals(2, lib.statesAlive());
            assertEquals(0, lib.ksfAlive());
        }
        assertEquals(0, lib.statesAlive());
    }
}
