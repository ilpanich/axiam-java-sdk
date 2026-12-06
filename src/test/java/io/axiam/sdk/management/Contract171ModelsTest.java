package io.axiam.sdk.management;

import io.axiam.sdk.errors.ValidationError;
import io.axiam.sdk.management.models.CaCertificate;
import io.axiam.sdk.management.models.Certificate;
import io.axiam.sdk.management.models.CertificateType;
import io.axiam.sdk.management.models.CreateCertificateRequest;
import io.axiam.sdk.management.models.KeyAlgorithm;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract 1.71, CONTRACT.md &sect;34.15 clauses (a), (b), (c) and (f): {@code KeyAlgorithm}
 * gains {@code EcdsaP384} and {@code EcdsaP521}, decodes as an open enumeration (&sect;27.13
 * rule 2, extended from {@code CertificateType}), the request builders take both new values,
 * and an unrecognised value read back is never re-sent (&sect;34.4 R-22).
 */
class Contract171ModelsTest extends ManagementTestBase {

    private static String certificateBody(String keyAlgorithm) {
        return ("{\"bound_service_account_id\":null,\"cert_type\":\"Device\","
                + "\"created_at\":\"2026-12-06T00:00:00Z\",\"fingerprint\":\"ab:cd\",\"id\":\"%s\","
                + "\"issuer_ca_id\":\"%s\",\"key_algorithm\":\"%s\",\"metadata\":{},"
                + "\"not_after\":\"2027-12-06T00:00:00Z\",\"not_before\":\"2026-12-06T00:00:00Z\","
                + "\"public_cert_pem\":\"-----BEGIN CERTIFICATE-----\\n-----END CERTIFICATE-----\","
                + "\"status\":\"Active\",\"subject\":\"device-001\",\"tenant_id\":\"%s\",\"user_id\":null}")
                .formatted(UUID.randomUUID(), EXAMPLE_ID, keyAlgorithm, TENANT_ID);
    }

    @Test
    void bothNewValuesAreKnownConstantsWithTheServersSpelling() throws Exception {
        assertEquals(KeyAlgorithm.ECDSA_P384, KeyAlgorithm.fromWire("EcdsaP384"));
        assertEquals(KeyAlgorithm.ECDSA_P521, KeyAlgorithm.fromWire("EcdsaP521"));
        assertEquals("\"EcdsaP384\"", JSON.writeValueAsString(KeyAlgorithm.ECDSA_P384));
        assertEquals("\"EcdsaP521\"", JSON.writeValueAsString(KeyAlgorithm.ECDSA_P521));
        assertEquals(KeyAlgorithm.UNKNOWN, KeyAlgorithm.fromWire("MlDsa65"));
    }

    @Test
    void aCertificateDecodesEachNewValueAndAnUnknownOneWithoutFailing() throws Exception {
        assertEquals(KeyAlgorithm.ECDSA_P384,
                JSON.readValue(certificateBody("EcdsaP384"), Certificate.class).keyAlgorithm());
        assertEquals(KeyAlgorithm.ECDSA_P521,
                JSON.readValue(certificateBody("EcdsaP521"), Certificate.class).keyAlgorithm());
        Certificate future = JSON.readValue(certificateBody("MlDsa65"), Certificate.class);
        assertEquals(KeyAlgorithm.UNKNOWN, future.keyAlgorithm());
        assertEquals("device-001", future.subject(), "the rest of the record is intact");
    }

    @Test
    void aListWithAnUnknownKeyAlgorithmDecodesEveryRecord() {
        mount("GET", "/api/v1/certificates", 200,
                "{\"items\":[" + certificateBody("EcdsaP384") + "," + certificateBody("EcdsaP521") + ","
                        + certificateBody("MlDsa65") + "," + certificateBody("Ed25519")
                        + "],\"total\":4,\"offset\":0,\"limit\":200}");
        List<Certificate> items = client.management().certificates().list(null).items();
        assertEquals(List.of(KeyAlgorithm.ECDSA_P384, KeyAlgorithm.ECDSA_P521, KeyAlgorithm.UNKNOWN,
                        KeyAlgorithm.ED25519),
                items.stream().map(Certificate::keyAlgorithm).toList());
    }

    @Test
    void aCaCertificateDecodesTheNewValues() throws Exception {
        String ca = ("{\"created_at\":\"2026-12-06T00:00:00Z\",\"fingerprint\":\"ab\",\"id\":\"%s\","
                + "\"key_algorithm\":\"%s\",\"not_after\":\"2036-12-06T00:00:00Z\","
                + "\"not_before\":\"2026-12-06T00:00:00Z\",\"organization_id\":\"%s\","
                + "\"public_cert_pem\":\"pem\",\"status\":\"Active\",\"subject\":\"Root\"}");
        assertEquals(KeyAlgorithm.ECDSA_P521, JSON.readValue(
                ca.formatted(UUID.randomUUID(), "EcdsaP521", ORG_ID), CaCertificate.class).keyAlgorithm());
        assertEquals(KeyAlgorithm.UNKNOWN, JSON.readValue(
                ca.formatted(UUID.randomUUID(), "EcdsaP256", ORG_ID), CaCertificate.class).keyAlgorithm());
    }

    @Test
    void aRequestBuilderSendsBothNewValues() throws Exception {
        Route generate = mount("POST", "/api/v1/certificates", 400,
                "{\"error\":\"validation_error\",\"message\":\"m\"}");
        for (KeyAlgorithm algorithm : List.of(KeyAlgorithm.ECDSA_P384, KeyAlgorithm.ECDSA_P521)) {
            assertThrows(ValidationError.class, () -> client.management().certificates().generate(
                    new CreateCertificateRequest(CertificateType.SERVER, EXAMPLE_ID, algorithm, null,
                            "api.example.test", null, null, 365)));
            assertEquals(algorithm.wire(), generate.last().json().path("key_algorithm").asText());
        }
        assertEquals("EcdsaP521", generate.last().json().path("key_algorithm").asText());
    }

    @Test
    void anUnknownKeyAlgorithmReadBackIsRefusedLocallyAndNeverSent() {
        Route generate = mount("POST", "/api/v1/certificates", 201, "{}");
        ValidationError refused = assertThrows(ValidationError.class, () -> client.management().certificates()
                .generate(new CreateCertificateRequest(CertificateType.DEVICE, EXAMPLE_ID, KeyAlgorithm.UNKNOWN,
                        null, "device-001", null, null, 365)));
        assertTrue(refused.getMessage().contains("key_algorithm"), refused.getMessage());
        assertEquals(0, generate.calls(), "refused before sending");
    }
}
