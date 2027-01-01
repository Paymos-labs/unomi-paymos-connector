package io.paymos.unomi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosJson;
import io.paymos.unomi.core.PaymosProblemDetails;
import io.paymos.unomi.core.PaymosSigner;
import io.paymos.unomi.core.PaymosWebhookVerifier;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class ConformanceVectorsTest {

    private static final String EXPECTED_CONTRACT_SHA256 =
            "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

    private static byte[] readContractBytes() throws Exception {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/fixtures/contract.json")) {
            assertNotNull(in, "Pinned fixtures/contract.json must exist on test classpath");
            return in.readAllBytes();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void allTwentyContractConformanceVectorsAndPinnedSha256Pass() throws Exception {
        byte[] rawBytes = readContractBytes();
        byte[] normalizedBytes = new String(rawBytes, StandardCharsets.UTF_8)
                .replace("\r\n", "\n")
                .getBytes(StandardCharsets.UTF_8);
        String actualSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(normalizedBytes));
        assertEquals(EXPECTED_CONTRACT_SHA256, actualSha, "Pinned contract.json SHA-256 mismatch");

        Map<String, Object> contract = PaymosJson.parseObject(rawBytes);
        Map<String, Object> vectors = PaymosJson.getObject(contract, "vectors");
        assertNotNull(vectors);

        // 1. post_signing
        Map<String, Object> postVec = PaymosJson.getObject(vectors, "post_signing");
        String postSig = PaymosSigner.sign(
                PaymosJson.getString(postVec, "api_secret"),
                PaymosSigner.stringToSign(
                        PaymosJson.getString(postVec, "timestamp"),
                        PaymosJson.getString(postVec, "method"),
                        PaymosJson.getString(postVec, "path"),
                        PaymosJson.getString(postVec, "query"),
                        PaymosJson.getString(postVec, "body")));
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", postSig);
        assertEquals(PaymosJson.getString(postVec, "signature"), postSig);
        assertEquals(
                PaymosJson.getString(postVec, "authorization"),
                PaymosSigner.authorizationHeader(
                        PaymosJson.getString(postVec, "api_key"),
                        PaymosJson.getString(postVec, "api_secret"),
                        PaymosJson.getString(postVec, "timestamp"),
                        PaymosJson.getString(postVec, "method"),
                        PaymosJson.getString(postVec, "path"),
                        PaymosJson.getString(postVec, "query"),
                        PaymosJson.getString(postVec, "body")));

        // 2. post_empty_body_signing (body_hash == "", never sha256(""))
        Map<String, Object> emptyVec = PaymosJson.getObject(vectors, "post_empty_body_signing");
        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        String emptySig = PaymosSigner.sign(
                PaymosJson.getString(emptyVec, "api_secret"),
                PaymosSigner.stringToSign(
                        PaymosJson.getString(emptyVec, "timestamp"),
                        PaymosJson.getString(emptyVec, "method"),
                        PaymosJson.getString(emptyVec, "path"),
                        PaymosJson.getString(emptyVec, "query"),
                        PaymosJson.getString(emptyVec, "body")));
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", emptySig);
        assertEquals(PaymosJson.getString(emptyVec, "signature"), emptySig);

        // 3. get_query_signing (RFC 3986 encode-before-sort)
        Map<String, Object> queryVec = PaymosJson.getObject(vectors, "get_query_signing");
        String builtQuery = PaymosSigner.buildQuery(Map.of(
                "limit", 50,
                "project_id", "prj/a",
                "status", List.of("paid_over", "paid")));
        assertEquals(PaymosJson.getString(queryVec, "query"), builtQuery);
        String querySig = PaymosSigner.sign(
                PaymosJson.getString(queryVec, "api_secret"),
                PaymosSigner.stringToSign(
                        PaymosJson.getString(queryVec, "timestamp"),
                        PaymosJson.getString(queryVec, "method"),
                        PaymosJson.getString(queryVec, "path"),
                        builtQuery,
                        ""));
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", querySig);
        assertEquals(PaymosJson.getString(queryVec, "signature"), querySig);

        // 4. Primary webhook vector (dual-v1= constant-time verification)
        Map<String, Object> webhookVec = PaymosJson.getObject(vectors, "webhook");
        assertNotNull(webhookVec);
        String whSecret = PaymosJson.getString(webhookVec, "secret");
        long whTs = PaymosJson.getLong(webhookVec, "timestamp");
        byte[] whRaw = PaymosJson.getString(webhookVec, "raw_body").getBytes(StandardCharsets.UTF_8);
        String whSig = PaymosWebhookVerifier.computeSignatureHex(whSecret, whTs, whRaw);
        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", whSig);
        String dualHeader = PaymosJson.getString(webhookVec, "header");
        PaymosWebhookVerifier.SignatureVerificationResult whRes = PaymosWebhookVerifier.verifySignature(
                dualHeader, whRaw, List.of(whSecret), whTs, PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        assertTrue(whRes.valid(), "Primary dual-v1= webhook conformance vector must verify");

        // 5. All TON webhook vectors
        Map<String, Object> tonBlock = PaymosJson.getObject(vectors, "ton_webhooks");
        assertNotNull(tonBlock);
        String tonSecret = PaymosJson.getString(tonBlock, "secret");
        long tonNow = PaymosJson.getLong(tonBlock, "now");
        List<Object> tonVectors = PaymosJson.getArray(tonBlock, "vectors");
        assertNotNull(tonVectors);
        assertTrue(tonVectors.size() >= 12);
        for (Object item : tonVectors) {
            Map<String, Object> tv = (Map<String, Object>) item;
            String header = PaymosJson.getString(tv, "header");
            byte[] body = PaymosJson.getString(tv, "raw_body").getBytes(StandardCharsets.UTF_8);
            PaymosWebhookVerifier.PreflightResult verified = PaymosWebhookVerifier.verifyAndValidateEvent(
                    header, body, List.of(tonSecret), false, tonNow, 300, true, "/webhooks/paymos");
            assertTrue(verified.ok(), "TON webhook vector failed: " + PaymosJson.getString(tv, "name"));
            assertEquals(PaymosJson.getString(tv, "event_id"), verified.event().eventId());
            assertEquals(PaymosJson.getString(tv, "event_type"), verified.event().eventType());
            for (Object expObj : PaymosJson.getArray(tv, "expect")) {
                Map<String, Object> exp = (Map<String, Object>) expObj;
                List<Object> pathList = PaymosJson.getArray(exp, "path");
                String[] segs = pathList.stream().map(String::valueOf).toArray(String[]::new);
                assertEquals(exp.get("value"), PaymosJson.getPath(verified.event().data(), segs));
            }
        }

        // 6. RFC 9457 ProblemDetails conformance (flat 409 + multi 400)
        Map<String, Object> problemBlock = PaymosJson.getObject(vectors, "problem_details");
        assertNotNull(problemBlock);
        Map<String, Object> flatVec = PaymosJson.getObject(problemBlock, "flat");
        assertNotNull(flatVec);
        PaymosProblemDetails flatParsed = PaymosProblemDetails.parseStrict(
                PaymosJson.stringify(flatVec),
                PaymosJson.getLong(flatVec, "status").intValue()).orElseThrow();
        assertEquals(409, flatParsed.status());
        assertEquals("conflict", flatParsed.code());
        assertEquals("client_request_id", flatParsed.field());
        assertEquals("Conflict.", flatParsed.detail());

        Map<String, Object> multiVec = PaymosJson.getObject(problemBlock, "multi");
        assertNotNull(multiVec);
        PaymosProblemDetails multiParsed = PaymosProblemDetails.parseStrict(
                PaymosJson.stringify(multiVec),
                PaymosJson.getLong(multiVec, "status").intValue()).orElseThrow();
        assertEquals(400, multiParsed.status());
        assertEquals("validation_failed", multiParsed.code());
        assertEquals("Validation failed.", multiParsed.detail());
        assertEquals(1, multiParsed.errors().size());
        assertEquals("field_required", multiParsed.errors().iterator().next().code());
        assertEquals("address", multiParsed.errors().iterator().next().field());

        // 7. All invoice product vectors from contract.json
        Map<String, Object> invBlock = PaymosJson.getObject(vectors, "invoices");
        assertNotNull(invBlock);
        for (String invKey : List.of(
                "create_single_product", "create_multi_product", "legacy_without_products", "null_products")) {
            Map<String, Object> vec = PaymosJson.getObject(invBlock, invKey);
            assertNotNull(vec, "Missing invoice conformance vector: " + invKey);
            Map<String, Object> body = PaymosJson.getObject(vec, "body");
            Map<String, Object> resp = PaymosJson.getObject(vec, "response");
            assertNotNull(io.paymos.unomi.core.PaymosClient.validateCreateInvoiceInput(body, null));
            assertNotNull(io.paymos.unomi.core.PaymosInvoiceReconciler.sanitizeInvoiceState(resp));
        }

        // Verify RFC 9457 top-level detail/code/field are NEVER overwritten by first field error entry
        String multiErrJson = """
                {"type":"https://paymos.io/docs/errors/codes#validation_failed","title":"Validation Failed","status":400,"detail":"Top-level summary","code":"validation_failed","field":"order","errors":[{"code":"invalid_amount","field":"amount","message":"Amount precision exceeded"}]}""";
        PaymosProblemDetails multi = PaymosProblemDetails.parseStrict(multiErrJson, 400).orElseThrow();
        assertEquals("Top-level summary", multi.detail());
        assertEquals("validation_failed", multi.code());
        assertEquals("order", multi.field());
        assertEquals(1, multi.errors().size());
        assertEquals("invalid_amount", multi.errors().iterator().next().code());
    }
}
