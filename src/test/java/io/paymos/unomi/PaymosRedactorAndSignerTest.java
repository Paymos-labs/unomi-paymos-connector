package io.paymos.unomi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.unomi.core.PaymosRedactor;
import io.paymos.unomi.core.PaymosSigner;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class PaymosRedactorAndSignerTest {

    private static final String SYNTH_SK_LIVE = String.join("_", "sk", "live", "SECRET999999");
    private static final String SYNTH_SK_TEST = String.join("_", "sk", "test", "SYNTHSECRET01");
    private static final String SYNTH_PK_LIVE = String.join("_", "pk", "live", "SYNTHPUB01");
    private static final String SYNTH_PK_TEST = String.join("_", "pk", "test", "SYNTHPUB01");
    private static final String SYNTH_RK_TEST = String.join("_", "rk", "test", "SYNTHPAYOUT1");
    private static final String SYNTH_WHSEC = String.join("_", "whsec", "redactor", "test", "012345");

    @Test
    void nestedSgrFlood20kIsLinearAndOver65536FailsClosed() {
        String sgr21k = "\u001b[31m".repeat(10_500) + SYNTH_SK_LIVE + "\u001b[0m".repeat(10_500);
        long t0 = System.nanoTime();
        String out = PaymosRedactor.redactSecrets(sgr21k);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertFalse(out.contains("SECRET999999"));
        assertTrue(elapsedMs < 500L, "Expected O(N) redaction on 21k SGR, took " + elapsedMs + "ms");

        String deepBomb = "\u001b[3".repeat(65_540) + "1m" + SYNTH_SK_LIVE;
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(deepBomb));
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.scrubControlChars(deepBomb));
    }

    @Test
    void embeddedEscAndRefused2ByteEscAndVt500AbortedControlStrings() {
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets("sk_te\u001b[3\u001bM1mst_SECRET99"));
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets("sk_te\u001b\u001b7Mst_SECRET99"));
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets("sk_te\u001b[3\u001b(B1mst_SECRET99"));

        List<String> refuseCases = List.of(
                "sk_te\u001b\u001b[KMst_SECRET99",
                "sk_te\u001b\u001b[2JMst_SECRET99",
                "sk_te\u001b\u001b[0 qMst_SECRET99",
                "sk_te\u001b\u001b]0;title\u0007Mst_SECRET99",
                "sk_te\u001b\u001bPdcs\u001b\\Mst_SECRET99",
                "sk_te\u001b\u001b_apc\u001b\\Mst_SECRET99",
                "sk_te\u001b\u001b^pm\u001b\\Mst_SECRET99",
                "sk_te\u001b\u001bXsos\u001b\\Mst_SECRET99",
                "sk_te\u001b\u001b(BMst_SECRET99"
        );
        for (String sample : refuseCases) {
            String out = PaymosRedactor.redactSecrets(sample);
            assertFalse(out.contains("SECRET99"), "Re-fused ESC leaked for: " + out);
        }

        // VT500 CAN (0x18), SUB (0x1A), and non-ST ESC aborting control strings + inner secrets
        String canAborted = "\u001b]0;hidden " + SYNTH_SK_LIVE + "\u0018after";
        assertFalse(PaymosRedactor.redactSecrets(canAborted).contains("SECRET999999"));
        String subAborted = "sk_te\u001b]0;noise\u001ast_SECRET99";
        assertFalse(PaymosRedactor.redactSecrets(subAborted).contains("SECRET99"));
        String escAborted = "sk_te\u001b]0;noise\u001bMst_SECRET99";
        assertFalse(PaymosRedactor.redactSecrets(escAborted).contains("SECRET99"));
        String innerInAborted = "\u001b]0;" + SYNTH_SK_LIVE + "\u001bMvisible";
        assertFalse(PaymosRedactor.redactSecrets(innerInAborted).contains("SECRET999999"));
    }

    @Test
    void rfc9110AuthHeaderForwardTrackerAndZeroFalsePositives() {
        List<String> zeroFpCases = List.of(
                "The authorization: check passed for Basic realm=\"Paymos\".",
                "'The authorization: check passed for Basic realm=\"Paymos\".'",
                "User authorization: granted for Basic realm=\"Paymos\". Next event logged.",
                "Please read the authorization: guide for OAuth flows.",
                "WWW-Authenticate: Bearer realm=\"Paymos\", error=\"invalid_token\"",
                "WWW-Authenticate: Basic realm=\"Paymos\"",
                "WWW-Authenticate: HMAC-SHA256 realm=\"Paymos\"",
                "{\"msg\":\"Bearer \\\"ok\\\"\",\"id\":\"public-order-456\"}",
                "{Authorization: CustomScheme x} WWW-Authenticate: Basic realm=\"Paymos\"",
                "{\"msg\":\"Authorization: \",\"other\":\"Basic realm=\\\"Paymos\\\"\"}",
                "The users' request got WWW-Authenticate: Basic realm=\"Paymos\".",
                "It's fine: users' accounts don't fail on WWW-Authenticate: Basic realm=\"Paymos\"."
        );
        for (String sample : zeroFpCases) {
            assertEquals(sample, PaymosRedactor.redactSecrets(sample), "False positive on: " + sample);
        }
        // Short unquoted Basic x under Authorization: MUST redact, while trailing Basic realm="Paymos" outside {} stays Zero-FP
        assertEquals(
                "{Authorization: Basic [REDACTED]}, Basic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("{Authorization: Basic x}, Basic realm=\"Paymos\""));

        Map<String, String> mustRedact = new LinkedHashMap<>();
        // Log-prefixed & preposition-prefixed headers
        mustRedact.put("[ERROR] Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("[ERROR] Authorization: Basic \"ok\"", "\"ok\"");
        mustRedact.put("[WARN] Authorization: Digest deadbeef1234", "deadbeef1234");
        mustRedact.put("[WARN] Authorization: OAuth my_oauth_secret_99", "my_oauth_secret_99");
        mustRedact.put("Request failed: Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("2026-12-20T12:00:00Z Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("Header - Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("HTTP_AUTHORIZATION=Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("Error in Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("Failed for Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("Request without Authorization: Basic realm=\"SECRET99\"", "SECRET99");
        // CustomScheme a}b / a]b raw & JSON-wrapped
        mustRedact.put("Authorization: CustomScheme a}b, Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("Authorization: CustomScheme a]b, Basic realm=\"SECRET99\"", "SECRET99");
        mustRedact.put("{\"msg\":\"Authorization: CustomScheme a}b, Basic realm=\\\"SECRET99\\\"\"}", "SECRET99");
        mustRedact.put("[{\"log\":\"[ERROR] Authorization: CustomScheme a]b, Basic realm=\\\"SECRET99\\\"\"}]", "SECRET99");
        mustRedact.put("Authorization" + ": Bearer SECRET99", "SECRET99");
        mustRedact.put("HMAC-SHA256 sig=\"SECRET99\"", "SECRET99");

        for (Map.Entry<String, String> entry : mustRedact.entrySet()) {
            String out = PaymosRedactor.redactSecrets(entry.getKey());
            assertFalse(out.contains(entry.getValue()),
                    "Auth header leaked for " + entry.getKey() + " => " + out);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void sensitiveObjectKeyExemptsOnlyTokensAndSharedPublicSensitiveIsolationAndDiamondDag() {
        assertFalse(PaymosRedactor.isSensitiveObjectKey("tokens"));
        assertFalse(PaymosRedactor.isSensitiveObjectKey("TOKENS"));
        for (String key : List.of(
                "token", "access_token", "access-token", "access.token", "access_tokens",
                "refresh_tokens", "api_tokens", "auth_tokens", "secret",
                "webhook_secret", "webhook-secret", "webhook.secret",
                "api_key", "api-key", "api.key", "apikey", "x-" + "api-key",
                "private_key", "private-key", "private.key",
                "signing-key", "signing.key", "access-key", "auth-key",
                "authorization", "signature")) {
            assertTrue(PaymosRedactor.isSensitiveObjectKey(key), "Expected sensitive key: " + key);
        }
        assertFalse(PaymosRedactor.isSensitiveObjectKey("idempotency_key"));

        // Shared object referenced under BOTH sensitive and public keys stays isolated
        Map<String, Object> shared = new LinkedHashMap<>();
        shared.put("label", "public-safe-value");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("network", "TRC20");
        payload.put("tokens", List.of("USDT", Map.of("symbol", "USDC", "minimum_deposit", "5.00")));
        payload.put("token", shared);
        payload.put("public_meta", shared);
        payload.put("access_token", "secret-val-2");
        payload.put("access_tokens", List.of("secret-val-3"));

        Map<String, Object> scrubbed = (Map<String, Object>) PaymosRedactor.redactObject(payload);
        assertEquals(List.of("USDT", Map.of("symbol", "USDC", "minimum_deposit", "5.00")), scrubbed.get("tokens"));
        assertEquals(PaymosRedactor.REDACTED, scrubbed.get("token"));
        assertEquals(Map.of("label", "public-safe-value"), scrubbed.get("public_meta"));
        assertEquals(PaymosRedactor.REDACTED, scrubbed.get("access_token"));
        assertEquals(PaymosRedactor.REDACTED, scrubbed.get("access_tokens"));

        // Reverse order (public visited before sensitive) still isolates properly
        Map<String, Object> rev = new LinkedHashMap<>();
        rev.put("public_meta", shared);
        rev.put("api_tokens", shared);
        Map<String, Object> scrubbedRev = (Map<String, Object>) PaymosRedactor.redactObject(rev);
        assertEquals(Map.of("label", "public-safe-value"), scrubbedRev.get("public_meta"));
        assertEquals(PaymosRedactor.REDACTED, scrubbedRev.get("api_tokens"));

        // Embedded secrets inside tokens array are still redacted
        Map<String, Object> poisoned = (Map<String, Object>) PaymosRedactor.redactObject(
                Map.of("tokens", List.of("USDT", SYNTH_SK_LIVE)));
        assertEquals(List.of("USDT", PaymosRedactor.REDACTED), poisoned.get("tokens"));

        // Cycle protection
        Map<String, Object> cyclic = new LinkedHashMap<>();
        cyclic.put("self", cyclic);
        Map<String, Object> scrubbedCycle = (Map<String, Object>) PaymosRedactor.redactObject(cyclic);
        assertEquals("[Circular]", scrubbedCycle.get("self"));

        // Diamond DAG (2^26 paths, 27 unique maps) finishes in O(V+E) without starving clean siblings
        Map<String, Object> dag = new LinkedHashMap<>();
        dag.put("leaf", SYNTH_SK_LIVE);
        for (int i = 0; i < 26; i++) {
            Map<String, Object> parent = new LinkedHashMap<>();
            parent.put("left", dag);
            parent.put("right", dag);
            dag = parent;
        }
        Map<String, Object> dagWithSibling = new LinkedHashMap<>();
        dagWithSibling.put("dag", dag);
        dagWithSibling.put("sibling", Map.of("ok", "preserved"));
        long t0 = System.nanoTime();
        Map<String, Object> scrubbedDag = (Map<String, Object>) PaymosRedactor.redactObject(dagWithSibling);
        long dagMs = (System.nanoTime() - t0) / 1_000_000L;
        assertNotNull(scrubbedDag);
        assertTrue(dagMs < 150L, "Diamond DAG took too long: " + dagMs + "ms");
        assertEquals(Map.of("ok", "preserved"), scrubbedDag.get("sibling"),
                "Clean sibling after deep diamond DAG must not be starved by node budget");

        // > 10_000 unique nodes fail closed to [REDACTED]
        List<Map<String, Object>> wide = new ArrayList<>(10_050);
        for (int i = 0; i < 10_050; i++) {
            wide.add(Map.of("id", i));
        }
        List<Object> capped = (List<Object>) PaymosRedactor.redactObject(wide);
        assertEquals(PaymosRedactor.REDACTED, capped.get(10_040));
    }

    @Test
    void authHeaderMultiTokenUnclosedQuotesShortTokensAndSingleQuotedTracker() {
        String authBearer = "Authorization" + ": Bearer ";
        // Multi-token comma/semicolon/whitespace & unclosed trailing quotes MUST fail closed
        for (String sample : List.of(
                "Bearer \"SECRET1\", \"SECRET2\"",
                "Bearer \"SECRET1\", \"SECRET2",
                authBearer + "\"SECRET1\", \"SECRET2",
                authBearer + "\"SECRET1\"; \"SECRET2\", SECRET3 \"SECRET4",
                "Bearer \"SECRET1\" \"SECRET2\"",
                authBearer + "\"SECRET1 SECRET2"
        )) {
            String out = PaymosRedactor.redactSecrets(sample);
            assertFalse(out.contains("SECRET1"), "SECRET1 leaked in: " + out);
            assertFalse(out.contains("SECRET2"), "SECRET2 leaked in: " + out);
            assertFalse(out.contains("SECRET3"), "SECRET3 leaked in: " + out);
            assertFalse(out.contains("SECRET4"), "SECRET4 leaked in: " + out);
        }

        // Short unquoted tokens under Authorization: header MUST redact
        assertEquals("Authorization: Basic [REDACTED]", PaymosRedactor.redactSecrets("Authorization: Basic x"));
        assertEquals(authBearer + "[REDACTED]", PaymosRedactor.redactSecrets(authBearer + "abc"));
        assertEquals(authBearer + "[REDACTED], [REDACTED]",
                PaymosRedactor.redactSecrets(authBearer + "x, y"));

        // JSON sibling keys and WWW-Authenticate MUST stay 100% Zero-FP
        String jsonMulti = "{\"Authorization\": \"Bearer \\\"SECRET1\\\", \\\"SECRET2\\\"\", \"currency\": \"USDT\"}";
        String scrubbedJson = PaymosRedactor.redactSecrets(jsonMulti);
        assertFalse(scrubbedJson.contains("SECRET1"));
        assertFalse(scrubbedJson.contains("SECRET2"));
        assertTrue(scrubbedJson.contains("\"currency\": \"USDT\""), "JSON sibling corrupted: " + scrubbedJson);

        String sibLine = authBearer + "\"SECRET1\", \"user\": \"alice\"";
        String scrubbedSib = PaymosRedactor.redactSecrets(sibLine);
        assertFalse(scrubbedSib.contains("SECRET1"));
        assertTrue(scrubbedSib.contains("\"user\": \"alice\""), "Sibling key corrupted: " + scrubbedSib);

        // Single-quoted wrapper tracking (a}b inside '...') & plural possessive users' handling
        String singleWrapped = "{'msg': 'Authorization: CustomScheme a}b, Basic realm=\"SECRET99\"'}";
        assertFalse(PaymosRedactor.redactSecrets(singleWrapped).contains("SECRET99"));

        String singleSibling = "{'a': 'users', 'h': 'Authorization: Basic x'}, Basic realm=\"Paymos\"";
        String scrubbedSingleSib = PaymosRedactor.redactSecrets(singleSibling);
        assertTrue(scrubbedSingleSib.contains("'a': 'users'"), "users string corrupted: " + scrubbedSingleSib);
        assertTrue(scrubbedSingleSib.contains("Authorization: Basic [REDACTED]"),
                "Basic x leaked: " + scrubbedSingleSib);
        assertTrue(scrubbedSingleSib.endsWith("Basic realm=\"Paymos\""),
                "Trailing challenge corrupted: " + scrubbedSingleSib);

        // [C-4-R2]: All 10 decoy / empty / challenge first-token smuggling repros MUST redact
        for (String repro : List.of(
                "Basic \"ok\", \"SECRET2\"",
                "Basic \"ok\", \"SECRET2",
                "Bearer \"ok\", \"SECRET2\"",
                "Token \"ok\", \"SECRET2\"",
                "Basic ok, SECRET2",
                "Bearer ok, SECRET2",
                "Basic \"ok\", \"a\", \"SECRET3\"",
                "Bearer \"\", \"SECRET2\"",
                "Authorization: Basic \"\", \"SECRET2\"",
                authBearer + "\"\", \"SECRET2\"",
                "Basic realm=\"Paymos\", \"SECRET2\"",
                "Basic realm=\"Paymos\", SECRET2"
        )) {
            String out = PaymosRedactor.redactSecrets(repro);
            assertFalse(out.contains("SECRET2"), "SECRET2 leaked in: " + repro + " => " + out);
            assertFalse(out.contains("SECRET3"), "SECRET3 leaked in: " + repro + " => " + out);
        }

        // [C-4-R2]: Zero-FP checks remain 100% intact
        assertEquals(
                "WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\""));
        assertEquals(
                "The users' logs showed WWW-Authenticate: Basic realm=\"Paymos\".",
                PaymosRedactor.redactSecrets("The users' logs showed WWW-Authenticate: Basic realm=\"Paymos\"."));
        assertEquals(
                "{\"a\":\"Authorization: Basic [REDACTED]\",\"WWW-Authenticate\":\"Basic realm=\\\"Paymos\\\"\"}",
                PaymosRedactor.redactSecrets(
                        "{\"a\":\"Authorization: Basic x\",\"WWW-Authenticate\":\"Basic realm=\\\"Paymos\\\"\"}"));
        assertEquals(
                "{'a':'Authorization: Basic [REDACTED]','WWW-Authenticate':'Basic realm=\"Paymos\"'}",
                PaymosRedactor.redactSecrets(
                        "{'a':'Authorization: Basic x','WWW-Authenticate':'Basic realm=\"Paymos\"'}"));

        // [M-R3-1]: Zero-FP on ordinary English prose following comma-separated non-Authorization phrases & WWW-Authenticate
        for (String prose : List.of(
                "Basic authentication, contact support.",
                "Bearer token, please verify your settings.",
                "Basic setup, review docs, then deploy.",
                "Token validation, inspect headers.",
                "Basic mode, switch to production.",
                "OAuth setup, enable webhooks.",
                "Basic steps, follow the guide.",
                "The server returned WWW-Authenticate: Basic realm=\"Paymos\", please retry.",
                "Log: WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\", retrying request."
        )) {
            assertEquals(prose, PaymosRedactor.redactSecrets(prose), "Prose corrupted: " + prose);
        }

        // [C-4-R2]: O(N) performance on 10k-comma decoy bomb
        String decoyBomb = "Basic " + "\"ok\", ".repeat(10_000) + "\"SECRET99\"";
        long bombStart = System.nanoTime();
        String bombOut = PaymosRedactor.redactSecrets(decoyBomb);
        long bombMs = (System.nanoTime() - bombStart) / 1_000_000L;
        assertFalse(bombOut.contains("SECRET99"), "SECRET99 leaked after 10k decoys");
        assertTrue(bombMs < 500L, "10k-comma decoy bomb must stay O(N), took " + bombMs + "ms");
    }

    @Test
    @SuppressWarnings("unchecked")
    void taintedSubtreesAreNeverMemoizedAcrossDepthOrCycleBoundaries() {
        // 1. Depth-truncated visit first must NOT poison shallower sibling via state.memo
        Map<String, Object> sharedLeaf = new LinkedHashMap<>();
        sharedLeaf.put("nested", Map.of("public_tag", "clean-value", "leak", SYNTH_SK_LIVE));

        Map<String, Object> deepBranch = sharedLeaf;
        for (int i = 0; i < 15; i++) {
            Map<String, Object> wrap = new LinkedHashMap<>();
            wrap.put("d", deepBranch);
            deepBranch = wrap;
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("deep", deepBranch);
        root.put("shallow", sharedLeaf);

        Map<String, Object> out = (Map<String, Object>) PaymosRedactor.redactObject(root);
        Map<String, Object> shallowOut = (Map<String, Object>) out.get("shallow");
        assertTrue(shallowOut.get("nested") instanceof Map<?, ?>,
                "Shallow sibling must NOT inherit depth-truncated [REDACTED] from memo: " + shallowOut);
        Map<String, Object> nestedOut = (Map<String, Object>) shallowOut.get("nested");
        assertEquals("clean-value", nestedOut.get("public_tag"));
        assertEquals(PaymosRedactor.REDACTED, nestedOut.get("leak"));

        // 2. Ancestor-cycle hit inside first branch must NOT poison second sibling branch via state.memo
        Map<String, Object> nodeA = new LinkedHashMap<>();
        Map<String, Object> nodeB = new LinkedHashMap<>();
        nodeA.put("name", "node-a");
        nodeA.put("next", nodeB);
        nodeB.put("name", "node-b");
        nodeB.put("next", nodeA);

        Map<String, Object> cycleRoot = new LinkedHashMap<>();
        cycleRoot.put("first", nodeA);
        cycleRoot.put("second", nodeB);

        Map<String, Object> cycleOut = (Map<String, Object>) PaymosRedactor.redactObject(cycleRoot);
        Map<String, Object> secondB = (Map<String, Object>) cycleOut.get("second");
        assertEquals("node-b", secondB.get("name"));
        assertTrue(secondB.get("next") instanceof Map<?, ?>,
                "Second sibling B->A must resolve A cleanly instead of inheriting cached [Circular]: " + secondB);
        Map<String, Object> secondA = (Map<String, Object>) secondB.get("next");
        assertEquals("node-a", secondA.get("name"));
        assertEquals("[Circular]", secondA.get("next"));
    }

    @Test
    void queryAndPathSignerWidgetAllowlistAndSecretAndScopeGuards() {
        for (String cleanId : List.of("WGT_.abc123", "WGT_!abc123", "order-wgt_123", "wgt_123")) {
            String q1 = PaymosSigner.buildQuery(Map.of("external_order_id", cleanId));
            assertTrue(q1.startsWith("?external_order_id="));
            String q2 = PaymosSigner.buildQuery(Map.of("external_id", cleanId));
            assertTrue(q2.startsWith("?external_id="));
            assertEquals(q1, PaymosSigner.canonicalizeQuery(q1));
            assertEquals(q2, PaymosSigner.canonicalizeQuery(q2));
        }

        // Smuggled credentials on external_order_id / external_id MUST be rejected
        for (String bad : List.of("wgt_foo%20sk_live_SECRET99", SYNTH_SK_LIVE, SYNTH_WHSEC)) {
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosSigner.buildQuery(Map.of("external_order_id", bad)));
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosSigner.buildQuery(Map.of("external_id", bad)));
        }

        // Bearer SECRET99 in cursor MUST be rejected
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.buildQuery(Map.of("cursor", "Bearer SECRET99")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.canonicalizeQuery("?cursor=Bearer%20SECRET99"));

        // Active api_secret or credential prefix in URL path MUST be rejected
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_PK_TEST, SYNTH_SK_TEST,
                        "GET", "/v1/invoices/" + SYNTH_SK_TEST, null, "", 1_700_000_000L));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_PK_TEST, SYNTH_SK_TEST,
                        "GET", "/v1/invoices/Bearer%20SECRET99", null, "", 1_700_000_000L));

        // Route-vs-role & route-vs-environment enforcement
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_PK_TEST, SYNTH_SK_TEST,
                        "GET", "/v1/time", null, "", 1_700_000_000L));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_PK_TEST, SYNTH_SK_TEST,
                        "GET", "/v1/balances", null, "", 1_700_000_000L));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_RK_TEST, SYNTH_SK_TEST,
                        "GET", "/v1/invoices", null, "", 1_700_000_000L));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest(SYNTH_PK_LIVE, SYNTH_SK_LIVE,
                        "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", null, "", 1_700_000_000L));

        // Valid Payout key on /v1/balances succeeds
        PaymosSigner.SignedRequest balReq = PaymosSigner.signRequest(
                SYNTH_RK_TEST, SYNTH_SK_TEST, "GET", "/v1/balances", null, "", 1_700_000_000L);
        assertTrue(balReq.authorization().startsWith("HMAC-SHA256 " + SYNTH_RK_TEST + ":"));
    }
}
