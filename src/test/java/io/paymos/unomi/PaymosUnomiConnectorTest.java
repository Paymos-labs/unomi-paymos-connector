package io.paymos.unomi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.unomi.PaymosWebhookIngressHandler.HttpRequestView;
import io.paymos.unomi.PaymosWebhookIngressHandler.HttpResponseView;
import io.paymos.unomi.core.InMemoryReplayStore;
import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosJson;
import io.paymos.unomi.core.PaymosReplayStore;
import io.paymos.unomi.core.PaymosWebhookVerifier;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.unomi.api.CustomItem;
import org.apache.unomi.api.Event;
import org.apache.unomi.api.Profile;
import org.apache.unomi.api.actions.Action;
import org.apache.unomi.api.services.EventService;
import org.junit.jupiter.api.Test;

final class PaymosUnomiConnectorTest {

    private static final String WHSEC_PRIMARY = String.join("_", "whsec", "unomi", "prim", "01");
    private static final String WHSEC_SECONDARY = String.join("_", "whsec", "unomi", "prev", "02");
    private static final String SYNTH_SK_LIVE = String.join("_", "sk", "live", "SECRET999999");

    @Test
    void osgiBlueprintAndCxsDefinitionsMatchExecutorAndEventType() throws Exception {
        try (InputStream bp = getClass().getResourceAsStream("/OSGI-INF/blueprint/blueprint.xml")) {
            assertNotNull(bp, "OSGI-INF/blueprint/blueprint.xml must exist");
            String xml = new String(bp.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(xml.contains("Copyright 2026 Paymos Labs"));
            assertFalse(xml.contains("Licensed to the Apache Software Foundation"));
            assertTrue(xml.contains("org.apache.unomi.api.actions.ActionExecutor"));
            assertTrue(xml.contains("value=\"paymosRecordPaymentAction\""));
            assertTrue(xml.contains("io.paymos.unomi.PaymosRecordPaymentActionExecutor"));
        }

        try (InputStream act = getClass().getResourceAsStream("/META-INF/cxs/actions/paymosRecordPaymentAction.json")) {
            assertNotNull(act);
            Map<String, Object> actionDef = PaymosJson.parseObject(act.readAllBytes());
            assertEquals(PaymosRecordPaymentActionExecutor.ACTION_EXECUTOR_ID,
                    PaymosJson.getString(actionDef, "actionExecutor"));
            assertEquals("paymosRecordPaymentAction",
                    PaymosJson.getPath(actionDef, "metadata", "id"));
        }

        try (InputStream rule = getClass().getResourceAsStream("/META-INF/cxs/rules/paymosConversionRule.json")) {
            assertNotNull(rule);
            Map<String, Object> ruleDef = PaymosJson.parseObject(rule.readAllBytes());
            assertEquals(PaymosUnomiEventMapper.EVENT_TYPE,
                    PaymosJson.getPath(ruleDef, "condition", "parameterValues", "eventTypeId"));
            List<Object> actions = PaymosJson.getArray(ruleDef, "actions");
            assertNotNull(actions);
            assertEquals(1, actions.size());
            assertEquals("paymosRecordPaymentAction",
                    PaymosJson.getPath(actions.get(0), "type"));
        }

        for (String propName : List.of(
                "paymosLastInvoiceId", "paymosLastPaymentStatus", "paymosPaidCount",
                "paymosPaidLateCount", "paymosLastPaidLateAt", "paymosLastCurrency", "paymosLastNetwork",
                "paymosLastOrderAmount", "paymosIsTest", "paymosLastEventId",
                "paymosLastEventType", "paymosUpdatedAt", "paymosLastDepositId",
                "paymosLastDepositReorged", "paymosLastWithdrawalId", "paymosLastWithdrawalStatus",
                "paymosLastWithdrawalRewound", "paymosLastRefundId", "paymosLastRefundStatus",
                "paymosSandboxEventCount", "paymosSandboxLastEventId", "paymosSandboxLastEventType",
                "paymosSandboxLastStatus", "paymosSandboxUpdatedAt")) {
            try (InputStream prop = getClass().getResourceAsStream(
                    "/META-INF/cxs/properties/profiles/paymos/" + propName + ".json")) {
                assertNotNull(prop, "Missing CXS property definition: " + propName);
                Map<String, Object> def = PaymosJson.parseObject(prop.readAllBytes());
                assertEquals(propName, PaymosJson.getPath(def, "metadata", "id"));
            }
        }
    }

    @Test
    void actionExecutorMapsAllFamiliesEnforcesLiveSandboxIsolationMonotonicityAndZeroSecrets() {
        PaymosRecordPaymentActionExecutor executor = new PaymosRecordPaymentActionExecutor();
        Action defaultAction = new Action();
        defaultAction.setActionTypeId(PaymosRecordPaymentActionExecutor.ACTION_EXECUTOR_ID);

        Profile profile = new Profile("prof_unomi_1");

        // 1. Live invoice.paid updates profile and increments paymosPaidCount to 1
        Event paidEvt = mapVerified(
                "evt_live_1", "invoice.paid", 1_700_000_100L, false,
                Map.of("invoice_id", "inv_live_1", "status", "paid", "is_final", true, "is_test", false,
                        "order", Map.of("amount", "99.50", "currency", "USD", "external_id", "ord-1"),
                        "payment", Map.of("currency", "USDT", "network", "TRC20", "chain_id", 728_126_428L,
                                "paid", "99.50", "received", "99.50", "address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL")),
                profile);
        assertEquals(PaymosUnomiEventMapper.EVENT_TYPE, paidEvt.getEventType());
        assertEquals("paymos:live:evt_live_1", paidEvt.getItemId());
        assertTrue(paidEvt.getTarget() instanceof CustomItem);
        // Raw deposit address must NEVER be leaked onto event or profile
        assertFalse(paidEvt.getProperties().toString().contains("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"));

        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, paidEvt));
        assertEquals("inv_live_1", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_INVOICE_ID));
        assertEquals("paid", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals("USDT", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_CURRENCY));
        assertEquals("TRC20", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_NETWORK));
        assertEquals(Boolean.FALSE, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_IS_TEST));
        assertEquals(1_700_000_100L, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_UPDATED_AT));

        // Duplicate event ID & regressive timestamp return NO_CHANGE and never double-count
        assertEquals(EventService.NO_CHANGE, executor.execute(defaultAction, paidEvt));
        Event staleEvt = mapVerified(
                "evt_live_old", "invoice.confirming", 1_700_000_050L, false,
                Map.of("invoice_id", "inv_live_1", "status", "confirming", "is_final", false, "is_test", false),
                profile);
        assertEquals(EventService.NO_CHANGE, executor.execute(defaultAction, staleEvt));
        assertEquals("paid", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));

        // 2. Sandbox webhook NEVER mutates live conversion counters (default allowSandbox=false -> NO_CHANGE)
        Event sandboxPaid = mapVerified(
                "evt_sb_1", "invoice.paid", 1_700_000_200L, true,
                Map.of("invoice_id", "inv_sb_1", "status", "paid", "is_final", true, "is_test", true,
                        "payment", Map.of("currency", "USDT", "network", "TON_TESTNET", "chain_id", -3L)),
                profile);
        assertEquals(EventService.NO_CHANGE, executor.execute(defaultAction, sandboxPaid));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals("inv_live_1", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_INVOICE_ID));
        assertNull(profile.getProperty(PaymosRecordPaymentActionExecutor.SANDBOX_EVENT_COUNT));

        // Even with allowSandboxProfileUpdates=true, sandbox writes ONLY paymosSandbox* and NEVER touches live counters!
        Action sandboxOptIn = new Action();
        sandboxOptIn.setActionTypeId(PaymosRecordPaymentActionExecutor.ACTION_EXECUTOR_ID);
        sandboxOptIn.setParameter(PaymosRecordPaymentActionExecutor.PARAM_ALLOW_SANDBOX_UPDATES, Boolean.TRUE);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(sandboxOptIn, sandboxPaid));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals("inv_live_1", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_INVOICE_ID));
        assertEquals(Boolean.FALSE, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_IS_TEST));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.SANDBOX_EVENT_COUNT));
        assertEquals("evt_sb_1", profile.getProperty(PaymosRecordPaymentActionExecutor.SANDBOX_LAST_EVENT_ID));

        // 3. Live invoice.paid_late preserves terminal expired status and increments paymosPaidLateCount
        Event paidLateEvt = mapVerified(
                "evt_live_late", "invoice.paid_late", 1_700_000_300L, false,
                Map.of("invoice_id", "inv_live_2", "status", "expired", "is_final", true, "paid_late", true,
                        "paid_late_at", 1_700_000_300L, "expires_at", 1_700_000_250L, "is_test", false),
                profile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, paidLateEvt));
        assertEquals("expired", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_LATE_COUNT));
        assertEquals(1, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));

        // 4. payment_channel.deposit.confirmed increments paymosPaidCount; reorged does NOT
        Event depConfirmed = mapVerified(
                "evt_dep_1", "payment_channel.deposit.confirmed", 1_700_000_400L, false,
                Map.of("id", "pcd_10", "status", "confirmed", "is_final", true, "is_test", false,
                        "currency", "USDC", "network", "ERC20", "chain_id", 1L, "gross", "50.00"),
                profile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, depConfirmed));
        assertEquals(2, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals("pcd_10", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_DEPOSIT_ID));

        Event depReorged = mapVerified(
                "evt_dep_reorg", "payment_channel.deposit.reorged", 1_700_000_450L, false,
                Map.of("id", "pcd_11", "status", "reorged", "is_final", false, "is_test", false,
                        "currency", "USDC", "network", "ERC20", "chain_id", 1L, "gross", "50.00"),
                profile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, depReorged));
        assertEquals(2, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals(Boolean.TRUE, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_DEPOSIT_REORGED));

        // 5. withdrawal.completion_rewound -> signed & refund.completed (withdrawal.completed with type=refund)
        Event wdRewound = mapVerified(
                "evt_wd_rw", "withdrawal.completion_rewound", 1_700_000_500L, false,
                Map.of("withdrawal_id", "wdr_9", "status", "signed", "is_final", false, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "amount", "20.00"),
                profile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, wdRewound));
        assertEquals("signed", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_WITHDRAWAL_STATUS));
        assertEquals(Boolean.TRUE, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_WITHDRAWAL_REWOUND));
        assertEquals(2, profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));

        Event refundDone = mapVerified(
                "evt_ref_1", "withdrawal.completed", 1_700_000_550L, false,
                Map.of("withdrawal_id", "wdr_ref9", "invoice_id", "inv_live_1", "mode", "full", "type", "refund",
                        "status", "completed", "is_final", true, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "amount", "10.00"),
                profile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(defaultAction, refundDone));
        assertEquals("wdr_ref9", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_REFUND_ID));
        assertEquals("completed", profile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_REFUND_STATUS));

        // 6. Poisoned event with secret/credential rejected fail-closed (zero profile mutation)
        Event poisoned = new Event("evt_poison", PaymosUnomiEventMapper.EVENT_TYPE, null, profile, "paymos", null, null, null);
        poisoned.setProperties(Map.of(
                PaymosUnomiEventMapper.PROP_EVENT_ID, "evt_poison",
                PaymosUnomiEventMapper.PROP_EVENT_TYPE, "invoice.paid",
                PaymosUnomiEventMapper.PROP_IS_TEST, false,
                PaymosUnomiEventMapper.PROP_OCCURRED_AT, 1_700_000_999L,
                PaymosUnomiEventMapper.PROP_INVOICE_ID, "inv_p1",
                PaymosUnomiEventMapper.PROP_STATUS, "paid",
                "leaked_note", SYNTH_SK_LIVE));
        assertEquals(EventService.NO_CHANGE, executor.execute(defaultAction, poisoned));
        assertFalse(profile.getProperties().toString().contains("SECRET999999"));
    }

    @Test
    void ingressEnforcesPreBodyOrder405To400DualSecret403BeforeReplayStaleSuppressionAnd503Scrubbing() {
        AtomicInteger dispatches = new AtomicInteger(0);
        AtomicBoolean shouldFailDispatch = new AtomicBoolean(false);
        PaymosRecordPaymentActionExecutor executor = new PaymosRecordPaymentActionExecutor();
        Action ruleAction = new Action();
        ruleAction.setActionTypeId(PaymosRecordPaymentActionExecutor.ACTION_EXECUTOR_ID);
        Profile liveProfile = new Profile("prof_live_99");
        InMemoryReplayStore replayStore = new InMemoryReplayStore();
        long now = 1_700_000_200L;

        PaymosWebhookIngressHandler handler = PaymosWebhookIngressHandler
                .builder((unomiEvent, verified) -> {
                    if (shouldFailDispatch.get()) {
                        throw new RuntimeException("DB crash containing " + SYNTH_SK_LIVE + " and " + WHSEC_PRIMARY);
                    }
                    dispatches.incrementAndGet();
                    return executor.execute(ruleAction, unomiEvent);
                })
                .sandbox(false)
                .primarySecret(WHSEC_PRIMARY)
                .secondarySecret(WHSEC_SECONDARY)
                .replayStore(replayStore)
                .profileResolver(evt -> liveProfile)
                .clockSeconds(() -> now)
                .build();

        // 1. Pre-body preflight order 405 -> 413 -> 415 -> 400 + Connection: close, NEVER reading body stream!
        AtomicBoolean streamOpened = new AtomicBoolean(false);
        PaymosWebhookIngressHandler.BodyStreamSupplier failIfRead = () -> {
            streamOpened.set(true);
            return new ByteArrayInputStream("{}".getBytes(StandardCharsets.UTF_8));
        };

        // 405 beats 413/415/400
        HttpResponseView r405 = handler.handle(new HttpRequestView("GET", "/webhooks/paymos?bad=%ZZ",
                Map.of("Content-Length", List.of("99999999"), "Content-Type", List.of("text/plain")), failIfRead));
        assertEquals(405, r405.status());
        assertEquals("POST", r405.headers().get("Allow"));
        assertEquals("close", r405.headers().get("Connection"));
        assertFalse(streamOpened.get(), "Body stream must NEVER be opened on 405");

        // 413 beats 415/400
        HttpResponseView r413 = handler.handle(new HttpRequestView("POST", "/webhooks/paymos?bad=%ZZ",
                Map.of("Content-Length", List.of("2000000"), "Content-Type", List.of("text/plain")), failIfRead));
        assertEquals(413, r413.status());
        assertEquals("close", r413.headers().get("Connection"));
        assertFalse(streamOpened.get(), "Body stream must NEVER be opened on 413");

        // 415 beats 400
        HttpResponseView r415 = handler.handle(new HttpRequestView("POST", "/webhooks/paymos?bad=%ZZ",
                Map.of("Content-Type", List.of("text/plain")), failIfRead));
        assertEquals(415, r415.status());
        assertEquals("close", r415.headers().get("Connection"));
        assertFalse(streamOpened.get(), "Body stream must NEVER be opened on 415");

        // 400 malformed URL percent escape
        HttpResponseView r400 = handler.handle(new HttpRequestView("POST", "/webhooks/paymos?bad=%ZZ",
                Map.of("Content-Type", List.of("application/json")), failIfRead));
        assertEquals(400, r400.status());
        assertEquals("close", r400.headers().get("Connection"));
        assertFalse(streamOpened.get(), "Body stream must NEVER be opened on 400 preflight");

        // 2. 403 environment mismatch (sandbox event on live endpoint) checked BEFORE replay store!
        byte[] sandboxBody = PaymosJson.stringify(Map.of(
                "event_id", "evt_env_mismatch",
                "event_type", "invoice.paid",
                "version", 1,
                "occurred_at", now,
                "data", Map.of("invoice_id", "inv_env_1", "status", "paid", "is_final", true, "is_test", true)
        )).getBytes(StandardCharsets.UTF_8);
        String sbSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, sandboxBody, null);
        HttpResponseView r403 = handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(sbSig)),
                sandboxBody));
        assertEquals(403, r403.status());
        assertEquals(0, replayStore.processedCount(), "403 must happen BEFORE touching replayStore");
        assertEquals(0, dispatches.get());

        // 3. withdrawal.processing rejects invalid status "processing" (ONLY pending_review|signed|cancelling)
        byte[] badWdProc = PaymosJson.stringify(Map.of(
                "event_id", "evt_bad_wd",
                "event_type", "withdrawal.processing",
                "version", 1,
                "occurred_at", now,
                "data", Map.of("withdrawal_id", "wdr_1", "status", "processing", "is_final", false, "is_test", false)
        )).getBytes(StandardCharsets.UTF_8);
        String badWdSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, badWdProc, null);
        HttpResponseView rBadWd = handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(badWdSig)),
                badWdProc));
        assertEquals(400, rBadWd.status());

        // 4. payment_channel.deposit.reorged with is_final=true MUST be rejected (strictly is_final=false)
        byte[] badReorg = PaymosJson.stringify(Map.of(
                "event_id", "evt_bad_reorg",
                "event_type", "payment_channel.deposit.reorged",
                "version", 1,
                "occurred_at", now,
                "data", Map.of("id", "pcd_2", "status", "reorged", "is_final", true, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "gross", "5.00")
        )).getBytes(StandardCharsets.UTF_8);
        String badReorgSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, badReorg, null);
        assertEquals(400, handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(badReorgSig)),
                badReorg)).status());

        // 5. Throwing downstream callback releases replay lease + returns scrubbed 503 + Retry-After: 5; retry succeeds!
        byte[] livePaidBody = PaymosJson.stringify(Map.of(
                "event_id", "evt_retry_1",
                "event_type", "invoice.paid",
                "version", 1,
                "occurred_at", now,
                "data", Map.of("invoice_id", "inv_live_99", "status", "paid", "is_final", true, "is_test", false,
                        "updated_at", now,
                        "payment", Map.of("currency", "USDT", "network", "TRC20", "chain_id", 728_126_428L,
                                "paid", "25.00", "received", "25.00"))
        )).getBytes(StandardCharsets.UTF_8);
        // Signed with SECONDARY rotation secret to verify dual-secret rotation!
        String rotSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_SECONDARY, now, livePaidBody, null);
        shouldFailDispatch.set(true);
        HttpResponseView r503 = handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json; charset=utf-8"), "X-Webhook-Signature", List.of(rotSig)),
                livePaidBody));
        assertEquals(503, r503.status());
        assertEquals("5", r503.headers().get("Retry-After"));
        assertFalse(r503.bodyText().contains("SECRET999999"), "503 must NEVER echo raw exception message/secrets");
        assertFalse(r503.bodyText().contains("DB crash"), "503 must NEVER echo raw exception message");
        assertEquals(0, replayStore.inFlightCount(), "Failed dispatch must release replay lease");

        // Retry now succeeds cleanly!
        shouldFailDispatch.set(false);
        HttpResponseView r200 = handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(rotSig)),
                livePaidBody));
        assertEquals(200, r200.status());
        assertEquals(1, dispatches.get());
        assertEquals(1, liveProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));

        // 6. Stale invoice webhook (earlier confirming event for same invoice) MUST be suppressed BEFORE Unomi dispatch!
        byte[] staleConfirming = PaymosJson.stringify(Map.of(
                "event_id", "evt_stale_confirming",
                "event_type", "invoice.confirming",
                "version", 1,
                "occurred_at", now - 20L,
                "data", Map.of("invoice_id", "inv_live_99", "status", "confirming", "is_final", false, "is_test", false,
                        "updated_at", now - 20L)
        )).getBytes(StandardCharsets.UTF_8);
        String staleSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, staleConfirming, null);
        HttpResponseView rStale = handler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(staleSig)),
                staleConfirming));
        assertEquals(200, rStale.status());
        assertTrue(rStale.bodyText().contains("\"suppressed\":true"));
        assertEquals(1, dispatches.get(), "Stale webhook must NEVER invoke Unomi event dispatcher");
    }

    @Test
    void inMemoryReplayStoreSupportsNowSecondsZeroAndBinaryMinHeapBounds() {
        InMemoryReplayStore store = new InMemoryReplayStore(2, 60L, 10L);
        PaymosReplayStore.BeginResult b0 = store.begin("live:evt_zero", 0L);
        assertTrue(b0.accepted(), "InMemoryReplayStore must accept nowSeconds == 0");
        assertTrue(store.complete("live:evt_zero", b0.leaseToken(), 0L));

        PaymosReplayStore.BeginResult dup = store.begin("live:evt_zero", 5L);
        assertFalse(dup.accepted());
        assertEquals(PaymosReplayStore.BeginStatus.PROCESSED, dup.status());

        // Active leases are never evicted even at capacity -> SATURATED
        PaymosReplayStore.BeginResult b1 = store.begin("live:evt_a", 10L);
        PaymosReplayStore.BeginResult b2 = store.begin("live:evt_b", 10L);
        assertTrue(b1.accepted());
        assertTrue(b2.accepted());
        PaymosReplayStore.BeginResult sat = store.begin("live:evt_c", 10L);
        assertFalse(sat.accepted());
        assertEquals(PaymosReplayStore.BeginStatus.SATURATED, sat.status());
    }

    @Test
    void duplicateAndMalformedJsonReturn400DefaultNullProfileReturns200AbsorbingDepositFinalityAndImmutableSysProps() {
        long now = 1_700_000_500L;
        AtomicInteger dispatches = new AtomicInteger(0);

        // [C-3]: Default profileResolver (evt -> null) MUST return HTTP 200 without NPE!
        PaymosWebhookIngressHandler defaultHandler = PaymosWebhookIngressHandler
                .builder((unomiEvent, verified) -> {
                    assertNull(unomiEvent.getProfile());
                    assertEquals(PaymosUnomiEventMapper.EVENT_TYPE, unomiEvent.getEventType());
                    dispatches.incrementAndGet();
                    return EventService.NO_CHANGE;
                })
                .sandbox(false)
                .primarySecret(WHSEC_PRIMARY)
                .clockSeconds(() -> now)
                .build();

        byte[] paidBody = PaymosJson.stringify(Map.of(
                "event_id", "evt_null_prof_1",
                "event_type", "invoice.paid",
                "version", 1,
                "occurred_at", now,
                "data", Map.of("invoice_id", "inv_null_1", "status", "paid", "is_final", true, "is_test", false)
        )).getBytes(StandardCharsets.UTF_8);
        String paidSig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, paidBody, null);
        HttpResponseView okNullProf = defaultHandler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(paidSig)),
                paidBody));
        assertEquals(200, okNullProf.status());
        assertEquals(1, dispatches.get());

        // [C-2]: Duplicate JSON keys, unicode-escaped duplicate JSON keys, and malformed JSON MUST return RFC 9457 400
        for (String badJson : List.of(
                "{\"event_id\":\"e1\",\"event_id\":\"e2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000500,\"data\":{\"invoice_id\":\"inv_1\",\"is_test\":false}}",
                "{\"event_id\":\"e1\",\"\\u0065vent_id\":\"e2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000500,\"data\":{\"invoice_id\":\"inv_1\",\"is_test\":false}}",
                "{\"broken_json\":"
        )) {
            byte[] badBytes = badJson.getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, badBytes, null);
            HttpResponseView resp = defaultHandler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                    Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(sig)),
                    badBytes));
            assertEquals(400, resp.status(), "Expected RFC 9457 400 for: " + badJson);
            assertTrue(resp.bodyText().contains("\"invalid_json\""));
        }

        // [H-3] IngressHandler: confirming -> reorged -> confirming -> confirmed allowed, then reorged/confirming suppressed!
        AtomicInteger depDispatches = new AtomicInteger(0);
        PaymosWebhookIngressHandler depHandler = PaymosWebhookIngressHandler
                .builder((unomiEvent, verified) -> {
                    depDispatches.incrementAndGet();
                    return EventService.PROFILE_UPDATED;
                })
                .sandbox(false)
                .primarySecret(WHSEC_PRIMARY)
                .clockSeconds(() -> now)
                .build();

        List<String[]> lifecycle = List.of(
                new String[]{"evt_d1", "payment_channel.deposit.confirming", "confirming", "false"},
                new String[]{"evt_d2", "payment_channel.deposit.reorged", "reorged", "false"},
                new String[]{"evt_d3", "payment_channel.deposit.confirming", "confirming", "false"},
                new String[]{"evt_d4", "payment_channel.deposit.confirmed", "confirmed", "true"}
        );
        for (String[] step : lifecycle) {
            byte[] body = PaymosJson.stringify(Map.of(
                    "event_id", step[0],
                    "event_type", step[1],
                    "version", 1,
                    "occurred_at", now,
                    "data", Map.of("id", "pcd_abs_1", "status", step[2], "is_final", Boolean.parseBoolean(step[3]),
                            "is_test", false, "currency", "USDT", "network", "TRC20", "gross", "20.00")
            )).getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, body, null);
            HttpResponseView r = depHandler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                    Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(sig)), body));
            assertEquals(200, r.status());
            assertTrue(r.bodyText().contains("\"applied\":true"));
        }
        assertEquals(4, depDispatches.get());

        // Post-confirmed reorged & confirming MUST be suppressed BEFORE Unomi dispatch
        for (String[] post : List.of(
                new String[]{"evt_d5", "payment_channel.deposit.reorged", "reorged"},
                new String[]{"evt_d6", "payment_channel.deposit.confirming", "confirming"}
        )) {
            byte[] body = PaymosJson.stringify(Map.of(
                    "event_id", post[0],
                    "event_type", post[1],
                    "version", 1,
                    "occurred_at", now,
                    "data", Map.of("id", "pcd_abs_1", "status", post[2], "is_final", false,
                            "is_test", false, "currency", "USDT", "network", "TRC20", "gross", "20.00")
            )).getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, now, body, null);
            HttpResponseView r = depHandler.handle(HttpRequestView.buffered("POST", "/webhooks/paymos",
                    Map.of("Content-Type", List.of("application/json"), "X-Webhook-Signature", List.of(sig)), body));
            assertEquals(200, r.status());
            assertTrue(r.bodyText().contains("\"suppressed\":true"));
            assertTrue(r.bodyText().contains("\"deposit_final_preserved\""));
        }
        assertEquals(4, depDispatches.get(), "Confirmed deposit finality must suppress post-confirm reorg/confirming");

        // [H-3] + [M-2] ActionExecutor: terminal paid cannot be overwritten by expired, deposit absorbing finality,
        // immutable systemProperties Map.of() does not throw, and nested secrets inside Map/List are rejected!
        PaymosRecordPaymentActionExecutor executor = new PaymosRecordPaymentActionExecutor();
        Action action = new Action();
        action.setActionTypeId(PaymosRecordPaymentActionExecutor.ACTION_EXECUTOR_ID);

        Profile immSysProfile = new Profile("prof_imm_sys");
        immSysProfile.setSystemProperties(Map.of("existingKey", "existingVal"));

        Event paid = mapVerified("evt_p1", "invoice.paid", 1_700_000_100L, false,
                Map.of("invoice_id", "inv_fin_1", "status", "paid", "is_final", true, "is_test", false), immSysProfile);
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(action, paid));
        assertEquals("paid", immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));
        assertEquals(1, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
        assertEquals("existingVal", immSysProfile.getSystemProperties().get("existingKey"));

        // Terminal paid -> expired MUST return NO_CHANGE
        Event lateExp = mapVerified("evt_p2", "invoice.expired", 1_700_000_200L, false,
                Map.of("invoice_id", "inv_fin_1", "status", "expired", "is_final", true, "is_test", false), immSysProfile);
        assertEquals(EventService.NO_CHANGE, executor.execute(action, lateExp));
        assertEquals("paid", immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));

        // ActionExecutor deposit lifecycle confirming -> reorged -> confirming -> confirmed, then reorged suppressed
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(action, mapVerified(
                "evt_ad1", "payment_channel.deposit.confirming", 1_700_000_300L, false,
                Map.of("id", "pcd_ae_1", "status", "confirming", "is_final", false, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "gross", "15.00"), immSysProfile)));
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(action, mapVerified(
                "evt_ad2", "payment_channel.deposit.reorged", 1_700_000_310L, false,
                Map.of("id", "pcd_ae_1", "status", "reorged", "is_final", false, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "gross", "15.00"), immSysProfile)));
        assertEquals(Boolean.TRUE, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_DEPOSIT_REORGED));
        assertEquals(EventService.PROFILE_UPDATED, executor.execute(action, mapVerified(
                "evt_ad3", "payment_channel.deposit.confirmed", 1_700_000_320L, false,
                Map.of("id", "pcd_ae_1", "status", "confirmed", "is_final", true, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "gross", "15.00"), immSysProfile)));
        assertEquals(Boolean.FALSE, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_DEPOSIT_REORGED));
        assertEquals(2, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));

        assertEquals(EventService.NO_CHANGE, executor.execute(action, mapVerified(
                "evt_ad4", "payment_channel.deposit.reorged", 1_700_000_330L, false,
                Map.of("id", "pcd_ae_1", "status", "reorged", "is_final", false, "is_test", false,
                        "currency", "USDT", "network", "TRC20", "gross", "15.00"), immSysProfile)));
        assertEquals("confirmed", immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_PAYMENT_STATUS));
        assertEquals(Boolean.FALSE, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_LAST_DEPOSIT_REORGED));

        // [M-2]: Nested secrets inside Map / Collection rejected fail-closed
        Event nestedMapPoison = new Event();
        nestedMapPoison.setItemId("evt_np1");
        nestedMapPoison.setEventType(PaymosUnomiEventMapper.EVENT_TYPE);
        nestedMapPoison.setProfile(immSysProfile);
        nestedMapPoison.setProperties(Map.of(
                PaymosUnomiEventMapper.PROP_EVENT_ID, "evt_np1",
                PaymosUnomiEventMapper.PROP_EVENT_TYPE, "invoice.paid",
                PaymosUnomiEventMapper.PROP_IS_TEST, false,
                PaymosUnomiEventMapper.PROP_OCCURRED_AT, 1_700_000_900L,
                PaymosUnomiEventMapper.PROP_INVOICE_ID, "inv_np_1",
                PaymosUnomiEventMapper.PROP_STATUS, "paid",
                "meta", Map.of("deep", List.of("safe", SYNTH_SK_LIVE))));
        assertEquals(EventService.NO_CHANGE, executor.execute(action, nestedMapPoison));

        Event nestedKeyPoison = new Event();
        nestedKeyPoison.setItemId("evt_np2");
        nestedKeyPoison.setEventType(PaymosUnomiEventMapper.EVENT_TYPE);
        nestedKeyPoison.setProfile(immSysProfile);
        nestedKeyPoison.setProperties(Map.of(
                PaymosUnomiEventMapper.PROP_EVENT_ID, "evt_np2",
                PaymosUnomiEventMapper.PROP_EVENT_TYPE, "invoice.paid",
                PaymosUnomiEventMapper.PROP_IS_TEST, false,
                PaymosUnomiEventMapper.PROP_OCCURRED_AT, 1_700_000_901L,
                PaymosUnomiEventMapper.PROP_INVOICE_ID, "inv_np_2",
                PaymosUnomiEventMapper.PROP_STATUS, "paid",
                "meta", Map.of("api-key", "some-value")));
        assertEquals(EventService.NO_CHANGE, executor.execute(action, nestedKeyPoison));
        assertEquals(2, immSysProfile.getProperty(PaymosRecordPaymentActionExecutor.PROFILE_PAID_COUNT));
    }

    private static Event mapVerified(
            String eventId,
            String eventType,
            long occurredAt,
            boolean isTest,
            Map<String, Object> data,
            Profile profile
    ) {
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("event_id", eventId);
        env.put("event_type", eventType);
        env.put("version", 1);
        env.put("occurred_at", occurredAt);
        env.put("data", data);
        byte[] raw = PaymosJson.stringify(env).getBytes(StandardCharsets.UTF_8);
        String sig = PaymosWebhookVerifier.buildSignatureHeader(WHSEC_PRIMARY, occurredAt, raw, null);
        PaymosWebhookVerifier.PreflightResult res = PaymosWebhookVerifier.verifyAndValidateEvent(
                sig, raw, List.of(WHSEC_PRIMARY), isTest, occurredAt,
                PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS, true, "/webhooks/paymos");
        assertTrue(res.ok(), "Test fixture failed verification: " + (res.problem() != null ? res.problem().detail() : ""));
        return PaymosUnomiEventMapper.toUnomiEvent(res.event(), profile, "paymos");
    }
}
