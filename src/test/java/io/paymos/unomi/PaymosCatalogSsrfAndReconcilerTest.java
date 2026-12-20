package io.paymos.unomi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.unomi.core.PaymosApiException;
import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosInvoiceReconciler;
import io.paymos.unomi.core.PaymosJson;
import io.paymos.unomi.core.PaymosSsrfGuard;
import io.paymos.unomi.core.PaymosWebhookVerifier;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class PaymosCatalogSsrfAndReconcilerTest {

    @Test
    void catalogCurrenciesNetworksChainIdsAndAddressesMatchCanon() {
        // 4 stablecoins vs gold-backed XAUT (ERC20-only, 6dp) and 45 fiats
        assertEquals(4, PaymosCatalog.STABLECOINS.size());
        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USDT"));
        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("JPY"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("BHD"));
        assertTrue(PaymosCatalog.isAssetCompatibleWithNetwork("XAUT", "ERC20", PaymosCatalog.NetworkScope.DEPOSIT));
        assertFalse(PaymosCatalog.isAssetCompatibleWithNetwork("XAUT", "TRC20", PaymosCatalog.NetworkScope.DEPOSIT));

        // 13 deposit vs 11 withdrawal/channel networks (NEAR & SUI deposit-only)
        assertEquals(13, PaymosCatalog.INVOICE_DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("SUI"));

        // Exact signed chain_id catalog & TON_TESTNET = -3 isolation
        assertEquals(728_126_428L, PaymosCatalog.chainIdForNetwork("TRC20"));
        assertEquals(-2L, PaymosCatalog.chainIdForNetwork("SOL"));
        assertEquals(-239L, PaymosCatalog.chainIdForNetwork("TON"));
        assertEquals(-15L, PaymosCatalog.chainIdForNetwork("NEAR"));
        assertEquals(-21L, PaymosCatalog.chainIdForNetwork("SUI"));
        assertFalse(PaymosCatalog.isValidCoupledNetworkChainId("TON", -3L, false));
        assertFalse(PaymosCatalog.isValidCoupledNetworkChainId("TON_TESTNET", -3L, false));
        assertTrue(PaymosCatalog.isValidCoupledNetworkChainId("TON", -3L, true));
        assertTrue(PaymosCatalog.isValidCoupledNetworkChainId("TON_TESTNET", -3L, true));
        assertFalse(PaymosCatalog.isValidCoupledNetworkChainId("TRC20", 1L, true));

        // Destination address validation (TRON Base58Check 0x41+25B+double-SHA-256, EVM, TON, SOL)
        assertTrue(PaymosCatalog.validateDestinationAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", "TRC20").valid());
        assertFalse(PaymosCatalog.validateDestinationAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeX", "TRC20").valid());
        assertTrue(PaymosCatalog.validateDestinationAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "ERC20").valid());
        assertTrue(PaymosCatalog.validateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", "TON").valid());
        assertTrue(PaymosCatalog.validateDestinationAddress("11111111111111111111111111111111", "SOL").valid());
        assertFalse(PaymosCatalog.validateDestinationAddress("alice.near", "NEAR").valid());
    }

    @Test
    void ssrfGuardBlocksPrivateIpv4NonGlobalIpv6MappedIpv6AndDnsPoisoning() throws Exception {
        for (String blocked : List.of(
                "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1",
                "169.254.169.254", "0.0.0.1", "224.0.0.1", "255.255.255.255",
                "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "fc00::1", "fe80::1",
                "2001:db8::1", "2001::1", "2002:0a00:0001::1", "3fff::1",
                "[1.1.1.1]", "fe80::1%eth0", "38.6.71.0::"
        )) {
            assertTrue(PaymosSsrfGuard.isPrivateOrDisallowedIp(blocked), "Should block: " + blocked);
        }

        // [H-10]: IPv4 left of :: rejected; uncompressed IPv6 loopback recognized
        assertNull(PaymosSsrfGuard.parseIpv6ToBigInt("38.6.71.0::"));
        assertTrue(PaymosSsrfGuard.isCanonicalLoopbackIp("127.0.0.1"));
        assertTrue(PaymosSsrfGuard.isCanonicalLoopbackIp("::1"));
        assertTrue(PaymosSsrfGuard.isCanonicalLoopbackIp("[::1]"));
        assertTrue(PaymosSsrfGuard.isCanonicalLoopbackIp("0:0:0:0:0:0:0:1"));
        assertTrue(PaymosSsrfGuard.isCanonicalLoopbackIp("[0:0:0:0:0:0:0:1]"));
        assertFalse(PaymosSsrfGuard.isCanonicalLoopbackIp("::ffff:127.0.0.1"));
        assertFalse(PaymosSsrfGuard.isCanonicalLoopbackIp("::0.0.0.1"));
        assertFalse(PaymosSsrfGuard.isCanonicalLoopbackIp("[127.0.0.1]"));

        assertFalse(PaymosSsrfGuard.isPrivateOrDisallowedIp("1.1.1.1"));
        assertFalse(PaymosSsrfGuard.isPrivateOrDisallowedIp("2606:4700:4700::1111"));

        // DNS resolver returning one public + one private record MUST fail closed
        PaymosSsrfGuard.DnsResolver mixed = host -> List.of("1.1.1.1", "10.0.0.5");
        assertThrows(PaymosSsrfGuard.SsrfBlockedException.class,
                () -> PaymosSsrfGuard.resolveAndPinHost("api.paymos.io", false, mixed));

        PaymosSsrfGuard.PinnedHostResolution ok = PaymosSsrfGuard.resolveAndPinHost(
                "api.paymos.io", false, host -> List.of("1.1.1.1", "2606:4700:4700::1111"));
        assertEquals("1.1.1.1", ok.address());
        assertEquals(4, ok.family());
    }

    @Test
    void strictJsonRejectsDuplicateKeysBomInvalidUtf8AndDeepNesting() {
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":1,\"a\":2}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":1} trailing"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":01}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":NaN}"));
        byte[] withBom = new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '}'};
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject(withBom));
        byte[] badUtf8 = new byte[]{'{', '"', 'a', '"', ':', '"', (byte) 0xFF, '"', '}'};
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject(badUtf8));
        String deep = "{".repeat(40) + "}".repeat(40);
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse(deep));
        assertEquals("{\"ok\":true}", PaymosJson.stringify(Map.of("ok", true)));
    }

    @Test
    void reconcilerEnforcesPaidEqualsReceivedStrictTimestampsImmutabilityAndPaidLateInvariants() {
        // paid != received rejected
        Map<String, Object> badPaidReceived = new LinkedHashMap<>();
        badPaidReceived.put("invoice_id", "inv_100");
        badPaidReceived.put("status", "paid");
        badPaidReceived.put("is_final", true);
        badPaidReceived.put("is_test", false);
        badPaidReceived.put("payment", Map.of(
                "network", "ERC20",
                "currency", "USDT",
                "paid", "10.000000000000000001",
                "received", "10.000000000000000002"
        ));
        assertThrows(PaymosApiException.PaymosStateException.class,
                () -> PaymosInvoiceReconciler.sanitizeInvoiceState(badPaidReceived));

        // Malformed non-null timestamps rejected strictly
        for (String tsField : List.of("created_at", "updated_at", "expires_at", "completed_at")) {
            Map<String, Object> badTs = new LinkedHashMap<>();
            badTs.put("invoice_id", "inv_101");
            badTs.put("status", "awaiting_client");
            badTs.put("is_test", false);
            badTs.put(tsField, "not-a-timestamp");
            assertThrows(PaymosApiException.PaymosStateException.class,
                    () -> PaymosInvoiceReconciler.sanitizeInvoiceState(badTs),
                    "Expected strict rejection for malformed " + tsField);
        }

        // Valid creation + monotonic transition + immutable order on non-terminal invoice
        PaymosInvoiceReconciler.InvoiceState open = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_200",
                "status", "awaiting_client",
                "is_final", false,
                "is_test", false,
                "order", Map.of("amount", "100", "currency", "JPY", "external_id", "ord-200"),
                "created_at", 1_700_000_000L,
                "updated_at", 1_700_000_010L,
                "expires_at", 1_700_001_000L
        ));

        // Immutable order currency drift JPY -> USDT on non-terminal invoice MUST throw
        PaymosInvoiceReconciler.InvoiceState drifted = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_200",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "order", Map.of("amount", "100.00", "currency", "USDT", "external_id", "ord-200"),
                "updated_at", 1_700_000_020L,
                "expires_at", 1_700_001_000L
        ));
        assertThrows(PaymosApiException.PaymosStateException.class,
                () -> PaymosInvoiceReconciler.reconcileState(open, drifted));

        // Transition awaiting_client -> confirming -> awaiting_payment (reorg rewind allowed!)
        PaymosInvoiceReconciler.InvoiceState confirming = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_200",
                "status", "confirming",
                "is_final", false,
                "is_test", false,
                "order", Map.of("amount", "100", "currency", "JPY", "external_id", "ord-200"),
                "updated_at", 1_700_000_020L,
                "expires_at", 1_700_001_000L
        ));
        PaymosInvoiceReconciler.ReconcileResult r1 = PaymosInvoiceReconciler.reconcileState(open, confirming);
        assertTrue(r1.applied());

        // cancelled from confirming is NOT permitted (strictly awaiting_client ONLY)
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.CONFIRMING, PaymosCatalog.InvoiceStatus.CANCELLED));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.AWAITING_CLIENT, PaymosCatalog.InvoiceStatus.CANCELLED));

        // Reorg rewind confirming -> awaiting_payment
        PaymosInvoiceReconciler.InvoiceState rewound = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_200",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "updated_at", 1_700_000_030L,
                "expires_at", 1_700_001_000L
        ));
        PaymosInvoiceReconciler.ReconcileResult rReorg = PaymosInvoiceReconciler.reconcileState(r1.invoice(), rewound);
        assertTrue(rReorg.applied());
        assertTrue(rReorg.reorgRewound());

        // Per-field monotonic updated_at regression ignored as stale
        PaymosInvoiceReconciler.InvoiceState regressed = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_200",
                "status", "confirming",
                "is_final", false,
                "is_test", false,
                "updated_at", 1_700_000_025L,
                "last_occurred_at", 1_700_000_040L,
                "expires_at", 1_700_001_000L
        ));
        PaymosInvoiceReconciler.ReconcileResult rStale = PaymosInvoiceReconciler.reconcileState(rReorg.invoice(), regressed);
        assertFalse(rStale.applied());
        assertEquals("stale_event_ignored", rStale.reason());

        // Expire invoice, then test invoice.paid_late strict checks even with existing present
        PaymosInvoiceReconciler.InvoiceState expired = PaymosInvoiceReconciler.reconcileEvent(
                rReorg.invoice(), "evt_exp", "invoice.expired", 1_700_001_000L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "is_test", false,
                        "expires_at", 1_700_001_000L)).invoice();

        // paid_late with is_final=false rejected
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_bad1", "invoice.paid_late", 1_700_001_050L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", false, "is_test", false)));

        // paid_late with paid_late=false rejected
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_bad2", "invoice.paid_late", 1_700_001_050L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "paid_late", false, "is_test", false)));

        // paid_late before expires_at rejected
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_bad3", "invoice.paid_late", 1_700_000_999L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "paid_late", true,
                        "is_test", false)));

        // [H-7]: paid_late with OMITTED paid_late boolean rejected in BOTH reconciler AND webhook verifier!
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_omitted", "invoice.paid_late", 1_700_001_050L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "is_test", false)));
        String whsec = String.join("_", "whsec", "reconcile", "late", "01");
        byte[] omittedBody = PaymosJson.stringify(Map.of(
                "event_id", "evt_late_omitted",
                "event_type", "invoice.paid_late",
                "version", 1,
                "occurred_at", 1_700_001_050L,
                "data", Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "is_test", false)
        )).getBytes(StandardCharsets.UTF_8);
        String omittedSig = PaymosWebhookVerifier.buildSignatureHeader(whsec, 1_700_001_050L, omittedBody, null);
        PaymosWebhookVerifier.PreflightResult omittedRes = PaymosWebhookVerifier.verifyAndValidateEvent(
                omittedSig, omittedBody, List.of(whsec), false, 1_700_001_050L, 300, true, "/webhooks/paymos");
        assertFalse(omittedRes.ok());
        assertEquals(400, omittedRes.problem().status());

        // paid_late with invalid payment (XAUT on TRC20) rejected even when existing present!
        assertThrows(PaymosApiException.PaymosStateException.class, () -> PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_bad4", "invoice.paid_late", 1_700_001_050L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "paid_late", true,
                        "is_test", false, "payment", Map.of("currency", "XAUT", "network", "TRC20"))));

        // Valid invoice.paid_late succeeds and preserves terminal expired status
        PaymosInvoiceReconciler.ReconcileResult lateOk = PaymosInvoiceReconciler.reconcileEvent(
                expired, "evt_late_ok", "invoice.paid_late", 1_700_001_050L,
                Map.of("invoice_id", "inv_200", "status", "expired", "is_final", true, "paid_late", true,
                        "paid_late_at", 1_700_001_050L, "is_test", false,
                        "payment", Map.of("currency", "USDT", "network", "TRC20", "chain_id", 728_126_428L,
                                "paid", "0.700000", "received", "0.700000")));
        assertTrue(lateOk.applied());
        assertEquals("paid_late_recorded", lateOk.reason());
        assertEquals(PaymosCatalog.InvoiceStatus.EXPIRED, lateOk.invoice().status());
        assertEquals(1_700_001_050L, lateOk.invoice().paidLateAt());
    }

    @Test
    void unknownStatusThrowsIllegalArgumentExceptionAndPaidLateMergesReceiptAndImmutableIdsEnforced() {
        // [M-1]: unknown / non-canonical status throws IllegalArgumentException (not PaymosStateException)
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.sanitizeInvoiceState(
                Map.of("invoice_id", "inv_m1", "status", "PAID", "is_test", false)));
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceReconciler.sanitizeInvoiceState(
                Map.of("invoice_id", "inv_m1", "status", "unknown_status", "is_test", false)));

        // [H-7]: merge late payment receipt fields (including paid <-> received mirroring) preserving immutables
        PaymosInvoiceReconciler.InvoiceState expWithPayment = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_late_merge",
                "project_id", "prj_alpha",
                "external_order_id", "ord-alpha-1",
                "status", "expired",
                "is_final", true,
                "is_test", false,
                "expires_at", 1_700_001_000L,
                "updated_at", 1_700_001_000L,
                "payment", Map.of(
                        "network", "TRC20",
                        "currency", "USDT",
                        "chain_id", 728_126_428L,
                        "address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
                        "expected", "10.00",
                        "paid", "0.00",
                        "received", "0.00"
                )
        ));

        PaymosInvoiceReconciler.ReconcileResult mergedPaidOnly = PaymosInvoiceReconciler.reconcileEvent(
                expWithPayment, "evt_late_p", "invoice.paid_late", 1_700_001_100L,
                Map.of("invoice_id", "inv_late_merge", "status", "expired", "is_final", true,
                        "paid_late", true, "paid_late_at", 1_700_001_100L, "is_test", false,
                        "payment", Map.of(
                                "paid", "10.00",
                                "remaining", "0.00",
                                "fee", "0.10",
                                "net", "9.90",
                                "tx_hash", "0xlatehash1",
                                "transfers", List.of(Map.of(
                                        "tx_hash", "0xlatehash1",
                                        "amount", "10.00",
                                        "status", "confirmed"
                                ))
                        )));
        assertTrue(mergedPaidOnly.applied());
        PaymosInvoiceReconciler.PaymentInfo p1 = mergedPaidOnly.invoice().payment();
        assertNotNull(p1);
        assertEquals("TRC20", p1.network());
        assertEquals("USDT", p1.currency());
        assertEquals(728_126_428L, p1.chainId());
        assertEquals("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", p1.address());
        assertEquals("10.00", p1.expected());
        assertEquals("10.00", p1.paid());
        assertEquals("10.00", p1.received(), "received must mirror paid when only paid is supplied");
        assertEquals("0.00", p1.remaining());
        assertEquals("0.10", p1.fee());
        assertEquals("9.90", p1.net());
        assertEquals("0xlatehash1", p1.txHash());
        assertNotNull(p1.transfers());
        assertEquals(1, p1.transfers().size());

        // Mirroring in reverse: only received provided -> paid mirrors received
        PaymosInvoiceReconciler.ReconcileResult mergedRecOnly = PaymosInvoiceReconciler.reconcileEvent(
                expWithPayment, "evt_late_r", "invoice.paid_late", 1_700_001_100L,
                Map.of("invoice_id", "inv_late_merge", "status", "expired", "is_final", true,
                        "paid_late", true, "paid_late_at", 1_700_001_100L, "is_test", false,
                        "payment", Map.of("received", "10.00")));
        assertEquals("10.00", mergedRecOnly.invoice().payment().paid(),
                "paid must mirror received when only received is supplied");
        assertEquals("10.00", mergedRecOnly.invoice().payment().received());

        // [H-8]: immutable project_id & external_order_id (including against order.external_id)
        PaymosInvoiceReconciler.InvoiceState open = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_imm",
                "project_id", "prj_orig",
                "external_order_id", "ord-orig",
                "status", "awaiting_client",
                "is_final", false,
                "is_test", false,
                "order", Map.of("external_id", "ord-orig", "amount", "50.00", "currency", "USD"),
                "updated_at", 1_700_000_010L
        ));

        PaymosInvoiceReconciler.InvoiceState mutatedProj = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_imm",
                "project_id", "prj_evil",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "updated_at", 1_700_000_020L
        ));
        assertThrows(PaymosApiException.PaymosStateException.class,
                () -> PaymosInvoiceReconciler.reconcileState(open, mutatedProj));

        PaymosInvoiceReconciler.InvoiceState mutatedExt = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_imm",
                "external_order_id", "ord-evil",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "updated_at", 1_700_000_020L
        ));
        assertThrows(PaymosApiException.PaymosStateException.class,
                () -> PaymosInvoiceReconciler.reconcileState(open, mutatedExt));

        PaymosInvoiceReconciler.InvoiceState mutatedOrderExt = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_imm",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "order", Map.of("external_id", "ord-evil", "amount", "50.00", "currency", "USD"),
                "updated_at", 1_700_000_020L
        ));
        assertThrows(PaymosApiException.PaymosStateException.class,
                () -> PaymosInvoiceReconciler.reconcileState(open, mutatedOrderExt));

        // Contradiction within a single snapshot rejected
        assertThrows(PaymosApiException.PaymosStateException.class, () -> PaymosInvoiceReconciler.sanitizeInvoiceState(
                Map.of("invoice_id", "inv_imm", "external_order_id", "ord-a",
                        "order", Map.of("external_id", "ord-b", "amount", "10.00", "currency", "USD"),
                        "status", "awaiting_client", "is_test", false)));

        // Preserves existing projectId when incoming omits it
        PaymosInvoiceReconciler.InvoiceState cleanNext = PaymosInvoiceReconciler.sanitizeInvoiceState(Map.of(
                "invoice_id", "inv_imm",
                "status", "awaiting_payment",
                "is_final", false,
                "is_test", false,
                "updated_at", 1_700_000_020L
        ));
        PaymosInvoiceReconciler.ReconcileResult mergedClean = PaymosInvoiceReconciler.reconcileState(open, cleanNext);
        assertTrue(mergedClean.applied());
        assertEquals("prj_orig", mergedClean.invoice().projectId());
        assertEquals("ord-orig", mergedClean.invoice().externalOrderId());
    }
}
