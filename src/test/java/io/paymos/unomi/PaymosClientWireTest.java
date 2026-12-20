package io.paymos.unomi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.paymos.unomi.core.PaymosApiException;
import io.paymos.unomi.core.PaymosClient;
import io.paymos.unomi.core.PaymosInvoiceReconciler;
import io.paymos.unomi.core.PaymosJson;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

final class PaymosClientWireTest {

    private static final String PK_TEST = String.join("_", "pk", "test", "WIREKEY01");
    private static final String RK_TEST = String.join("_", "rk", "test", "WIREKEY01");
    private static final String SK_TEST = String.join("_", "sk", "test", "WIRESEC01");
    private static final String PK_LIVE = String.join("_", "pk", "live", "WIREKEY01");
    private static final String SK_LIVE = String.join("_", "sk", "live", "WIRESEC01");

    @Test
    void unsignedTimePayoutBalancesInvoiceCreateConfirmCancelAndClosedQueryValidators() throws Exception {
        List<String> capturedRequests = new CopyOnWriteArrayList<>();
        AtomicReference<String> lastTimeAuth = new AtomicReference<>();
        AtomicReference<String> lastTimeTs = new AtomicReference<>();
        AtomicReference<byte[]> lastBody = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/time", ex -> {
                lastTimeAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
                lastTimeTs.set(ex.getRequestHeaders().getFirst("X-Request-Timestamp"));
                sendJson(ex, 200, "{\"server_time\":1700000123}");
            });
            server.createContext("/v1/balances", ex ->
                    sendJson(ex, 200, "[{\"currency\":\"USDT\",\"available\":\"150.250000\",\"pending\":\"0\"}]"));
            server.createContext("/v1/invoices", ex -> {
                String target = ex.getRequestURI().toString();
                capturedRequests.add(ex.getRequestMethod() + " " + target);
                lastBody.set(ex.getRequestBody().readAllBytes());
                if ("GET".equals(ex.getRequestMethod())) {
                    sendJson(ex, 200, "{\"items\":[{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true}],\"next_cursor\":\"cur_2\"}");
                } else if (target.endsWith("/confirm-payment")) {
                    sendJson(ex, 200, "{\"invoice_id\":\"inv_1\",\"status\":\"awaiting_payment\",\"is_final\":false,\"is_test\":true,\"payment\":{\"currency\":\"USDT\",\"network\":\"TRC20\",\"chain_id\":728126428}}");
                } else if (target.endsWith("/cancel")) {
                    sendJson(ex, 200, "{\"invoice_id\":\"inv_1\",\"status\":\"cancelled\",\"is_final\":true,\"is_test\":true}");
                } else {
                    sendJson(ex, 201, "{\"invoice_id\":\"inv_1\",\"status\":\"awaiting_client\",\"is_final\":false,\"is_test\":true,\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_1\"}");
                }
            });
            server.createContext("/v1/payment-channel-deposits", ex -> {
                capturedRequests.add(ex.getRequestMethod() + " " + ex.getRequestURI());
                String q = ex.getRequestURI().getRawQuery();
                if (q != null && q.contains("cursor=wm_1")) {
                    // Repeated identical next_cursor allowed on quiet/blocked feeds + paired blocked object
                    sendJson(ex, 200, "{\"items\":[],\"next_cursor\":\"wm_1\",\"blocked\":{\"deposit_id\":\"pcd_9\",\"reason\":\"booked_auth_missing\"}}");
                } else {
                    sendJson(ex, 200, "{\"items\":[{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":true,\"is_final\":true,\"currency\":\"USDT\",\"network\":\"TRC20\",\"chain_id\":728126428,\"gross\":\"25.00\"}],\"next_cursor\":\"wm_1\"}");
                }
            });
            server.createContext("/v1/sandbox/withdrawals/wdr_1/simulate-completion", ex -> {
                lastBody.set(ex.getRequestBody().readAllBytes());
                sendJson(ex, 200, "{\"withdrawal_id\":\"wdr_1\",\"external_order_id\":\"wd-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":true,\"amount\":\"10.123456789012345678\",\"currency\":\"USDT\",\"network\":\"TRC20\",\"destination_address\":\"TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL\",\"created_at\":1700000000,\"completed_at\":1700000050}");
            });
            server.createContext("/v1/sandbox/refunds/wdr_ref1/simulate", ex ->
                    sendJson(ex, 200, "{\"withdrawal_id\":\"wdr_ref1\",\"invoice_id\":\"inv_1\",\"mode\":\"full\",\"amount\":\"10.00\",\"currency\":\"USDT\",\"network\":\"TRC20\",\"status\":\"completed\",\"is_final\":true,\"is_test\":true,\"first_sender\":\"TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL\",\"created_at\":1700000000,\"project_id\":\"prj_1\",\"type\":\"refund\",\"external_order_id\":\"ref-1\"}"));
            server.createContext("/v1/sandbox/payment-channels/pch_1/simulate-deposit", ex ->
                    sendJson(ex, 200, "{\"id\":\"pcd_sim1\",\"status\":\"confirmed\",\"is_test\":true,\"is_final\":true,\"currency\":\"USDT\",\"network\":\"TRC20\",\"gross\":\"12.50\"}"));
            server.createContext("/v1/sandbox/invoices/inv_1/simulate-payment", ex ->
                    sendJson(ex, 200, "{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true}"));
            server.start();

            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();

            try (PaymosClient payClient = PaymosClient.builder()
                    .baseUrl(baseUrl)
                    .allowLoopbackHttp(true)
                    .credentials(PK_TEST, SK_TEST)
                    .defaultProjectId("prj_1")
                    .clockSeconds(() -> 1_700_000_000L)
                    .build();
                 PaymosClient payoutClient = PaymosClient.builder()
                    .baseUrl(baseUrl)
                    .allowLoopbackHttp(true)
                    .credentials(RK_TEST, SK_TEST)
                    .clockSeconds(() -> 1_700_000_000L)
                    .build()) {

                // 1. Unsigned GET /v1/time
                PaymosClient.TimeResponse time = payClient.getTime();
                assertEquals(1_700_000_123L, time.serverTime());
                assertNull(lastTimeAuth.get(), "GET /v1/time must be unsigned");
                assertNull(lastTimeTs.get(), "GET /v1/time must not send X-Request-Timestamp");

                // 2. GET /v1/balances Payout key ONLY
                assertThrows(IllegalArgumentException.class, payClient::getBalances);
                List<PaymosClient.AssetBalance> balances = payoutClient.getBalances();
                assertEquals(1, balances.size());
                assertEquals("150.250000", balances.get(0).available());

                // 3. POST /v1/invoices with clean WGT_.abc123, multiline product description, 0 unit_amount & 18dp
                Map<String, Object> invInput = new LinkedHashMap<>();
                invInput.put("amount", "49.99");
                invInput.put("currency", "USD");
                invInput.put("external_order_id", "WGT_.abc123");
                invInput.put("client_id", "wgt_client_ok_1");
                invInput.put("customer_fee_percent", 50);
                invInput.put("products", List.of(Map.of(
                        "title", "Pro Plan",
                        "description", "Line 1\nLine 2\r\nLine 3",
                        "quantity", 1,
                        "unit_amount", "0.000000000000000001"
                )));
                PaymosInvoiceReconciler.InvoiceState created = payClient.createInvoice(invInput);
                assertEquals("inv_1", created.invoiceId());

                // 4. POST /v1/invoices/{id}/confirm-payment + cancel with required reason
                PaymosInvoiceReconciler.InvoiceState confirmed = payClient.confirmInvoicePayment("inv_1", "USDT", "TRC20");
                assertEquals("TRC20", confirmed.payment().network());
                assertThrows(IllegalArgumentException.class,
                        () -> payClient.confirmInvoicePayment("inv_1", "XAUT", "TRC20"));
                assertThrows(IllegalArgumentException.class, () -> payClient.cancelInvoice("inv_1", ""));
                PaymosInvoiceReconciler.InvoiceState cancelled = payClient.cancelInvoice("inv_1", "Customer changed mind");
                assertEquals("cancelled", cancelled.status().wireValue());

                // 5. GET /v1/payment-channel-deposits confirmed_from auto-resend + repeated cursor + paired blocked
                Map<String, Object> feedFilter = Map.of("project_id", "prj_1", "confirmed_from", 1_700_000_000L, "limit", 50);
                PaymosClient.DepositFeedPage page1 = payClient.listPaymentChannelDeposits(feedFilter);
                assertEquals(1, page1.items().size());
                assertEquals("wm_1", page1.nextCursor());
                assertNull(page1.blocked());

                PaymosClient.DepositFeedPage page2 = payClient.listPaymentChannelDepositsNextPage(feedFilter, page1.nextCursor());
                assertTrue(page2.items().isEmpty());
                assertEquals("wm_1", page2.nextCursor(), "Repeated identical next_cursor must be allowed on quiet/blocked feeds");
                assertNotNull(page2.blocked());
                assertEquals("pcd_9", page2.blocked().depositId());
                assertEquals("booked_auth_missing", page2.blocked().reason());
                assertTrue(capturedRequests.stream().anyMatch(
                        r -> r.contains("confirmed_from=1700000000") && r.contains("cursor=wm_1")),
                        "confirmed_from must be auto-re-sent on page 2+");

                // 6. All 4 sandbox simulators (simulateWithdrawalCompletion MUST send EMPTY body "")
                assertEquals("paid", payClient.simulateSandboxInvoicePayment("inv_1", "paid").status().wireValue());
                assertEquals("confirmed", payClient.simulateSandboxPaymentChannelDeposit(
                        "pch_1", "USDT", "TRC20", "12.50", null).status());
                assertEquals("completed", payClient.simulateSandboxRefund("wdr_ref1", "completed").status());
                PaymosClient.WithdrawalRecord simWd = payoutClient.simulateSandboxWithdrawalCompletion("wdr_1");
                assertEquals("completed", simWd.status());
                assertEquals(0, lastBody.get().length, "simulateWithdrawalCompletion MUST send EMPTY body \"\"");
            }

            // Live keys rejected on sandbox simulators
            try (PaymosClient liveClient = PaymosClient.builder()
                    .baseUrl(baseUrl)
                    .allowLoopbackHttp(true)
                    .credentials(PK_LIVE, SK_LIVE)
                    .build()) {
                assertThrows(IllegalArgumentException.class,
                        () -> liveClient.simulateSandboxInvoicePayment("inv_1", "paid"));
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void staticValidatorsEnforceClosedParamsUnicodeScalarsProvisioningRfc3339AndWithdrawals() {
        // Invoice external_order_id: 128 supplementary Unicode scalars OK; lowercase ^wgt_ banned; WGT_* & order-wgt_123 OK
        String emoji128 = "\uD83D\uDE80".repeat(128);
        Map<String, Object> validInv = PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1",
                "amount", "10.00",
                "currency", "USD",
                "external_order_id", emoji128), null);
        assertEquals(emoji128, validInv.get("external_order_id"));

        for (String okExt : List.of("WGT_999", "WGT_.abc123", "WGT_!abc123", "order-wgt_123")) {
            assertNotNull(PaymosClient.validateCreateInvoiceInput(Map.of(
                    "project_id", "prj_1", "amount", "10.00", "currency", "USD", "external_order_id", okExt), null));
        }
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1", "amount", "10.00", "currency", "USD", "external_order_id", "wgt_lower"), null));
        assertThrows(PaymosApiException.PaymosStateException.class, () -> PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1", "amount", "10.00", "currency", "USD",
                "external_order_id", "wgt_foo%20sk_live_SECRET99"), null));
        // Fiat + network ban
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1", "amount", "10.00", "currency", "USD",
                "external_order_id", "ord-1", "network", "TRC20"), null));
        // customer_fee_percent strict int 0..100
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1", "amount", "10.00", "currency", "USD",
                "external_order_id", "ord-1", "customer_fee_percent", 101), null));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateInvoiceInput(Map.of(
                "project_id", "prj_1", "amount", "10.00", "currency", "USD",
                "external_order_id", "ord-1", "customer_fee_percent", 12.5), null));

        // Payment channels: closed 2 fields ONLY, external_id allows wgt_*
        Map<String, Object> chIn = PaymosClient.validateCreatePaymentChannelInput(
                Map.of("project_id", "prj_1", "external_id", "wgt_payer_1"), null);
        assertEquals("wgt_payer_1", chIn.get("external_id"));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreatePaymentChannelInput(
                Map.of("project_id", "prj_1", "external_id", "payer-1", "network", "TRC20"), null));

        // Provisioning rejects populated top-level, inherited-network, network-level, AND token-level address / minimum_deposit
        Map<String, Object> baseProv = new LinkedHashMap<>();
        baseProv.put("id", "pch_1");
        baseProv.put("project_id", "prj_1");
        baseProv.put("external_id", "p-1");
        baseProv.put("status", "provisioning");
        baseProv.put("is_accepting_payments", false);
        baseProv.put("is_fully_provisioned", false);
        baseProv.put("is_test", true);
        baseProv.put("applied_fee_percent", 1.0);
        baseProv.put("customer_fee_percent", 0);
        baseProv.put("created_at", 1_700_000_000L);
        baseProv.put("updated_at", 1_700_000_000L);
        baseProv.put("networks", List.of(Map.of("network", "TRC20", "tokens", List.of(Map.of("symbol", "USDT")))));
        assertNotNull(PaymosClient.normalizePaymentChannelRecord(baseProv, true));

        // 1) top-level address rejected
        Map<String, Object> provTop = new LinkedHashMap<>(baseProv);
        provTop.put("address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL");
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizePaymentChannelRecord(provTop, true));
        // 2) inherited-network address rejected
        Map<String, Object> provInherited = new LinkedHashMap<>(baseProv);
        provInherited.put("networks", List.of(Map.of("network", "TRC20",
                "address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", "tokens", List.of(Map.of("symbol", "USDT")))));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizePaymentChannelRecord(provInherited, true));
        // 3) network-level provisioning on active channel rejects minimum_deposit
        Map<String, Object> provNet = new LinkedHashMap<>(baseProv);
        provNet.put("status", "active");
        provNet.put("networks", List.of(Map.of("network", "TRC20", "status", "provisioning",
                "minimum_deposit", "5.00", "tokens", List.of(Map.of("symbol", "USDT")))));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizePaymentChannelRecord(provNet, true));
        // 4) token-level minimum_deposit rejected when provisioning
        Map<String, Object> provTok = new LinkedHashMap<>(baseProv);
        provTok.put("networks", List.of(Map.of("network", "TRC20",
                "tokens", List.of(Map.of("symbol", "USDT", "minimum_deposit", "5.00")))));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizePaymentChannelRecord(provTok, true));

        // Closed query parameter sets & duplicate status bans
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListInvoicesQuery(Map.of("client_id", "c1")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListInvoicesQuery(Map.of("status", List.of("paid", "paid"))));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListInvoicesQuery(Map.of("created_from", 200L, "created_to", 200L)));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListWithdrawalsQuery(Map.of("currency", "USDT")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListWithdrawalsQuery(Map.of("network", "TRC20")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListPaymentChannelsQuery(Map.of("status", List.of("active", "active"))));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosClient.validateListDepositsQuery(Map.of("status", "confirmed")));

        // Withdrawals: closed 5 fields (NO project_id), 18dp on-chain precision, TRON Base58Check
        Map<String, Object> wdOk = PaymosClient.validateCreateWithdrawalInput(Map.of(
                "currency", "USDT",
                "network", "TRC20",
                "amount", "1.123456789012345678",
                "destination_address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
                "external_order_id", "wd-1"
        ));
        assertEquals("1.123456789012345678", wdOk.get("amount"));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateWithdrawalInput(Map.of(
                "project_id", "prj_1", "currency", "USDT", "network", "TRC20", "amount", "10.00",
                "destination_address", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", "external_order_id", "wd-1")));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateCreateWithdrawalInput(Map.of(
                "currency", "USDT", "network", "NEAR", "amount", "10.00",
                "destination_address", "alice.near", "external_order_id", "wd-1")));

        // Refunds RFC 3339 Gregorian calendar & sub-second precision (.100Z < .200Z; reject 2026-02-30)
        Map<String, Object> refQ = PaymosClient.validateListRefundsQuery(Map.of(
                "created_from", "2026-01-01T00:00:00.100Z",
                "created_to", "2026-01-01T00:00:00.200Z"));
        assertEquals("2026-01-01T00:00:00.100Z", refQ.get("created_from"));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateListRefundsQuery(Map.of(
                "created_from", "2026-01-01T00:00:00.200Z",
                "created_to", "2026-01-01T00:00:00.100Z")));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.validateListRefundsQuery(Map.of(
                "created_from", "2026-02-30T00:00:00Z")));
        assertNotNull(PaymosClient.validateListRefundsQuery(Map.of("created_from", "2024-02-29T12:00:00Z")));

        // Deposit feed normalization rejects missing/null next_cursor and half-populated blocked
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeDepositFeedPage(
                Map.of("items", List.of()), true));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeDepositFeedPage(
                Map.of("items", List.of(), "next_cursor", "wm_1", "blocked", Map.of("deposit_id", "pcd_1")), true));
    }

    @Test
    void redirectIsBlockedFailClosed() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/time", ex -> {
                ex.getResponseHeaders().set("Location", "https://example.invalid/evil");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.start();
            try (PaymosClient client = PaymosClient.builder()
                    .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                    .allowLoopbackHttp(true)
                    .timeout(Duration.ofSeconds(2))
                    .build()) {
                PaymosApiException ex = assertThrows(PaymosApiException.class, client::getTime);
                assertEquals(502, ex.status());
                assertEquals("upstream_redirect_forbidden", ex.code());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void dnsPinningConnectsStrictlyToPinnedIpWithoutOsDnsFallback() throws Exception {
        AtomicReference<String> capturedHost = new AtomicReference<>();
        HttpServer ipv4OnlyServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            ipv4OnlyServer.createContext("/v1/time", ex -> {
                capturedHost.set(ex.getRequestHeaders().getFirst("Host"));
                // Also exercise chunked Transfer-Encoding (length = 0)
                byte[] payload = "{\"server_time\":1700000999}".getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, 0);
                try (OutputStream out = ex.getResponseBody()) {
                    out.write(payload);
                }
            });
            ipv4OnlyServer.start();
            int port = ipv4OnlyServer.getAddress().getPort();

            // [C-1]: Pinning DNS to ::1 against a 127.0.0.1-only server MUST fail (NEVER fall back to OS DNS 127.0.0.1)
            try (PaymosClient pinnedV6 = PaymosClient.builder()
                    .baseUrl("http://localhost:" + port)
                    .allowLoopbackHttp(true)
                    .dnsResolver(host -> List.of("::1"))
                    .timeout(Duration.ofSeconds(2))
                    .build()) {
                PaymosApiException ex = assertThrows(PaymosApiException.class, pinnedV6::getTime);
                assertEquals(504, ex.status());
            }

            // Pinning DNS to 127.0.0.1 connects directly and preserves original Host header
            try (PaymosClient pinnedV4 = PaymosClient.builder()
                    .baseUrl("http://localhost:" + port)
                    .allowLoopbackHttp(true)
                    .dnsResolver(host -> List.of("127.0.0.1"))
                    .timeout(Duration.ofSeconds(2))
                    .build()) {
                assertEquals(1_700_000_999L, pinnedV4.getTime().serverTime());
                assertEquals("localhost:" + port, capturedHost.get());
            }
        } finally {
            ipv4OnlyServer.stop(0);
        }
    }

    @Test
    void nonJsonHttp200ThrowsPaymosApiExceptionAllElevenSandboxStagesAndRepeatedCursorRejected() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/time", ex -> sendRaw(ex, 200, "<html>not-json</html>"));
            server.createContext("/v1/balances", ex -> sendRaw(ex, 200, "not-valid-json"));
            server.createContext("/v1/invoices", ex -> sendJson(ex, 200,
                    "{\"items\":[],\"next_cursor\":\"same_cur\"}"));
            server.createContext("/v1/payment-channels", ex -> sendJson(ex, 200,
                    "{\"items\":[],\"next_cursor\":\"same_cur\"}"));
            server.createContext("/v1/withdrawals", ex -> sendJson(ex, 200,
                    "{\"items\":[],\"next_cursor\":\"same_cur\"}"));
            server.createContext("/v1/refunds", ex -> sendJson(ex, 200,
                    "{\"items\":[],\"next_cursor\":\"same_cur\"}"));
            server.createContext("/v1/sandbox/invoices/inv_sim/simulate-payment", ex -> sendJson(ex, 200,
                    "{\"invoice_id\":\"inv_sim\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true}"));
            server.start();

            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            try (PaymosClient payClient = PaymosClient.builder()
                    .baseUrl(baseUrl)
                    .allowLoopbackHttp(true)
                    .credentials(PK_TEST, SK_TEST)
                    .clockSeconds(() -> 1_700_000_000L)
                    .build();
                 PaymosClient payoutClient = PaymosClient.builder()
                    .baseUrl(baseUrl)
                    .allowLoopbackHttp(true)
                    .credentials(RK_TEST, SK_TEST)
                    .clockSeconds(() -> 1_700_000_000L)
                    .build()) {

                // [H-4]: Non-JSON HTTP 200 throws scrubbed PaymosApiException (502), NOT PaymosJson.JsonException
                PaymosApiException timeErr = assertThrows(PaymosApiException.class, payClient::getTime);
                assertEquals(502, timeErr.status());
                assertEquals("invalid_response", timeErr.code());

                PaymosApiException balErr = assertThrows(PaymosApiException.class, payoutClient::getBalances);
                assertEquals(502, balErr.status());
                assertEquals("invalid_response", balErr.code());

                // [H-5]: All 11 canonical sandbox invoice simulation stages accepted; invalid rejected
                for (String stage : List.of(
                        "paid", "overpaid", "underpay", "cancel", "paid_late", "expire",
                        "underpaid_late", "late_underpay", "other_token", "other_network", "closed_invoice")) {
                    assertEquals("paid",
                            payClient.simulateSandboxInvoicePayment("inv_sim", stage).status().wireValue(),
                            "Canonical sandbox stage should be accepted: " + stage);
                }
                assertThrows(IllegalArgumentException.class,
                        () -> payClient.simulateSandboxInvoicePayment("inv_sim", "invalid_stage"));

                // [H-6]: Repeated identical next_cursor == requestCursor rejected with 502 on all 4 standard lists
                Map<String, Object> curQ = Map.of("cursor", "same_cur");
                assertEquals(502, assertThrows(PaymosApiException.class,
                        () -> payClient.listInvoices(curQ)).status());
                assertEquals(502, assertThrows(PaymosApiException.class,
                        () -> payClient.listPaymentChannels(curQ)).status());
                assertEquals(502, assertThrows(PaymosApiException.class,
                        () -> payoutClient.listWithdrawals(curQ)).status());
                assertEquals(502, assertThrows(PaymosApiException.class,
                        () -> payClient.listRefunds(curQ)).status());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void normalizeBalancesValidatesOptionalNetworkAssetCompatAndCoupledChainId() {
        // [H-9]: Valid entries with optional network/chain_id
        List<PaymosClient.AssetBalance> okLive = PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "TRC20", "chain_id", 728_126_428L, "available", "10.00"),
                Map.of("currency", "XAUT", "network", "ERC20", "chain_id", 1L, "available", "1.123456")
        ), false);
        assertEquals(2, okLive.size());

        List<PaymosClient.AssetBalance> okSandbox = PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "TON_TESTNET", "chain_id", -3L, "available", "5.00")
        ), true);
        assertEquals(1, okSandbox.size());

        // Reject unknown network, deposit-only NEAR/SUI, XAUT on TRC20, mismatched chain_id, TON_TESTNET on live
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "UNKNOWN_NET", "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "NEAR", "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "SUI", "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "chain_id", -15L, "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "XAUT", "network", "TRC20", "available", "1.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "TRC20", "chain_id", 1L, "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "TON_TESTNET", "chain_id", -3L, "available", "10.00")), false));
        assertThrows(IllegalArgumentException.class, () -> PaymosClient.normalizeBalancesPayload(List.of(
                Map.of("currency", "USDT", "network", "ERC20", "chain_id", "1", "available", "10.00")), false));
    }

    private static void sendRaw(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static void sendJson(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
