package io.paymos.unomi.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.Year;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Hardened zero-dependency JDK 17 Merchant API v1 HTTP client for Paymos.
 *
 * <p>Security and protocol invariants:
 * <ul>
 *   <li>Base URL strictly locked to {@code https://api.paymos.io} unless
 *       {@code allowLoopbackHttp(true)} is explicitly enabled for local automated tests</li>
 *   <li>Direct DNS-pinned {@link Socket}/{@link SSLSocket} HTTP/1.1 transport connecting strictly
 *       to the SSRF-validated {@link InetAddress} from {@link PaymosSsrfGuard} (eliminating DNS
 *       rebinding TOCTOU) with {@link Proxy#NO_PROXY}, explicit TLS SNI ({@link SNIHostName}),
 *       strict {@code HTTPS} endpoint identification, explicit {@code Host} header,
 *       {@code Connection: close}, and zero redirects (all {@code 3xx} fail closed with
 *       {@code upstream_redirect_forbidden})</li>
 *   <li>Strict wall-clock Slowloris deadline covering connect, TLS handshake, headers, AND
 *       streaming body read, plus hard {@value PaymosCatalog#MAX_PAYLOAD_BYTES}-byte ({@code 1 MiB})
 *       streaming response cap and 64 KiB header cap</li>
 *   <li>Unsigned {@code GET /v1/time}, Payout-only {@code GET /v1/balances} top-level array,
 *       closed request/query parameter validation, strict Gregorian + sub-second RFC 3339
 *       refund range validation, {@code confirmed_from} auto-resending deposit feed pagination,
 *       and all 4 normalized sandbox simulators (with empty body on withdrawal completion)</li>
 * </ul>
 */
public final class PaymosClient implements AutoCloseable {

    private static final int MIN_TIMEOUT_MS = 100;
    private static final int MAX_TIMEOUT_MS = 60_000;
    private static final int DEFAULT_TIMEOUT_MS = 10_000;
    private static final int STREAM_BUFFER_SIZE = 8_192;
    private static final int MAX_HEADER_BYTES = 64 * 1024;
    private static final int MIN_PAGE_LIMIT = 1;
    private static final int MAX_PAGE_LIMIT = 100;

    private static final Set<String> CREATE_INVOICE_FIELDS = Set.of(
            "project_id", "amount", "currency", "external_order_id",
            "network", "client_id", "customer_fee_percent", "products"
    );
    private static final Set<String> LIST_INVOICES_PARAMS = Set.of(
            "limit", "cursor", "project_id", "status", "external_order_id", "created_from", "created_to"
    );
    private static final Set<String> CREATE_CHANNEL_FIELDS = Set.of("project_id", "external_id");
    private static final Set<String> LIST_CHANNELS_PARAMS = Set.of(
            "limit", "cursor", "project_id", "status", "external_id"
    );
    private static final Set<String> LIST_DEPOSITS_PARAMS = Set.of(
            "limit", "cursor", "project_id", "payment_channel_id", "confirmed_from"
    );
    private static final Set<String> CREATE_WITHDRAWAL_FIELDS = Set.of(
            "currency", "network", "amount", "destination_address", "external_order_id"
    );
    private static final Set<String> LIST_WITHDRAWALS_PARAMS = Set.of(
            "limit", "cursor", "status", "external_order_id", "created_from", "created_to"
    );
    private static final Set<String> CREATE_REFUND_FIELDS = Set.of(
            "invoice_id", "mode", "external_order_id"
    );
    private static final Set<String> LIST_REFUNDS_PARAMS = Set.of(
            "limit", "cursor", "invoice_id", "status", "created_from", "created_to"
    );

    private static final Set<String> SANDBOX_INVOICE_STAGES = Set.of(
            "paid", "overpaid", "underpay", "cancel", "paid_late", "expire",
            "underpaid_late", "late_underpay", "other_token", "other_network", "closed_invoice"
    );
    private static final Set<String> SANDBOX_DEPOSIT_STAGES = Set.of(
            "confirming", "confirmed", "reorged"
    );
    private static final Set<String> SANDBOX_REFUND_STATUSES = Set.of(
            "completed", "failed", "cancelled"
    );

    private static final Pattern STRICT_RFC3339_PATTERN = Pattern.compile(
            "\\A(\\d{4})-(\\d{2})-(\\d{2})[Tt](\\d{2}):(\\d{2}):(\\d{2})(?:\\.(\\d{1,18}))?([Zz]|([+-])(\\d{2}):(\\d{2}))\\z"
    );

    private static final ScheduledExecutorService DEADLINE_WATCHDOG =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "paymos-http-deadline");
                t.setDaemon(true);
                return t;
            });

    private final String baseUrl;
    private final boolean allowLoopbackHttp;
    private final String apiKey;
    private final PaymosSecretSupplier apiSecretSupplier;
    private final PaymosRedactor.KeyMetadata keyMeta;
    private final String defaultProjectId;
    private final Duration timeout;
    private final PaymosSsrfGuard.DnsResolver dnsResolver;
    private final LongSupplier clockSeconds;

    private PaymosClient(Builder builder) {
        this.allowLoopbackHttp = builder.allowLoopbackHttp;
        this.baseUrl = PaymosCheckoutUrl.validateApiBaseUrl(builder.baseUrl, builder.allowLoopbackHttp);
        this.apiKey = builder.apiKey;
        this.apiSecretSupplier = builder.apiSecretSupplier;
        if (this.apiKey != null || this.apiSecretSupplier != null) {
            if (this.apiKey == null || this.apiSecretSupplier == null) {
                throw new IllegalArgumentException("Both apiKey and apiSecret must be configured together.");
            }
            String secretSample = this.apiSecretSupplier.getSecret();
            this.keyMeta = PaymosRedactor.validateCredentialPair(this.apiKey, secretSample);
        } else {
            this.keyMeta = null;
        }
        this.defaultProjectId = builder.defaultProjectId == null
                ? null
                : PaymosCheckoutUrl.validateProjectId(builder.defaultProjectId);
        long timeoutMs = builder.timeout.toMillis();
        if (timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
            throw new IllegalArgumentException(
                    "HTTP timeout must be between " + MIN_TIMEOUT_MS + "ms and " + MAX_TIMEOUT_MS + "ms.");
        }
        this.timeout = builder.timeout;
        this.dnsResolver = builder.dnsResolver != null ? builder.dnsResolver : PaymosSsrfGuard.systemDnsResolver();
        this.clockSeconds = builder.clockSeconds != null ? builder.clockSeconds : () -> Instant.now().getEpochSecond();
    }

    /**
     * Creates a new {@link Builder} for {@link PaymosClient}.
     *
     * @return builder instance
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Builder for {@link PaymosClient}. */
    public static final class Builder {
        private String baseUrl = PaymosCatalog.DEFAULT_API_BASE_URL;
        private boolean allowLoopbackHttp;
        private String apiKey;
        private PaymosSecretSupplier apiSecretSupplier;
        private String defaultProjectId;
        private Duration timeout = Duration.ofMillis(DEFAULT_TIMEOUT_MS);
        private PaymosSsrfGuard.DnsResolver dnsResolver;
        private LongSupplier clockSeconds;

        private Builder() {
        }

        /**
         * Sets the API base URL (locked to {@code https://api.paymos.io} unless loopback HTTP is enabled).
         *
         * @param baseUrl base URL
         * @return this builder
         */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl");
            return this;
        }

        /**
         * Enables loopback {@code http://127.0.0.1}, {@code http://localhost}, or {@code http://[::1]}
         * strictly for local automated tests.
         *
         * @param allowLoopbackHttp {@code true} to allow loopback HTTP
         * @return this builder
         */
        public Builder allowLoopbackHttp(boolean allowLoopbackHttp) {
            this.allowLoopbackHttp = allowLoopbackHttp;
            return this;
        }

        /**
         * Configures a static API key and signing secret pair.
         *
         * @param apiKey Paymos Merchant API key ({@code pk_*} or {@code rk_*})
         * @param apiSecret Paymos signing secret ({@code sk_*})
         * @return this builder
         */
        public Builder credentials(String apiKey, String apiSecret) {
            this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
            this.apiSecretSupplier = PaymosSecretSupplier.of(Objects.requireNonNull(apiSecret, "apiSecret"));
            return this;
        }

        /**
         * Configures an API key with a rotatable {@link PaymosSecretSupplier}.
         *
         * @param apiKey Paymos Merchant API key
         * @param secretSupplier dynamic secret supplier
         * @return this builder
         */
        public Builder credentials(String apiKey, PaymosSecretSupplier secretSupplier) {
            this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
            this.apiSecretSupplier = Objects.requireNonNull(secretSupplier, "secretSupplier");
            return this;
        }

        /**
         * Sets an optional default {@code prj_*} project ID used when creating invoices or payment channels.
         *
         * @param projectId canonical {@code prj_*} identifier
         * @return this builder
         */
        public Builder defaultProjectId(String projectId) {
            this.defaultProjectId = projectId;
            return this;
        }

        /**
         * Sets the total request wall-clock timeout ({@code 100ms..60s}).
         *
         * @param timeout request timeout
         * @return this builder
         */
        public Builder timeout(Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout, "timeout");
            return this;
        }

        /**
         * Sets a custom DNS resolver for SSRF validation tests.
         *
         * @param dnsResolver DNS resolver
         * @return this builder
         */
        public Builder dnsResolver(PaymosSsrfGuard.DnsResolver dnsResolver) {
            this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver");
            return this;
        }

        /**
         * Sets a custom Unix-seconds clock for deterministic request signing tests.
         *
         * @param clockSeconds epoch-seconds supplier
         * @return this builder
         */
        public Builder clockSeconds(LongSupplier clockSeconds) {
            this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
            return this;
        }

        /**
         * Builds the immutable {@link PaymosClient}.
         *
         * @return configured client
         */
        public PaymosClient build() {
            return new PaymosClient(this);
        }
    }

    // -------------------------------------------------------------------------
    // Domain response records
    // -------------------------------------------------------------------------

    /**
     * Normalized {@code GET /v1/time} response.
     *
     * @param serverTime positive Unix timestamp seconds from Paymos
     */
    public record TimeResponse(long serverTime) {
        /**
         * Alias returning {@link #serverTime()}.
         *
         * @return Unix timestamp seconds
         */
        public long unixTimestamp() {
            return serverTime;
        }
    }

    /**
     * Normalized paginated list envelope returned by cursor-paginated Paymos list endpoints.
     *
     * @param items immutable list of normalized items
     * @param nextCursor optional opaque cursor for the next page (may be {@code null} on the final page)
     * @param <T> normalized item type
     */
    public record PageResult<T>(List<T> items, String nextCursor) {
        /**
         * Copies items defensively.
         *
         * @param items list of items
         * @param nextCursor optional cursor
         */
        public PageResult {
            items = List.copyOf(Objects.requireNonNull(items, "items"));
        }
    }

    /**
     * Paired blockage metadata emitted by {@code GET /v1/payment-channel-deposits} when a
     * publication position cannot be rendered.
     *
     * @param depositId canonical {@code pcd_*} deposit identifier
     * @param reason stable machine-readable block reason code
     */
    public record DepositFeedBlockage(String depositId, String reason) {
        /**
         * Validates required paired blockage fields.
         *
         * @param depositId deposit identifier
         * @param reason block reason code
         */
        public DepositFeedBlockage {
            Objects.requireNonNull(depositId, "depositId");
            Objects.requireNonNull(reason, "reason");
        }
    }

    /**
     * Normalized page from {@code GET /v1/payment-channel-deposits}, always carrying a non-null
     * string {@code nextCursor} (allowing repeated identical cursors on quiet or blocked feeds)
     * and an optional paired {@link DepositFeedBlockage}.
     *
     * @param items immutable list of confirmed deposit records
     * @param nextCursor required non-null, non-empty opaque watermark cursor
     * @param blocked optional paired blockage descriptor ({@code null} on normal pages)
     */
    public record DepositFeedPage(
            List<PaymentChannelDepositRecord> items,
            String nextCursor,
            DepositFeedBlockage blocked
    ) {
        /**
         * Validates non-null {@code items} and non-empty {@code nextCursor}.
         *
         * @param items list of confirmed deposit records
         * @param nextCursor non-null non-empty cursor string
         * @param blocked optional paired blockage
         */
        public DepositFeedPage {
            items = List.copyOf(Objects.requireNonNull(items, "items"));
            if (nextCursor == null || nextCursor.isEmpty()) {
                throw new IllegalArgumentException("DepositFeedPage nextCursor must be a non-empty string.");
            }
        }
    }

    /**
     * Normalized asset balance element from {@code GET /v1/balances}.
     *
     * @param currency canonical crypto asset ({@code USDT}/{@code USDC}/{@code USD1}/{@code DAI}/{@code XAUT})
     * @param available canonical non-negative decimal string
     * @param pending optional canonical non-negative decimal string
     * @param locked optional canonical non-negative decimal string
     * @param total optional canonical non-negative decimal string
     */
    public record AssetBalance(
            String currency,
            String available,
            String pending,
            String locked,
            String total
    ) {
    }

    /**
     * Normalized refund record.
     *
     * @param withdrawalId canonical refund/withdrawal ID
     * @param invoiceId canonical {@code inv_*} ID
     * @param mode {@code "full"} or {@code "overpayment"}
     * @param amount positive canonical decimal string
     * @param currency canonical crypto asset
     * @param network canonical withdrawal network (11 networks; {@code NEAR}/{@code SUI} excluded)
     * @param status canonical withdrawal status
     * @param firstSender first sender address
     * @param createdAt Unix timestamp seconds
     * @param projectId canonical {@code prj_*} ID
     * @param isTest environment flag
     * @param isFinal strict terminal flag matching {@code status}
     * @param externalOrderId optional external order ID
     * @param completedAt optional completion timestamp
     * @param destinationAddress optional destination address
     * @param txHash optional transaction hash
     * @param explorerUrl optional HTTPS explorer URL
     */
    public record RefundRecord(
            String withdrawalId,
            String invoiceId,
            String mode,
            String amount,
            String currency,
            String network,
            String status,
            String firstSender,
            long createdAt,
            String projectId,
            boolean isTest,
            boolean isFinal,
            String externalOrderId,
            Long completedAt,
            String destinationAddress,
            String txHash,
            String explorerUrl
    ) {
    }

    /**
     * Normalized withdrawal record.
     *
     * @param withdrawalId canonical withdrawal ID
     * @param externalOrderId merchant external order ID
     * @param status canonical withdrawal status
     * @param isFinal strict terminal flag matching {@code status}
     * @param isTest environment flag
     * @param amount positive canonical decimal string
     * @param fee optional non-negative fee decimal string
     * @param currency canonical crypto asset
     * @param network canonical withdrawal network (11 networks)
     * @param destinationAddress destination address
     * @param txHash optional transaction hash
     * @param explorerUrl optional HTTPS explorer URL
     * @param createdAt Unix timestamp seconds
     * @param completedAt optional completion timestamp
     * @param failedAt optional failure timestamp
     * @param cancelledAt optional cancellation timestamp
     */
    public record WithdrawalRecord(
            String withdrawalId,
            String externalOrderId,
            String status,
            boolean isFinal,
            boolean isTest,
            String amount,
            String fee,
            String currency,
            String network,
            String destinationAddress,
            String txHash,
            String explorerUrl,
            long createdAt,
            Long completedAt,
            Long failedAt,
            Long cancelledAt
    ) {
    }

    /**
     * Normalized token metadata inside a payment channel network entry.
     *
     * @param symbol canonical crypto asset
     * @param minimumDeposit optional non-negative decimal string (always {@code null} when provisioning)
     */
    public record PaymentChannelTokenInfo(String symbol, String minimumDeposit) {
    }

    /**
     * Normalized network entry inside a payment channel.
     *
     * @param network canonical channel network (11 networks)
     * @param status {@code active}, {@code blocked}, or {@code provisioning}
     * @param address optional deposit address (always {@code null} when provisioning)
     * @param tokens immutable list of supported tokens
     */
    public record PaymentChannelNetworkInfo(
            String network,
            String status,
            String address,
            List<PaymentChannelTokenInfo> tokens
    ) {
        /**
         * Copies tokens defensively.
         *
         * @param network canonical channel network
         * @param status channel network status
         * @param address optional deposit address
         * @param tokens list of supported tokens
         */
        public PaymentChannelNetworkInfo {
            tokens = List.copyOf(Objects.requireNonNull(tokens, "tokens"));
        }
    }

    /**
     * Normalized payment channel record.
     *
     * @param id channel identifier
     * @param projectId canonical {@code prj_*} ID
     * @param externalId merchant external channel ID
     * @param status {@code active}, {@code blocked}, or {@code provisioning}
     * @param acceptingPayments whether payments are currently accepted
     * @param fullyProvisioned whether all networks are provisioned
     * @param isTest environment flag
     * @param appliedFeePercent merchant fee percent ({@code 0..100})
     * @param customerFeePercent customer fee percent ({@code 0..100})
     * @param networks immutable list of channel networks
     * @param createdAt Unix timestamp seconds
     * @param updatedAt Unix timestamp seconds
     */
    public record PaymentChannelRecord(
            String id,
            String projectId,
            String externalId,
            String status,
            boolean acceptingPayments,
            boolean fullyProvisioned,
            boolean isTest,
            double appliedFeePercent,
            int customerFeePercent,
            List<PaymentChannelNetworkInfo> networks,
            long createdAt,
            long updatedAt
    ) {
        /**
         * Copies networks defensively.
         *
         * @param id channel identifier
         * @param projectId canonical {@code prj_*} ID
         * @param externalId merchant external channel ID
         * @param status channel status
         * @param acceptingPayments whether payments are currently accepted
         * @param fullyProvisioned whether all networks are provisioned
         * @param isTest environment flag
         * @param appliedFeePercent merchant fee percent
         * @param customerFeePercent customer fee percent
         * @param networks list of channel networks
         * @param createdAt Unix timestamp seconds
         * @param updatedAt Unix timestamp seconds
         */
        public PaymentChannelRecord {
            networks = List.copyOf(Objects.requireNonNull(networks, "networks"));
        }
    }

    /**
     * Normalized payment channel deposit record.
     *
     * @param id deposit ID
     * @param status {@code confirming}, {@code reorged}, or {@code confirmed}
     * @param isTest environment flag
     * @param isFinal strict terminal flag ({@code status == "confirmed"})
     * @param currency canonical crypto asset
     * @param network canonical channel network (11 networks)
     * @param gross positive canonical decimal string
     * @param fee optional non-negative decimal string
     * @param net optional non-negative decimal string
     * @param chainId optional signed integer chain ID
     * @param paymentChannelId optional channel ID
     * @param projectId optional canonical {@code prj_*} ID
     * @param paymentChannelExternalId optional external channel ID
     * @param txHash optional transaction hash
     * @param blockedReason optional scrubbed block reason
     * @param createdAt optional Unix timestamp seconds
     * @param updatedAt optional Unix timestamp seconds
     * @param confirmedAt optional Unix timestamp seconds
     */
    public record PaymentChannelDepositRecord(
            String id,
            String status,
            boolean isTest,
            boolean isFinal,
            String currency,
            String network,
            String gross,
            String fee,
            String net,
            Long chainId,
            String paymentChannelId,
            String projectId,
            String paymentChannelExternalId,
            String txHash,
            String blockedReason,
            Long createdAt,
            Long updatedAt,
            Long confirmedAt
    ) {
        /**
         * Returns the canonical partition environment name ({@code "sandbox"} or {@code "live"}).
         *
         * @return {@code "sandbox"} when {@code isTest}, else {@code "live"}
         */
        public String environmentName() {
            return isTest ? "sandbox" : "live";
        }
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — System & Balances
    // -------------------------------------------------------------------------

    /**
     * Calls the unsigned public {@code GET /v1/time} endpoint (never sends {@code Authorization}
     * or {@code X-Request-Timestamp}).
     *
     * @return verified {@link TimeResponse}
     */
    public TimeResponse getTime() {
        byte[] raw = executeRequest("GET", PaymosCatalog.TIME_PATH, null, null, false);
        Map<String, Object> obj = parseJsonObject(raw, 200);
        Long ts = PaymosInvoiceReconciler.optionalUnixSeconds(obj.get("server_time"));
        if (ts == null) {
            ts = PaymosInvoiceReconciler.optionalUnixSeconds(obj.get("timestamp"));
        }
        if (ts == null) {
            ts = PaymosInvoiceReconciler.optionalUnixSeconds(obj.get("unix_timestamp"));
        }
        if (ts == null) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos GET /v1/time response did not contain a valid positive Unix server_time.", null);
        }
        return new TimeResponse(ts);
    }

    /**
     * Calls Payout-only {@code GET /v1/balances} (requires {@code rk_live_*} or {@code rk_test_*}).
     *
     * @return immutable list of {@link AssetBalance}
     */
    public List<AssetBalance> getBalances() {
        requireKeyRole(PaymosRedactor.KeyRole.PAYOUT, "/v1/balances");
        byte[] raw = executeRequest("GET", "/v1/balances", null, null, true);
        Object parsed;
        try {
            parsed = PaymosJson.parse(raw);
        } catch (PaymosJson.JsonException | IllegalArgumentException ex) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos GET /v1/balances response was not valid JSON.", null);
        }
        return normalizeBalancesPayload(parsed, isSandboxClient());
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — Invoices
    // -------------------------------------------------------------------------

    /**
     * Validates and submits {@code POST /v1/invoices} using a Payment key ({@code pk_*}).
     *
     * @param input invoice creation map
     * @return sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PaymosInvoiceReconciler.InvoiceState createInvoice(Map<String, ?> input) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/invoices");
        Map<String, Object> payload = validateCreateInvoiceInput(input, defaultProjectId);
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/invoices", null, body, true);
        PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(
                parseJsonObject(raw, 201));
        assertExpectedEnvironment(state.invoiceId(), state.isTest());
        return state;
    }

    /**
     * Retrieves a sanitized invoice by ID via {@code GET /v1/invoices/{invoice_id}}.
     *
     * @param invoiceId canonical {@code inv_*} ID
     * @return sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PaymosInvoiceReconciler.InvoiceState getInvoice(String invoiceId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/invoices/{id}");
        String validId = PaymosInvoiceReconciler.assertValidInvoiceId(invoiceId);
        byte[] raw = executeRequest("GET", "/v1/invoices/" + validId, null, null, true);
        PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(
                parseJsonObject(raw, 200));
        assertExpectedEnvironment(state.invoiceId(), state.isTest());
        return state;
    }

    /**
     * Lists invoices via {@code GET /v1/invoices} with strict closed 7-parameter validation
     * ({@code limit}, {@code cursor}, {@code project_id}, unique repeated {@code status},
     * {@code external_order_id}, {@code created_from}, {@code created_to}; {@code client_id} forbidden).
     *
     * @param queryParams optional filter map (may be {@code null})
     * @return paginated {@link PageResult} of sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PageResult<PaymosInvoiceReconciler.InvoiceState> listInvoices(Map<String, ?> queryParams) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/invoices");
        Map<String, Object> validated = validateListInvoicesQuery(queryParams);
        byte[] raw = executeRequest("GET", "/v1/invoices", validated, null, true);
        Map<String, Object> root = parseJsonObject(raw, 200);
        List<?> rawItems = extractListItems(root, "items", "invoices");
        List<PaymosInvoiceReconciler.InvoiceState> items = new ArrayList<>(rawItems.size());
        for (Object item : rawItems) {
            PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(asObjectMap(item));
            assertExpectedEnvironment(state.invoiceId(), state.isTest());
            items.add(state);
        }
        String requestCursor = validated.get("cursor") instanceof String c ? c : null;
        return new PageResult<>(items, extractOptionalNextCursor(root, requestCursor));
    }

    /**
     * Confirms crypto settlement currency and deposit network for an invoice via
     * {@code POST /v1/invoices/{invoice_id}/confirm-payment}.
     *
     * @param invoiceId canonical {@code inv_*} ID
     * @param currency canonical crypto asset ({@code USDT}/{@code USDC}/{@code USD1}/{@code DAI}/{@code XAUT})
     * @param network canonical deposit network (13 deposit networks; deposit-compatible with {@code currency})
     * @return sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PaymosInvoiceReconciler.InvoiceState confirmInvoicePayment(
            String invoiceId,
            String currency,
            String network
    ) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/invoices/{id}/confirm-payment");
        String validId = PaymosInvoiceReconciler.assertValidInvoiceId(invoiceId);
        if (!PaymosCatalog.isCryptoAsset(currency)) {
            throw new IllegalArgumentException("confirm-payment currency must be a supported Paymos crypto asset.");
        }
        if (!PaymosCatalog.isInvoiceDepositNetwork(network)) {
            throw new IllegalArgumentException("confirm-payment network must be one of the 13 Paymos deposit networks.");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, network, PaymosCatalog.NetworkScope.DEPOSIT)) {
            throw new IllegalArgumentException(
                    "Asset " + currency + " is not supported on deposit network " + network + ".");
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("currency", currency);
        payload.put("network", network);
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/invoices/" + validId + "/confirm-payment", null, body, true);
        PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(
                parseJsonObject(raw, 200));
        assertExpectedEnvironment(state.invoiceId(), state.isTest());
        return state;
    }

    /**
     * Cancels an {@code awaiting_client} invoice via {@code POST /v1/invoices/{invoice_id}/cancel}.
     *
     * @param invoiceId canonical {@code inv_*} ID
     * @param reason required cancellation reason ({@code 1..500} UTF-16 code units)
     * @return sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PaymosInvoiceReconciler.InvoiceState cancelInvoice(String invoiceId, String reason) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/invoices/{id}/cancel");
        String validId = PaymosInvoiceReconciler.assertValidInvoiceId(invoiceId);
        String validReason = PaymosInvoiceReconciler.assertValidCancelReason(reason);
        byte[] body = PaymosJson.stringify(Map.of("reason", validReason)).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/invoices/" + validId + "/cancel", null, body, true);
        PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(
                parseJsonObject(raw, 200));
        assertExpectedEnvironment(state.invoiceId(), state.isTest());
        return state;
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — Payment Channels & Deposits
    // -------------------------------------------------------------------------

    /**
     * Creates (or idempotently retrieves) a Payment Channel via {@code POST /v1/payment-channels}.
     * Accepts ONLY the closed 2-field payload {@code {project_id, external_id}}.
     *
     * @param input payment channel creation map containing ONLY {@code project_id} (or default) and {@code external_id}
     * @return normalized {@link PaymentChannelRecord}
     */
    public PaymentChannelRecord createPaymentChannel(Map<String, ?> input) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channels");
        Map<String, Object> payload = validateCreatePaymentChannelInput(input, defaultProjectId);
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/payment-channels", null, body, true);
        return normalizePaymentChannelRecord(parseJsonObject(raw, 201), isSandboxClient());
    }

    /**
     * Retrieves a payment channel via {@code GET /v1/payment-channels/{channel_id}}.
     *
     * @param channelId channel ID
     * @return normalized {@link PaymentChannelRecord}
     */
    public PaymentChannelRecord getPaymentChannel(String channelId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channels/{id}");
        String seg = PaymosCheckoutUrl.encodePathSegment(channelId, "channel_id");
        byte[] raw = executeRequest("GET", "/v1/payment-channels/" + seg, null, null, true);
        return normalizePaymentChannelRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Lists payment channels via {@code GET /v1/payment-channels} enforcing unique repeated {@code status}.
     *
     * @param queryParams optional filter map (may be {@code null})
     * @return paginated {@link PageResult} of normalized {@link PaymentChannelRecord}
     */
    public PageResult<PaymentChannelRecord> listPaymentChannels(Map<String, ?> queryParams) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channels");
        Map<String, Object> validated = validateListPaymentChannelsQuery(queryParams);
        byte[] raw = executeRequest("GET", "/v1/payment-channels", validated, null, true);
        Map<String, Object> root = parseJsonObject(raw, 200);
        List<?> rawItems = extractListItems(root, "items", "payment_channels");
        List<PaymentChannelRecord> items = new ArrayList<>(rawItems.size());
        for (Object item : rawItems) {
            items.add(normalizePaymentChannelRecord(asObjectMap(item), isSandboxClient()));
        }
        String requestCursor = validated.get("cursor") instanceof String c ? c : null;
        return new PageResult<>(items, extractOptionalNextCursor(root, requestCursor));
    }

    /**
     * Blocks a payment channel via {@code POST /v1/payment-channels/{channel_id}/block}.
     *
     * @param channelId channel ID
     * @return normalized {@link PaymentChannelRecord}
     */
    public PaymentChannelRecord blockPaymentChannel(String channelId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channels/{id}/block");
        String seg = PaymosCheckoutUrl.encodePathSegment(channelId, "channel_id");
        byte[] raw = executeRequest("POST", "/v1/payment-channels/" + seg + "/block", null, null, true);
        return normalizePaymentChannelRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Unblocks a payment channel via {@code POST /v1/payment-channels/{channel_id}/unblock}.
     *
     * @param channelId channel ID
     * @return normalized {@link PaymentChannelRecord}
     */
    public PaymentChannelRecord unblockPaymentChannel(String channelId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channels/{id}/unblock");
        String seg = PaymosCheckoutUrl.encodePathSegment(channelId, "channel_id");
        byte[] raw = executeRequest("POST", "/v1/payment-channels/" + seg + "/unblock", null, null, true);
        return normalizePaymentChannelRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Polls confirmed payment channel deposits via {@code GET /v1/payment-channel-deposits} enforcing
     * the closed 5-parameter contract ({@code limit}, {@code cursor}, {@code project_id},
     * {@code payment_channel_id}, {@code confirmed_from}), required non-null string {@code next_cursor}
     * (permitting repeated identical cursors on quiet or blocked feeds), and paired {@code blocked}.
     *
     * @param queryParams optional filter map (may be {@code null})
     * @return normalized {@link DepositFeedPage}
     */
    public DepositFeedPage listPaymentChannelDeposits(Map<String, ?> queryParams) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channel-deposits");
        Map<String, Object> validated = validateListDepositsQuery(queryParams);
        byte[] raw = executeRequest("GET", "/v1/payment-channel-deposits", validated, null, true);
        return normalizeDepositFeedPage(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Fetches the next page of {@code GET /v1/payment-channel-deposits}, automatically re-sending
     * {@code confirmed_from} and all other bound filters from {@code baseQueryParams} alongside {@code nextCursor}.
     *
     * @param baseQueryParams original filter parameters (including {@code confirmed_from}, {@code project_id}, etc.)
     * @param nextCursor required non-empty cursor returned by the previous {@link DepositFeedPage}
     * @return next {@link DepositFeedPage}
     */
    public DepositFeedPage listPaymentChannelDepositsNextPage(
            Map<String, ?> baseQueryParams,
            String nextCursor
    ) {
        if (nextCursor == null || nextCursor.isBlank()) {
            throw new IllegalArgumentException("nextCursor is required for paginated deposit feed polling.");
        }
        Map<String, Object> merged = new LinkedHashMap<>();
        if (baseQueryParams != null) {
            merged.putAll(baseQueryParams);
        }
        merged.put("cursor", nextCursor);
        return listPaymentChannelDeposits(merged);
    }

    /**
     * Retrieves a payment channel deposit via {@code GET /v1/payment-channel-deposits/{deposit_id}}.
     *
     * @param depositId deposit ID
     * @return normalized {@link PaymentChannelDepositRecord}
     */
    public PaymentChannelDepositRecord getPaymentChannelDeposit(String depositId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/payment-channel-deposits/{id}");
        String seg = PaymosCheckoutUrl.encodePathSegment(depositId, "deposit_id");
        byte[] raw = executeRequest("GET", "/v1/payment-channel-deposits/" + seg, null, null, true);
        return normalizePaymentChannelDepositRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — Withdrawals (Payout rk_* key ONLY)
    // -------------------------------------------------------------------------

    /**
     * Creates a merchant payout via {@code POST /v1/withdrawals} using a Payout key ({@code rk_*}).
     * Enforces the closed 5-field payload ({@code currency}, {@code network}, {@code amount},
     * {@code destination_address}, {@code external_order_id}; {@code project_id} forbidden),
     * full destination address checksums (including TRON Base58Check {@code 0x41} + 25B + double-SHA-256),
     * 11-network withdrawal asset compatibility, and on-chain token precision up to 18 decimals.
     *
     * @param input withdrawal creation map
     * @return normalized {@link WithdrawalRecord}
     */
    public WithdrawalRecord createWithdrawal(Map<String, ?> input) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYOUT, "/v1/withdrawals");
        Map<String, Object> payload = validateCreateWithdrawalInput(input);
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/withdrawals", null, body, true);
        return normalizeWithdrawalRecord(parseJsonObject(raw, 201), isSandboxClient());
    }

    /**
     * Retrieves a withdrawal via {@code GET /v1/withdrawals/{withdrawal_id}}.
     *
     * @param withdrawalId withdrawal ID
     * @return normalized {@link WithdrawalRecord}
     */
    public WithdrawalRecord getWithdrawal(String withdrawalId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYOUT, "/v1/withdrawals/{id}");
        String seg = PaymosCheckoutUrl.encodePathSegment(withdrawalId, "withdrawal_id");
        byte[] raw = executeRequest("GET", "/v1/withdrawals/" + seg, null, null, true);
        return normalizeWithdrawalRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Lists withdrawals via {@code GET /v1/withdrawals} enforcing the closed 6-parameter contract
     * ({@code limit}, {@code cursor}, unique repeated {@code status}, {@code external_order_id <= 200},
     * {@code created_from}, {@code created_to}; {@code currency}/{@code network} forbidden).
     *
     * @param queryParams optional filter map (may be {@code null})
     * @return paginated {@link PageResult} of normalized {@link WithdrawalRecord}
     */
    public PageResult<WithdrawalRecord> listWithdrawals(Map<String, ?> queryParams) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYOUT, "/v1/withdrawals");
        Map<String, Object> validated = validateListWithdrawalsQuery(queryParams);
        byte[] raw = executeRequest("GET", "/v1/withdrawals", validated, null, true);
        Map<String, Object> root = parseJsonObject(raw, 200);
        List<?> rawItems = extractListItems(root, "items", "withdrawals");
        List<WithdrawalRecord> items = new ArrayList<>(rawItems.size());
        for (Object item : rawItems) {
            items.add(normalizeWithdrawalRecord(asObjectMap(item), isSandboxClient()));
        }
        String requestCursor = validated.get("cursor") instanceof String c ? c : null;
        return new PageResult<>(items, extractOptionalNextCursor(root, requestCursor));
    }

    /**
     * Cancels a withdrawal via {@code POST /v1/withdrawals/{withdrawal_id}/cancel} using a Payout key.
     *
     * @param withdrawalId withdrawal ID
     * @param reason required cancellation reason ({@code 1..500} UTF-16 code units)
     * @return normalized {@link WithdrawalRecord}
     */
    public WithdrawalRecord cancelWithdrawal(String withdrawalId, String reason) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYOUT, "/v1/withdrawals/{id}/cancel");
        String seg = PaymosCheckoutUrl.encodePathSegment(withdrawalId, "withdrawal_id");
        String validReason = PaymosInvoiceReconciler.assertValidCancelReason(reason);
        byte[] body = PaymosJson.stringify(Map.of("reason", validReason)).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/withdrawals/" + seg + "/cancel", null, body, true);
        return normalizeWithdrawalRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — Refunds (Payment pk_* key ONLY)
    // -------------------------------------------------------------------------

    /**
     * Creates a server-calculated invoice refund via {@code POST /v1/refunds} using a Payment key.
     * Accepts ONLY the closed 3-field payload {@code {invoice_id, mode, external_order_id}}.
     *
     * @param input refund creation map
     * @return normalized {@link RefundRecord}
     */
    public RefundRecord createRefund(Map<String, ?> input) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/refunds");
        Map<String, Object> payload = validateCreateRefundInput(input);
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/refunds", null, body, true);
        return normalizeRefundRecord(parseJsonObject(raw, 201), isSandboxClient());
    }

    /**
     * Retrieves a refund via {@code GET /v1/refunds/{withdrawal_id}}.
     *
     * @param withdrawalId refund/withdrawal ID
     * @return normalized {@link RefundRecord}
     */
    public RefundRecord getRefund(String withdrawalId) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/refunds/{id}");
        String seg = PaymosCheckoutUrl.encodePathSegment(withdrawalId, "withdrawal_id");
        byte[] raw = executeRequest("GET", "/v1/refunds/" + seg, null, null, true);
        return normalizeRefundRecord(parseJsonObject(raw, 200), isSandboxClient());
    }

    /**
     * Lists refunds via {@code GET /v1/refunds} enforcing closed 6-parameter validation and strict
     * RFC 3339 Gregorian calendar + sub-second {@code created_from < created_to} comparison.
     *
     * @param queryParams optional filter map (may be {@code null})
     * @return paginated {@link PageResult} of normalized {@link RefundRecord}
     */
    public PageResult<RefundRecord> listRefunds(Map<String, ?> queryParams) {
        requireKeyRole(PaymosRedactor.KeyRole.PAYMENT, "/v1/refunds");
        Map<String, Object> validated = validateListRefundsQuery(queryParams);
        byte[] raw = executeRequest("GET", "/v1/refunds", validated, null, true);
        Map<String, Object> root = parseJsonObject(raw, 200);
        List<?> rawItems = extractListItems(root, "items", "refunds");
        List<RefundRecord> items = new ArrayList<>(rawItems.size());
        for (Object item : rawItems) {
            items.add(normalizeRefundRecord(asObjectMap(item), isSandboxClient()));
        }
        String requestCursor = validated.get("cursor") instanceof String c ? c : null;
        return new PageResult<>(items, extractOptionalNextCursor(root, requestCursor));
    }

    // -------------------------------------------------------------------------
    // Public Merchant API v1 methods — All 4 Sandbox Simulators (Sandbox ONLY)
    // -------------------------------------------------------------------------

    /**
     * Triggers a Sandbox invoice payment simulation via
     * {@code POST /v1/sandbox/invoices/{invoice_id}/simulate-payment}.
     *
     * @param invoiceId canonical {@code inv_*} ID
     * @param stage optional canonical stage ({@code paid}, {@code overpaid}, {@code underpay},
     *              {@code cancel}, {@code paid_late}, {@code expire}, {@code underpaid_late},
     *              {@code late_underpay}, {@code other_token}, {@code other_network}, or
     *              {@code closed_invoice})
     * @return sanitized {@link PaymosInvoiceReconciler.InvoiceState}
     */
    public PaymosInvoiceReconciler.InvoiceState simulateSandboxInvoicePayment(String invoiceId, String stage) {
        requireSandboxKey(PaymosRedactor.KeyRole.PAYMENT, "/v1/sandbox/invoices/{id}/simulate-payment");
        String validId = PaymosInvoiceReconciler.assertValidInvoiceId(invoiceId);
        Map<String, Object> payload = new LinkedHashMap<>();
        if (stage != null) {
            if (!SANDBOX_INVOICE_STAGES.contains(stage)) {
                throw new IllegalArgumentException("Unsupported sandbox invoice simulation stage.");
            }
            payload.put("stage", stage);
        }
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/sandbox/invoices/" + validId + "/simulate-payment",
                null, body, true);
        PaymosInvoiceReconciler.InvoiceState state = PaymosInvoiceReconciler.sanitizeInvoiceState(
                parseJsonObject(raw, 200));
        assertExpectedEnvironment(state.invoiceId(), state.isTest());
        return state;
    }

    /**
     * Triggers a Sandbox payment-channel deposit simulation via
     * {@code POST /v1/sandbox/payment-channels/{channel_id}/simulate-deposit}.
     *
     * @param channelId channel identifier
     * @param currency canonical crypto asset
     * @param network canonical channel network (11 networks; {@code NEAR}/{@code SUI} rejected)
     * @param amount positive canonical decimal string (up to 18 decimals)
     * @param stage optional stage ({@code confirming}, {@code confirmed}, or {@code reorged})
     * @return normalized {@link PaymentChannelDepositRecord}
     */
    public PaymentChannelDepositRecord simulateSandboxPaymentChannelDeposit(
            String channelId,
            String currency,
            String network,
            String amount,
            String stage
    ) {
        requireSandboxKey(PaymosRedactor.KeyRole.PAYMENT, "/v1/sandbox/payment-channels/{id}/simulate-deposit");
        String seg = PaymosCheckoutUrl.encodePathSegment(channelId, "channel_id");
        if (!PaymosCatalog.isCryptoAsset(currency)) {
            throw new IllegalArgumentException("Unsupported Paymos crypto asset for channel deposit simulation.");
        }
        if (!PaymosCatalog.isChannelNetwork(network)) {
            throw new IllegalArgumentException(
                    "Unsupported Paymos payment channel network (NEAR and SUI are deposit-only).");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, network, PaymosCatalog.NetworkScope.CHANNEL)) {
            throw new IllegalArgumentException(
                    "Asset " + currency + " is not supported on channel network " + network + ".");
        }
        if (!PaymosCatalog.isCanonicalPositiveDecimal18(amount)) {
            throw new IllegalArgumentException(
                    "Deposit simulation amount must be a positive canonical decimal string up to 18 decimals.");
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("currency", currency);
        payload.put("network", network);
        payload.put("amount", amount);
        if (stage != null) {
            if (!SANDBOX_DEPOSIT_STAGES.contains(stage)) {
                throw new IllegalArgumentException(
                        "Sandbox payment channel deposit stage must be \"confirming\", \"confirmed\", or \"reorged\".");
            }
            payload.put("stage", stage);
        }
        byte[] body = PaymosJson.stringify(payload).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/sandbox/payment-channels/" + seg + "/simulate-deposit",
                null, body, true);
        return normalizePaymentChannelDepositRecord(parseJsonObject(raw, 200), true);
    }

    /**
     * Triggers a Sandbox refund outcome simulation via
     * {@code POST /v1/sandbox/refunds/{withdrawal_id}/simulate}.
     *
     * @param withdrawalId refund/withdrawal ID
     * @param status target terminal status ({@code completed}, {@code failed}, or {@code cancelled})
     * @return normalized {@link RefundRecord}
     */
    public RefundRecord simulateSandboxRefund(String withdrawalId, String status) {
        requireSandboxKey(PaymosRedactor.KeyRole.PAYMENT, "/v1/sandbox/refunds/{id}/simulate");
        String seg = PaymosCheckoutUrl.encodePathSegment(withdrawalId, "withdrawal_id");
        if (status == null || !SANDBOX_REFUND_STATUSES.contains(status)) {
            throw new IllegalArgumentException(
                    "Sandbox refund simulation status must be \"completed\", \"failed\", or \"cancelled\".");
        }
        byte[] body = PaymosJson.stringify(Map.of("status", status)).getBytes(StandardCharsets.UTF_8);
        byte[] raw = executeRequest("POST", "/v1/sandbox/refunds/" + seg + "/simulate", null, body, true);
        return normalizeRefundRecord(parseJsonObject(raw, 200), true);
    }

    /**
     * Triggers a Sandbox withdrawal completion simulation via
     * {@code POST /v1/sandbox/withdrawals/{withdrawal_id}/simulate-completion} using a Payout test
     * key ({@code rk_test_*}) and sending an EMPTY request body ({@code ""}; {@code bodyHash == ""}).
     *
     * @param withdrawalId withdrawal ID
     * @return normalized {@link WithdrawalRecord}
     */
    public WithdrawalRecord simulateSandboxWithdrawalCompletion(String withdrawalId) {
        requireSandboxKey(PaymosRedactor.KeyRole.PAYOUT, "/v1/sandbox/withdrawals/{id}/simulate-completion");
        String seg = PaymosCheckoutUrl.encodePathSegment(withdrawalId, "withdrawal_id");
        byte[] raw = executeRequest("POST", "/v1/sandbox/withdrawals/" + seg + "/simulate-completion",
                null, null, true);
        return normalizeWithdrawalRecord(parseJsonObject(raw, 200), true);
    }

    @Override
    public void close() {
        // Sockets are closed per-request (Connection: close); kept AutoCloseable for try-with-resources.
    }

    // -------------------------------------------------------------------------
    // Public static request/query validators (testable without network I/O)
    // -------------------------------------------------------------------------

    /**
     * Validates a {@code POST /v1/invoices} payload enforcing closed fields, required
     * {@code external_order_id} ({@code 1..128} Unicode scalars, lowercase {@code ^wgt_} ban ONLY),
     * fiat+{@code network} ban, strict int {@code customer_fee_percent} {@code 0..100},
     * optional {@code client_id <= 200}, and {@code products} ({@code 1..50}).
     *
     * @param input raw input map
     * @param defaultProjectId optional fallback {@code prj_*} identifier
     * @return validated ordered request map
     */
    public static Map<String, Object> validateCreateInvoiceInput(Map<String, ?> input, String defaultProjectId) {
        if (input == null) {
            throw new IllegalArgumentException("Invoice creation payload is required.");
        }
        rejectUnknownFields(input, CREATE_INVOICE_FIELDS, "POST /v1/invoices");
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(input);
        PaymosInvoiceReconciler.assertNoCredentialLeak(input, true, false);

        Object rawProject = input.get("project_id") != null ? input.get("project_id") : defaultProjectId;
        String projectId = PaymosInvoiceReconciler.assertValidProjectId(rawProject);

        Object rawCurrency = input.get("currency");
        if (!(rawCurrency instanceof String currency) || !PaymosCatalog.isSupportedInvoiceCurrency(currency)) {
            throw new IllegalArgumentException("currency must be a supported uppercase Paymos fiat or crypto code.");
        }
        Object rawAmount = input.get("amount");
        if (!(rawAmount instanceof String amountStr)) {
            throw new IllegalArgumentException("amount must be a canonical positive decimal string.");
        }
        String amount = PaymosCatalog.validateInvoiceAmount(amountStr, currency);
        String externalOrderId = PaymosInvoiceReconciler.assertValidExternalOrderId(
                input.get("external_order_id"), 128, true);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("project_id", projectId);
        out.put("amount", amount);
        out.put("currency", currency);
        out.put("external_order_id", externalOrderId);

        Object rawNetwork = input.get("network");
        if (rawNetwork != null) {
            if (!(rawNetwork instanceof String net)) {
                throw new IllegalArgumentException("network must be a canonical Paymos deposit network code.");
            }
            if (PaymosCatalog.isFiatCurrency(currency)) {
                throw new IllegalArgumentException(
                        "network must not be specified when invoicing in a fiat currency (" + currency + ").");
            }
            if (!PaymosCatalog.isInvoiceDepositNetwork(net)) {
                throw new IllegalArgumentException("network must be one of the 13 canonical Paymos deposit networks.");
            }
            if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, net, PaymosCatalog.NetworkScope.DEPOSIT)) {
                throw new IllegalArgumentException(
                        "Asset " + currency + " is not supported on deposit network " + net + ".");
            }
            out.put("network", net);
        }

        if (input.get("client_id") != null) {
            out.put("client_id", PaymosInvoiceReconciler.assertValidClientId(input.get("client_id")));
        }

        if (input.get("customer_fee_percent") != null) {
            out.put("customer_fee_percent",
                    PaymosInvoiceReconciler.assertValidCustomerFeePercent(input.get("customer_fee_percent")));
        }

        if (input.get("products") != null) {
            List<PaymosInvoiceReconciler.ProductItem> products =
                    PaymosInvoiceReconciler.normalizeInvoiceProducts(input.get("products"), currency);
            List<Map<String, Object>> serializedProducts = new ArrayList<>(products.size());
            for (PaymosInvoiceReconciler.ProductItem item : products) {
                Map<String, Object> pm = new LinkedHashMap<>();
                pm.put("title", item.title());
                if (item.description() != null) {
                    pm.put("description", item.description());
                }
                pm.put("quantity", item.quantity());
                pm.put("unit_amount", item.unitAmount());
                serializedProducts.add(pm);
            }
            out.put("products", serializedProducts);
        }

        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates a {@code POST /v1/payment-channels} payload enforcing ONLY {@code {project_id, external_id}}.
     *
     * @param input raw input map
     * @param defaultProjectId optional fallback {@code prj_*} identifier
     * @return validated ordered request map
     */
    public static Map<String, Object> validateCreatePaymentChannelInput(Map<String, ?> input, String defaultProjectId) {
        if (input == null) {
            throw new IllegalArgumentException("Payment channel creation payload is required.");
        }
        rejectUnknownFields(input, CREATE_CHANNEL_FIELDS, "POST /v1/payment-channels");
        PaymosInvoiceReconciler.assertNoCredentialLeak(input, false, true);

        Object rawProject = input.get("project_id") != null ? input.get("project_id") : defaultProjectId;
        String projectId = PaymosInvoiceReconciler.assertValidProjectId(rawProject);
        String externalId = PaymosInvoiceReconciler.assertValidExternalId(input.get("external_id"), 128);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("project_id", projectId);
        out.put("external_id", externalId);
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates a {@code POST /v1/withdrawals} payload enforcing ONLY the closed 5 fields
     * ({@code currency}, {@code network}, {@code amount}, {@code destination_address},
     * {@code external_order_id}; NO {@code project_id}), destination address checksums, 11-network
     * withdrawal compatibility, and on-chain token precision up to 18 decimals.
     *
     * @param input raw input map
     * @return validated ordered request map
     */
    public static Map<String, Object> validateCreateWithdrawalInput(Map<String, ?> input) {
        if (input == null) {
            throw new IllegalArgumentException("Withdrawal creation payload is required.");
        }
        rejectUnknownFields(input, CREATE_WITHDRAWAL_FIELDS, "POST /v1/withdrawals");
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(input);
        PaymosInvoiceReconciler.assertNoCredentialLeak(input, true, false);

        if (!(input.get("currency") instanceof String currency) || !PaymosCatalog.isCryptoAsset(currency)) {
            throw new IllegalArgumentException("Withdrawal currency must be a supported Paymos crypto asset.");
        }
        if (!(input.get("network") instanceof String network) || !PaymosCatalog.isWithdrawalNetwork(network)) {
            throw new IllegalArgumentException(
                    "Withdrawal network must be one of the 11 supported networks (NEAR and SUI are deposit-only).");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, network, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
            throw new IllegalArgumentException(
                    "Withdrawal asset " + currency + " is not supported on network " + network + ".");
        }
        if (!(input.get("amount") instanceof String amount) || !PaymosCatalog.isCanonicalPositiveDecimal18(amount)) {
            throw new IllegalArgumentException(
                    "Withdrawal amount must be a positive canonical decimal string up to 18 decimal places.");
        }
        if (!(input.get("destination_address") instanceof String destAddr)) {
            throw new IllegalArgumentException("destination_address is required.");
        }
        PaymosCatalog.DestinationAddressValidation addrCheck =
                PaymosCatalog.validateDestinationAddress(destAddr, network);
        if (!addrCheck.valid()) {
            throw new IllegalArgumentException(addrCheck.reason());
        }
        String externalOrderId = PaymosInvoiceReconciler.assertValidExternalOrderId(
                input.get("external_order_id"), 200, false);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("currency", currency);
        out.put("network", network);
        out.put("amount", amount);
        out.put("destination_address", destAddr);
        out.put("external_order_id", externalOrderId);
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates a {@code POST /v1/refunds} payload enforcing ONLY {@code {invoice_id, mode, external_order_id}}.
     *
     * @param input raw input map
     * @return validated ordered request map
     */
    public static Map<String, Object> validateCreateRefundInput(Map<String, ?> input) {
        if (input == null) {
            throw new IllegalArgumentException("Refund creation payload is required.");
        }
        rejectUnknownFields(input, CREATE_REFUND_FIELDS, "POST /v1/refunds");
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(input);
        PaymosInvoiceReconciler.assertNoCredentialLeak(input, true, false);

        String invoiceId = PaymosInvoiceReconciler.assertValidInvoiceId(input.get("invoice_id"));
        Object rawMode = input.get("mode");
        if (!(rawMode instanceof String mode) || !PaymosCatalog.isRefundMode(mode)) {
            throw new IllegalArgumentException("Refund mode must be \"full\" or \"overpayment\".");
        }
        String externalOrderId = PaymosInvoiceReconciler.assertValidExternalOrderId(
                input.get("external_order_id"), 200, false);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("invoice_id", invoiceId);
        out.put("mode", mode);
        out.put("external_order_id", externalOrderId);
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates closed 7-parameter {@code GET /v1/invoices} query filters.
     *
     * @param queryParams raw filter map (may be {@code null})
     * @return validated query map
     */
    public static Map<String, Object> validateListInvoicesQuery(Map<String, ?> queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return Map.of();
        }
        rejectUnknownFields(queryParams, LIST_INVOICES_PARAMS, "GET /v1/invoices");
        Map<String, Object> out = new LinkedHashMap<>();
        putValidatedLimit(out, queryParams.get("limit"));
        putValidatedCursor(out, queryParams.get("cursor"));
        if (queryParams.get("project_id") != null) {
            out.put("project_id", PaymosInvoiceReconciler.assertValidProjectId(queryParams.get("project_id")));
        }
        if (queryParams.get("external_order_id") != null) {
            out.put("external_order_id",
                    PaymosInvoiceReconciler.assertValidExternalOrderId(queryParams.get("external_order_id"), 128, false));
        }
        putValidatedUniqueStatuses(out, queryParams.get("status"),
                s -> PaymosCatalog.InvoiceStatus.fromWireValue(s) != null, "invoice status");
        putValidatedUnixRange(out, queryParams.get("created_from"), queryParams.get("created_to"));
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates closed 5-parameter {@code GET /v1/payment-channels} query filters.
     *
     * @param queryParams raw filter map (may be {@code null})
     * @return validated query map
     */
    public static Map<String, Object> validateListPaymentChannelsQuery(Map<String, ?> queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return Map.of();
        }
        rejectUnknownFields(queryParams, LIST_CHANNELS_PARAMS, "GET /v1/payment-channels");
        Map<String, Object> out = new LinkedHashMap<>();
        putValidatedLimit(out, queryParams.get("limit"));
        putValidatedCursor(out, queryParams.get("cursor"));
        if (queryParams.get("project_id") != null) {
            out.put("project_id", PaymosInvoiceReconciler.assertValidProjectId(queryParams.get("project_id")));
        }
        if (queryParams.get("external_id") != null) {
            out.put("external_id", PaymosInvoiceReconciler.assertValidExternalId(queryParams.get("external_id"), 128));
        }
        putValidatedUniqueStatuses(out, queryParams.get("status"),
                PaymosCatalog::isPaymentChannelStatus, "payment channel status");
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates closed 5-parameter {@code GET /v1/payment-channel-deposits} query filters.
     *
     * @param queryParams raw filter map (may be {@code null})
     * @return validated query map
     */
    public static Map<String, Object> validateListDepositsQuery(Map<String, ?> queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return Map.of();
        }
        rejectUnknownFields(queryParams, LIST_DEPOSITS_PARAMS, "GET /v1/payment-channel-deposits");
        Map<String, Object> out = new LinkedHashMap<>();
        putValidatedLimit(out, queryParams.get("limit"));
        putValidatedCursor(out, queryParams.get("cursor"));
        if (queryParams.get("project_id") != null) {
            out.put("project_id", PaymosInvoiceReconciler.assertValidProjectId(queryParams.get("project_id")));
        }
        if (queryParams.get("payment_channel_id") != null) {
            out.put("payment_channel_id",
                    PaymosCheckoutUrl.validateSafeIdentifier(
                            asRequiredString(queryParams.get("payment_channel_id"), "payment_channel_id"),
                            "payment_channel_id"));
        }
        if (queryParams.get("confirmed_from") != null) {
            long cf = validateListUnixTimestamp(queryParams.get("confirmed_from"), "confirmed_from");
            out.put("confirmed_from", cf);
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates closed 6-parameter {@code GET /v1/withdrawals} query filters.
     *
     * @param queryParams raw filter map (may be {@code null})
     * @return validated query map
     */
    public static Map<String, Object> validateListWithdrawalsQuery(Map<String, ?> queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return Map.of();
        }
        rejectUnknownFields(queryParams, LIST_WITHDRAWALS_PARAMS, "GET /v1/withdrawals");
        Map<String, Object> out = new LinkedHashMap<>();
        putValidatedLimit(out, queryParams.get("limit"));
        putValidatedCursor(out, queryParams.get("cursor"));
        if (queryParams.get("external_order_id") != null) {
            out.put("external_order_id",
                    PaymosInvoiceReconciler.assertValidExternalOrderId(queryParams.get("external_order_id"), 200, false));
        }
        putValidatedUniqueStatuses(out, queryParams.get("status"),
                PaymosCatalog::isWithdrawalStatus, "withdrawal status");
        putValidatedUnixRange(out, queryParams.get("created_from"), queryParams.get("created_to"));
        return Collections.unmodifiableMap(out);
    }

    /**
     * Validates closed 6-parameter {@code GET /v1/refunds} query filters including strict
     * RFC 3339 Gregorian calendar + sub-second precision {@code created_from < created_to}.
     *
     * @param queryParams raw filter map (may be {@code null})
     * @return validated query map
     */
    public static Map<String, Object> validateListRefundsQuery(Map<String, ?> queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return Map.of();
        }
        rejectUnknownFields(queryParams, LIST_REFUNDS_PARAMS, "GET /v1/refunds");
        Map<String, Object> out = new LinkedHashMap<>();
        putValidatedLimit(out, queryParams.get("limit"));
        putValidatedCursor(out, queryParams.get("cursor"));
        if (queryParams.get("invoice_id") != null) {
            out.put("invoice_id", PaymosInvoiceReconciler.assertValidInvoiceId(queryParams.get("invoice_id")));
        }
        putValidatedUniqueStatuses(out, queryParams.get("status"),
                PaymosCatalog::isWithdrawalStatus, "refund status");

        ParsedRfc3339 fromTs = null;
        if (queryParams.get("created_from") != null) {
            String raw = asRequiredString(queryParams.get("created_from"), "created_from");
            fromTs = parseStrictRfc3339(raw, "created_from");
            out.put("created_from", raw);
        }
        ParsedRfc3339 toTs = null;
        if (queryParams.get("created_to") != null) {
            String raw = asRequiredString(queryParams.get("created_to"), "created_to");
            toTs = parseStrictRfc3339(raw, "created_to");
            out.put("created_to", raw);
        }
        if (fromTs != null && toTs != null && fromTs.compareTo(toTs) >= 0) {
            throw new IllegalArgumentException("created_from must be strictly earlier than created_to.");
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * Exact parsed RFC 3339 UTC timestamp with arbitrary fractional second precision up to 18 digits.
     *
     * @param epochSeconds UTC epoch seconds
     * @param fractionalScaled fractional seconds in {@code [0, 1)} as exact {@link BigDecimal}
     */
    public record ParsedRfc3339(long epochSeconds, BigDecimal fractionalScaled) implements Comparable<ParsedRfc3339> {
        @Override
        public int compareTo(ParsedRfc3339 other) {
            int cmp = Long.compare(this.epochSeconds, other.epochSeconds);
            return cmp != 0 ? cmp : this.fractionalScaled.compareTo(other.fractionalScaled);
        }
    }

    /**
     * Parses a strict RFC 3339 timestamp with real Gregorian calendar bounds (rejecting impossible
     * dates such as {@code 2026-02-30}, {@code 2026-02-29}, {@code 2026-04-31}) and full sub-second
     * precision up to 18 fractional digits.
     *
     * @param raw candidate RFC 3339 string
     * @param fieldName query field name for diagnostics
     * @return exact {@link ParsedRfc3339}
     */
    public static ParsedRfc3339 parseStrictRfc3339(String raw, String fieldName) {
        if (raw == null || raw.isEmpty() || raw.length() > 64
                || PaymosRedactor.containsControlChar(raw)
                || PaymosRedactor.containsUnpairedSurrogate(raw)) {
            throw new IllegalArgumentException(fieldName + " must be a strict RFC 3339 timestamp with timezone.");
        }
        Matcher m = STRICT_RFC3339_PATTERN.matcher(raw);
        if (!m.matches()) {
            throw new IllegalArgumentException(fieldName + " must be a strict RFC 3339 timestamp with timezone.");
        }
        int year = Integer.parseInt(m.group(1));
        int month = Integer.parseInt(m.group(2));
        int day = Integer.parseInt(m.group(3));
        int hour = Integer.parseInt(m.group(4));
        int minute = Integer.parseInt(m.group(5));
        int second = Integer.parseInt(m.group(6));
        String frac = m.group(7);
        String tz = m.group(8);

        if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
            throw new IllegalArgumentException(fieldName + " contains out-of-range calendar or clock fields.");
        }
        int maxDay = switch (month) {
            case 2 -> Year.isLeap(year) ? 29 : 28;
            case 4, 6, 9, 11 -> 30;
            default -> 31;
        };
        if (day < 1 || day > maxDay) {
            throw new IllegalArgumentException(fieldName + " contains an invalid Gregorian calendar date.");
        }

        ZoneOffset offset;
        if ("Z".equalsIgnoreCase(tz)) {
            offset = ZoneOffset.UTC;
        } else {
            int sign = "+".equals(m.group(9)) ? 1 : -1;
            int offH = Integer.parseInt(m.group(10));
            int offM = Integer.parseInt(m.group(11));
            if (offH > 23 || offM > 59) {
                throw new IllegalArgumentException(fieldName + " contains an invalid RFC 3339 timezone offset.");
            }
            offset = ZoneOffset.ofTotalSeconds(sign * (offH * 3600 + offM * 60));
        }

        LocalDateTime ldt = LocalDateTime.of(LocalDate.of(year, month, day), LocalTime.of(hour, minute, second));
        long epochSec = ldt.toEpochSecond(offset);
        BigDecimal fracDec = (frac == null || frac.isEmpty())
                ? BigDecimal.ZERO
                : new BigDecimal("0." + frac);
        return new ParsedRfc3339(epochSec, fracDec);
    }

    // -------------------------------------------------------------------------
    // Public static Merchant API v1 response normalizers
    // -------------------------------------------------------------------------

    /**
     * Validates and normalizes a {@code GET /v1/balances} top-level JSON array for live mode
     * ({@code expectedIsTest = false}).
     *
     * @param raw parsed JSON value
     * @return immutable list of {@link AssetBalance}
     */
    public static List<AssetBalance> normalizeBalancesPayload(Object raw) {
        return normalizeBalancesPayload(raw, false);
    }

    /**
     * Validates and normalizes a {@code GET /v1/balances} top-level JSON array, validating optional
     * {@code network} (11 withdrawal/channel networks; {@code NEAR}/{@code SUI} rejected),
     * asset-network compatibility ({@code XAUT} strictly {@code ERC20}-only), and coupled
     * {@code (network, chain_id)} when present.
     *
     * @param raw parsed JSON value
     * @param expectedIsTest {@code true} for sandbox, {@code false} for live production
     * @return immutable list of {@link AssetBalance}
     */
    public static List<AssetBalance> normalizeBalancesPayload(Object raw, boolean expectedIsTest) {
        if (!(raw instanceof List<?> list)) {
            throw new IllegalArgumentException(
                    "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.");
        }
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(list);
        List<AssetBalance> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new IllegalArgumentException("Each Paymos balance entry must be a JSON object.");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) m;
            PaymosInvoiceReconciler.assertNoCredentialLeak(entry, false, false);
            Object rawCurrency = entry.get("currency");
            if (!(rawCurrency instanceof String cur) || !PaymosCatalog.isCryptoAsset(cur)) {
                throw new IllegalArgumentException("Paymos balance entry contains unsupported crypto asset.");
            }
            Object rawNetObj = entry.get("network");
            Object rawChainObj = entry.get("chain_id");
            String rawNet = null;
            if (rawNetObj != null) {
                if (!(rawNetObj instanceof String netStr) || netStr.isEmpty()) {
                    throw new IllegalArgumentException(
                            "Paymos balance entry network must be a canonical network string.");
                }
                rawNet = netStr;
                boolean isTonTestnet = expectedIsTest && "TON_TESTNET".equals(rawNet);
                String effectiveNet = isTonTestnet ? "TON" : rawNet;
                if (!PaymosCatalog.isWithdrawalNetwork(effectiveNet)) {
                    throw new IllegalArgumentException(
                            "Paymos balance entry network must be one of the 11 withdrawal networks "
                                    + "(NEAR and SUI are deposit-only).");
                }
                if (!PaymosCatalog.isAssetCompatibleWithNetwork(cur, effectiveNet, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
                    throw new IllegalArgumentException(
                            "Paymos balance entry asset " + cur + " is not compatible with withdrawal network "
                                    + effectiveNet + ".");
                }
            }
            if (rawChainObj != null) {
                Long parsedChain = PaymosInvoiceReconciler.asStrictInteger(rawChainObj);
                if (parsedChain == null) {
                    throw new IllegalArgumentException("Paymos balance entry chain_id must be a strict integer.");
                }
                if (PaymosCatalog.isDepositOnlyChainId(parsedChain)) {
                    throw new IllegalArgumentException(
                            "Paymos balance entry chain_id refers to a deposit-only network (NEAR/SUI).");
                }
                if (rawNet != null) {
                    if (!PaymosCatalog.isValidCoupledNetworkChainId(rawNet, parsedChain, expectedIsTest)) {
                        throw new IllegalArgumentException(
                                "Paymos balance entry chain_id does not match network or environment.");
                    }
                } else {
                    if (!PaymosCatalog.isValidCoupledNetworkChainId(null, parsedChain, expectedIsTest)) {
                        throw new IllegalArgumentException(
                                "Paymos balance entry chain_id is invalid or disallowed in this environment.");
                    }
                    String mappedNet = (expectedIsTest && parsedChain == PaymosCatalog.CHAIN_ID_TON_TESTNET)
                            ? "TON"
                            : PaymosCatalog.networkForChainId(parsedChain);
                    if (mappedNet == null
                            || !PaymosCatalog.isWithdrawalNetwork(mappedNet)
                            || !PaymosCatalog.isAssetCompatibleWithNetwork(
                                    cur, mappedNet, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
                        throw new IllegalArgumentException(
                                "Paymos balance entry chain_id is unknown or incompatible with withdrawal asset "
                                        + cur + ".");
                    }
                }
            }
            Object rawAvail = entry.get("available");
            if (!PaymosInvoiceReconciler.isCanonicalNonNegativeDecimal18(rawAvail)) {
                throw new IllegalArgumentException("Paymos balance available amount must be a decimal string.");
            }
            String pending = optionalNonNegDecimal(entry.get("pending"), "pending");
            String locked = optionalNonNegDecimal(entry.get("locked"), "locked");
            String total = optionalNonNegDecimal(entry.get("total"), "total");
            out.add(new AssetBalance(cur, (String) rawAvail, pending, locked, total));
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * Validates and normalizes a Paymos refund response record (enforcing strict {@code is_final}
     * matching {@code status}, required boolean {@code is_test}, 11-network withdrawal scope, and
     * asset-network compatibility).
     *
     * @param raw parsed JSON object map
     * @param expectedIsTest expected environment flag
     * @return normalized {@link RefundRecord}
     */
    public static RefundRecord normalizeRefundRecord(Map<String, Object> raw, boolean expectedIsTest) {
        if (raw == null) {
            throw new IllegalArgumentException("Paymos refund response must be a JSON object.");
        }
        PaymosInvoiceReconciler.assertNoCredentialLeak(raw, true, false);
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(raw);

        String withdrawalId = assertCleanWireString(raw.get("withdrawal_id"), "withdrawal_id", 128);
        String invoiceId = PaymosInvoiceReconciler.assertValidInvoiceId(raw.get("invoice_id"));
        Object rawMode = raw.get("mode");
        if (!"full".equals(rawMode) && !"overpayment".equals(rawMode)) {
            throw new IllegalArgumentException("Paymos refund response has invalid mode.");
        }
        if (!(raw.get("currency") instanceof String cur) || !PaymosCatalog.isCryptoAsset(cur)) {
            throw new IllegalArgumentException("Paymos refund response has invalid crypto currency.");
        }
        if (!(raw.get("network") instanceof String rawNet)) {
            throw new IllegalArgumentException("Paymos refund response requires network.");
        }
        if (!(raw.get("is_test") instanceof Boolean isTestBool)) {
            throw new IllegalArgumentException("Paymos refund response requires strict boolean is_test.");
        }
        if (isTestBool != expectedIsTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(withdrawalId, expectedIsTest, isTestBool);
        }
        String net = (isTestBool && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
        if (!PaymosCatalog.isWithdrawalNetwork(net)) {
            throw new IllegalArgumentException(
                    "Paymos refund response has invalid network (NEAR and SUI are deposit-only).");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(cur, net, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
            throw new IllegalArgumentException(
                    "Paymos refund response asset " + cur + " is not supported on network " + rawNet + ".");
        }
        validateOptionalCoupledChainId(raw.get("chain_id"), rawNet, isTestBool, "refund");
        if (!PaymosInvoiceReconciler.isCanonicalPositiveDecimal18(raw.get("amount"))) {
            throw new IllegalArgumentException("Paymos refund response amount must be a positive decimal string.");
        }
        if (!(raw.get("status") instanceof String status) || !PaymosCatalog.isWithdrawalStatus(status)) {
            throw new IllegalArgumentException("Paymos refund response has invalid status.");
        }
        boolean expectedFinal = PaymosCatalog.isTerminalWithdrawalStatus(status);
        if (!(raw.get("is_final") instanceof Boolean isFinalBool)) {
            throw new IllegalArgumentException("Paymos refund response requires strict boolean is_final.");
        }
        if (isFinalBool != expectedFinal) {
            throw new IllegalArgumentException("Paymos refund is_final contradicts status \"" + status + "\".");
        }
        String firstSender = assertCleanWireString(raw.get("first_sender"), "first_sender", 256);
        Long createdAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("created_at"), "created_at");
        if (createdAt == null) {
            throw new IllegalArgumentException("Paymos refund response is missing valid created_at.");
        }
        Long completedAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("completed_at"), "completed_at");
        if (raw.get("type") != null && !"refund".equals(raw.get("type"))) {
            throw new IllegalArgumentException("Paymos refund response field \"type\" must be \"refund\".");
        }
        String projectId = PaymosInvoiceReconciler.assertValidProjectId(raw.get("project_id"));
        String extOrderId = raw.get("external_order_id") != null
                ? PaymosInvoiceReconciler.assertValidExternalOrderId(raw.get("external_order_id"), 200, false)
                : null;
        return new RefundRecord(
                withdrawalId,
                invoiceId,
                (String) rawMode,
                (String) raw.get("amount"),
                cur,
                rawNet,
                status,
                firstSender,
                createdAt,
                projectId,
                isTestBool,
                isFinalBool,
                extOrderId,
                completedAt,
                optionalSafeString(raw.get("destination_address"), 256),
                optionalSafeString(raw.get("tx_hash"), 256),
                optionalHttpsUrl(raw.get("explorer_url"))
        );
    }

    /**
     * Validates and normalizes a Paymos withdrawal response record.
     *
     * @param raw parsed JSON object map
     * @param expectedIsTest expected environment flag
     * @return normalized {@link WithdrawalRecord}
     */
    public static WithdrawalRecord normalizeWithdrawalRecord(Map<String, Object> raw, boolean expectedIsTest) {
        if (raw == null) {
            throw new IllegalArgumentException("Paymos withdrawal response must be a JSON object.");
        }
        PaymosInvoiceReconciler.assertNoCredentialLeak(raw, true, false);
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(raw);

        String withdrawalId = assertCleanWireString(raw.get("withdrawal_id"), "withdrawal_id", 128);
        String extOrderId = PaymosInvoiceReconciler.assertValidExternalOrderId(raw.get("external_order_id"), 200, false);
        if (!(raw.get("status") instanceof String status) || !PaymosCatalog.isWithdrawalStatus(status)) {
            throw new IllegalArgumentException("Paymos withdrawal response has invalid status.");
        }
        boolean expectedFinal = PaymosCatalog.isTerminalWithdrawalStatus(status);
        if (!(raw.get("is_final") instanceof Boolean isFinalBool) || isFinalBool != expectedFinal) {
            throw new IllegalArgumentException("Paymos withdrawal is_final contradicts status.");
        }
        if (!(raw.get("is_test") instanceof Boolean isTestBool)) {
            throw new IllegalArgumentException("Paymos withdrawal response requires strict boolean is_test.");
        }
        if (isTestBool != expectedIsTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(withdrawalId, expectedIsTest, isTestBool);
        }
        if (!PaymosInvoiceReconciler.isCanonicalPositiveDecimal18(raw.get("amount"))) {
            throw new IllegalArgumentException("Paymos withdrawal amount must be a positive decimal string.");
        }
        String fee = optionalNonNegDecimal(raw.get("fee"), "fee");
        if (!(raw.get("currency") instanceof String cur) || !PaymosCatalog.isCryptoAsset(cur)) {
            throw new IllegalArgumentException("Paymos withdrawal response has invalid crypto currency.");
        }
        if (!(raw.get("network") instanceof String rawNet)) {
            throw new IllegalArgumentException("Paymos withdrawal response requires network.");
        }
        String net = (isTestBool && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
        if (!PaymosCatalog.isWithdrawalNetwork(net)) {
            throw new IllegalArgumentException(
                    "Paymos withdrawal response has invalid network (NEAR and SUI are deposit-only).");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(cur, net, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
            throw new IllegalArgumentException(
                    "Paymos withdrawal asset " + cur + " is not supported on network " + rawNet + ".");
        }
        validateOptionalCoupledChainId(raw.get("chain_id"), rawNet, isTestBool, "withdrawal");
        String destination = assertCleanWireString(raw.get("destination_address"), "destination_address", 256);
        Long createdAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("created_at"), "created_at");
        if (createdAt == null) {
            throw new IllegalArgumentException("Paymos withdrawal response is missing valid created_at.");
        }
        Long completedAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("completed_at"), "completed_at");
        Long failedAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("failed_at"), "failed_at");
        Long cancelledAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("cancelled_at"), "cancelled_at");
        return new WithdrawalRecord(
                withdrawalId,
                extOrderId,
                status,
                isFinalBool,
                isTestBool,
                (String) raw.get("amount"),
                fee,
                cur,
                rawNet,
                destination,
                optionalSafeString(raw.get("tx_hash"), 256),
                optionalHttpsUrl(raw.get("explorer_url")),
                createdAt,
                completedAt,
                failedAt,
                cancelledAt
        );
    }

    /**
     * Validates and normalizes a Paymos payment channel response record, rejecting populated
     * {@code address} or {@code minimum_deposit} on provisioning channels at top-level,
     * inherited-network, network-level, AND token-level, and enforcing 11-network + asset compatibility.
     *
     * @param raw parsed JSON object map
     * @param expectedIsTest expected environment flag
     * @return normalized {@link PaymentChannelRecord}
     */
    public static PaymentChannelRecord normalizePaymentChannelRecord(
            Map<String, Object> raw,
            boolean expectedIsTest
    ) {
        if (raw == null) {
            throw new IllegalArgumentException("Paymos payment channel response must be a JSON object.");
        }
        PaymosInvoiceReconciler.assertNoCredentialLeak(raw, false, true);
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(raw);

        String id = assertCleanWireString(raw.get("id"), "id", 128);
        String projectId = PaymosInvoiceReconciler.assertValidProjectId(raw.get("project_id"));
        String externalId = PaymosInvoiceReconciler.assertValidExternalId(raw.get("external_id"), 128);
        if (!(raw.get("status") instanceof String status) || !PaymosCatalog.isChannelStatus(status)) {
            throw new IllegalArgumentException(
                    "Paymos payment channel status must be \"active\", \"blocked\", or \"provisioning\".");
        }
        if (!(raw.get("is_accepting_payments") instanceof Boolean acceptingPayments)) {
            throw new IllegalArgumentException("Payment channel requires boolean is_accepting_payments.");
        }
        if (!(raw.get("is_fully_provisioned") instanceof Boolean fullyProvisioned)) {
            throw new IllegalArgumentException("Payment channel requires boolean is_fully_provisioned.");
        }
        if (!(raw.get("is_test") instanceof Boolean isTestBool)) {
            throw new IllegalArgumentException("Payment channel requires boolean is_test.");
        }
        if (isTestBool != expectedIsTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(id, expectedIsTest, isTestBool);
        }
        if (!(raw.get("applied_fee_percent") instanceof Number feeNum)) {
            throw new IllegalArgumentException("Payment channel requires numeric applied_fee_percent.");
        }
        double appliedFee = feeNum.doubleValue();
        if (!Double.isFinite(appliedFee) || appliedFee < 0.0 || appliedFee > 100.0) {
            throw new IllegalArgumentException("Payment channel applied_fee_percent out of range.");
        }
        int customerFee = PaymosInvoiceReconciler.assertValidCustomerFeePercent(raw.get("customer_fee_percent"));
        Long createdAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("created_at"), "created_at");
        Long updatedAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("updated_at"), "updated_at");
        if (createdAt == null || updatedAt == null) {
            throw new IllegalArgumentException("Payment channel requires valid created_at and updated_at.");
        }
        if (!(raw.get("networks") instanceof List<?> rawNetworks)) {
            throw new IllegalArgumentException("Payment channel requires a networks array.");
        }

        if ("provisioning".equals(status)) {
            if (raw.get("address") != null) {
                throw new IllegalArgumentException(
                        "Provisioning payment channel must not carry a populated top-level \"address\".");
            }
            if (raw.get("minimum_deposit") != null) {
                throw new IllegalArgumentException(
                        "Provisioning payment channel must not carry a populated top-level \"minimum_deposit\".");
            }
        }

        List<PaymentChannelNetworkInfo> networks = new ArrayList<>(rawNetworks.size());
        for (Object item : rawNetworks) {
            if (!(item instanceof Map<?, ?> netMap)) {
                throw new IllegalArgumentException("Each payment channel network entry must be a JSON object.");
            }
            if (!(netMap.get("network") instanceof String rawNet)) {
                throw new IllegalArgumentException("Paymos payment channel network entry requires network.");
            }
            String netName = (isTestBool && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
            if (!PaymosCatalog.isChannelNetwork(netName)) {
                throw new IllegalArgumentException(
                        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).");
            }
            validateOptionalCoupledChainId(netMap.get("chain_id"), rawNet, isTestBool, "payment channel network");
            String netStatus;
            if (netMap.get("status") == null) {
                netStatus = status;
            } else if (netMap.get("status") instanceof String ns && PaymosCatalog.isChannelStatus(ns)) {
                netStatus = ns;
            } else {
                throw new IllegalArgumentException("Invalid payment channel networks[].status.");
            }
            boolean isProvisioningNet = "provisioning".equals(status) || "provisioning".equals(netStatus);
            if (isProvisioningNet && netMap.get("address") != null) {
                throw new IllegalArgumentException(
                        "Provisioning payment channel network must omit \"address\" (or set it to null).");
            }
            if (isProvisioningNet && netMap.get("minimum_deposit") != null) {
                throw new IllegalArgumentException(
                        "Provisioning payment channel network must omit \"minimum_deposit\" (or set it to null).");
            }
            String address = netMap.get("address") == null
                    ? null
                    : assertCleanWireString(netMap.get("address"), "networks[].address", 256);

            if (!(netMap.get("tokens") instanceof List<?> rawTokens)) {
                throw new IllegalArgumentException("Each payment channel network entry requires a tokens array.");
            }
            List<PaymentChannelTokenInfo> tokens = new ArrayList<>(rawTokens.size());
            for (Object tokObj : rawTokens) {
                if (!(tokObj instanceof Map<?, ?> tokMap)) {
                    throw new IllegalArgumentException("Each payment channel token entry must be a JSON object.");
                }
                if (!(tokMap.get("symbol") instanceof String symbol) || !PaymosCatalog.isCryptoAsset(symbol)) {
                    throw new IllegalArgumentException("Payment channel token symbol must be a canonical crypto asset.");
                }
                if (!PaymosCatalog.isAssetCompatibleWithNetwork(symbol, netName, PaymosCatalog.NetworkScope.CHANNEL)) {
                    throw new IllegalArgumentException(
                            "Payment channel token " + symbol + " is not supported on network " + rawNet + ".");
                }
                boolean isProvisioningTok = isProvisioningNet || "provisioning".equals(tokMap.get("status"));
                if (isProvisioningTok && tokMap.get("address") != null) {
                    throw new IllegalArgumentException(
                            "Provisioning payment channel token must omit \"address\" (or set it to null).");
                }
                if (isProvisioningTok && tokMap.get("minimum_deposit") != null) {
                    throw new IllegalArgumentException(
                            "Provisioning payment channel token must omit \"minimum_deposit\" (or set it to null).");
                }
                String minDep = optionalNonNegDecimal(tokMap.get("minimum_deposit"), "minimum_deposit");
                tokens.add(new PaymentChannelTokenInfo(symbol, minDep));
            }
            networks.add(new PaymentChannelNetworkInfo(rawNet, netStatus, address, tokens));
        }

        return new PaymentChannelRecord(
                id, projectId, externalId, status, acceptingPayments, fullyProvisioned,
                isTestBool, appliedFee, customerFee, networks, createdAt, updatedAt
        );
    }

    /**
     * Validates and normalizes a {@code GET /v1/payment-channel-deposits} page enforcing a required
     * non-null string {@code next_cursor} (allowing repeated identical cursors on quiet/blocked
     * feeds) and strict paired {@code blocked} ({@code deposit_id} + {@code reason}).
     *
     * @param root parsed JSON page object
     * @param expectedIsTest expected environment flag
     * @return normalized {@link DepositFeedPage}
     */
    public static DepositFeedPage normalizeDepositFeedPage(Map<String, Object> root, boolean expectedIsTest) {
        if (root == null) {
            throw new IllegalArgumentException("Payment channel deposit feed page must be a JSON object.");
        }
        List<?> rawItems = extractListItems(root, "items", "deposits", "payment_channel_deposits");
        List<PaymentChannelDepositRecord> items = new ArrayList<>(rawItems.size());
        for (Object item : rawItems) {
            items.add(normalizePaymentChannelDepositRecord(asObjectMap(item), expectedIsTest));
        }

        Object rawNext = root.get("next_cursor");
        if (!(rawNext instanceof String nextCursor)
                || nextCursor.isEmpty()
                || PaymosRedactor.containsControlChar(nextCursor)
                || PaymosRedactor.containsUnpairedSurrogate(nextCursor)
                || PaymosRedactor.containsAnchoredSecretPrefix(nextCursor)
                || !PaymosRedactor.redactSecrets(nextCursor).equals(nextCursor)) {
            throw new IllegalArgumentException(
                    "GET /v1/payment-channel-deposits response requires a clean non-null string next_cursor.");
        }

        DepositFeedBlockage blocked = null;
        Object rawBlocked = root.get("blocked");
        if (rawBlocked != null) {
            if (!(rawBlocked instanceof Map<?, ?> bm)) {
                throw new IllegalArgumentException("Deposit feed blocked field must be a JSON object or null.");
            }
            String depId = assertCleanWireString(bm.get("deposit_id"), "blocked.deposit_id", 128);
            String reason = assertCleanWireString(bm.get("reason"), "blocked.reason", 128);
            blocked = new DepositFeedBlockage(depId, reason);
        }
        return new DepositFeedPage(items, nextCursor, blocked);
    }

    /**
     * Validates and normalizes a Paymos payment channel deposit response record (enforcing 11-network
     * scope rejecting {@code NEAR}/{@code SUI}, asset-network compatibility, coupled {@code chain_id},
     * required boolean {@code is_test}, and strict {@code is_final == (status == "confirmed")}).
     *
     * @param raw parsed JSON object map
     * @param expectedIsTest expected environment flag
     * @return normalized {@link PaymentChannelDepositRecord}
     */
    public static PaymentChannelDepositRecord normalizePaymentChannelDepositRecord(
            Map<String, Object> raw,
            boolean expectedIsTest
    ) {
        if (raw == null) {
            throw new IllegalArgumentException("Paymos payment channel deposit response must be a JSON object.");
        }
        PaymosInvoiceReconciler.assertNoCredentialLeak(raw, false, true);
        PaymosInvoiceReconciler.assertNoNumericFinancialFields(raw);

        Object rawId = raw.get("id") != null ? raw.get("id") : raw.get("deposit_id");
        String id = assertCleanWireString(rawId, "id", 128);
        if (!(raw.get("status") instanceof String status) || !PaymosCatalog.isDepositStatus(status)) {
            throw new IllegalArgumentException("Paymos payment channel deposit has invalid status.");
        }
        if (!(raw.get("is_test") instanceof Boolean isTestBool)) {
            throw new IllegalArgumentException("Paymos payment channel deposit requires strict boolean is_test.");
        }
        if (isTestBool != expectedIsTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(id, expectedIsTest, isTestBool);
        }
        if (!(raw.get("currency") instanceof String cur) || !PaymosCatalog.isCryptoAsset(cur)) {
            throw new IllegalArgumentException("Paymos payment channel deposit has invalid crypto currency.");
        }
        if (!(raw.get("network") instanceof String rawNet)) {
            throw new IllegalArgumentException("Paymos payment channel deposit requires network.");
        }
        String net = (isTestBool && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
        if (!PaymosCatalog.isChannelNetwork(net)) {
            throw new IllegalArgumentException(
                    "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).");
        }
        if (!PaymosCatalog.isAssetCompatibleWithNetwork(cur, net, PaymosCatalog.NetworkScope.CHANNEL)) {
            throw new IllegalArgumentException(
                    "Paymos payment channel deposit asset " + cur + " is not supported on network " + rawNet + ".");
        }
        Object rawGross = raw.get("gross") != null ? raw.get("gross") : raw.get("amount");
        if (!PaymosInvoiceReconciler.isCanonicalPositiveDecimal18(rawGross)) {
            throw new IllegalArgumentException(
                    "Paymos payment channel deposit gross/amount must be a positive canonical decimal string.");
        }
        Long chainId = validateOptionalCoupledChainId(raw.get("chain_id"), rawNet, isTestBool, "payment channel deposit");
        boolean expectedFinal = "confirmed".equals(status);
        if (raw.get("is_final") != null) {
            if (!(raw.get("is_final") instanceof Boolean b) || b != expectedFinal) {
                throw new IllegalArgumentException(
                        "Paymos payment channel deposit is_final contradicts status \"" + status + "\".");
            }
        }
        String projectId = raw.get("project_id") != null
                ? PaymosInvoiceReconciler.assertValidProjectId(raw.get("project_id"))
                : null;
        String blockedReason = raw.get("blocked_reason") instanceof String br
                ? PaymosRedactor.redactAndTruncate(br, 256)
                : null;
        return new PaymentChannelDepositRecord(
                id,
                status,
                isTestBool,
                expectedFinal,
                cur,
                rawNet,
                (String) rawGross,
                optionalNonNegDecimal(raw.get("fee"), "fee"),
                optionalNonNegDecimal(raw.get("net"), "net"),
                chainId,
                optionalSafeString(raw.get("payment_channel_id"), 128),
                projectId,
                optionalWidgetSafeString(raw.get("payment_channel_external_id"), 128),
                optionalSafeString(raw.get("tx_hash"), 256),
                blockedReason,
                PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("created_at"), "created_at"),
                PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("updated_at"), "updated_at"),
                PaymosInvoiceReconciler.strictOptionalUnixSeconds(raw.get("confirmed_at"), "confirmed_at")
        );
    }

    // -------------------------------------------------------------------------
    // Internal transport, query helpers & bounded Slowloris streaming
    // -------------------------------------------------------------------------

    private boolean isSandboxClient() {
        return keyMeta != null && keyMeta.isSandbox();
    }

    private void requireKeyRole(PaymosRedactor.KeyRole required, String route) {
        if (keyMeta == null) {
            throw new IllegalStateException("Merchant API credentials are required for " + route + ".");
        }
        if (keyMeta.role() != required) {
            if (required == PaymosRedactor.KeyRole.PAYOUT) {
                throw new IllegalArgumentException(
                        "Route " + route + " requires a Payout API key (rk_live_* or rk_test_*).");
            }
            throw new IllegalArgumentException(
                    "Route " + route + " requires a Payment API key (pk_live_* or pk_test_*).");
        }
    }

    private void requireSandboxKey(PaymosRedactor.KeyRole required, String route) {
        requireKeyRole(required, route);
        if (!keyMeta.isSandbox()) {
            throw new IllegalArgumentException(
                    "Sandbox simulator route " + route + " requires Sandbox credentials (*_test_*).");
        }
    }

    private void assertExpectedEnvironment(String resourceId, boolean actualIsTest) {
        if (keyMeta != null && keyMeta.isSandbox() != actualIsTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(
                    resourceId, keyMeta.isSandbox(), actualIsTest);
        }
    }

    private byte[] executeRequest(
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            boolean signed
    ) {
        String validPath = PaymosCheckoutUrl.validateApiPath(path);
        String query = signed ? "" : PaymosSigner.buildQuery(queryParams);
        PaymosSigner.SignedRequest signedReq = null;
        String activeSecret = null;

        if (signed) {
            if (apiKey == null || apiSecretSupplier == null) {
                throw new IllegalStateException("Merchant API credentials are required for signed route " + validPath + ".");
            }
            activeSecret = apiSecretSupplier.getSecret();
            long nowSec = clockSeconds.getAsLong();
            signedReq = PaymosSigner.signRequest(apiKey, activeSecret, method, validPath, queryParams, body, nowSec);
            query = PaymosSigner.buildQuery(queryParams);
        }

        URI targetUri = URI.create(baseUrl + validPath + query);
        PaymosSsrfGuard.PinnedHostResolution pinned =
                PaymosSsrfGuard.validateOutboundUrl(targetUri, allowLoopbackHttp, dnsResolver);

        String scheme = targetUri.getScheme();
        boolean isHttps = "https".equalsIgnoreCase(scheme);
        String rawUriHost = targetUri.getHost();
        String cleanOriginalHost = (rawUriHost.startsWith("[") && rawUriHost.endsWith("]"))
                ? rawUriHost.substring(1, rawUriHost.length() - 1)
                : rawUriHost;
        int defaultPort = isHttps ? 443 : 80;
        int effectivePort = targetUri.getPort() > 0 ? targetUri.getPort() : defaultPort;
        String hostHeader = formatHostHeader(cleanOriginalHost, effectivePort, defaultPort);

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", hostHeader);
        headers.put("Connection", "close");
        headers.put("Accept", "application/json");
        headers.put("Accept-Encoding", "identity");
        headers.put("User-Agent", PaymosCatalog.USER_AGENT);
        if (signedReq != null) {
            headers.putAll(signedReq.headers());
        }
        boolean hasBody = body != null && body.length > 0;
        if (hasBody) {
            headers.put("Content-Type", "application/json; charset=utf-8");
            headers.put("Content-Length", Integer.toString(body.length));
        } else if ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method)) {
            headers.put("Content-Length", "0");
        }

        byte[] requestHead = buildHttp11RequestHead(method, validPath + query, headers);
        long deadlineNanos = System.nanoTime() + timeout.toNanos();
        AtomicBoolean timedOut = new AtomicBoolean(false);
        AtomicReference<Socket> activeSocket = new AtomicReference<>();
        long initialMs = Math.max(1L, timeout.toMillis());
        ScheduledFuture<?> killer = DEADLINE_WATCHDOG.schedule(() -> {
            timedOut.set(true);
            closeQuietly(activeSocket.get());
        }, initialMs, TimeUnit.MILLISECONDS);

        Socket rawSocket = null;
        try {
            InetAddress pinnedAddr = parsePinnedInetAddress(cleanOriginalHost, pinned);
            rawSocket = new Socket(Proxy.NO_PROXY);
            activeSocket.set(rawSocket);
            int connectMs = remainingMillisOrTimeout(deadlineNanos, timedOut);
            rawSocket.connect(new InetSocketAddress(pinnedAddr, effectivePort), connectMs);
            rawSocket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));

            Socket ioSocket = rawSocket;
            if (isHttps) {
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket sslSocket = (SSLSocket) factory.createSocket(rawSocket, cleanOriginalHost, effectivePort, true);
                activeSocket.set(sslSocket);
                SSLParameters sslParams = sslSocket.getSSLParameters();
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                if (PaymosSsrfGuard.classifyIpLiteral(cleanOriginalHost) == 0) {
                    sslParams.setServerNames(List.of(new SNIHostName(cleanOriginalHost)));
                }
                sslSocket.setSSLParameters(sslParams);
                sslSocket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
                sslSocket.startHandshake();
                ioSocket = sslSocket;
            }

            OutputStream out = ioSocket.getOutputStream();
            out.write(requestHead);
            if (hasBody) {
                out.write(body);
            }
            out.flush();

            BufferedInputStream in = new BufferedInputStream(ioSocket.getInputStream(), STREAM_BUFFER_SIZE);
            ParsedHttpResponse parsedResp = readHttp11Response(in, ioSocket, method, deadlineNanos, timedOut);

            int status = parsedResp.statusCode();
            if (status >= 300 && status < 400) {
                throw new PaymosApiException(502, "upstream_redirect_forbidden",
                        "Paymos API client forbids HTTP redirects (received HTTP " + status + ").", null);
            }
            if (status < 200 || status >= 300) {
                throw mapUpstreamError(status, parsedResp.body(), activeSecret);
            }
            return parsedResp.body();
        } catch (PaymosApiException ex) {
            throw ex;
        } catch (SocketTimeoutException ex) {
            throw new PaymosApiException(504, "request_timeout",
                    "Paymos API request exceeded wall-clock deadline.", null, ex);
        } catch (IOException ex) {
            if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                throw new PaymosApiException(504, "request_timeout",
                        "Paymos API request exceeded wall-clock deadline.", null, ex);
            }
            String safeDetail = PaymosRedactor.redactAndTruncate(
                    "Paymos API transport failure.", 240, apiKey, activeSecret);
            throw new PaymosApiException(504, "transport_error", safeDetail, null, ex);
        } finally {
            killer.cancel(false);
            closeQuietly(activeSocket.get());
            closeQuietly(rawSocket);
        }
    }

    private record ParsedHttpResponse(int statusCode, byte[] body) {
    }

    private static InetAddress parsePinnedInetAddress(
            String originalHost,
            PaymosSsrfGuard.PinnedHostResolution pinned
    ) throws IOException {
        if (pinned.family() == 4) {
            BigInteger v4 = PaymosSsrfGuard.parseIpv4ToBigInt(pinned.address());
            if (v4 == null) {
                throw new PaymosSsrfGuard.SsrfBlockedException("Pinned IPv4 address could not be encoded.");
            }
            long bits = v4.longValue();
            byte[] addr = new byte[]{
                    (byte) ((bits >>> 24) & 0xFFL),
                    (byte) ((bits >>> 16) & 0xFFL),
                    (byte) ((bits >>> 8) & 0xFFL),
                    (byte) (bits & 0xFFL)
            };
            return InetAddress.getByAddress(originalHost, addr);
        }
        if (pinned.family() == 6) {
            BigInteger v6 = PaymosSsrfGuard.parseIpv6ToBigInt(pinned.address());
            if (v6 == null) {
                throw new PaymosSsrfGuard.SsrfBlockedException("Pinned IPv6 address could not be encoded.");
            }
            byte[] addr = new byte[16];
            byte[] mag = v6.toByteArray();
            int srcStart = mag.length > 16 ? mag.length - 16 : 0;
            int copyLen = Math.min(mag.length, 16);
            System.arraycopy(mag, srcStart, addr, 16 - copyLen, copyLen);
            return InetAddress.getByAddress(originalHost, addr);
        }
        throw new PaymosSsrfGuard.SsrfBlockedException("Unsupported pinned IP address family.");
    }

    private static String formatHostHeader(String cleanHost, int port, int defaultPort) {
        String base = (cleanHost.indexOf(':') >= 0) ? ("[" + cleanHost + "]") : cleanHost;
        return port == defaultPort ? base : (base + ":" + port);
    }

    private static byte[] buildHttp11RequestHead(
            String method,
            String requestTarget,
            Map<String, String> headers
    ) {
        StringBuilder sb = new StringBuilder(256);
        sb.append(method).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String name = entry.getKey();
            String val = entry.getValue();
            if (name.indexOf('\r') >= 0 || name.indexOf('\n') >= 0
                    || val.indexOf('\r') >= 0 || val.indexOf('\n') >= 0) {
                throw new IllegalArgumentException("HTTP header contains disallowed CR/LF control characters.");
            }
            sb.append(name).append(": ").append(val).append("\r\n");
        }
        sb.append("\r\n");
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static int remainingMillisOrTimeout(long deadlineNanos, AtomicBoolean timedOut) {
        if (timedOut.get()) {
            throw new PaymosApiException(504, "request_timeout",
                    "Paymos API request exceeded wall-clock deadline.", null);
        }
        long remNanos = deadlineNanos - System.nanoTime();
        if (remNanos <= 0L) {
            timedOut.set(true);
            throw new PaymosApiException(504, "request_timeout",
                    "Paymos API request exceeded wall-clock deadline.", null);
        }
        long ms = TimeUnit.NANOSECONDS.toMillis(remNanos);
        return (int) Math.max(1L, Math.min(Integer.MAX_VALUE, ms));
    }

    private static ParsedHttpResponse readHttp11Response(
            BufferedInputStream in,
            Socket socket,
            String method,
            long deadlineNanos,
            AtomicBoolean timedOut
    ) throws IOException {
        for (int interim = 0; interim < 3; interim++) {
            socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
            String statusLine = readHeaderLine(in, MAX_HEADER_BYTES, deadlineNanos, timedOut);
            if (statusLine == null) {
                throw new EOFException("Upstream closed connection before sending HTTP status line.");
            }
            int status = parseHttpStatusCode(statusLine);
            int headerBytesUsed = statusLine.length() + 2;
            boolean chunked = false;
            Long contentLength = null;

            while (true) {
                socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
                String line = readHeaderLine(in, MAX_HEADER_BYTES - headerBytesUsed, deadlineNanos, timedOut);
                if (line == null) {
                    throw new EOFException("Upstream closed connection before completing HTTP headers.");
                }
                headerBytesUsed += line.length() + 2;
                if (headerBytesUsed > MAX_HEADER_BYTES) {
                    throw new PaymosApiException(502, "invalid_response",
                            "Paymos API response headers exceeded 64 KiB cap.", null);
                }
                if (line.isEmpty()) {
                    break;
                }
                int colon = line.indexOf(':');
                if (colon <= 0) {
                    throw new PaymosApiException(502, "invalid_response",
                            "Paymos API returned a malformed HTTP response header.", null);
                }
                String hName = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String hVal = line.substring(colon + 1).trim();
                if ("transfer-encoding".equals(hName)) {
                    String lower = hVal.toLowerCase(Locale.ROOT);
                    if (lower.contains("chunked")) {
                        chunked = true;
                    } else if (!lower.equals("identity")) {
                        throw new PaymosApiException(502, "invalid_response",
                                "Paymos API returned unsupported Transfer-Encoding.", null);
                    }
                } else if ("content-length".equals(hName)) {
                    long parsedCl;
                    try {
                        parsedCl = Long.parseLong(hVal);
                    } catch (NumberFormatException ex) {
                        throw new PaymosApiException(502, "invalid_response",
                                "Paymos API returned an invalid Content-Length header.", null);
                    }
                    if (parsedCl < 0L) {
                        throw new PaymosApiException(502, "invalid_response",
                                "Paymos API returned a negative Content-Length header.", null);
                    }
                    if (contentLength != null && contentLength.longValue() != parsedCl) {
                        throw new PaymosApiException(502, "invalid_response",
                                "Paymos API returned conflicting Content-Length headers.", null);
                    }
                    contentLength = parsedCl;
                }
            }

            if (status >= 100 && status < 200 && status != 101) {
                continue;
            }
            if (status >= 300 && status < 400) {
                return new ParsedHttpResponse(status, new byte[0]);
            }
            if (status == 204 || status == 304 || "HEAD".equalsIgnoreCase(method)) {
                return new ParsedHttpResponse(status, new byte[0]);
            }
            if (chunked) {
                return new ParsedHttpResponse(status, readChunkedBody(in, socket, deadlineNanos, timedOut));
            }
            if (contentLength != null) {
                if (contentLength > PaymosCatalog.MAX_PAYLOAD_BYTES) {
                    throw new PaymosApiException(502, "response_too_large",
                            "Paymos API response exceeded maximum allowed size (1 MiB).", null);
                }
                return new ParsedHttpResponse(
                        status, readExactBody(in, socket, contentLength.intValue(), deadlineNanos, timedOut));
            }
            return new ParsedHttpResponse(status, readUntilEofBody(in, socket, deadlineNanos, timedOut));
        }
        throw new PaymosApiException(502, "invalid_response",
                "Paymos API sent too many 1xx interim responses.", null);
    }

    private static int parseHttpStatusCode(String statusLine) {
        if (!statusLine.startsWith("HTTP/1.") || statusLine.length() < 12 || statusLine.charAt(8) != ' ') {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API returned an invalid HTTP/1.x status line.", null);
        }
        int sp2 = statusLine.indexOf(' ', 9);
        String codeStr = sp2 < 0 ? statusLine.substring(9) : statusLine.substring(9, sp2);
        if (codeStr.length() != 3) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API returned an invalid HTTP status code.", null);
        }
        int code;
        try {
            code = Integer.parseInt(codeStr);
        } catch (NumberFormatException ex) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API returned a non-numeric HTTP status code.", null);
        }
        if (code < 100 || code > 599) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API returned an out-of-range HTTP status code.", null);
        }
        return code;
    }

    private static String readHeaderLine(
            InputStream in,
            int maxBytes,
            long deadlineNanos,
            AtomicBoolean timedOut
    ) throws IOException {
        if (maxBytes <= 0) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API response headers exceeded 64 KiB cap.", null);
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        int b;
        boolean sawAny = false;
        while ((b = in.read()) != -1) {
            sawAny = true;
            if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                throw new PaymosApiException(504, "request_timeout",
                        "Paymos API response header read exceeded wall-clock deadline.", null);
            }
            if (b == '\n') {
                byte[] bytes = buf.toByteArray();
                int len = bytes.length;
                if (len > 0 && bytes[len - 1] == '\r') {
                    len--;
                }
                return new String(bytes, 0, len, StandardCharsets.ISO_8859_1);
            }
            buf.write(b);
            if (buf.size() > maxBytes) {
                throw new PaymosApiException(502, "invalid_response",
                        "Paymos API response headers exceeded 64 KiB cap.", null);
            }
        }
        if (!sawAny) {
            return null;
        }
        throw new EOFException("Unexpected EOF while reading HTTP header line.");
    }

    private static byte[] readExactBody(
            InputStream in,
            Socket socket,
            int length,
            long deadlineNanos,
            AtomicBoolean timedOut
    ) throws IOException {
        byte[] out = new byte[length];
        int offset = 0;
        while (offset < length) {
            socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
            int read = in.read(out, offset, length - offset);
            if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                throw new PaymosApiException(504, "request_timeout",
                        "Paymos API response body read exceeded wall-clock deadline.", null);
            }
            if (read < 0) {
                throw new EOFException("Paymos API response body truncated before Content-Length.");
            }
            offset += read;
        }
        return out;
    }

    private static byte[] readChunkedBody(
            InputStream in,
            Socket socket,
            long deadlineNanos,
            AtomicBoolean timedOut
    ) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
        int total = 0;
        while (true) {
            socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
            String sizeLine = readHeaderLine(in, 4096, deadlineNanos, timedOut);
            if (sizeLine == null) {
                throw new EOFException("Unexpected EOF reading HTTP chunk size.");
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            if (hex.isEmpty() || hex.length() > 8) {
                throw new PaymosApiException(502, "invalid_response",
                        "Paymos API returned an invalid HTTP chunk size.", null);
            }
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException ex) {
                throw new PaymosApiException(502, "invalid_response",
                        "Paymos API returned a non-hex HTTP chunk size.", null);
            }
            if (chunkSize < 0) {
                throw new PaymosApiException(502, "invalid_response",
                        "Paymos API returned a negative HTTP chunk size.", null);
            }
            if (chunkSize == 0) {
                int trailerBytes = 0;
                while (true) {
                    socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
                    String trailer = readHeaderLine(in, MAX_HEADER_BYTES - trailerBytes, deadlineNanos, timedOut);
                    if (trailer == null || trailer.isEmpty()) {
                        break;
                    }
                    trailerBytes += trailer.length() + 2;
                    if (trailerBytes > MAX_HEADER_BYTES) {
                        throw new PaymosApiException(502, "invalid_response",
                                "Paymos API chunked trailers exceeded 64 KiB cap.", null);
                    }
                }
                return out.toByteArray();
            }
            if ((long) total + (long) chunkSize > PaymosCatalog.MAX_PAYLOAD_BYTES) {
                throw new PaymosApiException(502, "response_too_large",
                        "Paymos API response exceeded maximum allowed size (1 MiB).", null);
            }
            byte[] chunkBuf = new byte[Math.min(chunkSize, STREAM_BUFFER_SIZE)];
            int remaining = chunkSize;
            while (remaining > 0) {
                socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
                int read = in.read(chunkBuf, 0, Math.min(remaining, chunkBuf.length));
                if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                    throw new PaymosApiException(504, "request_timeout",
                            "Paymos API response body read exceeded wall-clock deadline.", null);
                }
                if (read < 0) {
                    throw new EOFException("Unexpected EOF inside HTTP chunk payload.");
                }
                out.write(chunkBuf, 0, read);
                remaining -= read;
                total += read;
            }
            socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
            String crlf = readHeaderLine(in, 8, deadlineNanos, timedOut);
            if (crlf == null || !crlf.isEmpty()) {
                throw new PaymosApiException(502, "invalid_response",
                        "Paymos API chunk payload was not terminated by CRLF.", null);
            }
        }
    }

    private static byte[] readUntilEofBody(
            InputStream in,
            Socket socket,
            long deadlineNanos,
            AtomicBoolean timedOut
    ) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
        byte[] buf = new byte[STREAM_BUFFER_SIZE];
        int total = 0;
        while (true) {
            socket.setSoTimeout(remainingMillisOrTimeout(deadlineNanos, timedOut));
            int read = in.read(buf);
            if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                throw new PaymosApiException(504, "request_timeout",
                        "Paymos API response body read exceeded wall-clock deadline.", null);
            }
            if (read == -1) {
                return out.toByteArray();
            }
            total += read;
            if (total > PaymosCatalog.MAX_PAYLOAD_BYTES) {
                throw new PaymosApiException(502, "response_too_large",
                        "Paymos API response exceeded maximum allowed size (1 MiB).", null);
            }
            out.write(buf, 0, read);
        }
    }

    private PaymosApiException mapUpstreamError(int status, byte[] body, String activeSecret) {
        String rawText = (body == null || body.length == 0)
                ? ""
                : new String(body, StandardCharsets.UTF_8);
        PaymosProblemDetails problem = PaymosProblemDetails.parseOrFallback(status, rawText, apiKey, activeSecret);
        return new PaymosApiException(problem, null);
    }

    private static void rejectUnknownFields(Map<String, ?> map, Set<String> allowed, String operation) {
        for (String key : map.keySet()) {
            if (key == null || !allowed.contains(key)) {
                throw new IllegalArgumentException(
                        "Unsupported parameter \"" + PaymosRedactor.sanitizeForDisplay(String.valueOf(key))
                                + "\" for " + operation + ".");
            }
        }
    }

    private static void putValidatedLimit(Map<String, Object> out, Object rawLimit) {
        if (rawLimit == null) {
            return;
        }
        Long val = PaymosInvoiceReconciler.asStrictInteger(rawLimit);
        if (val == null || val < MIN_PAGE_LIMIT || val > MAX_PAGE_LIMIT) {
            throw new IllegalArgumentException(
                    "limit must be a strict integer between " + MIN_PAGE_LIMIT + " and " + MAX_PAGE_LIMIT + ".");
        }
        out.put("limit", val.intValue());
    }

    private static void putValidatedCursor(Map<String, Object> out, Object rawCursor) {
        if (rawCursor == null) {
            return;
        }
        String cursor = asRequiredString(rawCursor, "cursor");
        if (cursor.isBlank()
                || cursor.length() > 1024
                || PaymosRedactor.containsControlChar(cursor)
                || PaymosRedactor.containsUnpairedSurrogate(cursor)
                || PaymosRedactor.containsAnchoredSecretPrefix(cursor)
                || !PaymosRedactor.redactSecrets(cursor).equals(cursor)) {
            throw new IllegalArgumentException("cursor must be a clean opaque pagination string.");
        }
        out.put("cursor", cursor);
    }

    private static void putValidatedUniqueStatuses(
            Map<String, Object> out,
            Object rawStatus,
            java.util.function.Predicate<String> validator,
            String label
    ) {
        if (rawStatus == null) {
            return;
        }
        Set<String> seen = new LinkedHashSet<>();
        if (rawStatus instanceof Collection<?> col) {
            if (col.isEmpty()) {
                throw new IllegalArgumentException("status filter collection must not be empty.");
            }
            for (Object item : col) {
                if (!(item instanceof String s) || !validator.test(s)) {
                    throw new IllegalArgumentException("Invalid " + label + " filter value.");
                }
                if (!seen.add(s)) {
                    throw new IllegalArgumentException("Duplicate status filter value \"" + s + "\" is not allowed.");
                }
            }
            out.put("status", List.copyOf(seen));
        } else if (rawStatus instanceof String s) {
            if (!validator.test(s)) {
                throw new IllegalArgumentException("Invalid " + label + " filter value.");
            }
            out.put("status", s);
        } else {
            throw new IllegalArgumentException("status filter must be a string or collection of strings.");
        }
    }

    private static long validateListUnixTimestamp(Object raw, String field) {
        Long val = PaymosInvoiceReconciler.asStrictInteger(raw);
        if (val == null || val < 0L || val > PaymosCatalog.MAX_LIST_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException(
                    field + " must be a strict integer Unix timestamp between 0 and "
                            + PaymosCatalog.MAX_LIST_UNIX_TIMESTAMP + ".");
        }
        return val;
    }

    private static void putValidatedUnixRange(Map<String, Object> out, Object rawFrom, Object rawTo) {
        Long fromVal = rawFrom == null ? null : validateListUnixTimestamp(rawFrom, "created_from");
        Long toVal = rawTo == null ? null : validateListUnixTimestamp(rawTo, "created_to");
        if (fromVal != null && toVal != null && fromVal >= toVal) {
            throw new IllegalArgumentException("created_from must be strictly less than created_to.");
        }
        if (fromVal != null) {
            out.put("created_from", fromVal);
        }
        if (toVal != null) {
            out.put("created_to", toVal);
        }
    }

    private static String asRequiredString(Object raw, String field) {
        if (!(raw instanceof String s) || s.isEmpty()) {
            throw new IllegalArgumentException(field + " must be a non-empty string.");
        }
        return s;
    }

    private static Long validateOptionalCoupledChainId(
            Object rawChainId,
            String rawNet,
            boolean isTest,
            String label
    ) {
        if (rawChainId == null) {
            return null;
        }
        Long parsed = PaymosInvoiceReconciler.asStrictInteger(rawChainId);
        if (parsed == null || !PaymosCatalog.isValidCoupledNetworkChainId(rawNet, parsed, isTest)) {
            throw new IllegalArgumentException(
                    "Paymos " + label + " has invalid, non-integer, testnet-only, or network-mismatched chain_id.");
        }
        return parsed;
    }

    private static List<?> extractListItems(Map<String, Object> root, String... keys) {
        for (String key : keys) {
            Object val = root.get(key);
            if (val instanceof List<?> list) {
                return list;
            }
        }
        throw new PaymosApiException(502, "invalid_response",
                "Paymos list response is missing an items array.", null);
    }

    private static String extractOptionalNextCursor(Map<String, Object> root, String requestCursor) {
        Object cursor = root.get("next_cursor");
        if (cursor == null) {
            return null;
        }
        if (!(cursor instanceof String s)
                || s.isEmpty()
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)
                || !PaymosRedactor.redactSecrets(s).equals(s)) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos list response contained an invalid next_cursor.", null);
        }
        if (requestCursor != null && requestCursor.equals(s)) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos list response repeated the request cursor.", null);
        }
        return s;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObjectMap(Object item) {
        if (!(item instanceof Map<?, ?>)) {
            throw new PaymosApiException(502, "invalid_response",
                    "Expected JSON object element in Paymos list response.", null);
        }
        return (Map<String, Object>) item;
    }

    private static Map<String, Object> parseJsonObject(byte[] raw, int status) {
        try {
            return PaymosJson.parseObject(raw);
        } catch (PaymosJson.JsonException | IllegalArgumentException ex) {
            throw new PaymosApiException(502, "invalid_response",
                    "Paymos API returned malformed JSON for HTTP " + status + " response.", null);
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Ignore close failure on abort.
            }
        }
    }

    private static String assertCleanWireString(Object raw, String field, int maxLen) {
        if (!(raw instanceof String s)
                || s.isEmpty()
                || s.length() > maxLen
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)) {
            throw new IllegalArgumentException("Paymos response field \"" + field + "\" is invalid.");
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Paymos response field \"" + field + "\" is blank.");
        }
        return trimmed;
    }

    private static String optionalSafeString(Object raw, int maxLen) {
        if (!(raw instanceof String s)) {
            return null;
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()
                || trimmed.length() > maxLen
                || PaymosRedactor.containsControlChar(trimmed)
                || PaymosRedactor.containsUnpairedSurrogate(trimmed)
                || PaymosRedactor.containsAnchoredSecretPrefix(trimmed)) {
            return null;
        }
        return trimmed;
    }

    private static String optionalWidgetSafeString(Object raw, int maxLen) {
        if (!(raw instanceof String s)) {
            return null;
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()
                || trimmed.length() > maxLen
                || PaymosRedactor.containsControlChar(trimmed)
                || PaymosRedactor.containsUnpairedSurrogate(trimmed)
                || PaymosRedactor.containsNonWidgetSecretPrefix(trimmed)
                || !PaymosRedactor.isCleanAllowingWidgetToken(trimmed)) {
            return null;
        }
        return trimmed;
    }

    private static String optionalNonNegDecimal(Object raw, String field) {
        if (raw == null) {
            return null;
        }
        if (!PaymosInvoiceReconciler.isCanonicalNonNegativeDecimal18(raw)) {
            throw new IllegalArgumentException(
                    "Paymos response field \"" + field + "\" must be a canonical non-negative decimal string.");
        }
        return (String) raw;
    }

    private static String optionalHttpsUrl(Object raw) {
        if (raw == null) {
            return null;
        }
        if (!(raw instanceof String s)
                || s.isEmpty()
                || s.length() > 2_048
                || !s.startsWith("https://")
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(s)
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)
                || !PaymosRedactor.redactSecrets(s).equals(s)) {
            throw new IllegalArgumentException("Paymos response explorer_url must be a valid https:// URL.");
        }
        return s;
    }
}
