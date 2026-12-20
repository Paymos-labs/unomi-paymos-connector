package io.paymos.unomi.core;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure Paymos domain validators, environment-partitioned key helpers ({@code <live|test>:<invoice_id>}),
 * invoice state sanitizer, and monotonic 9-state reconciler.
 *
 * <p>Enforces:
 * <ul>
 *   <li>Strict lowercase 9-state {@link PaymosCatalog.InvoiceStatus} lifecycle with
 *       {@code awaiting_client}-only cancellation and exact reorg rewinds</li>
 *   <li>Immutable {@code order}, top-level {@code (amount, currency)}, {@code expires_at}, and
 *       terminal {@code payment} across BOTH non-terminal and terminal states (blocking e.g.
 *       {@code JPY -> USDT} drift)</li>
 *   <li>Per-field monotonic {@code updated_at} and {@code last_occurred_at} timestamps</li>
 *   <li>{@code invoice.paid_late} requiring {@code is_final == true}, {@code paid_late_at || occurred_at >= expires_at},
 *       write-once {@code paid_late_at}, and full {@code order}/{@code payment} validation even when
 *       an existing invoice record is present</li>
 *   <li>Exact decimal strings up to 18 decimal places for {@code payment.paid}, {@code payment.received},
 *       {@code payment.expected}, {@code payment.remaining}, {@code payment.fee}, {@code payment.net},
 *       {@code payment.exchange_rate}, and {@code products[].unit_amount}</li>
 * </ul>
 */
public final class PaymosInvoiceReconciler {

    private static final int MAX_ID_LENGTH = 128;
    private static final int MAX_CANCEL_REASON_LENGTH = 500;
    private static final int MAX_CLIENT_ID_LENGTH = 200;
    private static final int MAX_PRODUCT_TITLE_SCALARS = 200;
    private static final int MAX_PRODUCT_DESCRIPTION_SCALARS = 2_000;
    private static final int MAX_PAYMENT_TRANSFERS = 500;
    private static final int MAX_STATE_DEPTH = 32;
    private static final int MAX_SCAN_DEPTH = 8;
    private static final int MAX_SCAN_NODES = 2_048;

    private static final Pattern INVOICE_ID_PATTERN =
            Pattern.compile("\\Ainv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}\\z");
    private static final Pattern PROJECT_ID_PATTERN =
            Pattern.compile("\\Aprj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}\\z");
    private static final Pattern PARTITION_KEY_PATTERN =
            Pattern.compile("\\A(live|test):(inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123})\\z");
    private static final Pattern CANONICAL_NON_NEG_DECIMAL_18 =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");
    private static final Pattern HAS_NON_ZERO_DIGIT = Pattern.compile("[1-9]");
    private static final Pattern HMAC_SCHEME_PATTERN =
            Pattern.compile("(?i)(?:^|[^A-Za-z0-9_])hmac-sha256(?:[\\s:=+]|$)");

    private static final Set<String> FORBIDDEN_OBJECT_KEYS = Set.of(
            "__proto__", "constructor", "prototype"
    );

    private static final Set<String> FORBIDDEN_CREDENTIAL_KEYS = Set.of(
            "apikey", "api_key", "apisecret", "api_secret", "secret",
            "paymentkey", "payment_key", "paymentsecret", "payment_secret",
            "payoutkey", "payout_key", "payoutsecret", "payout_secret",
            "webhooksecret", "webhook_secret",
            "secondarywebhooksecret", "secondary_webhook_secret",
            "previoussecret", "previous_secret"
    );

    private static final Set<String> FINANCIAL_AMOUNT_FIELD_NAMES = Set.of(
            "amount", "unit_amount", "expected", "paid", "remaining", "received",
            "exchange_rate", "minimum_deposit", "gross", "net", "fee", "network_fee",
            "processing_fee", "balance", "available", "pending", "locked", "total",
            "price", "subtotal", "paid_amount", "overpayment", "underpayment", "refund_amount"
    );

    private static final Map<String, PaymosCatalog.InvoiceStatus> WEBHOOK_EVENT_TO_STATUS = Map.of(
            "invoice.awaiting_payment", PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT,
            "invoice.confirming", PaymosCatalog.InvoiceStatus.CONFIRMING,
            "invoice.underpaid_waiting", PaymosCatalog.InvoiceStatus.UNDERPAID_WAITING,
            "invoice.paid", PaymosCatalog.InvoiceStatus.PAID,
            "invoice.paid_over", PaymosCatalog.InvoiceStatus.PAID_OVER,
            "invoice.underpaid", PaymosCatalog.InvoiceStatus.UNDERPAID,
            "invoice.expired", PaymosCatalog.InvoiceStatus.EXPIRED,
            "invoice.cancelled", PaymosCatalog.InvoiceStatus.CANCELLED
    );

    private PaymosInvoiceReconciler() {
    }

    /**
     * Parsed {@code <live|test>:<invoice_id>} partition key.
     *
     * @param isTest {@code true} for sandbox ({@code test:}), {@code false} for live ({@code live:})
     * @param environment {@code "live"} or {@code "test"}
     * @param invoiceId canonical {@code inv_*} identifier
     */
    public record ParsedPartitionKey(boolean isTest, String environment, String invoiceId) {
    }

    /**
     * Canonical invoice line item.
     *
     * @param title trimmed product title ({@code 1..200} Unicode scalar values)
     * @param description optional trimmed description ({@code <= 2000} Unicode scalar values), or {@code null}
     * @param quantity positive int32 quantity
     * @param unitAmount canonical non-negative decimal string up to 18 decimal places
     */
    public record ProductItem(String title, String description, int quantity, String unitAmount) {
        /**
         * Validates non-null required fields.
         *
         * @param title trimmed product title
         * @param description optional trimmed description
         * @param quantity positive int32 quantity
         * @param unitAmount canonical non-negative unit amount string
         */
        public ProductItem {
            Objects.requireNonNull(title, "title");
            Objects.requireNonNull(unitAmount, "unitAmount");
        }
    }

    /**
     * Immutable order-side details of an invoice.
     *
     * @param externalId optional merchant external order ID
     * @param amount optional order amount decimal string
     * @param currency optional uppercase Paymos currency code
     * @param network optional pre-selected deposit network
     * @param clientId optional merchant customer/client identifier
     * @param priceId optional widget price identifier
     * @param products optional immutable list of product items
     */
    public record OrderInfo(
            String externalId,
            String amount,
            String currency,
            String network,
            String clientId,
            String priceId,
            List<ProductItem> products
    ) {
        /**
         * Copies products defensively.
         *
         * @param externalId optional merchant external order ID
         * @param amount optional order amount decimal string
         * @param currency optional uppercase Paymos currency code
         * @param network optional pre-selected deposit network
         * @param clientId optional merchant client identifier
         * @param priceId optional widget price identifier
         * @param products optional list of product items
         */
        public OrderInfo {
            products = products == null ? null : List.copyOf(products);
        }
    }

    /**
     * On-chain transfer record inside {@link PaymentInfo}.
     *
     * @param txHash transaction hash
     * @param amount canonical non-negative decimal string up to 18 decimal places
     * @param status transfer status
     * @param createdAt optional Unix timestamp seconds
     * @param confirmedAt optional Unix timestamp seconds
     * @param requiredConfirmations optional non-negative required confirmations
     * @param estimatedConfirmationAt optional Unix timestamp seconds
     * @param explorerUrl optional HTTPS explorer URL
     */
    public record TransferInfo(
            String txHash,
            String amount,
            String status,
            Long createdAt,
            Long confirmedAt,
            Integer requiredConfirmations,
            Long estimatedConfirmationAt,
            String explorerUrl
    ) {
        /**
         * Validates non-null required fields.
         *
         * @param txHash transaction hash
         * @param amount canonical non-negative decimal string
         * @param status transfer status
         * @param createdAt optional Unix timestamp seconds
         * @param confirmedAt optional Unix timestamp seconds
         * @param requiredConfirmations optional non-negative required confirmations
         * @param estimatedConfirmationAt optional Unix timestamp seconds
         * @param explorerUrl optional HTTPS explorer URL
         */
        public TransferInfo {
            Objects.requireNonNull(txHash, "txHash");
            Objects.requireNonNull(amount, "amount");
            Objects.requireNonNull(status, "status");
        }
    }

    /**
     * Immutable payment-side details of an invoice.
     *
     * @param network canonical Paymos deposit network (or {@code TON_TESTNET} in sandbox)
     * @param currency canonical crypto asset ({@code USDT}/{@code USDC}/{@code USD1}/{@code DAI}/{@code XAUT})
     * @param chainId optional signed integer chain ID
     * @param address optional payment deposit address
     * @param contractAddress optional token contract address
     * @param expected optional expected crypto amount (positive decimal, up to 18dp)
     * @param paid optional paid crypto amount (non-negative decimal, up to 18dp)
     * @param remaining optional remaining crypto amount (non-negative decimal, up to 18dp)
     * @param fee optional fee crypto amount (non-negative decimal, up to 18dp)
     * @param net optional net crypto amount (non-negative decimal, up to 18dp)
     * @param exchangeRate optional exchange rate (positive decimal, up to 18dp)
     * @param received optional received crypto amount (non-negative decimal, up to 18dp)
     * @param txHash optional settlement transaction hash
     * @param transfers optional immutable list of on-chain transfers
     */
    public record PaymentInfo(
            String network,
            String currency,
            Long chainId,
            String address,
            String contractAddress,
            String expected,
            String paid,
            String remaining,
            String fee,
            String net,
            String exchangeRate,
            String received,
            String txHash,
            List<TransferInfo> transfers
    ) {
        /**
         * Copies transfers defensively.
         *
         * @param network canonical Paymos deposit network
         * @param currency canonical crypto asset
         * @param chainId optional signed integer chain ID
         * @param address optional payment deposit address
         * @param contractAddress optional token contract address
         * @param expected optional expected crypto amount
         * @param paid optional paid crypto amount
         * @param remaining optional remaining crypto amount
         * @param fee optional fee crypto amount
         * @param net optional net crypto amount
         * @param exchangeRate optional exchange rate
         * @param received optional received crypto amount
         * @param txHash optional settlement transaction hash
         * @param transfers optional list of on-chain transfers
         */
        public PaymentInfo {
            transfers = transfers == null ? null : List.copyOf(transfers);
        }
    }

    /**
     * Sanitized, immutable Paymos invoice snapshot.
     *
     * @param invoiceId canonical {@code inv_*} identifier
     * @param status canonical 9-state {@link PaymosCatalog.InvoiceStatus}
     * @param isFinal {@code true} iff {@code status.isTerminal()}
     * @param isTest {@code true} for sandbox, {@code false} for live
     * @param hostedCheckoutUrl optional verified {@code https://checkout.paymos.io/invoice/{id}} or
     *                          {@code https://pay.paymos.io/i/{id}} URL
     * @param paymentUrl optional verified {@code https://checkout.paymos.io/invoice/{id}} or
     *                   {@code https://pay.paymos.io/i/{id}} URL
     * @param paidLateAt optional write-once late-payment Unix timestamp seconds
     * @param projectId optional canonical {@code prj_*} identifier
     * @param externalOrderId optional merchant external order identifier
     * @param amount optional atomic top-level amount decimal string
     * @param currency optional atomic top-level currency code
     * @param order optional order metadata
     * @param payment optional payment metadata
     * @param createdAt optional Unix timestamp seconds
     * @param updatedAt optional monotonic Unix timestamp seconds
     * @param expiresAt optional write-once Unix timestamp seconds
     * @param completedAt optional Unix timestamp seconds
     * @param lastOccurredAt optional monotonic webhook {@code occurred_at} seconds
     * @param lastEventId optional last processed webhook {@code event_id}
     */
    public record InvoiceState(
            String invoiceId,
            PaymosCatalog.InvoiceStatus status,
            boolean isFinal,
            boolean isTest,
            String hostedCheckoutUrl,
            String paymentUrl,
            Long paidLateAt,
            String projectId,
            String externalOrderId,
            String amount,
            String currency,
            OrderInfo order,
            PaymentInfo payment,
            Long createdAt,
            Long updatedAt,
            Long expiresAt,
            Long completedAt,
            Long lastOccurredAt,
            String lastEventId
    ) {
        /**
         * Validates required fields.
         *
         * @param invoiceId canonical {@code inv_*} identifier
         * @param status canonical 9-state {@link PaymosCatalog.InvoiceStatus}
         * @param isFinal {@code true} iff {@code status.isTerminal()}
         * @param isTest {@code true} for sandbox, {@code false} for live
         * @param hostedCheckoutUrl optional verified checkout URL
         * @param paymentUrl optional verified payment URL
         * @param paidLateAt optional late-payment Unix timestamp seconds
         * @param projectId optional canonical {@code prj_*} identifier
         * @param externalOrderId optional merchant external order identifier
         * @param amount optional top-level amount decimal string
         * @param currency optional top-level currency code
         * @param order optional order metadata
         * @param payment optional payment metadata
         * @param createdAt optional Unix timestamp seconds
         * @param updatedAt optional monotonic Unix timestamp seconds
         * @param expiresAt optional Unix timestamp seconds
         * @param completedAt optional Unix timestamp seconds
         * @param lastOccurredAt optional monotonic webhook {@code occurred_at} seconds
         * @param lastEventId optional last processed webhook {@code event_id}
         */
        public InvoiceState {
            Objects.requireNonNull(invoiceId, "invoiceId");
            Objects.requireNonNull(status, "status");
        }

        /**
         * Returns the canonical environment label ({@code "sandbox"} or {@code "live"}) used for
         * environment partitioning.
         *
         * @return {@code "sandbox"} when {@code isTest}, otherwise {@code "live"}
         */
        public String environmentName() {
            return isTest ? "sandbox" : "live";
        }
    }

    /**
     * Result returned by {@link #reconcileState} and {@link #reconcileEvent}.
     *
     * @param applied {@code true} if state was created or mutated
     * @param created {@code true} if no prior state existed
     * @param reorgRewound {@code true} if a valid reorg rewind occurred
     * @param partitionKey canonical {@code <live|test>:<invoice_id>} key
     * @param reason outcome code ({@code created}, {@code updated}, {@code reorg_rewound},
     *               {@code paid_late_recorded}, {@code duplicate_event},
     *               {@code monotonic_status_preserved}, {@code stale_event_ignored}, {@code unchanged})
     * @param invoice resulting sanitized {@link InvoiceState}
     */
    public record ReconcileResult(
            boolean applied,
            boolean created,
            boolean reorgRewound,
            String partitionKey,
            String reason,
            InvoiceState invoice
    ) {
    }

    // -------------------------------------------------------------------------
    // Domain validators & partition keys
    // -------------------------------------------------------------------------

    /**
     * Validates a canonical non-negative decimal string up to 20 integer digits and 18 decimals.
     *
     * @param value candidate string
     * @return {@code true} if valid
     */
    public static boolean isCanonicalNonNegativeDecimal18(Object value) {
        return value instanceof String s
                && !s.isEmpty()
                && s.length() <= 39
                && CANONICAL_NON_NEG_DECIMAL_18.matcher(s).matches();
    }

    /**
     * Validates a strictly positive decimal string up to 20 integer digits and 18 decimals.
     *
     * @param value candidate string
     * @return {@code true} if valid and strictly positive
     */
    public static boolean isCanonicalPositiveDecimal18(Object value) {
        return isCanonicalNonNegativeDecimal18(value)
                && HAS_NON_ZERO_DIGIT.matcher((String) value).find();
    }

    /**
     * Validates a canonical Paymos {@code inv_*} invoice identifier.
     *
     * @param rawId candidate invoice ID
     * @return validated invoice ID
     */
    public static String assertValidInvoiceId(Object rawId) {
        if (!(rawId instanceof String s)
                || s.isEmpty()
                || s.length() > MAX_ID_LENGTH
                || s.contains("..")
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)
                || !INVOICE_ID_PATTERN.matcher(s).matches()) {
            throw new IllegalArgumentException(
                    "Invalid Paymos invoice_id (must match canonical \"inv_*\" format).");
        }
        return s;
    }

    /**
     * Validates a canonical Paymos {@code prj_*} project identifier.
     *
     * @param rawId candidate project ID
     * @return validated project ID
     */
    public static String assertValidProjectId(Object rawId) {
        if (!(rawId instanceof String s)
                || s.isEmpty()
                || s.length() > MAX_ID_LENGTH
                || s.contains("..")
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)
                || !PROJECT_ID_PATTERN.matcher(s).matches()) {
            throw new IllegalArgumentException(
                    "Invalid Paymos project_id (must match canonical \"prj_*\" format).");
        }
        return s;
    }

    /**
     * Formats the canonical environment-isolated partition key {@code <live|test>:<invoice_id>}.
     *
     * @param isTest {@code true} for sandbox, {@code false} for live
     * @param invoiceId canonical {@code inv_*} ID
     * @return formatted partition key
     */
    public static String formatPartitionKey(boolean isTest, String invoiceId) {
        return (isTest ? "test:" : "live:") + assertValidInvoiceId(invoiceId);
    }

    /**
     * Parses a strict {@code <live|test>:<invoice_id>} partition key.
     *
     * @param rawKey candidate key
     * @return parsed key or {@code null} if invalid
     */
    public static ParsedPartitionKey parsePartitionKey(String rawKey) {
        if (rawKey == null) {
            return null;
        }
        var m = PARTITION_KEY_PATTERN.matcher(rawKey);
        if (!m.matches()) {
            return null;
        }
        String env = m.group(1);
        String invoiceId = m.group(2);
        if (PaymosRedactor.containsAnchoredSecretPrefix(invoiceId)) {
            return null;
        }
        return new ParsedPartitionKey("test".equals(env), env, invoiceId);
    }

    /**
     * Validates a required {@code external_order_id}.
     *
     * @param raw candidate string
     * @param maxLen maximum allowed length ({@code 128} for invoices, {@code 200} for refunds/withdrawals)
     * @param disallowLowercaseWidgetPrefix {@code true} for invoice creation (bans case-sensitive {@code "wgt_"})
     * @return trimmed valid identifier
     */
    public static String assertValidExternalOrderId(
            Object raw,
            int maxLen,
            boolean disallowLowercaseWidgetPrefix
    ) {
        if (!(raw instanceof String s)
                || s.isEmpty()
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsNonWidgetSecretPrefix(s)) {
            throw new IllegalArgumentException(
                    "external_order_id is required and must be a valid non-empty UTF-8 string (<= " + maxLen + " scalars).");
        }
        String trimmed = s.trim();
        int scalarCount = trimmed.codePointCount(0, trimmed.length());
        if (trimmed.isEmpty() || scalarCount > maxLen) {
            throw new IllegalArgumentException(
                    "external_order_id is required and must be a valid non-empty UTF-8 string (<= " + maxLen + " scalars).");
        }
        if (disallowLowercaseWidgetPrefix && trimmed.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "external_order_id must not start with the case-sensitive reserved lowercase \"wgt_\" prefix.");
        }
        if (!PaymosRedactor.isCleanAllowingWidgetToken(trimmed)) {
            throw new IllegalArgumentException("external_order_id must not contain credentials or secrets.");
        }
        PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(trimmed);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("external_order_id contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsNonWidgetSecretPrefix(pass)
                    || !PaymosRedactor.isCleanAllowingWidgetToken(pass)) {
                throw new IllegalArgumentException("external_order_id must not contain encoded credentials or secrets.");
            }
        }
        return trimmed;
    }

    /**
     * Validates a required Payment Channel {@code external_id} ({@code 1..128} chars; permits {@code wgt_*}).
     *
     * @param raw candidate string
     * @param maxLen maximum allowed length
     * @return trimmed valid identifier
     */
    public static String assertValidExternalId(Object raw, int maxLen) {
        return assertValidExternalOrderId(raw, maxLen, false);
    }

    /**
     * Validates an optional invoice {@code client_id} ({@code 1..200} chars).
     *
     * @param raw candidate string
     * @return trimmed valid identifier
     */
    public static String assertValidClientId(Object raw) {
        return assertValidExternalOrderId(raw, MAX_CLIENT_ID_LENGTH, false);
    }

    /**
     * Validates a required cancel {@code reason} ({@code 1..500} UTF-16 code units).
     *
     * @param raw candidate string
     * @return trimmed valid cancel reason
     */
    public static String assertValidCancelReason(Object raw) {
        if (!(raw instanceof String s)
                || s.isEmpty()
                || s.length() > MAX_CANCEL_REASON_LENGTH
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)) {
            throw new IllegalArgumentException(
                    "Cancel reason is required and must be 1.." + MAX_CANCEL_REASON_LENGTH + " characters without controls or secrets.");
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_CANCEL_REASON_LENGTH) {
            throw new IllegalArgumentException(
                    "Cancel reason is required and must be 1.." + MAX_CANCEL_REASON_LENGTH + " characters.");
        }
        if (!PaymosRedactor.redactSecrets(trimmed).equals(trimmed)) {
            throw new IllegalArgumentException("Cancel reason must not contain credentials or secrets.");
        }
        return trimmed;
    }

    /**
     * Validates an optional {@code customer_fee_percent} (strict integer {@code 0..100}).
     *
     * @param raw candidate value
     * @return validated integer {@code 0..100}
     */
    public static int assertValidCustomerFeePercent(Object raw) {
        Long num = asStrictInteger(raw);
        if (num == null || num < 0L || num > 100L) {
            throw new IllegalArgumentException("customer_fee_percent must be a strict integer between 0 and 100.");
        }
        return num.intValue();
    }

    /**
     * Recursively verifies that NO Paymos API keys, signing secrets, webhook secrets, or
     * {@code HMAC-SHA256} tokens appear in a domain payload map.
     *
     * @param rawOptions payload map
     * @param allowWidgetExternalOrderId allow clean {@code wgt_*} on {@code external_order_id}/{@code order.external_id}/{@code client_id}
     * @param allowWidgetExternalId allow clean {@code wgt_*} on {@code external_id}/{@code payment_channel_external_id}
     */
    public static void assertNoCredentialLeak(
            Map<String, ?> rawOptions,
            boolean allowWidgetExternalOrderId,
            boolean allowWidgetExternalId
    ) {
        if (rawOptions == null) {
            return;
        }
        IdentityHashMap<Object, Boolean> seen = new IdentityHashMap<>();
        int[] visited = {0};
        scanCredentials(rawOptions, 0, false, "", allowWidgetExternalOrderId, allowWidgetExternalId, seen, visited);
    }

    private static void scanCredentials(
            Object node,
            int depth,
            boolean allowWidgetLeaf,
            String parentKey,
            boolean allowWidgetExternalOrderId,
            boolean allowWidgetExternalId,
            IdentityHashMap<Object, Boolean> seen,
            int[] visited
    ) {
        if (node == null) {
            return;
        }
        if (node instanceof String s) {
            boolean bad = allowWidgetLeaf
                    ? (HMAC_SCHEME_PATTERN.matcher(s).find()
                            || PaymosRedactor.containsNonWidgetSecretPrefix(s)
                            || !PaymosRedactor.isCleanAllowingWidgetToken(s))
                    : (HMAC_SCHEME_PATTERN.matcher(s).find()
                            || PaymosRedactor.containsAnchoredSecretPrefix(s));
            if (bad) {
                throw new PaymosApiException.PaymosStateException(
                        "Paymos API keys, signing secrets, webhook secrets, and HMAC-SHA256 tokens must never appear in domain payloads.");
            }
            return;
        }
        if (!(node instanceof Map<?, ?>) && !(node instanceof List<?>)) {
            return;
        }
        if (depth > MAX_SCAN_DEPTH || visited[0] >= MAX_SCAN_NODES) {
            throw new PaymosApiException.PaymosStateException(
                    "Paymos payload exceeded maximum credential-scan bounds.");
        }
        if (seen.containsKey(node)) {
            return;
        }
        seen.put(node, Boolean.TRUE);
        visited[0]++;

        if (node instanceof List<?> list) {
            for (Object item : list) {
                scanCredentials(item, depth + 1, false, "",
                        allowWidgetExternalOrderId, allowWidgetExternalId, seen, visited);
            }
            return;
        }

        Map<?, ?> map = (Map<?, ?>) node;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!(entry.getKey() instanceof String prop)) {
                continue;
            }
            String lower = prop.toLowerCase(Locale.ROOT);
            if (FORBIDDEN_CREDENTIAL_KEYS.contains(lower)) {
                if (entry.getValue() != null) {
                    throw new PaymosApiException.PaymosStateException(
                            "Paymos API keys, signing secrets, and webhook secrets are forbidden in domain state.");
                }
                continue;
            }
            Object propVal = entry.getValue();
            if (propVal == null) {
                continue;
            }
            boolean childAllowWidget = (allowWidgetExternalOrderId
                    && ((depth == 0 && ("external_order_id".equals(prop) || "client_id".equals(prop)))
                            || (depth == 1 && "order".equals(parentKey)
                                    && ("external_id".equals(prop) || "client_id".equals(prop)))))
                    || (allowWidgetExternalId
                            && depth == 0
                            && ("external_id".equals(prop) || "payment_channel_external_id".equals(prop)));
            scanCredentials(propVal, depth + 1, childAllowWidget, prop,
                    allowWidgetExternalOrderId, allowWidgetExternalId, seen, visited);
        }
    }

    /**
     * Recursively verifies that NO financial/monetary field is encoded as a numeric JSON value
     * and rejects prototype-pollution keys ({@code __proto__}, {@code constructor}, {@code prototype}).
     *
     * @param value parsed JSON structure
     */
    public static void assertNoNumericFinancialFields(Object value) {
        IdentityHashMap<Object, Boolean> active = new IdentityHashMap<>();
        walkFinancialFields(value, "$", 0, active);
    }

    private static void walkFinancialFields(
            Object node,
            String path,
            int depth,
            IdentityHashMap<Object, Boolean> active
    ) {
        if (node == null || (!(node instanceof Map<?, ?>) && !(node instanceof List<?>))) {
            return;
        }
        if (depth > MAX_STATE_DEPTH) {
            throw new PaymosApiException.PaymosStateException(
                    "Paymos payload exceeded maximum nesting depth at " + path + ".");
        }
        if (active.containsKey(node)) {
            throw new PaymosApiException.PaymosStateException(
                    "Circular reference detected in Paymos payload at " + path + ".");
        }
        active.put(node, Boolean.TRUE);
        try {
            if (node instanceof List<?> list) {
                for (int i = 0; i < list.size(); i++) {
                    walkFinancialFields(list.get(i), path + "[" + i + "]", depth + 1, active);
                }
                return;
            }
            Map<?, ?> map = (Map<?, ?>) node;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                if (FORBIDDEN_OBJECT_KEYS.contains(key)) {
                    throw new PaymosApiException.PaymosStateException(
                            "Forbidden prototype key \"" + key + "\" at " + path + ".");
                }
                Object child = entry.getValue();
                if (FINANCIAL_AMOUNT_FIELD_NAMES.contains(key.toLowerCase(Locale.ROOT))
                        && child instanceof Number) {
                    throw new PaymosApiException.PaymosStateException(
                            "Numeric financial field \"" + path + "." + key
                                    + "\" is forbidden; Paymos monetary amounts must be canonical decimal strings.");
                }
                if (child instanceof Map<?, ?> || child instanceof List<?>) {
                    walkFinancialFields(child, path + "." + key, depth + 1, active);
                }
            }
        } finally {
            active.remove(node);
        }
    }

    /**
     * Validates invoice {@code products} items per {@code contract.json}.
     *
     * @param rawProducts raw list of maps, or {@code null}
     * @param currency optional order currency code
     * @return immutable list of {@link ProductItem}, or {@code null}
     */
    public static List<ProductItem> normalizeInvoiceProducts(Object rawProducts, String currency) {
        if (rawProducts == null) {
            return null;
        }
        if (!(rawProducts instanceof List<?> rawList)) {
            throw new IllegalArgumentException("products must be an array of line items when provided.");
        }
        if (rawList.isEmpty() || rawList.size() > 50) {
            throw new IllegalArgumentException("products must contain between 1 and 50 items.");
        }
        if (currency != null && !PaymosCatalog.isCurrency(currency)) {
            throw new IllegalArgumentException("products currency must be a canonical uppercase Paymos currency code.");
        }
        List<ProductItem> items = new ArrayList<>(rawList.size());
        for (Object rawItem : rawList) {
            if (!(rawItem instanceof Map<?, ?> map)) {
                throw new IllegalArgumentException("Each product item must be a plain object.");
            }
            for (Object keyObj : map.keySet()) {
                String k = String.valueOf(keyObj);
                if (!"title".equals(k) && !"description".equals(k)
                        && !"quantity".equals(k) && !"unit_amount".equals(k)) {
                    throw new IllegalArgumentException("Unsupported product item field \"" + k + "\".");
                }
            }
            Object rawTitle = map.get("title");
            if (!(rawTitle instanceof String titleStr)
                    || PaymosRedactor.containsControlChar(titleStr)
                    || PaymosRedactor.containsUnpairedSurrogate(titleStr)
                    || PaymosRedactor.containsAnchoredSecretPrefix(titleStr)) {
                throw new IllegalArgumentException("Product item title must be a non-empty valid UTF-8 string.");
            }
            String trimmedTitle = titleStr.trim();
            int titleScalars = trimmedTitle.codePointCount(0, trimmedTitle.length());
            if (trimmedTitle.isEmpty() || titleScalars > MAX_PRODUCT_TITLE_SCALARS) {
                throw new IllegalArgumentException(
                        "Product item title must contain between 1 and " + MAX_PRODUCT_TITLE_SCALARS + " Unicode scalar values.");
            }
            Long qty = asStrictInteger(map.get("quantity"));
            if (qty == null || qty < 1L || qty > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Product item quantity must be a positive int32 integer.");
            }
            Object rawUnitAmount = map.get("unit_amount");
            if (!isCanonicalNonNegativeDecimal18(rawUnitAmount)) {
                throw new IllegalArgumentException(
                        "Product item unit_amount must be a canonical non-negative decimal string up to 20 integer digits and 18 decimal places.");
            }
            String description = null;
            Object rawDesc = map.get("description");
            if (rawDesc != null) {
                if (!(rawDesc instanceof String descStr)
                        || containsDisallowedMultilineControl(descStr)
                        || PaymosRedactor.containsUnpairedSurrogate(descStr)
                        || PaymosRedactor.containsAnchoredSecretPrefix(descStr)) {
                    throw new IllegalArgumentException("Product item description must be a valid UTF-8 string.");
                }
                String trimmedDesc = descStr.trim();
                if (trimmedDesc.codePointCount(0, trimmedDesc.length()) > MAX_PRODUCT_DESCRIPTION_SCALARS) {
                    throw new IllegalArgumentException(
                            "Product item description must not exceed " + MAX_PRODUCT_DESCRIPTION_SCALARS + " Unicode scalar values.");
                }
                if (!trimmedDesc.isEmpty()) {
                    description = trimmedDesc;
                }
            }
            items.add(new ProductItem(trimmedTitle, description, qty.intValue(), (String) rawUnitAmount));
        }
        return Collections.unmodifiableList(items);
    }

    // -------------------------------------------------------------------------
    // Invoice state sanitization
    // -------------------------------------------------------------------------

    /**
     * Normalizes and validates an invoice {@code order} sub-object.
     *
     * @param rawOrder raw order map or {@code null}
     * @return validated {@link OrderInfo} or {@code null}
     */
    public static OrderInfo normalizeOrderInfo(Object rawOrder) {
        if (rawOrder == null) {
            return null;
        }
        if (!(rawOrder instanceof Map<?, ?> map)) {
            throw new PaymosApiException.PaymosStateException("Invoice order must be a plain object.");
        }
        Object rawAmount = map.get("amount");
        Object rawCurrency = map.get("currency");
        boolean hasAmount = rawAmount != null;
        boolean hasCurrency = rawCurrency != null;
        if (hasAmount != hasCurrency) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice order.amount and order.currency must be provided as an atomic pair.");
        }
        String currency = null;
        String amount = null;
        if (hasCurrency) {
            if (!(rawCurrency instanceof String curStr) || !PaymosCatalog.isCurrency(curStr)) {
                throw new PaymosApiException.PaymosStateException("Unsupported invoice order.currency.");
            }
            if (!(rawAmount instanceof String amtStr)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice order.amount must be a canonical decimal string, never a float.");
            }
            amount = PaymosCatalog.validateDecimalAmount(amtStr, curStr);
            currency = curStr;
        }

        String network = null;
        Object rawNetwork = map.get("network");
        if (rawNetwork != null) {
            String cleanNet = normalizeOptionalSafeString(rawNetwork, 32);
            if (cleanNet == null || !PaymosCatalog.isDepositNetwork(cleanNet)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice order.network must be one of the 13 canonical Paymos deposit networks.");
            }
            if (currency != null) {
                if (!PaymosCatalog.isCryptoAsset(currency)) {
                    throw new PaymosApiException.PaymosStateException(
                            "Invoice order.network cannot be set when order.currency is a fiat currency.");
                }
                if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, cleanNet, PaymosCatalog.NetworkScope.DEPOSIT)) {
                    throw new PaymosApiException.PaymosStateException(
                            "Invoice order asset \"" + currency + "\" is not supported on deposit network \"" + cleanNet + "\".");
                }
            }
            network = cleanNet;
        }

        String externalId = normalizeOptionalWidgetSafeString(map.get("external_id"), 128);
        String clientId = normalizeOptionalWidgetSafeString(map.get("client_id"), MAX_CLIENT_ID_LENGTH);
        String priceId = normalizeOptionalSafeString(map.get("price_id"), 128);
        List<ProductItem> products = null;
        if (map.get("products") != null) {
            try {
                products = normalizeInvoiceProducts(map.get("products"), currency);
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException.PaymosStateException("Invalid invoice order.products.");
            }
        }

        if (externalId == null && amount == null && currency == null && network == null
                && clientId == null && priceId == null && products == null) {
            return null;
        }
        return new OrderInfo(externalId, amount, currency, network, clientId, priceId, products);
    }

    /**
     * Normalizes and validates an invoice {@code payment} sub-object.
     *
     * @param rawPayment raw payment map or {@code null}
     * @param isTest {@code true} for sandbox, {@code false} for live
     * @return validated {@link PaymentInfo} or {@code null}
     */
    public static PaymentInfo normalizePaymentInfo(Object rawPayment, boolean isTest) {
        if (rawPayment == null) {
            return null;
        }
        if (!(rawPayment instanceof Map<?, ?> map)) {
            throw new PaymosApiException.PaymosStateException("Invoice payment must be a plain object.");
        }

        String network = null;
        Object rawNet = map.get("network");
        if (rawNet != null) {
            String cleanNet = normalizeOptionalSafeString(rawNet, 32);
            if (cleanNet == null
                    || (!PaymosCatalog.isDepositNetwork(cleanNet)
                            && !(isTest && "TON_TESTNET".equals(cleanNet)))) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.network must be a canonical Paymos deposit network.");
            }
            network = cleanNet;
        }

        String currency = null;
        Object rawCur = map.get("currency");
        if (rawCur != null) {
            if (!(rawCur instanceof String curStr) || !PaymosCatalog.isCryptoAsset(curStr)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.currency must be a canonical Paymos crypto asset.");
            }
            currency = curStr;
        }

        if (currency != null && network != null) {
            String compatNet = (isTest && "TON_TESTNET".equals(network)) ? "TON" : network;
            if (!PaymosCatalog.isAssetCompatibleWithNetwork(currency, compatNet, PaymosCatalog.NetworkScope.DEPOSIT)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment asset \"" + currency + "\" is not supported on deposit network \"" + network + "\".");
            }
        }

        Long chainId = null;
        Object rawChainId = map.get("chain_id");
        if (rawChainId != null) {
            Long parsedChain = asStrictInteger(rawChainId);
            if (parsedChain == null) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.chain_id must be a strict integer or null.");
            }
            if (!PaymosCatalog.isValidChainId(parsedChain, isTest)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.chain_id is invalid for this environment.");
            }
            if (network != null && !PaymosCatalog.isValidCoupledNetworkChainId(network, parsedChain, isTest)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.chain_id does not match payment.network.");
            }
            chainId = parsedChain;
        }

        String address = normalizeOptionalSafeString(map.get("address"), 256);
        String contractAddress = normalizeOptionalSafeString(map.get("contract_address"), 256);
        String txHash = normalizeOptionalSafeString(map.get("tx_hash"), 256);

        String expected = null;
        Object rawExpected = map.get("expected");
        if (rawExpected != null) {
            if (!isCanonicalPositiveDecimal18(rawExpected)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.expected must be a positive canonical decimal string (up to 18 decimals).");
            }
            expected = (String) rawExpected;
        }

        String exchangeRate = null;
        Object rawRate = map.get("exchange_rate");
        if (rawRate != null) {
            if (!isCanonicalPositiveDecimal18(rawRate)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.exchange_rate must be a positive canonical decimal string (up to 18 decimals).");
            }
            exchangeRate = (String) rawRate;
        }

        String paid = parseOptionalNonNeg18("paid", map.get("paid"));
        String remaining = parseOptionalNonNeg18("remaining", map.get("remaining"));
        String fee = parseOptionalNonNeg18("fee", map.get("fee"));
        String net = parseOptionalNonNeg18("net", map.get("net"));
        String received = parseOptionalNonNeg18("received", map.get("received"));
        if (paid != null && received != null && new BigDecimal(paid).compareTo(new BigDecimal(received)) != 0) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice payment.paid contradicts payment.received.");
        }
        List<TransferInfo> transfers = normalizePaymentTransfers(map.get("transfers"));

        if (network == null && currency == null && chainId == null && address == null
                && contractAddress == null && expected == null && paid == null
                && remaining == null && fee == null && net == null && exchangeRate == null
                && received == null && txHash == null && transfers == null) {
            return null;
        }
        return new PaymentInfo(
                network, currency, chainId, address, contractAddress,
                expected, paid, remaining, fee, net, exchangeRate, received, txHash, transfers
        );
    }

    /**
     * Sanitizes and validates a raw Paymos invoice snapshot map.
     *
     * @param rawState raw invoice map
     * @return immutable sanitized {@link InvoiceState}
     */
    public static InvoiceState sanitizeInvoiceState(Map<String, ?> rawState) {
        if (rawState == null) {
            throw new PaymosApiException.PaymosStateException("Paymos invoice state must be a plain object.");
        }
        assertNoCredentialLeak(rawState, true, false);
        assertNoNumericFinancialFields(rawState);

        String invoiceId;
        try {
            invoiceId = assertValidInvoiceId(rawState.get("invoice_id"));
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException.PaymosStateException("Invalid Paymos invoice_id in invoice state.");
        }

        Object rawStatus = rawState.get("status");
        PaymosCatalog.InvoiceStatus status = rawStatus instanceof String s
                ? PaymosCatalog.InvoiceStatus.fromWire(s)
                : null;
        if (status == null) {
            throw new IllegalArgumentException("Unsupported Paymos invoice status.");
        }

        Object rawIsTest = rawState.get("is_test");
        if (!(rawIsTest instanceof Boolean isTestBool)) {
            throw new PaymosApiException.PaymosStateException("Paymos invoice state requires strict boolean is_test.");
        }
        boolean isTest = isTestBool;

        String projectId = null;
        Object rawProjectId = rawState.get("project_id");
        if (rawProjectId != null) {
            try {
                projectId = assertValidProjectId(rawProjectId);
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException.PaymosStateException("Invalid Paymos project_id in invoice state.");
            }
        }

        Object rawTopAmount = rawState.get("amount");
        Object rawTopCurrency = rawState.get("currency");
        boolean hasTopAmount = rawTopAmount != null;
        boolean hasTopCurrency = rawTopCurrency != null;
        if (hasTopAmount != hasTopCurrency) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice top-level amount and currency must be provided as an atomic pair.");
        }

        String topCurrency = null;
        if (hasTopCurrency) {
            if (!(rawTopCurrency instanceof String curStr) || !PaymosCatalog.isCurrency(curStr)) {
                throw new PaymosApiException.PaymosStateException("Unsupported Paymos currency in invoice state.");
            }
            topCurrency = curStr;
        }

        OrderInfo order = normalizeOrderInfo(rawState.get("order"));
        PaymentInfo payment = normalizePaymentInfo(rawState.get("payment"), isTest);

        if (topCurrency != null && order != null && order.currency() != null
                && !topCurrency.equals(order.currency())) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice top-level currency contradicts order.currency.");
        }

        String amount;
        String resolvedCurrency;
        if (hasTopAmount && topCurrency != null) {
            if (!(rawTopAmount instanceof String amtStr)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice amount must be a canonical decimal string, never a float.");
            }
            try {
                amount = PaymosCatalog.validateDecimalAmount(amtStr, topCurrency);
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException.PaymosStateException("Invalid invoice amount for currency.");
            }
            resolvedCurrency = topCurrency;
        } else if (order != null && order.amount() != null) {
            if (order.currency() == null) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice order.amount requires a matching order.currency.");
            }
            amount = order.amount();
            resolvedCurrency = order.currency();
        } else if (order != null && order.currency() != null) {
            amount = null;
            resolvedCurrency = order.currency();
        } else if (payment != null && payment.expected() != null) {
            if (payment.currency() == null) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment.expected requires a matching payment.currency.");
            }
            amount = payment.expected();
            resolvedCurrency = payment.currency();
        } else {
            amount = null;
            resolvedCurrency = payment == null ? null : payment.currency();
        }

        String checkoutUrl = validateOptionalCheckoutUrl(rawState.get("hosted_checkout_url"), invoiceId);
        String paymentUrl = validateOptionalCheckoutUrl(rawState.get("payment_url"), invoiceId);
        if (checkoutUrl == null && paymentUrl != null) {
            checkoutUrl = paymentUrl;
        }
        if (paymentUrl == null && checkoutUrl != null) {
            paymentUrl = checkoutUrl;
        }

        Long createdAt = strictOptionalUnixSeconds(rawState.get("created_at"), "created_at");
        Long updatedAt = strictOptionalUnixSeconds(rawState.get("updated_at"), "updated_at");
        Long expiresAt = strictOptionalUnixSeconds(rawState.get("expires_at"), "expires_at");
        Long completedAt = strictOptionalUnixSeconds(rawState.get("completed_at"), "completed_at");
        Long lastOccurredAt = strictOptionalUnixSeconds(rawState.get("last_occurred_at"), "last_occurred_at");
        String lastEventId = normalizeOptionalSafeString(rawState.get("last_event_id"), 256);

        Object rawPaidLateFlag = rawState.get("paid_late");
        if (rawPaidLateFlag != null) {
            if (!(rawPaidLateFlag instanceof Boolean plBool)) {
                throw new PaymosApiException.PaymosStateException("paid_late must be a strict boolean.");
            }
            if (plBool && status != PaymosCatalog.InvoiceStatus.EXPIRED
                    && status != PaymosCatalog.InvoiceStatus.UNDERPAID) {
                throw new PaymosApiException.PaymosStateException(
                        "paid_late === true is only valid on terminal \"expired\" or \"underpaid\" invoices.");
            }
        }

        Long paidLateAt = null;
        Object rawPaidLateAt = rawState.get("paid_late_at");
        if (rawPaidLateAt != null) {
            Long parsed = strictOptionalUnixSeconds(rawPaidLateAt, "paid_late_at");
            if (status != PaymosCatalog.InvoiceStatus.EXPIRED
                    && status != PaymosCatalog.InvoiceStatus.UNDERPAID) {
                throw new PaymosApiException.PaymosStateException(
                        "paid_late_at is only valid on terminal \"expired\" or \"underpaid\" invoices.");
            }
            if (expiresAt != null && parsed < expiresAt) {
                throw new PaymosApiException.PaymosStateException(
                        "paid_late_at must be greater than or equal to expires_at.");
            }
            paidLateAt = parsed;
        }

        String externalOrderId = normalizeOptionalWidgetSafeString(rawState.get("external_order_id"), 128);
        if (externalOrderId != null && order != null && order.externalId() != null
                && !externalOrderId.equals(order.externalId())) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice external_order_id contradicts order.external_id.");
        }
        if (externalOrderId == null && order != null) {
            externalOrderId = order.externalId();
        }

        boolean expectedFinal = status.isTerminal();
        Object rawIsFinal = rawState.get("is_final");
        if (rawIsFinal != null) {
            if (!(rawIsFinal instanceof Boolean b) || b != expectedFinal) {
                throw new PaymosApiException.PaymosStateException(
                        "Paymos invoice is_final contradicts status \"" + status.wireName() + "\".");
            }
        }

        return new InvoiceState(
                invoiceId, status, expectedFinal, isTest,
                checkoutUrl, paymentUrl, paidLateAt, projectId, externalOrderId,
                amount, resolvedCurrency, order, payment,
                createdAt, updatedAt, expiresAt, completedAt, lastOccurredAt, lastEventId
        );
    }

    // -------------------------------------------------------------------------
    // Monotonic 9-state reconciler
    // -------------------------------------------------------------------------

    /**
     * Reconciles a sanitized incoming {@link InvoiceState} against an optional existing state.
     *
     * @param existing prior state or {@code null}
     * @param incoming incoming sanitized state
     * @return immutable {@link ReconcileResult}
     */
    public static ReconcileResult reconcileState(InvoiceState existing, InvoiceState incoming) {
        Objects.requireNonNull(incoming, "incoming");
        boolean incomingFinal = incoming.status().isTerminal();
        if (incoming.isFinal() != incomingFinal) {
            throw new PaymosApiException.PaymosStateException("Incoming invoice is_final contradicts status.");
        }
        String key = formatPartitionKey(incoming.isTest(), incoming.invoiceId());
        if (existing == null) {
            return new ReconcileResult(true, true, false, key, "created", incoming);
        }
        if (existing.isFinal() != existing.status().isTerminal()) {
            throw new PaymosApiException.PaymosStateException("Existing invoice is_final contradicts status.");
        }
        if (!existing.invoiceId().equals(incoming.invoiceId())) {
            throw new IllegalArgumentException("Cannot reconcile invoices with different invoice_id values.");
        }
        if (existing.isTest() != incoming.isTest()) {
            throw new PaymosApiException.PaymosPartitionConflictException(
                    existing.invoiceId(), existing.isTest(), incoming.isTest());
        }

        // Immutable order, currency/amount, expires_at, and terminal payment checks BEFORE stale/duplicate checks
        assertImmutableInvoiceDomainCompatible(existing, incoming, false);

        if (incoming.lastEventId() != null && incoming.lastEventId().equals(existing.lastEventId())) {
            return new ReconcileResult(false, false, false, key, "duplicate_event", existing);
        }
        if (!PaymosCatalog.canTransitionInvoiceStatus(existing.status(), incoming.status())) {
            return new ReconcileResult(false, false, false, key, "monotonic_status_preserved", existing);
        }

        Long existingHighWater = maxNullable(existing.lastOccurredAt(), existing.updatedAt());
        Long incomingStamp = incoming.lastOccurredAt() != null ? incoming.lastOccurredAt() : incoming.updatedAt();
        boolean existingFinal = existing.status().isTerminal();
        boolean regressedUpdatedAt = existing.updatedAt() != null
                && incoming.updatedAt() != null
                && incoming.updatedAt() < existing.updatedAt();
        boolean regressedOccurredAt = existing.lastOccurredAt() != null
                && incoming.lastOccurredAt() != null
                && incoming.lastOccurredAt() < existing.lastOccurredAt();

        if (((existingHighWater != null
                        && (incomingStamp == null
                                || incomingStamp < existingHighWater
                                || (incoming.updatedAt() != null && incoming.updatedAt() < existingHighWater)))
                || regressedUpdatedAt
                || regressedOccurredAt)
                && ((!existingFinal && !incomingFinal)
                        || (existingFinal && incomingFinal && existing.status() == incoming.status()))) {
            return new ReconcileResult(false, false, false, key, "stale_event_ignored", existing);
        }

        boolean reorgRewound = PaymosCatalog.isReorgRewindTransition(existing.status(), incoming.status());
        Long resolvedExpiresAt = existing.expiresAt() != null ? existing.expiresAt() : incoming.expiresAt();
        Long mergedPaidLateAt = existing.paidLateAt() != null ? existing.paidLateAt() : incoming.paidLateAt();
        if (mergedPaidLateAt != null && resolvedExpiresAt != null && mergedPaidLateAt < resolvedExpiresAt) {
            throw new PaymosApiException.PaymosStateException(
                    "paid_late_at must be greater than or equal to expires_at.");
        }

        OrderInfo mergedOrder = mergeImmutableOrder(existing.order(), incoming.order());
        PaymentInfo mergedPayment = existingFinal
                ? (existing.payment() != null ? existing.payment() : incoming.payment())
                : (incoming.payment() != null ? incoming.payment() : existing.payment());
        Long mergedCompletedAt = existingFinal
                ? (existing.completedAt() != null ? existing.completedAt() : incoming.completedAt())
                : (incoming.completedAt() != null ? incoming.completedAt() : existing.completedAt());

        String mergedAmount;
        String mergedCurrency;
        if (existing.amount() != null && existing.currency() != null) {
            mergedAmount = existing.amount();
            mergedCurrency = existing.currency();
        } else if (mergedOrder != null && mergedOrder.amount() != null && mergedOrder.currency() != null) {
            mergedAmount = mergedOrder.amount();
            mergedCurrency = mergedOrder.currency();
        } else if (incoming.amount() != null && incoming.currency() != null) {
            mergedAmount = incoming.amount();
            mergedCurrency = incoming.currency();
        } else {
            mergedAmount = null;
            mergedCurrency = existing.currency() != null ? existing.currency() : incoming.currency();
        }

        Long mergedCreatedAt = minNullable(existing.createdAt(), incoming.createdAt());
        Long mergedUpdatedAt = maxNullable(existing.updatedAt(), incoming.updatedAt());
        Long mergedLastOccurredAt = maxNullable(existing.lastOccurredAt(), incoming.lastOccurredAt());

        InvoiceState merged = new InvoiceState(
                existing.invoiceId(),
                incoming.status(),
                incomingFinal,
                existing.isTest(),
                incoming.hostedCheckoutUrl() != null ? incoming.hostedCheckoutUrl() : existing.hostedCheckoutUrl(),
                incoming.paymentUrl() != null ? incoming.paymentUrl() : existing.paymentUrl(),
                mergedPaidLateAt,
                existing.projectId() != null ? existing.projectId() : incoming.projectId(),
                existing.externalOrderId() != null ? existing.externalOrderId() : incoming.externalOrderId(),
                mergedAmount,
                mergedCurrency,
                mergedOrder,
                mergedPayment,
                mergedCreatedAt,
                mergedUpdatedAt,
                resolvedExpiresAt,
                mergedCompletedAt,
                mergedLastOccurredAt,
                incoming.lastEventId() != null ? incoming.lastEventId() : existing.lastEventId()
        );

        boolean changed = !merged.equals(existing);
        String reason = !changed ? "unchanged" : (reorgRewound ? "reorg_rewound" : "updated");
        return new ReconcileResult(changed, false, changed && reorgRewound, key, reason,
                changed ? merged : existing);
    }

    /**
     * Reconciles a verified Paymos invoice webhook envelope against an optional existing invoice state.
     *
     * @param existing prior state or {@code null}
     * @param eventId canonical webhook {@code event_id}
     * @param eventType canonical webhook {@code event_type}
     * @param occurredAt positive Unix timestamp seconds
     * @param data verified webhook {@code data} object map
     * @return immutable {@link ReconcileResult}
     */
    public static ReconcileResult reconcileEvent(
            InvoiceState existing,
            String eventId,
            String eventType,
            long occurredAt,
            Map<String, Object> data
    ) {
        String cleanEventId = normalizeOptionalSafeString(eventId, 256);
        if (cleanEventId == null) {
            throw new IllegalArgumentException("Webhook event envelope requires a valid event_id.");
        }
        if (eventType == null || eventType.isEmpty()) {
            throw new IllegalArgumentException("Webhook event envelope requires a valid event_type.");
        }
        if (occurredAt < 1L || occurredAt > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException("Webhook event envelope requires a valid Unix timestamp occurred_at.");
        }
        if (data == null) {
            throw new IllegalArgumentException("Webhook event envelope requires a data object.");
        }

        if (!eventType.startsWith("invoice.")) {
            if (data.get("payment_url") != null || data.get("hosted_checkout_url") != null) {
                throw new IllegalArgumentException(
                        "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.");
            }
            throw new IllegalArgumentException("Unsupported non-invoice webhook event_type for invoice reconciliation.");
        }

        String invoiceId = assertValidInvoiceId(data.get("invoice_id"));
        Boolean dataIsTest = data.get("is_test") instanceof Boolean b ? b : (existing != null ? existing.isTest() : null);
        if (dataIsTest == null) {
            throw new IllegalArgumentException("Invoice webhook payload requires strict boolean field is_test.");
        }
        boolean isTest = dataIsTest;
        if (existing != null && existing.isTest() != isTest) {
            throw new PaymosApiException.PaymosPartitionConflictException(invoiceId, existing.isTest(), isTest);
        }
        String key = formatPartitionKey(isTest, invoiceId);

        if ("invoice.paid_late".equals(eventType)) {
            return reconcilePaidLateEvent(existing, cleanEventId, occurredAt, invoiceId, isTest, key, data);
        }

        PaymosCatalog.InvoiceStatus mappedStatus = WEBHOOK_EVENT_TO_STATUS.get(eventType);
        if (mappedStatus == null) {
            throw new IllegalArgumentException("Unsupported invoice webhook event_type.");
        }
        Object rawStatus = data.get("status");
        if (rawStatus != null && !mappedStatus.wireName().equals(rawStatus)) {
            throw new IllegalArgumentException("Webhook data.status conflicts with event_type.");
        }

        Map<String, Object> hydrated = buildHydratedInvoiceMap(existing, data, invoiceId, mappedStatus, isTest,
                occurredAt, cleanEventId, null);
        InvoiceState incoming = sanitizeInvoiceState(hydrated);
        return reconcileState(existing, incoming);
    }

    private static ReconcileResult reconcilePaidLateEvent(
            InvoiceState existing,
            String eventId,
            long occurredAt,
            String invoiceId,
            boolean isTest,
            String key,
            Map<String, Object> data
    ) {
        Object rawStatus = data.get("status");
        if (rawStatus != null && !"expired".equals(rawStatus) && !"underpaid".equals(rawStatus)) {
            throw new IllegalArgumentException(
                    "invoice.paid_late payload cannot carry a status other than \"expired\" or \"underpaid\".");
        }
        if (!Boolean.TRUE.equals(data.get("is_final"))) {
            throw new IllegalArgumentException("invoice.paid_late payload requires strict is_final === true.");
        }
        if (!Boolean.TRUE.equals(data.get("paid_late"))) {
            throw new IllegalArgumentException(
                    "invoice.paid_late payload requires strict boolean paid_late === true.");
        }

        long paidLateAt;
        if (data.get("paid_late_at") != null) {
            Long parsed = optionalUnixSeconds(data.get("paid_late_at"));
            if (parsed == null) {
                throw new IllegalArgumentException(
                        "invoice.paid_late data.paid_late_at must be a valid positive Unix timestamp in seconds.");
            }
            paidLateAt = parsed;
        } else {
            paidLateAt = occurredAt;
        }

        if (existing != null
                && (existing.status() == PaymosCatalog.InvoiceStatus.EXPIRED
                        || existing.status() == PaymosCatalog.InvoiceStatus.UNDERPAID)
                && rawStatus != null
                && !existing.status().wireName().equals(rawStatus)) {
            throw new PaymosApiException.PaymosStateException(
                    "invoice.paid_late data.status contradicts existing terminal status.");
        }

        PaymosCatalog.InvoiceStatus resolvedStatus;
        if (existing != null) {
            if (existing.status() == PaymosCatalog.InvoiceStatus.EXPIRED
                    || existing.status() == PaymosCatalog.InvoiceStatus.UNDERPAID) {
                resolvedStatus = existing.status();
            } else if ("expired".equals(rawStatus)) {
                resolvedStatus = PaymosCatalog.InvoiceStatus.EXPIRED;
            } else if ("underpaid".equals(rawStatus)) {
                resolvedStatus = PaymosCatalog.InvoiceStatus.UNDERPAID;
            } else if (existing.status() == PaymosCatalog.InvoiceStatus.UNDERPAID_WAITING) {
                resolvedStatus = PaymosCatalog.InvoiceStatus.UNDERPAID;
            } else {
                resolvedStatus = PaymosCatalog.InvoiceStatus.EXPIRED;
            }
        } else if ("expired".equals(rawStatus)) {
            resolvedStatus = PaymosCatalog.InvoiceStatus.EXPIRED;
        } else if ("underpaid".equals(rawStatus)) {
            resolvedStatus = PaymosCatalog.InvoiceStatus.UNDERPAID;
        } else {
            throw new IllegalArgumentException(
                    "invoice.paid_late requires an existing open/expired/underpaid invoice or explicit data.status of \"expired\" or \"underpaid\".");
        }

        // ALWAYS run full sanitizeInvoiceState (validates order, payment, XAUT/network, chain_id, URLs, etc.)
        Map<String, Object> hydrated = buildHydratedInvoiceMap(existing, data, invoiceId, resolvedStatus, isTest,
                occurredAt, eventId, paidLateAt);
        hydrated.put("is_final", Boolean.TRUE);
        InvoiceState sanitizedLate = sanitizeInvoiceState(hydrated);

        Long resolvedExpiresAt = existing != null && existing.expiresAt() != null
                ? existing.expiresAt()
                : sanitizedLate.expiresAt();
        if (resolvedExpiresAt != null && paidLateAt < resolvedExpiresAt) {
            throw new IllegalArgumentException(
                    "invoice.paid_late paid_late_at must be greater than or equal to expires_at.");
        }

        if (existing != null) {
            // ALWAYS validate full immutability BEFORE duplicate/monotonic/stale checks
            assertImmutableInvoiceDomainCompatible(existing, sanitizedLate, true);

            if (eventId.equals(existing.lastEventId())) {
                return new ReconcileResult(false, false, false, key, "duplicate_event", existing);
            }
            if (existing.status() == PaymosCatalog.InvoiceStatus.PAID
                    || existing.status() == PaymosCatalog.InvoiceStatus.PAID_OVER
                    || existing.status() == PaymosCatalog.InvoiceStatus.CANCELLED) {
                return new ReconcileResult(false, false, false, key, "monotonic_status_preserved", existing);
            }

            Long existingHighWater = maxNullable(existing.lastOccurredAt(), existing.updatedAt());
            Long dataUpdatedAt = strictOptionalUnixSeconds(data.get("updated_at"), "updated_at");
            boolean regressedUpdatedAt = existing.updatedAt() != null
                    && dataUpdatedAt != null
                    && dataUpdatedAt < existing.updatedAt();
            boolean regressedOccurredAt = existing.lastOccurredAt() != null
                    && occurredAt < existing.lastOccurredAt();
            if ((existingHighWater != null
                            && (occurredAt < existingHighWater
                                    || (dataUpdatedAt != null && dataUpdatedAt < existingHighWater)))
                    || regressedUpdatedAt
                    || regressedOccurredAt) {
                return new ReconcileResult(false, false, false, key, "stale_event_ignored", existing);
            }

            long finalPaidLateAt = existing.paidLateAt() != null ? existing.paidLateAt() : paidLateAt;
            boolean alreadyRecorded = existing.status() == resolvedStatus && existing.paidLateAt() != null;
            if (alreadyRecorded) {
                return new ReconcileResult(false, false, false, key, "unchanged", existing);
            }

            OrderInfo mergedLateOrder = mergeImmutableOrder(existing.order(), sanitizedLate.order());
            PaymentInfo mergedLatePayment = mergeLatePaymentReceipt(existing.payment(), sanitizedLate.payment());
            InvoiceState updated = new InvoiceState(
                    existing.invoiceId(),
                    resolvedStatus,
                    true,
                    existing.isTest(),
                    existing.hostedCheckoutUrl() != null ? existing.hostedCheckoutUrl() : sanitizedLate.hostedCheckoutUrl(),
                    existing.paymentUrl() != null ? existing.paymentUrl() : sanitizedLate.paymentUrl(),
                    finalPaidLateAt,
                    existing.projectId() != null ? existing.projectId() : sanitizedLate.projectId(),
                    existing.externalOrderId() != null ? existing.externalOrderId() : sanitizedLate.externalOrderId(),
                    existing.amount() != null ? existing.amount() : sanitizedLate.amount(),
                    existing.currency() != null ? existing.currency() : sanitizedLate.currency(),
                    mergedLateOrder,
                    mergedLatePayment,
                    existing.createdAt() != null ? existing.createdAt() : sanitizedLate.createdAt(),
                    maxNullable(existing.updatedAt(), Math.max(occurredAt, dataUpdatedAt != null ? dataUpdatedAt : occurredAt)),
                    resolvedExpiresAt,
                    existing.completedAt() != null ? existing.completedAt() : sanitizedLate.completedAt(),
                    maxNullable(existing.lastOccurredAt(), occurredAt),
                    eventId
            );
            return new ReconcileResult(true, false, false, key, "paid_late_recorded", updated);
        }

        return new ReconcileResult(true, true, false, key, "paid_late_recorded", sanitizedLate);
    }

    private static Map<String, Object> buildHydratedInvoiceMap(
            InvoiceState existing,
            Map<String, Object> data,
            String invoiceId,
            PaymosCatalog.InvoiceStatus status,
            boolean isTest,
            long occurredAt,
            String eventId,
            Long paidLateAt
    ) {
        Map<String, Object> map = new LinkedHashMap<>(data);
        boolean hasIncomingOrderDomain = data.get("amount") != null
                || data.get("currency") != null
                || data.get("order") != null;
        if (existing != null && !hasIncomingOrderDomain) {
            if (existing.amount() != null && existing.currency() != null) {
                map.put("amount", existing.amount());
                map.put("currency", existing.currency());
            }
            if (existing.order() != null) {
                map.put("order", orderInfoToMap(existing.order()));
            }
        }
        map.put("invoice_id", invoiceId);
        map.put("status", status.wireName());
        map.put("is_test", isTest);
        if (paidLateAt != null) {
            map.put("paid_late_at", paidLateAt);
        }
        Long dataUpdated = strictOptionalUnixSeconds(data.get("updated_at"), "updated_at");
        map.put("updated_at", dataUpdated != null ? dataUpdated : occurredAt);
        Long dataCreated = strictOptionalUnixSeconds(data.get("created_at"), "created_at");
        if (dataCreated != null) {
            map.put("created_at", dataCreated);
        } else if (existing != null && existing.createdAt() != null) {
            map.put("created_at", existing.createdAt());
        } else if (paidLateAt != null) {
            map.put("created_at", occurredAt);
        }
        strictOptionalUnixSeconds(data.get("expires_at"), "expires_at");
        strictOptionalUnixSeconds(data.get("completed_at"), "completed_at");
        map.put("last_occurred_at", occurredAt);
        map.put("last_event_id", eventId);
        return map;
    }

    private static Map<String, Object> orderInfoToMap(OrderInfo order) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (order.externalId() != null) {
            m.put("external_id", order.externalId());
        }
        if (order.amount() != null) {
            m.put("amount", order.amount());
        }
        if (order.currency() != null) {
            m.put("currency", order.currency());
        }
        if (order.network() != null) {
            m.put("network", order.network());
        }
        if (order.clientId() != null) {
            m.put("client_id", order.clientId());
        }
        if (order.priceId() != null) {
            m.put("price_id", order.priceId());
        }
        if (order.products() != null) {
            List<Map<String, Object>> prods = new ArrayList<>(order.products().size());
            for (ProductItem item : order.products()) {
                Map<String, Object> pm = new LinkedHashMap<>();
                pm.put("title", item.title());
                if (item.description() != null) {
                    pm.put("description", item.description());
                }
                pm.put("quantity", item.quantity());
                pm.put("unit_amount", item.unitAmount());
                prods.add(pm);
            }
            m.put("products", prods);
        }
        return m;
    }

    private static void assertImmutableOrderCompatible(OrderInfo existing, OrderInfo incoming) {
        if (existing == null || incoming == null) {
            return;
        }
        if (existing.externalId() != null && incoming.externalId() != null
                && !existing.externalId().equals(incoming.externalId())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.external_id.");
        }
        if (existing.amount() != null && incoming.amount() != null
                && !existing.amount().equals(incoming.amount())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.amount.");
        }
        if (existing.currency() != null && incoming.currency() != null
                && !existing.currency().equals(incoming.currency())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.currency.");
        }
        if (existing.network() != null && incoming.network() != null
                && !existing.network().equals(incoming.network())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.network.");
        }
        if (existing.clientId() != null && incoming.clientId() != null
                && !existing.clientId().equals(incoming.clientId())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.client_id.");
        }
        if (existing.priceId() != null && incoming.priceId() != null
                && !existing.priceId().equals(incoming.priceId())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.price_id.");
        }
        if (existing.products() != null && incoming.products() != null
                && !existing.products().equals(incoming.products())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable invoice order.products.");
        }
    }

    private static OrderInfo mergeImmutableOrder(OrderInfo existing, OrderInfo incoming) {
        if (existing == null) {
            return incoming;
        }
        if (incoming == null) {
            return existing;
        }
        assertImmutableOrderCompatible(existing, incoming);
        return new OrderInfo(
                existing.externalId() != null ? existing.externalId() : incoming.externalId(),
                existing.amount() != null ? existing.amount() : incoming.amount(),
                existing.currency() != null ? existing.currency() : incoming.currency(),
                existing.network() != null ? existing.network() : incoming.network(),
                existing.clientId() != null ? existing.clientId() : incoming.clientId(),
                existing.priceId() != null ? existing.priceId() : incoming.priceId(),
                existing.products() != null ? existing.products() : incoming.products()
        );
    }

    private static void assertImmutableTerminalPaymentCompatible(
            PaymentInfo existing,
            PaymentInfo incoming,
            boolean allowLateReceiptFields
    ) {
        if (existing == null || incoming == null) {
            return;
        }
        if (existing.network() != null && incoming.network() != null
                && !existing.network().equals(incoming.network())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.network.");
        }
        if (existing.currency() != null && incoming.currency() != null
                && !existing.currency().equals(incoming.currency())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.currency.");
        }
        if (existing.chainId() != null && incoming.chainId() != null
                && !existing.chainId().equals(incoming.chainId())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.chain_id.");
        }
        if (existing.address() != null && incoming.address() != null
                && !existing.address().equals(incoming.address())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.address.");
        }
        if (existing.expected() != null && incoming.expected() != null
                && !existing.expected().equals(incoming.expected())) {
            throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.expected.");
        }
        if (!allowLateReceiptFields) {
            if (existing.paid() != null && incoming.paid() != null && !existing.paid().equals(incoming.paid())) {
                throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.paid.");
            }
            if (existing.fee() != null && incoming.fee() != null && !existing.fee().equals(incoming.fee())) {
                throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.fee.");
            }
            if (existing.net() != null && incoming.net() != null && !existing.net().equals(incoming.net())) {
                throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.net.");
            }
            if (existing.received() != null && incoming.received() != null
                    && !existing.received().equals(incoming.received())) {
                throw new PaymosApiException.PaymosStateException("Cannot mutate immutable terminal payment.received.");
            }
        }
    }

    private static PaymentInfo mergeLatePaymentReceipt(PaymentInfo existing, PaymentInfo incoming) {
        if (existing == null) {
            return incoming;
        }
        if (incoming == null) {
            return existing;
        }
        assertImmutableTerminalPaymentCompatible(existing, incoming, true);
        String mergedPaid;
        String mergedReceived;
        if (incoming.paid() != null && incoming.received() != null) {
            mergedPaid = incoming.paid();
            mergedReceived = incoming.received();
        } else if (incoming.paid() != null) {
            mergedPaid = incoming.paid();
            mergedReceived = incoming.paid();
        } else if (incoming.received() != null) {
            mergedPaid = incoming.received();
            mergedReceived = incoming.received();
        } else {
            mergedPaid = existing.paid();
            mergedReceived = existing.received();
        }
        return new PaymentInfo(
                existing.network() != null ? existing.network() : incoming.network(),
                existing.currency() != null ? existing.currency() : incoming.currency(),
                existing.chainId() != null ? existing.chainId() : incoming.chainId(),
                existing.address() != null ? existing.address() : incoming.address(),
                existing.contractAddress() != null ? existing.contractAddress() : incoming.contractAddress(),
                existing.expected() != null ? existing.expected() : incoming.expected(),
                mergedPaid,
                incoming.remaining() != null ? incoming.remaining() : existing.remaining(),
                incoming.fee() != null ? incoming.fee() : existing.fee(),
                incoming.net() != null ? incoming.net() : existing.net(),
                existing.exchangeRate() != null ? existing.exchangeRate() : incoming.exchangeRate(),
                mergedReceived,
                incoming.txHash() != null ? incoming.txHash() : existing.txHash(),
                incoming.transfers() != null ? incoming.transfers() : existing.transfers()
        );
    }

    private static void assertImmutableInvoiceDomainCompatible(
            InvoiceState existing,
            InvoiceState incoming,
            boolean allowLateReceiptFields
    ) {
        if (existing.projectId() != null && incoming.projectId() != null
                && !existing.projectId().equals(incoming.projectId())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice project_id during reconciliation.");
        }
        if (existing.externalOrderId() != null && incoming.externalOrderId() != null
                && !existing.externalOrderId().equals(incoming.externalOrderId())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice external_order_id during reconciliation.");
        }
        if (existing.externalOrderId() != null && incoming.order() != null && incoming.order().externalId() != null
                && !existing.externalOrderId().equals(incoming.order().externalId())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice external_order_id with mismatched order.external_id.");
        }
        if (existing.order() != null && existing.order().externalId() != null && incoming.externalOrderId() != null
                && !existing.order().externalId().equals(incoming.externalOrderId())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice order.external_id with mismatched external_order_id.");
        }
        if (existing.currency() != null && incoming.currency() != null
                && !existing.currency().equals(incoming.currency())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot replace invoice currency during reconciliation.");
        }
        if (existing.amount() != null && incoming.amount() != null
                && !existing.amount().equals(incoming.amount())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice amount during reconciliation.");
        }
        assertImmutableOrderCompatible(existing.order(), incoming.order());
        if (existing.currency() != null && incoming.order() != null && incoming.order().currency() != null
                && !existing.currency().equals(incoming.order().currency())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot replace invoice currency with mismatched order.currency.");
        }
        if (existing.amount() != null && incoming.order() != null && incoming.order().amount() != null
                && !existing.amount().equals(incoming.order().amount())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice amount with mismatched order.amount.");
        }
        if (existing.order() != null && existing.order().currency() != null && incoming.currency() != null
                && !existing.order().currency().equals(incoming.currency())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot replace invoice order.currency during reconciliation.");
        }
        if (existing.order() != null && existing.order().amount() != null && incoming.amount() != null
                && !existing.order().amount().equals(incoming.amount())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice order.amount during reconciliation.");
        }
        if (existing.expiresAt() != null && incoming.expiresAt() != null
                && !existing.expiresAt().equals(incoming.expiresAt())) {
            throw new PaymosApiException.PaymosStateException(
                    "Cannot mutate immutable invoice expires_at.");
        }
        if (existing.status().isTerminal()) {
            assertImmutableTerminalPaymentCompatible(existing.payment(), incoming.payment(), allowLateReceiptFields);
        }
    }

    // -------------------------------------------------------------------------
    // Internal parsing utilities
    // -------------------------------------------------------------------------

    private static List<TransferInfo> normalizePaymentTransfers(Object rawTransfers) {
        if (rawTransfers == null) {
            return null;
        }
        if (!(rawTransfers instanceof List<?> list)) {
            throw new PaymosApiException.PaymosStateException("Invoice payment.transfers must be an array.");
        }
        if (list.size() > MAX_PAYMENT_TRANSFERS) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice payment.transfers exceeded maximum allowed entries.");
        }
        List<TransferInfo> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new PaymosApiException.PaymosStateException(
                        "Each invoice payment transfer must be a plain object.");
            }
            String txHash = normalizeOptionalSafeString(m.get("tx_hash"), 256);
            if (txHash == null) {
                throw new PaymosApiException.PaymosStateException("Invoice payment transfer is missing valid tx_hash.");
            }
            Object rawAmt = m.get("amount");
            if (!isCanonicalNonNegativeDecimal18(rawAmt)) {
                throw new PaymosApiException.PaymosStateException(
                        "Invoice payment transfer amount must be a canonical non-negative decimal string.");
            }
            String status = normalizeOptionalSafeString(m.get("status"), 64);
            if (status == null) {
                throw new PaymosApiException.PaymosStateException("Invoice payment transfer is missing valid status.");
            }
            Long createdAt = strictOptionalUnixSeconds(m.get("created_at"), "transfers[].created_at");
            Long confirmedAt = strictOptionalUnixSeconds(m.get("confirmed_at"), "transfers[].confirmed_at");
            Long reqConf = asStrictInteger(m.get("required_confirmations"));
            Integer requiredConfirmations = (reqConf != null && reqConf >= 0L && reqConf <= Integer.MAX_VALUE)
                    ? reqConf.intValue()
                    : null;
            Long estConfAt = strictOptionalUnixSeconds(
                    m.get("estimated_confirmation_at"), "transfers[].estimated_confirmation_at");
            String explorerUrl = normalizeOptionalHttpsUrl(m.get("explorer_url"), "explorer_url");
            out.add(new TransferInfo(
                    txHash, (String) rawAmt, status, createdAt, confirmedAt,
                    requiredConfirmations, estConfAt, explorerUrl
            ));
        }
        return Collections.unmodifiableList(out);
    }

    private static String parseOptionalNonNeg18(String field, Object value) {
        if (value == null) {
            return null;
        }
        if (!isCanonicalNonNegativeDecimal18(value)) {
            throw new PaymosApiException.PaymosStateException(
                    "Invoice payment." + field + " must be a canonical non-negative decimal string (up to 18 decimals).");
        }
        return (String) value;
    }

    private static String validateOptionalCheckoutUrl(Object rawUrl, String invoiceId) {
        if (rawUrl == null) {
            return null;
        }
        if (!(rawUrl instanceof String url)) {
            throw new PaymosApiException.PaymosStateException("Hosted checkout URL must be a string.");
        }
        try {
            return PaymosCheckoutUrl.validateCheckoutUrl(url, invoiceId);
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException.PaymosStateException("Invalid Paymos hosted checkout URL.");
        }
    }

    private static String normalizeOptionalHttpsUrl(Object value, String fieldName) {
        if (value == null) {
            return null;
        }
        if (!(value instanceof String s)
                || s.isEmpty()
                || s.length() > 2_048
                || !s.startsWith("https://")
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(s)
                || PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsAnchoredSecretPrefix(s)
                || !PaymosRedactor.redactSecrets(s).equals(s)) {
            throw new PaymosApiException.PaymosStateException(fieldName + " must be a valid https:// URL or null.");
        }
        return s;
    }

    private static String normalizeOptionalSafeString(Object value, int maxLen) {
        if (!(value instanceof String s)) {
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

    private static String normalizeOptionalWidgetSafeString(Object value, int maxLen) {
        if (!(value instanceof String s)) {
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

    private static boolean containsDisallowedMultilineControl(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x08 || c == 0x0B || c == 0x0C
                    || (c >= 0x0E && c <= 0x1F)
                    || (c >= 0x7F && c <= 0x9F)
                    || c == 0x2028 || c == 0x2029) {
                return true;
            }
        }
        return false;
    }

    static Long asStrictInteger(Object value) {
        if (value instanceof Long l) {
            return l;
        }
        if (value instanceof Integer i) {
            return i.longValue();
        }
        return null;
    }

    static Long optionalUnixSeconds(Object value) {
        Long num = asStrictInteger(value);
        if (num == null || num < 1L || num > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return null;
        }
        return num;
    }

    static Long strictOptionalUnixSeconds(Object value, String fieldName) {
        if (value == null) {
            return null;
        }
        Long num = optionalUnixSeconds(value);
        if (num == null) {
            throw new PaymosApiException.PaymosStateException(
                    fieldName + " must be a strict positive Unix timestamp in seconds.");
        }
        return num;
    }

    private static Long maxNullable(Long a, Long b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Math.max(a, b);
    }

    private static Long minNullable(Long a, Long b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Math.min(a, b);
    }
}
