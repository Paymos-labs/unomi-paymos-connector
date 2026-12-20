package io.paymos.unomi;

import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosInvoiceReconciler;
import io.paymos.unomi.core.PaymosRedactor;
import io.paymos.unomi.core.PaymosWebhookVerifier;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.apache.unomi.api.CustomItem;
import org.apache.unomi.api.Event;
import org.apache.unomi.api.Profile;
import org.apache.unomi.api.Session;

/**
 * Maps verified Paymos webhook envelopes into canonical, sanitized Apache Unomi {@link Event}
 * and {@link CustomItem} instances ({@code eventType = "paymosPayment"}).
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Deterministic {@code itemId} partitioned by environment
 *       ({@code paymos:<live|sandbox>:<event_id>}) for idempotent Unomi ingestion.</li>
 *   <li>Immutable sanitized order, payment, channel deposit, withdrawal, and refund summaries
 *       attached to both {@link Event#getProperties()} and the {@link CustomItem} target.</li>
 *   <li>Zero secrets or raw PII: API keys, signing secrets, webhook secrets, wallet addresses,
 *       sender addresses, authorization headers, and raw webhook JSON bodies are never copied
 *       into Unomi events or custom items.</li>
 * </ul>
 */
public final class PaymosUnomiEventMapper {

    /** Canonical Apache Unomi {@code eventType} emitted for verified Paymos webhooks. */
    public static final String EVENT_TYPE = "paymosPayment";

    /** Default Apache Unomi event scope when none is explicitly configured. */
    public static final String DEFAULT_SCOPE = "paymos";

    /** Custom item type assigned to the webhook event {@link Event#getSource()}. */
    public static final String SOURCE_ITEM_TYPE = "paymosWebhook";

    /** Custom item type assigned to the payment resource {@link Event#getTarget()}. */
    public static final String TARGET_ITEM_TYPE = "paymosResource";

    /** Event property key for the canonical Paymos webhook {@code event_id}. */
    public static final String PROP_EVENT_ID = "paymosEventId";
    /** Event property key for the canonical Paymos webhook {@code event_type}. */
    public static final String PROP_EVENT_TYPE = "paymosEventType";
    /** Event property key for the Paymos resource category ({@code invoice}, {@code payment_channel}, {@code withdrawal}, {@code refund}). */
    public static final String PROP_RESOURCE_CATEGORY = "paymosResourceCategory";
    /** Event property key for the canonical Paymos resource ID ({@code inv_*}, {@code pcd_*}, {@code wdr_*}). */
    public static final String PROP_RESOURCE_ID = "paymosResourceId";
    /** Event property key for the canonical Paymos {@code inv_*} invoice ID. */
    public static final String PROP_INVOICE_ID = "paymosInvoiceId";
    /** Event property key for the merchant {@code external_order_id}. */
    public static final String PROP_EXTERNAL_ORDER_ID = "paymosExternalOrderId";
    /** Event property key for the Paymos {@code prj_*} project ID. */
    public static final String PROP_PROJECT_ID = "paymosProjectId";
    /** Event property key for the Paymos Payment Channel ID. */
    public static final String PROP_PAYMENT_CHANNEL_ID = "paymosPaymentChannelId";
    /** Event property key for the Payment Channel deposit ID. */
    public static final String PROP_DEPOSIT_ID = "paymosDepositId";
    /** Event property key for the Paymos withdrawal ID. */
    public static final String PROP_WITHDRAWAL_ID = "paymosWithdrawalId";
    /** Event property key for the Paymos refund ID. */
    public static final String PROP_REFUND_ID = "paymosRefundId";
    /** Event property key for the Paymos refund mode ({@code full} or {@code overpayment}). */
    public static final String PROP_REFUND_MODE = "paymosRefundMode";
    /** Event property key for the canonical lowercase Paymos wire status. */
    public static final String PROP_STATUS = "paymosStatus";
    /** Event property key for strict terminal finality flag ({@code is_final}). */
    public static final String PROP_IS_FINAL = "paymosIsFinal";
    /** Event property key for strict sandbox environment flag ({@code is_test}). */
    public static final String PROP_IS_TEST = "paymosIsTest";
    /** Event property key for partition environment name ({@code live} or {@code sandbox}). */
    public static final String PROP_ENVIRONMENT = "paymosEnvironment";
    /** Event property key for the crypto settlement currency code. */
    public static final String PROP_CURRENCY = "paymosCurrency";
    /** Event property key for the order currency code (fiat or crypto). */
    public static final String PROP_ORDER_CURRENCY = "paymosOrderCurrency";
    /** Event property key for the canonical decimal order amount string. */
    public static final String PROP_ORDER_AMOUNT = "paymosOrderAmount";
    /** Event property key for the canonical decimal payment/deposit/payout amount string. */
    public static final String PROP_PAYMENT_AMOUNT = "paymosPaymentAmount";
    /** Event property key for the canonical Paymos blockchain network code. */
    public static final String PROP_NETWORK = "paymosNetwork";
    /** Event property key for the canonical signed integer {@code chain_id}. */
    public static final String PROP_CHAIN_ID = "paymosChainId";
    /** Event property key for the webhook {@code occurred_at} Unix timestamp in seconds. */
    public static final String PROP_OCCURRED_AT = "paymosOccurredAt";
    /** Event property key for the monotonic resource {@code updated_at} Unix timestamp in seconds. */
    public static final String PROP_UPDATED_AT = "paymosUpdatedAt";
    /** Event property key for late-payment indicator ({@code true} on {@code invoice.paid_late}). */
    public static final String PROP_PAID_LATE = "paymosPaidLate";
    /** Event property key for late-payment timestamp ({@code paid_late_at}). */
    public static final String PROP_PAID_LATE_AT = "paymosPaidLateAt";
    /** Event property key for the lowercase hex SHA-256 of the verified webhook payload bytes. */
    public static final String PROP_PAYLOAD_SHA256 = "paymosPayloadSha256";

    private static final Pattern SAFE_SCOPE_PATTERN = Pattern.compile("\\A[A-Za-z0-9._-]{1,64}\\z");

    private PaymosUnomiEventMapper() {
    }

    /**
     * Converts a verified Paymos webhook event into a canonical Apache Unomi {@link Event}.
     *
     * @param verified verified webhook envelope from {@link PaymosWebhookVerifier}
     * @param profile target Apache Unomi {@link Profile} (may be {@code null} if resolved downstream)
     * @param scope Apache Unomi scope (defaults to {@value #DEFAULT_SCOPE} when {@code null})
     * @return canonical sanitized Apache Unomi {@link Event}
     */
    public static Event toUnomiEvent(
            PaymosWebhookVerifier.VerifiedWebhookEvent verified,
            Profile profile,
            String scope
    ) {
        return toUnomiEvent(verified, null, profile, null, scope);
    }

    /**
     * Converts a verified Paymos webhook event and optional reconciled invoice state into a
     * canonical Apache Unomi {@link Event} with sanitized {@link CustomItem} source and target.
     *
     * @param verified verified webhook envelope from {@link PaymosWebhookVerifier}
     * @param reconciledInvoice optional reconciled {@link PaymosInvoiceReconciler.InvoiceState}
     * @param profile target Apache Unomi {@link Profile} (may be {@code null})
     * @param session optional Apache Unomi {@link Session} (may be {@code null})
     * @param scope Apache Unomi scope (defaults to {@value #DEFAULT_SCOPE} when {@code null})
     * @return canonical sanitized Apache Unomi {@link Event}
     */
    public static Event toUnomiEvent(
            PaymosWebhookVerifier.VerifiedWebhookEvent verified,
            PaymosInvoiceReconciler.InvoiceState reconciledInvoice,
            Profile profile,
            Session session,
            String scope
    ) {
        Objects.requireNonNull(verified, "verified");
        String resolvedScope = validateScope(scope);
        String env = verified.environmentName();
        String deterministicItemId = "paymos:" + env + ":" + verified.eventId();

        Map<String, Object> data = verified.data();
        Map<String, Object> props = new LinkedHashMap<>();
        props.put(PROP_EVENT_ID, verified.eventId());
        props.put(PROP_EVENT_TYPE, verified.eventType());
        props.put(PROP_IS_TEST, verified.isTest());
        props.put(PROP_ENVIRONMENT, env);
        props.put(PROP_OCCURRED_AT, verified.occurredAt());
        props.put(PROP_PAYLOAD_SHA256, verified.payloadSha256());

        String category = classifyResourceCategory(verified.eventType(), data);
        props.put(PROP_RESOURCE_CATEGORY, category);

        String resourceId;
        if ("invoice".equals(category)) {
            resourceId = populateInvoiceProperties(verified, reconciledInvoice, data, props);
        } else if ("payment_channel".equals(category)) {
            resourceId = populateDepositProperties(verified, data, props);
        } else if ("refund".equals(category) || "withdrawal".equals(category)) {
            resourceId = populateWithdrawalOrRefundProperties(verified, category, data, props);
        } else {
            resourceId = verified.eventId();
            props.put(PROP_RESOURCE_ID, resourceId);
            props.put(PROP_UPDATED_AT, verified.occurredAt());
        }

        // Fail-closed secret check across all mapped Unomi properties
        assertNoSecretLeakInMappedProperties(props);

        CustomItem source = new CustomItem("paymos-webhook-" + env, SOURCE_ITEM_TYPE);
        source.setCustomItemType(SOURCE_ITEM_TYPE);
        source.setScope(resolvedScope);
        Map<String, Object> sourceProps = new LinkedHashMap<>();
        sourceProps.put("provider", "paymos");
        sourceProps.put("environment", env);
        sourceProps.put("isTest", verified.isTest());
        sourceProps.put("schemaVersion", verified.version());
        source.setProperties(Collections.unmodifiableMap(sourceProps));

        CustomItem target = new CustomItem("paymos:" + env + ":" + category + ":" + resourceId, TARGET_ITEM_TYPE);
        target.setCustomItemType(TARGET_ITEM_TYPE);
        target.setScope(resolvedScope);
        target.setProperties(Collections.unmodifiableMap(new LinkedHashMap<>(props)));

        Date timestamp = Date.from(Instant.ofEpochSecond(verified.occurredAt()));
        Event unomiEvent = new Event();
        unomiEvent.setItemId(deterministicItemId);
        unomiEvent.setEventType(EVENT_TYPE);
        unomiEvent.setScope(resolvedScope);
        unomiEvent.setSource(source);
        unomiEvent.setTarget(target);
        unomiEvent.setTimeStamp(timestamp);
        if (session != null) {
            unomiEvent.setSession(session);
            unomiEvent.setSessionId(session.getItemId());
        }
        if (profile != null) {
            unomiEvent.setProfile(profile);
            unomiEvent.setProfileId(profile.getItemId());
        }
        unomiEvent.setPersistent(true);
        unomiEvent.setProperties(Collections.unmodifiableMap(props));
        return unomiEvent;
    }

    /**
     * Validates an Apache Unomi scope string.
     *
     * @param scope candidate scope (or {@code null} for {@value #DEFAULT_SCOPE})
     * @return validated scope string
     */
    public static String validateScope(String scope) {
        if (scope == null || scope.isEmpty()) {
            return DEFAULT_SCOPE;
        }
        if (!SAFE_SCOPE_PATTERN.matcher(scope).matches()
                || PaymosRedactor.containsAnchoredSecretPrefix(scope)) {
            throw new IllegalArgumentException(
                    "Apache Unomi scope must match ^[A-Za-z0-9._-]{1,64}$ without credential prefixes.");
        }
        return scope;
    }

    private static String classifyResourceCategory(String eventType, Map<String, Object> data) {
        if (eventType.startsWith("invoice.")) {
            return "invoice";
        }
        if (eventType.startsWith("payment_channel.deposit.")) {
            return "payment_channel";
        }
        if (eventType.startsWith("withdrawal.") || eventType.startsWith("refund.")) {
            boolean isRefund = eventType.startsWith("refund.")
                    || "refund".equals(data.get("type"))
                    || data.get("mode") != null
                    || data.get("invoice_id") != null;
            return isRefund ? "refund" : "withdrawal";
        }
        return "custom";
    }

    private static String populateInvoiceProperties(
            PaymosWebhookVerifier.VerifiedWebhookEvent verified,
            PaymosInvoiceReconciler.InvoiceState reconciled,
            Map<String, Object> data,
            Map<String, Object> props
    ) {
        String invoiceId = reconciled != null
                ? reconciled.invoiceId()
                : safeScalar(data.get("invoice_id"), 128, false);
        if (invoiceId == null) {
            throw new IllegalArgumentException("Invoice webhook event is missing canonical invoice_id.");
        }
        props.put(PROP_RESOURCE_ID, invoiceId);
        props.put(PROP_INVOICE_ID, invoiceId);

        String status = reconciled != null
                ? reconciled.status().wireValue()
                : resolveInvoiceStatus(verified.eventType(), data);
        if (status != null) {
            props.put(PROP_STATUS, status);
        }

        Boolean isFinal = reconciled != null
                ? reconciled.isFinal()
                : resolveInvoiceIsFinal(verified.eventType(), data);
        if (isFinal != null) {
            props.put(PROP_IS_FINAL, isFinal);
        }

        String projectId = reconciled != null
                ? reconciled.projectId()
                : safeScalar(data.get("project_id"), 128, false);
        putIfNotNull(props, PROP_PROJECT_ID, projectId);

        String extOrderId = reconciled != null
                ? reconciled.externalOrderId()
                : resolveInvoiceExternalOrderId(data);
        putIfNotNull(props, PROP_EXTERNAL_ORDER_ID, extOrderId);

        String orderCurrency = reconciled != null && reconciled.order() != null && reconciled.order().currency() != null
                ? reconciled.order().currency()
                : (reconciled != null ? reconciled.currency() : resolveInvoiceOrderCurrency(data));
        String orderAmount = reconciled != null && reconciled.order() != null && reconciled.order().amount() != null
                ? reconciled.order().amount()
                : (reconciled != null ? reconciled.amount() : resolveInvoiceOrderAmount(data));
        putIfNotNull(props, PROP_ORDER_CURRENCY, orderCurrency);
        putIfNotNull(props, PROP_ORDER_AMOUNT, orderAmount);

        String payCurrency = null;
        String payNetwork = null;
        Long chainId = null;
        String payAmount = null;
        if (reconciled != null && reconciled.payment() != null) {
            PaymosInvoiceReconciler.PaymentInfo p = reconciled.payment();
            payCurrency = p.currency();
            payNetwork = p.network();
            chainId = p.chainId();
            payAmount = p.paid() != null ? p.paid() : (p.received() != null ? p.received() : p.expected());
        } else if (data.get("payment") instanceof Map<?, ?> pMap) {
            payCurrency = safeScalar(pMap.get("currency"), 16, false);
            payNetwork = safeScalar(pMap.get("network"), 32, false);
            chainId = asLong(pMap.get("chain_id"));
            payAmount = firstNonNull(
                    safeScalar(pMap.get("paid"), 39, false),
                    safeScalar(pMap.get("received"), 39, false),
                    safeScalar(pMap.get("expected"), 39, false));
        }

        putIfNotNull(props, PROP_CURRENCY, payCurrency != null ? payCurrency : orderCurrency);
        putIfNotNull(props, PROP_NETWORK, payNetwork);
        putIfNotNull(props, PROP_CHAIN_ID, chainId);
        putIfNotNull(props, PROP_PAYMENT_AMOUNT, payAmount != null ? payAmount : orderAmount);

        boolean paidLate = "invoice.paid_late".equals(verified.eventType())
                || Boolean.TRUE.equals(data.get("paid_late"))
                || (reconciled != null && reconciled.paidLateAt() != null);
        if (paidLate) {
            props.put(PROP_PAID_LATE, Boolean.TRUE);
            Long lateAt = reconciled != null && reconciled.paidLateAt() != null
                    ? reconciled.paidLateAt()
                    : (asLong(data.get("paid_late_at")) != null ? asLong(data.get("paid_late_at")) : verified.occurredAt());
            props.put(PROP_PAID_LATE_AT, lateAt);
        }

        long updatedAt = verified.occurredAt();
        if (reconciled != null && reconciled.updatedAt() != null) {
            updatedAt = Math.max(updatedAt, reconciled.updatedAt());
        } else if (asLong(data.get("updated_at")) != null) {
            updatedAt = Math.max(updatedAt, asLong(data.get("updated_at")));
        }
        props.put(PROP_UPDATED_AT, updatedAt);
        return invoiceId;
    }

    private static String populateDepositProperties(
            PaymosWebhookVerifier.VerifiedWebhookEvent verified,
            Map<String, Object> data,
            Map<String, Object> props
    ) {
        String depositId = firstNonNull(
                safeScalar(data.get("id"), 128, false),
                safeScalar(data.get("deposit_id"), 128, false));
        if (depositId == null) {
            depositId = verified.eventId();
        }
        props.put(PROP_RESOURCE_ID, depositId);
        props.put(PROP_DEPOSIT_ID, depositId);

        String status = safeScalar(data.get("status"), 32, false);
        if (status == null) {
            status = switch (verified.eventType()) {
                case "payment_channel.deposit.confirmed" -> "confirmed";
                case "payment_channel.deposit.reorged" -> "reorged";
                default -> "confirming";
            };
        }
        props.put(PROP_STATUS, status);
        props.put(PROP_IS_FINAL, "confirmed".equals(status));

        putIfNotNull(props, PROP_PAYMENT_CHANNEL_ID, safeScalar(data.get("payment_channel_id"), 128, false));
        putIfNotNull(props, PROP_PROJECT_ID, safeScalar(data.get("project_id"), 128, false));
        putIfNotNull(props, PROP_EXTERNAL_ORDER_ID, safeScalar(data.get("payment_channel_external_id"), 128, true));
        putIfNotNull(props, PROP_CURRENCY, safeScalar(data.get("currency"), 16, false));
        putIfNotNull(props, PROP_NETWORK, safeScalar(data.get("network"), 32, false));
        putIfNotNull(props, PROP_CHAIN_ID, asLong(data.get("chain_id")));

        String gross = firstNonNull(
                safeScalar(data.get("gross"), 39, false),
                safeScalar(data.get("amount"), 39, false));
        putIfNotNull(props, PROP_PAYMENT_AMOUNT, gross);

        long updatedAt = verified.occurredAt();
        Long ts = firstNonNullLong(asLong(data.get("updated_at")), asLong(data.get("confirmed_at")));
        if (ts != null) {
            updatedAt = Math.max(updatedAt, ts);
        }
        props.put(PROP_UPDATED_AT, updatedAt);
        return depositId;
    }

    private static String populateWithdrawalOrRefundProperties(
            PaymosWebhookVerifier.VerifiedWebhookEvent verified,
            String category,
            Map<String, Object> data,
            Map<String, Object> props
    ) {
        String wdId = firstNonNull(
                safeScalar(data.get("withdrawal_id"), 128, false),
                safeScalar(data.get("id"), 128, false));
        if (wdId == null) {
            wdId = verified.eventId();
        }
        props.put(PROP_RESOURCE_ID, wdId);
        props.put(PROP_WITHDRAWAL_ID, wdId);
        if ("refund".equals(category)) {
            props.put(PROP_REFUND_ID, wdId);
            putIfNotNull(props, PROP_INVOICE_ID, safeScalar(data.get("invoice_id"), 128, false));
            putIfNotNull(props, PROP_REFUND_MODE, safeScalar(data.get("mode"), 32, false));
        }

        String status = safeScalar(data.get("status"), 32, false);
        if (status == null) {
            status = switch (verified.eventType()) {
                case "withdrawal.created" -> "created";
                case "withdrawal.completed", "refund.completed" -> "completed";
                case "withdrawal.failed", "refund.failed" -> "failed";
                case "withdrawal.cancelled", "refund.cancelled" -> "cancelled";
                case "withdrawal.completion_rewound" -> "signed";
                default -> "pending_review";
            };
        }
        props.put(PROP_STATUS, status);
        props.put(PROP_IS_FINAL, PaymosCatalog.isTerminalWithdrawalStatus(status));

        putIfNotNull(props, PROP_PROJECT_ID, safeScalar(data.get("project_id"), 128, false));
        putIfNotNull(props, PROP_EXTERNAL_ORDER_ID, safeScalar(data.get("external_order_id"), 200, true));
        putIfNotNull(props, PROP_CURRENCY, safeScalar(data.get("currency"), 16, false));
        putIfNotNull(props, PROP_NETWORK, safeScalar(data.get("network"), 32, false));
        putIfNotNull(props, PROP_CHAIN_ID, asLong(data.get("chain_id")));
        putIfNotNull(props, PROP_PAYMENT_AMOUNT, safeScalar(data.get("amount"), 39, false));

        long updatedAt = verified.occurredAt();
        Long ts = firstNonNullLong(
                asLong(data.get("updated_at")),
                asLong(data.get("completed_at")),
                asLong(data.get("failed_at")),
                asLong(data.get("cancelled_at")));
        if (ts != null) {
            updatedAt = Math.max(updatedAt, ts);
        }
        props.put(PROP_UPDATED_AT, updatedAt);
        return wdId;
    }

    private static String resolveInvoiceStatus(String eventType, Map<String, Object> data) {
        String raw = safeScalar(data.get("status"), 32, false);
        if (raw != null) {
            return raw;
        }
        return switch (eventType) {
            case "invoice.awaiting_payment" -> "awaiting_payment";
            case "invoice.confirming" -> "confirming";
            case "invoice.underpaid_waiting" -> "underpaid_waiting";
            case "invoice.paid" -> "paid";
            case "invoice.paid_over" -> "paid_over";
            case "invoice.underpaid" -> "underpaid";
            case "invoice.expired", "invoice.paid_late" -> "expired";
            case "invoice.cancelled" -> "cancelled";
            default -> null;
        };
    }

    private static Boolean resolveInvoiceIsFinal(String eventType, Map<String, Object> data) {
        if (data.get("is_final") instanceof Boolean b) {
            return b;
        }
        if ("invoice.paid_late".equals(eventType)) {
            return Boolean.TRUE;
        }
        String status = resolveInvoiceStatus(eventType, data);
        PaymosCatalog.InvoiceStatus parsed = PaymosCatalog.InvoiceStatus.fromWireValue(status);
        return parsed != null ? parsed.isTerminal() : null;
    }

    private static String resolveInvoiceExternalOrderId(Map<String, Object> data) {
        String top = safeScalar(data.get("external_order_id"), 128, true);
        if (top != null) {
            return top;
        }
        if (data.get("order") instanceof Map<?, ?> order) {
            return safeScalar(order.get("external_id"), 128, true);
        }
        return null;
    }

    private static String resolveInvoiceOrderCurrency(Map<String, Object> data) {
        String top = safeScalar(data.get("currency"), 16, false);
        if (top != null) {
            return top;
        }
        if (data.get("order") instanceof Map<?, ?> order) {
            return safeScalar(order.get("currency"), 16, false);
        }
        return null;
    }

    private static String resolveInvoiceOrderAmount(Map<String, Object> data) {
        String top = safeScalar(data.get("amount"), 39, false);
        if (top != null) {
            return top;
        }
        if (data.get("order") instanceof Map<?, ?> order) {
            return safeScalar(order.get("amount"), 39, false);
        }
        return null;
    }

    private static String safeScalar(Object raw, int maxLen, boolean allowWidgetToken) {
        if (!(raw instanceof String s)) {
            return null;
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()
                || trimmed.length() > maxLen
                || PaymosRedactor.containsControlChar(trimmed)
                || PaymosRedactor.containsUnpairedSurrogate(trimmed)) {
            return null;
        }
        if (allowWidgetToken) {
            if (PaymosRedactor.containsNonWidgetSecretPrefix(trimmed)
                    || !PaymosRedactor.isCleanAllowingWidgetToken(trimmed)) {
                return null;
            }
        } else {
            if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)
                    || !PaymosRedactor.redactSecrets(trimmed).equals(trimmed)) {
                return null;
            }
        }
        return trimmed;
    }

    private static void assertNoSecretLeakInMappedProperties(Map<String, Object> props) {
        for (Map.Entry<String, Object> e : props.entrySet()) {
            String key = e.getKey();
            if (PaymosRedactor.isSensitiveObjectKey(key)) {
                throw new IllegalStateException("Sensitive property key \"" + key + "\" is forbidden in Unomi events.");
            }
            Object val = e.getValue();
            if (val instanceof String s) {
                boolean allowWidget = PROP_EXTERNAL_ORDER_ID.equals(key);
                boolean ok = allowWidget
                        ? (!PaymosRedactor.containsNonWidgetSecretPrefix(s)
                                && PaymosRedactor.isCleanAllowingWidgetToken(s))
                        : (!PaymosRedactor.containsAnchoredSecretPrefix(s)
                                && PaymosRedactor.redactSecrets(s).equals(s));
                if (!ok) {
                    throw new IllegalStateException("Credential or secret detected while mapping Unomi event property.");
                }
            }
        }
    }

    private static void putIfNotNull(Map<String, Object> map, String key, Object value) {
        if (value != null) {
            map.put(key, value);
        }
    }

    private static Long asLong(Object raw) {
        if (raw instanceof Long l) {
            return l;
        }
        if (raw instanceof Integer i) {
            return i.longValue();
        }
        return null;
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    private static Long firstNonNullLong(Long... values) {
        for (Long v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }
}
