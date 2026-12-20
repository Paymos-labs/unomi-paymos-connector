package io.paymos.unomi;

import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosRedactor;
import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.apache.unomi.api.Event;
import org.apache.unomi.api.Profile;
import org.apache.unomi.api.actions.Action;
import org.apache.unomi.api.actions.ActionExecutor;
import org.apache.unomi.api.services.EventService;

/**
 * Genuine Apache Unomi {@link ActionExecutor} ({@code actionExecutorId = "paymosRecordPaymentAction"})
 * mapping verified {@code paymosPayment} events onto Apache Unomi {@link Profile} conversion
 * properties.
 *
 * <p>Security and state invariants:
 * <ul>
 *   <li><strong>Strict live vs. sandbox ({@code is_test}) partition isolation:</strong> sandbox
 *       events ({@code paymosIsTest == true}) NEVER mutate live profile conversion counters
 *       ({@code paymosPaidCount}, {@code paymosPaidLateCount}, {@code paymosLastInvoiceId},
 *       {@code paymosLastPaymentStatus}, {@code paymosUpdatedAt}). By default
 *       ({@code allowSandboxProfileUpdates = false}), sandbox events return
 *       {@link EventService#NO_CHANGE}; when explicitly opted in via action parameter
 *       {@code allowSandboxProfileUpdates = true}, sandbox metrics are written ONLY to isolated
 *       {@code paymosSandbox*} properties.</li>
 *   <li><strong>Monotonic timestamps &amp; idempotent conversion counting:</strong> duplicate
 *       {@code paymosLastEventId} values and stale events with regressive {@code paymosUpdatedAt}
 *       return {@link EventService#NO_CHANGE}. Bounded deduplication sets stored in
 *       {@link Profile#getSystemProperties()} prevent double-counting {@code paymosPaidCount} or
 *       {@code paymosPaidLateCount} across retries.</li>
 *   <li><strong>Zero secrets or PII in profiles:</strong> API keys, signing secrets, webhook
 *       secrets, wallet private keys, authorization headers, and raw PII strings are rejected
 *       fail-closed before any profile mutation.</li>
 * </ul>
 */
public final class PaymosRecordPaymentActionExecutor implements ActionExecutor {

    /** Registered OSGi {@code actionExecutorId} matching {@code blueprint.xml} and CXS metadata. */
    public static final String ACTION_EXECUTOR_ID = "paymosRecordPaymentAction";

    /** Action parameter allowing sandbox events to write to isolated {@code paymosSandbox*} properties. */
    public static final String PARAM_ALLOW_SANDBOX_UPDATES = "allowSandboxProfileUpdates";

    /** Live profile property: last Paymos invoice ID ({@code inv_*}). */
    public static final String PROFILE_LAST_INVOICE_ID = "paymosLastInvoiceId";
    /** Live profile property: last Paymos payment/deposit status. */
    public static final String PROFILE_LAST_PAYMENT_STATUS = "paymosLastPaymentStatus";
    /** Live profile property: count of distinct settled live conversions (paid invoices + confirmed channel deposits). */
    public static final String PROFILE_PAID_COUNT = "paymosPaidCount";
    /** Live profile property: count of distinct live late payments ({@code invoice.paid_late}). */
    public static final String PROFILE_PAID_LATE_COUNT = "paymosPaidLateCount";
    /** Live profile property: last late-payment Unix timestamp seconds. */
    public static final String PROFILE_LAST_PAID_LATE_AT = "paymosLastPaidLateAt";
    /** Live profile property: last currency code (crypto or fiat). */
    public static final String PROFILE_LAST_CURRENCY = "paymosLastCurrency";
    /** Live profile property: last blockchain network code. */
    public static final String PROFILE_LAST_NETWORK = "paymosLastNetwork";
    /** Live profile property: last canonical decimal order/payment amount string. */
    public static final String PROFILE_LAST_ORDER_AMOUNT = "paymosLastOrderAmount";
    /** Live profile property: environment flag ({@code false} for live partition). */
    public static final String PROFILE_IS_TEST = "paymosIsTest";
    /** Live profile property: last processed Paymos {@code event_id}. */
    public static final String PROFILE_LAST_EVENT_ID = "paymosLastEventId";
    /** Live profile property: last processed Paymos {@code event_type}. */
    public static final String PROFILE_LAST_EVENT_TYPE = "paymosLastEventType";
    /** Live profile property: monotonic Unix timestamp in seconds ({@code Long}). */
    public static final String PROFILE_UPDATED_AT = "paymosUpdatedAt";
    /** Live profile property: last Payment Channel deposit ID ({@code pcd_*}). */
    public static final String PROFILE_LAST_DEPOSIT_ID = "paymosLastDepositId";
    /** Live profile property: indicates last channel deposit event was a chain reorg. */
    public static final String PROFILE_LAST_DEPOSIT_REORGED = "paymosLastDepositReorged";
    /** Live profile property: last withdrawal ID ({@code wdr_*}). */
    public static final String PROFILE_LAST_WITHDRAWAL_ID = "paymosLastWithdrawalId";
    /** Live profile property: last withdrawal status. */
    public static final String PROFILE_LAST_WITHDRAWAL_STATUS = "paymosLastWithdrawalStatus";
    /** Live profile property: indicates last withdrawal event was a completion rewind ({@code signed}). */
    public static final String PROFILE_LAST_WITHDRAWAL_REWOUND = "paymosLastWithdrawalRewound";
    /** Live profile property: last refund ID. */
    public static final String PROFILE_LAST_REFUND_ID = "paymosLastRefundId";
    /** Live profile property: last refund status. */
    public static final String PROFILE_LAST_REFUND_STATUS = "paymosLastRefundStatus";

    /** Isolated sandbox profile property: last sandbox {@code event_id}. */
    public static final String SANDBOX_LAST_EVENT_ID = "paymosSandboxLastEventId";
    /** Isolated sandbox profile property: last sandbox {@code event_type}. */
    public static final String SANDBOX_LAST_EVENT_TYPE = "paymosSandboxLastEventType";
    /** Isolated sandbox profile property: last sandbox status. */
    public static final String SANDBOX_LAST_STATUS = "paymosSandboxLastStatus";
    /** Isolated sandbox profile property: total sandbox Paymos events observed. */
    public static final String SANDBOX_EVENT_COUNT = "paymosSandboxEventCount";
    /** Isolated sandbox profile property: monotonic sandbox Unix timestamp in seconds. */
    public static final String SANDBOX_UPDATED_AT = "paymosSandboxUpdatedAt";

    private static final String SYS_COUNTED_PAID_RESOURCES = "paymosCountedPaidResources";
    private static final String SYS_COUNTED_PAID_LATE_RESOURCES = "paymosCountedPaidLateResources";
    private static final String SYS_FINALIZED_DEPOSITS = "paymosFinalizedDeposits";
    private static final int MAX_DEDUP_IDS = 500;
    private static final int MAX_SECRET_SCAN_DEPTH = 16;

    /** Creates a new {@link PaymosRecordPaymentActionExecutor}. */
    public PaymosRecordPaymentActionExecutor() {
    }

    @Override
    public int execute(Action action, Event event) {
        if (event == null || event.getProfile() == null) {
            return EventService.NO_CHANGE;
        }
        if (!PaymosUnomiEventMapper.EVENT_TYPE.equals(event.getEventType())) {
            return EventService.NO_CHANGE;
        }
        Map<String, Object> props = event.getProperties();
        if (props == null || props.isEmpty()) {
            return EventService.NO_CHANGE;
        }

        // Fail closed if ANY property key or string value contains secrets/credentials
        if (containsAnyDisallowedSecret(props)) {
            return EventService.NO_CHANGE;
        }

        Object rawIsTest = props.get(PaymosUnomiEventMapper.PROP_IS_TEST);
        if (!(rawIsTest instanceof Boolean isTest)) {
            return EventService.NO_CHANGE;
        }
        String eventId = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_EVENT_ID), 256);
        String eventType = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_EVENT_TYPE), 128);
        Long occurredAt = positiveTimestamp(props.get(PaymosUnomiEventMapper.PROP_OCCURRED_AT));
        Long updatedAt = positiveTimestamp(props.get(PaymosUnomiEventMapper.PROP_UPDATED_AT));
        Long effectiveUpdatedAt = updatedAt != null ? updatedAt : occurredAt;
        if (eventId == null || eventType == null || effectiveUpdatedAt == null) {
            return EventService.NO_CHANGE;
        }

        Profile profile = event.getProfile();
        if (isTest) {
            boolean allowSandbox = action != null
                    && action.getParameterValues() != null
                    && Boolean.TRUE.equals(action.getParameterValues().get(PARAM_ALLOW_SANDBOX_UPDATES));
            if (!allowSandbox) {
                return EventService.NO_CHANGE;
            }
            return applySandboxEvent(profile, eventId, eventType, effectiveUpdatedAt, props);
        }

        return applyLiveEvent(profile, eventId, eventType, effectiveUpdatedAt, props);
    }

    private int applySandboxEvent(
            Profile profile,
            String eventId,
            String eventType,
            long effectiveUpdatedAt,
            Map<String, Object> props
    ) {
        Object prevEventId = profile.getProperty(SANDBOX_LAST_EVENT_ID);
        if (eventId.equals(prevEventId)) {
            return EventService.NO_CHANGE;
        }
        Long prevUpdated = positiveTimestamp(profile.getProperty(SANDBOX_UPDATED_AT));
        if (prevUpdated != null && effectiveUpdatedAt < prevUpdated) {
            return EventService.NO_CHANGE;
        }

        String status = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_STATUS), 32);
        if (eventType.startsWith("payment_channel.deposit.")) {
            if (!PaymosCatalog.isPaymentChannelDepositStatus(status)) {
                return EventService.NO_CHANGE;
            }
            String depositId = firstNonNull(
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_DEPOSIT_ID), 128),
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_RESOURCE_ID), 128));
            if (depositId == null) {
                return EventService.NO_CHANGE;
            }
            String depositKey = "test:" + depositId;
            if (hasDedupResource(profile, SYS_FINALIZED_DEPOSITS, depositKey)) {
                return EventService.NO_CHANGE;
            }
            if ("payment_channel.deposit.confirmed".equals(eventType) && "confirmed".equals(status)) {
                recordDedupResource(profile, SYS_FINALIZED_DEPOSITS, depositKey);
            }
        }
        int prevCount = nonNegativeInt(profile.getProperty(SANDBOX_EVENT_COUNT));

        profile.setProperty(SANDBOX_LAST_EVENT_ID, eventId);
        profile.setProperty(SANDBOX_LAST_EVENT_TYPE, eventType);
        if (status != null) {
            profile.setProperty(SANDBOX_LAST_STATUS, status);
        }
        profile.setProperty(SANDBOX_EVENT_COUNT, prevCount + 1);
        profile.setProperty(SANDBOX_UPDATED_AT, prevUpdated != null ? Math.max(prevUpdated, effectiveUpdatedAt) : effectiveUpdatedAt);
        return EventService.PROFILE_UPDATED;
    }

    private int applyLiveEvent(
            Profile profile,
            String eventId,
            String eventType,
            long effectiveUpdatedAt,
            Map<String, Object> props
    ) {
        Object prevEventId = profile.getProperty(PROFILE_LAST_EVENT_ID);
        if (eventId.equals(prevEventId)) {
            return EventService.NO_CHANGE;
        }
        Long prevUpdated = positiveTimestamp(profile.getProperty(PROFILE_UPDATED_AT));
        if (prevUpdated != null && effectiveUpdatedAt < prevUpdated) {
            return EventService.NO_CHANGE;
        }

        String category = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_RESOURCE_CATEGORY), 32);
        if (category == null) {
            category = inferCategory(eventType, props);
        }

        String status = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_STATUS), 32);
        String currency = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_CURRENCY), 16);
        String network = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_NETWORK), 32);
        String amount = firstNonNull(
                safePropertyString(props.get(PaymosUnomiEventMapper.PROP_ORDER_AMOUNT), 39),
                safePropertyString(props.get(PaymosUnomiEventMapper.PROP_PAYMENT_AMOUNT), 39));

        boolean changed = false;

        if ("invoice".equals(category)) {
            String invoiceId = safePropertyString(props.get(PaymosUnomiEventMapper.PROP_INVOICE_ID), 128);
            if (invoiceId == null || !invoiceId.startsWith("inv_")) {
                return EventService.NO_CHANGE;
            }
            PaymosCatalog.InvoiceStatus parsedStatus = PaymosCatalog.InvoiceStatus.fromWireValue(status);
            if (parsedStatus == null) {
                return EventService.NO_CHANGE;
            }
            // Enforce canonical 9-state invoice transitions (except invoice.paid_late on expired/underpaid)
            Object existingInvoiceId = profile.getProperty(PROFILE_LAST_INVOICE_ID);
            if (invoiceId.equals(existingInvoiceId)) {
                PaymosCatalog.InvoiceStatus existingStatus = PaymosCatalog.InvoiceStatus.fromWireValue(
                        safePropertyString(profile.getProperty(PROFILE_LAST_PAYMENT_STATUS), 32));
                if (existingStatus != null) {
                    boolean allowedPaidLate = "invoice.paid_late".equals(eventType)
                            && (existingStatus == PaymosCatalog.InvoiceStatus.EXPIRED
                                    || existingStatus == PaymosCatalog.InvoiceStatus.UNDERPAID)
                            && parsedStatus == existingStatus;
                    if (!allowedPaidLate && !PaymosCatalog.InvoiceStatus.canTransition(existingStatus, parsedStatus)) {
                        return EventService.NO_CHANGE;
                    }
                }
            }
            if (!parsedStatus.isPaid()
                    && hasDedupResource(profile, SYS_COUNTED_PAID_RESOURCES, "inv:" + invoiceId)) {
                return EventService.NO_CHANGE;
            }

            changed |= setIfDifferent(profile, PROFILE_LAST_INVOICE_ID, invoiceId);
            changed |= setIfDifferent(profile, PROFILE_LAST_PAYMENT_STATUS, parsedStatus.wireValue());
            if (currency != null && PaymosCatalog.isSupportedInvoiceCurrency(currency)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_CURRENCY, currency);
            }
            if (network != null && PaymosCatalog.isInvoiceDepositNetwork(network)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_NETWORK, network);
            }
            if (amount != null && PaymosCatalog.isCanonicalNonNegativeDecimal18(amount)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_ORDER_AMOUNT, amount);
            }

            if ("invoice.paid".equals(eventType) || "invoice.paid_over".equals(eventType)) {
                if (recordDedupResource(profile, SYS_COUNTED_PAID_RESOURCES, "inv:" + invoiceId)) {
                    int nextCount = nonNegativeInt(profile.getProperty(PROFILE_PAID_COUNT)) + 1;
                    profile.setProperty(PROFILE_PAID_COUNT, nextCount);
                    changed = true;
                }
            } else if ("invoice.paid_late".equals(eventType)) {
                Long lateAt = positiveTimestamp(props.get(PaymosUnomiEventMapper.PROP_PAID_LATE_AT));
                changed |= setIfDifferent(profile, PROFILE_LAST_PAID_LATE_AT,
                        lateAt != null ? lateAt : effectiveUpdatedAt);
                if (recordDedupResource(profile, SYS_COUNTED_PAID_LATE_RESOURCES, "late:" + invoiceId)) {
                    int nextLateCount = nonNegativeInt(profile.getProperty(PROFILE_PAID_LATE_COUNT)) + 1;
                    profile.setProperty(PROFILE_PAID_LATE_COUNT, nextLateCount);
                    changed = true;
                }
            }
        } else if ("payment_channel".equals(category)) {
            if (!PaymosCatalog.isPaymentChannelDepositStatus(status)) {
                return EventService.NO_CHANGE;
            }
            String depositId = firstNonNull(
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_DEPOSIT_ID), 128),
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_RESOURCE_ID), 128));
            if (depositId == null) {
                return EventService.NO_CHANGE;
            }
            String depositKey = "live:" + depositId;
            // Absorbing finality: once a deposit is confirmed, suppress any later reorged/confirming/confirmed event
            if (hasDedupResource(profile, SYS_FINALIZED_DEPOSITS, depositKey)) {
                return EventService.NO_CHANGE;
            }
            changed |= setIfDifferent(profile, PROFILE_LAST_DEPOSIT_ID, depositId);
            changed |= setIfDifferent(profile, PROFILE_LAST_PAYMENT_STATUS, status);
            if (currency != null && PaymosCatalog.isCryptoAsset(currency)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_CURRENCY, currency);
            }
            if (network != null && PaymosCatalog.isPaymentChannelNetwork(network)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_NETWORK, network);
            }
            if (amount != null && PaymosCatalog.isCanonicalPositiveDecimal18(amount)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_ORDER_AMOUNT, amount);
            }
            if ("payment_channel.deposit.confirmed".equals(eventType) && "confirmed".equals(status)) {
                recordDedupResource(profile, SYS_FINALIZED_DEPOSITS, depositKey);
                changed |= setIfDifferent(profile, PROFILE_LAST_DEPOSIT_REORGED, Boolean.FALSE);
                if (recordDedupResource(profile, SYS_COUNTED_PAID_RESOURCES, "pcd:" + depositId)) {
                    int nextCount = nonNegativeInt(profile.getProperty(PROFILE_PAID_COUNT)) + 1;
                    profile.setProperty(PROFILE_PAID_COUNT, nextCount);
                    changed = true;
                }
            } else if ("payment_channel.deposit.reorged".equals(eventType) || "reorged".equals(status)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_DEPOSIT_REORGED, Boolean.TRUE);
            } else if ("payment_channel.deposit.confirming".equals(eventType) || "confirming".equals(status)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_DEPOSIT_REORGED, Boolean.FALSE);
            }
        } else if ("refund".equals(category)) {
            if (!PaymosCatalog.isWithdrawalStatus(status)) {
                return EventService.NO_CHANGE;
            }
            String refundId = firstNonNull(
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_REFUND_ID), 128),
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_WITHDRAWAL_ID), 128));
            if (refundId == null) {
                return EventService.NO_CHANGE;
            }
            changed |= setIfDifferent(profile, PROFILE_LAST_REFUND_ID, refundId);
            changed |= setIfDifferent(profile, PROFILE_LAST_REFUND_STATUS, status);
            if (currency != null && PaymosCatalog.isCryptoAsset(currency)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_CURRENCY, currency);
            }
            if (network != null && PaymosCatalog.isWithdrawalNetwork(network)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_NETWORK, network);
            }
        } else if ("withdrawal".equals(category)) {
            if (!PaymosCatalog.isWithdrawalStatus(status)) {
                return EventService.NO_CHANGE;
            }
            String wdId = firstNonNull(
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_WITHDRAWAL_ID), 128),
                    safePropertyString(props.get(PaymosUnomiEventMapper.PROP_RESOURCE_ID), 128));
            if (wdId == null) {
                return EventService.NO_CHANGE;
            }
            changed |= setIfDifferent(profile, PROFILE_LAST_WITHDRAWAL_ID, wdId);
            changed |= setIfDifferent(profile, PROFILE_LAST_WITHDRAWAL_STATUS, status);
            changed |= setIfDifferent(profile, PROFILE_LAST_WITHDRAWAL_REWOUND,
                    "withdrawal.completion_rewound".equals(eventType));
            if (currency != null && PaymosCatalog.isCryptoAsset(currency)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_CURRENCY, currency);
            }
            if (network != null && PaymosCatalog.isWithdrawalNetwork(network)) {
                changed |= setIfDifferent(profile, PROFILE_LAST_NETWORK, network);
            }
        } else {
            return EventService.NO_CHANGE;
        }

        changed |= setIfDifferent(profile, PROFILE_IS_TEST, Boolean.FALSE);
        changed |= setIfDifferent(profile, PROFILE_LAST_EVENT_ID, eventId);
        changed |= setIfDifferent(profile, PROFILE_LAST_EVENT_TYPE, eventType);
        long monotonicUpdatedAt = prevUpdated != null ? Math.max(prevUpdated, effectiveUpdatedAt) : effectiveUpdatedAt;
        changed |= setIfDifferent(profile, PROFILE_UPDATED_AT, monotonicUpdatedAt);

        return changed ? EventService.PROFILE_UPDATED : EventService.NO_CHANGE;
    }

    private static boolean hasDedupResource(Profile profile, String sysKey, String resourceKey) {
        Map<String, Object> sysProps = profile.getSystemProperties();
        if (sysProps == null) {
            return false;
        }
        Object existing = sysProps.get(sysKey);
        if (existing instanceof Collection<?> col) {
            for (Object item : col) {
                if (resourceKey.equals(item)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean recordDedupResource(Profile profile, String sysKey, String resourceKey) {
        Map<String, Object> existingSys = profile.getSystemProperties();
        Map<String, Object> mutableSys = existingSys == null
                ? new HashMap<>()
                : new HashMap<>(existingSys);
        Object existing = mutableSys.get(sysKey);
        Set<String> set = new LinkedHashSet<>();
        if (existing instanceof Collection<?> col) {
            for (Object item : col) {
                if (item instanceof String s && !s.isEmpty()) {
                    set.add(s);
                }
            }
        }
        if (set.contains(resourceKey)) {
            return false;
        }
        if (set.size() >= MAX_DEDUP_IDS) {
            var it = set.iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        set.add(resourceKey);
        List<String> updatedList = new ArrayList<>(set);
        mutableSys.put(sysKey, updatedList);
        profile.setSystemProperties(mutableSys);
        return true;
    }

    private static boolean containsAnyDisallowedSecret(Map<String, Object> props) {
        return containsDisallowedSecretValue(props, false, 0, new IdentityHashMap<>());
    }

    private static boolean containsDisallowedSecretValue(
            Object val,
            boolean allowWidgetToken,
            int depth,
            IdentityHashMap<Object, Boolean> active
    ) {
        if (val == null) {
            return false;
        }
        if (depth > MAX_SECRET_SCAN_DEPTH) {
            return true;
        }
        if (val instanceof String s) {
            boolean clean = allowWidgetToken
                    ? (!PaymosRedactor.containsNonWidgetSecretPrefix(s)
                            && PaymosRedactor.isCleanAllowingWidgetToken(s))
                    : (!PaymosRedactor.containsAnchoredSecretPrefix(s)
                            && PaymosRedactor.redactSecrets(s).equals(s));
            return !clean;
        }
        if (val instanceof Boolean || val instanceof Number || val instanceof Character) {
            return false;
        }
        if (active.containsKey(val)) {
            return false;
        }
        active.put(val, Boolean.TRUE);
        try {
            if (val instanceof Map<?, ?> map) {
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    Object rawKey = entry.getKey();
                    if (rawKey == null) {
                        return true;
                    }
                    boolean childAllowWidget = false;
                    if (rawKey instanceof String ks) {
                        if (PaymosRedactor.isSensitiveObjectKey(ks)
                                || PaymosRedactor.containsAnchoredSecretPrefix(ks)
                                || !PaymosRedactor.redactSecrets(ks).equals(ks)) {
                            return true;
                        }
                        childAllowWidget = (depth == 0) && PaymosUnomiEventMapper.PROP_EXTERNAL_ORDER_ID.equals(ks);
                    } else if (containsDisallowedSecretValue(rawKey, false, depth + 1, active)) {
                        return true;
                    }
                    if (containsDisallowedSecretValue(entry.getValue(), childAllowWidget, depth + 1, active)) {
                        return true;
                    }
                }
                return false;
            }
            if (val instanceof Collection<?> col) {
                for (Object item : col) {
                    if (containsDisallowedSecretValue(item, false, depth + 1, active)) {
                        return true;
                    }
                }
                return false;
            }
            if (val.getClass().isArray()) {
                int len = Array.getLength(val);
                for (int i = 0; i < len; i++) {
                    if (containsDisallowedSecretValue(Array.get(val, i), false, depth + 1, active)) {
                        return true;
                    }
                }
                return false;
            }
            String text = String.valueOf(val);
            return PaymosRedactor.containsAnchoredSecretPrefix(text)
                    || !PaymosRedactor.redactSecrets(text).equals(text);
        } finally {
            active.remove(val);
        }
    }

    private static boolean setIfDifferent(Profile profile, String key, Object value) {
        Object current = profile.getProperty(key);
        if (Objects.equals(current, value)) {
            return false;
        }
        profile.setProperty(key, value);
        return true;
    }

    private static String inferCategory(String eventType, Map<String, Object> props) {
        if (eventType.startsWith("invoice.")) {
            return "invoice";
        }
        if (eventType.startsWith("payment_channel.deposit.")) {
            return "payment_channel";
        }
        if (eventType.startsWith("refund.") || props.get(PaymosUnomiEventMapper.PROP_REFUND_ID) != null) {
            return "refund";
        }
        if (eventType.startsWith("withdrawal.")) {
            return "withdrawal";
        }
        return "custom";
    }

    private static String safePropertyString(Object raw, int maxLen) {
        if (!(raw instanceof String s)) {
            return null;
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()
                || trimmed.length() > maxLen
                || PaymosRedactor.containsControlChar(trimmed)
                || PaymosRedactor.containsUnpairedSurrogate(trimmed)
                || PaymosRedactor.containsAnchoredSecretPrefix(trimmed)
                || !PaymosRedactor.redactSecrets(trimmed).equals(trimmed)) {
            return null;
        }
        return trimmed;
    }

    private static Long positiveTimestamp(Object raw) {
        long val;
        if (raw instanceof Long l) {
            val = l;
        } else if (raw instanceof Integer i) {
            val = i.longValue();
        } else {
            return null;
        }
        return (val >= 1L && val <= PaymosCatalog.MAX_UNIX_TIMESTAMP) ? val : null;
    }

    private static int nonNegativeInt(Object raw) {
        if (raw instanceof Integer i && i >= 0) {
            return i;
        }
        if (raw instanceof Long l && l >= 0L && l <= Integer.MAX_VALUE) {
            return l.intValue();
        }
        return 0;
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }
}
