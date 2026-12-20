package io.paymos.unomi;

import io.paymos.unomi.core.InMemoryReplayStore;
import io.paymos.unomi.core.PaymosApiException;
import io.paymos.unomi.core.PaymosCatalog;
import io.paymos.unomi.core.PaymosCheckoutUrl;
import io.paymos.unomi.core.PaymosInvoiceReconciler;
import io.paymos.unomi.core.PaymosJson;
import io.paymos.unomi.core.PaymosProblemDetails;
import io.paymos.unomi.core.PaymosReplayStore;
import io.paymos.unomi.core.PaymosSecretSupplier;
import io.paymos.unomi.core.PaymosWebhookVerifier;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import org.apache.unomi.api.Event;
import org.apache.unomi.api.Profile;
import org.apache.unomi.api.services.EventService;

/**
 * Pure-Java, servlet- and OSGi-HTTP-Whiteboard-compatible Paymos webhook ingress handler bridging
 * verified Paymos webhook deliveries into Apache Unomi {@link EventService} /
 * {@link PaymosRecordPaymentActionExecutor}.
 *
 * <p>Enforces the complete Paymos webhook ingress contract:
 * <ol>
 *   <li>Exact pre-body preflight order: {@code 405 -> 413 -> 415 -> 400} with
 *       {@code Connection: close} returned BEFORE reading a single byte from the body stream.</li>
 *   <li>Strict bounded raw UTF-8 body reader ({@code <= maxBodyBytes}, default 1 MiB).</li>
 *   <li>Branchless constant-time dual-secret HMAC-SHA256 verification ({@code 401}).</li>
 *   <li>Strict {@code 403} environment isolation ({@code data.is_test}) checked BEFORE touching
 *       {@link PaymosReplayStore}.</li>
 *   <li>Full 3-family Paymos domain validation ({@code 400}) BEFORE replay admission.</li>
 *   <li>Two-stage {@link PaymosReplayStore} (defaulting to binary min-heap
 *       {@link InMemoryReplayStore} with {@code nowSeconds >= 0}).</li>
 *   <li>Monotonic invoice reconciliation suppressing stale/duplicate/regressive webhooks BEFORE
 *       dispatching any Apache Unomi conversion event.</li>
 *   <li>Throwing downstream profile resolvers or Unomi dispatchers release the replay lease,
 *       avoid committing invoice state, and return scrubbed RFC 9457 {@code 503 Service Unavailable}
 *       + {@code Retry-After: 5} without ever echoing raw exception messages or secrets.</li>
 * </ol>
 */
public final class PaymosWebhookIngressHandler {

    /** Default webhook endpoint path used for RFC 9457 problem instances. */
    public static final String DEFAULT_WEBHOOK_PATH = "/webhooks/paymos";

    private static final int STREAM_CHUNK_SIZE = 8_192;

    /** Lazy raw body stream supplier invoked ONLY after pre-body HTTP preflight passes. */
    @FunctionalInterface
    public interface BodyStreamSupplier {
        /**
         * Opens the raw request body {@link InputStream}.
         *
         * @return body input stream (may be {@code null} for empty body)
         * @throws IOException if opening the stream fails
         */
        InputStream openStream() throws IOException;
    }

    /**
     * Framework-agnostic HTTP request view (adaptable from Jakarta/Javax {@code HttpServletRequest},
     * Apache Karaf HTTP Whiteboard, Jetty, Netty, or JDK {@code HttpExchange}).
     *
     * @param method HTTP method (e.g. {@code POST})
     * @param rawRequestUri raw request path and optional query string
     * @param headers raw HTTP header multi-map
     * @param bodySupplier lazy body stream supplier (never invoked on pre-body rejections)
     */
    public record HttpRequestView(
            String method,
            String rawRequestUri,
            Map<String, List<String>> headers,
            BodyStreamSupplier bodySupplier
    ) {
        /**
         * Creates an {@link HttpRequestView} backed by an already-buffered byte array.
         *
         * @param method HTTP method
         * @param rawRequestUri raw request path and optional query string
         * @param headers HTTP header multi-map
         * @param rawBody exact raw body bytes
         * @return request view
         */
        public static HttpRequestView buffered(
                String method,
                String rawRequestUri,
                Map<String, List<String>> headers,
                byte[] rawBody
        ) {
            byte[] copy = rawBody == null ? new byte[0] : rawBody.clone();
            return new HttpRequestView(method, rawRequestUri, headers, () -> new java.io.ByteArrayInputStream(copy));
        }
    }

    /**
     * Framework-agnostic HTTP response view with immutable headers and exact UTF-8 response bytes.
     *
     * @param status HTTP status code
     * @param headers immutable HTTP response headers (always includes {@code Content-Type},
     *                {@code X-Content-Type-Options: nosniff}, and {@code Cache-Control: no-store})
     * @param body exact UTF-8 response payload bytes
     */
    public record HttpResponseView(int status, Map<String, String> headers, byte[] body) {
        /**
         * Defensively copies headers and body bytes.
         *
         * @param status HTTP status code
         * @param headers HTTP response headers
         * @param body UTF-8 body bytes
         */
        public HttpResponseView {
            headers = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(headers, "headers")));
            body = body == null ? new byte[0] : body.clone();
        }

        /**
         * Returns the response body decoded as UTF-8 text.
         *
         * @return UTF-8 body string
         */
        public String bodyText() {
            return new String(body, StandardCharsets.UTF_8);
        }

        /**
         * Returns a defensive copy of the raw response bytes.
         *
         * @return body bytes
         */
        @Override
        public byte[] body() {
            return body.clone();
        }
    }

    /** Resolves an Apache Unomi {@link Profile} for a verified Paymos webhook event. */
    @FunctionalInterface
    public interface ProfileResolver {
        /**
         * Resolves or creates the target Apache Unomi {@link Profile} for {@code event}.
         *
         * @param event verified Paymos webhook event
         * @return target {@link Profile}, or {@code null} if profile resolution is deferred
         */
        Profile resolve(PaymosWebhookVerifier.VerifiedWebhookEvent event);
    }

    /** Dispatches a mapped Apache Unomi {@link Event} (e.g. into {@link EventService#send(Event)}). */
    @FunctionalInterface
    public interface UnomiEventDispatcher {
        /**
         * Dispatches the mapped Apache Unomi event.
         *
         * @param unomiEvent canonical {@code paymosPayment} Unomi event
         * @param verifiedEvent verified Paymos webhook envelope
         * @return {@link EventService} bitmask status ({@link EventService#NO_CHANGE},
         *         {@link EventService#PROFILE_UPDATED}, etc.)
         */
        int dispatch(Event unomiEvent, PaymosWebhookVerifier.VerifiedWebhookEvent verifiedEvent);

        /**
         * Wraps an Apache Unomi {@link EventService} as an {@link UnomiEventDispatcher}.
         *
         * @param eventService Apache Unomi {@link EventService}
         * @return dispatcher delegating to {@link EventService#send(Event)}
         */
        static UnomiEventDispatcher fromEventService(EventService eventService) {
            Objects.requireNonNull(eventService, "eventService");
            return (unomiEvent, verified) -> eventService.send(unomiEvent);
        }
    }

    /** Storage abstraction for monotonic Paymos invoice reconciliation state. */
    public interface InvoiceStateStore {
        /**
         * Retrieves the last reconciled invoice state for {@code partitionKey}, or {@code null}.
         *
         * @param partitionKey canonical {@code <live|test>:<invoice_id>} key
         * @return existing {@link PaymosInvoiceReconciler.InvoiceState}, or {@code null}
         */
        PaymosInvoiceReconciler.InvoiceState get(String partitionKey);

        /**
         * Persists the reconciled invoice state for {@code partitionKey}.
         *
         * @param partitionKey canonical {@code <live|test>:<invoice_id>} key
         * @param state reconciled invoice snapshot
         */
        void put(String partitionKey, PaymosInvoiceReconciler.InvoiceState state);
    }

    /** Thread-safe in-memory {@link InvoiceStateStore} partitioned by {@code <live|test>:<invoice_id>}. */
    public static final class InMemoryInvoiceStateStore implements InvoiceStateStore {
        private final ConcurrentHashMap<String, PaymosInvoiceReconciler.InvoiceState> states =
                new ConcurrentHashMap<>();

        /** Creates an empty {@link InMemoryInvoiceStateStore}. */
        public InMemoryInvoiceStateStore() {
        }

        @Override
        public PaymosInvoiceReconciler.InvoiceState get(String partitionKey) {
            return states.get(partitionKey);
        }

        @Override
        public void put(String partitionKey, PaymosInvoiceReconciler.InvoiceState state) {
            states.put(Objects.requireNonNull(partitionKey, "partitionKey"),
                    Objects.requireNonNull(state, "state"));
        }

        /**
         * Returns the number of tracked invoice partition keys.
         *
         * @return tracked invoice count
         */
        public int size() {
            return states.size();
        }
    }

    /**
     * Storage abstraction enforcing absorbing finality for confirmed Payment Channel deposits
     * partitioned by {@code <live|test>:<deposit_id>}. Once a deposit is confirmed, subsequent
     * {@code reorged} or {@code confirming} deliveries for that deposit are suppressed.
     */
    public interface DepositFinalityStore {
        /**
         * Returns {@code true} if {@code partitionKey} has already been confirmed.
         *
         * @param partitionKey canonical {@code <live|test>:<deposit_id>} key
         * @return {@code true} when finalized as confirmed
         */
        boolean isConfirmed(String partitionKey);

        /**
         * Marks {@code partitionKey} as absorbingly confirmed.
         *
         * @param partitionKey canonical {@code <live|test>:<deposit_id>} key
         */
        void markConfirmed(String partitionKey);
    }

    /** Thread-safe in-memory {@link DepositFinalityStore} keyed by {@code <live|test>:<deposit_id>}. */
    public static final class InMemoryDepositFinalityStore implements DepositFinalityStore {
        private final ConcurrentHashMap<String, Boolean> confirmed = new ConcurrentHashMap<>();

        /** Creates an empty {@link InMemoryDepositFinalityStore}. */
        public InMemoryDepositFinalityStore() {
        }

        @Override
        public boolean isConfirmed(String partitionKey) {
            return Boolean.TRUE.equals(confirmed.get(partitionKey));
        }

        @Override
        public void markConfirmed(String partitionKey) {
            confirmed.put(Objects.requireNonNull(partitionKey, "partitionKey"), Boolean.TRUE);
        }

        /**
         * Returns the number of finalized deposit partition keys.
         *
         * @return confirmed deposit count
         */
        public int size() {
            return confirmed.size();
        }
    }

    private final String webhookPath;
    private final String unomiScope;
    private final boolean expectedIsTest;
    private final PaymosSecretSupplier primarySecretSupplier;
    private final PaymosSecretSupplier secondarySecretSupplier;
    private final PaymosReplayStore replayStore;
    private final InvoiceStateStore invoiceStateStore;
    private final DepositFinalityStore depositFinalityStore;
    private final ProfileResolver profileResolver;
    private final UnomiEventDispatcher dispatcher;
    private final int toleranceSeconds;
    private final int maxBodyBytes;
    private final boolean strictEventType;
    private final LongSupplier clockSeconds;

    private PaymosWebhookIngressHandler(Builder builder) {
        this.webhookPath = PaymosCheckoutUrl.validateApiPath(builder.webhookPath);
        this.unomiScope = PaymosUnomiEventMapper.validateScope(builder.unomiScope);
        this.expectedIsTest = builder.expectedIsTest;
        this.primarySecretSupplier = Objects.requireNonNull(builder.primarySecretSupplier, "primarySecretSupplier");
        this.secondarySecretSupplier = builder.secondarySecretSupplier;
        this.replayStore = builder.replayStore != null ? builder.replayStore : new InMemoryReplayStore();
        this.invoiceStateStore = builder.invoiceStateStore != null
                ? builder.invoiceStateStore
                : new InMemoryInvoiceStateStore();
        this.depositFinalityStore = builder.depositFinalityStore != null
                ? builder.depositFinalityStore
                : new InMemoryDepositFinalityStore();
        this.profileResolver = builder.profileResolver != null ? builder.profileResolver : evt -> null;
        this.dispatcher = Objects.requireNonNull(builder.dispatcher, "dispatcher");
        if (builder.toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || builder.toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            throw new IllegalArgumentException("toleranceSeconds must be between 0 and 3600.");
        }
        this.toleranceSeconds = builder.toleranceSeconds;
        if (builder.maxBodyBytes < 1 || builder.maxBodyBytes > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES + ".");
        }
        this.maxBodyBytes = builder.maxBodyBytes;
        this.strictEventType = builder.strictEventType;
        this.clockSeconds = builder.clockSeconds != null ? builder.clockSeconds : () -> Instant.now().getEpochSecond();
    }

    /**
     * Creates a {@link Builder} for {@link PaymosWebhookIngressHandler}.
     *
     * @param dispatcher downstream Apache Unomi event dispatcher
     * @return builder instance
     */
    public static Builder builder(UnomiEventDispatcher dispatcher) {
        return new Builder(dispatcher);
    }

    /** Builder for {@link PaymosWebhookIngressHandler}. */
    public static final class Builder {
        private final UnomiEventDispatcher dispatcher;
        private String webhookPath = DEFAULT_WEBHOOK_PATH;
        private String unomiScope = PaymosUnomiEventMapper.DEFAULT_SCOPE;
        private boolean expectedIsTest;
        private PaymosSecretSupplier primarySecretSupplier;
        private PaymosSecretSupplier secondarySecretSupplier;
        private PaymosReplayStore replayStore;
        private InvoiceStateStore invoiceStateStore;
        private DepositFinalityStore depositFinalityStore;
        private ProfileResolver profileResolver;
        private int toleranceSeconds = PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        private int maxBodyBytes = PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES;
        private boolean strictEventType;
        private LongSupplier clockSeconds;

        private Builder(UnomiEventDispatcher dispatcher) {
            this.dispatcher = Objects.requireNonNull(dispatcher, "dispatcher");
        }

        /**
         * Sets the canonical webhook path (default {@value #DEFAULT_WEBHOOK_PATH}).
         *
         * @param path webhook path
         * @return this builder
         */
        public Builder webhookPath(String path) {
            this.webhookPath = path;
            return this;
        }

        /**
         * Sets the Apache Unomi event scope (default {@value PaymosUnomiEventMapper#DEFAULT_SCOPE}).
         *
         * @param scope Unomi scope
         * @return this builder
         */
        public Builder unomiScope(String scope) {
            this.unomiScope = scope;
            return this;
        }

        /**
         * Configures expected Paymos environment ({@code true} for sandbox, {@code false} for live).
         *
         * @param isTest sandbox flag
         * @return this builder
         */
        public Builder sandbox(boolean isTest) {
            this.expectedIsTest = isTest;
            return this;
        }

        /**
         * Sets the primary {@code whsec_*} signing secret.
         *
         * @param secret primary webhook secret
         * @return this builder
         */
        public Builder primarySecret(String secret) {
            this.primarySecretSupplier = PaymosSecretSupplier.of(secret);
            return this;
        }

        /**
         * Sets a rotatable primary webhook secret supplier.
         *
         * @param supplier primary secret supplier
         * @return this builder
         */
        public Builder primarySecretSupplier(PaymosSecretSupplier supplier) {
            this.primarySecretSupplier = supplier;
            return this;
        }

        /**
         * Sets an optional secondary/previous {@code whsec_*} secret for zero-downtime rotation.
         *
         * @param secret secondary webhook secret
         * @return this builder
         */
        public Builder secondarySecret(String secret) {
            this.secondarySecretSupplier = secret == null ? null : PaymosSecretSupplier.of(secret);
            return this;
        }

        /**
         * Sets a rotatable secondary webhook secret supplier.
         *
         * @param supplier secondary secret supplier
         * @return this builder
         */
        public Builder secondarySecretSupplier(PaymosSecretSupplier supplier) {
            this.secondarySecretSupplier = supplier;
            return this;
        }

        /**
         * Sets the two-stage {@link PaymosReplayStore} (defaults to {@link InMemoryReplayStore}).
         *
         * @param store replay store
         * @return this builder
         */
        public Builder replayStore(PaymosReplayStore store) {
            this.replayStore = store;
            return this;
        }

        /**
         * Sets the {@link InvoiceStateStore} used for monotonic stale-event suppression.
         *
         * @param store invoice state store
         * @return this builder
         */
        public Builder invoiceStateStore(InvoiceStateStore store) {
            this.invoiceStateStore = store;
            return this;
        }

        /**
         * Sets the {@link DepositFinalityStore} enforcing absorbing finality for confirmed
         * Payment Channel deposits.
         *
         * @param store deposit finality store
         * @return this builder
         */
        public Builder depositFinalityStore(DepositFinalityStore store) {
            this.depositFinalityStore = store;
            return this;
        }

        /**
         * Sets the {@link ProfileResolver} mapping verified webhook events to Apache Unomi profiles.
         *
         * @param resolver profile resolver
         * @return this builder
         */
        public Builder profileResolver(ProfileResolver resolver) {
            this.profileResolver = resolver;
            return this;
        }

        /**
         * Sets the timestamp skew tolerance in seconds ({@code 0..3600}).
         *
         * @param seconds tolerance in seconds
         * @return this builder
         */
        public Builder toleranceSeconds(int seconds) {
            this.toleranceSeconds = seconds;
            return this;
        }

        /**
         * Sets the maximum accepted raw request body size in bytes ({@code 1..1048576}).
         *
         * @param maxBytes byte cap
         * @return this builder
         */
        public Builder maxBodyBytes(int maxBytes) {
            this.maxBodyBytes = maxBytes;
            return this;
        }

        /**
         * Enables strict canonical {@code event_type} enforcement when {@code true}.
         *
         * @param strict strict flag
         * @return this builder
         */
        public Builder strictEventType(boolean strict) {
            this.strictEventType = strict;
            return this;
        }

        /**
         * Sets a custom Unix-seconds clock (useful for deterministic replay/skew tests).
         *
         * @param clockSeconds epoch-seconds supplier
         * @return this builder
         */
        public Builder clockSeconds(LongSupplier clockSeconds) {
            this.clockSeconds = clockSeconds;
            return this;
        }

        /**
         * Builds the immutable {@link PaymosWebhookIngressHandler}.
         *
         * @return configured handler
         */
        public PaymosWebhookIngressHandler build() {
            return new PaymosWebhookIngressHandler(this);
        }
    }

    /**
     * Handles an inbound HTTP webhook delivery following the exact Paymos pre-body preflight,
     * signature verification, environment isolation, replay lease, monotonic reconciliation,
     * and Apache Unomi dispatch pipeline.
     *
     * @param request framework-agnostic {@link HttpRequestView}
     * @return immutable {@link HttpResponseView}
     */
    public HttpResponseView handle(HttpRequestView request) {
        Objects.requireNonNull(request, "request");

        // 1. Pre-body preflight: 405 -> 413 -> 415 -> 400 + Connection: close BEFORE touching body stream
        PaymosWebhookVerifier.PreflightResult preflight = PaymosWebhookVerifier.preflightHttpRequest(
                request.method(),
                request.rawRequestUri(),
                request.headers(),
                maxBodyBytes,
                webhookPath
        );
        if (!preflight.ok()) {
            return problemResponse(preflight.problem(), true, preflight.extraHeaders());
        }

        // 2. Bounded raw body stream read (<= maxBodyBytes)
        byte[] rawBody;
        try {
            rawBody = readBodyBounded(request.bodySupplier(), maxBodyBytes);
        } catch (BodyTooLargeException ex) {
            return problemResponse(
                    PaymosProblemDetails.of(413, "payload_too_large", "Payload Too Large",
                            "Webhook payload exceeds maximum allowed size (" + maxBodyBytes + " bytes).",
                            webhookPath),
                    true,
                    Map.of());
        } catch (IOException ex) {
            return problemResponse(
                    PaymosProblemDetails.of(400, "body_read_failed", "Bad Request",
                            "Failed to read webhook HTTP request body.", webhookPath),
                    true,
                    Map.of());
        }

        // 3. Constant-time dual-secret HMAC-SHA256 + 403 environment isolation + 3-family domain check
        String signatureHeader = findSingleHeaderIgnoreCase(request.headers(), PaymosCatalog.WEBHOOK_SIGNATURE_HEADER);
        List<String> secrets = resolveCandidateSecrets();
        long nowSec = clockSeconds.getAsLong();

        PaymosWebhookVerifier.PreflightResult verifiedRes = PaymosWebhookVerifier.verifyAndValidateEvent(
                signatureHeader,
                rawBody,
                secrets,
                expectedIsTest,
                nowSec,
                toleranceSeconds,
                strictEventType,
                webhookPath
        );
        if (!verifiedRes.ok()) {
            return problemResponse(verifiedRes.problem(), verifiedRes.closeConnection(), verifiedRes.extraHeaders());
        }

        PaymosWebhookVerifier.VerifiedWebhookEvent event = verifiedRes.event();

        // 4. Two-stage binary min-heap replay store lease (STRICTLY AFTER 401, 403, and 400!)
        String replayKey = event.replayKey();
        PaymosReplayStore.BeginResult beginRes;
        try {
            beginRes = replayStore.begin(replayKey, nowSec);
        } catch (RuntimeException ex) {
            return serviceUnavailable("replay_store_unavailable",
                    "Replay protection store is temporarily unavailable; delivery may be retried.");
        }
        if (!beginRes.accepted()) {
            if (beginRes.status() == PaymosReplayStore.BeginStatus.SATURATED) {
                return serviceUnavailable("replay_store_saturated",
                        "Replay protection store is temporarily saturated; delivery may be retried.");
            }
            if (beginRes.status() == PaymosReplayStore.BeginStatus.IN_FLIGHT) {
                return problemResponse(
                        PaymosProblemDetails.of(409, "event_in_flight", "Conflict",
                                "Webhook event is already being processed.", webhookPath),
                        false,
                        Map.of());
            }
            Map<String, Object> dup = new LinkedHashMap<>();
            dup.put("accepted", true);
            dup.put("duplicate", true);
            dup.put("applied", false);
            dup.put("suppressed", true);
            dup.put("event_id", event.eventId());
            return jsonResponse(200, dup, false, Map.of());
        }

        String leaseToken = beginRes.leaseToken();

        // 5. Monotonic invoice reconciliation (stale events suppress Unomi conversion actions!)
        PaymosInvoiceReconciler.ReconcileResult reconcileResult = null;
        if (event.eventType().startsWith("invoice.")) {
            String invoiceId = event.data().get("invoice_id") instanceof String s ? s : null;
            String partitionKey;
            try {
                partitionKey = PaymosInvoiceReconciler.formatPartitionKey(event.isTest(), invoiceId);
            } catch (IllegalArgumentException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return problemResponse(
                        PaymosProblemDetails.of(400, "invalid_webhook_payload", "Bad Request",
                                "Invoice webhook payload contains an invalid invoice_id.", webhookPath),
                        false,
                        Map.of());
            }

            PaymosInvoiceReconciler.InvoiceState existing;
            try {
                existing = invoiceStateStore.get(partitionKey);
            } catch (RuntimeException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return serviceUnavailable("state_store_unavailable",
                        "Invoice state store is temporarily unavailable; delivery may be retried.");
            }

            try {
                reconcileResult = PaymosInvoiceReconciler.reconcileEvent(
                        existing,
                        event.eventId(),
                        event.eventType(),
                        event.occurredAt(),
                        event.data());
            } catch (IllegalArgumentException | PaymosApiException.PaymosStateException
                    | PaymosApiException.PaymosPartitionConflictException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return problemResponse(
                        PaymosProblemDetails.of(400, "invalid_webhook_payload", "Bad Request",
                                "Invoice webhook violated canonical Paymos reconciliation invariants.", webhookPath),
                        false,
                        Map.of());
            }

            if (!reconcileResult.applied()) {
                if (!commitReplayLease(replayKey, leaseToken)) {
                    return serviceUnavailable("replay_commit_failed",
                            "Replay protection store failed to commit event lease; delivery may be retried.");
                }
                Map<String, Object> suppressedBody = new LinkedHashMap<>();
                suppressedBody.put("accepted", true);
                suppressedBody.put("applied", false);
                suppressedBody.put("suppressed", true);
                suppressedBody.put("reason", reconcileResult.reason());
                suppressedBody.put("event_id", event.eventId());
                suppressedBody.put("environment", event.environmentName());
                return jsonResponse(200, suppressedBody, false, Map.of());
            }
        }

        // 5b. Absorbing finality for confirmed Payment Channel deposits (<live|test>:<deposit_id>)
        String depositFinalityKey = null;
        if (event.eventType().startsWith("payment_channel.deposit.")) {
            Object rawDepId = event.data().get("deposit_id");
            if (rawDepId == null) {
                rawDepId = event.data().get("id");
            }
            if (!(rawDepId instanceof String depId) || depId.isBlank()) {
                safeReleaseLease(replayKey, leaseToken);
                return problemResponse(
                        PaymosProblemDetails.of(400, "invalid_webhook_payload", "Bad Request",
                                "Payment channel deposit webhook is missing deposit_id.", webhookPath),
                        false,
                        Map.of());
            }
            depositFinalityKey = (event.isTest() ? "test:" : "live:") + depId.trim();
            boolean alreadyConfirmed;
            try {
                alreadyConfirmed = depositFinalityStore.isConfirmed(depositFinalityKey);
            } catch (RuntimeException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return serviceUnavailable("state_store_unavailable",
                        "Deposit finality store is temporarily unavailable; delivery may be retried.");
            }
            if (alreadyConfirmed) {
                if (!commitReplayLease(replayKey, leaseToken)) {
                    return serviceUnavailable("replay_commit_failed",
                            "Replay protection store failed to commit event lease; delivery may be retried.");
                }
                Map<String, Object> suppressedBody = new LinkedHashMap<>();
                suppressedBody.put("accepted", true);
                suppressedBody.put("applied", false);
                suppressedBody.put("suppressed", true);
                suppressedBody.put("reason", "deposit_final_preserved");
                suppressedBody.put("event_id", event.eventId());
                suppressedBody.put("environment", event.environmentName());
                return jsonResponse(200, suppressedBody, false, Map.of());
            }
        }

        // 6. Map verified event -> Apache Unomi Event and dispatch downstream (throw -> 503 + Retry-After: 5)
        Event unomiEvent;
        int unomiResult;
        try {
            Profile profile = profileResolver.resolve(event);
            unomiEvent = PaymosUnomiEventMapper.toUnomiEvent(
                    event,
                    reconcileResult != null ? reconcileResult.invoice() : null,
                    profile,
                    null,
                    unomiScope);
            unomiResult = dispatcher.dispatch(unomiEvent, event);
        } catch (RuntimeException ex) {
            safeReleaseLease(replayKey, leaseToken);
            return serviceUnavailable("unomi_dispatch_failed",
                    "Downstream Apache Unomi event handler failed; delivery may be retried.");
        }

        // 7. Persist reconciled invoice state / deposit finality only AFTER downstream Unomi dispatch succeeded
        if (reconcileResult != null) {
            try {
                invoiceStateStore.put(reconcileResult.partitionKey(), reconcileResult.invoice());
            } catch (RuntimeException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return serviceUnavailable("state_commit_failed",
                        "Invoice state store failed to persist reconciled state; delivery may be retried.");
            }
        }
        if (depositFinalityKey != null && "payment_channel.deposit.confirmed".equals(event.eventType())) {
            try {
                depositFinalityStore.markConfirmed(depositFinalityKey);
            } catch (RuntimeException ex) {
                safeReleaseLease(replayKey, leaseToken);
                return serviceUnavailable("state_commit_failed",
                        "Deposit finality store failed to persist confirmed state; delivery may be retried.");
            }
        }

        // 8. Commit replay lease
        if (!commitReplayLease(replayKey, leaseToken)) {
            return serviceUnavailable("replay_commit_failed",
                    "Replay protection store failed to commit event lease; delivery may be retried.");
        }

        Map<String, Object> okBody = new LinkedHashMap<>();
        okBody.put("accepted", true);
        okBody.put("applied", true);
        okBody.put("suppressed", false);
        okBody.put("reason", reconcileResult != null ? reconcileResult.reason() : "dispatched");
        okBody.put("event_id", event.eventId());
        okBody.put("event_type", event.eventType());
        okBody.put("environment", event.environmentName());
        okBody.put("unomi_event_id", unomiEvent.getItemId());
        okBody.put("unomi_result", unomiResult);
        return jsonResponse(200, okBody, false, Map.of());
    }

    private boolean commitReplayLease(String replayKey, String leaseToken) {
        try {
            boolean committed = replayStore.complete(replayKey, leaseToken, clockSeconds.getAsLong());
            if (!committed) {
                safeReleaseLease(replayKey, leaseToken);
            }
            return committed;
        } catch (RuntimeException ex) {
            safeReleaseLease(replayKey, leaseToken);
            return false;
        }
    }

    private void safeReleaseLease(String replayKey, String leaseToken) {
        try {
            replayStore.release(replayKey, leaseToken);
        } catch (RuntimeException ignored) {
            // Best-effort lease release on pre-commit failure.
        }
    }

    private List<String> resolveCandidateSecrets() {
        List<String> list = new ArrayList<>(2);
        String p = primarySecretSupplier.getSecret();
        if (p != null && !p.isEmpty()) {
            list.add(p);
        }
        if (secondarySecretSupplier != null) {
            String s = secondarySecretSupplier.getSecret();
            if (s != null && !s.isEmpty() && !s.equals(p)) {
                list.add(s);
            }
        }
        return list;
    }

    private HttpResponseView serviceUnavailable(String code, String detail) {
        return problemResponse(
                PaymosProblemDetails.of(503, code, "Service Unavailable", detail, webhookPath),
                false,
                Map.of("Retry-After", "5"));
    }

    private static HttpResponseView problemResponse(
            PaymosProblemDetails problem,
            boolean closeConnection,
            Map<String, String> extraHeaders
    ) {
        Map<String, String> headers = new LinkedHashMap<>(PaymosProblemDetails.responseHeaders());
        if (extraHeaders != null) {
            headers.putAll(extraHeaders);
        }
        if (closeConnection) {
            headers.put("Connection", "close");
        }
        byte[] bytes = problem.toJson().getBytes(StandardCharsets.UTF_8);
        return new HttpResponseView(problem.status(), headers, bytes);
    }

    private static HttpResponseView jsonResponse(
            int status,
            Map<String, Object> body,
            boolean closeConnection,
            Map<String, String> extraHeaders
    ) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json; charset=utf-8");
        headers.put("X-Content-Type-Options", PaymosProblemDetails.HEADER_X_CONTENT_TYPE_OPTIONS_VALUE);
        headers.put("Cache-Control", PaymosProblemDetails.HEADER_CACHE_CONTROL_VALUE);
        if (extraHeaders != null) {
            headers.putAll(extraHeaders);
        }
        if (closeConnection) {
            headers.put("Connection", "close");
        }
        byte[] bytes = PaymosJson.stringify(body).getBytes(StandardCharsets.UTF_8);
        return new HttpResponseView(status, headers, bytes);
    }

    private static byte[] readBodyBounded(BodyStreamSupplier supplier, int maxBodyBytes) throws IOException {
        if (supplier == null) {
            return new byte[0];
        }
        try (InputStream in = supplier.openStream()) {
            if (in == null) {
                return new byte[0];
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBodyBytes, 1024));
            byte[] buf = new byte[STREAM_CHUNK_SIZE];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > maxBodyBytes) {
                    throw new BodyTooLargeException();
                }
                out.write(buf, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static String findSingleHeaderIgnoreCase(Map<String, List<String>> headers, String name) {
        if (headers == null) {
            return null;
        }
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name)
                    && e.getValue() != null && e.getValue().size() == 1) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    private static final class BodyTooLargeException extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }
}
