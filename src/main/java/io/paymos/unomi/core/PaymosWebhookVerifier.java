package io.paymos.unomi.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Constant-time Paymos {@code X-Webhook-Signature} verifier, strict pre-body HTTP framing checker,
 * and 3-family Paymos webhook envelope validator ({@code invoice.*}, {@code withdrawal.*},
 * {@code payment_channel.deposit.*}).
 *
 * <p>Enforces:
 * <ul>
 *   <li>Exact pre-body preflight order: {@code 405 -> 413 -> 415 -> 400} with {@code Connection: close}</li>
 *   <li>Branchless constant-time dual-secret HMAC-SHA256 verification (zero secret-presence oracle)</li>
 *   <li>Strict {@code 403} environment isolation ({@code data.is_test}) checked BEFORE replay store</li>
 *   <li>Strict 1-to-1 {@code event_type <-> status + is_final} across all 3 webhook families,
 *       including {@code withdrawal.processing} accepting ONLY {@code pending_review|signed|cancelling}
 *       (rejecting {@code "processing"}) and {@code withdrawal.completion_rewound -> signed}</li>
 *   <li>Coupled {@code (network, chain_id)} validation rejecting {@code TON_TESTNET = -3} on live
 *       and deposit-only {@code NEAR}/{@code SUI} on withdrawals and payment channel deposits</li>
 * </ul>
 */
public final class PaymosWebhookVerifier {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final byte[] DUMMY_TIMING_HMAC_KEY =
            "paymos-unomi-constant-work-pad".getBytes(StandardCharsets.UTF_8);

    private static final Pattern UNIX_TIMESTAMP_PATTERN = Pattern.compile("\\A[1-9]\\d{0,11}\\z");
    private static final Pattern LOWER_HEX_64_PATTERN = Pattern.compile("\\A[0-9a-f]{64}\\z");
    private static final Pattern RFC9110_FIELD_NAME_PATTERN =
            Pattern.compile("\\A[!#$%&'*+\\-.^_`|~0-9A-Za-z]{1,256}\\z");
    private static final Pattern STRUCTURED_JSON_MEDIA_TYPE =
            Pattern.compile("\\Aapplication/[a-z0-9!#$&^_.+-]+\\+json\\z");
    private static final Pattern WEBHOOK_SECRET_PATTERN =
            Pattern.compile("\\Awhsec_[\\x21-\\x7E]{1,250}\\z");
    private static final Pattern CONTENT_LENGTH_DIGITS = Pattern.compile("\\A(?:0|[1-9]\\d*)\\z");
    private static final Pattern ENCODED_CTL_PATTERN =
            Pattern.compile("(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f)");

    private static final Set<String> BARE_WEBHOOK_SECRETS = Set.of(
            "whsec_", "whsec_live_", "whsec_test_"
    );

    private static final Set<String> METHOD_OVERRIDE_HEADERS = Set.of(
            "x-http-method-override", "x-method-override", "x-http-method"
    );

    private static final Set<String> FORBIDDEN_SIGNATURE_ALIASES = Set.of(
            "x-" + "paymos-signature",
            "x-" + "paymos-signatures",
            "x-" + "paymos-webhook",
            "x-" + "paymos-webhook-signature",
            "paymos-webhook-signature",
            "paymos-signature",
            "x-webhook-signatures",
            "webhook-signature",
            "webhook-signatures",
            "x-signature",
            "x-hub-signature",
            "x-hub-signature-256"
    );

    private static final Map<String, PaymosCatalog.InvoiceStatus> INVOICE_EVENT_STATUS = Map.of(
            "invoice.awaiting_payment", PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT,
            "invoice.confirming", PaymosCatalog.InvoiceStatus.CONFIRMING,
            "invoice.underpaid_waiting", PaymosCatalog.InvoiceStatus.UNDERPAID_WAITING,
            "invoice.paid", PaymosCatalog.InvoiceStatus.PAID,
            "invoice.paid_over", PaymosCatalog.InvoiceStatus.PAID_OVER,
            "invoice.underpaid", PaymosCatalog.InvoiceStatus.UNDERPAID,
            "invoice.expired", PaymosCatalog.InvoiceStatus.EXPIRED,
            "invoice.cancelled", PaymosCatalog.InvoiceStatus.CANCELLED
    );

    private static final Map<String, Set<String>> WITHDRAWAL_EVENT_ALLOWED_STATUSES = Map.of(
            "withdrawal.created", Set.of("created"),
            "withdrawal.processing", Set.of("pending_review", "signed", "cancelling"),
            "withdrawal.completed", Set.of("completed"),
            "withdrawal.failed", Set.of("failed"),
            "withdrawal.cancelled", Set.of("cancelled"),
            "withdrawal.completion_rewound", Set.of("signed")
    );

    private static final Map<String, Boolean> WITHDRAWAL_EVENT_IS_FINAL = Map.of(
            "withdrawal.created", Boolean.FALSE,
            "withdrawal.processing", Boolean.FALSE,
            "withdrawal.completion_rewound", Boolean.FALSE,
            "withdrawal.completed", Boolean.TRUE,
            "withdrawal.failed", Boolean.TRUE,
            "withdrawal.cancelled", Boolean.TRUE
    );

    private static final Map<String, String> DEPOSIT_EVENT_STATUS = Map.of(
            "payment_channel.deposit.confirming", "confirming",
            "payment_channel.deposit.reorged", "reorged",
            "payment_channel.deposit.confirmed", "confirmed"
    );

    private static final Map<String, Boolean> DEPOSIT_EVENT_IS_FINAL = Map.of(
            "payment_channel.deposit.confirming", Boolean.FALSE,
            "payment_channel.deposit.reorged", Boolean.FALSE,
            "payment_channel.deposit.confirmed", Boolean.TRUE
    );

    private PaymosWebhookVerifier() {
    }

    /**
     * Parsed components of a canonical {@code X-Webhook-Signature} header ({@code t=<ts>,v1=<hex>}).
     *
     * @param timestamp positive Unix timestamp in seconds
     * @param signatures immutable list of 1..8 lowercase 64-hex {@code v1} signatures
     */
    public record ParsedSignatureHeader(long timestamp, List<String> signatures) {
        /**
         * Copies signatures defensively.
         *
         * @param timestamp positive Unix timestamp in seconds
         * @param signatures list of lowercase hex {@code v1} signatures
         */
        public ParsedSignatureHeader {
            signatures = List.copyOf(Objects.requireNonNull(signatures, "signatures"));
        }
    }

    /**
     * Outcome of constant-time HMAC-SHA256 webhook signature verification.
     *
     * @param valid {@code true} iff signature and timestamp tolerance passed
     * @param reason failure code when {@code !valid}, or {@code "ok"}
     * @param message redacted human-readable diagnostic
     * @param timestamp parsed timestamp (or {@code -1} when unavailable)
     * @param matchedIndex matched {@code v1} index (or {@code -1})
     * @param matchedSecretIndex matched candidate secret index (or {@code -1})
     * @param skewSeconds absolute timestamp skew in seconds (or {@code -1})
     */
    public record SignatureVerificationResult(
            boolean valid,
            String reason,
            String message,
            long timestamp,
            int matchedIndex,
            int matchedSecretIndex,
            long skewSeconds
    ) {
        static SignatureVerificationResult ok(long ts, int vIdx, int sIdx, long skew) {
            return new SignatureVerificationResult(true, "ok", "Signature verified.", ts, vIdx, sIdx, skew);
        }

        static SignatureVerificationResult fail(String reason, String message, long ts, long skew) {
            return new SignatureVerificationResult(false, reason, message, ts, -1, -1, skew);
        }
    }

    /**
     * Verified Paymos webhook envelope.
     *
     * @param eventId canonical {@code event_id}
     * @param eventType canonical {@code event_type}
     * @param knownEventType {@code true} if present in {@link PaymosCatalog.WebhookEventType}
     * @param version positive integer schema version
     * @param occurredAt positive Unix timestamp seconds
     * @param isTest strict boolean {@code data.is_test}
     * @param data validated immutable data map
     * @param payloadSha256 lowercase hex SHA-256 of exact raw payload bytes
     */
    public record VerifiedWebhookEvent(
            String eventId,
            String eventType,
            boolean knownEventType,
            int version,
            long occurredAt,
            boolean isTest,
            Map<String, Object> data,
            String payloadSha256
    ) {
        /**
         * Validates required fields and copies {@code data} defensively.
         *
         * @param eventId canonical {@code event_id}
         * @param eventType canonical {@code event_type}
         * @param knownEventType {@code true} if recognized in {@link PaymosCatalog.WebhookEventType}
         * @param version positive integer schema version
         * @param occurredAt positive Unix timestamp seconds
         * @param isTest strict boolean {@code data.is_test}
         * @param data validated data map
         * @param payloadSha256 lowercase hex SHA-256 of raw payload bytes
         */
        public VerifiedWebhookEvent {
            Objects.requireNonNull(eventId, "eventId");
            Objects.requireNonNull(eventType, "eventType");
            Objects.requireNonNull(payloadSha256, "payloadSha256");
            data = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(data, "data")));
        }

        /**
         * Returns the canonical environment-partitioned replay key {@code <live|sandbox>:<event_id>}.
         *
         * @return replay key
         */
        public String replayKey() {
            return (isTest ? "sandbox:" : "live:") + eventId;
        }

        /**
         * Returns the canonical partition environment name ({@code "sandbox"} or {@code "live"}).
         *
         * @return {@code "sandbox"} if {@code isTest}, else {@code "live"}
         */
        public String environmentName() {
            return isTest ? "sandbox" : "live";
        }
    }

    /**
     * Result of pre-body HTTP preflight or post-body verification returning either success or an
     * RFC 9457 {@link PaymosProblemDetails}.
     *
     * @param ok {@code true} if valid
     * @param event verified event when {@code ok} (may be {@code null} for preflight-only checks)
     * @param problem RFC 9457 problem response when {@code !ok}
     * @param closeConnection {@code true} when {@code Connection: close} MUST be sent
     * @param extraHeaders extra headers (e.g. {@code Allow: POST})
     */
    public record PreflightResult(
            boolean ok,
            VerifiedWebhookEvent event,
            PaymosProblemDetails problem,
            boolean closeConnection,
            Map<String, String> extraHeaders
    ) {
        /**
         * Copies extra headers defensively.
         *
         * @param ok {@code true} if valid
         * @param event verified event when {@code ok}
         * @param problem RFC 9457 problem response when {@code !ok}
         * @param closeConnection {@code true} when {@code Connection: close} must be sent
         * @param extraHeaders extra response headers
         */
        public PreflightResult {
            extraHeaders = extraHeaders == null ? Map.of() : Map.copyOf(extraHeaders);
        }

        /**
         * Successful preflight result.
         *
         * @return passing preflight result
         */
        public static PreflightResult pass() {
            return new PreflightResult(true, null, null, false, Map.of());
        }

        /**
         * Successful verification result carrying the parsed event.
         *
         * @param event verified webhook event
         * @return passing result
         */
        public static PreflightResult pass(VerifiedWebhookEvent event) {
            return new PreflightResult(true, Objects.requireNonNull(event, "event"), null, false, Map.of());
        }

        /**
         * Rejected request carrying RFC 9457 problem details.
         *
         * @param problem problem details payload
         * @param closeConnection whether to send {@code Connection: close}
         * @param extraHeaders additional HTTP headers
         * @return rejected result
         */
        public static PreflightResult reject(
                PaymosProblemDetails problem,
                boolean closeConnection,
                Map<String, String> extraHeaders
        ) {
            return new PreflightResult(false, null, Objects.requireNonNull(problem, "problem"),
                    closeConnection, extraHeaders);
        }
    }

    // -------------------------------------------------------------------------
    // Secret & signature header helpers
    // -------------------------------------------------------------------------

    /**
     * Validates canonical Paymos webhook signing secret format ({@code whsec_<non-empty printable ASCII>},
     * rejecting bare {@code whsec_}, {@code whsec_live_}, {@code whsec_test_}).
     *
     * @param secret candidate webhook secret
     * @return {@code true} if valid
     */
    public static boolean isValidWebhookSecretFormat(String secret) {
        if (secret == null || secret.length() > PaymosRedactor.MAX_CREDENTIAL_LENGTH) {
            return false;
        }
        if (!WEBHOOK_SECRET_PATTERN.matcher(secret).matches()) {
            return false;
        }
        return !BARE_WEBHOOK_SECRETS.contains(secret.toLowerCase(Locale.ROOT));
    }

    /**
     * Builds a canonical {@code X-Webhook-Signature} header ({@code t=<ts>,v1=<hex>[,v1=<prevHex>]}).
     *
     * @param primarySecret primary {@code whsec_*} signing secret
     * @param timestamp positive Unix timestamp in seconds
     * @param rawBody exact raw UTF-8 body bytes
     * @param previousSecret optional secondary/previous {@code whsec_*} secret for dual-signature rotation
     * @return canonical {@code X-Webhook-Signature} header value
     */
    public static String buildSignatureHeader(
            String primarySecret,
            long timestamp,
            byte[] rawBody,
            String previousSecret
    ) {
        if (!isValidWebhookSecretFormat(primarySecret)) {
            throw new IllegalArgumentException("Primary webhook secret must use valid whsec_* format.");
        }
        if (timestamp < 1L || timestamp > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException("Webhook timestamp must be a positive Unix timestamp.");
        }
        Objects.requireNonNull(rawBody, "rawBody");
        StringBuilder sb = new StringBuilder();
        sb.append("t=").append(timestamp).append(",v1=").append(computeSignatureHex(primarySecret, timestamp, rawBody));
        if (previousSecret != null && !previousSecret.isEmpty()) {
            if (!isValidWebhookSecretFormat(previousSecret)) {
                throw new IllegalArgumentException("Previous webhook secret must use valid whsec_* format.");
            }
            sb.append(",v1=").append(computeSignatureHex(previousSecret, timestamp, rawBody));
        }
        return sb.toString();
    }

    /**
     * Computes lowercase hex HMAC-SHA256 over {@code "{timestamp}."} concatenated with raw body bytes.
     *
     * @param secret webhook signing secret
     * @param timestamp Unix timestamp seconds
     * @param rawBody raw body bytes
     * @return 64-char lowercase hex signature
     */
    public static String computeSignatureHex(String secret, long timestamp, byte[] rawBody) {
        return LOWER_HEX.formatHex(computeSignatureBytes(secret.getBytes(StandardCharsets.UTF_8), timestamp, rawBody));
    }

    private static byte[] computeSignatureBytes(byte[] keyBytes, long timestamp, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(keyBytes, HMAC_ALGORITHM));
            byte[] prefix = (timestamp + ".").getBytes(StandardCharsets.UTF_8);
            mac.update(prefix);
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Parses a strict {@code X-Webhook-Signature} header ({@code t=<unix>,v1=<64-lower-hex>[,v1=...]}).
     *
     * @param headerValue raw header value
     * @return parsed header or {@code null} if malformed
     */
    public static ParsedSignatureHeader parseSignatureHeader(String headerValue) {
        if (headerValue == null) {
            return null;
        }
        String trimmed = trimAsciiOws(headerValue);
        if (trimmed.isEmpty() || trimmed.length() > PaymosCatalog.MAX_WEBHOOK_HEADER_BYTES) {
            return null;
        }
        if (hasForbiddenHeaderValueChar(trimmed) || !PaymosCheckoutUrl.isPrintableAsciiOnly(trimmed)) {
            return null;
        }
        if (trimmed.contains(", ")) {
            return null;
        }
        String[] parts = trimmed.split(",", -1);
        long timestamp = -1L;
        int timestampCount = 0;
        List<String> v1Sigs = new ArrayList<>(2);
        for (String part : parts) {
            if (part.isEmpty()) {
                return null;
            }
            int eq = part.indexOf('=');
            if (eq <= 0 || eq != part.lastIndexOf('=')) {
                return null;
            }
            String key = part.substring(0, eq);
            String val = part.substring(eq + 1);
            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !UNIX_TIMESTAMP_PATTERN.matcher(val).matches()) {
                    return null;
                }
                try {
                    long parsed = Long.parseLong(val);
                    if (parsed < 1L || parsed > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
                        return null;
                    }
                    timestamp = parsed;
                } catch (NumberFormatException ex) {
                    return null;
                }
            } else if ("v1".equals(key)) {
                if (!LOWER_HEX_64_PATTERN.matcher(val).matches()) {
                    return null;
                }
                v1Sigs.add(val);
                if (v1Sigs.size() > PaymosCatalog.MAX_WEBHOOK_SIGNATURES) {
                    return null;
                }
            } else if (!RFC9110_FIELD_NAME_PATTERN.matcher(key).matches()) {
                return null;
            }
        }
        if (timestampCount != 1 || v1Sigs.isEmpty()) {
            return null;
        }
        return new ParsedSignatureHeader(timestamp, v1Sigs);
    }

    /**
     * Verifies {@code X-Webhook-Signature} in branchless constant time across primary + optional
     * secondary secrets without early-exit or secret-presence timing oracles.
     *
     * @param signatureHeader raw {@code X-Webhook-Signature} header value
     * @param rawBody exact raw request body bytes
     * @param candidateSecrets list of 1..{@value PaymosCatalog#MAX_ROTATION_SECRETS} candidate secrets
     * @param nowSeconds current Unix timestamp in seconds
     * @param toleranceSeconds replay window tolerance ({@code 0..3600})
     * @return immutable {@link SignatureVerificationResult}
     */
    public static SignatureVerificationResult verifySignature(
            String signatureHeader,
            byte[] rawBody,
            List<String> candidateSecrets,
            long nowSeconds,
            int toleranceSeconds
    ) {
        if (rawBody == null) {
            return SignatureVerificationResult.fail("invalid_body", "Webhook rawBody is required.", -1L, -1L);
        }
        if (rawBody.length > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            return SignatureVerificationResult.fail(
                    "payload_too_large", "Webhook payload exceeds maximum allowed size.", -1L, -1L);
        }
        if (toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            return SignatureVerificationResult.fail(
                    "invalid_tolerance", "Webhook timestamp tolerance is out of range.", -1L, -1L);
        }
        if (nowSeconds < 1L || nowSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return SignatureVerificationResult.fail(
                    "invalid_timestamp", "Current timestamp is invalid.", -1L, -1L);
        }
        if (signatureHeader == null || trimAsciiOws(signatureHeader).isEmpty()) {
            return SignatureVerificationResult.fail(
                    "missing_signature", "Missing X-Webhook-Signature header.", -1L, -1L);
        }
        ParsedSignatureHeader parsed = parseSignatureHeader(signatureHeader);
        if (parsed == null) {
            return SignatureVerificationResult.fail(
                    "malformed_header", "Malformed X-Webhook-Signature header.", -1L, -1L);
        }

        List<byte[]> keyBuffers = new ArrayList<>();
        boolean allValid = candidateSecrets != null
                && !candidateSecrets.isEmpty()
                && candidateSecrets.size() <= PaymosCatalog.MAX_ROTATION_SECRETS;
        if (allValid) {
            for (String sec : candidateSecrets) {
                if (!isValidWebhookSecretFormat(sec)) {
                    allValid = false;
                    keyBuffers.add(DUMMY_TIMING_HMAC_KEY);
                } else {
                    keyBuffers.add(sec.getBytes(StandardCharsets.UTF_8));
                }
            }
        } else {
            allValid = false;
            keyBuffers.add(DUMMY_TIMING_HMAC_KEY);
        }

        int matched = 0;
        int matchedIndex = -1;
        int matchedSecretIndex = -1;
        for (int sIdx = 0; sIdx < keyBuffers.size(); sIdx++) {
            byte[] expected = computeSignatureBytes(keyBuffers.get(sIdx), parsed.timestamp(), rawBody);
            for (int vIdx = 0; vIdx < parsed.signatures().size(); vIdx++) {
                byte[] provided = LOWER_HEX.parseHex(parsed.signatures().get(vIdx));
                boolean eq = MessageDigest.isEqual(provided, expected);
                if (eq && matched == 0) {
                    matched = 1;
                    matchedIndex = vIdx;
                    matchedSecretIndex = sIdx;
                }
            }
        }

        long skew = Math.abs(nowSeconds - parsed.timestamp());
        if (!allValid) {
            return SignatureVerificationResult.fail(
                    "signature_mismatch", "Webhook signature verification failed.", parsed.timestamp(), skew);
        }
        if (skew > toleranceSeconds) {
            return SignatureVerificationResult.fail(
                    "timestamp_skew",
                    "Webhook timestamp skew exceeds allowed tolerance.",
                    parsed.timestamp(),
                    skew);
        }
        if (matched == 1) {
            return SignatureVerificationResult.ok(parsed.timestamp(), matchedIndex, matchedSecretIndex, skew);
        }
        return SignatureVerificationResult.fail(
                "signature_mismatch", "Webhook signature did not match payload bytes.", parsed.timestamp(), skew);
    }

    // -------------------------------------------------------------------------
    // Strict pre-body HTTP preflight (405 -> 413 -> 415 -> 400 + Connection: close)
    // -------------------------------------------------------------------------

    /**
     * Validates HTTP webhook request framing strictly BEFORE reading any request body stream:
     * <ol>
     *   <li>{@code 405} + {@code Allow: POST} + {@code Connection: close}</li>
     *   <li>{@code 413} + {@code Connection: close} for declared {@code Content-Length > maxBodyBytes}</li>
     *   <li>{@code 415} + {@code Connection: close} for non-identity {@code Content-Encoding} or
     *       non-UTF-8-JSON {@code Content-Type}</li>
     *   <li>{@code 400} + {@code Connection: close} for malformed URL path/query ({@code %ZZ},
     *       {@code %00..%1F}/{@code %7F}), bad headers, conflicting framing headers, forbidden
     *       legacy signature headers, or duplicate {@code X-Webhook-Signature}</li>
     * </ol>
     *
     * @param method HTTP method
     * @param rawRequestUri raw request path and optional query string
     * @param headers raw HTTP header multi-map
     * @param maxBodyBytes maximum allowed body size in bytes
     * @param instance optional RFC 9457 instance path
     * @return {@link PreflightResult#pass()} or rejection with {@code closeConnection = true}
     */
    public static PreflightResult preflightHttpRequest(
            String method,
            String rawRequestUri,
            Map<String, List<String>> headers,
            int maxBodyBytes,
            String instance
    ) {
        String safeInstance = safeInstancePath(instance);

        // 1. 405 Method Not Allowed (method + _method query + method override headers)
        if (!"POST".equals(method)) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(405, "method_not_allowed", "Method Not Allowed",
                            "Paymos webhook endpoints accept HTTP POST requests only.", safeInstance),
                    true,
                    Map.of("Allow", "POST"));
        }
        if (hasMethodOverrideQueryParam(rawRequestUri)) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(405, "method_not_allowed", "Method Not Allowed",
                            "HTTP method override query parameter is not permitted.", safeInstance),
                    true,
                    Map.of("Allow", "POST"));
        }

        List<String> contentLengths = new ArrayList<>();
        List<String> transferEncodings = new ArrayList<>();
        List<String> contentEncodings = new ArrayList<>();
        List<String> contentTypes = new ArrayList<>();
        List<String> signatures = new ArrayList<>();
        boolean hasForbiddenAlias = false;
        boolean invalidHeaderSyntax = false;

        if (headers != null) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                String name = entry.getKey();
                if (name == null || !RFC9110_FIELD_NAME_PATTERN.matcher(name).matches()) {
                    invalidHeaderSyntax = true;
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (METHOD_OVERRIDE_HEADERS.contains(lower)) {
                    return PreflightResult.reject(
                            PaymosProblemDetails.of(405, "method_not_allowed", "Method Not Allowed",
                                    "HTTP method override headers are not permitted.", safeInstance),
                            true,
                            Map.of("Allow", "POST"));
                }
                List<String> vals = entry.getValue();
                if (vals == null) {
                    continue;
                }
                for (String val : vals) {
                    if (val == null || hasForbiddenHeaderValueChar(val)) {
                        invalidHeaderSyntax = true;
                        continue;
                    }
                    if (FORBIDDEN_SIGNATURE_ALIASES.contains(lower)) {
                        hasForbiddenAlias = true;
                    } else if ("content-length".equals(lower)) {
                        contentLengths.add(val);
                    } else if ("transfer-encoding".equals(lower)) {
                        transferEncodings.add(val);
                    } else if ("content-encoding".equals(lower)) {
                        contentEncodings.add(val);
                    } else if ("content-type".equals(lower)) {
                        contentTypes.add(val);
                    } else if ("x-webhook-signature".equals(lower)) {
                        signatures.add(val);
                    }
                }
            }
        }

        // 2. 413 Payload Too Large (single valid Content-Length > maxBodyBytes when no TE)
        if (transferEncodings.isEmpty() && contentLengths.size() == 1) {
            long cl = parseContentLengthStatus(contentLengths.get(0), maxBodyBytes);
            if (cl == -2L) {
                return PreflightResult.reject(
                        PaymosProblemDetails.of(413, "payload_too_large", "Payload Too Large",
                                "Webhook payload exceeds maximum allowed size (" + maxBodyBytes + " bytes).",
                                safeInstance),
                        true,
                        Map.of());
            }
        }

        // 3. 415 Unsupported Media Type (Content-Encoding first, then Content-Type)
        if (!contentEncodings.isEmpty() && !isIdentityContentEncoding(contentEncodings)) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(415, "unsupported_content_encoding", "Unsupported Media Type",
                            "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
                            safeInstance),
                    true,
                    Map.of());
        }
        if (contentTypes.size() != 1 || !isJsonWebhookContentType(contentTypes.get(0))) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(415, "unsupported_media_type", "Unsupported Media Type",
                            "Webhook requests must specify Content-Type: application/json (UTF-8).",
                            safeInstance),
                    true,
                    Map.of());
        }

        // 4. 400 Bad Request: URL syntax (%ZZ, %00..%1F, %7F) + header syntax & framing
        if (!isValidWebhookUrlSyntax(rawRequestUri)) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "invalid_url", "Bad Request",
                            "Webhook request URL contains invalid percent-encoding or disallowed characters.",
                            safeInstance),
                    true,
                    Map.of());
        }
        if (invalidHeaderSyntax) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "malformed_header", "Bad Request",
                            "HTTP header name or value violates RFC 9110 syntax.", safeInstance),
                    true,
                    Map.of());
        }
        if (!contentLengths.isEmpty() && !transferEncodings.isEmpty()) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "conflicting_framing_headers", "Bad Request",
                            "Content-Length and Transfer-Encoding headers must not coexist.", safeInstance),
                    true,
                    Map.of());
        }
        if (!transferEncodings.isEmpty() && !isValidTransferEncoding(transferEncodings)) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "invalid_transfer_encoding", "Bad Request",
                            "Unsupported or malformed Transfer-Encoding header.", safeInstance),
                    true,
                    Map.of());
        }
        if (contentLengths.size() > 1) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "invalid_content_length", "Bad Request",
                            "Duplicate Content-Length headers are forbidden.", safeInstance),
                    true,
                    Map.of());
        }
        if (contentLengths.size() == 1) {
            long cl = parseContentLengthStatus(contentLengths.get(0), maxBodyBytes);
            if (cl == -1L) {
                return PreflightResult.reject(
                        PaymosProblemDetails.of(400, "invalid_content_length", "Bad Request",
                                "Invalid Content-Length header.", safeInstance),
                        true,
                        Map.of());
            }
            if (cl == -2L) {
                return PreflightResult.reject(
                        PaymosProblemDetails.of(413, "payload_too_large", "Payload Too Large",
                                "Webhook payload exceeds maximum allowed size (" + maxBodyBytes + " bytes).",
                                safeInstance),
                        true,
                        Map.of());
            }
        }
        if (hasForbiddenAlias) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "forbidden_legacy_header", "Bad Request",
                            "Non-canonical webhook signature header is forbidden; send ONLY X-Webhook-Signature.",
                            safeInstance),
                    true,
                    Map.of());
        }
        if (signatures.size() > 1
                || (signatures.size() == 1
                        && (trimAsciiOws(signatures.get(0)).contains(", ")
                                || hasDuplicateTimestamp(trimAsciiOws(signatures.get(0)))))) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "duplicate_header", "Bad Request",
                            "Duplicate X-Webhook-Signature header is forbidden.", safeInstance),
                    true,
                    Map.of());
        }

        return PreflightResult.pass();
    }

    // -------------------------------------------------------------------------
    // Full envelope parsing + 403 environment + 3-family domain validation
    // -------------------------------------------------------------------------

    /**
     * Verifies signature, parses strict RFC 8259 JSON, enforces {@code 403} environment isolation
     * ({@code is_test}), and validates all 3 Paymos webhook families BEFORE replay-store admission.
     *
     * @param signatureHeader raw {@code X-Webhook-Signature} header value
     * @param rawBody exact raw body bytes
     * @param candidateSecrets 1..4 candidate {@code whsec_*} secrets
     * @param expectedIsTest {@code true} for sandbox endpoint, {@code false} for live endpoint
     * @param nowSeconds current Unix timestamp seconds
     * @param toleranceSeconds signature replay tolerance in seconds
     * @param strictEventType whether to reject unknown {@code event_type} values
     * @param instance optional RFC 9457 instance path
     * @return {@link PreflightResult#pass(VerifiedWebhookEvent)} or RFC 9457 rejection
     */
    public static PreflightResult verifyAndValidateEvent(
            String signatureHeader,
            byte[] rawBody,
            List<String> candidateSecrets,
            boolean expectedIsTest,
            long nowSeconds,
            int toleranceSeconds,
            boolean strictEventType,
            String instance
    ) {
        String safeInstance = safeInstancePath(instance);

        SignatureVerificationResult sig = verifySignature(
                signatureHeader, rawBody, candidateSecrets, nowSeconds, toleranceSeconds);
        if (!sig.valid()) {
            if ("payload_too_large".equals(sig.reason())) {
                return PreflightResult.reject(
                        PaymosProblemDetails.of(413, "payload_too_large", "Payload Too Large",
                                "Webhook payload exceeds maximum allowed size.", safeInstance),
                        true,
                        Map.of());
            }
            return PreflightResult.reject(
                    PaymosProblemDetails.of(401, "invalid_signature", "Unauthorized",
                            "Webhook signature verification failed.", safeInstance),
                    false,
                    Map.of());
        }

        Map<String, Object> envelope;
        try {
            envelope = PaymosJson.parseObject(rawBody);
        } catch (PaymosJson.JsonException | IllegalArgumentException ex) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(400, "invalid_json", "Bad Request",
                            "Webhook payload is not a valid strict UTF-8 JSON object.", safeInstance),
                    false,
                    Map.of());
        }

        String eventId = validateWebhookIdentifier(envelope.get("event_id"));
        if (eventId == null || eventId.contains("/") || eventId.contains("\\")) {
            return badRequest("validation_error", "Webhook payload is missing a valid event_id.", safeInstance);
        }
        String eventType = validateWebhookIdentifier(envelope.get("event_type"));
        if (eventType == null || !PaymosCheckoutUrl.isPrintableAsciiOnly(eventType)) {
            return badRequest("validation_error", "Webhook payload is missing a valid printable ASCII event_type.", safeInstance);
        }
        boolean knownEventType = PaymosCatalog.isWebhookEvent(eventType);
        if (strictEventType && !knownEventType) {
            return badRequest("validation_error", "Webhook event_type is not in the canonical Paymos catalog.", safeInstance);
        }
        Long versionLong = PaymosInvoiceReconciler.asStrictInteger(envelope.get("version"));
        if (versionLong == null || versionLong < 1L || versionLong > Integer.MAX_VALUE) {
            return badRequest("validation_error", "Webhook payload is missing required positive integer field version.", safeInstance);
        }
        Long occurredAt = PaymosInvoiceReconciler.optionalUnixSeconds(envelope.get("occurred_at"));
        if (occurredAt == null) {
            return badRequest("validation_error", "Webhook payload is missing required positive Unix timestamp occurred_at.", safeInstance);
        }
        Object rawData = envelope.get("data");
        if (!(rawData instanceof Map<?, ?> rawDataMap)) {
            return badRequest("validation_error", "Webhook payload is missing required object field data.", safeInstance);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) rawDataMap;

        // Non-invoice events MUST NOT carry payment_url or hosted_checkout_url
        if (!eventType.startsWith("invoice.")) {
            if (data.get("payment_url") != null || data.get("hosted_checkout_url") != null) {
                return badRequest("validation_error",
                        "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.",
                        safeInstance);
            }
        }

        // 403 Environment isolation checked BEFORE replay store!
        Object rawIsTest = data.get("is_test");
        if (!(rawIsTest instanceof Boolean isTestBool) || isTestBool != expectedIsTest) {
            return PreflightResult.reject(
                    PaymosProblemDetails.of(403, "environment_mismatch", "Forbidden",
                            "Webhook payload environment (is_test) does not match endpoint environment.",
                            safeInstance),
                    false,
                    Map.of());
        }

        // Numeric financial ban + credential leak ban across ALL families BEFORE replay store
        try {
            PaymosInvoiceReconciler.assertNoNumericFinancialFields(data);
            PaymosInvoiceReconciler.assertNoCredentialLeak(data, true, true);
        } catch (RuntimeException ex) {
            return badRequest("invalid_webhook_payload",
                    "Webhook payload contains disallowed numeric financial fields or credentials.",
                    safeInstance);
        }

        // Strict integer coupled (network, chain_id) across top-level & nested payment payloads
        if (hasInvalidNetworkOrChainId(data, expectedIsTest)) {
            return badRequest("invalid_chain_id",
                    "Webhook payload contains an invalid, non-integer, testnet-only, or network-mismatched chain_id.",
                    safeInstance);
        }
        if (data.get("payment") instanceof Map<?, ?> payMap) {
            if (hasInvalidNetworkOrChainId(payMap, expectedIsTest)) {
                return badRequest("invalid_chain_id",
                        "Webhook payment payload contains an invalid, non-integer, testnet-only, or network-mismatched chain_id.",
                        safeInstance);
            }
        }

        // Family-specific strict 1-to-1 event_type <-> status + is_final + asset-network validation
        if (eventType.startsWith("invoice.")) {
            PreflightResult invErr = validateInvoiceWebhookFamily(eventType, occurredAt, expectedIsTest, data, safeInstance);
            if (invErr != null) {
                return invErr;
            }
        } else if (WITHDRAWAL_EVENT_ALLOWED_STATUSES.containsKey(eventType)) {
            PreflightResult wdErr = validateWithdrawalWebhookFamily(eventType, expectedIsTest, data, safeInstance);
            if (wdErr != null) {
                return wdErr;
            }
        } else if (DEPOSIT_EVENT_STATUS.containsKey(eventType)) {
            PreflightResult depErr = validateDepositWebhookFamily(eventType, expectedIsTest, data, safeInstance);
            if (depErr != null) {
                return depErr;
            }
        }

        String payloadSha256 = sha256Hex(rawBody);
        VerifiedWebhookEvent verified = new VerifiedWebhookEvent(
                eventId,
                eventType,
                knownEventType,
                versionLong.intValue(),
                occurredAt,
                isTestBool,
                data,
                payloadSha256
        );
        return PreflightResult.pass(verified);
    }

    private static PreflightResult validateInvoiceWebhookFamily(
            String eventType,
            long occurredAt,
            boolean expectedIsTest,
            Map<String, Object> data,
            String instance
    ) {
        String invoiceId;
        try {
            invoiceId = PaymosInvoiceReconciler.assertValidInvoiceId(data.get("invoice_id"));
        } catch (IllegalArgumentException ex) {
            return badRequest("invalid_invoice_payload", "Invoice webhook payload contains an invalid invoice_id.", instance);
        }

        // Strict validation of nested order & payment (including paid == received, deposit compat, coupled chain_id)
        try {
            if (data.get("order") != null) {
                PaymosInvoiceReconciler.normalizeOrderInfo(data.get("order"));
            }
            if (data.get("payment") != null) {
                PaymosInvoiceReconciler.normalizePaymentInfo(data.get("payment"), expectedIsTest);
            }
        } catch (RuntimeException ex) {
            return badRequest("invalid_invoice_payload",
                    "Invoice webhook order or payment payload violates Paymos domain invariants.",
                    instance);
        }

        Object rawPayUrl = data.get("payment_url");
        if (rawPayUrl != null) {
            if (!(rawPayUrl instanceof String url)) {
                return badRequest("invalid_payment_url", "Invoice webhook payment_url must be a string.", instance);
            }
            try {
                PaymosCheckoutUrl.validateCheckoutUrl(url, invoiceId);
            } catch (IllegalArgumentException ex) {
                return badRequest("invalid_payment_url",
                        "Invoice webhook payment_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
                        instance);
            }
        }

        Object rawHostedUrl = data.get("hosted_checkout_url");
        if (rawHostedUrl != null) {
            if (!(rawHostedUrl instanceof String url)) {
                return badRequest("invalid_payment_url", "Invoice webhook hosted_checkout_url must be a string.", instance);
            }
            try {
                PaymosCheckoutUrl.validateCheckoutUrl(url, invoiceId);
            } catch (IllegalArgumentException ex) {
                return badRequest("invalid_payment_url",
                        "Invoice webhook hosted_checkout_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
                        instance);
            }
        }

        Long expiresAt;
        try {
            expiresAt = PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("expires_at"), "expires_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("updated_at"), "updated_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("created_at"), "created_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("completed_at"), "completed_at");
        } catch (RuntimeException ex) {
            return badRequest("invalid_invoice_payload",
                    "Invoice webhook timestamp field must be a strict positive integer Unix timestamp in seconds.",
                    instance);
        }

        if ("invoice.paid_late".equals(eventType)) {
            Object rawStatus = data.get("status");
            if (rawStatus != null && !"expired".equals(rawStatus) && !"underpaid".equals(rawStatus)) {
                return badRequest("invalid_paid_late_status",
                        "invoice.paid_late payload must preserve terminal status \"expired\" or \"underpaid\".",
                        instance);
            }
            if (!Boolean.TRUE.equals(data.get("is_final"))) {
                return badRequest("invalid_invoice_payload",
                        "invoice.paid_late payload requires strict is_final === true.",
                        instance);
            }
            if (!Boolean.TRUE.equals(data.get("paid_late"))) {
                return badRequest("invalid_invoice_payload",
                        "invoice.paid_late payload requires strict boolean paid_late === true.",
                        instance);
            }
            long effectivePaidLateAt = occurredAt;
            if (data.get("paid_late_at") != null) {
                Long parsedLate = PaymosInvoiceReconciler.optionalUnixSeconds(data.get("paid_late_at"));
                if (parsedLate == null) {
                    return badRequest("invalid_paid_late_timestamp",
                            "invoice.paid_late paid_late_at must be a positive integer Unix timestamp.",
                            instance);
                }
                effectivePaidLateAt = parsedLate;
            }
            if (expiresAt != null && effectivePaidLateAt < expiresAt) {
                return badRequest("invalid_paid_late_timestamp",
                        "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
                        instance);
            }
        } else if (INVOICE_EVENT_STATUS.containsKey(eventType)) {
            PaymosCatalog.InvoiceStatus expected = INVOICE_EVENT_STATUS.get(eventType);
            Object rawStatus = data.get("status");
            if (rawStatus != null && !expected.wireName().equals(rawStatus)) {
                return badRequest("event_status_mismatch",
                        "Invoice webhook data.status contradicts event_type.",
                        instance);
            }
            Object rawFinal = data.get("is_final");
            if (rawFinal != null && (!(rawFinal instanceof Boolean b) || b != expected.isTerminal())) {
                return badRequest("invalid_invoice_payload",
                        "Invoice webhook data.is_final contradicts invoice status.",
                        instance);
            }
            Object rawPaidLate = data.get("paid_late");
            if (rawPaidLate != null) {
                if (!(rawPaidLate instanceof Boolean plBool)
                        || (plBool && expected != PaymosCatalog.InvoiceStatus.EXPIRED
                                && expected != PaymosCatalog.InvoiceStatus.UNDERPAID)) {
                    return badRequest("invalid_invoice_payload",
                            "Invoice webhook data.paid_late is invalid for this status.",
                            instance);
                }
            }
            if (data.get("paid_late_at") != null) {
                Long parsedLate = PaymosInvoiceReconciler.optionalUnixSeconds(data.get("paid_late_at"));
                if (parsedLate == null
                        || (expected != PaymosCatalog.InvoiceStatus.EXPIRED
                                && expected != PaymosCatalog.InvoiceStatus.UNDERPAID)
                        || (expiresAt != null && parsedLate < expiresAt)) {
                    return badRequest("invalid_paid_late_timestamp",
                            "Invoice webhook paid_late_at is invalid for this status or timestamp.",
                            instance);
                }
            }
        }
        return null;
    }

    private static PreflightResult validateWithdrawalWebhookFamily(
            String eventType,
            boolean expectedIsTest,
            Map<String, Object> data,
            String instance
    ) {
        Set<String> allowedStatuses = WITHDRAWAL_EVENT_ALLOWED_STATUSES.get(eventType);
        boolean expectedFinal = WITHDRAWAL_EVENT_IS_FINAL.get(eventType);

        Object rawStatus = data.get("status");
        if (rawStatus != null && (!(rawStatus instanceof String s) || !allowedStatuses.contains(s))) {
            return badRequest("event_status_mismatch",
                    "Withdrawal webhook data.status contradicts event_type.", instance);
        }
        Object rawFinal = data.get("is_final");
        if (rawFinal != null && (!(rawFinal instanceof Boolean b) || b != expectedFinal)) {
            return badRequest("invalid_withdrawal_payload",
                    "Withdrawal webhook data.is_final contradicts event_type.", instance);
        }

        String currency = null;
        if (data.get("currency") != null) {
            if (!(data.get("currency") instanceof String c) || !PaymosCatalog.isCryptoAsset(c)) {
                return badRequest("invalid_withdrawal_payload",
                        "Withdrawal webhook currency is not a supported Paymos crypto asset.", instance);
            }
            currency = c;
        }
        String normalizedNet = null;
        if (data.get("network") != null) {
            if (!(data.get("network") instanceof String rawNet)) {
                return badRequest("invalid_withdrawal_payload",
                        "Withdrawal webhook network must be a string.", instance);
            }
            String net = (expectedIsTest && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
            if (!PaymosCatalog.isWithdrawalNetwork(net)) {
                return badRequest("invalid_withdrawal_payload",
                        "Withdrawal webhook network is not a supported Paymos withdrawal network.", instance);
            }
            normalizedNet = net;
        }
        if (currency != null && normalizedNet != null
                && !PaymosCatalog.isAssetCompatibleWithNetwork(
                        currency, normalizedNet, PaymosCatalog.NetworkScope.WITHDRAWAL)) {
            return badRequest("invalid_withdrawal_payload",
                    "Withdrawal webhook currency and network pair is not supported.", instance);
        }
        try {
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("created_at"), "created_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("updated_at"), "updated_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("completed_at"), "completed_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("failed_at"), "failed_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("cancelled_at"), "cancelled_at");
        } catch (RuntimeException ex) {
            return badRequest("invalid_withdrawal_payload",
                    "Withdrawal webhook timestamp field must be a strict positive Unix timestamp in seconds.", instance);
        }
        return null;
    }

    private static PreflightResult validateDepositWebhookFamily(
            String eventType,
            boolean expectedIsTest,
            Map<String, Object> data,
            String instance
    ) {
        String expectedStatus = DEPOSIT_EVENT_STATUS.get(eventType);
        boolean expectedFinal = DEPOSIT_EVENT_IS_FINAL.get(eventType);

        Object rawStatus = data.get("status");
        if (rawStatus != null && !expectedStatus.equals(rawStatus)) {
            return badRequest("event_status_mismatch",
                    "Payment channel deposit webhook data.status contradicts event_type.", instance);
        }
        Object rawFinal = data.get("is_final");
        if (rawFinal != null && (!(rawFinal instanceof Boolean b) || b != expectedFinal)) {
            return badRequest("invalid_deposit_payload",
                    "Payment channel deposit webhook data.is_final contradicts event_type.", instance);
        }

        String currency = null;
        if (data.get("currency") != null) {
            if (!(data.get("currency") instanceof String c) || !PaymosCatalog.isCryptoAsset(c)) {
                return badRequest("invalid_deposit_payload",
                        "Payment channel deposit webhook currency is not a supported Paymos crypto asset.",
                        instance);
            }
            currency = c;
        }
        String normalizedNet = null;
        if (data.get("network") != null) {
            if (!(data.get("network") instanceof String rawNet)) {
                return badRequest("invalid_deposit_payload",
                        "Payment channel deposit webhook network must be a string.", instance);
            }
            String net = (expectedIsTest && "TON_TESTNET".equals(rawNet)) ? "TON" : rawNet;
            if (!PaymosCatalog.isChannelNetwork(net)) {
                return badRequest("invalid_deposit_payload",
                        "Payment channel deposit webhook network is not one of the 11 supported channel networks.",
                        instance);
            }
            normalizedNet = net;
        }
        if (currency != null && normalizedNet != null
                && !PaymosCatalog.isAssetCompatibleWithNetwork(
                        currency, normalizedNet, PaymosCatalog.NetworkScope.CHANNEL)) {
            return badRequest("invalid_deposit_payload",
                    "Payment channel deposit webhook currency and network pair is not supported.", instance);
        }
        if (data.get("amount") != null && !PaymosInvoiceReconciler.isCanonicalPositiveDecimal18(data.get("amount"))) {
            return badRequest("invalid_deposit_payload",
                    "Payment channel deposit webhook amount must be a positive canonical decimal string.", instance);
        }
        try {
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("created_at"), "created_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("updated_at"), "updated_at");
            PaymosInvoiceReconciler.strictOptionalUnixSeconds(data.get("confirmed_at"), "confirmed_at");
        } catch (RuntimeException ex) {
            return badRequest("invalid_deposit_payload",
                    "Payment channel deposit webhook timestamp field must be a strict positive Unix timestamp in seconds.",
                    instance);
        }
        return null;
    }

    private static boolean hasInvalidNetworkOrChainId(Map<?, ?> map, boolean expectedIsTest) {
        Object rawNet = map.get("network");
        if ("TON_TESTNET".equals(rawNet) && !expectedIsTest) {
            return true;
        }
        Object rawChain = map.get("chain_id");
        if (rawChain != null) {
            Long parsedChain = PaymosInvoiceReconciler.asStrictInteger(rawChain);
            if (parsedChain == null) {
                return true;
            }
            String netStr = rawNet instanceof String s ? s : null;
            if (!PaymosCatalog.isValidCoupledNetworkChainId(netStr, parsedChain, expectedIsTest)) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Internal HTTP & string helpers
    // -------------------------------------------------------------------------

    private static PreflightResult badRequest(String code, String detail, String instance) {
        return PreflightResult.reject(
                PaymosProblemDetails.of(400, code, "Bad Request", detail, instance),
                false,
                Map.of());
    }

    private static String safeInstancePath(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        String scrubbed = PaymosRedactor.redactAndTruncate(raw, 256);
        int q = scrubbed.indexOf('?');
        return q >= 0 ? scrubbed.substring(0, q) : scrubbed;
    }

    static String sha256Hex(byte[] bytes) {
        try {
            return LOWER_HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    static String trimAsciiOws(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && (value.charAt(start) == ' ' || value.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (value.charAt(end - 1) == ' ' || value.charAt(end - 1) == '\t')) {
            end--;
        }
        return value.substring(start, end);
    }

    private static boolean hasForbiddenHeaderValueChar(String value) {
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            return true;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x08 || (c >= 0x0A && c <= 0x1F) || c >= 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIdentityContentEncoding(List<String> values) {
        if (values.size() != 1) {
            return false;
        }
        String raw = values.get(0);
        if (raw.indexOf(',') >= 0) {
            return false;
        }
        String trimmed = trimAsciiOws(raw);
        return "identity".equalsIgnoreCase(trimmed);
    }

    /**
     * Checks whether a {@code Content-Type} header value is strict UTF-8 JSON
     * ({@code application/json} or {@code application/*+json} with optional {@code charset=utf-8}).
     *
     * @param headerValue raw {@code Content-Type} header value
     * @return {@code true} if valid
     */
    public static boolean isJsonWebhookContentType(String headerValue) {
        if (headerValue == null || hasForbiddenHeaderValueChar(headerValue)) {
            return false;
        }
        String trimmed = trimAsciiOws(headerValue);
        if (trimmed.isEmpty() || trimmed.indexOf(',') >= 0) {
            return false;
        }
        String[] parts = trimmed.split(";", -1);
        String essence = trimAsciiOws(parts[0]).toLowerCase(Locale.ROOT);
        if (!"application/json".equals(essence) && !STRUCTURED_JSON_MEDIA_TYPE.matcher(essence).matches()) {
            return false;
        }
        int charsetCount = 0;
        for (int i = 1; i < parts.length; i++) {
            String param = trimAsciiOws(parts[i]);
            if (param.isEmpty()) {
                continue;
            }
            int eq = param.indexOf('=');
            if (eq < 1) {
                return false;
            }
            String rawName = trimAsciiOws(param.substring(0, eq));
            String rawVal = trimAsciiOws(param.substring(eq + 1));
            if (!RFC9110_FIELD_NAME_PATTERN.matcher(rawName).matches() || rawVal.isEmpty()) {
                return false;
            }
            String unquoted = rawVal;
            if (rawVal.startsWith("\"")) {
                if (rawVal.length() < 2 || !rawVal.endsWith("\"")) {
                    return false;
                }
                unquoted = rawVal.substring(1, rawVal.length() - 1);
                if (unquoted.indexOf('"') >= 0 || PaymosRedactor.containsControlChar(unquoted)) {
                    return false;
                }
            } else if (!RFC9110_FIELD_NAME_PATTERN.matcher(rawVal).matches()) {
                return false;
            }
            if ("charset".equalsIgnoreCase(rawName)) {
                charsetCount++;
                if (charsetCount > 1 || !"utf-8".equalsIgnoreCase(unquoted)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isValidTransferEncoding(List<String> values) {
        if (values.size() != 1) {
            return false;
        }
        String raw = values.get(0);
        if (raw.indexOf(',') >= 0) {
            return false;
        }
        return "chunked".equalsIgnoreCase(trimAsciiOws(raw));
    }

    /**
     * Parses a single {@code Content-Length} header: returns {@code >= 0} when valid, {@code -1} when
     * malformed ({@code 400}), or {@code -2} when exceeding {@code maxBodyBytes} ({@code 413}).
     */
    private static long parseContentLengthStatus(String raw, int maxBodyBytes) {
        if (raw == null || raw.indexOf(',') >= 0 || hasForbiddenHeaderValueChar(raw)) {
            return -1L;
        }
        String trimmed = trimAsciiOws(raw);
        if (!CONTENT_LENGTH_DIGITS.matcher(trimmed).matches() || trimmed.length() > 64) {
            return -1L;
        }
        if (trimmed.length() > 15) {
            return -2L;
        }
        long val = Long.parseLong(trimmed);
        return val > maxBodyBytes ? -2L : val;
    }

    private static boolean hasDuplicateTimestamp(String header) {
        int count = 0;
        for (String part : header.split(",", -1)) {
            int eq = part.indexOf('=');
            if (eq > 0 && "t".equals(trimAsciiOws(part.substring(0, eq)))) {
                count++;
                if (count > 1) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isValidWebhookUrlSyntax(String rawUrl) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return true;
        }
        if (rawUrl.length() > 8_192
                || PaymosRedactor.containsControlChar(rawUrl)
                || PaymosRedactor.containsUnpairedSurrogate(rawUrl)) {
            return false;
        }
        int hashIdx = rawUrl.indexOf('#');
        String pathAndQuery = hashIdx >= 0 ? rawUrl.substring(0, hashIdx) : rawUrl;
        return !PaymosCheckoutUrl.hasMalformedPercentEscape(pathAndQuery)
                && !ENCODED_CTL_PATTERN.matcher(pathAndQuery).find();
    }

    private static boolean hasMethodOverrideQueryParam(String rawUrl) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return false;
        }
        int qIdx = rawUrl.indexOf('?');
        if (qIdx < 0) {
            return false;
        }
        String query = rawUrl.substring(qIdx + 1);
        int hashIdx = query.indexOf('#');
        if (hashIdx >= 0) {
            query = query.substring(0, hashIdx);
        }
        if (query.isEmpty()) {
            return false;
        }
        for (String seg : query.split("[&;]")) {
            if (seg.isEmpty()) {
                continue;
            }
            int eq = seg.indexOf('=');
            String key = eq >= 0 ? seg.substring(0, eq) : seg;
            if ("_method".equalsIgnoreCase(key)) {
                return true;
            }
            if (key.indexOf('%') >= 0) {
                PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(key);
                for (String pass : mp.passes()) {
                    if ("_method".equalsIgnoreCase(pass)) {
                        return true;
                    }
                }
                if (mp.exceededMaxPasses()) {
                    String collapsed = key.replaceAll("(?i)%(?:25)+", "%");
                    PaymosCheckoutUrl.MultiPassResult mp2 = PaymosCheckoutUrl.inspectMultiPass(collapsed);
                    for (String pass : mp2.passes()) {
                        if ("_method".equalsIgnoreCase(pass)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static String validateWebhookIdentifier(Object raw) {
        if (!(raw instanceof String s) || s.isEmpty() || s.length() > 256) {
            return null;
        }
        if (s.getBytes(StandardCharsets.UTF_8).length > 256) {
            return null;
        }
        if (PaymosRedactor.containsControlChar(s)
                || PaymosRedactor.containsUnpairedSurrogate(s)
                || !s.trim().equals(s)) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            int cp = s.codePointAt(i);
            if (Character.isWhitespace(cp) || Character.getType(cp) == Character.FORMAT) {
                return null;
            }
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
        }
        if ("__proto__".equals(s) || "constructor".equals(s) || "prototype".equals(s)) {
            return null;
        }
        return s;
    }
}
