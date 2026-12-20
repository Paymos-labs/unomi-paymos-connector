package io.paymos.unomi.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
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
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and RFC 3986 encode-before-sort
 * query canonicalizer.
 *
 * <p>Implements the exact Paymos wire contract from {@code contract.json}:
 * <ul>
 *   <li>{@code Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}}</li>
 *   <li>{@code X-Request-Timestamp: {unix_seconds}}</li>
 *   <li>Canonical string: {@code {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}}</li>
 *   <li>{@code body_hash}: lowercase hex SHA-256 of exact UTF-8 body bytes, or {@code ""} when
 *       the request has no body (never {@code sha256("")})</li>
 *   <li>Strict lowercase credential prefixes and matching environments:
 *       {@code pk_live_*}/{@code rk_live_*} with {@code sk_live_*}, and
 *       {@code pk_test_*}/{@code rk_test_*} with {@code sk_test_*}</li>
 *   <li>Permits clean widget order IDs ({@code WGT_.abc123}, {@code WGT_!abc123},
 *       {@code order-wgt_123}, {@code wgt_123}) on {@code external_order_id} and
 *       {@code external_id} while blocking smuggled credentials, {@code Bearer ...} in
 *       {@code cursor}, and secrets in URL path or query</li>
 * </ul>
 */
public final class PaymosSigner {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final Pattern ASCII_METHOD_PATTERN = Pattern.compile("\\A[A-Za-z]{1,32}\\z");
    private static final Pattern ENCODED_CONTROL_PATTERN =
            Pattern.compile("(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f)");
    private static final Set<String> WIDGET_ALLOWED_QUERY_KEYS = Set.of(
            "external_order_id",
            "external_id"
    );
    private static final Pattern SANDBOX_SIM_INVOICE =
            Pattern.compile("\\A/v1/sandbox/invoices/[^/]+/simulate-payment\\z");
    private static final Pattern SANDBOX_SIM_CHANNEL =
            Pattern.compile("\\A/v1/sandbox/payment-channels/[^/]+/simulate-deposit\\z");
    private static final Pattern SANDBOX_SIM_REFUND =
            Pattern.compile("\\A/v1/sandbox/refunds/[^/]+/simulate\\z");
    private static final Pattern SANDBOX_SIM_WITHDRAWAL =
            Pattern.compile("\\A/v1/sandbox/withdrawals/[^/]+/simulate-completion\\z");

    private PaymosSigner() {
    }

    /**
     * Immutable signed request bundle with a secret-redacted {@link #toString()}.
     *
     * @param timestamp Unix timestamp string used for signing
     * @param bodyHash lowercase hex SHA-256 of request body bytes, or {@code ""} when body-less
     * @param stringToSign canonical 5-line string signed by HMAC-SHA256
     * @param signature Base64-encoded HMAC-SHA256 signature
     * @param authorization complete {@code Authorization} header value
     * @param headers immutable map of signed request headers
     */
    public record SignedRequest(
            String timestamp,
            String bodyHash,
            String stringToSign,
            String signature,
            String authorization,
            Map<String, String> headers
    ) {
        /**
         * Validates non-null signed request fields and copies {@code headers} defensively.
         *
         * @param timestamp Unix timestamp string
         * @param bodyHash body hash string
         * @param stringToSign canonical string to sign
         * @param signature Base64 signature
         * @param authorization Authorization header value
         * @param headers signed HTTP headers map
         */
        public SignedRequest {
            Objects.requireNonNull(timestamp, "timestamp");
            Objects.requireNonNull(bodyHash, "bodyHash");
            Objects.requireNonNull(stringToSign, "stringToSign");
            Objects.requireNonNull(signature, "signature");
            Objects.requireNonNull(authorization, "authorization");
            headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
        }

        @Override
        public String toString() {
            return "SignedRequest[timestamp=" + timestamp
                    + ", bodyHash=" + bodyHash
                    + ", signature=[REDACTED]"
                    + ", authorization=HMAC-SHA256 [REDACTED]]";
        }
    }

    private record EncodedPair(String key, String value) implements Comparable<EncodedPair> {
        @Override
        public int compareTo(EncodedPair other) {
            int cmp = this.key.compareTo(other.key);
            return cmp != 0 ? cmp : this.value.compareTo(other.value);
        }
    }

    /**
     * Validates a strict positive {@code 1..12}-digit canonical Unix timestamp string.
     *
     * @param timestamp candidate Unix timestamp string
     * @return validated timestamp string
     */
    public static String validateTimestamp(String timestamp) {
        if (!isCanonicalPositiveTimestamp(timestamp)) {
            throw new IllegalArgumentException(
                    "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros.");
        }
        return timestamp;
    }

    /**
     * Validates a strict positive {@code 1..12}-digit Unix timestamp integer.
     *
     * @param timestampSeconds Unix timestamp in seconds
     * @return canonical decimal timestamp string
     */
    public static String validateTimestamp(long timestampSeconds) {
        if (timestampSeconds <= 0L || timestampSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException(
                    "Request timestamp must be between 1 and " + PaymosCatalog.MAX_UNIX_TIMESTAMP + ".");
        }
        return Long.toString(timestampSeconds);
    }

    /**
     * Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact bytes, or {@code ""}
     * when there is no body (never {@code sha256("")}).
     *
     * @param body raw UTF-8 request body bytes, or {@code null}/empty when body-less
     * @return lowercase hex SHA-256 or {@code ""}
     */
    public static String bodyHash(byte[] body) {
        if (body == null || body.length == 0) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            return LOWER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Builds a deterministic RFC 3986 query string using strict encode-before-sort ordering.
     *
     * @param params query parameter map (values may be scalars or collections)
     * @return canonical query string starting with {@code '?'}, or {@code ""} when empty
     */
    public static String buildQuery(Map<String, ?> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<EncodedPair> encodedPairs = new ArrayList<>();
        for (Map.Entry<String, ?> entry : params.entrySet()) {
            String key = entry.getKey();
            if (key == null
                    || PaymosRedactor.containsControlChar(key)
                    || PaymosRedactor.containsUnpairedSurrogate(key)
                    || key.isBlank()) {
                throw new IllegalArgumentException(
                        "Query parameter keys must be non-blank without control characters or unpaired surrogates.");
            }
            rejectEmbeddedCredential(key, "Query parameter key", false);
            Object raw = entry.getValue();
            if (raw == null) {
                continue;
            }
            boolean allowWidget = WIDGET_ALLOWED_QUERY_KEYS.contains(key);
            String encodedKey = PaymosCheckoutUrl.rfc3986Encode(key);
            if (raw instanceof Collection<?> col) {
                if (col.isEmpty()) {
                    throw new IllegalArgumentException("Query filter collection cannot be empty for '" + key + "'.");
                }
                for (Object item : col) {
                    if (item == null) {
                        continue;
                    }
                    String str = String.valueOf(item);
                    if (PaymosRedactor.containsControlChar(str)
                            || PaymosRedactor.containsUnpairedSurrogate(str)) {
                        throw new IllegalArgumentException(
                                "Query parameter values must not contain control characters or unpaired surrogates.");
                    }
                    if (!str.isEmpty()) {
                        rejectEmbeddedCredential(str, "Query parameter value", allowWidget);
                        encodedPairs.add(new EncodedPair(encodedKey, PaymosCheckoutUrl.rfc3986Encode(str)));
                    }
                }
            } else {
                String str = String.valueOf(raw);
                if (PaymosRedactor.containsControlChar(str)
                        || PaymosRedactor.containsUnpairedSurrogate(str)) {
                    throw new IllegalArgumentException(
                            "Query parameter values must not contain control characters or unpaired surrogates.");
                }
                if (!str.isEmpty()) {
                    rejectEmbeddedCredential(str, "Query parameter value", allowWidget);
                    encodedPairs.add(new EncodedPair(encodedKey, PaymosCheckoutUrl.rfc3986Encode(str)));
                }
            }
        }
        if (encodedPairs.isEmpty()) {
            return "";
        }
        Collections.sort(encodedPairs);
        StringBuilder sb = new StringBuilder("?");
        for (int i = 0; i < encodedPairs.size(); i++) {
            if (i > 0) {
                sb.append('&');
            }
            EncodedPair pair = encodedPairs.get(i);
            sb.append(pair.key()).append('=').append(pair.value());
        }
        return sb.toString();
    }

    /**
     * Validates and canonicalizes a raw query string using RFC 3986 encode-before-sort ordering.
     *
     * @param rawQuery raw query string (with or without leading {@code '?'})
     * @return canonical query string starting with {@code '?'}, or {@code ""} when empty
     */
    public static String canonicalizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        if ("?".equals(rawQuery)) {
            throw new IllegalArgumentException("Query string must not be a bare '?'.");
        }
        if (!PaymosCheckoutUrl.isPrintableAsciiOnly(rawQuery)
                || rawQuery.indexOf('#') >= 0
                || rawQuery.indexOf('\\') >= 0) {
            throw new IllegalArgumentException(
                    "Query string must contain printable ASCII without whitespace, controls, '#', or '\\'.");
        }
        String trimmed = rawQuery.startsWith("?") ? rawQuery.substring(1) : rawQuery;
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Query string must not be a bare '?'.");
        }
        if (trimmed.indexOf('?') >= 0) {
            throw new IllegalArgumentException("Query string must not contain multiple '?' characters.");
        }
        List<EncodedPair> encodedPairs = parseAndValidateQueryPairs(trimmed);
        Collections.sort(encodedPairs);
        StringBuilder sb = new StringBuilder("?");
        for (int i = 0; i < encodedPairs.size(); i++) {
            if (i > 0) {
                sb.append('&');
            }
            EncodedPair pair = encodedPairs.get(i);
            sb.append(pair.key()).append('=').append(pair.value());
        }
        return sb.toString();
    }

    /**
     * Builds the exact canonical 5-line string signed by Paymos Merchant API requests.
     *
     * @param timestamp positive Unix timestamp string
     * @param method HTTP method token
     * @param path canonical API request path
     * @param query canonical query string (or {@code ""})
     * @param body raw UTF-8 request body bytes (or {@code null}/empty)
     * @return canonical string to sign
     */
    public static String stringToSign(String timestamp, String method, String path, String query, byte[] body) {
        String validTs = validateTimestamp(timestamp);
        if (method == null || !ASCII_METHOD_PATTERN.matcher(method).matches()) {
            throw new IllegalArgumentException("HTTP method must be a non-empty ASCII alphabetic token.");
        }
        String validPath = validateAndScrubPath(path);
        String safeQuery = query == null ? "" : query;
        if (!safeQuery.isEmpty()) {
            validateFormattedQuery(safeQuery);
        }
        return validTs
                + "\n"
                + method.toUpperCase(Locale.ROOT)
                + "\n"
                + validPath
                + "\n"
                + safeQuery
                + "\n"
                + bodyHash(body);
    }

    /**
     * Builds the exact canonical string from a UTF-8 body string.
     *
     * @param timestamp positive Unix timestamp string
     * @param method HTTP method token
     * @param path canonical API request path
     * @param query canonical query string (or {@code ""})
     * @param body UTF-8 request body string (or {@code null}/empty)
     * @return canonical string to sign
     */
    public static String stringToSign(String timestamp, String method, String path, String query, String body) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return stringToSign(timestamp, method, path, query, bytes);
    }

    /**
     * Computes a Base64-encoded HMAC-SHA256 signature over the canonical string.
     *
     * @param apiSecret Merchant API signing secret ({@code sk_live_*} or {@code sk_test_*})
     * @param canonicalString canonical 5-line string
     * @return Base64-encoded HMAC-SHA256 signature
     */
    public static String sign(String apiSecret, String canonicalString) {
        PaymosRedactor.validateApiSecret(apiSecret);
        if (canonicalString == null) {
            throw new IllegalArgumentException("Canonical string is required.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(canonicalString)) {
            throw new IllegalArgumentException("Canonical string must not contain unpaired UTF-16 surrogates.");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(apiSecret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            byte[] signature = mac.doFinal(canonicalString.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Builds the complete {@code Authorization} header value after validating matching credential environments.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @param timestamp positive Unix timestamp string
     * @param method HTTP method token
     * @param path canonical API request path
     * @param query canonical query string (or {@code ""})
     * @param body raw UTF-8 request body bytes
     * @return complete {@code Authorization} header value
     */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            byte[] body
    ) {
        PaymosRedactor.KeyMetadata keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        String validPath = validateAndScrubPath(path);
        validateRouteForCredential(validPath, keyMeta);
        rejectActiveSecretInComponent(validPath, apiSecret, "Request path");
        rejectActiveSecretInComponent(query, apiSecret, "Query string");
        String signature = sign(apiSecret, stringToSign(timestamp, method, validPath, query, body));
        return PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX + apiKey + ":" + signature;
    }

    /**
     * Builds the complete {@code Authorization} header value from a UTF-8 body string.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @param timestamp positive Unix timestamp string
     * @param method HTTP method token
     * @param path canonical API request path
     * @param query canonical query string (or {@code ""})
     * @param body UTF-8 request body string
     * @return complete {@code Authorization} header value
     */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            String body
    ) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, bytes);
    }

    /**
     * Signs a Paymos Merchant API v1 request and returns an immutable {@link SignedRequest}.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body raw UTF-8 request body bytes
     * @param timestampSeconds Unix timestamp in seconds
     * @return immutable {@link SignedRequest}
     */
    public static SignedRequest signRequest(
            String apiKey,
            String apiSecret,
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            long timestampSeconds
    ) {
        PaymosRedactor.KeyMetadata keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        String validPath = validateAndScrubPath(path);
        validateRouteForCredential(validPath, keyMeta);
        String ts = validateTimestamp(timestampSeconds);
        rejectActiveSecretInParams(queryParams, apiSecret);
        String query = buildQuery(queryParams);
        rejectActiveSecretInComponent(validPath, apiSecret, "Request path");
        rejectActiveSecretInComponent(query, apiSecret, "Query string");
        String hash = bodyHash(body);
        String canonical = stringToSign(ts, method, validPath, query, body);
        String sig = sign(apiSecret, canonical);
        String auth = PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX + apiKey + ":" + sig;

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(PaymosCatalog.AUTHORIZATION_HEADER, auth);
        headers.put(PaymosCatalog.REQUEST_TIMESTAMP_HEADER, ts);
        return new SignedRequest(ts, hash, canonical, sig, auth, headers);
    }

    /**
     * Signs a Paymos Merchant API v1 request from a UTF-8 body string.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @param method HTTP method token
     * @param path canonical API request path
     * @param queryParams optional query parameters map
     * @param body UTF-8 request body string
     * @param timestampSeconds Unix timestamp in seconds
     * @return immutable {@link SignedRequest}
     */
    public static SignedRequest signRequest(
            String apiKey,
            String apiSecret,
            String method,
            String path,
            Map<String, ?> queryParams,
            String body,
            long timestampSeconds
    ) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return signRequest(apiKey, apiSecret, method, path, queryParams, bytes, timestampSeconds);
    }

    /**
     * Enforces canonical Paymos Merchant API route-vs-key-role and route-vs-environment rules
     * across both raw and percent-decoded lowercase path representations.
     *
     * @param path API request path
     * @param keyMeta validated API key metadata
     */
    public static void validateRouteForCredential(String path, PaymosRedactor.KeyMetadata keyMeta) {
        Objects.requireNonNull(keyMeta, "keyMeta");
        String validPath = validateAndScrubPath(path);
        PaymosCheckoutUrl.MultiPassResult passes = PaymosCheckoutUrl.inspectMultiPass(validPath);
        if (passes.exceededMaxPasses()) {
            throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.");
        }
        for (String pass : passes.passes()) {
            String normalized = normalizeRoutePath(pass);
            if (!isRouteOrSubpath(normalized, "/v1")) {
                throw new IllegalArgumentException(
                        "Signed request path must target the /v1 Paymos API namespace.");
            }
            if (isRouteOrSubpath(normalized, "/v1/time")
                    || isRouteOrSubpath(normalized, "/v1/sandbox/time")) {
                throw new IllegalArgumentException(
                        "GET /v1/time is an unsigned public endpoint and must not be signed with Merchant API credentials.");
            }
            if (isRouteOrSubpath(normalized, "/v1/sandbox")) {
                if (keyMeta.environment() == PaymosRedactor.KeyEnvironment.LIVE) {
                    throw new IllegalArgumentException(
                            "Live credentials (pk_live_*/rk_live_*) must not call /v1/sandbox/* routes.");
                }
                if (SANDBOX_SIM_WITHDRAWAL.matcher(normalized).matches()) {
                    requireKeyRole(keyMeta, PaymosRedactor.KeyRole.PAYOUT, normalized);
                } else if (SANDBOX_SIM_INVOICE.matcher(normalized).matches()
                        || SANDBOX_SIM_CHANNEL.matcher(normalized).matches()
                        || SANDBOX_SIM_REFUND.matcher(normalized).matches()) {
                    requireKeyRole(keyMeta, PaymosRedactor.KeyRole.PAYMENT, normalized);
                } else {
                    throw new IllegalArgumentException(
                            "Unsupported Paymos /v1/sandbox route; only simulation endpoints live under /v1/sandbox/*.");
                }
                continue;
            }
            if (isRouteOrSubpath(normalized, "/v1/balances")
                    || isRouteOrSubpath(normalized, "/v1/withdrawals")) {
                requireKeyRole(keyMeta, PaymosRedactor.KeyRole.PAYOUT, normalized);
            } else if (isRouteOrSubpath(normalized, "/v1/invoices")
                    || isRouteOrSubpath(normalized, "/v1/refunds")
                    || isRouteOrSubpath(normalized, "/v1/payment-channels")
                    || isRouteOrSubpath(normalized, "/v1/payment-channel-deposits")) {
                requireKeyRole(keyMeta, PaymosRedactor.KeyRole.PAYMENT, normalized);
            } else {
                throw new IllegalArgumentException("Unsupported Paymos Merchant API route for HMAC signing.");
            }
        }
    }

    private static String validateAndScrubPath(String path) {
        String validPath = PaymosCheckoutUrl.validateApiPath(path);
        PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(validPath);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("Request path contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsAnchoredSecretPrefix(pass)
                    || !PaymosRedactor.redactSecrets(pass).equals(pass)) {
                throw new IllegalArgumentException(
                        "Request path must not contain Paymos credentials or auth tokens.");
            }
        }
        return validPath;
    }

    private static void requireKeyRole(
            PaymosRedactor.KeyMetadata keyMeta,
            PaymosRedactor.KeyRole required,
            String normalizedPath
    ) {
        if (keyMeta.role() != required) {
            if (required == PaymosRedactor.KeyRole.PAYOUT) {
                throw new IllegalArgumentException(
                        "Route " + normalizedPath + " requires a Payout API key (rk_live_* or rk_test_*); Payment keys (pk_*) are rejected.");
            }
            throw new IllegalArgumentException(
                    "Route " + normalizedPath + " requires a Payment API key (pk_live_* or pk_test_*); Payout keys (rk_*) are rejected.");
        }
    }

    private static String normalizeRoutePath(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        while (lower.length() > 1 && lower.endsWith("/")) {
            lower = lower.substring(0, lower.length() - 1);
        }
        return lower;
    }

    private static boolean isRouteOrSubpath(String normalizedPath, String routePrefix) {
        return normalizedPath.equals(routePrefix) || normalizedPath.startsWith(routePrefix + "/");
    }

    private static void validateFormattedQuery(String query) {
        if (!query.startsWith("?")
                || "?".equals(query)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(query)
                || query.indexOf('#') >= 0
                || query.indexOf('\\') >= 0
                || query.indexOf('?', 1) >= 0) {
            throw new IllegalArgumentException(
                    "Non-empty query string must start with '?', contain valid key=value pairs, and omit '#' or duplicate '?'.");
        }
        parseAndValidateQueryPairs(query.substring(1));
    }

    private static List<EncodedPair> parseAndValidateQueryPairs(String rawWithoutQuestionMark) {
        List<EncodedPair> encodedPairs = new ArrayList<>();
        for (String part : rawWithoutQuestionMark.split("&", -1)) {
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                throw new IllegalArgumentException("Each query parameter must be formatted as key=value.");
            }
            String rawKey = part.substring(0, eq);
            String rawVal = part.substring(eq + 1);
            if (rawVal.indexOf('=') >= 0) {
                throw new IllegalArgumentException(
                        "Query string parameter values must percent-encode '=' as '%3D'.");
            }
            if (PaymosCheckoutUrl.hasMalformedPercentEscape(rawKey)
                    || PaymosCheckoutUrl.hasMalformedPercentEscape(rawVal)
                    || ENCODED_CONTROL_PATTERN.matcher(rawKey).find()
                    || ENCODED_CONTROL_PATTERN.matcher(rawVal).find()) {
                throw new IllegalArgumentException(
                        "Query string contains malformed or disallowed percent-encoding.");
            }
            String decKey = PaymosCheckoutUrl.decodePercentStrictUtf8(rawKey);
            String decVal = PaymosCheckoutUrl.decodePercentStrictUtf8(rawVal);
            if (decKey.isEmpty() || decVal.isEmpty()
                    || PaymosRedactor.containsControlChar(decKey)
                    || PaymosRedactor.containsControlChar(decVal)) {
                throw new IllegalArgumentException("Query parameters must be non-empty without control characters.");
            }
            boolean allowWidget = WIDGET_ALLOWED_QUERY_KEYS.contains(decKey);
            rejectEmbeddedCredential(rawKey, "Query parameter key", false);
            rejectEmbeddedCredential(decKey, "Query parameter key", false);
            rejectEmbeddedCredential(rawVal, "Query parameter value", allowWidget);
            rejectEmbeddedCredential(decVal, "Query parameter value", allowWidget);
            encodedPairs.add(new EncodedPair(
                    PaymosCheckoutUrl.rfc3986Encode(decKey),
                    PaymosCheckoutUrl.rfc3986Encode(decVal)));
        }
        return encodedPairs;
    }

    private static void rejectEmbeddedCredential(String value, String label, boolean allowWidgetToken) {
        if (value == null || value.isEmpty()) {
            return;
        }
        if (allowWidgetToken) {
            if (!PaymosRedactor.isCleanAllowingWidgetToken(value)) {
                throw new IllegalArgumentException(label + " contains disallowed credentials or auth tokens.");
            }
            PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(value);
            if (mp.exceededMaxPasses()) {
                throw new IllegalArgumentException(label + " contains deeply nested percent-encoding.");
            }
            for (String pass : mp.passes()) {
                if (PaymosRedactor.containsControlChar(pass)
                        || PaymosRedactor.containsUnpairedSurrogate(pass)) {
                    throw new IllegalArgumentException(label + " must not contain control characters.");
                }
                if (!PaymosRedactor.isCleanAllowingWidgetToken(pass)) {
                    throw new IllegalArgumentException(
                            label + " must not contain Paymos credential prefixes or auth tokens.");
                }
            }
            return;
        }
        if (!PaymosRedactor.redactSecrets(value).equals(value)) {
            throw new IllegalArgumentException(label + " contains disallowed credentials or auth tokens.");
        }
        PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(value);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException(label + " contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsControlChar(pass)
                    || PaymosRedactor.containsUnpairedSurrogate(pass)) {
                throw new IllegalArgumentException(label + " must not contain control characters.");
            }
            if (PaymosRedactor.containsAnchoredSecretPrefix(pass)
                    || !PaymosRedactor.redactSecrets(pass).equals(pass)) {
                throw new IllegalArgumentException(
                        label + " must not contain Paymos credential prefixes or auth tokens.");
            }
        }
    }

    private static void rejectActiveSecretInParams(Map<String, ?> params, String apiSecret) {
        if (params == null || params.isEmpty() || apiSecret == null || apiSecret.isEmpty()) {
            return;
        }
        for (Map.Entry<String, ?> entry : params.entrySet()) {
            rejectActiveSecretInComponent(entry.getKey(), apiSecret, "Query parameter key");
            Object raw = entry.getValue();
            if (raw instanceof Collection<?> col) {
                for (Object item : col) {
                    if (item != null) {
                        rejectActiveSecretInComponent(String.valueOf(item), apiSecret, "Query parameter value");
                    }
                }
            } else if (raw != null) {
                rejectActiveSecretInComponent(String.valueOf(raw), apiSecret, "Query parameter value");
            }
        }
    }

    private static void rejectActiveSecretInComponent(String component, String apiSecret, String label) {
        if (component == null || component.isEmpty() || apiSecret == null || apiSecret.isEmpty()) {
            return;
        }
        byte[] secretBytes = apiSecret.getBytes(StandardCharsets.UTF_8);
        String encodedUpper = PaymosCheckoutUrl.rfc3986EncodeBytes(secretBytes, true);
        String encodedLower = PaymosCheckoutUrl.rfc3986EncodeBytes(secretBytes, false);
        if (component.contains(apiSecret) || component.contains(encodedUpper) || component.contains(encodedLower)) {
            throw new IllegalArgumentException(label + " must not contain the API signing secret.");
        }
        PaymosCheckoutUrl.MultiPassResult mp = PaymosCheckoutUrl.inspectMultiPass(component);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException(label + " contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (pass.contains(apiSecret) || pass.contains(encodedUpper) || pass.contains(encodedLower)) {
                throw new IllegalArgumentException(label + " must not contain an encoded API signing secret.");
            }
        }
    }

    static boolean isCanonicalPositiveTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 12 || value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        try {
            long parsed = Long.parseLong(value);
            return parsed > 0L && parsed <= PaymosCatalog.MAX_UNIX_TIMESTAMP;
        } catch (NumberFormatException ex) {
            return false;
        }
    }
}
