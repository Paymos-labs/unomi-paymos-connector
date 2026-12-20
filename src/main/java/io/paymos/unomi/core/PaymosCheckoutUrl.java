package io.paymos.unomi.core;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Strict Paymos Hosted Checkout URL allowlister, API origin validator (with strict loopback-only
 * {@code boolean allowLoopbackHttp} opt-in for {@code http://127.0.0.1[:port]},
 * {@code http://localhost[:port]}, and {@code http://[::1][:port]}), API path validator,
 * prefixed resource identifier validator, and RFC 3986 encoder.
 */
public final class PaymosCheckoutUrl {

    /** Maximum permitted URL or request path length in characters. */
    public static final int MAX_URL_LENGTH = 2048;

    /** Maximum percent-decoding passes allowed before failing closed on deeply nested encoding. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final Pattern SAFE_CHECKOUT_ID_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{1,128}\\z");
    private static final Pattern SAFE_INVOICE_ID_PATTERN = Pattern.compile("\\Ainv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}\\z");
    private static final Pattern SAFE_PROJECT_ID_PATTERN = Pattern.compile("\\Aprj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}\\z");
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z");
    private static final Pattern SAFE_PATH_SEGMENT_PATTERN = Pattern.compile("\\A[A-Za-z0-9._~-]{1,256}\\z");
    private static final Pattern LOOPBACK_ORIGIN_PATTERN =
            Pattern.compile("\\Ahttp://(127\\.0\\.0\\.1|localhost|\\[::1\\])(?::([1-9][0-9]{0,4}))?/?\\z");
    private static final Pattern FORBIDDEN_PATH_PERCENT_PATTERN =
            Pattern.compile("(?i)%(?:2e|2f|25|3b|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)");

    private PaymosCheckoutUrl() {
    }

    /**
     * Multi-pass percent-decoding inspection result.
     *
     * @param passes all distinct decoded forms starting with raw input
     * @param exceededMaxPasses {@code true} if input still decodes past {@value #MAX_DECODE_PASSES} passes
     */
    public record MultiPassResult(List<String> passes, boolean exceededMaxPasses) {
    }

    /**
     * Strictly validates a canonical Paymos Hosted Checkout URL and returns its parsed {@link URI}.
     * Accepts ONLY exact lowercase {@code https://checkout.paymos.io/invoice/{id}} or
     * {@code https://pay.paymos.io/i/{id}}.
     *
     * @param url candidate Hosted Checkout URL
     * @return validated canonical {@link URI}
     */
    public static URI validate(String url) {
        if (url == null
                || url.isEmpty()
                || url.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(url)
                || containsUrlForbiddenMetaChars(url)) {
            throw new IllegalArgumentException(
                    "Checkout URL must be a valid canonical https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} URL.");
        }

        if (!url.startsWith("https://")) {
            throw new IllegalArgumentException("Checkout URL must use exact lowercase https://.");
        }
        String afterScheme = url.substring("https://".length());
        int slashIdx = afterScheme.indexOf('/');
        if (slashIdx <= 0) {
            throw new IllegalArgumentException("Checkout URL must include a canonical checkout path.");
        }
        String rawAuthority = afterScheme.substring(0, slashIdx);
        if (rawAuthority.indexOf(':') >= 0 || rawAuthority.indexOf('@') >= 0 || rawAuthority.endsWith(".")) {
            throw new IllegalArgumentException(
                    "Checkout URL must not contain credentials, explicit ports, or trailing host dots.");
        }

        final String expectedPrefix;
        final String expectedHost;
        if ("checkout.paymos.io".equals(rawAuthority)) {
            expectedHost = "checkout.paymos.io";
            expectedPrefix = "/invoice/";
        } else if ("pay.paymos.io".equals(rawAuthority)) {
            expectedHost = "pay.paymos.io";
            expectedPrefix = "/i/";
        } else {
            throw new IllegalArgumentException(
                    "Checkout URL host must be strictly checkout.paymos.io or pay.paymos.io.");
        }

        String rawPath = afterScheme.substring(slashIdx);
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new IllegalArgumentException("Checkout URL path must start with " + expectedPrefix + ".");
        }

        String safeId = rawPath.substring(expectedPrefix.length());
        if (!SAFE_CHECKOUT_ID_PATTERN.matcher(safeId).matches()) {
            throw new IllegalArgumentException(
                    "Checkout URL must contain a single safe invoice identifier segment.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(safeId)
                || PaymosRedactor.containsAnchoredSecretPrefix(url)
                || containsEmbeddedKeyPrefix(safeId)) {
            throw new IllegalArgumentException(
                    "Checkout URL must not contain embedded Paymos credential prefixes.");
        }

        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout URL is not a valid URI.");
        }
        if (!"https".equals(uri.getScheme())
                || !expectedHost.equals(uri.getHost())
                || uri.getPort() != -1
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || !rawPath.equals(uri.getRawPath())
                || !url.equals(uri.toASCIIString())) {
            throw new IllegalArgumentException("Checkout URL failed canonical URI verification.");
        }
        return uri;
    }

    /**
     * Convenience wrapper validating a Hosted Checkout URL with optional {@code invoice_id} binding.
     *
     * @param url candidate Hosted Checkout URL
     * @param expectedInvoiceId optional {@code inv_*} binding (may be {@code null})
     * @return validated canonical URL string
     */
    public static String validateCheckoutUrl(String url, String expectedInvoiceId) {
        URI uri = expectedInvoiceId != null ? validateBoundToInvoice(url, expectedInvoiceId) : validate(url);
        return uri.toASCIIString();
    }

    /**
     * Strictly validates a Paymos Hosted Checkout URL AND binds its trailing identifier segment
     * to {@code expectedInvoiceId}.
     *
     * @param url candidate Hosted Checkout URL
     * @param expectedInvoiceId expected prefixed {@code inv_*} identifier
     * @return validated canonical {@link URI}
     */
    public static URI validateBoundToInvoice(String url, String expectedInvoiceId) {
        String validExpected = validateInvoiceId(expectedInvoiceId);
        URI uri = validate(url);
        String extracted = extractInvoiceId(uri.toASCIIString());
        if (!validExpected.equals(extracted)) {
            throw new IllegalArgumentException(
                    "Hosted Checkout URL invoice segment does not match invoice_id.");
        }
        return uri;
    }

    /**
     * Returns {@code true} if and only if {@code url} passes {@link #validate(String)}.
     *
     * @param url candidate Hosted Checkout URL
     * @return {@code true} if valid
     */
    public static boolean isValid(String url) {
        try {
            validate(url);
            return true;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Builds and strictly validates {@code https://checkout.paymos.io/invoice/{invoiceId}}.
     *
     * @param invoiceId prefixed {@code inv_*} identifier
     * @return canonical Hosted Checkout URL string
     */
    public static String buildInvoiceUrl(String invoiceId) {
        String validId = validateInvoiceId(invoiceId);
        return validate(PaymosCatalog.CHECKOUT_BASE_URL + validId).toASCIIString();
    }

    /**
     * Builds and strictly validates {@code https://pay.paymos.io/i/{invoiceId}}.
     *
     * @param invoiceId prefixed {@code inv_*} identifier
     * @return canonical short Hosted Checkout URL string
     */
    public static String buildShortInvoiceUrl(String invoiceId) {
        String validId = validateInvoiceId(invoiceId);
        return validate(PaymosCatalog.SHORT_CHECKOUT_BASE_URL + validId).toASCIIString();
    }

    /**
     * Validates a Hosted Checkout URL and extracts its invoice identifier segment.
     *
     * @param url canonical Hosted Checkout URL
     * @return extracted invoice identifier segment
     */
    public static String extractInvoiceId(String url) {
        URI uri = validate(url);
        String path = uri.getRawPath();
        return path.startsWith("/invoice/")
                ? path.substring("/invoice/".length())
                : path.substring("/i/".length());
    }

    /**
     * Strictly locks the Paymos Merchant API origin to {@code https://api.paymos.io}.
     *
     * @param baseUrl candidate API base URL
     * @return canonical {@code https://api.paymos.io} origin
     */
    public static String validateApiOrigin(String baseUrl) {
        return validateApiBaseUrl(baseUrl, false);
    }

    /**
     * Validates a Paymos Merchant API base URL. Always allows {@code https://api.paymos.io}.
     * When {@code allowLoopbackHttp} is strictly {@code true}, also permits canonical loopback
     * origins {@code http://127.0.0.1[:port]}, {@code http://localhost[:port]}, and
     * {@code http://[::1][:port]} for local automated tests.
     *
     * @param baseUrl candidate API base URL
     * @param allowLoopbackHttp {@code true} to allow canonical loopback HTTP mock endpoints
     * @return validated API base URL without trailing slash
     */
    public static String validateApiBaseUrl(String baseUrl, boolean allowLoopbackHttp) {
        if (baseUrl == null
                || baseUrl.isEmpty()
                || baseUrl.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(baseUrl)
                || containsOriginForbiddenMetaChars(baseUrl)) {
            throw new IllegalArgumentException(
                    "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL + ".");
        }

        if (PaymosCatalog.API_BASE_URL.equals(baseUrl)
                || (PaymosCatalog.API_BASE_URL + "/").equals(baseUrl)) {
            return PaymosCatalog.API_BASE_URL;
        }

        if (allowLoopbackHttp) {
            var matcher = LOOPBACK_ORIGIN_PATTERN.matcher(baseUrl);
            if (matcher.matches()) {
                String portGroup = matcher.group(2);
                if (portGroup != null) {
                    int port = Integer.parseInt(portGroup);
                    if (port < 1 || port > 65_535) {
                        throw new IllegalArgumentException("Loopback API port is out of range.");
                    }
                }
                final URI uri;
                try {
                    uri = URI.create(baseUrl);
                } catch (IllegalArgumentException ex) {
                    throw new IllegalArgumentException("API base URL is not a valid URI.");
                }
                String rawPath = uri.getRawPath();
                if ("http".equals(uri.getScheme())
                        && uri.getRawUserInfo() == null
                        && uri.getRawQuery() == null
                        && uri.getRawFragment() == null
                        && (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath))) {
                    return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
                }
            }
        }

        throw new IllegalArgumentException(
                "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL + ".");
    }

    /**
     * Validates a required prefixed Paymos project identifier ({@code prj_*}).
     *
     * @param projectId candidate project identifier
     * @return trimmed validated project identifier
     */
    public static String validateProjectId(String projectId) {
        if (projectId == null) {
            throw new IllegalArgumentException("project_id is required.");
        }
        if (PaymosRedactor.containsControlChar(projectId) || PaymosRedactor.containsUnpairedSurrogate(projectId)) {
            throw new IllegalArgumentException("project_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = projectId.trim();
        if (!SAFE_PROJECT_ID_PATTERN.matcher(trimmed).matches() || trimmed.contains("..")) {
            throw new IllegalArgumentException(
                    "project_id must be a prefixed Paymos project identifier (prj_...) up to 128 characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed) || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    "project_id must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /**
     * Validates a required prefixed Paymos invoice identifier ({@code inv_*}).
     *
     * @param invoiceId candidate invoice identifier
     * @return trimmed validated invoice identifier
     */
    public static String validateInvoiceId(String invoiceId) {
        if (invoiceId == null) {
            throw new IllegalArgumentException("invoice_id is required.");
        }
        if (PaymosRedactor.containsControlChar(invoiceId) || PaymosRedactor.containsUnpairedSurrogate(invoiceId)) {
            throw new IllegalArgumentException("invoice_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = invoiceId.trim();
        if (!SAFE_INVOICE_ID_PATTERN.matcher(trimmed).matches() || trimmed.contains("..")) {
            throw new IllegalArgumentException(
                    "invoice_id must be a prefixed Paymos invoice identifier (inv_...) up to 128 characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed) || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    "invoice_id must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /**
     * Validates an invoice {@code external_order_id} (1..128 chars): enforces a case-sensitive
     * ordinal ban on lowercase {@code "wgt_"} while explicitly permitting {@code "WGT_*"},
     * {@code "WGT_.abc123"}, {@code "WGT_!abc123"}, and {@code "order-wgt_123"}.
     *
     * @param externalOrderId candidate invoice external order ID
     * @return trimmed validated external order ID
     */
    public static String validateExternalOrderId(String externalOrderId) {
        return validateExternalOrderId(externalOrderId, 128, true);
    }

    /**
     * Validates an {@code external_order_id} with configurable length ceiling and lowercase
     * {@code "wgt_"} policy.
     *
     * @param externalOrderId candidate external order ID
     * @param maxLen maximum allowed length ({@code 128} for invoices, {@code 200} for refunds/withdrawals)
     * @param disallowLowercaseWidgetPrefix {@code true} for invoice creation, {@code false} for refunds/withdrawals/queries
     * @return trimmed validated external order ID
     */
    public static String validateExternalOrderId(
            String externalOrderId,
            int maxLen,
            boolean disallowLowercaseWidgetPrefix
    ) {
        if (externalOrderId == null) {
            throw new IllegalArgumentException("external_order_id is required.");
        }
        if (PaymosRedactor.containsControlChar(externalOrderId)
                || PaymosRedactor.containsUnpairedSurrogate(externalOrderId)) {
            throw new IllegalArgumentException(
                    "external_order_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = externalOrderId.trim();
        int scalarCount = trimmed.codePointCount(0, trimmed.length());
        if (trimmed.isEmpty() || scalarCount > maxLen) {
            throw new IllegalArgumentException(
                    "external_order_id must be between 1 and " + maxLen + " Unicode scalar values.");
        }
        if (disallowLowercaseWidgetPrefix && trimmed.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "external_order_id must not start with the case-sensitive reserved lowercase 'wgt_' prefix.");
        }
        if (PaymosRedactor.containsNonWidgetSecretPrefix(trimmed)
                || !PaymosRedactor.isCleanAllowingWidgetToken(trimmed)) {
            throw new IllegalArgumentException(
                    "external_order_id must not contain Paymos credentials or auth tokens.");
        }
        MultiPassResult mp = inspectMultiPass(trimmed);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("external_order_id contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsNonWidgetSecretPrefix(pass)
                    || !PaymosRedactor.isCleanAllowingWidgetToken(pass)) {
                throw new IllegalArgumentException(
                        "external_order_id must not contain encoded Paymos credentials or auth tokens.");
            }
        }
        return trimmed;
    }

    /**
     * Validates a Payment Channel {@code external_id} (1..128 chars; no {@code wgt_} ban).
     *
     * @param externalId candidate Payment Channel external ID
     * @return trimmed validated external ID
     */
    public static String validateExternalId(String externalId) {
        return validateExternalOrderId(externalId, 128, false);
    }

    /**
     * Validates a refund or withdrawal {@code external_order_id} (1..200 chars; allows {@code wgt_*}).
     *
     * @param externalOrderId candidate refund/withdrawal external order ID
     * @return trimmed validated external order ID
     */
    public static String validateRefundExternalOrderId(String externalOrderId) {
        return validateExternalOrderId(externalOrderId, 200, false);
    }

    /**
     * Validates an optional invoice {@code client_id} (1..200 chars; no {@code wgt_} prefix ban).
     *
     * @param clientId candidate client ID
     * @return trimmed validated client ID
     */
    public static String validateClientId(String clientId) {
        if (clientId == null) {
            throw new IllegalArgumentException("client_id is required.");
        }
        if (PaymosRedactor.containsControlChar(clientId) || PaymosRedactor.containsUnpairedSurrogate(clientId)) {
            throw new IllegalArgumentException("client_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = clientId.trim();
        int scalarCount = trimmed.codePointCount(0, trimmed.length());
        if (trimmed.isEmpty() || scalarCount > 200) {
            throw new IllegalArgumentException("client_id must be between 1 and 200 Unicode scalar values.");
        }
        if (PaymosRedactor.containsNonWidgetSecretPrefix(trimmed)
                || !PaymosRedactor.isCleanAllowingWidgetToken(trimmed)) {
            throw new IllegalArgumentException("client_id must not contain Paymos credentials or auth tokens.");
        }
        MultiPassResult mp = inspectMultiPass(trimmed);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("client_id contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsNonWidgetSecretPrefix(pass)
                    || !PaymosRedactor.isCleanAllowingWidgetToken(pass)) {
                throw new IllegalArgumentException(
                        "client_id must not contain encoded Paymos credentials or auth tokens.");
            }
        }
        return trimmed;
    }

    /**
     * Strictly validates an API request path against traversal, smuggling, and embedded credential prefixes.
     *
     * @param path candidate API path starting with {@code '/'}
     * @return validated path
     */
    public static String validateApiPath(String path) {
        if (path == null
                || path.isEmpty()
                || path.length() > MAX_URL_LENGTH
                || path.charAt(0) != '/'
                || !isPrintableAsciiOnly(path)
                || containsDisallowedUriDelimiter(path)
                || path.contains("//")
                || path.indexOf(';') >= 0
                || path.indexOf('\\') >= 0
                || path.indexOf('?') >= 0
                || path.indexOf('#') >= 0
                || hasMalformedPercentEscape(path)
                || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(path).find()) {
            throw new IllegalArgumentException(
                    "API request path must start with '/' and contain only safe printable ASCII segments.");
        }
        if (hasDotSegment(path)) {
            throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(path)
                || !PaymosRedactor.redactSecrets(path).equals(path)) {
            throw new IllegalArgumentException(
                    "API request path must not contain embedded Paymos credentials or auth tokens.");
        }

        final URI parsedUri;
        try {
            parsedUri = URI.create(PaymosCatalog.API_BASE_URL + path);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API request path is not a valid RFC 3986 URI path.");
        }
        if (!path.equals(parsedUri.getRawPath())
                || parsedUri.getRawQuery() != null
                || parsedUri.getRawFragment() != null) {
            throw new IllegalArgumentException("API request path failed canonical URI verification.");
        }

        String current = path;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (current.indexOf('%') < 0) {
                break;
            }
            if (hasMalformedPercentEscape(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path contains disallowed or malformed percent-encoding.");
            }
            String decoded = decodePercentStrictUtf8(current);
            if (decoded.equals(current)) {
                break;
            }
            current = decoded;
            if (!isPrintableAsciiOnly(current)
                    || containsDisallowedUriDelimiter(current)
                    || current.contains("//")
                    || current.indexOf(';') >= 0
                    || current.indexOf('\\') >= 0
                    || current.indexOf('?') >= 0
                    || current.indexOf('#') >= 0
                    || hasDotSegment(current)
                    || PaymosRedactor.containsAnchoredSecretPrefix(current)
                    || !PaymosRedactor.redactSecrets(current).equals(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path failed multi-pass traversal or credential validation.");
            }
            if (current.indexOf('%') >= 0 && hasMalformedPercentEscape(current)) {
                throw new IllegalArgumentException(
                        "API request path contains nested malformed percent-encoding.");
            }
        }

        if (current.indexOf('%') >= 0) {
            throw new IllegalArgumentException(
                    "API request path contains deeply nested percent-encoding.");
        }
        return path;
    }

    /**
     * Validates a Paymos invoice, event, withdrawal, payment channel, deposit, project, or order identifier.
     *
     * @param value candidate identifier string
     * @param label field label for error reporting
     * @return trimmed validated identifier
     */
    public static String validateSafeIdentifier(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException(label + " is required.");
        }
        if (PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(label + " must not contain control characters or unpaired surrogates.");
        }
        if (value.isBlank()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        String trimmed = value.trim();
        if (".".equals(trimmed) || "..".equals(trimmed) || trimmed.contains("..")) {
            throw new IllegalArgumentException(label + " must not contain dot path segments.");
        }
        if (!SAFE_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1-128 characters using letters, digits, '-', '_', '.', or ':'.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed) || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    label + " must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /**
     * RFC 3986 percent-encodes a single URL path segment after strict validation, attaching a field label.
     *
     * @param segment raw path segment
     * @param fieldName logical field name for error diagnostics
     * @return RFC 3986 percent-encoded path segment
     */
    public static String encodePathSegment(String segment, String fieldName) {
        try {
            return encodePathSegment(segment);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid API path segment for \"" + fieldName + "\".", ex);
        }
    }

    /**
     * RFC 3986 percent-encodes a single URL path segment after strict validation.
     *
     * @param segment raw path segment
     * @return RFC 3986 percent-encoded path segment
     */
    public static String encodePathSegment(String segment) {
        if (segment == null || segment.isEmpty() || !SAFE_PATH_SEGMENT_PATTERN.matcher(segment).matches()) {
            throw new IllegalArgumentException("Invalid API path segment.");
        }
        if (".".equals(segment) || "..".equals(segment) || segment.contains("..")) {
            throw new IllegalArgumentException("Path segment must not contain dot traversal.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(segment)
                || !PaymosRedactor.redactSecrets(segment).equals(segment)) {
            throw new IllegalArgumentException("Path segment must not contain credentials.");
        }
        return rfc3986Encode(segment);
    }

    /**
     * RFC 3986 percent-encodes a UTF-8 string keeping only unreserved characters.
     *
     * @param value string to encode
     * @return RFC 3986 percent-encoded string
     */
    public static String rfc3986Encode(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates.");
        }
        return rfc3986EncodeBytes(value.getBytes(StandardCharsets.UTF_8), true);
    }

    static String rfc3986EncodeBytes(byte[] bytes, boolean uppercaseHex) {
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                char hi = Character.forDigit(b >>> 4, 16);
                char lo = Character.forDigit(b & 0x0F, 16);
                out.append(uppercaseHex ? Character.toUpperCase(hi) : hi);
                out.append(uppercaseHex ? Character.toUpperCase(lo) : lo);
            }
        }
        return out.toString();
    }

    /**
     * Returns {@code true} if every character is printable non-space ASCII ({@code 0x21..0x7E}).
     *
     * @param value string to inspect
     * @return {@code true} if printable non-space ASCII only
     */
    public static boolean isPrintableAsciiOnly(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    static boolean containsDisallowedUriDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '{' || c == '}' || c == '[' || c == ']' || c == '|' || c == '^'
                    || c == '<' || c == '>' || c == '"' || c == '`' || c == '\'') {
                return true;
            }
        }
        return false;
    }

    private static boolean containsOriginForbiddenMetaChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == '?' || c == '#' || c == '@' || c == '%'
                    || c == '{' || c == '}' || c == '|' || c == '^'
                    || c == '<' || c == '>' || c == '"' || c == '`' || c == '\'') {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code value} contains any malformed {@code %XX} escape.
     *
     * @param value string to inspect
     * @return {@code true} if malformed percent escape is present
     */
    public static boolean hasMalformedPercentEscape(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == '%') {
                if (i + 2 >= value.length()
                        || hexDigit(value.charAt(i + 1)) < 0
                        || hexDigit(value.charAt(i + 2)) < 0) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean hasValidPercentEscape(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i + 2 < len; i++) {
            if (value.charAt(i) == '%'
                    && hexDigit(value.charAt(i + 1)) >= 0
                    && hexDigit(value.charAt(i + 2)) >= 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Decodes percent-encoding iteratively up to {@value #MAX_DECODE_PASSES} passes.
     *
     * @param value string to inspect
     * @return {@link MultiPassResult} with all forms and overflow flag
     */
    public static MultiPassResult inspectMultiPass(String value) {
        List<String> passes = new ArrayList<>(MAX_DECODE_PASSES + 1);
        if (value == null) {
            return new MultiPassResult(passes, false);
        }
        passes.add(value);
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasValidPercentEscape(current)) {
                return new MultiPassResult(passes, false);
            }
            String next = decodeValidPercentRunsOnce(current);
            if (next.equals(current)) {
                return new MultiPassResult(passes, false);
            }
            passes.add(next);
            current = next;
        }
        boolean stillDecodes = hasValidPercentEscape(current) && !decodeValidPercentRunsOnce(current).equals(current);
        return new MultiPassResult(passes, stillDecodes);
    }

    static String decodeValidPercentRunsOnce(String value) {
        int len = value.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (isValidPercentAt(value, i)) {
                ByteArrayOutputStream run = new ByteArrayOutputStream();
                while (i < len && isValidPercentAt(value, i)) {
                    int hi = hexDigit(value.charAt(i + 1));
                    int lo = hexDigit(value.charAt(i + 2));
                    run.write((hi << 4) | lo);
                    i += 3;
                }
                byte[] bytes = run.toByteArray();
                try {
                    out.append(StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPLACE)
                            .onUnmappableCharacter(CodingErrorAction.REPLACE)
                            .decode(ByteBuffer.wrap(bytes)));
                } catch (CharacterCodingException ex) {
                    out.append('\uFFFD');
                }
            } else {
                out.append(value.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    static String decodePercentStrictUtf8(String value) {
        int len = value.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c == '%') {
                if (i + 2 >= len) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                int hi = hexDigit(value.charAt(i + 1));
                int lo = hexDigit(value.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else if (c < 0x80) {
                out.write(c);
            } else if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
                }
                out.writeBytes(value.substring(i, i + 2).getBytes(StandardCharsets.UTF_8));
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
            } else {
                out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
            }
        }
        byte[] decodedBytes = out.toByteArray();
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(decodedBytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 percent-encoded sequence.");
        }
    }

    private static boolean containsEmbeddedKeyPrefix(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.contains("pk_live_")
                || lower.contains("pk_test_")
                || lower.contains("rk_live_")
                || lower.contains("rk_test_")
                || lower.contains("sk_live_")
                || lower.contains("sk_test_")
                || lower.contains("rs_live_")
                || lower.contains("rs_test_")
                || lower.contains("whsec_")
                || lower.contains("wgt_");
    }

    private static boolean isValidPercentAt(String value, int index) {
        return index + 2 < value.length()
                && value.charAt(index) == '%'
                && hexDigit(value.charAt(index + 1)) >= 0
                && hexDigit(value.charAt(index + 2)) >= 0;
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsUrlForbiddenMetaChars(String value) {
        if (containsDisallowedUriDelimiter(value)) {
            return true;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == '?' || c == '#' || c == '@' || c == '%') {
                return true;
            }
        }
        return false;
    }

    static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
