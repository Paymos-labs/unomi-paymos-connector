package io.paymos.unomi.core;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Array;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strictly O(N) linear-time, O(1)-RAM fail-closed secret redactor, API credential validator,
 * key masker, safe truncation helper, and ECMA-48 ANSI/C1 control-character scrubber.
 *
 * <p>Implements a single-pass Optional-CSI Shift-Or bitmask NFA over all 17 canonical built-in
 * prefixes ({@code HMAC-SHA256}, {@code Bearer}, {@code Basic}, {@code Token}, {@code Digest},
 * {@code OAuth}, {@code pk_live_}, {@code pk_test_}, {@code rk_live_}, {@code rk_test_},
 * {@code sk_live_}, {@code sk_test_}, {@code rs_live_}, {@code rs_test_}, {@code whsec_},
 * {@code wgt_}, {@code v1}), paired with an O(N) multi-pass escape decoder (up to
 * {@value #MAX_DECODE_PASSES} passes, fail-closed on deeper nesting), stack-based nested SGR
 * collapsing (up to {@value #MAX_NESTED_SGR_DEPTH} depth), monotonic O(N) control-string
 * watermarks, O(N) Aho-Corasick + Optional-CSI explicit secret matching, RFC 9110
 * {@code AuthHeaderForwardTracker}, and zero-leak {@link #maskKey(String)} behavior.
 */
public final class PaymosRedactor {

    /** Canonical redaction replacement marker. */
    public static final String REDACTED = "[REDACTED]";

    /** Minimum code-point length for explicit caller secrets to avoid corrupting short prose. */
    public static final int MIN_EXPLICIT_SECRET_LENGTH = 6;

    /** Maximum permitted length for API keys, API secrets, and webhook signing secrets. */
    public static final int MAX_CREDENTIAL_LENGTH = 256;

    /** Maximum bounded escape-decoding passes before failing closed on nested evasion. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final int MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length()
    private static final int MAX_CHALLENGE_VALUE_LEN = 128;
    private static final int MAX_EXPLICIT_CSI_PATTERN_LEN = 2048;
    private static final int MAX_NF_INTERMEDIATES = 16;
    private static final int MAX_DERIVED_VIEW_CPS = 24_000_000;
    private static final int REPLACEMENT_CHAR = 0xFFFD;

    private static final int CS_NONE = 0;
    private static final int CS_OSC = 1 << 0; // \x1b] / 0x9D
    private static final int CS_DCS = 1 << 1; // \x1bP / 0x90
    private static final int CS_SOS = 1 << 2; // \x1bX / 0x98
    private static final int CS_PM = 1 << 3;  // \x1b^ / 0x9E
    private static final int CS_APC = 1 << 4; // \x1b_ / 0x9F
    private static final int[] ALL_CS_KINDS = {CS_OSC, CS_DCS, CS_SOS, CS_PM, CS_APC};

    private static final int PAT_CRED = 0;
    private static final int PAT_AUTH = 1;
    private static final int PAT_V1 = 2;

    private static final int TOK_NORMAL = 0;
    private static final int TOK_SKIP = 1;
    private static final int TOK_OPTIONAL = 2;

    private static final int QUOTE_RAW = 0;
    private static final int QUOTE_DECODED = 1;
    private static final int QUOTE_ESCAPED = 2;

    private static final String REDACTED_UPPER = REDACTED.toUpperCase(Locale.ROOT);
    private static final int[] REDACTED_CPS = REDACTED.codePoints().toArray();

    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern API_SECRET_PATTERN =
            Pattern.compile("\\A(?:sk_live_|sk_test_)[\\x21-\\x7E]+\\z");

    private static final String[] CREDENTIAL_PREFIXES = {
            "pk_live_", "pk_test_",
            "rk_live_", "rk_test_",
            "sk_live_", "sk_test_",
            "rs_live_", "rs_test_",
            "whsec_", "wgt_"
    };

    private static final String[] SHORT_ANCHORED_PREFIXES = {
            "pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_"
    };

    private static final String[] NON_WIDGET_SHORT_ANCHORED_PREFIXES = {
            "pk_", "rk_", "sk_", "rs_", "whsec_"
    };

    private static final Pattern BENIGN_WIDGET_ID_RUN_PATTERN =
            Pattern.compile("(?i)(^|[^A-Za-z0-9])wgt_(?=[\\x21-\\x7E])");

    private static final Set<String> SENSITIVE_HEADER_NAMES = Set.of(
            "authorization", "proxy-authorization", "x-webhook-signature", "cookie", "set-cookie"
    );

    private static final Pattern SENSITIVE_OBJECT_KEY_PATTERN = Pattern.compile(
            "(?i)(?:secret|token|password|passwd|passphrase|authorization|signature|"
                    + "(?:api|private|signing|access|auth|webhook|client|encryption|master)[-_.]?key|"
                    + "webhook[-_.]?secret)"
    );

    private static final Set<String> NON_SENSITIVE_OBJECT_KEYS = Set.of("tokens");

    private static final int MAX_REDACT_OBJECT_DEPTH = 16;
    private static final int MAX_REDACT_OBJECT_NODES = 10_000;
    private static final int MAX_NESTED_SGR_DEPTH = 65_536;
    private static final int SGR_FRAME_ESC = 1;
    private static final int SGR_FRAME_CSI = 2;
    private static final int SGR_FRAME_OSC = 3;
    private static final int SGR_FRAME_ST = 4;
    private static final int SGR_FRAME_NF = 5;
    private static final int SGR_FRAME_CSI_INTER = 6;

    private static final Set<String> AUTH_PROSE_STOPWORDS = Set.of(
            "authentication", "authorization", "basic", "bearer",
            "credentials", "credential", "token", "tokens",
            "header", "headers", "scheme", "signature",
            "signing", "secret", "verification", "digest",
            "validation", "setup", "mode", "access",
            "auth", "request", "payload", "mismatch",
            "missing", "invalid", "required", "failed",
            "error", "paymos", "expired", "expiration",
            "revoked", "refreshed", "format", "type",
            "prefix", "length", "status", "exceeds"
    );

    private static final Set<String> CHALLENGE_PARAM_NAMES = Set.of(
            "realm", "charset", "error", "error_description", "error_uri", "scope"
    );

    private static final int NUM_SHIFT_OR_PATTERNS = 17;
    private static final ShiftOrPattern[] SHIFT_OR_PATTERNS = buildShiftOrPatterns();
    private static final int[] START_PAT_MASK = buildStartPatMask(SHIFT_OR_PATTERNS);
    private static final int[] ANY_PAT_MASK = buildAnyPatMask(SHIFT_OR_PATTERNS);

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        /** Payment API key ({@code pk_live_*} or {@code pk_test_*}). */
        PAYMENT("Payment"),
        /** Payout API key ({@code rk_live_*} or {@code rk_test_*}). */
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        /**
         * Returns the human-readable role display name.
         *
         * @return role display name
         */
        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by credential prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        /** Production mainnet environment ({@code *_live_*}). */
        LIVE("Live"),
        /** Sandbox test environment ({@code *_test_*}). */
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        /**
         * Returns the human-readable environment display name.
         *
         * @return environment display name
         */
        public String displayName() {
            return displayName;
        }
    }

    /**
     * Validated metadata parsed from a Paymos Merchant API key.
     *
     * @param role key role ({@link KeyRole#PAYMENT} or {@link KeyRole#PAYOUT})
     * @param environment key environment ({@link KeyEnvironment#LIVE} or {@link KeyEnvironment#SANDBOX})
     * @param maskedKey log-safe masked key representation
     */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
        /**
         * Returns {@code true} if this credential targets Paymos Sandbox.
         *
         * @return {@code true} for Sandbox
         */
        public boolean isSandbox() {
            return environment == KeyEnvironment.SANDBOX;
        }
    }

    private static final class ShiftOrPattern {
        final int kind;
        final String scheme;
        final int length;
        final int acceptBit;
        final int[] charMask = new int[128];

        ShiftOrPattern(String text, int kind, String scheme) {
            this.kind = kind;
            this.scheme = scheme;
            this.length = text.length();
            this.acceptBit = 1 << (this.length - 1);
            for (int pos = 0; pos < this.length; pos++) {
                this.charMask[text.charAt(pos)] |= (1 << pos);
            }
        }
    }

    private static ShiftOrPattern[] buildShiftOrPatterns() {
        return new ShiftOrPattern[]{
                new ShiftOrPattern("pk_live_", PAT_CRED, ""),
                new ShiftOrPattern("pk_test_", PAT_CRED, ""),
                new ShiftOrPattern("rk_live_", PAT_CRED, ""),
                new ShiftOrPattern("rk_test_", PAT_CRED, ""),
                new ShiftOrPattern("sk_live_", PAT_CRED, ""),
                new ShiftOrPattern("sk_test_", PAT_CRED, ""),
                new ShiftOrPattern("rs_live_", PAT_CRED, ""),
                new ShiftOrPattern("rs_test_", PAT_CRED, ""),
                new ShiftOrPattern("whsec_", PAT_CRED, ""),
                new ShiftOrPattern("wgt_", PAT_CRED, ""),
                new ShiftOrPattern("hmac-sha256", PAT_AUTH, "hmac"),
                new ShiftOrPattern("bearer", PAT_AUTH, "bearer"),
                new ShiftOrPattern("basic", PAT_AUTH, "basic"),
                new ShiftOrPattern("token", PAT_AUTH, "token"),
                new ShiftOrPattern("digest", PAT_AUTH, "digest"),
                new ShiftOrPattern("oauth", PAT_AUTH, "oauth"),
                new ShiftOrPattern("v1", PAT_V1, "")
        };
    }

    private static int[] buildStartPatMask(ShiftOrPattern[] pats) {
        int[] table = new int[128];
        for (int p = 0; p < pats.length; p++) {
            int bit = 1 << p;
            for (int c = 0; c < 128; c++) {
                if ((pats[p].charMask[c] & 1) != 0) {
                    table[c] |= bit;
                }
            }
        }
        return table;
    }

    private static int[] buildAnyPatMask(ShiftOrPattern[] pats) {
        int[] table = new int[128];
        for (int p = 0; p < pats.length; p++) {
            int bit = 1 << p;
            for (int c = 0; c < 128; c++) {
                if (pats[p].charMask[c] != 0) {
                    table[c] |= bit;
                }
            }
        }
        return table;
    }

    private record MappedView(int[] cps, int[] origStarts, int[] origEnds, int[] bsLevel) {
    }

    private record Span(int start, int end) {
    }

    private static final class Watermark {
        int scanStart = 0;
        int nextTerm = -1;
        int termEnd = -1;
        int noGenuineStart = 0;
        int noGenuineEnd = -1;
    }

    private static final class NfToken {
        int kind;
        int emitCp;
        int spanStart;
        int spanEnd;
        int nextI;
        int prevQuoteHint;
        int allHexCsiLen;
        boolean parameterlessSgr;
    }

    private record QuoteFrame(int quote, int kind, int level) {
    }

    // -------------------------------------------------------------------------
    // Credential validation & masking
    // -------------------------------------------------------------------------

    /**
     * Validates and classifies a Paymos Merchant API key using strict lowercase prefixes.
     *
     * @param apiKey candidate API key ({@code pk_live_*}, {@code pk_test_*}, {@code rk_live_*}, or {@code rk_test_*})
     * @return validated {@link KeyMetadata}
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)
                || containsUnpairedSurrogate(apiKey)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiKey)
                || apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException(
                    "API key must contain printable ASCII characters without ':', whitespace, or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        if (apiKey.startsWith("rs_live_") || apiKey.startsWith("rs_test_")) {
            throw new IllegalArgumentException(
                    "Legacy rs_* prefixes are not valid Paymos Merchant API keys; use pk_* or rk_*.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /**
     * Validates a Paymos Merchant API signing secret ({@code sk_live_*} or {@code sk_test_*}).
     *
     * @param apiSecret candidate API signing secret
     * @return parsed {@link KeyEnvironment}
     */
    public static KeyEnvironment validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isEmpty()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiSecret)
                || containsUnpairedSurrogate(apiSecret)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiSecret)) {
            throw new IllegalArgumentException(
                    "API secret must contain printable non-whitespace ASCII characters without control characters.");
        }
        if (apiSecret.startsWith("rs_live_") || apiSecret.startsWith("rs_test_") || apiSecret.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Signing secrets for both pk_* and rk_* keys must use strict sk_live_* or sk_test_* prefixes.");
        }
        if (!API_SECRET_PATTERN.matcher(apiSecret).matches()) {
            throw new IllegalArgumentException(
                    "API secret must use a strict lowercase prefix: sk_live_ or sk_test_.");
        }
        return apiSecret.startsWith("sk_live_") ? KeyEnvironment.LIVE : KeyEnvironment.SANDBOX;
    }

    /**
     * Validates an API key and secret pair with matching Live/Sandbox environments.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @return validated {@link KeyMetadata}
     */
    public static KeyMetadata validateCredentialPair(String apiKey, String apiSecret) {
        KeyMetadata keyMeta = classifyApiKey(apiKey);
        KeyEnvironment secretEnv = validateApiSecret(apiSecret);
        if (keyMeta.environment() != secretEnv) {
            throw new IllegalArgumentException(
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
        }
        return keyMeta;
    }

    /**
     * Returns a log-safe masked representation of a Paymos credential (for example {@code pk_test_****}).
     * Unrecognized non-empty strings ALWAYS return {@code "****"} so arbitrary secrets never leak.
     *
     * @param key credential string to mask
     * @return masked representation
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(not configured)";
        }
        if (containsControlChar(key) || containsUnpairedSurrogate(key)) {
            return "(invalid)";
        }
        String scrubbed = scrubControlChars(key).trim();
        if (scrubbed.isEmpty()) {
            return "(not configured)";
        }
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithAsciiCi(scrubbed, 0, prefix)) {
                return scrubbed.substring(0, prefix.length()) + "****";
            }
        }
        return "****";
    }

    /**
     * Returns {@code true} if {@code value} contains a separator-anchored Paymos credential prefix
     * ({@code pk_}, {@code rk_}, {@code sk_}, {@code rs_}, {@code whsec_}, {@code wgt_}).
     *
     * @param value text to inspect
     * @return {@code true} if an anchored credential prefix is present
     */
    public static boolean containsAnchoredSecretPrefix(String value) {
        if (value == null || value.length() < 3) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i <= len - 3; i++) {
            if (i > 0 && isAsciiAlnum(value.charAt(i - 1))) {
                continue;
            }
            char c = value.charAt(i);
            if (c != 'p' && c != 'P' && c != 'r' && c != 'R'
                    && c != 's' && c != 'S' && c != 'w' && c != 'W') {
                continue;
            }
            for (String pref : SHORT_ANCHORED_PREFIXES) {
                if (startsWithAsciiCi(value, i, pref)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code value} contains a separator-anchored server/API credential
     * prefix ({@code pk_}, {@code rk_}, {@code sk_}, {@code rs_}, {@code whsec_}) while explicitly
     * allowing widget identifiers ({@code wgt_*}) on fields where Paymos permits them.
     *
     * @param value text to inspect
     * @return {@code true} if a non-widget credential prefix is present
     */
    public static boolean containsNonWidgetSecretPrefix(String value) {
        if (value == null || value.length() < 3) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i <= len - 3; i++) {
            if (i > 0 && isAsciiAlnum(value.charAt(i - 1))) {
                continue;
            }
            char c = value.charAt(i);
            if (c != 'p' && c != 'P' && c != 'r' && c != 'R'
                    && c != 's' && c != 'S' && c != 'w' && c != 'W') {
                continue;
            }
            for (String pref : NON_WIDGET_SHORT_ANCHORED_PREFIXES) {
                if (startsWithAsciiCi(value, i, pref)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Reports whether {@code value} is free of real Paymos credentials, auth headers, {@code v1=} hex
     * signatures, and encoded secrets while explicitly permitting clean {@code wgt_*} widget order IDs.
     *
     * @param value text to inspect
     * @param explicitSecrets optional active caller secrets
     * @return {@code true} if clean
     */
    public static boolean isCleanAllowingWidgetToken(String value, String... explicitSecrets) {
        if (value == null || value.isEmpty()) {
            return true;
        }
        if (containsNonWidgetSecretPrefix(value)) {
            return false;
        }
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            for (String s : explicitSecrets) {
                if (s != null && s.length() >= MIN_EXPLICIT_SECRET_LENGTH && value.contains(s)) {
                    return false;
                }
            }
        }
        String neutralized = BENIGN_WIDGET_ID_RUN_PATTERN.matcher(value).replaceAll("$1wgx_");
        if (containsNonWidgetSecretPrefix(neutralized)) {
            return false;
        }
        return redactSecrets(neutralized, explicitSecrets).equals(neutralized);
    }

    /**
     * Returns {@code true} if an object/telemetry key name should have its value unconditionally
     * redacted. Exempts ONLY standalone {@code "tokens"} (case-insensitive, representing Paymos
     * crypto asset lists), while redacting {@code "token"}, {@code "access_token"},
     * {@code "access_tokens"}, {@code "refresh_tokens"}, {@code "api_tokens"}, {@code "auth_tokens"},
     * {@code "secret"}, {@code "password"}, {@code "authorization"}, {@code "signature"},
     * {@code "api_key"}, {@code "private_key"}, and {@code "webhook_secret"}.
     *
     * @param key object property or query parameter key name
     * @return {@code true} if sensitive
     */
    public static boolean isSensitiveObjectKey(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        if (NON_SENSITIVE_OBJECT_KEYS.contains(key.toLowerCase(Locale.ROOT))) {
            return false;
        }
        return SENSITIVE_OBJECT_KEY_PATTERN.matcher(key).find();
    }

    /**
     * Redacts sensitive HTTP header values unconditionally and scrubs embedded secrets from all other headers.
     *
     * @param headerName HTTP header name
     * @param headerValue HTTP header value
     * @param explicitSecrets optional active caller secrets
     * @return redacted header value
     */
    public static String redactHeaderValue(String headerName, String headerValue, String... explicitSecrets) {
        if (headerValue == null) {
            return "";
        }
        if (headerName != null && SENSITIVE_HEADER_NAMES.contains(headerName.trim().toLowerCase(Locale.ROOT))) {
            return REDACTED;
        }
        return redactSecrets(headerValue, explicitSecrets);
    }

    private static final class RedactObjectState {
        final IdentityHashMap<Object, Boolean> active = new IdentityHashMap<>();
        final IdentityHashMap<Object, Object> memo = new IdentityHashMap<>();
        final IdentityHashMap<Object, Map<Integer, Object>> depthMemo = new IdentityHashMap<>();
        int visitedNodes = 0;
    }

    private record RedactFrameResult(Object value, boolean depthTainted, boolean contextTainted) {
    }

    /**
     * Deeply scrubs secret strings, {@link Map}s, {@link Collection}s, arrays, {@link URI}s, and
     * {@link Throwable}s in strictly {@code O(V + E)} time with diamond-DAG memoization, cycle
     * protection ({@code "[Circular]"}), depth limit ({@value #MAX_REDACT_OBJECT_DEPTH}), and
     * fail-closed node cap ({@value #MAX_REDACT_OBJECT_NODES}).
     *
     * @param value arbitrary object graph
     * @param explicitSecrets optional active secrets to redact
     * @return scrubbed deep copy
     */
    public static Object redactObject(Object value, String... explicitSecrets) {
        List<String> list = null;
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            list = new ArrayList<>(explicitSecrets.length);
            for (String s : explicitSecrets) {
                if (s != null && !s.isEmpty()) {
                    list.add(s);
                }
            }
        }
        return redactObject(value, list);
    }

    /**
     * Deeply scrubs arbitrary telemetry/metadata object graphs in strictly {@code O(V + E)} time.
     *
     * @param value arbitrary object graph
     * @param explicitSecrets optional collection of active secrets to redact
     * @return scrubbed deep copy
     */
    public static Object redactObject(Object value, Collection<String> explicitSecrets) {
        return redactObjectInternal(value, explicitSecrets, 0, new RedactObjectState()).value();
    }

    private static RedactFrameResult redactObjectInternal(
            Object value,
            Collection<String> secrets,
            int depth,
            RedactObjectState state
    ) {
        if (value == null) {
            return new RedactFrameResult(null, false, false);
        }
        if (value instanceof String s) {
            return new RedactFrameResult(redactSecrets(s, secrets), false, false);
        }
        if (value instanceof Boolean || value instanceof Number || value instanceof Character) {
            return new RedactFrameResult(value, false, false);
        }
        if (depth > MAX_REDACT_OBJECT_DEPTH) {
            return new RedactFrameResult(REDACTED, true, false);
        }
        if (state.active.containsKey(value)) {
            return new RedactFrameResult("[Circular]", false, true);
        }
        if (state.memo.containsKey(value)) {
            return new RedactFrameResult(state.memo.get(value), false, false);
        }
        Map<Integer, Object> byDepth = state.depthMemo.get(value);
        if (byDepth != null && byDepth.containsKey(depth)) {
            return new RedactFrameResult(byDepth.get(depth), true, false);
        }
        state.visitedNodes++;
        if (state.visitedNodes > MAX_REDACT_OBJECT_NODES) {
            return new RedactFrameResult(REDACTED, false, true);
        }

        if (value instanceof URI uri) {
            String scrubbed = redactSecrets(uri.toString(), secrets);
            state.memo.put(value, scrubbed);
            return new RedactFrameResult(scrubbed, false, false);
        }

        state.active.put(value, Boolean.TRUE);
        Object result;
        boolean frameDepthTainted = false;
        boolean frameContextTainted = false;
        try {
            if (value instanceof Throwable t) {
                Map<String, Object> errMap = new LinkedHashMap<>();
                errMap.put("name", redactSecrets(t.getClass().getSimpleName(), secrets));
                errMap.put("message", t.getMessage() == null ? "" : redactSecrets(t.getMessage(), secrets));
                if (t.getCause() != null) {
                    RedactFrameResult causeRes = redactObjectInternal(t.getCause(), secrets, depth + 1, state);
                    frameDepthTainted |= causeRes.depthTainted();
                    frameContextTainted |= causeRes.contextTainted();
                    errMap.put("cause", causeRes.value());
                }
                result = errMap;
            } else if (value instanceof Map<?, ?> map) {
                Map<Object, Object> outMap = new LinkedHashMap<>(Math.min(map.size(), 64));
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    Object rawKey = entry.getKey();
                    Object rawVal = entry.getValue();
                    Object cleanKey;
                    if (rawKey instanceof String ks) {
                        cleanKey = redactSecrets(ks, secrets);
                    } else {
                        RedactFrameResult keyRes = redactObjectInternal(rawKey, secrets, depth + 1, state);
                        frameDepthTainted |= keyRes.depthTainted();
                        frameContextTainted |= keyRes.contextTainted();
                        cleanKey = keyRes.value();
                    }
                    boolean sensitive = (rawKey instanceof String ks) && isSensitiveObjectKey(ks);
                    Object cleanVal;
                    if (sensitive && rawVal != null) {
                        cleanVal = REDACTED;
                    } else {
                        RedactFrameResult valRes = redactObjectInternal(rawVal, secrets, depth + 1, state);
                        frameDepthTainted |= valRes.depthTainted();
                        frameContextTainted |= valRes.contextTainted();
                        cleanVal = valRes.value();
                    }
                    outMap.put(cleanKey, cleanVal);
                }
                result = outMap;
            } else if (value instanceof Set<?> set) {
                Set<Object> outSet = new LinkedHashSet<>(Math.min(set.size(), 64));
                for (Object item : set) {
                    RedactFrameResult itemRes = redactObjectInternal(item, secrets, depth + 1, state);
                    frameDepthTainted |= itemRes.depthTainted();
                    frameContextTainted |= itemRes.contextTainted();
                    outSet.add(itemRes.value());
                }
                result = outSet;
            } else if (value instanceof Collection<?> col) {
                List<Object> outList = new ArrayList<>(Math.min(col.size(), 64));
                for (Object item : col) {
                    RedactFrameResult itemRes = redactObjectInternal(item, secrets, depth + 1, state);
                    frameDepthTainted |= itemRes.depthTainted();
                    frameContextTainted |= itemRes.contextTainted();
                    outList.add(itemRes.value());
                }
                result = outList;
            } else if (value.getClass().isArray()) {
                int len = Array.getLength(value);
                List<Object> outList = new ArrayList<>(Math.min(len, 64));
                for (int i = 0; i < len; i++) {
                    RedactFrameResult itemRes = redactObjectInternal(Array.get(value, i), secrets, depth + 1, state);
                    frameDepthTainted |= itemRes.depthTainted();
                    frameContextTainted |= itemRes.contextTainted();
                    outList.add(itemRes.value());
                }
                result = outList;
            } else {
                result = redactSecrets(String.valueOf(value), secrets);
            }
        } finally {
            state.active.remove(value);
        }
        if (!frameContextTainted) {
            if (!frameDepthTainted) {
                state.memo.put(value, result);
            } else {
                state.depthMemo.computeIfAbsent(value, k -> new HashMap<>()).put(depth, result);
            }
        }
        return new RedactFrameResult(result, frameDepthTainted, frameContextTainted);
    }

    /**
     * Returns {@code true} if {@code value} contains C0/DEL/C1 or Unicode line/paragraph controls.
     *
     * @param value text to inspect
     * @return {@code true} if a disallowed control character is present
     */
    public static boolean containsControlChar(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (isDisallowedControl(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code value} contains any unpaired UTF-16 surrogate.
     *
     * @param value text to inspect
     * @return {@code true} if an unpaired surrogate is present
     */
    public static boolean containsUnpairedSurrogate(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code value} contains whitespace or any disallowed control character.
     *
     * @param value text to inspect
     * @return {@code true} if whitespace or control character is present
     */
    public static boolean containsWhitespaceOrControl(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ' ' || isDisallowedControl(c) || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Strictly O(N) ECMA-48 ANSI / control-string scrubber
    // -------------------------------------------------------------------------

    /**
     * Strips ANSI CSI, OSC/DCS/SOS/PM/APC control strings, nF and 2-byte ESC sequences (7-bit
     * and 8-bit C1), and C0/DEL/C1/U+2028/U+2029 controls in strict O(N) time using monotonic
     * watermarks, replacing lone UTF-16 surrogates with U+FFFD while protecting {@code [REDACTED]}
     * markers against CSI fusion.
     *
     * @param text raw text to scrub
     * @return control-scrubbed text
     */
    public static String scrubControlChars(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        CollapseStrResult collapsed = collapseNestedSgrStr(text);
        if (collapsed.exceeded()) {
            return REDACTED;
        }
        String input = collapsed.text();
        int len = input.length();
        StringBuilder out = new StringBuilder(len);
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();
        int i = 0;
        while (i < len) {
            char c = input.charAt(i);
            if (c == 0x1B) {
                i = consume7BitEscString(input, i, oscWm, stWm);
                continue;
            }
            if (c == 0x9B) {
                i = consumeCsiTailString(input, i + 1, i + 1);
                continue;
            }
            int c1Kind = classifyC1CsKind(c);
            if (c1Kind != CS_NONE) {
                boolean allowBel = c1Kind == CS_OSC;
                int termEnd = scanControlStringTermString(input, i + 1, allowBel, allowBel ? oscWm : stWm);
                i = termEnd >= 0 ? termEnd : i + 1;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(input.charAt(i + 1))) {
                    out.append(c).append(input.charAt(i + 1));
                    i += 2;
                    continue;
                }
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (c == '\r' && i + 1 < len && input.charAt(i + 1) == '\n') {
                out.append(' ');
                i += 2;
                continue;
            }
            if (c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029') {
                out.append(' ');
            } else if (!isDisallowedControl(c)) {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    private record CollapseStrResult(String text, boolean changed, boolean exceeded) {
    }

    private record CollapseViewResult(MappedView view, boolean changed, boolean exceeded) {
    }

    private static int trySkipSgrCsiStr(String text, int paramStart) {
        int n = text.length();
        int j = paramStart;
        int runDigits = 0;
        while (j < n) {
            char c = text.charAt(j);
            if (isVt500IgnoredC0OrDel(c)) {
                j++;
                continue;
            }
            if (isAsciiDigit(c)) {
                runDigits++;
                if (runDigits > 4) {
                    return -1;
                }
                j++;
            } else if (c == ';' || c == ':') {
                runDigits = 0;
                j++;
            } else {
                break;
            }
        }
        if (j < n && text.charAt(j) == 'm') {
            return j + 1;
        }
        return -1;
    }

    private static int skipVt500AndSgrStr(String text, int start) {
        int n = text.length();
        int p = start;
        while (p < n) {
            char c = text.charAt(p);
            if (isVt500IgnoredC0OrDel(c)) {
                p++;
                continue;
            }
            if (c == 0x1B) {
                int q = p + 1;
                while (q < n && isVt500IgnoredC0OrDel(text.charAt(q))) {
                    q++;
                }
                if (q < n && text.charAt(q) == '[') {
                    int endSgr = trySkipSgrCsiStr(text, q + 1);
                    if (endSgr > 0) {
                        p = endSgr;
                        continue;
                    }
                }
                break;
            }
            if (c == 0x9B) {
                int endSgr = trySkipSgrCsiStr(text, p + 1);
                if (endSgr > 0) {
                    p = endSgr;
                    continue;
                }
                break;
            }
            break;
        }
        return p;
    }

    private static int trySkipSgrCsiCps(int[] s, int paramStart) {
        int n = s.length;
        int j = paramStart;
        int runDigits = 0;
        while (j < n) {
            int c = s[j];
            if (isVt500IgnoredC0OrDel(c)) {
                j++;
                continue;
            }
            if (isAsciiDigit(c)) {
                runDigits++;
                if (runDigits > 4) {
                    return -1;
                }
                j++;
            } else if (c == ';' || c == ':') {
                runDigits = 0;
                j++;
            } else {
                break;
            }
        }
        if (j < n && s[j] == 'm') {
            return j + 1;
        }
        return -1;
    }

    private static int skipVt500AndSgrCps(int[] s, int start) {
        int n = s.length;
        int p = start;
        while (p < n) {
            int c = s[p];
            if (isVt500IgnoredC0OrDel(c)) {
                p++;
                continue;
            }
            if (c == 0x1B) {
                int q = p + 1;
                while (q < n && isVt500IgnoredC0OrDel(s[q])) {
                    q++;
                }
                if (q < n && s[q] == '[') {
                    int endSgr = trySkipSgrCsiCps(s, q + 1);
                    if (endSgr > 0) {
                        p = endSgr;
                        continue;
                    }
                }
                break;
            }
            if (c == 0x9B) {
                int endSgr = trySkipSgrCsiCps(s, p + 1);
                if (endSgr > 0) {
                    p = endSgr;
                    continue;
                }
                break;
            }
            break;
        }
        return p;
    }

    private static CollapseStrResult collapseNestedSgrStr(String text) {
        if (text.indexOf(0x1B) < 0 && text.indexOf(0x9B) < 0) {
            return new CollapseStrResult(text, false, false);
        }
        int n = text.length();
        char[] outCodes = new char[n];
        int outLen = 0;
        int stackCap = 32;
        int[] frameOutStart = new int[stackCap];
        int[] frameState = new int[stackCap];
        int[] frameDigits = new int[stackCap];
        int depth = 0;
        boolean changed = false;

        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            int topIdx = depth - 1;
            int topSt = topIdx >= 0 ? frameState[topIdx] : 0;

            if (topSt == SGR_FRAME_OSC || topSt == SGR_FRAME_ST) {
                if ((topSt == SGR_FRAME_OSC && c == 0x07) || c == 0x9C || c == 0x18 || c == 0x1A) {
                    depth--;
                    outLen = frameOutStart[depth];
                    changed = true;
                    continue;
                }
                if (c == '\n' || c == '\r') {
                    depth = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (c == 0x1B) {
                    if (depth >= MAX_NESTED_SGR_DEPTH) {
                        return new CollapseStrResult(REDACTED, true, true);
                    }
                    if (depth == frameState.length) {
                        int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                        frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                        frameState = Arrays.copyOf(frameState, nextCap);
                        frameDigits = Arrays.copyOf(frameDigits, nextCap);
                    }
                    frameOutStart[depth] = outLen;
                    frameState[depth] = SGR_FRAME_ESC;
                    frameDigits[depth] = 0;
                    depth++;
                    outCodes[outLen++] = c;
                    continue;
                }
                outCodes[outLen++] = c;
                continue;
            }

            if (c == 0x1B) {
                if (depth >= MAX_NESTED_SGR_DEPTH) {
                    return new CollapseStrResult(REDACTED, true, true);
                }
                if (depth == frameState.length) {
                    int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                    frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                    frameState = Arrays.copyOf(frameState, nextCap);
                    frameDigits = Arrays.copyOf(frameDigits, nextCap);
                }
                frameOutStart[depth] = outLen;
                frameState[depth] = SGR_FRAME_ESC;
                frameDigits[depth] = 0;
                depth++;
                outCodes[outLen++] = c;
                continue;
            }
            if (c == 0x9B) {
                if (depth >= MAX_NESTED_SGR_DEPTH) {
                    return new CollapseStrResult(REDACTED, true, true);
                }
                if (depth == frameState.length) {
                    int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                    frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                    frameState = Arrays.copyOf(frameState, nextCap);
                    frameDigits = Arrays.copyOf(frameDigits, nextCap);
                }
                frameOutStart[depth] = outLen;
                frameState[depth] = SGR_FRAME_CSI;
                frameDigits[depth] = 0;
                depth++;
                outCodes[outLen++] = c;
                continue;
            }
            if (topIdx >= 0) {
                int c1Kind = classifyC1CsKind(c);
                if (c1Kind != CS_NONE) {
                    if (depth >= MAX_NESTED_SGR_DEPTH) {
                        return new CollapseStrResult(REDACTED, true, true);
                    }
                    if (depth == frameState.length) {
                        int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                        frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                        frameState = Arrays.copyOf(frameState, nextCap);
                        frameDigits = Arrays.copyOf(frameDigits, nextCap);
                    }
                    frameOutStart[depth] = outLen;
                    frameState[depth] = c1Kind == CS_OSC ? SGR_FRAME_OSC : SGR_FRAME_ST;
                    frameDigits[depth] = 0;
                    depth++;
                    outCodes[outLen++] = c;
                    continue;
                }
            }
            if (isVt500IgnoredC0OrDel(c)) {
                outCodes[outLen++] = c;
                continue;
            }
            if (topIdx >= 0) {
                int st = topSt;
                if (st == SGR_FRAME_ESC) {
                    if (c == '\\' && topIdx >= 1
                            && (frameState[topIdx - 1] == SGR_FRAME_OSC || frameState[topIdx - 1] == SGR_FRAME_ST)) {
                        depth -= 2;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c == '[' && !text.startsWith(REDACTED, i)) {
                        frameState[topIdx] = SGR_FRAME_CSI;
                        frameDigits[topIdx] = 0;
                        outCodes[outLen++] = c;
                        continue;
                    }
                    if (topIdx >= 1) {
                        int csKind = classify7BitCsKind(c);
                        if (csKind != CS_NONE) {
                            frameState[topIdx] = csKind == CS_OSC ? SGR_FRAME_OSC : SGR_FRAME_ST;
                            frameDigits[topIdx] = 0;
                            outCodes[outLen++] = c;
                            continue;
                        }
                        if (is2ByteEcma48Esc(c)) {
                            depth--;
                            outLen = frameOutStart[depth];
                            changed = true;
                            continue;
                        }
                        if (c >= 0x20 && c <= 0x2F) {
                            frameState[topIdx] = SGR_FRAME_NF;
                            frameDigits[topIdx] = 1;
                            outCodes[outLen++] = c;
                            continue;
                        }
                    }
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (st == SGR_FRAME_NF) {
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F && frameDigits[topIdx] < MAX_NF_INTERMEDIATES) {
                        frameDigits[topIdx]++;
                        outCodes[outLen++] = c;
                        continue;
                    }
                    if (c >= 0x30 && c <= 0x7E && !text.startsWith(REDACTED, i)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (st == SGR_FRAME_CSI_INTER) {
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F && frameDigits[topIdx] < MAX_NF_INTERMEDIATES) {
                        frameDigits[topIdx]++;
                        outCodes[outLen++] = c;
                        continue;
                    }
                    if (c >= 0x40 && c <= 0x7E && !text.startsWith(REDACTED, i)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (c == 0x18 || c == 0x1A) {
                    depth--;
                    outLen = frameOutStart[depth];
                    changed = true;
                    continue;
                }
                if (topIdx >= 1) {
                    if (c >= 0x40 && c <= 0x7E && !text.startsWith(REDACTED, i)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x30 && c <= 0x3F) {
                        outCodes[outLen++] = c;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F) {
                        frameState[topIdx] = SGR_FRAME_CSI_INTER;
                        frameDigits[topIdx] = 1;
                        outCodes[outLen++] = c;
                        continue;
                    }
                    depth = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (c == 'm') {
                    depth--;
                    outCodes[outLen++] = c;
                    continue;
                }
                if (isAsciiDigit(c)) {
                    int nextDigits = frameDigits[topIdx] + 1;
                    if (nextDigits <= 4) {
                        frameDigits[topIdx] = nextDigits;
                        outCodes[outLen++] = c;
                        continue;
                    }
                } else if (c == ';' || c == ':') {
                    frameDigits[topIdx] = 0;
                    outCodes[outLen++] = c;
                    continue;
                }
                depth = 0;
            }
            outCodes[outLen++] = c;
        }
        if (!changed) {
            return new CollapseStrResult(text, false, false);
        }
        return new CollapseStrResult(new String(outCodes, 0, outLen), true, false);
    }

    private static CollapseViewResult collapseNestedSgrView(MappedView base) {
        int[] s = base.cps();
        int n = s.length;
        boolean hasIntro = false;
        for (int i = 0; i < n; i++) {
            int c = s[i];
            if (c == 0x1B || c == 0x9B) {
                hasIntro = true;
                break;
            }
        }
        if (!hasIntro) {
            return new CollapseViewResult(null, false, false);
        }
        int[] inStarts = base.origStarts();
        int[] inEnds = base.origEnds();
        int[] inLevels = base.bsLevel();
        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;

        int stackCap = 32;
        int[] frameOutStart = new int[stackCap];
        int[] frameState = new int[stackCap];
        int[] frameDigits = new int[stackCap];
        int depth = 0;
        boolean changed = false;

        for (int i = 0; i < n; i++) {
            int c = s[i];
            int topIdx = depth - 1;
            int topSt = topIdx >= 0 ? frameState[topIdx] : 0;

            if (topSt == SGR_FRAME_OSC || topSt == SGR_FRAME_ST) {
                if ((topSt == SGR_FRAME_OSC && c == 0x07) || c == 0x9C || c == 0x18 || c == 0x1A) {
                    depth--;
                    outLen = frameOutStart[depth];
                    changed = true;
                    continue;
                }
                if (c == '\n' || c == '\r') {
                    depth = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                if (c == 0x1B) {
                    if (depth >= MAX_NESTED_SGR_DEPTH) {
                        return new CollapseViewResult(null, true, true);
                    }
                    if (depth == frameState.length) {
                        int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                        frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                        frameState = Arrays.copyOf(frameState, nextCap);
                        frameDigits = Arrays.copyOf(frameDigits, nextCap);
                    }
                    frameOutStart[depth] = outLen;
                    frameState[depth] = SGR_FRAME_ESC;
                    frameDigits[depth] = 0;
                    depth++;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                outCps[outLen] = c;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i];
                outLevels[outLen] = inLevels[i];
                outLen++;
                continue;
            }

            if (c == 0x1B) {
                if (depth >= MAX_NESTED_SGR_DEPTH) {
                    return new CollapseViewResult(null, true, true);
                }
                if (depth == frameState.length) {
                    int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                    frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                    frameState = Arrays.copyOf(frameState, nextCap);
                    frameDigits = Arrays.copyOf(frameDigits, nextCap);
                }
                frameOutStart[depth] = outLen;
                frameState[depth] = SGR_FRAME_ESC;
                frameDigits[depth] = 0;
                depth++;
                outCps[outLen] = c;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i];
                outLevels[outLen] = inLevels[i];
                outLen++;
                continue;
            }
            if (c == 0x9B) {
                if (depth >= MAX_NESTED_SGR_DEPTH) {
                    return new CollapseViewResult(null, true, true);
                }
                if (depth == frameState.length) {
                    int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                    frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                    frameState = Arrays.copyOf(frameState, nextCap);
                    frameDigits = Arrays.copyOf(frameDigits, nextCap);
                }
                frameOutStart[depth] = outLen;
                frameState[depth] = SGR_FRAME_CSI;
                frameDigits[depth] = 0;
                depth++;
                outCps[outLen] = c;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i];
                outLevels[outLen] = inLevels[i];
                outLen++;
                continue;
            }
            if (topIdx >= 0) {
                int c1Kind = classifyC1CsKind(c);
                if (c1Kind != CS_NONE) {
                    if (depth >= MAX_NESTED_SGR_DEPTH) {
                        return new CollapseViewResult(null, true, true);
                    }
                    if (depth == frameState.length) {
                        int nextCap = Math.min(MAX_NESTED_SGR_DEPTH + 1, frameState.length * 2);
                        frameOutStart = Arrays.copyOf(frameOutStart, nextCap);
                        frameState = Arrays.copyOf(frameState, nextCap);
                        frameDigits = Arrays.copyOf(frameDigits, nextCap);
                    }
                    frameOutStart[depth] = outLen;
                    frameState[depth] = c1Kind == CS_OSC ? SGR_FRAME_OSC : SGR_FRAME_ST;
                    frameDigits[depth] = 0;
                    depth++;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
            }
            if (isVt500IgnoredC0OrDel(c)) {
                outCps[outLen] = c;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i];
                outLevels[outLen] = inLevels[i];
                outLen++;
                continue;
            }
            if (topIdx >= 0) {
                int st = topSt;
                if (st == SGR_FRAME_ESC) {
                    if (c == '\\' && topIdx >= 1
                            && (frameState[topIdx - 1] == SGR_FRAME_OSC || frameState[topIdx - 1] == SGR_FRAME_ST)) {
                        depth -= 2;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c == '[' && !startsWithCps(s, i, REDACTED_CPS)) {
                        frameState[topIdx] = SGR_FRAME_CSI;
                        frameDigits[topIdx] = 0;
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                    if (topIdx >= 1) {
                        int csKind = classify7BitCsKind(c);
                        if (csKind != CS_NONE) {
                            frameState[topIdx] = csKind == CS_OSC ? SGR_FRAME_OSC : SGR_FRAME_ST;
                            frameDigits[topIdx] = 0;
                            outCps[outLen] = c;
                            outStarts[outLen] = inStarts[i];
                            outEnds[outLen] = inEnds[i];
                            outLevels[outLen] = inLevels[i];
                            outLen++;
                            continue;
                        }
                        if (is2ByteEcma48Esc(c)) {
                            depth--;
                            outLen = frameOutStart[depth];
                            changed = true;
                            continue;
                        }
                        if (c >= 0x20 && c <= 0x2F) {
                            frameState[topIdx] = SGR_FRAME_NF;
                            frameDigits[topIdx] = 1;
                            outCps[outLen] = c;
                            outStarts[outLen] = inStarts[i];
                            outEnds[outLen] = inEnds[i];
                            outLevels[outLen] = inLevels[i];
                            outLen++;
                            continue;
                        }
                    }
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                if (st == SGR_FRAME_NF) {
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F && frameDigits[topIdx] < MAX_NF_INTERMEDIATES) {
                        frameDigits[topIdx]++;
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                    if (c >= 0x30 && c <= 0x7E && !startsWithCps(s, i, REDACTED_CPS)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                if (st == SGR_FRAME_CSI_INTER) {
                    if (c == 0x18 || c == 0x1A) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F && frameDigits[topIdx] < MAX_NF_INTERMEDIATES) {
                        frameDigits[topIdx]++;
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                    if (c >= 0x40 && c <= 0x7E && !startsWithCps(s, i, REDACTED_CPS)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    depth = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                if (c == 0x18 || c == 0x1A) {
                    depth--;
                    outLen = frameOutStart[depth];
                    changed = true;
                    continue;
                }
                if (topIdx >= 1) {
                    if (c >= 0x40 && c <= 0x7E && !startsWithCps(s, i, REDACTED_CPS)) {
                        depth--;
                        outLen = frameOutStart[depth];
                        changed = true;
                        continue;
                    }
                    if (c >= 0x30 && c <= 0x3F) {
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                    if (c >= 0x20 && c <= 0x2F) {
                        frameState[topIdx] = SGR_FRAME_CSI_INTER;
                        frameDigits[topIdx] = 1;
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                    depth = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                if (c == 'm') {
                    depth--;
                    outLen = frameOutStart[depth];
                    changed = true;
                    continue;
                }
                if (isAsciiDigit(c)) {
                    int nextDigits = frameDigits[topIdx] + 1;
                    if (nextDigits <= 4) {
                        frameDigits[topIdx] = nextDigits;
                        outCps[outLen] = c;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i];
                        outLevels[outLen] = inLevels[i];
                        outLen++;
                        continue;
                    }
                } else if (c == ';' || c == ':') {
                    frameDigits[topIdx] = 0;
                    outCps[outLen] = c;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i];
                    outLevels[outLen] = inLevels[i];
                    outLen++;
                    continue;
                }
                depth = 0;
            }
            outCps[outLen] = c;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
        }
        if (!changed) {
            return new CollapseViewResult(null, false, false);
        }
        return new CollapseViewResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                true,
                false
        );
    }

    private static int scanControlStringTermString(String text, int bodyStart, boolean allowBel, Watermark wm) {
        int n = text.length();
        if (wm != null && bodyStart >= wm.scanStart && bodyStart <= wm.nextTerm && wm.termEnd >= 0) {
            return wm.termEnd;
        }
        boolean knownNoGenuine = wm != null && bodyStart >= wm.noGenuineStart && bodyStart < wm.noGenuineEnd;
        int j = bodyStart;
        int foundNextTerm = n;
        int foundTermEnd = -1;
        int firstAbortEnd = -1;
        while (j < n) {
            char ch = text.charAt(j);
            if ((allowBel && ch == 0x07) || ch == 0x9C || ch == 0x18 || ch == 0x1A) {
                foundNextTerm = j;
                foundTermEnd = j + 1;
                break;
            }
            if (ch == 0x1B) {
                int afterEsc = skipVt500AndSgrStr(text, j + 1);
                if (afterEsc < n && text.charAt(afterEsc) == '\\') {
                    foundNextTerm = j;
                    foundTermEnd = afterEsc + 1;
                    break;
                }
                if (afterEsc < n && text.charAt(afterEsc) == '[') {
                    int endSgr = trySkipSgrCsiStr(text, afterEsc + 1);
                    if (endSgr > 0) {
                        if (knownNoGenuine) {
                            return j;
                        }
                        if (firstAbortEnd < 0) {
                            firstAbortEnd = j;
                        }
                        j = endSgr;
                        continue;
                    }
                }
                // VT500: non-ST ESC immediately aborts control string at j.
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (ch == 0x9B) {
                int endSgr = trySkipSgrCsiStr(text, j + 1);
                if (endSgr > 0) {
                    if (knownNoGenuine) {
                        return j;
                    }
                    if (firstAbortEnd < 0) {
                        firstAbortEnd = j;
                    }
                    j = endSgr;
                    continue;
                }
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (ch == 0x90 || ch == 0x98 || ch == 0x9D || ch == 0x9E || ch == 0x9F) {
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (ch == '\n' || ch == '\r') {
                foundNextTerm = j;
                foundTermEnd = -1;
                break;
            }
            j++;
        }
        if (foundTermEnd >= 0) {
            if (wm != null && (foundNextTerm > wm.nextTerm
                    || (foundNextTerm == wm.nextTerm && bodyStart < wm.scanStart))) {
                wm.scanStart = bodyStart;
                wm.nextTerm = foundNextTerm;
                wm.termEnd = foundTermEnd;
            }
            return foundTermEnd;
        }
        if (wm != null && foundNextTerm > wm.noGenuineEnd) {
            wm.noGenuineStart = bodyStart;
            wm.noGenuineEnd = foundNextTerm;
        }
        return firstAbortEnd >= 0 ? firstAbortEnd : -1;
    }

    private static boolean isVt500IgnoredC0OrDel(int c) {
        return (c >= 0x00 && c <= 0x08)
                || c == 0x0B || c == 0x0C
                || (c >= 0x0E && c <= 0x17)
                || c == 0x19
                || (c >= 0x1C && c <= 0x1F)
                || c == 0x7F;
    }

    /**
     * Strictly O(N) matcher for 7-bit {@code ST = ESC \} (R2-C1 / R3-H1) on a code-point view,
     * skipping arbitrarily many VT500-ignored C0/DEL bytes and parameterized SGR CSIs
     * ({@code \x1b[...m} / {@code \x9b...m}) between {@code ESC} and {@code \}.
     */
    private static int match7BitStEndCps(int[] s, int escIdx) {
        int n = s.length;
        int k = escIdx + 1;
        while (k < n) {
            int c = s[k];
            if (c == '\\') {
                return k + 1;
            }
            if (isVt500IgnoredC0OrDel(c)) {
                k++;
                continue;
            }
            if (c == 0x1B || c == 0x9B) {
                int pStart;
                if (c == 0x9B) {
                    pStart = k + 1;
                } else {
                    int afterEsc = k + 1;
                    while (afterEsc < n && isVt500IgnoredC0OrDel(s[afterEsc])) {
                        afterEsc++;
                    }
                    if (afterEsc >= n || s[afterEsc] != '[') {
                        return -1;
                    }
                    pStart = afterEsc + 1;
                }
                int j = pStart;
                boolean sawParam = false;
                boolean validSgr = true;
                while (j < n) {
                    int pc = s[j];
                    if (isAsciiDigit(pc) || pc == ';') {
                        sawParam = true;
                        j++;
                        continue;
                    }
                    if (isVt500IgnoredC0OrDel(pc)) {
                        j++;
                        continue;
                    }
                    if (pc == 'm') {
                        break;
                    }
                    validSgr = false;
                    break;
                }
                if (validSgr && sawParam && j < n && s[j] == 'm') {
                    k = j + 1;
                    continue;
                }
                return -1;
            }
            return -1;
        }
        return -1;
    }

    private static int consumeCsiTailString(String text, int start, int fallback) {
        int n = text.length();
        int j = start;
        while (j < n && ((text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3F)
                || isVt500IgnoredC0OrDel(text.charAt(j)))) {
            j++;
        }
        while (j < n && ((text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2F)
                || isVt500IgnoredC0OrDel(text.charAt(j)))) {
            j++;
        }
        if (j < n) {
            if (text.startsWith(REDACTED, j)) {
                return j;
            }
            char fin = text.charAt(j);
            if ((fin >= 0x40 && fin <= 0x7E) || fin == 0x18 || fin == 0x1A) {
                return j + 1;
            }
            if (fin == 0x1B || fin == 0x9B) {
                return j;
            }
        }
        return fallback;
    }

    private static int consume7BitEscString(String text, int i, Watermark oscWm, Watermark stWm) {
        int n = text.length();
        if (i + 1 >= n) {
            return i + 1;
        }
        int k = skipVt500AndSgrStr(text, i + 1);
        if (k >= n) {
            return k;
        }
        if (text.startsWith(REDACTED, k)) {
            return k;
        }
        char next = text.charAt(k);
        if (next == '[') {
            return consumeCsiTailString(text, k + 1, k);
        }
        int csKind = classify7BitCsKind(next);
        if (csKind != CS_NONE) {
            boolean allowBel = csKind == CS_OSC;
            int termEnd = scanControlStringTermString(text, k + 1, allowBel, allowBel ? oscWm : stWm);
            return termEnd >= 0 ? termEnd : k;
        }
        if (next >= 0x20 && next <= 0x2F) {
            int j = k;
            int interCount = 0;
            while (j < n) {
                char ch = text.charAt(j);
                if (isVt500IgnoredC0OrDel(ch)) {
                    j++;
                    continue;
                }
                if (ch >= 0x20 && ch <= 0x2F && interCount < MAX_NF_INTERMEDIATES) {
                    interCount++;
                    j++;
                    continue;
                }
                break;
            }
            if (j < n) {
                if (text.startsWith(REDACTED, j)) {
                    return j;
                }
                char fin = text.charAt(j);
                if ((fin >= 0x30 && fin <= 0x7E) || fin == 0x18 || fin == 0x1A) {
                    return j + 1;
                }
                if (fin == 0x1B || fin == 0x9B) {
                    return j;
                }
            }
            return k;
        }
        if (is2ByteEcma48Esc(next)) {
            return k + 1;
        }
        return i + 1;
    }

    // -------------------------------------------------------------------------
    // Public redaction entrypoints
    // -------------------------------------------------------------------------

    /**
     * Fail-closed O(N) redactor covering built-in Paymos credentials, auth headers, v1 hex, escapes, and ANSI/C1 splices.
     *
     * @param text text to redact
     * @param explicitSecrets optional explicit secret values to redact
     * @return redacted text
     */
    public static String redactSecrets(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> list = null;
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            list = new ArrayList<>(explicitSecrets.length);
            for (String s : explicitSecrets) {
                if (s != null && !s.isEmpty()) {
                    list.add(s);
                }
            }
        }
        return redactSecrets(text, list);
    }

    /**
     * Fail-closed O(N) redactor collecting spans across raw, escape-decoded, and control-string views before applying once.
     *
     * @param text text to redact
     * @param explicitSecrets optional explicit secret values to redact
     * @return redacted text
     */
    public static String redactSecrets(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int[][] expandedExplicit = (explicitSecrets == null || explicitSecrets.isEmpty())
                ? null
                : expandExplicitSecrets(explicitSecrets);
        AhoCorasick ac = expandedExplicit == null ? null : AhoCorasick.build(expandedExplicit);

        BuildViewsResult viewsRes = buildMappedViews(text, true);
        if (viewsRes.exceeded()) {
            return REDACTED;
        }
        List<Span> spans = collectAllSpansAcrossViews(viewsRes.views(), ac, expandedExplicit);
        if (spans.isEmpty()) {
            return text;
        }
        String result = applySpans(text, spans);

        BuildViewsResult checkRes = buildMappedViews(result, true);
        if (checkRes.exceeded()) {
            return REDACTED;
        }
        if (!collectAllSpansAcrossViews(checkRes.views(), ac, expandedExplicit).isEmpty()) {
            return REDACTED;
        }
        return result;
    }

    /**
     * Redacts secrets, strips ANSI/control characters and lone surrogates, and re-redacts against post-scrub splices.
     *
     * @param text text to sanitize
     * @param explicitSecrets optional explicit secret values to redact
     * @return display-safe sanitized text
     */
    public static String sanitizeForDisplay(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String first = redactSecrets(text, explicitSecrets);
        String scrubbed = scrubControlChars(first);
        return redactSecrets(scrubbed, explicitSecrets).trim();
    }

    /**
     * Redacts secrets, scrubs controls and lone surrogates, and truncates to at most
     * {@code maxChars} UTF-16 code units without splitting {@code [REDACTED]} or surrogate pairs.
     *
     * @param text text to sanitize and truncate
     * @param maxChars maximum output length in UTF-16 code units
     * @param explicitSecrets optional explicit secret values to redact
     * @return bounded display-safe redacted string
     */
    public static String redactAndTruncate(String text, int maxChars, String... explicitSecrets) {
        if (maxChars <= 0 || text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = sanitizeForDisplay(text, explicitSecrets);
        if (sanitized.length() <= maxChars) {
            return sanitized;
        }
        String ellipsis = maxChars >= 3 ? "..." : "";
        int budget = maxChars - ellipsis.length();
        int cut = Math.min(budget, sanitized.length());
        cut = backUpOutOfRedactedToken(sanitized, cut);
        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }
        int trimmedEnd = cut;
        if (!ellipsis.isEmpty()) {
            while (trimmedEnd > 0 && sanitized.charAt(trimmedEnd - 1) == ' ') {
                trimmedEnd--;
            }
        }
        String out = sanitized.substring(0, trimmedEnd) + ellipsis;
        if (containsControlChar(out) || !redactSecrets(out, explicitSecrets).equals(out)) {
            return maxChars >= REDACTED.length() ? REDACTED : "";
        }
        return out;
    }

    private static int backUpOutOfRedactedToken(String text, int cut) {
        if (cut <= 0 || cut >= text.length()) {
            return cut;
        }
        int searchStart = Math.max(0, cut - REDACTED.length() + 1);
        int idx = text.indexOf(REDACTED, searchStart);
        while (idx >= 0 && idx < cut) {
            if (idx + REDACTED.length() > cut) {
                return idx;
            }
            idx = text.indexOf(REDACTED, idx + REDACTED.length());
        }
        return cut;
    }

    // -------------------------------------------------------------------------
    // Multi-pass O(N) view builder (escape decoding + control-string views)
    // -------------------------------------------------------------------------

    private record BuildViewsResult(List<MappedView> views, boolean exceeded) {
    }

    private record PassResult(MappedView view, boolean changed) {
    }

    private static MappedView buildInitialView(String text) {
        int len = text.length();
        int[] cps = new int[len];
        int[] starts = new int[len];
        int[] ends = new int[len];
        int[] levels = new int[len];
        int out = 0;
        for (int i = 0; i < len; ) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                    cps[out] = Character.toCodePoint(c, text.charAt(i + 1));
                    starts[out] = i;
                    ends[out] = i + 2;
                    levels[out] = 0;
                    out++;
                    i += 2;
                    continue;
                }
                cps[out] = REPLACEMENT_CHAR;
                starts[out] = i;
                ends[out] = i + 1;
                levels[out] = 0;
                out++;
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                cps[out] = REPLACEMENT_CHAR;
                starts[out] = i;
                ends[out] = i + 1;
                levels[out] = 0;
                out++;
                i++;
                continue;
            }
            cps[out] = c;
            starts[out] = i;
            ends[out] = i + 1;
            levels[out] = 0;
            out++;
            i++;
        }
        if (out == len) {
            return new MappedView(cps, starts, ends, levels);
        }
        return new MappedView(
                Arrays.copyOf(cps, out),
                Arrays.copyOf(starts, out),
                Arrays.copyOf(ends, out),
                Arrays.copyOf(levels, out)
        );
    }

    private static BuildViewsResult buildMappedViews(String text, boolean includeControlViews) {
        MappedView initial = buildInitialView(text);
        List<MappedView> views = new ArrayList<>(MAX_DECODE_PASSES + 6);
        views.add(initial);
        int[] totalCps = {initial.cps().length};

        if (text.indexOf('\\') >= 0 || text.indexOf('%') >= 0) {
            if (appendDecodes(initial, 0, views, totalCps)) {
                return new BuildViewsResult(views, true);
            }
        }

        if (includeControlViews) {
            int baseCount = views.size();
            for (int idx = 0; idx < baseCount; idx++) {
                MappedView base = views.get(idx);
                CollapseViewResult collapsed = collapseNestedSgrView(base);
                if (collapsed.exceeded()) {
                    return new BuildViewsResult(views, true);
                }
                if (collapsed.changed() && collapsed.view() != null) {
                    totalCps[0] += collapsed.view().cps().length;
                    if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                        return new BuildViewsResult(views, true);
                    }
                    views.add(collapsed.view());
                    if (appendDecodes(collapsed.view(), idx, views, totalCps)) {
                        return new BuildViewsResult(views, true);
                    }
                    if (inspectCsMask(collapsed.view()) != CS_NONE) {
                        PassResult colStrip = stripTerminatedControlStrings(collapsed.view(), CS_NONE);
                        if (colStrip.changed()) {
                            totalCps[0] += colStrip.view().cps().length;
                            if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                                return new BuildViewsResult(views, true);
                            }
                            views.add(colStrip.view());
                            if (appendDecodes(colStrip.view(), idx, views, totalCps)) {
                                return new BuildViewsResult(views, true);
                            }
                        }
                    }
                }
                int csMask = inspectCsMask(base);
                if (csMask != CS_NONE) {
                    PassResult fullStrip = stripTerminatedControlStrings(base, CS_NONE);
                    if (fullStrip.changed()) {
                        totalCps[0] += fullStrip.view().cps().length;
                        if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                            return new BuildViewsResult(views, true);
                        }
                        views.add(fullStrip.view());
                        if (appendDecodes(fullStrip.view(), idx, views, totalCps)) {
                            return new BuildViewsResult(views, true);
                        }
                    }
                    if (Integer.bitCount(csMask) >= 2) {
                        for (int targetKind : ALL_CS_KINDS) {
                            if ((csMask & targetKind) == 0) {
                                continue;
                            }
                            PassResult selStrip = stripTerminatedControlStrings(base, targetKind);
                            if (selStrip.changed()) {
                                totalCps[0] += selStrip.view().cps().length;
                                if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                                    return new BuildViewsResult(views, true);
                                }
                                views.add(selStrip.view());
                                if (appendDecodes(selStrip.view(), idx, views, totalCps)) {
                                    return new BuildViewsResult(views, true);
                                }
                            }
                        }
                    }
                }
                // Catch ANSI-split escape depth bombs and post-strip decoded ANSI (e.g. s\x1b[31m%1\x1b[31mb[31m...)
                if (hasAnsiOrControlAndEscapeLead(base.cps())) {
                    PassResult strippedAnsi = buildExplicitStrippedView(base);
                    if (strippedAnsi.changed() && hasDecodableEscape(strippedAnsi.view().cps())) {
                        totalCps[0] += strippedAnsi.view().cps().length;
                        if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                            return new BuildViewsResult(views, true);
                        }
                        views.add(strippedAnsi.view());
                        if (appendDecodes(strippedAnsi.view(), idx, views, totalCps)) {
                            return new BuildViewsResult(views, true);
                        }
                    }
                }
            }
        }
        return new BuildViewsResult(views, false);
    }

    private static boolean hasAnsiOrControlAndEscapeLead(int[] cps) {
        boolean hasCtrl = false;
        boolean hasEscLead = false;
        for (int cp : cps) {
            if (cp == 0x1B || cp == 0x9B || cp == 0x90 || cp == 0x98 || cp == 0x9D || cp == 0x9E || cp == 0x9F) {
                hasCtrl = true;
            } else if (cp == '%' || cp == '\\') {
                hasEscLead = true;
            }
            if (hasCtrl && hasEscLead) {
                return true;
            }
        }
        return false;
    }

    private static boolean appendDecodes(MappedView start, int startPass, List<MappedView> views, int[] totalCps) {
        MappedView cur = start;
        for (int pass = startPass + 1; pass <= MAX_DECODE_PASSES; pass++) {
            if (!hasDecodableEscape(cur.cps())) {
                return false;
            }
            PassResult next = decodeOneMappedPass(cur, pass);
            if (!next.changed() || Arrays.equals(next.view().cps(), cur.cps())) {
                return false;
            }
            totalCps[0] += next.view().cps().length;
            if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                return true;
            }
            views.add(next.view());
            cur = next.view();
            if (pass == MAX_DECODE_PASSES && hasDecodableEscape(cur.cps())) {
                PassResult probe = decodeOneMappedPass(cur, pass + 1);
                if (probe.changed() && !Arrays.equals(probe.view().cps(), cur.cps())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasDecodableEscape(int[] cps) {
        int n = cps.length;
        for (int i = 0; i < n; i++) {
            int ch = cps[i];
            if (ch == '%' && isValidPercent(cps, i)) {
                return true;
            }
            if (ch == '\\') {
                int bsStart = i;
                while (i < n && cps[i] == '\\') {
                    i++;
                }
                int k = i - bsStart;
                if (i >= n) {
                    return false;
                }
                int nxt = cps[i];
                if (nxt == '"' || nxt == '\'') {
                    if ((k & 1) == 1) {
                        return true;
                    }
                } else if (isNonQuoteBackslashEscapeTarget(cps, i)) {
                    return true;
                }
                i--;
            }
        }
        return false;
    }

    private static PassResult decodeOneMappedPass(MappedView view, int passNum) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int cap = Math.max(16, n);
        int[] outCps = new int[cap];
        int[] outStarts = new int[cap];
        int[] outEnds = new int[cap];
        int[] outLevels = new int[cap];
        int outLen = 0;
        boolean changed = false;

        for (int i = 0; i < n; ) {
            int ch = s[i];

            // 1. Backslash runs processed strictly in O(k) — zero O(N^2) rescanning
            if (ch == '\\') {
                int bsEnd = i;
                while (bsEnd < n && s[bsEnd] == '\\') {
                    bsEnd++;
                }
                int k = bsEnd - i;
                if (bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                    if ((k & 1) == 0) {
                        int need = outLen + k;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        System.arraycopy(s, i, outCps, outLen, k);
                        System.arraycopy(inStarts, i, outStarts, outLen, k);
                        System.arraycopy(inEnds, i, outEnds, outLen, k);
                        System.arraycopy(inLevels, i, outLevels, outLen, k);
                        outLen += k;
                        i = bsEnd;
                        continue;
                    }
                    if ((k & 3) == 1) {
                        int litPairs = (k - 1) / 2;
                        int need = outLen + litPairs + 1;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        for (int m = 0; m < litPairs; m++) {
                            outCps[outLen] = '\\';
                            outStarts[outLen] = inStarts[i + m * 2];
                            outEnds[outLen] = inEnds[i + m * 2 + 1];
                            outLevels[outLen] = 0;
                            outLen++;
                        }
                        outCps[outLen] = s[bsEnd];
                        outStarts[outLen] = inStarts[bsEnd - 1];
                        outEnds[outLen] = inEnds[bsEnd];
                        outLevels[outLen] = passNum;
                        outLen++;
                        changed = true;
                        i = bsEnd + 1;
                        continue;
                    }
                    int newCount = (k - 1) / 2;
                    int need = outLen + newCount;
                    if (need > outCps.length) {
                        int newCap = Math.max(need, outCps.length * 2);
                        outCps = Arrays.copyOf(outCps, newCap);
                        outStarts = Arrays.copyOf(outStarts, newCap);
                        outEnds = Arrays.copyOf(outEnds, newCap);
                        outLevels = Arrays.copyOf(outLevels, newCap);
                    }
                    for (int m = 0; m < newCount; m++) {
                        int st = inStarts[i + m * 2];
                        int en = (m == newCount - 1) ? inEnds[bsEnd - 1] : inEnds[i + m * 2 + 1];
                        outCps[outLen] = '\\';
                        outStarts[outLen] = st;
                        outEnds[outLen] = en;
                        outLevels[outLen] = 0;
                        outLen++;
                    }
                    changed = true;
                    i = bsEnd;
                    continue;
                }

                if (k >= 2) {
                    if (bsEnd < n && isNonQuoteBackslashEscapeTarget(s, bsEnd)) {
                        int pairs = k / 2;
                        int need = outLen + pairs;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        for (int m = 0; m < pairs; m++) {
                            outCps[outLen] = '\\';
                            outStarts[outLen] = inStarts[i + m * 2];
                            outEnds[outLen] = inEnds[i + m * 2 + 1];
                            outLevels[outLen] = 0;
                            outLen++;
                        }
                        changed = true;
                        i += pairs * 2;
                        continue;
                    }
                    int need = outLen + k;
                    if (need > outCps.length) {
                        int newCap = Math.max(need, outCps.length * 2);
                        outCps = Arrays.copyOf(outCps, newCap);
                        outStarts = Arrays.copyOf(outStarts, newCap);
                        outEnds = Arrays.copyOf(outEnds, newCap);
                        outLevels = Arrays.copyOf(outLevels, newCap);
                    }
                    System.arraycopy(s, i, outCps, outLen, k);
                    System.arraycopy(inStarts, i, outStarts, outLen, k);
                    System.arraycopy(inEnds, i, outEnds, outLen, k);
                    System.arraycopy(inLevels, i, outLevels, outLen, k);
                    outLen += k;
                    i = bsEnd;
                    continue;
                }
            }

            // Ensure room for at least 1 output element
            if (outLen + 8 > outCps.length) {
                int newCap = Math.max(outLen + 8, outCps.length * 2);
                outCps = Arrays.copyOf(outCps, newCap);
                outStarts = Arrays.copyOf(outStarts, newCap);
                outEnds = Arrays.copyOf(outEnds, newCap);
                outLevels = Arrays.copyOf(outLevels, newCap);
            }

            // 2. Braced Unicode escape (backslash-u{000...H})
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'u' || s[i + 1] == 'U')) {
                int closeIdx = findBracedUnicodeEnd(s, i + 2);
                if (closeIdx > 0) {
                    int cp = parseBracedUnicodeValue(s, i + 2, closeIdx);
                    int emitted = (cp < 0 || cp > Character.MAX_CODE_POINT
                            || (cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE))
                            ? REPLACEMENT_CHAR
                            : cp;
                    outCps[outLen] = emitted;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[closeIdx];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i = closeIdx + 1;
                    continue;
                }
            }

            // 3a. 8-hex Unicode escape \UXXXXXXXX
            if (ch == '\\' && i + 1 < n && s[i + 1] == 'U' && isNHex(s, i + 2, 8)) {
                int cp8 = parseNHex(s, i + 2, 8);
                int emitted = (cp8 < 0 || cp8 > Character.MAX_CODE_POINT
                        || (cp8 >= Character.MIN_SURROGATE && cp8 <= Character.MAX_SURROGATE))
                        ? REPLACEMENT_CHAR
                        : cp8;
                outCps[outLen] = emitted;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 9];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 10;
                continue;
            }

            // 3b. 4-hex Unicode escape (backslash-uXXXX, combining UTF-16 surrogate pairs)
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'u' || s[i + 1] == 'U') && isNHex(s, i + 2, 4)) {
                int cu = parseNHex(s, i + 2, 4);
                if (cu >= 0xD800 && cu <= 0xDBFF
                        && i + 11 < n && s[i + 6] == '\\'
                        && (s[i + 7] == 'u' || s[i + 7] == 'U')
                        && isNHex(s, i + 8, 4)) {
                    int lo = parseNHex(s, i + 8, 4);
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        int combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00);
                        outCps[outLen] = combined;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i + 11];
                        outLevels[outLen] = 0;
                        outLen++;
                        changed = true;
                        i += 12;
                        continue;
                    }
                }
                int emitted = (cu >= 0xD800 && cu <= 0xDFFF) ? REPLACEMENT_CHAR : cu;
                outCps[outLen] = emitted;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 5];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 6;
                continue;
            }

            // 4. 2-hex escape \xXX
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'x' || s[i + 1] == 'X') && isNHex(s, i + 2, 2)) {
                int cp = (hexVal(s[i + 2]) << 4) | hexVal(s[i + 3]);
                outCps[outLen] = cp;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 3];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 4;
                continue;
            }

            // 5. JSON escaped slash \/ and single-char control escapes
            if (ch == '\\' && i + 1 < n) {
                int nxt = s[i + 1];
                int decoded = decodeSimpleJsonEscape(nxt);
                if (decoded >= 0) {
                    outCps[outLen] = decoded;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i + 1];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i += 2;
                    continue;
                }
            }

            // 6. Percent-encoding %XX
            if (ch == '%' && isValidPercent(s, i)) {
                int bVal = (hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]);
                if (bVal < 0x80) {
                    outCps[outLen] = bVal;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i + 2];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i += 3;
                    continue;
                }
                int runStart = i;
                ByteArrayOutputStream run = new ByteArrayOutputStream(8);
                while (i < n && isValidPercent(s, i)) {
                    int b = (hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]);
                    if (b < 0x80) {
                        break;
                    }
                    run.write(b);
                    i += 3;
                }
                int spanS = inStarts[runStart];
                int spanE = inEnds[i - 1];
                byte[] rawBytes = run.toByteArray();
                if (rawBytes.length == 1 && isRawC1SequenceByte(rawBytes[0] & 0xFF)) {
                    outCps[outLen] = rawBytes[0] & 0xFF;
                    outStarts[outLen] = spanS;
                    outEnds[outLen] = spanE;
                    outLevels[outLen] = 0;
                    outLen++;
                } else {
                    String decoded = decodeUtf8Replace(rawBytes);
                    for (int k = 0; k < decoded.length(); ) {
                        int cp = decoded.codePointAt(k);
                        if (outLen >= outCps.length) {
                            int newCap = outCps.length * 2;
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        outCps[outLen] = cp;
                        outStarts[outLen] = spanS;
                        outEnds[outLen] = spanE;
                        outLevels[outLen] = 0;
                        outLen++;
                        k += Character.charCount(cp);
                    }
                }
                changed = true;
                continue;
            }

            outCps[outLen] = ch;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }

        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    private static int inspectCsMask(MappedView v) {
        int[] s = v.cps();
        int n = s.length;
        int mask = CS_NONE;
        for (int i = 0; i < n; i++) {
            int r = s[i];
            if (r == 0x1B && i + 1 < n && s[i + 1] < 0x80) {
                mask |= classify7BitCsKind(s[i + 1]);
            } else if (r >= 0x90 && r <= 0x9F) {
                mask |= classifyC1CsKind(r);
            }
        }
        return mask;
    }

    private static int scanControlStringTermCps(int[] s, int bodyStart, boolean allowBel, Watermark wm) {
        int n = s.length;
        if (wm != null && bodyStart >= wm.scanStart && bodyStart <= wm.nextTerm && wm.termEnd >= 0) {
            return wm.termEnd;
        }
        boolean knownNoGenuine = wm != null && bodyStart >= wm.noGenuineStart && bodyStart < wm.noGenuineEnd;
        int j = bodyStart;
        int foundNextTerm = n;
        int foundTermEnd = -1;
        int firstAbortEnd = -1;
        while (j < n) {
            int c = s[j];
            if ((allowBel && c == 0x07) || c == 0x9C || c == 0x18 || c == 0x1A) {
                foundNextTerm = j;
                foundTermEnd = j + 1;
                break;
            }
            if (c == 0x1B) {
                int afterEsc = skipVt500AndSgrCps(s, j + 1);
                if (afterEsc < n && s[afterEsc] == '\\') {
                    foundNextTerm = j;
                    foundTermEnd = afterEsc + 1;
                    break;
                }
                if (afterEsc < n && s[afterEsc] == '[') {
                    int endSgr = trySkipSgrCsiCps(s, afterEsc + 1);
                    if (endSgr > 0) {
                        if (knownNoGenuine) {
                            return j;
                        }
                        if (firstAbortEnd < 0) {
                            firstAbortEnd = j;
                        }
                        j = endSgr;
                        continue;
                    }
                }
                // VT500: non-ST ESC immediately aborts the control string at j.
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (c == 0x9B) {
                int endSgr = trySkipSgrCsiCps(s, j + 1);
                if (endSgr > 0) {
                    if (knownNoGenuine) {
                        return j;
                    }
                    if (firstAbortEnd < 0) {
                        firstAbortEnd = j;
                    }
                    j = endSgr;
                    continue;
                }
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (c == 0x90 || c == 0x98 || c == 0x9D || c == 0x9E || c == 0x9F) {
                foundNextTerm = j;
                foundTermEnd = j;
                break;
            }
            if (c == '\n' || c == '\r') {
                foundNextTerm = j;
                foundTermEnd = -1;
                break;
            }
            j++;
        }
        if (foundTermEnd >= 0) {
            if (wm != null && (foundNextTerm > wm.nextTerm
                    || (foundNextTerm == wm.nextTerm && bodyStart < wm.scanStart))) {
                wm.scanStart = bodyStart;
                wm.nextTerm = foundNextTerm;
                wm.termEnd = foundTermEnd;
            }
            return foundTermEnd;
        }
        if (wm != null && foundNextTerm > wm.noGenuineEnd) {
            wm.noGenuineStart = bodyStart;
            wm.noGenuineEnd = foundNextTerm;
        }
        return firstAbortEnd >= 0 ? firstAbortEnd : -1;
    }

    private static PassResult stripTerminatedControlStrings(MappedView view, int unwrapKind) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B && i + 1 < n && s[i + 1] < 0x80) {
                int k = classify7BitCsKind(s[i + 1]);
                if (k != CS_NONE && k != unwrapKind) {
                    boolean allowBel = k == CS_OSC;
                    int end = scanControlStringTermCps(s, i + 2, allowBel, allowBel ? oscWm : stWm);
                    if (end >= 0) {
                        changed = true;
                        i = end;
                        continue;
                    }
                }
            } else if (r >= 0x90 && r <= 0x9F) {
                int k = classifyC1CsKind(r);
                if (k != CS_NONE && k != unwrapKind) {
                    boolean allowBel = k == CS_OSC;
                    int end = scanControlStringTermCps(s, i + 1, allowBel, allowBel ? oscWm : stWm);
                    if (end >= 0) {
                        changed = true;
                        i = end;
                        continue;
                    }
                }
            }
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    /**
     * Strictly O(N) introducer-stripped SGR-clean view (R2-C1):
     * <ul>
     *   <li>Strips parameterized SGR sequences ({@code \x1b[31m}, {@code \x1b[0m}) completely so
     *       styled prose and trailing resets preserve zero false positives.</li>
     *   <li>Strips ONLY the CSI introducer ({@code \x1b[} / {@code \x9b}) for non-SGR CSIs that
     *       carry parameter or intermediate bytes (and aborted CSIs), preserving parameter,
     *       intermediate, and final bytes verbatim with exact {@code origStarts}/{@code origEnds}
     *       so attackers cannot hide prefix/separator/secret chars inside CSI params/intermediates.</li>
     *   <li>Leaves zero-param non-SGR CSIs ({@code \x1b[K}, {@code \x1b[m}) intact so the
     *       Shift-Or Optional-CSI NFA can skip or emit them independently.</li>
     *   <li>Strips lone C0/C1 controls (excluding {@code \n}, {@code \r}, {@code \t}, {@code \x1b},
     *       {@code \x9b}) and {@code 0x7F}.</li>
     * </ul>
     */
    private static PassResult buildIntroducerStrippedSgrCleanView(MappedView view) {
        int[] s = view.cps();
        int n = s.length;
        boolean hasAnsi = false;
        for (int i = 0; i < n; i++) {
            if (s[i] == 0x1B || s[i] == 0x9B) {
                hasAnsi = true;
                break;
            }
        }
        if (!hasAnsi) {
            return new PassResult(view, false);
        }

        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        int pendingEscIdx = -1;
        boolean strippedInterveningSinceEsc = false;
        Watermark refusedOscWm = new Watermark();
        Watermark refusedStWm = new Watermark();

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B) {
                int kAfterEsc = i + 1;
                while (kAfterEsc < n && isVt500IgnoredC0OrDel(s[kAfterEsc])) {
                    kAfterEsc++;
                }
                if (kAfterEsc < n && s[kAfterEsc] == '[') {
                    int pStart = kAfterEsc + 1;
                    int j = pStart;
                    while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    int intStart = j;
                    while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                        int fin = s[j];
                        if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                            changed = true;
                            if (pendingEscIdx >= 0) {
                                strippedInterveningSinceEsc = true;
                            }
                            i = j + 1;
                            continue;
                        }
                        pendingEscIdx = -1;
                        strippedInterveningSinceEsc = false;
                        if (j > pStart) {
                            // Non-SGR CSI with parameter or intermediate bytes: strip introducer only.
                            changed = true;
                            i = pStart;
                            continue;
                        }
                        // Zero-param non-SGR CSI (e.g. \x1b[K, \x1b[m): keep intact for Optional-CSI NFA.
                        for (int k = i; k <= j; k++) {
                            outCps[outLen] = s[k];
                            outStarts[outLen] = inStarts[k];
                            outEnds[outLen] = inEnds[k];
                            outLevels[outLen] = inLevels[k];
                            outLen++;
                        }
                        i = j + 1;
                        continue;
                    }
                    // Aborted CSI: strip introducer "\x1b[" only.
                    pendingEscIdx = -1;
                    strippedInterveningSinceEsc = false;
                    changed = true;
                    i = pStart;
                    continue;
                }
                // R3-C1: Strip ANY remaining 0x1B (nF ESC like \x1b- / \x1b<space>, 2-byte ESC, bare 0x1B)
                // so intermediate bytes are exposed and remember pendingEscIdx for bare-ESC re-fusion.
                pendingEscIdx = i;
                strippedInterveningSinceEsc = false;
                changed = true;
                i++;
                continue;
            }
            if (r == 0x9B) {
                int pStart = i + 1;
                int j = pStart;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                int intStart = j;
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        changed = true;
                        if (pendingEscIdx >= 0) {
                            strippedInterveningSinceEsc = true;
                        }
                        i = j + 1;
                        continue;
                    }
                    pendingEscIdx = -1;
                    strippedInterveningSinceEsc = false;
                    if (j > pStart) {
                        // Non-SGR C1 CSI with param/intermediate bytes: strip introducer 0x9B only.
                        changed = true;
                        i = pStart;
                        continue;
                    }
                    // Zero-param C1 CSI (e.g. \x9bK): keep intact for Optional-CSI NFA.
                    for (int k = i; k <= j; k++) {
                        outCps[outLen] = s[k];
                        outStarts[outLen] = inStarts[k];
                        outEnds[outLen] = inEnds[k];
                        outLevels[outLen] = inLevels[k];
                        outLen++;
                    }
                    i = j + 1;
                    continue;
                }
                // Aborted C1 CSI: strip 0x9B only.
                pendingEscIdx = -1;
                strippedInterveningSinceEsc = false;
                changed = true;
                i = pStart;
                continue;
            }
            if ((r <= 0x1F && r != '\n' && r != '\r' && r != '\t')
                    || r == 0x7F
                    || (r >= 0x80 && r <= 0x9F)) {
                if (pendingEscIdx >= 0 && isVt500IgnoredC0OrDel(r)) {
                    // R2-H2: Bare-ESC + C0/DEL intervening control (e.g. `\x1b\x00]0;x\x07`, `\x1b\x7f]0;x\x07`, `\x1b\x00P...\x1b\\`).
                    strippedInterveningSinceEsc = true;
                } else {
                    pendingEscIdx = -1;
                    strippedInterveningSinceEsc = false;
                }
                changed = true;
                i++;
                continue;
            }
            if (r == '[' && pendingEscIdx >= 0 && !startsWithCps(s, i, REDACTED_CPS)) {
                // R3-C1: Bare-ESC CSI re-fusion (e.g. `HMAC-SHA\x1b\x1b[0m[256 ...`) after SGR stripping.
                int escIdx = pendingEscIdx;
                pendingEscIdx = -1;
                strippedInterveningSinceEsc = false;
                int pStart = i + 1;
                int j = pStart;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                int intStart = j;
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        changed = true;
                        i = j + 1;
                        continue;
                    }
                    if (j > pStart) {
                        changed = true;
                        i = pStart;
                        continue;
                    }
                    // Zero-param re-fused non-SGR CSI: re-emit as Optional-CSI for Shift-Or NFA.
                    outCps[outLen] = s[escIdx];
                    outStarts[outLen] = inStarts[escIdx];
                    outEnds[outLen] = inEnds[escIdx];
                    outLevels[outLen] = inLevels[escIdx];
                    outLen++;
                    for (int k = i; k <= j; k++) {
                        outCps[outLen] = s[k];
                        outStarts[outLen] = inStarts[k];
                        outEnds[outLen] = inEnds[k];
                        outLevels[outLen] = inLevels[k];
                        outLen++;
                    }
                    changed = true;
                    i = j + 1;
                    continue;
                }
                // Re-fused aborted CSI (e.g. `HMAC-SHA\x1b\x1b[0m[256 `): strip '[' only.
                changed = true;
                i = pStart;
                continue;
            }
            if (pendingEscIdx >= 0 && strippedInterveningSinceEsc
                    && (r == ']' || r == 'P' || r == 'X' || r == '^' || r == '_')) {
                // R2-H2: O(N) watermark-tracked bare-ESC control-string re-fusion (arbitrary length,
                // explicit terminator required, zero stray ESC/C1/CR/LF inside).
                pendingEscIdx = -1;
                strippedInterveningSinceEsc = false;
                boolean allowBel = (r == ']');
                int termEnd = scanRefusedControlStringTerm(s, i + 1, allowBel, allowBel ? refusedOscWm : refusedStWm);
                if (termEnd >= 0) {
                    changed = true;
                    i = termEnd;
                    continue;
                }
                // Unterminated re-fused introducer (e.g. `\x1b\x1b[0mPAuthorization:`): drop introducer char ONLY so
                // it neither swallows following secrets nor glues into `"pauthorization"`.
                changed = true;
                i++;
                continue;
            }
            if (pendingEscIdx >= 0 && strippedInterveningSinceEsc && r >= 0x20 && r <= 0x2F) {
                // Bare-ESC-SGR/C0 re-fused nF ESC (e.g. `sk_te\x1b\x1b[0m(Bst_SECRET99`).
                pendingEscIdx = -1;
                strippedInterveningSinceEsc = false;
                int j = i;
                int interCount = 0;
                while (j < n) {
                    if (isVt500IgnoredC0OrDel(s[j])) {
                        j++;
                        continue;
                    }
                    if (s[j] >= 0x20 && s[j] <= 0x2F && interCount < MAX_NF_INTERMEDIATES) {
                        interCount++;
                        j++;
                        continue;
                    }
                    break;
                }
                if (j < n && s[j] >= 0x30 && s[j] <= 0x7E && !startsWithCps(s, j, REDACTED_CPS)) {
                    changed = true;
                    i = j + 1;
                    continue;
                }
            }
            if (pendingEscIdx >= 0 && strippedInterveningSinceEsc && is2ByteEcma48Esc(r)) {
                // C-3: Bare-ESC + SGR/C0 re-fused 2-byte ECMA-48 ESC (e.g. `sk_te\x1b\x1b[0mMst_SECRET99`,
                // `pk_li\x1b\x1b[0mDve_SECRET99`, `pk_li\x1b\x1b[31mDve_SECRET99`).
                pendingEscIdx = -1;
                strippedInterveningSinceEsc = false;
                if (!startsWithCps(s, i, REDACTED_CPS)) {
                    changed = true;
                    i++;
                    continue;
                }
            }
            pendingEscIdx = -1;
            strippedInterveningSinceEsc = false;
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        if (!changed) {
            return new PassResult(view, false);
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                true
        );
    }

    private static int scanRefusedControlStringTerm(int[] s, int bodyStart, boolean allowBel, Watermark wm) {
        int n = s.length;
        if (wm != null && bodyStart <= wm.nextTerm) {
            if (wm.termEnd >= 0) {
                return wm.termEnd;
            }
            if (bodyStart < wm.nextTerm) {
                return -1;
            }
        }
        for (int j = bodyStart; j < n; j++) {
            int ch = s[j];
            if ((allowBel && ch == 0x07) || ch == 0x9C) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = j + 1;
                }
                return j + 1;
            }
            if (ch == 0x1B) {
                int stEnd = match7BitStEndCps(s, j);
                if (stEnd >= 0) {
                    if (wm != null) {
                        wm.nextTerm = j;
                        wm.termEnd = stEnd;
                    }
                    return stEnd;
                }
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
            if (ch == '\n' || ch == '\r' || (ch >= 0x80 && ch <= 0x9F)) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
        }
        if (wm != null) {
            wm.nextTerm = n;
            wm.termEnd = -1;
        }
        return -1;
    }

    private static PassResult buildExplicitStrippedView(MappedView view) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B) {
                changed = true;
                int kAfterEsc = i + 1;
                while (kAfterEsc < n && isVt500IgnoredC0OrDel(s[kAfterEsc])) {
                    kAfterEsc++;
                }
                if (kAfterEsc >= n) {
                    i++;
                    continue;
                }
                int nxt = s[kAfterEsc];
                if (nxt == '[') {
                    if (startsWithCps(s, kAfterEsc, REDACTED_CPS)) {
                        i = kAfterEsc;
                        continue;
                    }
                    int j = kAfterEsc + 1;
                    while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                        i = j + 1;
                    } else {
                        i = kAfterEsc + 1;
                    }
                    continue;
                }
                if (nxt < 0x80) {
                    int k = classify7BitCsKind(nxt);
                    if (k != CS_NONE) {
                        boolean allowBel = k == CS_OSC;
                        int end = scanControlStringTermCps(s, kAfterEsc + 1, allowBel, allowBel ? oscWm : stWm);
                        i = end >= 0 ? end : kAfterEsc + 1;
                        continue;
                    }
                }
                if (nxt >= 0x20 && nxt <= 0x2F) {
                    int j = kAfterEsc;
                    int interCount = 0;
                    while (j < n) {
                        if (isVt500IgnoredC0OrDel(s[j])) {
                            j++;
                            continue;
                        }
                        if (s[j] >= 0x20 && s[j] <= 0x2F && interCount < MAX_NF_INTERMEDIATES) {
                            interCount++;
                            j++;
                            continue;
                        }
                        break;
                    }
                    if (j < n && s[j] >= 0x30 && s[j] <= 0x7E) {
                        i = j + 1;
                    } else {
                        i++;
                    }
                    continue;
                }
                if (nxt < 0x80 && is2ByteEcma48Esc(nxt)) {
                    i = kAfterEsc + 1;
                    continue;
                }
                i++;
                continue;
            }
            if (r == 0x9B) {
                changed = true;
                int j = i + 1;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    i = j + 1;
                } else {
                    i++;
                }
                continue;
            }
            int c1Kind = classifyC1CsKind(r);
            if (c1Kind != CS_NONE) {
                changed = true;
                boolean allowBel = c1Kind == CS_OSC;
                int end = scanControlStringTermCps(s, i + 1, allowBel, allowBel ? oscWm : stWm);
                i = end >= 0 ? end : i + 1;
                continue;
            }
            if (r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F)
                    || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t')) {
                changed = true;
                i++;
                continue;
            }
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    // -------------------------------------------------------------------------
    // Single-pass O(N) / O(1)-RAM Optional-CSI Shift-Or Bitmask NFA
    // -------------------------------------------------------------------------

    private static void nextNfaToken(MappedView view, int i, NfToken out) {
        int[] s = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int n = s.length;
        int r = s[i];
        out.prevQuoteHint = 0;
        out.allHexCsiLen = 0;
        out.parameterlessSgr = false;

        if (r == 0x1B) {
            int kAfterEsc = i + 1;
            while (kAfterEsc < n && isVt500IgnoredC0OrDel(s[kAfterEsc])) {
                kAfterEsc++;
            }
            if (kAfterEsc >= n || startsWithCps(s, kAfterEsc, REDACTED_CPS)) {
                out.kind = TOK_SKIP;
                out.nextI = kAfterEsc < n ? kAfterEsc : i + 1;
                return;
            }
            int nxt = s[kAfterEsc];
            if (nxt == '[') {
                int pStart = kAfterEsc + 1;
                int j = pStart;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                int intStart = j;
                int interQuote = 0;
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    if (s[j] == '"' || s[j] == '\'') {
                        interQuote = s[j];
                    }
                    j++;
                }
                if (j < n) {
                    if (startsWithCps(s, j, REDACTED_CPS)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j;
                        return;
                    }
                    if (s[j] >= 0x40 && s[j] <= 0x7E) {
                        int fin = s[j];
                        if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                            out.kind = TOK_SKIP;
                            out.nextI = j + 1;
                            return;
                        }
                        boolean paramlessSgr = (fin == 'm' && pStart == j);
                        out.kind = TOK_OPTIONAL;
                        out.emitCp = fin;
                        out.spanStart = os[i];
                        out.spanEnd = oe[j];
                        out.nextI = j + 1;
                        out.prevQuoteHint = interQuote;
                        out.allHexCsiLen = computeAllHexNonSgrCsiLen(s, pStart, intStart, j, fin);
                        out.parameterlessSgr = paramlessSgr;
                        return;
                    }
                }
                // Aborted CSI (e.g. \x1b[12345678): strip introducer "\x1b[" so trailing digits remain visible.
                out.kind = TOK_SKIP;
                out.nextI = pStart;
                return;
            }
            if (nxt >= 0x20 && nxt <= 0x2F) {
                int j = kAfterEsc;
                int interCount = 0;
                int interQuote = 0;
                while (j < n) {
                    if (isVt500IgnoredC0OrDel(s[j])) {
                        j++;
                        continue;
                    }
                    if (s[j] >= 0x20 && s[j] <= 0x2F && interCount < MAX_NF_INTERMEDIATES) {
                        if (s[j] == '"' || s[j] == '\'') {
                            interQuote = s[j];
                        }
                        interCount++;
                        j++;
                        continue;
                    }
                    break;
                }
                if (j < n) {
                    if (startsWithCps(s, j, REDACTED_CPS)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j;
                        return;
                    }
                    if (s[j] >= 0x30 && s[j] <= 0x7E) {
                        out.kind = TOK_OPTIONAL;
                        out.emitCp = s[j];
                        out.spanStart = os[i];
                        out.spanEnd = oe[j];
                        out.nextI = j + 1;
                        out.prevQuoteHint = interQuote;
                        return;
                    }
                }
                out.kind = TOK_SKIP;
                out.nextI = i + 1;
                return;
            }
            if (nxt == ']') {
                int nextPos = kAfterEsc + 1;
                int d = nextPos;
                while (d < n && isAsciiDigit(s[d])) {
                    d++;
                }
                if (d > nextPos && d < n && s[d] == ';') {
                    nextPos = d + 1;
                }
                out.kind = TOK_SKIP;
                out.nextI = nextPos;
                return;
            }
            if (nxt == '^') {
                out.kind = TOK_SKIP;
                out.nextI = kAfterEsc + 1;
                return;
            }
            if (nxt == '_' || nxt == 'P' || nxt == 'X') {
                out.kind = TOK_OPTIONAL;
                out.emitCp = nxt;
                out.spanStart = os[i];
                out.spanEnd = oe[kAfterEsc];
                out.nextI = kAfterEsc + 1;
                return;
            }
            if (nxt < 0x80 && is2ByteEcma48Esc(nxt)) {
                out.kind = TOK_OPTIONAL;
                out.emitCp = nxt;
                out.spanStart = os[i];
                out.spanEnd = oe[kAfterEsc];
                out.nextI = kAfterEsc + 1;
                return;
            }
            out.kind = TOK_SKIP;
            out.nextI = i + 1;
            return;
        }

        if (r == 0x9B) {
            int pStart = i + 1;
            int j = pStart;
            while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                j++;
            }
            int intStart = j;
            int interQuote = 0;
            while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                if (s[j] == '"' || s[j] == '\'') {
                    interQuote = s[j];
                }
                j++;
            }
            if (j < n) {
                if (startsWithCps(s, j, REDACTED_CPS)) {
                    out.kind = TOK_SKIP;
                    out.nextI = j;
                    return;
                }
                if (s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j + 1;
                        return;
                    }
                    boolean paramlessSgr = (fin == 'm' && pStart == j);
                    out.kind = TOK_OPTIONAL;
                    out.emitCp = fin;
                    out.spanStart = os[i];
                    out.spanEnd = oe[j];
                    out.nextI = j + 1;
                    out.prevQuoteHint = interQuote;
                    out.allHexCsiLen = computeAllHexNonSgrCsiLen(s, pStart, intStart, j, fin);
                    out.parameterlessSgr = paramlessSgr;
                    return;
                }
            }
            out.kind = TOK_SKIP;
            out.nextI = pStart;
            return;
        }

        if (r == 0x9D) {
            int nextPos = i + 1;
            int d = nextPos;
            while (d < n && isAsciiDigit(s[d])) {
                d++;
            }
            if (d > nextPos && d < n && s[d] == ';') {
                nextPos = d + 1;
            }
            out.kind = TOK_SKIP;
            out.nextI = nextPos;
            return;
        }

        if (r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F)
                || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t')) {
            out.kind = TOK_SKIP;
            out.nextI = i + 1;
            return;
        }

        out.kind = TOK_NORMAL;
        out.emitCp = r;
        out.spanStart = os[i];
        out.spanEnd = oe[i];
        out.nextI = i + 1;
    }

    private static boolean isParameterizedSgrCsi(int[] s, int pStart, int intStart, int finIdx, int fin) {
        if (fin != 'm' || intStart != finIdx || pStart == finIdx) {
            return false;
        }
        boolean sawParam = false;
        for (int k = pStart; k < intStart; k++) {
            int c = s[k];
            if (isVt500IgnoredC0OrDel(c)) {
                continue;
            }
            if (!isAsciiDigit(c) && c != ';') {
                return false;
            }
            sawParam = true;
        }
        return sawParam;
    }

    private static int computeAllHexNonSgrCsiLen(int[] s, int pStart, int intStart, int finIdx, int fin) {
        if (intStart != finIdx || !isHexCp(fin)) {
            return 0;
        }
        int count = 1;
        for (int k = pStart; k < intStart; k++) {
            int c = s[k];
            if (isVt500IgnoredC0OrDel(c)) {
                continue;
            }
            if (!isHexCp(c)) {
                return 0;
            }
            count++;
        }
        return count;
    }

    private static final class QuoteTracker {
        private final int[] cps;
        private final int[] origStarts;
        private final int[] origEnds;
        private final int[] bsLevel;
        private int pos;
        private final List<QuoteFrame> stack = new ArrayList<>(4);

        QuoteTracker(MappedView v) {
            this.cps = v.cps();
            this.origStarts = v.origStarts();
            this.origEnds = v.origEnds();
            this.bsLevel = v.bsLevel();
        }

        boolean isOpen(int q, int kind, int level) {
            for (int i = 0; i < stack.size(); i++) {
                QuoteFrame fr = stack.get(i);
                if (fr.quote() == q && fr.kind() == kind && fr.level() == level) {
                    return true;
                }
            }
            return false;
        }

        private void toggle(int q, int kind, int level) {
            for (int i = stack.size() - 1; i >= 0; i--) {
                QuoteFrame fr = stack.get(i);
                if (fr.quote() == q && fr.kind() == kind && fr.level() == level) {
                    while (stack.size() > i) {
                        stack.remove(stack.size() - 1);
                    }
                    return;
                }
            }
            stack.add(new QuoteFrame(q, kind, level));
        }

        void advanceTo(int target) {
            int n = cps.length;
            int lim = Math.min(target, n);
            while (pos < lim) {
                int c = cps[pos];
                if (c == '\n' || c == '\r') {
                    if (origEnds[pos] - origStarts[pos] == 1) {
                        stack.clear();
                    }
                    pos++;
                    continue;
                }
                if (c == '\\') {
                    int bsStart = pos;
                    while (pos < n && cps[pos] == '\\') {
                        pos++;
                    }
                    int k = pos - bsStart;
                    if ((k & 1) == 1 && pos < n) {
                        int esc = cps[pos];
                        if (esc == '"' || esc == '\'') {
                            int escLvl = Integer.numberOfTrailingZeros(k + 1);
                            if (esc == '\'' && isEnglishContractionAt(cps, pos)) {
                                pos++;
                                continue;
                            }
                            if (esc == '\'' && !isOpen('\'', QUOTE_ESCAPED, escLvl)
                                    && isEnglishPluralPossessiveAt(cps, pos)) {
                                pos++;
                                continue;
                            }
                            toggle(esc, QUOTE_ESCAPED, escLvl);
                        }
                        pos++;
                    }
                    continue;
                }
                if (c == '"' || c == '\'') {
                    int dl = bsLevel[pos];
                    if (dl == 0 && origEnds[pos] - origStarts[pos] > 1) {
                        pos++;
                        continue;
                    }
                    int kind = dl > 0 ? QUOTE_DECODED : QUOTE_RAW;
                    if (c == '\'' && isEnglishContractionAt(cps, pos)) {
                        pos++;
                        continue;
                    }
                    if (c == '\'' && !isOpen('\'', kind, dl) && isEnglishPluralPossessiveAt(cps, pos)) {
                        pos++;
                        continue;
                    }
                    toggle(c, kind, dl);
                }
                pos++;
            }
        }
    }

    private static final class ShiftOrScanner {
        private final MappedView rawView;
        private final MappedView view;
        private final QuoteTracker rawQt;
        private final QuoteTracker viewQt;
        private int rawIdx;

        private int credRunStart = -1;
        private int credRunEnd = -1;
        private int credBodyEnd = -1;
        private boolean credAllStars;

        private int v1WsRunStart = -1;
        private int v1WsRunEnd = -1;
        private int v1EqRunStart = -1;
        private int v1EqRunEnd = -1;
        private int v1QuoteProbeStart = -1;
        private int v1QuoteProbeEnd = -1;
        private int v1QuoteProbeChar;
        private int v1QuoteProbeAfter = -1;
        private int v1HexRunStart = -1;
        private int v1HexRunEnd = -1;

        private int authSepRunStart = -1;
        private int authSepRunEnd = -1;
        private int authSepLastSepIdx = -1;
        private int authSepLastColonOrEqIdx = -1;
        private int authSepFirstOptAfterLastSep = -1;

        private int authDecoyRunStart = -1;
        private int authDecoyRunEnd = -1;
        private int lastDecoyOptPos = -1;

        private int authUnqRunStart = -1;
        private int authUnqRunEnd = -1;
        private boolean authUnqCovered;

        private int authQuotedRunStart = -1;
        private int authQuotedRunEnd = -1;
        private boolean authQuotedCovered;

        private final int[] authParamUnclosedWm = new int[]{-1, -1};
        private int authParamListEnd = -1;
        private int authTrailingEnd = -1;
        private int authBsRunStart = -1;
        private int authBsRunEnd = -1;
        private final int[] paramNextIdxOut = new int[2];
        private final AuthHeaderForwardTracker authHeaderTracker;

        private final int[] visBuf = new int[32];

        private final NfToken subTok = new NfToken();

        ShiftOrScanner(MappedView rawView, MappedView view) {
            this.rawView = rawView;
            this.view = view;
            this.rawQt = new QuoteTracker(rawView);
            this.viewQt = new QuoteTracker(view);
            this.authHeaderTracker = new AuthHeaderForwardTracker(view);
        }

        private void advanceQuotesTo(int viewIdx) {
            int origOffset = view.origStarts()[viewIdx];
            int[] rawStarts = rawView.origStarts();
            int rawLen = rawStarts.length;
            while (rawIdx < rawLen && rawStarts[rawIdx] < origOffset) {
                rawIdx++;
            }
            rawQt.advanceTo(rawIdx);
            viewQt.advanceTo(viewIdx);
        }

        void scanCredBody(int startOffset, int bodyStart, List<Span> outSpans) {
            int[] s = view.cps();
            int[] oe = view.origEnds();
            int n = s.length;
            if (bodyStart >= n) {
                return;
            }
            if (credRunStart <= bodyStart && bodyStart < credRunEnd) {
                if (!credAllStars && credBodyEnd > startOffset) {
                    outSpans.add(new Span(startOffset, credBodyEnd));
                }
                return;
            }

            int p = bodyStart;
            int lastBodyEnd = -1;
            int lastTrimDotEnd = -1;
            boolean allStars = true;
            boolean hasVisible = false;
            boolean trailingDot = false;

            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr && isCredentialBodyCp(subTok.emitCp)) {
                        hasVisible = true;
                        if (subTok.emitCp != '*') {
                            allStars = false;
                        }
                        if (subTok.emitCp != '.') {
                            lastTrimDotEnd = subTok.spanEnd;
                            trailingDot = false;
                        } else {
                            trailingDot = true;
                        }
                        lastBodyEnd = subTok.spanEnd;
                    }
                    p = subTok.nextI;
                    continue;
                }
                int ch = subTok.emitCp;
                if (ch == '%') {
                    if (isValidPercent(s, p)) {
                        int decByte = (hexVal(s[p + 1]) << 4) | hexVal(s[p + 2]);
                        if (decByte <= 0x20 || decByte == 0x7F
                                || (decByte < 0x80 && isCredentialDelimiter(decByte))) {
                            break;
                        }
                        hasVisible = true;
                        allStars = false;
                        lastBodyEnd = oe[p + 2];
                        lastTrimDotEnd = lastBodyEnd;
                        trailingDot = false;
                        p += 3;
                        continue;
                    }
                    hasVisible = true;
                    allStars = false;
                    lastBodyEnd = subTok.spanEnd;
                    lastTrimDotEnd = lastBodyEnd;
                    trailingDot = false;
                    p = subTok.nextI;
                    continue;
                }
                if (ch == '\\' && p + 1 < n && s[p + 1] == '/') {
                    hasVisible = true;
                    allStars = false;
                    lastBodyEnd = oe[p + 1];
                    lastTrimDotEnd = lastBodyEnd;
                    trailingDot = false;
                    p += 2;
                    continue;
                }
                if (isCredentialBodyCp(ch)) {
                    hasVisible = true;
                    if (ch != '*') {
                        allStars = false;
                    }
                    if (ch != '.') {
                        lastTrimDotEnd = subTok.spanEnd;
                        trailingDot = false;
                    } else {
                        trailingDot = true;
                    }
                    lastBodyEnd = subTok.spanEnd;
                    p = subTok.nextI;
                    continue;
                }
                break;
            }

            int endOffset = (trailingDot && lastTrimDotEnd > startOffset) ? lastTrimDotEnd : lastBodyEnd;
            credRunStart = bodyStart;
            credRunEnd = p;
            credBodyEnd = endOffset;
            credAllStars = !hasVisible || allStars;

            if (hasVisible && !allStars && endOffset > startOffset) {
                outSpans.add(new Span(startOffset, endOffset));
            }
        }

        void scanV1Value(int afterV1, int leadQuote, List<Span> outSpans) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int n = s.length;
            int p = afterV1;
            if (p >= n) {
                return;
            }

            boolean matchedQuote = false;
            if (leadQuote != 0) {
                int qScan = p;
                while (qScan < n) {
                    nextNfaToken(view, qScan, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        qScan = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_NORMAL && subTok.emitCp == leadQuote) {
                        matchedQuote = true;
                        p = subTok.nextI;
                    }
                    break;
                }
            }

            p = skipV1WsAndControls(p);
            if (p >= n) {
                return;
            }

            nextNfaToken(view, p, subTok);
            boolean sepTokenEligible = subTok.kind == TOK_NORMAL
                    || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr);
            if (!sepTokenEligible) {
                return;
            }
            if (subTok.emitCp == '=') {
                p = subTok.nextI;
            } else if (subTok.emitCp == ':' && matchedQuote) {
                p = subTok.nextI;
            } else if (subTok.emitCp == ':') {
                int afterColon = subTok.nextI;
                while (afterColon < n) {
                    nextNfaToken(view, afterColon, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        afterColon = subTok.nextI;
                        continue;
                    }
                    break;
                }
                if (afterColon < n
                        && (subTok.kind == TOK_NORMAL || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr))
                        && subTok.emitCp == '=') {
                    p = subTok.nextI;
                } else {
                    return;
                }
            } else {
                return;
            }

            // Skip repeated =, :, whitespace, and controls (catches v1==, v1:=, v1= =, v1=\x1b=) in O(N)
            if (v1EqRunStart <= p && p < v1EqRunEnd) {
                p = v1EqRunEnd;
            } else {
                int eqStart = p;
                while (p < n) {
                    p = skipV1WsAndControls(p);
                    if (p >= n) {
                        break;
                    }
                    nextNfaToken(view, p, subTok);
                    if ((subTok.kind == TOK_NORMAL || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr))
                            && (subTok.emitCp == '=' || subTok.emitCp == ':')) {
                        p = subTok.nextI;
                    } else {
                        break;
                    }
                }
                if (p - eqStart >= 4 && p > v1EqRunEnd) {
                    v1EqRunStart = eqStart;
                    v1EqRunEnd = p;
                }
            }
            if (p >= n) {
                return;
            }

            // Optional opening quote preceded by non-hex controls (R2-C2: never skip past hex-bearing TOK_OPTIONALs)
            int valOpenQuote = 0;
            if (v1QuoteProbeStart <= p && p < v1QuoteProbeEnd) {
                if (v1QuoteProbeChar != 0) {
                    valOpenQuote = v1QuoteProbeChar;
                    p = skipV1WsAndControls(v1QuoteProbeAfter);
                }
            } else {
                int qStart = p;
                int qProbe = p;
                int foundQuote = 0;
                int afterQuote = -1;
                while (qProbe < n) {
                    nextNfaToken(view, qProbe, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_OPTIONAL) {
                        if (subTok.allHexCsiLen > 0 || (!subTok.parameterlessSgr && isHexCp(subTok.emitCp))) {
                            break;
                        }
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (isV1Whitespace(subTok.emitCp)) {
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (subTok.emitCp == '\\') {
                        int bsEnd = qProbe;
                        while (bsEnd < n && s[bsEnd] == '\\') {
                            bsEnd++;
                        }
                        int k = bsEnd - qProbe;
                        if (k >= 2 && (k & 1) == 0 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                            foundQuote = s[bsEnd];
                            afterQuote = bsEnd + 1;
                        }
                        qProbe = bsEnd;
                        break;
                    }
                    if (subTok.emitCp == '"' || subTok.emitCp == '\'') {
                        foundQuote = subTok.emitCp;
                        afterQuote = subTok.nextI;
                    }
                    break;
                }
                if (qProbe > v1QuoteProbeEnd) {
                    v1QuoteProbeStart = qStart;
                    v1QuoteProbeEnd = qProbe;
                    v1QuoteProbeChar = foundQuote;
                    v1QuoteProbeAfter = afterQuote;
                }
                if (foundQuote != 0) {
                    valOpenQuote = foundQuote;
                    p = skipV1WsAndControls(afterQuote);
                }
            }
            if (p >= n) {
                return;
            }

            // O(N) monotonic hex-run watermark: prevents quadratic rescanning on `\x1b[v\x1b1\x1b=` floods.
            if (v1HexRunStart <= p && p < v1HexRunEnd) {
                return;
            }
            int hexLoopStart = p;

            int hexStartOffset = -1;
            int lastHexEndOffset = -1;
            int hexCount = 0;
            boolean sawNormalHex = false;
            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (subTok.allHexCsiLen > 0) {
                        if (hexStartOffset < 0) {
                            hexStartOffset = subTok.spanStart;
                        }
                        hexCount += subTok.allHexCsiLen;
                        lastHexEndOffset = subTok.spanEnd;
                    } else if (!subTok.parameterlessSgr && isHexCp(subTok.emitCp)) {
                        if (hexStartOffset < 0) {
                            hexStartOffset = subTok.spanStart;
                        }
                        hexCount++;
                        lastHexEndOffset = subTok.spanEnd;
                    }
                    p = subTok.nextI;
                    continue;
                }
                if (isHexCp(subTok.emitCp)) {
                    sawNormalHex = true;
                    if (hexStartOffset < 0) {
                        hexStartOffset = os[p];
                    }
                    hexCount++;
                    lastHexEndOffset = subTok.spanEnd;
                    p = subTok.nextI;
                    continue;
                }
                break;
            }

            if (p > v1HexRunEnd) {
                v1HexRunStart = hexLoopStart;
                v1HexRunEnd = p;
            }

            // Fallback for C-3 / R3-C2 (`v1= \x1b[a"0123456789abcdef"`, `v1= \x1b[a "0123456789abcdef"`):
            // if ONLY short TOK_OPTIONAL hex controls (< 16) preceded an opening quote (with optional
            // whitespace/controls in between), enter quoted mode and scan inside the quote.
            if (hexCount < 16 && valOpenQuote == 0 && !sawNormalHex && p < n) {
                int qPos = skipV1WsAndControls(p);
                if (qPos < n && (s[qPos] == '"' || s[qPos] == '\'')) {
                    valOpenQuote = s[qPos];
                    p = skipV1WsAndControls(qPos + 1);
                    if (p >= n || (v1HexRunStart <= p && p < v1HexRunEnd)) {
                        return;
                    }
                    int quotedHexStart = p;
                    hexStartOffset = -1;
                    lastHexEndOffset = -1;
                    hexCount = 0;
                    while (p < n) {
                        nextNfaToken(view, p, subTok);
                        if (subTok.kind == TOK_SKIP) {
                            p = subTok.nextI;
                            continue;
                        }
                        if (subTok.kind == TOK_OPTIONAL) {
                            if (subTok.allHexCsiLen > 0) {
                                if (hexStartOffset < 0) {
                                    hexStartOffset = subTok.spanStart;
                                }
                                hexCount += subTok.allHexCsiLen;
                                lastHexEndOffset = subTok.spanEnd;
                            } else if (!subTok.parameterlessSgr && isHexCp(subTok.emitCp)) {
                                if (hexStartOffset < 0) {
                                    hexStartOffset = subTok.spanStart;
                                }
                                hexCount++;
                                lastHexEndOffset = subTok.spanEnd;
                            }
                            p = subTok.nextI;
                            continue;
                        }
                        if (isHexCp(subTok.emitCp)) {
                            if (hexStartOffset < 0) {
                                hexStartOffset = os[p];
                            }
                            hexCount++;
                            lastHexEndOffset = subTok.spanEnd;
                            p = subTok.nextI;
                            continue;
                        }
                        break;
                    }
                    if (p > v1HexRunEnd) {
                        v1HexRunStart = quotedHexStart;
                        v1HexRunEnd = p;
                    }
                }
            }

            if (hexStartOffset < 0 || lastHexEndOffset <= hexStartOffset) {
                return;
            }
            int rightP = p;
            if (valOpenQuote != 0) {
                rightP = skipV1WsAndControls(rightP);
            }
            boolean rightOk = rightP >= n
                    || (valOpenQuote != 0 && s[rightP] == valOpenQuote)
                    || !isAsciiAlnum(s[rightP]);
            if (hexCount >= 64 || (hexCount >= 16 && rightOk)) {
                outSpans.add(new Span(hexStartOffset, lastHexEndOffset));
            }
        }

        private int skipV1WsAndControls(int p) {
            int[] s = view.cps();
            int n = s.length;
            if (v1WsRunStart <= p && p < v1WsRunEnd) {
                return v1WsRunEnd;
            }
            int start = p;
            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr
                            && (subTok.emitCp == '=' || subTok.emitCp == ':' || isHexCp(subTok.emitCp))) {
                        break;
                    }
                    p = subTok.nextI;
                    continue;
                }
                if (isV1Whitespace(subTok.emitCp)) {
                    p = subTok.nextI;
                    continue;
                }
                break;
            }
            if (p - start >= 4 && p > v1WsRunEnd) {
                v1WsRunStart = start;
                v1WsRunEnd = p;
            }
            return p;
        }

        void scanAuthValue(
                String scheme,
                int schemeWordStartIdx,
                int schemeStartIdx,
                int afterScheme,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int[] lvl = view.bsLevel();
            int n = s.length;

            int p = afterScheme;
            // C-2: Consume a matching closing quote wrapping the scheme name (`"Basic"`, `'Basic'`,
            // `"Bearer"`, `"HMAC-SHA256"`, including after even backslash prefixes `\\"Basic"`).
            boolean quotedScheme = false;
            if (p < n && (s[p] == '"' || s[p] == '\'')) {
                int closeQ = s[p];
                if (hasMatchingOpeningSchemeQuote(s, lvl, schemeWordStartIdx, closeQ, lvl[p])) {
                    quotedScheme = true;
                    p++;
                }
            }
            boolean sepHadColonOrEq;
            int firstSkippedOptPos;
            if (authSepRunStart <= p && p < authSepRunEnd) {
                if (p > authSepLastSepIdx) {
                    return;
                }
                sepHadColonOrEq = (p <= authSepLastColonOrEqIdx);
                firstSkippedOptPos = authSepFirstOptAfterLastSep;
                p = authSepRunEnd;
            } else {
                int sepStart = p;
                int lastSepIdx = -1;
                int lastColonOrEqIdx = -1;
                int firstOptAfterSep = -1;
                while (p < n) {
                    nextNfaToken(view, p, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        p = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_OPTIONAL) {
                        if (!subTok.parameterlessSgr && (subTok.emitCp == ':' || subTok.emitCp == '=')) {
                            if (firstOptAfterSep >= 0) {
                                // R2-C2: Preserve ANSI-split token starting at firstOptAfterSep instead of discarding it.
                                break;
                            }
                            lastSepIdx = p;
                            lastColonOrEqIdx = p;
                            p = subTok.nextI;
                            continue;
                        }
                        if (lastSepIdx >= 0 && firstOptAfterSep < 0
                                && !subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                            firstOptAfterSep = p;
                        }
                        p = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_NORMAL
                            && (isAuthSeparator(subTok.emitCp) || subTok.emitCp == ':' || subTok.emitCp == '=')) {
                        if (firstOptAfterSep >= 0) {
                            // R2-C2: Break on separator after ANSI-split token (e.g. `Bearer: \x1b[A...\x1b[H ok`).
                            break;
                        }
                        lastSepIdx = p;
                        if (subTok.emitCp == ':' || subTok.emitCp == '=') {
                            lastColonOrEqIdx = p;
                        }
                        p = subTok.nextI;
                        continue;
                    }
                    break;
                }
                if (firstOptAfterSep < 0 && p - sepStart >= 4 && p > authSepRunEnd) {
                    authSepRunStart = sepStart;
                    authSepRunEnd = p;
                    authSepLastSepIdx = lastSepIdx;
                    authSepLastColonOrEqIdx = lastColonOrEqIdx;
                    authSepFirstOptAfterLastSep = -1;
                }
                if (lastSepIdx < 0) {
                    return;
                }
                sepHadColonOrEq = (lastColonOrEqIdx >= 0);
                firstSkippedOptPos = firstOptAfterSep;
            }

            if (p >= n) {
                if (firstSkippedOptPos >= 0) {
                    p = firstSkippedOptPos;
                    firstSkippedOptPos = -1;
                } else {
                    return;
                }
            } else {
                // R3-C2: If TOK_OPTIONAL token chars preceded a quote/decoy (e.g. `Bearer: \x1b[A...\x1b[F"ok"`
                // or `Bearer: \x1b[A...\x1b[F"" foo`), try scanning the unquoted TOK_OPTIONAL run FIRST, and
                // only enter decoy/quote mode if that run produced no span (preserving `Bearer \x1b[K"REALTOKEN99"`).
                if (firstSkippedOptPos >= 0 && (s[p] == '"' || s[p] == '\'' || s[p] == '(')) {
                    int spansBefore = outSpans.size();
                    scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, firstSkippedOptPos,
                            false, 0, 0, sepHadColonOrEq, quotedScheme, outSpans);
                    if (outSpans.size() > spansBefore) {
                        return;
                    }
                    firstSkippedOptPos = -1;
                }
                // Skip decoy empty/whitespace quotes (`""`, `"   "`) or wrapped repeated schemes (`"Bearer"`, `(Bearer)`)
                while (p < n) {
                    int afterDecoy = skipDecoyAuthWrappers(p);
                    if (afterDecoy == p) {
                        break;
                    }
                    p = afterDecoy;
                    firstSkippedOptPos = -1;
                    if (p >= n) {
                        return;
                    }
                    if (lastDecoyOptPos >= 0 && (s[p] == '"' || s[p] == '\'' || s[p] == '(')) {
                        int optPos = lastDecoyOptPos;
                        lastDecoyOptPos = -1;
                        int spansBefore = outSpans.size();
                        scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, optPos,
                                false, 0, 0, sepHadColonOrEq, quotedScheme, outSpans);
                        if (outSpans.size() > spansBefore) {
                            return;
                        }
                        continue;
                    }
                    break;
                }
            }

            // C-2: Recognize even backslash run (k >= 2, (k & 1) == 0) immediately before '"' or '\''
            // as literal backslashes preceding a raw opening quote (e.g. `Bearer \\"SECRET99"`).
            if (p < n && s[p] == '\\') {
                int bsEnd;
                if (authBsRunStart <= p && p < authBsRunEnd) {
                    bsEnd = authBsRunEnd;
                } else {
                    bsEnd = p;
                    while (bsEnd < n && s[bsEnd] == '\\') {
                        bsEnd++;
                    }
                    if (bsEnd > authBsRunEnd) {
                        authBsRunStart = p;
                        authBsRunEnd = bsEnd;
                    }
                }
                int k = bsEnd - p;
                if (k >= 2 && (k & 1) == 0 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                    p = bsEnd;
                }
            }

            boolean quoted = false;
            int openQuote = 0;
            int openQuoteLevel = 0;
            if (p < n && (s[p] == '"' || s[p] == '\'')) {
                int dl = lvl[p];
                if (dl > 0 || oe[p] - os[p] == 1) {
                    advanceQuotesTo(p);
                    if (dl == 0) {
                        if (rawQt.isOpen(s[p], QUOTE_RAW, 0) || viewQt.isOpen(s[p], QUOTE_RAW, 0)) {
                            return;
                        }
                        quoted = true;
                        openQuote = s[p];
                        openQuoteLevel = 0;
                        p++;
                    } else {
                        if (viewQt.isOpen(s[p], QUOTE_DECODED, dl)) {
                            return;
                        }
                        quoted = true;
                        openQuote = s[p];
                        openQuoteLevel = dl;
                        p++;
                    }
                    firstSkippedOptPos = -1;
                    // Skip leading whitespace/controls inside opening quote (e.g. `Bearer " REALTOKEN99"`)
                    while (p < n) {
                        nextNfaToken(view, p, subTok);
                        if (subTok.kind == TOK_SKIP
                                || (subTok.kind == TOK_NORMAL && isV1Whitespace(subTok.emitCp))) {
                            p = subTok.nextI;
                            continue;
                        }
                        break;
                    }
                }
            } else if (firstSkippedOptPos >= 0) {
                p = firstSkippedOptPos;
            }
            if (p >= n) {
                return;
            }

            scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, p, quoted, openQuote, openQuoteLevel,
                    sepHadColonOrEq, quotedScheme, outSpans);
        }

        private void scanAuthBody(
                String scheme,
                int schemeWordStartIdx,
                int schemeStartIdx,
                int p,
                boolean quoted,
                int openQuote,
                int openQuoteLevel,
                boolean sepHadColonOrEq,
                boolean quotedScheme,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int[] lvl = view.bsLevel();
            int n = s.length;

            // O(N) monotonic watermarks prevent quadratic rescanning & allocation on repeated
            // `Bearer:` / `Bearer:\x1b[K` / `Basic:` / `Token:` / `HMAC-SHA256:` runs.
            if (!quoted) {
                if (authUnqRunStart <= p && p < authUnqRunEnd && authUnqCovered) {
                    return;
                }
                if (authQuotedRunStart <= p && p < authQuotedRunEnd && authQuotedCovered) {
                    return;
                }
            }

            int innerStart = p;
            int visLen = 0;
            boolean hasColon = false;
            boolean hasNonLower = false;
            int basicPrefixLen = 0;
            boolean basicPrefixClosed = false;
            int basicFirstNonBasicCp = 0;
            boolean basicHasUpper = false;
            boolean basicHasLower = false;
            boolean basicHasSpecial = false;
            int basicLastEndOffset = -1;

            int tokenStartOffset = -1;
            int lastTokEndOffset = -1;
            int lastNonDotEndOffset = -1;
            int trailingDots = 0;
            int rawRunEnd = p;
            boolean hadCtrlInside = false;
            boolean isBasicScheme = "basic".equals(scheme);

            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    hadCtrlInside = true;
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    hadCtrlInside = true;
                    if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                        int cp = subTok.emitCp;
                        if (tokenStartOffset < 0) {
                            tokenStartOffset = subTok.spanStart;
                        }
                        if (visLen < visBuf.length) {
                            visBuf[visLen] = cp;
                        }
                        visLen++;
                        if (cp == ':') {
                            hasColon = true;
                        }
                        if (!isAsciiLower(cp)) {
                            hasNonLower = true;
                        }
                        if (!basicPrefixClosed) {
                            if (isBasicTokenCp(cp)) {
                                basicPrefixLen++;
                                basicLastEndOffset = subTok.spanEnd;
                                if (isAsciiUpper(cp)) {
                                    basicHasUpper = true;
                                } else if (isAsciiLower(cp)) {
                                    basicHasLower = true;
                                } else {
                                    basicHasSpecial = true;
                                }
                            } else {
                                basicPrefixClosed = true;
                                basicFirstNonBasicCp = cp;
                            }
                        }
                        lastTokEndOffset = subTok.spanEnd;
                        if (cp == '.') {
                            trailingDots++;
                        } else {
                            trailingDots = 0;
                            lastNonDotEndOffset = subTok.spanEnd;
                        }
                        p = subTok.nextI;
                        rawRunEnd = p;
                        if (!quoted && isBasicScheme && basicPrefixClosed
                                && (basicFirstNonBasicCp != '.' || cp != '.')) {
                            break;
                        }
                        continue;
                    }
                    p = subTok.nextI;
                    rawRunEnd = p;
                    continue;
                }
                int c = subTok.emitCp;
                if (quoted) {
                    if (c == openQuote) {
                        int dl = lvl[p];
                        if (openQuoteLevel == 0) {
                            if (dl == 0 && oe[p] - os[p] == 1) {
                                break;
                            }
                            if (tokenStartOffset < 0) {
                                tokenStartOffset = os[p];
                            }
                            if (visLen < visBuf.length) {
                                visBuf[visLen] = c;
                            }
                            visLen++;
                            if (!isAsciiLower(c)) {
                                hasNonLower = true;
                            }
                            if (!basicPrefixClosed) {
                                basicPrefixClosed = true;
                                basicFirstNonBasicCp = c;
                            }
                            lastTokEndOffset = oe[p];
                            trailingDots = 0;
                            lastNonDotEndOffset = oe[p];
                            p++;
                            rawRunEnd = p;
                            continue;
                        }
                        if (dl == openQuoteLevel || (dl == 0 && oe[p] - os[p] == 1)) {
                            break;
                        }
                    }
                    if (c == '\\' && openQuoteLevel == 0) {
                        if (p + 1 < n) {
                            int escLen = 0;
                            if ((s[p + 1] == 'u' || s[p + 1] == 'U') && isNHex(s, p + 2, 4)) {
                                escLen = 6;
                            } else if ((s[p + 1] == 'x' || s[p + 1] == 'X') && isNHex(s, p + 2, 2)) {
                                escLen = 4;
                            } else if (s[p + 1] == openQuote || s[p + 1] == '\\' || s[p + 1] == '/') {
                                escLen = 2;
                            }
                            if (escLen > 0) {
                                if (tokenStartOffset < 0) {
                                    tokenStartOffset = os[p];
                                }
                                for (int k = 0; k < escLen; k++) {
                                    int ec = s[p + k];
                                    if (visLen < visBuf.length) {
                                        visBuf[visLen] = ec;
                                    }
                                    visLen++;
                                    if (!isAsciiLower(ec)) {
                                        hasNonLower = true;
                                    }
                                    if (!basicPrefixClosed) {
                                        basicPrefixClosed = true;
                                        basicFirstNonBasicCp = ec;
                                    }
                                }
                                lastTokEndOffset = oe[p + escLen - 1];
                                lastNonDotEndOffset = lastTokEndOffset;
                                trailingDots = 0;
                                p += escLen;
                                rawRunEnd = p;
                                continue;
                            }
                        }
                        break;
                    }
                    if (c <= 0x20 || c >= 0x7F) {
                        break;
                    }
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = c;
                    }
                    visLen++;
                    if (c == ':') {
                        hasColon = true;
                    }
                    if (!isAsciiLower(c)) {
                        hasNonLower = true;
                    }
                    if (!basicPrefixClosed) {
                        if (isBasicTokenCp(c)) {
                            basicPrefixLen++;
                            basicLastEndOffset = oe[p];
                            if (isAsciiUpper(c)) {
                                basicHasUpper = true;
                            } else if (isAsciiLower(c)) {
                                basicHasLower = true;
                            } else {
                                basicHasSpecial = true;
                            }
                        } else {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = c;
                        }
                    }
                    lastTokEndOffset = oe[p];
                    if (c == '.') {
                        trailingDots++;
                    } else {
                        trailingDots = 0;
                        lastNonDotEndOffset = oe[p];
                    }
                    p++;
                    rawRunEnd = p;
                    continue;
                }

                // Unquoted auth token scan
                if (startsWithCps(s, p, REDACTED_CPS)) {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    for (int k = 0; k < REDACTED_CPS.length; k++) {
                        int rc = REDACTED_CPS[k];
                        if (visLen < visBuf.length) {
                            visBuf[visLen] = rc;
                        }
                        visLen++;
                        if (!isAsciiLower(rc)) {
                            hasNonLower = true;
                        }
                        if (!basicPrefixClosed) {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = rc;
                        }
                    }
                    lastTokEndOffset = oe[p + REDACTED_CPS.length - 1];
                    lastNonDotEndOffset = lastTokEndOffset;
                    trailingDots = 0;
                    p += REDACTED_CPS.length;
                    rawRunEnd = p;
                    if (isBasicScheme) {
                        break;
                    }
                    continue;
                }
                if (c == '\\' && p + 1 < n && s[p + 1] == '/') {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = '\\';
                    }
                    visLen++;
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = '/';
                    }
                    visLen++;
                    hasNonLower = true;
                    if (!basicPrefixClosed) {
                        basicPrefixClosed = true;
                        basicFirstNonBasicCp = '\\';
                    }
                    lastTokEndOffset = oe[p + 1];
                    lastNonDotEndOffset = lastTokEndOffset;
                    trailingDots = 0;
                    p += 2;
                    rawRunEnd = p;
                    if (isBasicScheme) {
                        break;
                    }
                    continue;
                }
                if (isAuthTokenCp(c)) {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = c;
                    }
                    visLen++;
                    if (c == ':') {
                        hasColon = true;
                    }
                    if (!isAsciiLower(c)) {
                        hasNonLower = true;
                    }
                    if (!basicPrefixClosed) {
                        if (isBasicTokenCp(c)) {
                            basicPrefixLen++;
                            basicLastEndOffset = oe[p];
                            if (isAsciiUpper(c)) {
                                basicHasUpper = true;
                            } else if (isAsciiLower(c)) {
                                basicHasLower = true;
                            } else {
                                basicHasSpecial = true;
                            }
                        } else {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = c;
                        }
                    }
                    lastTokEndOffset = oe[p];
                    if (c == '.') {
                        trailingDots++;
                    } else {
                        trailingDots = 0;
                        lastNonDotEndOffset = oe[p];
                    }
                    p++;
                    rawRunEnd = p;
                    if (isBasicScheme && basicPrefixClosed && (basicFirstNonBasicCp != '.' || c != '.')) {
                        break;
                    }
                    continue;
                }
                break;
            }

            boolean underAuthHeader = isPrecededByAuthorizationHeader(schemeWordStartIdx);

            if (visLen == 0 || tokenStartOffset < 0 || lastTokEndOffset <= tokenStartOffset) {
                int afterEmpty = (quoted && p < n && s[p] == openQuote) ? p + 1 : p;
                if (afterEmpty < n && afterEmpty >= authTrailingEnd) {
                    scanTrailingAuthTokens(
                            afterEmpty,
                            underAuthHeader,
                            quoted,
                            false,
                            quotedScheme,
                            hadCtrlInside,
                            sepHadColonOrEq,
                            true,
                            outSpans
                    );
                }
                return;
            }

            // Catch CSI + space + token-fragment split (e.g. `Bearer ABCD1234\x1b[31m EFGH5678`
            // or `Bearer \x1b[K REALTOKEN99` where only a 1-3 char optional CSI preceded the space)
            if (!quoted && hadCtrlInside && p < n && (s[p] == ' ' || s[p] == '\t')) {
                int cont = p;
                while (cont < n && (s[cont] == ' ' || s[cont] == '\t')) {
                    cont++;
                }
                int fragStart = cont;
                int fragLen = 0;
                boolean hasDigit = false;
                boolean hasUpper = false;
                while (cont < n && isAuthTokenCp(s[cont])) {
                    if (isAsciiDigit(s[cont])) {
                        hasDigit = true;
                    } else if (isAsciiUpper(s[cont])) {
                        hasUpper = true;
                    }
                    fragLen++;
                    cont++;
                }
                if (fragLen >= 4 && (hasDigit || hasUpper)) {
                    int[] frag = Arrays.copyOfRange(s, fragStart, cont);
                    if (!isAuthProseWord(frag, frag.length) && !isRedactedPlaceholderToken(frag, frag.length)) {
                        if (visLen < 4) {
                            tokenStartOffset = os[fragStart];
                            visLen = 0;
                            hasColon = false;
                            hasNonLower = false;
                            basicPrefixLen = 0;
                            basicPrefixClosed = false;
                            basicFirstNonBasicCp = 0;
                            basicHasUpper = false;
                            basicHasLower = false;
                            basicHasSpecial = false;
                            basicLastEndOffset = -1;
                            for (int k = 0; k < frag.length; k++) {
                                int fc = frag[k];
                                if (visLen < visBuf.length) {
                                    visBuf[visLen] = fc;
                                }
                                visLen++;
                                if (fc == ':') {
                                    hasColon = true;
                                }
                                if (!isAsciiLower(fc)) {
                                    hasNonLower = true;
                                }
                                if (!basicPrefixClosed) {
                                    if (isBasicTokenCp(fc)) {
                                        basicPrefixLen++;
                                        basicLastEndOffset = oe[fragStart + k];
                                        if (isAsciiUpper(fc)) {
                                            basicHasUpper = true;
                                        } else if (isAsciiLower(fc)) {
                                            basicHasLower = true;
                                        } else {
                                            basicHasSpecial = true;
                                        }
                                    } else {
                                        basicPrefixClosed = true;
                                        basicFirstNonBasicCp = fc;
                                    }
                                }
                            }
                        }
                        lastTokEndOffset = oe[cont - 1];
                        lastNonDotEndOffset = lastTokEndOffset;
                        trailingDots = 0;
                    }
                }
            }

            int coreLen = visLen;
            int endOffset = lastTokEndOffset;
            if (!quoted && trailingDots > 0 && trailingDots < visLen && lastNonDotEndOffset > tokenStartOffset) {
                coreLen = visLen - trailingDots;
                endOffset = lastNonDotEndOffset;
            }

            // Fail closed on unclosed primary quoted auth tokens containing spaces (e.g. `Bearer "SECRET1 SECRET2`),
            // and capture full quoted credential bodies containing spaces under Authorization:/Proxy-Authorization:.
            if (quoted && p < n && s[p] != openQuote && (s[p] == ' ' || s[p] == '\t')) {
                int qScan = p;
                int foundCloseIdx = -1;
                while (qScan < n) {
                    int qc = s[qScan];
                    if (qc == '\n' || qc == '\r') {
                        break;
                    }
                    if (openQuoteLevel == 0 && qc == '\\' && qScan + 1 < n) {
                        qScan += 2;
                        continue;
                    }
                    if (qc == openQuote) {
                        int dl = lvl[qScan];
                        boolean closes = (openQuoteLevel == 0 && dl == 0 && oe[qScan] - os[qScan] == 1)
                                || (openQuoteLevel > 0 && (dl == openQuoteLevel || (dl == 0 && oe[qScan] - os[qScan] == 1)));
                        if (closes) {
                            foundCloseIdx = qScan;
                            break;
                        }
                    }
                    if (openQuoteLevel > 0 && qc == openQuote && lvl[qScan] < openQuoteLevel) {
                        break;
                    }
                    qScan++;
                }
                if (foundCloseIdx >= 0) {
                    if (underAuthHeader || hasNonLower || !isAuthProseWord(visBuf, coreLen)) {
                        if (foundCloseIdx > p && oe[foundCloseIdx - 1] > endOffset) {
                            endOffset = oe[foundCloseIdx - 1];
                        }
                        p = foundCloseIdx;
                        rawRunEnd = p;
                    }
                } else if (qScan > p) {
                    // Unclosed quoted auth token: fail closed through EOL/EOI.
                    if (oe[qScan - 1] > endOffset) {
                        endOffset = oe[qScan - 1];
                    }
                    p = qScan;
                    rawRunEnd = p;
                    hasNonLower = true;
                }
            }

            if (!quoted) {
                advanceQuotesTo(schemeStartIdx);
                int coreEndIdx = rawRunEnd - trailingDots;
                if (coreEndIdx > innerStart) {
                    if (tryHandleAuthParamList(
                            innerStart,
                            tokenStartOffset,
                            endOffset,
                            coreEndIdx,
                            underAuthHeader,
                            quotedScheme,
                            hadCtrlInside,
                            sepHadColonOrEq,
                            outSpans
                    )) {
                        return;
                    }
                }
            }

            boolean emittedFullRun = false;
            boolean emittedAnySpan = false;
            if (quoted && underAuthHeader && !isRedactedPlaceholderToken(visBuf, coreLen)) {
                outSpans.add(new Span(tokenStartOffset, endOffset));
                emittedFullRun = true;
                emittedAnySpan = true;
            } else {
                switch (scheme) {
                    case "basic" -> {
                        int effBasicLen = Math.min(basicPrefixLen, coreLen);
                        if (effBasicLen == coreLen) {
                            if (looksLikeBasicToken(visBuf, coreLen, basicHasUpper, basicHasLower, basicHasSpecial)
                                    || (underAuthHeader && !isRedactedPlaceholderToken(visBuf, coreLen)
                                    && !isAuthProseWord(visBuf, coreLen))) {
                                outSpans.add(new Span(tokenStartOffset, endOffset));
                                emittedFullRun = true;
                                emittedAnySpan = true;
                            }
                        } else if (effBasicLen > 0 && isBasicTrailingDelimiter(basicFirstNonBasicCp)
                                && (looksLikeBasicToken(visBuf, effBasicLen, basicHasUpper, basicHasLower, basicHasSpecial)
                                || (underAuthHeader && !isRedactedPlaceholderToken(visBuf, effBasicLen)
                                && !isAuthProseWord(visBuf, effBasicLen)))) {
                            int basicEndOffset = (basicLastEndOffset > tokenStartOffset) ? basicLastEndOffset : endOffset;
                            outSpans.add(new Span(tokenStartOffset, basicEndOffset));
                            emittedAnySpan = true;
                        } else if (underAuthHeader && !isRedactedPlaceholderToken(visBuf, coreLen)
                                && !isAuthProseWord(visBuf, coreLen)) {
                            outSpans.add(new Span(tokenStartOffset, endOffset));
                            emittedFullRun = true;
                            emittedAnySpan = true;
                        }
                    }
                    case "hmac" -> {
                        if (!isRedactedPlaceholderToken(visBuf, coreLen)
                                && !isAuthProseWord(visBuf, coreLen)
                                && (underAuthHeader || hasColon || coreLen >= 6)) {
                            outSpans.add(new Span(tokenStartOffset, endOffset));
                            emittedFullRun = true;
                            emittedAnySpan = true;
                        }
                    }
                    case "digest", "oauth" -> {
                        if (underAuthHeader && !isRedactedPlaceholderToken(visBuf, coreLen)) {
                            outSpans.add(new Span(tokenStartOffset, endOffset));
                            emittedFullRun = true;
                            emittedAnySpan = true;
                        }
                    }
                    default -> {
                        if (looksLikeBearerToken(visBuf, coreLen, hasNonLower)
                                || (underAuthHeader && !isRedactedPlaceholderToken(visBuf, coreLen)
                                && !isAuthProseWord(visBuf, coreLen))) {
                            outSpans.add(new Span(tokenStartOffset, endOffset));
                            emittedFullRun = true;
                            emittedAnySpan = true;
                        }
                    }
                }
            }

            if (emittedFullRun) {
                if (!quoted && p > authUnqRunEnd) {
                    authUnqRunStart = innerStart;
                    authUnqRunEnd = p;
                    authUnqCovered = true;
                } else if (quoted && p > authQuotedRunEnd) {
                    authQuotedRunStart = innerStart;
                    authQuotedRunEnd = p;
                    authQuotedCovered = true;
                }
            }

            int afterPrimary = (quoted && p < n && s[p] == openQuote) ? p + 1 : p;
            if (afterPrimary < n) {
                scanTrailingAuthTokens(
                        afterPrimary,
                        underAuthHeader,
                        quoted,
                        emittedAnySpan,
                        quotedScheme,
                        hadCtrlInside,
                        sepHadColonOrEq,
                        !emittedAnySpan,
                        outSpans
                );
            }
        }

        /**
         * Scans comma-, semicolon-, or horizontal-whitespace-separated trailing quoted/unquoted auth
         * tokens and parameter lists after a primary auth token (including empty or decoy first
         * tokens) in strictly O(N) time, failing closed on unclosed trailing quoted tokens while
         * preserving JSON sibling keys and {@code WWW-Authenticate} challenges.
         */
        private void scanTrailingAuthTokens(
                int startPos,
                boolean underAuthHeader,
                boolean primaryQuoted,
                boolean primaryEmitted,
                boolean quotedScheme,
                boolean hadCtrlInside,
                boolean sepHadColonOrEq,
                boolean requireExplicitSep,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int n = s.length;
            if (startPos >= n || startPos < authTrailingEnd) {
                return;
            }
            int cur = startPos;
            int[] probeFailEnd = new int[1];

            while (cur < n) {
                int sepStart = cur;
                int commaCount = 0;
                int semiCount = 0;
                int wsCount = 0;
                while (cur < n) {
                    int c = s[cur];
                    if (c == ' ' || c == '\t') {
                        wsCount++;
                        cur++;
                        continue;
                    }
                    if (c == ',') {
                        commaCount++;
                        cur++;
                        continue;
                    }
                    if (c == ';') {
                        semiCount++;
                        cur++;
                        continue;
                    }
                    int afterAnsi = skipAnsiControlsForward(s, cur);
                    if (afterAnsi > cur) {
                        cur = afterAnsi;
                        continue;
                    }
                    break;
                }
                if (cur > authTrailingEnd) {
                    authTrailingEnd = cur;
                }
                boolean hasExplicitSep = (commaCount > 0 || semiCount > 0);
                boolean hasWsSep = (wsCount > 0);
                if (requireExplicitSep && !hasExplicitSep) {
                    break;
                }
                if ((!hasExplicitSep && !hasWsSep) || cur >= n || s[cur] == '\n' || s[cur] == '\r') {
                    break;
                }
                int head = s[cur];
                if (head == '}' || head == ']' || head == ')') {
                    break;
                }
                if (isJsonSiblingKeyAt(view, cur)) {
                    break;
                }
                if (startsWithCps(s, cur, REDACTED_CPS)) {
                    cur += REDACTED_CPS.length;
                    if (cur > authTrailingEnd) {
                        authTrailingEnd = cur;
                    }
                    continue;
                }
                if (!underAuthHeader) {
                    int nextSchemeLen = matchAuthSchemeLenAt(s, cur);
                    if (nextSchemeLen > 0) {
                        int afterScheme = cur + nextSchemeLen;
                        if (afterScheme < n && (isAuthSeparator(s[afterScheme]) || s[afterScheme] == ':'
                                || s[afterScheme] == '=')) {
                            // Let the main NFA scanner evaluate a subsequent standalone scheme independently
                            // (preserving `WWW-Authenticate` challenges on non-Authorization lines).
                            break;
                        }
                    }
                }
                if ((hasExplicitSep || underAuthHeader) && looksLikeAuthParamStart(s, cur, probeFailEnd)) {
                    if (tryHandleAuthParamList(
                            cur,
                            os[cur],
                            oe[cur],
                            cur,
                            underAuthHeader,
                            quotedScheme,
                            hadCtrlInside,
                            sepHadColonOrEq,
                            outSpans
                    )) {
                        cur = Math.max(cur + 1, authParamListEnd);
                        if (cur > authTrailingEnd) {
                            authTrailingEnd = cur;
                        }
                        continue;
                    }
                    break;
                }

                // Quoted trailing token (`"SECRET2"`, `'SECRET2'`, `\"SECRET2\"`, or unclosed `"SECRET2`).
                boolean looksQuotedStart = (head == '"' || head == '\'')
                        || (head == '\\' && cur + 1 < n && (s[cur + 1] == '"' || s[cur + 1] == '\''));
                if (looksQuotedStart) {
                    if (head == '"' || head == '\'') {
                        // Do not consume a closing outer JSON/log quote that wraps the auth value.
                        advanceQuotesTo(cur);
                        int dl = view.bsLevel()[cur];
                        if (dl == 0 && oe[cur] - os[cur] == 1
                                && (rawQt.isOpen(head, QUOTE_RAW, 0) || viewQt.isOpen(head, QUOTE_RAW, 0))) {
                            break;
                        }
                        if (dl > 0 && viewQt.isOpen(head, QUOTE_DECODED, dl)) {
                            break;
                        }
                    }
                    int qEnd = matchQuotedParamAt(
                            view, rawQt, viewQt, cur, cur, false, authParamUnclosedWm, paramNextIdxOut);
                    if (qEnd >= 0 && paramNextIdxOut[0] > cur) {
                        int nextPos = paramNextIdxOut[0];
                        boolean isClosed = paramNextIdxOut[1] == 1;
                        boolean redactQuoted = underAuthHeader
                                || (primaryQuoted && primaryEmitted)
                                || !isClosed
                                || quotedInnerLooksLikeSecret(cur, nextPos, isClosed);
                        if (redactQuoted) {
                            outSpans.add(new Span(os[cur], qEnd));
                            cur = nextPos;
                            if (cur > authTrailingEnd) {
                                authTrailingEnd = cur;
                            }
                            continue;
                        }
                        if (hasExplicitSep) {
                            // Decoy intermediate quoted token after `,`/`;` (e.g. `"ok"`, `"a"`, `""`):
                            // advance monotonically in O(N) and keep scanning subsequent list items.
                            cur = nextPos;
                            if (cur > authTrailingEnd) {
                                authTrailingEnd = cur;
                            }
                            continue;
                        }
                    }
                    break;
                }

                // Unquoted trailing token (`SECRET2`, `x`, `y`).
                if (isAuthTokenCp(head)) {
                    int bv = cur;
                    int bareVisLen = 0;
                    boolean bareHasNonLower = false;
                    int bareEndOffset = -1;
                    int bareLastNonDotOffset = -1;
                    int bareTrailingDots = 0;
                    while (bv < n) {
                        nextNfaToken(view, bv, subTok);
                        if (subTok.kind == TOK_SKIP) {
                            bv = subTok.nextI;
                            continue;
                        }
                        if (subTok.kind == TOK_OPTIONAL) {
                            if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                                int tc = subTok.emitCp;
                                if (bareVisLen < visBuf.length) {
                                    visBuf[bareVisLen] = tc;
                                }
                                bareVisLen++;
                                if (!isAsciiLower(tc)) {
                                    bareHasNonLower = true;
                                }
                                bareEndOffset = subTok.spanEnd;
                                if (tc == '.') {
                                    bareTrailingDots++;
                                } else {
                                    bareTrailingDots = 0;
                                    bareLastNonDotOffset = subTok.spanEnd;
                                }
                            }
                            bv = subTok.nextI;
                            continue;
                        }
                        int bc = subTok.emitCp;
                        if (isAuthTokenCp(bc)) {
                            if (bareVisLen < visBuf.length) {
                                visBuf[bareVisLen] = bc;
                            }
                            bareVisLen++;
                            if (!isAsciiLower(bc)) {
                                bareHasNonLower = true;
                            }
                            bareEndOffset = oe[bv];
                            if (bc == '.') {
                                bareTrailingDots++;
                            } else {
                                bareTrailingDots = 0;
                                bareLastNonDotOffset = oe[bv];
                            }
                            bv++;
                            continue;
                        }
                        break;
                    }
                    int bareCoreLen = bareVisLen;
                    int finalBareEnd = bareEndOffset;
                    if (bareTrailingDots > 0 && bareTrailingDots < bareVisLen && bareLastNonDotOffset > os[cur]) {
                        bareCoreLen = bareVisLen - bareTrailingDots;
                        finalBareEnd = bareLastNonDotOffset;
                    }
                    if (bareCoreLen > 0 && finalBareEnd > os[cur]) {
                        boolean notPlaceholderOrProse = !isRedactedPlaceholderToken(visBuf, bareCoreLen)
                                && !isAuthProseWord(visBuf, bareCoreLen);
                        boolean shouldRedact;
                        if (hasExplicitSep) {
                            boolean allowLowSignalBare = underAuthHeader || primaryEmitted || primaryQuoted;
                            shouldRedact = notPlaceholderOrProse
                                    && (underAuthHeader
                                            || (looksLikeBearerToken(visBuf, bareCoreLen, bareHasNonLower)
                                                    && (allowLowSignalBare || bareHasNonLower || bareCoreLen >= 16)));
                        } else {
                            // Whitespace-only separator: require high-signal token shape so log prose
                            // (`Auth header TOKEN was rejected`) stays untouched.
                            shouldRedact = notPlaceholderOrProse
                                    && (underAuthHeader || primaryQuoted)
                                    && bareHasNonLower
                                    && (bareCoreLen >= 4 || (underAuthHeader && primaryQuoted));
                        }
                        if (shouldRedact) {
                            outSpans.add(new Span(os[cur], finalBareEnd));
                            cur = bv;
                            if (cur > authTrailingEnd) {
                                authTrailingEnd = cur;
                            }
                            if (bv > authUnqRunEnd) {
                                authUnqRunStart = sepStart;
                                authUnqRunEnd = bv;
                                authUnqCovered = true;
                            }
                            continue;
                        }
                        if (hasExplicitSep && bv > cur) {
                            // Decoy intermediate unquoted token after `,`/`;` (e.g. `ok`, `a`):
                            // advance monotonically in O(N) and keep scanning subsequent list items.
                            cur = bv;
                            if (cur > authTrailingEnd) {
                                authTrailingEnd = cur;
                            }
                            continue;
                        }
                    }
                }
                break;
            }
        }

        private boolean quotedInnerLooksLikeSecret(int startIdx, int endIdx, boolean isClosed) {
            if (!isClosed) {
                return true;
            }
            int[] s = view.cps();
            int qInner = startIdx;
            int leadBs = 0;
            while (qInner < endIdx && s[qInner] == '\\') {
                leadBs++;
                qInner++;
            }
            if (qInner < endIdx && (s[qInner] == '"' || s[qInner] == '\'')) {
                qInner++;
            }
            int qLim = endIdx;
            if (qLim > qInner && (s[qLim - 1] == '"' || s[qLim - 1] == '\'')) {
                qLim--;
            }
            if (leadBs > 0) {
                int stripBs = leadBs;
                while (stripBs > 0 && qLim > qInner && s[qLim - 1] == '\\') {
                    qLim--;
                    stripBs--;
                }
            }
            int innerLen = 0;
            boolean innerNonLower = false;
            for (int k = qInner; k < qLim; k++) {
                int c = s[k];
                if (c == ' ' || c == '\t') {
                    return false;
                }
                if (innerLen < visBuf.length) {
                    visBuf[innerLen] = c;
                }
                innerLen++;
                if (!isAsciiLower(c)) {
                    innerNonLower = true;
                }
            }
            return innerLen > 0 && looksLikeBearerToken(visBuf, innerLen, innerNonLower);
        }

        /**
         * Parses a single or comma-separated list of RFC 9110 / smuggled auth parameters
         * ({@code key [BWS] =+ [BWS] (quoted-string | token)}), preserving legitimate single-{@code =}
         * {@code WWW-Authenticate} challenges while redacting multi-{@code =}, unknown-key,
         * quoted-scheme, and {@code Authorization:} parameter lists in strictly O(N) time.
         */
        private boolean tryHandleAuthParamList(
                int innerStart,
                int tokenStartOffset,
                int endOffset,
                int coreEndIdx,
                boolean underAuthHeader,
                boolean quotedScheme,
                boolean hadCtrlInside,
                boolean sepHadColonOrEq,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int n = s.length;

            if (innerStart < authParamListEnd) {
                return false;
            }

            int cur = innerStart;
            int paramCount = 0;
            boolean anyNonChallenge = false;
            int firstRedactStart = -1;
            int maxRedactEnd = -1;
            boolean strictChallengeAllowed = !underAuthHeader && !quotedScheme && !hadCtrlInside && !sepHadColonOrEq;
            int[] probeFailEnd = new int[1];

            while (cur < n) {
                int beforeLeadingAnsi = cur;
                cur = skipAnsiControlsForward(s, cur);
                if (cur > beforeLeadingAnsi) {
                    strictChallengeAllowed = false;
                }
                if (cur >= n) {
                    break;
                }

                // C-3: Full RFC 9110 tchar parameter keys (no 32-char cap), skipping inline ANSI/C0,
                // tracked monotonically by authParamListEnd for strict O(N) runtime.
                int keyEnd = cur;
                int keyChars = 0;
                boolean keyHadAnsi = false;
                while (keyEnd < n) {
                    int kc = s[keyEnd];
                    if (isRfc9110Tchar(kc)) {
                        keyChars++;
                        keyEnd++;
                        continue;
                    }
                    int afterAnsi = skipAnsiControlsForward(s, keyEnd);
                    if (afterAnsi > keyEnd) {
                        keyHadAnsi = true;
                        keyEnd = afterAnsi;
                        continue;
                    }
                    break;
                }
                if (keyChars == 0) {
                    if (keyEnd > authParamListEnd) {
                        authParamListEnd = keyEnd;
                    }
                    break;
                }
                boolean aroundEqHadAnsi = false;
                int eqStart = keyEnd;
                while (eqStart < n) {
                    if (s[eqStart] == ' ' || s[eqStart] == '\t') {
                        eqStart++;
                        continue;
                    }
                    int afterAnsi = skipAnsiControlsForward(s, eqStart);
                    if (afterAnsi > eqStart) {
                        aroundEqHadAnsi = true;
                        eqStart = afterAnsi;
                        continue;
                    }
                    break;
                }
                if (eqStart >= n || s[eqStart] != '=') {
                    if (eqStart > authParamListEnd) {
                        authParamListEnd = eqStart;
                    }
                    break;
                }
                // Collapse repeating '=' separated by optional BWS or ANSI/C0 (`= =`, `==`, `=\x1b[K=`).
                int eqCount = 0;
                int eqEnd = eqStart;
                int scanEq = eqStart;
                while (scanEq < n) {
                    if (s[scanEq] == '=') {
                        eqCount++;
                        scanEq++;
                        eqEnd = scanEq;
                        continue;
                    }
                    if (s[scanEq] == ' ' || s[scanEq] == '\t' || skipAnsiControlsForward(s, scanEq) > scanEq) {
                        int wsEnd = scanEq;
                        boolean sawAnsiBetweenEq = false;
                        while (wsEnd < n) {
                            if (s[wsEnd] == ' ' || s[wsEnd] == '\t') {
                                wsEnd++;
                                continue;
                            }
                            int afterAnsi = skipAnsiControlsForward(s, wsEnd);
                            if (afterAnsi > wsEnd) {
                                sawAnsiBetweenEq = true;
                                wsEnd = afterAnsi;
                                continue;
                            }
                            break;
                        }
                        if (wsEnd < n && s[wsEnd] == '=') {
                            if (sawAnsiBetweenEq) {
                                aroundEqHadAnsi = true;
                            }
                            scanEq = wsEnd;
                            continue;
                        }
                        break;
                    }
                    break;
                }
                int valIdx = eqEnd;
                while (valIdx < n) {
                    if (s[valIdx] == ' ' || s[valIdx] == '\t') {
                        valIdx++;
                        continue;
                    }
                    int afterAnsi = skipAnsiControlsForward(s, valIdx);
                    if (afterAnsi > valIdx) {
                        aroundEqHadAnsi = true;
                        valIdx = afterAnsi;
                        continue;
                    }
                    break;
                }

                boolean isValidChallenge = false;
                int paramSpanEnd = -1;
                int nextIdx = -1;

                if (strictChallengeAllowed && eqCount == 1 && !keyHadAnsi && !aroundEqHadAnsi) {
                    int chalCoreEnd = (cur == innerStart) ? coreEndIdx : eqEnd;
                    int chalEnd = matchQuotedParamAt(
                            view, rawQt, viewQt, cur, chalCoreEnd, true, null, paramNextIdxOut);
                    if (chalEnd >= 0) {
                        isValidChallenge = true;
                        paramSpanEnd = chalEnd;
                        nextIdx = paramNextIdxOut[0];
                    }
                }

                if (!isValidChallenge) {
                    int qEnd = matchQuotedParamAt(
                            view, rawQt, viewQt, cur, valIdx, false, authParamUnclosedWm, paramNextIdxOut);
                    if (qEnd >= 0) {
                        paramSpanEnd = qEnd;
                        nextIdx = paramNextIdxOut[0];
                    } else if (valIdx < n && !startsWithCps(s, valIdx, REDACTED_CPS)) {
                        int v = valIdx;
                        int valVisLen = 0;
                        int valEndOffset = -1;
                        int valLastNonDotOffset = -1;
                        int valTrailingDots = 0;
                        while (v < n) {
                            nextNfaToken(view, v, subTok);
                            if (subTok.kind == TOK_SKIP) {
                                v = subTok.nextI;
                                continue;
                            }
                            if (subTok.kind == TOK_OPTIONAL) {
                                if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                                    valVisLen++;
                                    valEndOffset = subTok.spanEnd;
                                    if (subTok.emitCp == '.') {
                                        valTrailingDots++;
                                    } else {
                                        valTrailingDots = 0;
                                        valLastNonDotOffset = subTok.spanEnd;
                                    }
                                }
                                v = subTok.nextI;
                                continue;
                            }
                            int vc = subTok.emitCp;
                            if (isAuthTokenCp(vc)) {
                                valVisLen++;
                                valEndOffset = oe[v];
                                if (vc == '.') {
                                    valTrailingDots++;
                                } else {
                                    valTrailingDots = 0;
                                    valLastNonDotOffset = oe[v];
                                }
                                v++;
                                continue;
                            }
                            break;
                        }
                        if (valVisLen > 0 && valEndOffset > os[cur]) {
                            paramSpanEnd = (valTrailingDots > 0 && valTrailingDots < valVisLen
                                    && valLastNonDotOffset > os[cur])
                                    ? valLastNonDotOffset
                                    : valEndOffset;
                            nextIdx = v;
                            if (v > authUnqRunEnd) {
                                authUnqRunStart = cur;
                                authUnqRunEnd = v;
                                authUnqCovered = true;
                            }
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }

                paramCount++;
                if (!isValidChallenge) {
                    anyNonChallenge = true;
                    int pStartOff = (underAuthHeader || quotedScheme || paramCount == 1)
                            ? tokenStartOffset
                            : os[beforeLeadingAnsi];
                    if (firstRedactStart < 0 || pStartOff < firstRedactStart) {
                        firstRedactStart = pStartOff;
                    }
                    if (paramSpanEnd > maxRedactEnd) {
                        maxRedactEnd = paramSpanEnd;
                    }
                }

                if (nextIdx <= cur) {
                    break;
                }
                if (nextIdx > authParamListEnd) {
                    authParamListEnd = nextIdx;
                }

                // Continue across `,`, empty comma slots (`, ,`, `,,,`), `;`, BWS, and intervening ANSI/C0,
                // and under Authorization:/Proxy-Authorization: also redact trailing bare tokens after `,`/`;`.
                while (true) {
                    int probe = nextIdx;
                    int commaCount = 0;
                    int semiCount = 0;
                    boolean sepHadAnsi = false;
                    while (probe < n) {
                        int pc = s[probe];
                        if (pc == ' ' || pc == '\t') {
                            probe++;
                            continue;
                        }
                        if (pc == ',') {
                            commaCount++;
                            probe++;
                            continue;
                        }
                        if (pc == ';') {
                            semiCount++;
                            probe++;
                            continue;
                        }
                        int afterAnsi = skipAnsiControlsForward(s, probe);
                        if (afterAnsi > probe) {
                            sepHadAnsi = true;
                            probe = afterAnsi;
                            continue;
                        }
                        break;
                    }
                    if (probe > authParamListEnd) {
                        authParamListEnd = probe;
                    }
                    if (probe >= n || s[probe] == '\n' || s[probe] == '\r') {
                        cur = n;
                        break;
                    }
                    boolean hasExplicitSep = (commaCount > 0 || semiCount > 0);
                    boolean hasBwsSep = (probe > nextIdx);
                    if ((hasExplicitSep || hasBwsSep) && looksLikeAuthParamStart(s, probe, probeFailEnd)) {
                        // Only single-comma separation without ANSI preserves RFC 9110 WWW-Authenticate challenge eligibility.
                        if (semiCount > 0 || commaCount != 1 || sepHadAnsi) {
                            strictChallengeAllowed = false;
                        }
                        cur = probe;
                        break;
                    }
                    if (hasExplicitSep
                            && !startsWithCps(s, probe, REDACTED_CPS)
                            && !isJsonSiblingKeyAt(view, probe)) {
                        int probeHead = s[probe];
                        if (probeHead == '}' || probeHead == ']' || probeHead == ')') {
                            cur = n;
                            break;
                        }
                        if (!underAuthHeader) {
                            int nextSchemeLen = matchAuthSchemeLenAt(s, probe);
                            if (nextSchemeLen > 0) {
                                int afterScheme = probe + nextSchemeLen;
                                if (afterScheme < n && (isAuthSeparator(s[afterScheme]) || s[afterScheme] == ':'
                                        || s[afterScheme] == '=')) {
                                    // Preserve independent WWW-Authenticate multi-challenge scanning.
                                    cur = n;
                                    break;
                                }
                            }
                        }
                        boolean probeLooksQuoted = (probeHead == '"' || probeHead == '\'')
                                || (probeHead == '\\' && probe + 1 < n
                                && (s[probe + 1] == '"' || s[probe + 1] == '\''));
                        if (probeLooksQuoted) {
                            boolean closingOuter = false;
                            if (!underAuthHeader && (probeHead == '"' || probeHead == '\'')) {
                                advanceQuotesTo(probe);
                                int dl = view.bsLevel()[probe];
                                if ((dl == 0 && oe[probe] - os[probe] == 1
                                        && (rawQt.isOpen(probeHead, QUOTE_RAW, 0) || viewQt.isOpen(probeHead, QUOTE_RAW, 0)))
                                        || (dl > 0 && viewQt.isOpen(probeHead, QUOTE_DECODED, dl))) {
                                    closingOuter = true;
                                }
                            }
                            if (closingOuter) {
                                cur = n;
                                break;
                            }
                            // R2-H2 & C-4-R2: Quoted bare token after `,` or `;`
                            // (e.g. `Authorization: Basic realm="ok", "SECRET99"` or `Basic realm="Paymos", "SECRET2"`).
                            int quotedBareEnd = matchQuotedParamAt(
                                    view, rawQt, viewQt, probe, probe, false, authParamUnclosedWm, paramNextIdxOut);
                            if (quotedBareEnd >= 0 && paramNextIdxOut[0] > nextIdx) {
                                int nextPos = paramNextIdxOut[0];
                                boolean isClosed = paramNextIdxOut[1] == 1;
                                if (underAuthHeader) {
                                    anyNonChallenge = true;
                                    if (firstRedactStart < 0 || tokenStartOffset < firstRedactStart) {
                                        firstRedactStart = tokenStartOffset;
                                    }
                                    if (quotedBareEnd > maxRedactEnd) {
                                        maxRedactEnd = quotedBareEnd;
                                    }
                                } else if (!isClosed || quotedInnerLooksLikeSecret(probe, nextPos, isClosed)) {
                                    outSpans.add(new Span(os[probe], quotedBareEnd));
                                }
                                nextIdx = nextPos;
                                if (nextIdx > authParamListEnd) {
                                    authParamListEnd = nextIdx;
                                }
                                continue;
                            }
                        }
                        // C-3 & C-4-R2: Unquoted bare token after `,`/`;`
                        // (e.g. `Authorization: Basic realm="ok", SECRETTOKEN99` or `Basic realm="Paymos", SECRET2`).
                        int bv = probe;
                        int bareVisLen = 0;
                        boolean bareHasNonLower = false;
                        int bareEndOffset = -1;
                        int bareLastNonDotOffset = -1;
                        int bareTrailingDots = 0;
                        while (bv < n) {
                            nextNfaToken(view, bv, subTok);
                            if (subTok.kind == TOK_SKIP) {
                                bv = subTok.nextI;
                                continue;
                            }
                            if (subTok.kind == TOK_OPTIONAL) {
                                if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                                    int tc = subTok.emitCp;
                                    if (bareVisLen < visBuf.length) {
                                        visBuf[bareVisLen] = tc;
                                    }
                                    bareVisLen++;
                                    if (!isAsciiLower(tc)) {
                                        bareHasNonLower = true;
                                    }
                                    bareEndOffset = subTok.spanEnd;
                                    if (tc == '.') {
                                        bareTrailingDots++;
                                    } else {
                                        bareTrailingDots = 0;
                                        bareLastNonDotOffset = subTok.spanEnd;
                                    }
                                }
                                bv = subTok.nextI;
                                continue;
                            }
                            int bc = subTok.emitCp;
                            if (isAuthTokenCp(bc)) {
                                if (bareVisLen < visBuf.length) {
                                    visBuf[bareVisLen] = bc;
                                }
                                bareVisLen++;
                                if (!isAsciiLower(bc)) {
                                    bareHasNonLower = true;
                                }
                                bareEndOffset = oe[bv];
                                if (bc == '.') {
                                    bareTrailingDots++;
                                } else {
                                    bareTrailingDots = 0;
                                    bareLastNonDotOffset = oe[bv];
                                }
                                bv++;
                                continue;
                            }
                            break;
                        }
                        int bareCoreLen = bareVisLen;
                        int finalBareEnd = bareEndOffset;
                        if (bareTrailingDots > 0 && bareTrailingDots < bareVisLen && bareLastNonDotOffset > os[probe]) {
                            bareCoreLen = bareVisLen - bareTrailingDots;
                            finalBareEnd = bareLastNonDotOffset;
                        }
                        if (bareCoreLen > 0 && finalBareEnd > os[probe]) {
                            if (underAuthHeader) {
                                anyNonChallenge = true;
                                if (firstRedactStart < 0 || tokenStartOffset < firstRedactStart) {
                                    firstRedactStart = tokenStartOffset;
                                }
                                if (finalBareEnd > maxRedactEnd) {
                                    maxRedactEnd = finalBareEnd;
                                }
                            } else if (looksLikeBearerToken(visBuf, bareCoreLen, bareHasNonLower)
                                    && (bareHasNonLower || bareCoreLen >= 16)) {
                                outSpans.add(new Span(os[probe], finalBareEnd));
                            }
                            nextIdx = bv;
                            if (bv > authParamListEnd) {
                                authParamListEnd = bv;
                            }
                            continue;
                        }
                    }
                    if (probeFailEnd[0] > authParamListEnd) {
                        authParamListEnd = probeFailEnd[0];
                    }
                    cur = n;
                    break;
                }
            }

            if (paramCount == 0) {
                return false;
            }
            if (anyNonChallenge && firstRedactStart >= 0 && maxRedactEnd > firstRedactStart) {
                int finalStart = (underAuthHeader || quotedScheme) ? tokenStartOffset : firstRedactStart;
                int finalEnd = (underAuthHeader || quotedScheme)
                        ? Math.max(endOffset, maxRedactEnd)
                        : maxRedactEnd;
                outSpans.add(new Span(finalStart, finalEnd));
            }
            return true;
        }

        private int skipDecoyAuthWrappers(int p) {
            int[] s = view.cps();
            int[] lvl = view.bsLevel();
            int n = s.length;
            lastDecoyOptPos = -1;
            if (authDecoyRunStart <= p && p < authDecoyRunEnd) {
                return authDecoyRunEnd;
            }
            int start = p;
            while (p < n) {
                boolean skipped = false;
                // Empty or whitespace-only quote pair (`""`, `''`, `"   "`, `'   '`) followed by separator
                if (s[p] == '"' || s[p] == '\'') {
                    int qChar = s[p];
                    int closePos = p + 1;
                    while (closePos < n && isV1Whitespace(s[closePos])) {
                        closePos++;
                    }
                    if (closePos < n && s[closePos] == qChar) {
                        int dl0 = lvl[p];
                        int dl1 = lvl[closePos];
                        if (dl0 == dl1) {
                            advanceQuotesTo(p);
                            int qKind = dl0 > 0 ? QUOTE_DECODED : QUOTE_RAW;
                            if (!viewQt.isOpen(qChar, qKind, dl0) && (dl0 > 0 || !rawQt.isOpen(qChar, QUOTE_RAW, 0))) {
                                int after = advanceAuthSeparators(closePos + 1);
                                if (after > closePos + 1 && after < n) {
                                    p = after;
                                    skipped = true;
                                }
                            }
                        }
                    }
                }
                if (skipped) {
                    if (lastDecoyOptPos >= 0) {
                        break;
                    }
                    continue;
                }
                // Wrapped repeated scheme (`"Bearer"`, `'Bearer'`, `(Bearer)`) followed by separator
                if (s[p] == '"' || s[p] == '\'' || s[p] == '(') {
                    int closeChar = s[p] == '(' ? ')' : s[p];
                    int wordStart = p + 1;
                    while (wordStart < n && isV1Whitespace(s[wordStart])) {
                        wordStart++;
                    }
                    int wordEnd = wordStart;
                    while (wordEnd < n && (isAsciiAlpha(s[wordEnd]) || s[wordEnd] == '-' || isAsciiDigit(s[wordEnd]))) {
                        wordEnd++;
                    }
                    int closePos = wordEnd;
                    while (closePos < n && isV1Whitespace(s[closePos])) {
                        closePos++;
                    }
                    if (wordEnd > wordStart && closePos < n && s[closePos] == closeChar
                            && (s[p] == '(' || lvl[p] == lvl[closePos])) {
                        String inner = cpsToAsciiLower(s, wordStart, wordEnd);
                        if ("bearer".equals(inner) || "basic".equals(inner)
                                || "token".equals(inner) || "hmac-sha256".equals(inner)
                                || "digest".equals(inner) || "oauth".equals(inner)) {
                            int after = advanceAuthSeparators(closePos + 1);
                            if (after > closePos + 1 && after < n) {
                                p = after;
                                skipped = true;
                            }
                        }
                    }
                }
                if (!skipped || lastDecoyOptPos >= 0) {
                    break;
                }
            }
            if (lastDecoyOptPos < 0 && p > start && p > authDecoyRunEnd) {
                authDecoyRunStart = start;
                authDecoyRunEnd = p;
            }
            return p;
        }

        private int advanceAuthSeparators(int start) {
            int n = view.cps().length;
            int pos = start;
            boolean sawRealSep = false;
            int firstOptAfterSep = -1;
            lastDecoyOptPos = -1;
            while (pos < n) {
                nextNfaToken(view, pos, subTok);
                if (subTok.kind == TOK_SKIP) {
                    pos = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr && (subTok.emitCp == ':' || subTok.emitCp == '=')) {
                        if (firstOptAfterSep >= 0) {
                            // R3-C2: Preserve ANSI-split token starting at firstOptAfterSep.
                            break;
                        }
                        sawRealSep = true;
                        pos = subTok.nextI;
                        continue;
                    }
                    if (sawRealSep && firstOptAfterSep < 0
                            && !subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                        firstOptAfterSep = pos;
                    }
                    pos = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_NORMAL
                        && (isAuthSeparator(subTok.emitCp) || subTok.emitCp == ':' || subTok.emitCp == '=')) {
                    if (firstOptAfterSep >= 0) {
                        // R3-C2: Break on separator after ANSI-split token (e.g. `Bearer "" \x1b[A...\x1b[H ok`).
                        break;
                    }
                    sawRealSep = true;
                    pos = subTok.nextI;
                    continue;
                }
                break;
            }
            if (!sawRealSep) {
                return start;
            }
            if (pos < n && (view.cps()[pos] == '"' || view.cps()[pos] == '\'' || view.cps()[pos] == '(')) {
                lastDecoyOptPos = firstOptAfterSep;
                return pos;
            }
            return firstOptAfterSep >= 0 ? firstOptAfterSep : pos;
        }

        private boolean isPrecededByAuthorizationHeader(int schemeWordStartIdx) {
            if (schemeWordStartIdx <= 0) {
                return false;
            }
            return authHeaderTracker.isActiveAt(schemeWordStartIdx);
        }
    }

    private static void scanViewShiftOr(MappedView rawView, MappedView view, List<Span> outSpans) {
        int n = view.cps().length;
        if (n == 0) {
            return;
        }

        ShiftOrScanner sc = new ShiftOrScanner(rawView, view);
        int[] masks = new int[NUM_SHIFT_OR_PATTERNS];
        int activePats = 0;
        int[][] starts = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[][] startViewIdxs = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[][] leadQuotes = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[] keepStarts = new int[12];
        int[] keepViewIdxs = new int[12];
        int[] keepQuotes = new int[12];
        NfToken tok = new NfToken();

        boolean sawSkipGap = false;
        int prevNormalCp = 0;
        boolean prevNormalWasAlnum = false;
        boolean prevNormalWasWord = false;
        boolean prevJustCompletedAuth = false;

        for (int i = 0; i < n; ) {
            nextNfaToken(view, i, tok);
            if (tok.kind == TOK_SKIP) {
                sawSkipGap = true;
                i = tok.nextI;
                continue;
            }

            int lc = tok.emitCp;
            if (lc >= 'A' && lc <= 'Z') {
                lc += 32;
            }

            boolean completedAuthHere = false;

            if (tok.kind == TOK_NORMAL) {
                if (lc >= 128) {
                    int clear = activePats;
                    while (clear != 0) {
                        int p = Integer.numberOfTrailingZeros(clear);
                        clear &= clear - 1;
                        masks[p] = 0;
                    }
                    activePats = 0;
                } else {
                    int todo = activePats | START_PAT_MASK[lc];
                    if (todo != 0) {
                        boolean allowCredOrV1 = sawSkipGap || !prevNormalWasAlnum;
                        boolean allowAuth = sawSkipGap || !prevNormalWasWord || prevJustCompletedAuth;
                        int nextActive = 0;
                        while (todo != 0) {
                            int p = Integer.numberOfTrailingZeros(todo);
                            int pBit = 1 << p;
                            todo &= todo - 1;
                            ShiftOrPattern pat = SHIFT_OR_PATTERNS[p];
                            int cm = pat.charMask[lc];
                            if (cm == 0) {
                                masks[p] = 0;
                                continue;
                            }
                            int oldMask = masks[p];
                            int shifted = (oldMask << 1) & cm;
                            for (int k = pat.length - 1; k >= 1; k--) {
                                if ((shifted & (1 << k)) != 0) {
                                    starts[p][k] = starts[p][k - 1];
                                    startViewIdxs[p][k] = startViewIdxs[p][k - 1];
                                    if (pat.kind == PAT_V1) {
                                        leadQuotes[p][k] = leadQuotes[p][k - 1];
                                    }
                                }
                            }
                            if ((cm & 1) != 0) {
                                boolean allow0 = (pat.kind == PAT_AUTH) ? allowAuth : allowCredOrV1;
                                if (allow0) {
                                    shifted |= 1;
                                    starts[p][0] = tok.spanStart;
                                    startViewIdxs[p][0] = i;
                                    if (pat.kind == PAT_V1) {
                                        leadQuotes[p][0] = (!sawSkipGap && (prevNormalCp == '"' || prevNormalCp == '\''))
                                                ? prevNormalCp
                                                : 0;
                                    }
                                }
                            }
                            masks[p] = shifted;
                            if (shifted != 0) {
                                nextActive |= pBit;
                            }

                            if ((shifted & pat.acceptBit) != 0) {
                                int lastBit = pat.length - 1;
                                if (pat.kind == PAT_CRED) {
                                    sc.scanCredBody(starts[p][lastBit], tok.nextI, outSpans);
                                } else if (pat.kind == PAT_AUTH) {
                                    completedAuthHere = true;
                                    sc.scanAuthValue(pat.scheme, startViewIdxs[p][lastBit], i, tok.nextI, outSpans);
                                } else {
                                    sc.scanV1Value(tok.nextI, leadQuotes[p][lastBit], outSpans);
                                }
                            }
                        }
                        activePats = nextActive;
                    }
                }

                sawSkipGap = false;
                prevNormalCp = tok.emitCp;
                prevNormalWasAlnum = isAsciiAlnum(tok.emitCp);
                prevNormalWasWord = isAsciiAlnum(tok.emitCp) || tok.emitCp == '_';
                prevJustCompletedAuth = completedAuthHere;
                i = tok.nextI;
                continue;
            }

            // TOK_OPTIONAL: union of skip branch (keep oldMask unchanged) and keep branch (advance by lc).
            if (lc < 128) {
                int todo = (activePats & ANY_PAT_MASK[lc]) | START_PAT_MASK[lc];
                while (todo != 0) {
                    int p = Integer.numberOfTrailingZeros(todo);
                    int pBit = 1 << p;
                    todo &= todo - 1;
                    ShiftOrPattern pat = SHIFT_OR_PATTERNS[p];
                    int cm = pat.charMask[lc];
                    int oldMask = masks[p];
                    int keepMask = (oldMask << 1) & cm;
                    for (int k = pat.length - 1; k >= 1; k--) {
                        if ((keepMask & (1 << k)) != 0) {
                            keepStarts[k] = starts[p][k - 1];
                            keepViewIdxs[k] = startViewIdxs[p][k - 1];
                            if (pat.kind == PAT_V1) {
                                keepQuotes[k] = leadQuotes[p][k - 1];
                            }
                        }
                    }
                    if ((cm & 1) != 0) {
                        keepMask |= 1;
                        keepStarts[0] = tok.spanStart;
                        keepViewIdxs[0] = i;
                        if (pat.kind == PAT_V1) {
                            if (tok.prevQuoteHint != 0) {
                                keepQuotes[0] = tok.prevQuoteHint;
                            } else if (!sawSkipGap && (prevNormalCp == '"' || prevNormalCp == '\'')) {
                                keepQuotes[0] = prevNormalCp;
                            } else {
                                keepQuotes[0] = 0;
                            }
                        }
                    }
                    int newMask = oldMask | keepMask;
                    for (int k = 0; k < pat.length; k++) {
                        int bit = 1 << k;
                        boolean inOld = (oldMask & bit) != 0;
                        boolean inKeep = (keepMask & bit) != 0;
                        if (inKeep && !inOld) {
                            starts[p][k] = keepStarts[k];
                            startViewIdxs[p][k] = keepViewIdxs[k];
                            if (pat.kind == PAT_V1) {
                                leadQuotes[p][k] = keepQuotes[k];
                            }
                        } else if (inKeep) {
                            if (keepStarts[k] < starts[p][k]) {
                                starts[p][k] = keepStarts[k];
                                startViewIdxs[p][k] = keepViewIdxs[k];
                            }
                            if (pat.kind == PAT_V1 && leadQuotes[p][k] == 0 && keepQuotes[k] != 0) {
                                leadQuotes[p][k] = keepQuotes[k];
                            }
                        }
                    }
                    masks[p] = newMask;
                    if (newMask != 0) {
                        activePats |= pBit;
                    }

                    if ((keepMask & pat.acceptBit) != 0) {
                        int lastBit = pat.length - 1;
                        if (pat.kind == PAT_CRED) {
                            sc.scanCredBody(keepStarts[lastBit], tok.nextI, outSpans);
                        } else if (pat.kind == PAT_AUTH) {
                            completedAuthHere = true;
                            sc.scanAuthValue(pat.scheme, keepViewIdxs[lastBit], i, tok.nextI, outSpans);
                        } else {
                            sc.scanV1Value(tok.nextI, keepQuotes[lastBit], outSpans);
                        }
                    }
                }
            }

            sawSkipGap = true;
            prevNormalWasAlnum = false;
            prevNormalWasWord = false;
            prevJustCompletedAuth = completedAuthHere;
            i = tok.nextI;
        }
    }

    // Multi-word Optional-CSI Shift-Or NFA for explicit caller secrets up to MAX_EXPLICIT_CSI_PATTERN_LEN
    // (covers all secrets up to MAX_SECRET_LENGTH=512 and their percent-encoded expansions) when ANSI is present.
    private static void scanExplicitOptionalCsi(MappedView view, int[][] patterns, List<Span> outSpans) {
        int n = view.cps().length;
        if (n == 0 || patterns == null || patterns.length == 0) {
            return;
        }
        boolean hasAnsi = false;
        for (int cp : view.cps()) {
            if (cp == 0x1B || cp == 0x9B) {
                hasAnsi = true;
                break;
            }
        }
        if (!hasAnsi) {
            return;
        }
        NfToken tok = new NfToken();
        for (int[] pat : patterns) {
            int m = pat.length;
            if (m < MIN_EXPLICIT_SECRET_LENGTH || m > MAX_EXPLICIT_CSI_PATTERN_LEN) {
                continue;
            }
            int words = (m + 63) >>> 6;
            int acceptWord = (m - 1) >>> 6;
            long acceptMask = 1L << ((m - 1) & 63);
            Map<Integer, long[]> charMasks = new HashMap<>(Math.min(m * 2, 128));
            for (int k = 0; k < m; k++) {
                long[] maskArr = charMasks.computeIfAbsent(pat[k], ignored -> new long[words]);
                maskArr[k >>> 6] |= (1L << (k & 63));
            }

            long[] state = new long[words];
            long[] shifted = new long[words];
            int[] starts = new int[m];
            int[] keepStarts = new int[m];

            for (int i = 0; i < n; ) {
                nextNfaToken(view, i, tok);
                if (tok.kind == TOK_SKIP) {
                    i = tok.nextI;
                    continue;
                }
                long[] cm = charMasks.get(tok.emitCp);
                if (tok.kind == TOK_NORMAL) {
                    if (cm == null) {
                        Arrays.fill(state, 0L);
                    } else {
                        for (int w = words - 1; w >= 0; w--) {
                            long carry = (w == 0) ? 1L : (state[w - 1] >>> 63);
                            long nextWord = ((state[w] << 1) | carry) & cm[w];
                            shifted[w] = nextWord;
                            long rem = nextWord;
                            while (rem != 0L) {
                                int bit = 63 - Long.numberOfLeadingZeros(rem);
                                rem ^= (1L << bit);
                                int k = (w << 6) | bit;
                                starts[k] = (k == 0) ? tok.spanStart : starts[k - 1];
                            }
                        }
                        System.arraycopy(shifted, 0, state, 0, words);
                        if ((state[acceptWord] & acceptMask) != 0L) {
                            outSpans.add(new Span(starts[m - 1], tok.spanEnd));
                        }
                    }
                } else if (cm != null) {
                    for (int w = words - 1; w >= 0; w--) {
                        long carry = (w == 0) ? 1L : (state[w - 1] >>> 63);
                        long keepWord = ((state[w] << 1) | carry) & cm[w];
                        shifted[w] = keepWord;
                        long rem = keepWord;
                        while (rem != 0L) {
                            int bit = 63 - Long.numberOfLeadingZeros(rem);
                            rem ^= (1L << bit);
                            int k = (w << 6) | bit;
                            keepStarts[k] = (k == 0) ? tok.spanStart : starts[k - 1];
                        }
                    }
                    for (int w = 0; w < words; w++) {
                        long keepWord = shifted[w];
                        long oldWord = state[w];
                        long rem = keepWord;
                        while (rem != 0L) {
                            int bit = Long.numberOfTrailingZeros(rem);
                            long bitMask = 1L << bit;
                            rem ^= bitMask;
                            int k = (w << 6) | bit;
                            if ((oldWord & bitMask) == 0L || keepStarts[k] < starts[k]) {
                                starts[k] = keepStarts[k];
                            }
                        }
                        state[w] = oldWord | keepWord;
                    }
                    if ((shifted[acceptWord] & acceptMask) != 0L) {
                        outSpans.add(new Span(keepStarts[m - 1], tok.spanEnd));
                    }
                }
                i = tok.nextI;
            }
        }
    }

    // -------------------------------------------------------------------------
    // O(N) Aho-Corasick explicit secret matcher
    // -------------------------------------------------------------------------

    private static final class AcNode {
        Map<Integer, Integer> next;
        int fail;
        List<Integer> outLens;
    }

    private static final class AhoCorasick {
        private final List<AcNode> nodes = new ArrayList<>();

        private AhoCorasick() {
            nodes.add(new AcNode());
        }

        static AhoCorasick build(int[][] patterns) {
            if (patterns == null || patterns.length == 0) {
                return null;
            }
            AhoCorasick ac = new AhoCorasick();
            for (int[] pat : patterns) {
                if (pat.length == 0) {
                    continue;
                }
                int cur = 0;
                for (int cp : pat) {
                    AcNode node = ac.nodes.get(cur);
                    if (node.next == null) {
                        node.next = new HashMap<>(4);
                    }
                    Integer nxt = node.next.get(cp);
                    if (nxt == null) {
                        nxt = ac.nodes.size();
                        ac.nodes.add(new AcNode());
                        node.next.put(cp, nxt);
                    }
                    cur = nxt;
                }
                AcNode endNode = ac.nodes.get(cur);
                if (endNode.outLens == null) {
                    endNode.outLens = new ArrayList<>(1);
                }
                endNode.outLens.add(pat.length);
            }

            ArrayDeque<Integer> q = new ArrayDeque<>();
            AcNode root = ac.nodes.get(0);
            if (root.next != null) {
                for (int child : root.next.values()) {
                    ac.nodes.get(child).fail = 0;
                    q.add(child);
                }
            }
            while (!q.isEmpty()) {
                int u = q.poll();
                AcNode uNode = ac.nodes.get(u);
                if (uNode.next == null) {
                    continue;
                }
                for (Map.Entry<Integer, Integer> e : uNode.next.entrySet()) {
                    int cp = e.getKey();
                    int v = e.getValue();
                    int f = uNode.fail;
                    while (f != 0 && (ac.nodes.get(f).next == null || !ac.nodes.get(f).next.containsKey(cp))) {
                        f = ac.nodes.get(f).fail;
                    }
                    Map<Integer, Integer> fNext = ac.nodes.get(f).next;
                    int target = (fNext != null && fNext.containsKey(cp) && fNext.get(cp) != v) ? fNext.get(cp) : 0;
                    ac.nodes.get(v).fail = target;
                    List<Integer> failOuts = ac.nodes.get(target).outLens;
                    if (failOuts != null && !failOuts.isEmpty()) {
                        AcNode vNode = ac.nodes.get(v);
                        if (vNode.outLens == null) {
                            vNode.outLens = new ArrayList<>(failOuts.size());
                        }
                        vNode.outLens.addAll(failOuts);
                    }
                    q.add(v);
                }
            }
            return ac;
        }

        void collectSpans(MappedView view, List<Span> outSpans) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int state = 0;
            for (int i = 0; i < s.length; i++) {
                int cp = s[i];
                while (state != 0 && (nodes.get(state).next == null || !nodes.get(state).next.containsKey(cp))) {
                    state = nodes.get(state).fail;
                }
                Map<Integer, Integer> nextMap = nodes.get(state).next;
                if (nextMap != null) {
                    Integer nxt = nextMap.get(cp);
                    if (nxt != null) {
                        state = nxt;
                    }
                }
                List<Integer> outs = nodes.get(state).outLens;
                if (outs != null) {
                    for (int pLen : outs) {
                        int startIdx = i - pLen + 1;
                        if (startIdx >= 0) {
                            outSpans.add(new Span(os[startIdx], oe[i]));
                        }
                    }
                }
            }
        }
    }

    private static int[][] expandExplicitSecrets(Collection<String> secrets) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (String raw : secrets) {
            if (raw == null || raw.isEmpty()) {
                continue;
            }
            List<String> baseVariants = new ArrayList<>(4);
            baseVariants.add(raw);
            String trimmed = raw.trim();
            if (!trimmed.equals(raw)) {
                baseVariants.add(trimmed);
            }
            String lf = raw.replace("\r\n", "\n").replace("\r", "\n");
            if (!lf.equals(raw)) {
                baseVariants.add(lf);
            }
            if (containsControlChar(raw) || containsUnpairedSurrogate(raw)) {
                String scrubbed = scrubControlChars(raw);
                if (!scrubbed.equals(raw)) {
                    baseVariants.add(scrubbed);
                }
            }
            for (String base : baseVariants) {
                addExpandedSecret(base, seen);
            }
        }
        if (seen.isEmpty()) {
            return null;
        }
        List<String> sorted = new ArrayList<>(seen);
        sorted.sort(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()));
        int[][] out = new int[sorted.size()][];
        for (int i = 0; i < sorted.size(); i++) {
            out[i] = sorted.get(i).codePoints().toArray();
        }
        return out;
    }

    private static void addExpandedSecret(String base, Set<String> seen) {
        if (base == null || base.codePointCount(0, base.length()) < MIN_EXPLICIT_SECRET_LENGTH) {
            return;
        }
        if (REDACTED_UPPER.contains(base.toUpperCase(Locale.ROOT))) {
            return;
        }
        addCandidate(base, seen);
        if (base.indexOf('/') >= 0) {
            addCandidate(base.replace("/", "\\/"), seen);
        }
        if (!containsUnpairedSurrogate(base)) {
            byte[] utf8 = base.getBytes(StandardCharsets.UTF_8);
            String pctUpper = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, true);
            String pctLower = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, false);
            addCandidate(pctUpper, seen);
            addCandidate(pctLower, seen);
            addCandidate(PaymosCheckoutUrl.rfc3986EncodeBytes(pctUpper.getBytes(StandardCharsets.UTF_8), true), seen);
        }
    }

    private static void addCandidate(String cand, Set<String> seen) {
        if (cand == null || cand.codePointCount(0, cand.length()) < MIN_EXPLICIT_SECRET_LENGTH) {
            return;
        }
        if (REDACTED_UPPER.contains(cand.toUpperCase(Locale.ROOT))) {
            return;
        }
        seen.add(cand);
    }

    private static List<Span> collectAllSpansAcrossViews(
            List<MappedView> views,
            AhoCorasick ac,
            int[][] expandedExplicit
    ) {
        if (views.isEmpty()) {
            return List.of();
        }
        MappedView rawView = views.get(0);
        List<Span> spans = new ArrayList<>();
        for (MappedView v : views) {
            if (ac != null) {
                ac.collectSpans(v, spans);
                PassResult stripped = buildExplicitStrippedView(v);
                if (stripped.changed()) {
                    ac.collectSpans(stripped.view(), spans);
                }
                scanExplicitOptionalCsi(v, expandedExplicit, spans);
            }
            scanViewShiftOr(rawView, v, spans);

            // R2-C1: Whenever ANSI/C1 CSI introducers appear, also scan the O(N) introducer-stripped
            // SGR-clean view so non-SGR CSI param/intermediate bytes cannot swallow prefixes or secrets.
            PassResult introClean = buildIntroducerStrippedSgrCleanView(v);
            if (introClean.changed()) {
                MappedView cleanView = introClean.view();
                if (ac != null) {
                    ac.collectSpans(cleanView, spans);
                    scanExplicitOptionalCsi(cleanView, expandedExplicit, spans);
                }
                scanViewShiftOr(rawView, cleanView, spans);
            }
        }
        return spans;
    }

    private static String applySpans(String input, List<Span> spans) {
        spans.sort(Comparator.comparingInt(Span::start).thenComparingInt(Span::end));
        List<Span> merged = new ArrayList<>(spans.size());
        for (Span s : spans) {
            int start = s.start();
            int end = s.end();
            if (start < 0 || end <= start || end > input.length()) {
                continue;
            }
            // Absorb preceding bare ESC / C1 CSI / incomplete introducer to prevent \x1b[R CSI fusion
            start = absorbPrecedingBareEsc(input, start);
            if (merged.isEmpty()) {
                merged.add(new Span(start, end));
            } else {
                Span last = merged.get(merged.size() - 1);
                if (start <= last.end()) {
                    merged.set(merged.size() - 1, new Span(last.start(), Math.max(last.end(), end)));
                } else {
                    merged.add(new Span(start, end));
                }
            }
        }
        if (merged.isEmpty()) {
            return input;
        }
        StringBuilder out = new StringBuilder(input.length());
        int cursor = 0;
        for (Span s : merged) {
            out.append(input, cursor, s.start());
            out.append(REDACTED);
            cursor = s.end();
        }
        out.append(input, cursor, input.length());
        return out.toString();
    }

    private static int absorbPrecedingBareEsc(String input, int start) {
        int s = start;
        while (s > 0) {
            char prev = input.charAt(s - 1);
            if (prev == 0x1B || prev == 0x9B) {
                s--;
                continue;
            }
            if ((prev == '[' || prev == '(' || prev == ' ') && s >= 2 && input.charAt(s - 2) == 0x1B) {
                s -= 2;
                continue;
            }
            break;
        }
        return s;
    }

    // -------------------------------------------------------------------------
    // RFC 9110 challenge & English contraction helpers
    // -------------------------------------------------------------------------

    /**
     * Unified RFC 9110 quoted parameter matcher (R2-H1): returns the closing quote's exact
     * {@code origEnds} offset when matched, or {@code -1} when not matched.
     *
     * <p>When {@code requireChallengeParamName} is {@code true} (non-Authorization challenge
     * preservation), enforces strict RFC 9110 challenge parameter names, {@code <= 128} value
     * length, and strict boundary rules. When {@code false} (redacting quoted params under an
     * {@code Authorization:} / {@code Proxy-Authorization:} header), matches any safe ASCII
     * key name (including short/dotted keys like {@code id=}, {@code k=}) with identical escape
     * and decoded-quote level tracking so interior {@code \"} can never truncate redaction.
     */
    private static boolean looksLikeAuthParamStart(int[] s, int idx, int[] outFailEnd) {
        int n = s.length;
        int p = skipAnsiControlsForward(s, idx);
        int keyChars = 0;
        while (p < n) {
            if (isRfc9110Tchar(s[p])) {
                keyChars++;
                p++;
                continue;
            }
            int afterAnsi = skipAnsiControlsForward(s, p);
            if (afterAnsi > p) {
                p = afterAnsi;
                continue;
            }
            break;
        }
        if (keyChars == 0) {
            if (outFailEnd != null) {
                outFailEnd[0] = p;
            }
            return false;
        }
        while (p < n) {
            if (s[p] == ' ' || s[p] == '\t') {
                p++;
                continue;
            }
            int afterAnsi = skipAnsiControlsForward(s, p);
            if (afterAnsi > p) {
                p = afterAnsi;
                continue;
            }
            break;
        }
        if (p < n && s[p] == '=') {
            return true;
        }
        if (outFailEnd != null) {
            outFailEnd[0] = p;
        }
        return false;
    }

    private static int skipAnsiControlsForward(int[] s, int idx) {
        int n = s.length;
        int p = idx;
        while (p < n) {
            int c = s[p];
            if (c == 0x1B) {
                int k = p + 1;
                while (k < n && isVt500IgnoredC0OrDel(s[k])) {
                    k++;
                }
                if (k >= n) {
                    p++;
                    continue;
                }
                int nxt = s[k];
                if (nxt == '[') {
                    int j = k + 1;
                    while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                        j++;
                    }
                    if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                        p = j + 1;
                        continue;
                    }
                    p = k + 1;
                    continue;
                }
                if (nxt >= 0x20 && nxt <= 0x2F) {
                    int j = k;
                    int inter = 0;
                    while (j < n) {
                        if (isVt500IgnoredC0OrDel(s[j])) {
                            j++;
                            continue;
                        }
                        if (s[j] >= 0x20 && s[j] <= 0x2F && inter < MAX_NF_INTERMEDIATES) {
                            inter++;
                            j++;
                            continue;
                        }
                        break;
                    }
                    if (j < n && s[j] >= 0x30 && s[j] <= 0x7E) {
                        p = j + 1;
                        continue;
                    }
                    p++;
                    continue;
                }
                if (is2ByteEcma48Esc(nxt)) {
                    p = k + 1;
                    continue;
                }
                p++;
                continue;
            }
            if (c == 0x9B) {
                int j = p + 1;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    p = j + 1;
                    continue;
                }
                p++;
                continue;
            }
            if ((c <= 0x1F && c != '\n' && c != '\r' && c != '\t') || (c >= 0x7F && c <= 0x9F)) {
                p++;
                continue;
            }
            break;
        }
        return p;
    }

    private static boolean isRfc9110Tchar(int c) {
        return isAsciiAlnum(c)
                || c == '!' || c == '#' || c == '$' || c == '%' || c == '&'
                || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.'
                || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
    }

    private static boolean hasMatchingOpeningSchemeQuote(
            int[] s,
            int[] lvl,
            int schemeWordStartIdx,
            int closeQuote,
            int closeLvl
    ) {
        int qPos = schemeWordStartIdx - 1;
        while (qPos >= 0 && isVt500IgnoredC0OrDel(s[qPos])) {
            qPos--;
        }
        if (qPos < 0 || s[qPos] != closeQuote || lvl[qPos] != closeLvl) {
            return false;
        }
        if (closeLvl > 0) {
            return true;
        }
        int bs = 0;
        int b = qPos - 1;
        while (b >= 0 && s[b] == '\\') {
            bs++;
            b--;
        }
        return (bs & 1) == 0;
    }

    private static int matchQuotedParamAt(
            MappedView view,
            QuoteTracker rawQt,
            QuoteTracker viewQt,
            int tokStart,
            int coreEnd,
            boolean requireChallengeParamName,
            int[] unclosedWm,
            int[] outNextIdx
    ) {
        int[] s = view.cps();
        int[] oe = view.origEnds();
        int[] lvl = view.bsLevel();
        int n = s.length;

        int keyEnd;
        int quoteIdx;
        if (requireChallengeParamName) {
            int keyLimit = Math.min(n, tokStart + MAX_CHALLENGE_PARAM_LEN);
            keyEnd = tokStart;
            while (keyEnd < keyLimit) {
                int kc = s[keyEnd];
                if (!isAsciiAlnum(kc) && kc != '_' && kc != '-' && kc != '.') {
                    break;
                }
                keyEnd++;
            }
            if (keyEnd <= tokStart) {
                return -1;
            }
            // RFC 9110 §11.2: auth-param = token BWS "=" BWS ( token / quoted-string ), BWS = *( SP / HTAB )
            int eqIdx = keyEnd;
            int bwsBeforeLimit = Math.min(n, keyEnd + 64);
            while (eqIdx < bwsBeforeLimit && (s[eqIdx] == ' ' || s[eqIdx] == '\t')) {
                eqIdx++;
            }
            if (eqIdx >= n || s[eqIdx] != '=') {
                return -1;
            }
            if (eqIdx + 1 < n && s[eqIdx + 1] == '=') {
                return -1;
            }
            String paramName = cpsToAsciiLower(s, tokStart, keyEnd);
            if (!CHALLENGE_PARAM_NAMES.contains(paramName)) {
                return -1;
            }
            if (coreEnd > eqIdx + 1) {
                // Never exempt unquoted challenge values (e.g. `Authorization: Basic realm=SECRETTOKEN99`).
                return -1;
            }
            quoteIdx = eqIdx + 1;
            int bwsAfterLimit = Math.min(n, quoteIdx + 64);
            while (quoteIdx < bwsAfterLimit && (s[quoteIdx] == ' ' || s[quoteIdx] == '\t')) {
                quoteIdx++;
            }
            if (quoteIdx >= n || s[quoteIdx] == '=') {
                return -1;
            }
        } else {
            // Non-challenge mode: caller already located value start `coreEnd` (valIdx) past key/ANSI/BWS/=+.
            if (coreEnd < tokStart || coreEnd >= n) {
                return -1;
            }
            quoteIdx = skipAnsiControlsForward(s, coreEnd);
            if (quoteIdx >= n) {
                return -1;
            }
        }

        int q;
        int escLvl = 0;
        int decLvl = 0;
        int valStart;
        int ch = s[quoteIdx];
        if (ch == '\\') {
            int bsEnd = quoteIdx;
            while (bsEnd < n && s[bsEnd] == '\\') {
                bsEnd++;
            }
            int k = bsEnd - quoteIdx;
            if (bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                if ((k & 1) == 1) {
                    q = s[bsEnd];
                    escLvl = Integer.numberOfTrailingZeros(k + 1);
                    valStart = bsEnd + 1;
                } else if (!requireChallengeParamName && k >= 2) {
                    // C-2: Even backslash run before raw opening quote (e.g. `realm=\\"SECRET99"`).
                    q = s[bsEnd];
                    decLvl = lvl[bsEnd];
                    valStart = bsEnd + 1;
                } else {
                    return -1;
                }
            } else {
                return -1;
            }
        } else if (ch == '"' || ch == '\'') {
            q = ch;
            if (lvl[quoteIdx] > 0) {
                decLvl = lvl[quoteIdx];
                valStart = quoteIdx + 1;
            } else {
                if (requireChallengeParamName
                        && (rawQt.isOpen(q, QUOTE_RAW, 0) || viewQt.isOpen(q, QUOTE_RAW, 0))) {
                    return -1;
                }
                valStart = quoteIdx + 1;
            }
        } else {
            return -1;
        }

        if (requireChallengeParamName && escLvl > 0 && viewQt.isOpen(q, QUOTE_ESCAPED, escLvl)) {
            return -1;
        }
        if (requireChallengeParamName && decLvl > 0 && viewQt.isOpen(q, QUOTE_DECODED, decLvl)) {
            return -1;
        }
        if (valStart >= n || (requireChallengeParamName && isChallengeValueBadStart(s[valStart]))) {
            return -1;
        }
        if (!requireChallengeParamName && startsWithCps(s, valStart, REDACTED_CPS)) {
            return -1;
        }
        // R3-H1: O(1) monotonic watermark for repeated unclosed quoted params on the same line under Authorization:.
        if (!requireChallengeParamName && unclosedWm != null
                && unclosedWm[0] <= valStart && valStart < unclosedWm[1]) {
            if (outNextIdx != null) {
                outNextIdx[0] = unclosedWm[1];
                if (outNextIdx.length > 1) {
                    outNextIdx[1] = 0;
                }
            }
            return oe[unclosedWm[1] - 1];
        }

        int scanLimit = requireChallengeParamName ? Math.min(n, valStart + MAX_CHALLENGE_VALUE_LEN) : n;
        int foundClose = -1;
        int afterClose = -1;
        int p = valStart;
        for (; p < scanLimit; ) {
            int c = s[p];
            if (requireChallengeParamName) {
                if (c <= 0x1F || c >= 0x7F || c == '{' || c == '}' || c == '[' || c == ']') {
                    return -1;
                }
            } else if (c == '\n' || c == '\r') {
                break;
            }
            if (escLvl > 0) {
                if (c == q) {
                    if (requireChallengeParamName) {
                        return -1;
                    }
                    break;
                }
                if (c == '\\') {
                    int bsEnd = p;
                    while (bsEnd < n && s[bsEnd] == '\\') {
                        bsEnd++;
                    }
                    int k = bsEnd - p;
                    if (bsEnd < n && s[bsEnd] == q) {
                        if ((k & 1) == 0) {
                            if (requireChallengeParamName) {
                                return -1;
                            }
                            p = bsEnd + 1;
                            continue;
                        }
                        int cLvl = Integer.numberOfTrailingZeros(k + 1);
                        if (cLvl == escLvl) {
                            foundClose = p;
                            afterClose = bsEnd + 1;
                            break;
                        }
                        if (cLvl < escLvl) {
                            if (requireChallengeParamName) {
                                return -1;
                            }
                            break;
                        }
                        p = bsEnd + 1;
                        continue;
                    }
                    p = bsEnd + ((k & 1) == 1 && bsEnd < n ? 1 : 0);
                    continue;
                }
            } else if (decLvl > 0) {
                if (c == q) {
                    if (lvl[p] == decLvl) {
                        foundClose = p;
                        afterClose = p + 1;
                        break;
                    }
                    if (lvl[p] < decLvl) {
                        if (requireChallengeParamName) {
                            return -1;
                        }
                        break;
                    }
                }
            } else {
                if (c == '\\') {
                    if (p + 1 < n) {
                        p += 2;
                        continue;
                    }
                    if (requireChallengeParamName) {
                        return -1;
                    }
                    p++;
                    break;
                }
                if (c == q && lvl[p] == 0) {
                    foundClose = p;
                    afterClose = p + 1;
                    break;
                }
            }
            p++;
        }

        boolean validQuotedMatch = requireChallengeParamName
                ? (foundClose > valStart && afterClose > 0)
                : (foundClose >= valStart && afterClose > 0);
        if (validQuotedMatch) {
            if (requireChallengeParamName
                    && afterClose < n
                    && !isChallengeBoundaryAt(s, afterClose, n)
                    && !((escLvl > 0 || decLvl > 0) && s[afterClose] == '\\')) {
                return -1;
            }
            if (outNextIdx != null) {
                outNextIdx[0] = afterClose;
                if (outNextIdx.length > 1) {
                    outNextIdx[1] = 1;
                }
            }
            return oe[afterClose - 1];
        }
        if (!requireChallengeParamName && p > valStart) {
            // R3-H1: Fail closed on unclosed (or >1024-char) quoted credentials under Authorization:/Proxy-Authorization:.
            if (unclosedWm != null && p > unclosedWm[1]) {
                unclosedWm[0] = valStart;
                unclosedWm[1] = p;
            }
            if (outNextIdx != null) {
                outNextIdx[0] = p;
                if (outNextIdx.length > 1) {
                    outNextIdx[1] = 0;
                }
            }
            return oe[p - 1];
        }
        return -1;
    }

    private static boolean isChallengeBoundaryAt(int[] s, int pos, int n) {
        if (pos >= n) {
            return true;
        }
        int cp = s[pos];
        if (isChallengeAfterCloseOk(cp)) {
            return true;
        }
        if (cp == '.') {
            return pos + 1 >= n || isChallengeAfterCloseOk(s[pos + 1]);
        }
        return false;
    }

    private static boolean isJsonSiblingKeyAt(MappedView view, int startPos) {
        int[] s = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int[] lvl = view.bsLevel();
        int n = s.length;
        if (startPos >= n) {
            return false;
        }
        int ch = s[startPos];
        if (ch != '"' && ch != '\'') {
            return false;
        }
        int q = ch;
        int qLvl = lvl[startPos];
        int qOrigLen = oe[startPos] - os[startPos];
        int cur = startPos + 1;
        int closeEnd = -1;
        while (cur < n) {
            int c = s[cur];
            if (c == '\n' || c == '\r') {
                return false;
            }
            if (qLvl == 0 && qOrigLen == 1 && c == '\\' && cur + 1 < n) {
                cur += 2;
                continue;
            }
            if (c == q) {
                int curLvl = lvl[cur];
                int curOrigLen = oe[cur] - os[cur];
                boolean matched = (qLvl == 0 && qOrigLen == 1 && curLvl == 0 && curOrigLen == 1)
                        || (qLvl > 0 && curLvl == qLvl)
                        || (qLvl == 0 && qOrigLen > 1 && curLvl == 0 && curOrigLen == qOrigLen);
                if (matched) {
                    closeEnd = cur + 1;
                    break;
                }
            }
            cur++;
        }
        if (closeEnd <= startPos) {
            return false;
        }
        int p = closeEnd;
        while (p < n && (s[p] == ' ' || s[p] == '\t')) {
            p++;
        }
        return p < n && s[p] == ':';
    }

    private static boolean startsWithAsciiCiCps(int[] cps, int offset, String targetLower) {
        int tLen = targetLower.length();
        if (offset < 0 || offset + tLen > cps.length) {
            return false;
        }
        for (int k = 0; k < tLen; k++) {
            int c = cps[offset + k];
            if (c >= 'A' && c <= 'Z') {
                c += 32;
            }
            if (c != targetLower.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static int matchAuthSchemeLenAt(int[] s, int pos) {
        if (pos >= s.length) {
            return 0;
        }
        int c0 = s[pos];
        if (c0 >= 'A' && c0 <= 'Z') {
            c0 += 32;
        }
        return switch (c0) {
            case 'b' -> startsWithAsciiCiCps(s, pos, "bearer") ? 6
                    : (startsWithAsciiCiCps(s, pos, "basic") ? 5 : 0);
            case 'h' -> startsWithAsciiCiCps(s, pos, "hmac-sha256") ? 11 : 0;
            case 't' -> startsWithAsciiCiCps(s, pos, "token") ? 5 : 0;
            case 'd' -> startsWithAsciiCiCps(s, pos, "digest") ? 6 : 0;
            case 'o' -> startsWithAsciiCiCps(s, pos, "oauth") ? 5 : 0;
            default -> 0;
        };
    }

    private static boolean isAuthHeaderNameSlice(int[] s, int start, int len) {
        return switch (len) {
            case 13 -> startsWithAsciiCiCps(s, start, "authorization");
            case 18 -> startsWithAsciiCiCps(s, start, "http_authorization");
            case 19 -> startsWithAsciiCiCps(s, start, "proxy-authorization")
                    || startsWithAsciiCiCps(s, start, "proxy_authorization");
            case 24 -> startsWithAsciiCiCps(s, start, "http_proxy_authorization");
            default -> false;
        };
    }

    /**
     * Strictly O(N) RFC 9110 forward tracker identifying whether a scheme token at {@code targetIdx}
     * is preceded by an {@code Authorization:} / {@code Proxy-Authorization:} /
     * {@code HTTP_AUTHORIZATION} / {@code HTTP_PROXY_AUTHORIZATION} header across log prefixes,
     * JSON string wrappers, {@code CustomScheme a}b} / {@code a]b} tokens, multi-scheme commas,
     * HTTP obs-fold continuations, and ANSI controls, while preserving Zero-FP on mid-sentence
     * prose, {@code WWW-Authenticate}, and sibling JSON fields.
     */
    private static final class AuthHeaderForwardTracker {
        private final int[] s;
        private final int[] os;
        private final int[] oe;
        private final int[] lvl;
        private final int len;
        private final Watermark oscWm = new Watermark();
        private final Watermark stWm = new Watermark();
        private int pos = 0;
        private int wordStart = -1;
        private boolean wordEligible = false;
        private boolean pendingAuthName = false;
        private boolean active = false;
        private int braceDepth = 0;
        private int bracketDepth = 0;
        private int activeBraceDepth = 0;
        private int activeBracketDepth = 0;
        private int outerQuoteChar = 0;
        private int activeOuterQuoteChar = 0;
        private boolean expectValueQuote = false;
        private int valueQuoteChar = 0;
        private int valueQuoteLvl = 0;
        private int valueQuoteOrigLen = 0;
        private int innerQuoteChar = 0;
        private boolean startedWithKnownScheme = false;
        private int bareTokens = 0;
        private boolean inBareToken = false;
        private boolean curTokenHasEq = false;

        AuthHeaderForwardTracker(MappedView view) {
            this.s = view.cps();
            this.os = view.origStarts();
            this.oe = view.origEnds();
            this.lvl = view.bsLevel();
            this.len = this.s.length;
        }

        private void resetUnquotedTracking() {
            this.startedWithKnownScheme = false;
            this.bareTokens = 0;
            this.inBareToken = false;
            this.curTokenHasEq = false;
        }

        boolean isActiveAt(int targetIdx) {
            int n = this.len;
            int limit = Math.min(targetIdx, n);
            while (pos < limit) {
                int nextAnsi = skipAuthHeaderAnsiControl(s, pos, oscWm, stWm);
                if (nextAnsi > pos) {
                    pos = Math.min(nextAnsi, limit);
                    continue;
                }
                int c = s[pos];
                if (active) {
                    if (expectValueQuote) {
                        if (c == ' ' || c == '\t') {
                            pos++;
                            continue;
                        }
                        if (c == '\r' || c == '\n') {
                            int afterNl = pos + 1;
                            if (c == '\r' && afterNl < n && s[afterNl] == '\n') {
                                afterNl++;
                            }
                            if (afterNl < n && (s[afterNl] == ' ' || s[afterNl] == '\t')) {
                                pos = afterNl + 1;
                                continue;
                            }
                            active = false;
                            expectValueQuote = false;
                            resetUnquotedTracking();
                            pos = afterNl;
                            continue;
                        }
                        expectValueQuote = false;
                        if (activeOuterQuoteChar != 0
                                && c == activeOuterQuoteChar
                                && lvl[pos] == 0
                                && oe[pos] - os[pos] == 1
                                && (c != '\'' || !isEnglishContractionAt(s, pos))) {
                            active = false;
                            outerQuoteChar = 0;
                            activeOuterQuoteChar = 0;
                            resetUnquotedTracking();
                            pos++;
                            continue;
                        }
                        if (c == '"' || c == '\'') {
                            valueQuoteChar = c;
                            valueQuoteLvl = lvl[pos];
                            valueQuoteOrigLen = oe[pos] - os[pos];
                            pos++;
                            continue;
                        }
                        resetUnquotedTracking();
                        int schemeLen = matchAuthSchemeLenAt(s, pos);
                        if (schemeLen > 0) {
                            int afterScheme = pos + schemeLen;
                            if (afterScheme >= n
                                    || isAuthSeparator(s[afterScheme])
                                    || s[afterScheme] == ':'
                                    || s[afterScheme] == '='
                                    || s[afterScheme] == ','
                                    || s[afterScheme] == ';') {
                                startedWithKnownScheme = true;
                            }
                        }
                    }
                    if (valueQuoteChar != 0) {
                        if (valueQuoteLvl == 0 && valueQuoteOrigLen == 1 && c == '\\' && pos + 1 < limit) {
                            pos += 2;
                            continue;
                        }
                        if (c == valueQuoteChar) {
                            int curLvl = lvl[pos];
                            int curOrigLen = oe[pos] - os[pos];
                            boolean matchesOuter = (valueQuoteLvl == 0 && valueQuoteOrigLen == 1
                                    && curLvl == 0 && curOrigLen == 1)
                                    || (valueQuoteLvl > 0 && curLvl == valueQuoteLvl)
                                    || (valueQuoteLvl == 0 && valueQuoteOrigLen > 1
                                    && curLvl == 0 && curOrigLen == valueQuoteOrigLen);
                            if (matchesOuter) {
                                active = false;
                                valueQuoteChar = 0;
                                innerQuoteChar = 0;
                                resetUnquotedTracking();
                                pos++;
                                continue;
                            }
                        }
                        if (c == '\n' || c == '\r') {
                            active = false;
                            valueQuoteChar = 0;
                            innerQuoteChar = 0;
                            resetUnquotedTracking();
                        }
                        pos++;
                        continue;
                    }
                    if (c == '\r' || c == '\n') {
                        int afterNl = pos + 1;
                        if (c == '\r' && afterNl < n && s[afterNl] == '\n') {
                            afterNl++;
                        }
                        if (afterNl < n && (s[afterNl] == ' ' || s[afterNl] == '\t')) {
                            if (inBareToken) {
                                if (!curTokenHasEq) {
                                    bareTokens++;
                                }
                                inBareToken = false;
                                curTokenHasEq = false;
                            }
                            pos = afterNl + 1;
                            continue;
                        }
                        active = false;
                        innerQuoteChar = 0;
                        outerQuoteChar = 0;
                        activeOuterQuoteChar = 0;
                        resetUnquotedTracking();
                        pos = afterNl;
                        continue;
                    }
                    if (innerQuoteChar != 0) {
                        if (c == '\\' && pos + 1 < limit) {
                            pos += 2;
                            continue;
                        }
                        if (activeOuterQuoteChar != 0
                                && c == activeOuterQuoteChar
                                && lvl[pos] == 0
                                && oe[pos] - os[pos] == 1
                                && (c != '\'' || !isEnglishContractionAt(s, pos))) {
                            active = false;
                            innerQuoteChar = 0;
                            outerQuoteChar = 0;
                            activeOuterQuoteChar = 0;
                            resetUnquotedTracking();
                            pos++;
                            continue;
                        }
                        if (c == innerQuoteChar) {
                            innerQuoteChar = 0;
                        }
                        pos++;
                        continue;
                    }
                    if (activeOuterQuoteChar != 0 && c == '\\' && pos + 1 < limit) {
                        pos += 2;
                        continue;
                    }
                    if (activeOuterQuoteChar != 0
                            && c == activeOuterQuoteChar
                            && lvl[pos] == 0
                            && oe[pos] - os[pos] == 1
                            && (c != '\'' || !isEnglishContractionAt(s, pos))) {
                        active = false;
                        outerQuoteChar = 0;
                        activeOuterQuoteChar = 0;
                        innerQuoteChar = 0;
                        resetUnquotedTracking();
                        pos++;
                        continue;
                    }
                    if (c == ' ' || c == '\t') {
                        if (inBareToken) {
                            if (!curTokenHasEq) {
                                bareTokens++;
                            }
                            inBareToken = false;
                            curTokenHasEq = false;
                        }
                        pos++;
                        continue;
                    }
                    if (c == ',' || c == ';') {
                        inBareToken = false;
                        curTokenHasEq = false;
                        bareTokens = 0;
                        pos++;
                        continue;
                    }
                    if (c == '"' || c == '\'') {
                        if (!startedWithKnownScheme && bareTokens >= 2) {
                            active = false;
                            activeOuterQuoteChar = 0;
                            resetUnquotedTracking();
                            continue;
                        }
                        inBareToken = false;
                        curTokenHasEq = false;
                        innerQuoteChar = c;
                        pos++;
                        continue;
                    }
                    if (c == '{') {
                        if (activeOuterQuoteChar == 0) {
                            braceDepth++;
                        }
                        pos++;
                        continue;
                    }
                    if (c == '}') {
                        if (activeOuterQuoteChar == 0 && braceDepth > 0
                                && !(pos + 1 < n && isAsciiAlnum(s[pos + 1]))) {
                            boolean closingEnclosing = braceDepth <= activeBraceDepth;
                            braceDepth--;
                            if (closingEnclosing) {
                                active = false;
                                activeOuterQuoteChar = 0;
                                resetUnquotedTracking();
                            }
                            pos++;
                            continue;
                        }
                        if (!startedWithKnownScheme) {
                            if (!inBareToken) {
                                if (bareTokens >= 2) {
                                    active = false;
                                    activeOuterQuoteChar = 0;
                                    resetUnquotedTracking();
                                    continue;
                                }
                                inBareToken = true;
                                curTokenHasEq = false;
                            }
                        }
                        pos++;
                        continue;
                    }
                    if (c == '[') {
                        if (activeOuterQuoteChar == 0) {
                            bracketDepth++;
                        }
                        pos++;
                        continue;
                    }
                    if (c == ']') {
                        if (activeOuterQuoteChar == 0 && bracketDepth > 0
                                && !(pos + 1 < n && isAsciiAlnum(s[pos + 1]))) {
                            boolean closingEnclosing = bracketDepth <= activeBracketDepth;
                            bracketDepth--;
                            if (closingEnclosing) {
                                active = false;
                                activeOuterQuoteChar = 0;
                                resetUnquotedTracking();
                            }
                            pos++;
                            continue;
                        }
                        if (!startedWithKnownScheme) {
                            if (!inBareToken) {
                                if (bareTokens >= 2) {
                                    active = false;
                                    activeOuterQuoteChar = 0;
                                    resetUnquotedTracking();
                                    continue;
                                }
                                inBareToken = true;
                                curTokenHasEq = false;
                            }
                        }
                        pos++;
                        continue;
                    }
                    if (!startedWithKnownScheme) {
                        if (!inBareToken) {
                            if (bareTokens >= 2) {
                                active = false;
                                activeOuterQuoteChar = 0;
                                resetUnquotedTracking();
                                continue;
                            }
                            inBareToken = true;
                            curTokenHasEq = (c == '=');
                        } else if (c == '=') {
                            curTokenHasEq = true;
                        }
                    }
                    pos++;
                    continue;
                }

                if (outerQuoteChar != 0 && c == '\\' && pos + 1 < limit) {
                    if (wordStart != -1) {
                        int wordLen = pos - wordStart;
                        pendingAuthName = wordEligible && isAuthHeaderNameSlice(s, wordStart, wordLen);
                        wordStart = -1;
                        wordEligible = false;
                    }
                    pos += 2;
                    continue;
                }

                if (isAsciiAlpha(c) || c == '-' || c == '_') {
                    if (wordStart == -1) {
                        wordStart = pos;
                        wordEligible = (pos == 0) || !isAsciiAlnum(s[pos - 1]);
                    }
                    pendingAuthName = false;
                } else {
                    if (wordStart != -1) {
                        int wordLen = pos - wordStart;
                        pendingAuthName = wordEligible && isAuthHeaderNameSlice(s, wordStart, wordLen);
                        wordStart = -1;
                        wordEligible = false;
                    }
                    if (c == '\n' || c == '\r') {
                        outerQuoteChar = 0;
                    } else if (c == '"' && lvl[pos] == 0 && oe[pos] - os[pos] == 1) {
                        if (outerQuoteChar == '"') {
                            outerQuoteChar = 0;
                        } else if (outerQuoteChar == 0) {
                            outerQuoteChar = '"';
                        }
                    } else if (c == '\'' && lvl[pos] == 0 && oe[pos] - os[pos] == 1) {
                        if (outerQuoteChar == '\'') {
                            if (!isEnglishContractionAt(s, pos)) {
                                outerQuoteChar = 0;
                            }
                        } else if (outerQuoteChar == 0
                                && !isEnglishContractionAt(s, pos)
                                && !isEnglishPluralPossessiveAt(s, pos)) {
                            outerQuoteChar = '\'';
                        }
                    } else if (outerQuoteChar == 0) {
                        if (c == '{') {
                            braceDepth++;
                        } else if (c == '}' && braceDepth > 0) {
                            braceDepth--;
                        } else if (c == '[') {
                            bracketDepth++;
                        } else if (c == ']' && bracketDepth > 0) {
                            bracketDepth--;
                        }
                    }

                    if (c == ':' || c == '=') {
                        if (pendingAuthName) {
                            active = true;
                            activeBraceDepth = braceDepth;
                            activeBracketDepth = bracketDepth;
                            activeOuterQuoteChar = outerQuoteChar;
                            expectValueQuote = true;
                            valueQuoteChar = 0;
                            innerQuoteChar = 0;
                            resetUnquotedTracking();
                            pendingAuthName = false;
                        }
                    } else if (c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '\\') {
                        // Preserve pendingAuthName across horizontal OWS / quotes / escapes before ':' or '='.
                    } else {
                        pendingAuthName = false;
                    }
                }
                pos++;
            }
            if (!active) {
                return false;
            }
            if (valueQuoteChar == 0 && !expectValueQuote && !startedWithKnownScheme && bareTokens >= 2) {
                return false;
            }
            return true;
        }
    }

    private static int skipAuthHeaderAnsiControl(int[] s, int pos, Watermark oscWm, Watermark stWm) {
        int n = s.length;
        int c = s[pos];
        if (c == 0x1B) {
            int k = pos + 1;
            while (k < n && isVt500IgnoredC0OrDel(s[k])) {
                k++;
            }
            if (k >= n) {
                return pos + 1;
            }
            int nxt = s[k];
            if (nxt == '[') {
                int j = k + 1;
                while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    return j + 1;
                }
                return k + 1;
            }
            if (nxt < 0x80) {
                int csKind = classify7BitCsKind(nxt);
                if (csKind != CS_NONE) {
                    boolean allowBel = (csKind == CS_OSC);
                    int end = scanControlStringTermCps(s, k + 1, allowBel, allowBel ? oscWm : stWm);
                    return end >= 0 ? end : (k + 1);
                }
            }
            if (nxt >= 0x20 && nxt <= 0x2F) {
                int j = k;
                int inter = 0;
                while (j < n) {
                    if (isVt500IgnoredC0OrDel(s[j])) {
                        j++;
                        continue;
                    }
                    if (s[j] >= 0x20 && s[j] <= 0x2F && inter < MAX_NF_INTERMEDIATES) {
                        inter++;
                        j++;
                        continue;
                    }
                    break;
                }
                if (j < n && s[j] >= 0x30 && s[j] <= 0x7E) {
                    return j + 1;
                }
                return pos + 1;
            }
            if (nxt < 0x80 && is2ByteEcma48Esc(nxt)) {
                return k + 1;
            }
            return pos + 1;
        }
        if (c == 0x9B) {
            int j = pos + 1;
            while (j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVt500IgnoredC0OrDel(s[j]))) {
                j++;
            }
            while (j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVt500IgnoredC0OrDel(s[j]))) {
                j++;
            }
            if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                return j + 1;
            }
            return pos + 1;
        }
        if (c >= 0x90 && c <= 0x9F) {
            int csKind = classifyC1CsKind(c);
            if (csKind != CS_NONE) {
                boolean allowBel = (csKind == CS_OSC);
                int end = scanControlStringTermCps(s, pos + 1, allowBel, allowBel ? oscWm : stWm);
                return end >= 0 ? end : (pos + 1);
            }
            return pos + 1;
        }
        if ((c <= 0x1F && c != '\n' && c != '\r' && c != '\t') || (c >= 0x7F && c <= 0x9F)) {
            return pos + 1;
        }
        return pos;
    }

    private static boolean isEnglishContractionAt(int[] s, int idx) {
        if (idx <= 0 || idx + 1 >= s.length || s[idx] != '\'' || !isAsciiAlpha(s[idx - 1])) {
            return false;
        }
        int wordStart = idx - 1;
        while (wordStart > 0 && isAsciiAlpha(s[wordStart - 1])) {
            wordStart--;
        }
        int wordLen = idx - wordStart;
        if (wordLen == 1 && (s[wordStart] == 'o' || s[wordStart] == 'O')) {
            if (wordStart == 0 || !isAsciiAlnum(s[wordStart - 1])) {
                if (idx + 5 < s.length && (idx + 6 >= s.length || !isAsciiAlnum(s[idx + 6]))) {
                    String tail = cpsToAsciiLower(s, idx + 1, idx + 6);
                    if ("clock".equals(tail)) {
                        return true;
                    }
                }
            }
        }
        if (wordLen == 1 && (s[wordStart] == 'I' || s[wordStart] == 'i')) {
            if (wordStart == 0 || !isAsciiAlnum(s[wordStart - 1])) {
                int c1 = s[idx + 1];
                if (idx + 2 >= s.length || !isAsciiAlnum(s[idx + 2])) {
                    return c1 == 'm' || c1 == 'd' || (s[wordStart] == 'I' && (c1 == 'M' || c1 == 'D'));
                }
                if (idx + 2 < s.length && (idx + 3 >= s.length || !isAsciiAlnum(s[idx + 3]))) {
                    int c2 = s[idx + 2];
                    return (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')
                            || (s[wordStart] == 'I' && ((c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L')));
                }
            }
            return false;
        }
        if (wordLen < 2) {
            return false;
        }
        boolean prevAllUpper = true;
        for (int k = wordStart; k < idx; k++) {
            if (!isAsciiUpper(s[k])) {
                prevAllUpper = false;
                break;
            }
        }
        int c1 = s[idx + 1];
        if (idx + 2 >= s.length || !isAsciiAlnum(s[idx + 2])) {
            return switch (c1) {
                case 's', 't', 'm', 'd' -> true;
                case 'S', 'T', 'M', 'D' -> prevAllUpper;
                default -> false;
            };
        }
        if (idx + 2 < s.length && (idx + 3 >= s.length || !isAsciiAlnum(s[idx + 3]))) {
            int c2 = s[idx + 2];
            if ((c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')) {
                return true;
            }
            return prevAllUpper
                    && ((c1 == 'R' && c2 == 'E') || (c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L'));
        }
        return false;
    }

    private static boolean isEnglishPluralPossessiveAt(int[] s, int idx) {
        return idx >= 2 && s[idx] == '\''
                && (s[idx - 1] == 's' || s[idx - 1] == 'S')
                && isAsciiAlpha(s[idx - 2])
                && (idx + 1 >= s.length || !isAsciiAlnum(s[idx + 1]));
    }

    private static boolean isRedactedPlaceholderToken(int[] tok, int len) {
        if (len > REDACTED_CPS.length + 1 || len > tok.length) {
            return false;
        }
        if (len == REDACTED_CPS.length && arraysEqualPrefix(tok, REDACTED_CPS, len)) {
            return true;
        }
        return len == REDACTED_CPS.length + 1
                && tok[len - 1] == '.'
                && arraysEqualPrefix(tok, REDACTED_CPS, REDACTED_CPS.length);
    }

    private static boolean isAuthProseWord(int[] tok, int len) {
        if (len == 0 || len > 16 || len > tok.length) {
            return false;
        }
        boolean allLower = true;
        boolean allUpper = true;
        boolean titleCase = isAsciiUpper(tok[0]);
        for (int i = 0; i < len; i++) {
            int c = tok[i];
            if (!isAsciiAlpha(c)) {
                return false;
            }
            if (isAsciiUpper(c)) {
                allLower = false;
                if (i > 0) {
                    titleCase = false;
                }
            } else {
                allUpper = false;
            }
        }
        if (!(allLower || allUpper || titleCase)) {
            return false;
        }
        return AUTH_PROSE_STOPWORDS.contains(cpsToAsciiLower(tok, 0, len));
    }

    private static boolean looksLikeBearerToken(int[] tok, int len, boolean hasNonLower) {
        if (len < 4 || isRedactedPlaceholderToken(tok, len) || isAuthProseWord(tok, len)) {
            return false;
        }
        return len >= 6 || hasNonLower;
    }

    private static boolean looksLikeBasicToken(
            int[] tok,
            int len,
            boolean hasUpper,
            boolean hasLower,
            boolean hasSpecial
    ) {
        if (len < 4 || isRedactedPlaceholderToken(tok, len) || isAuthProseWord(tok, len)) {
            return false;
        }
        return len >= 8 || (hasUpper && hasLower) || hasSpecial;
    }

    // -------------------------------------------------------------------------
    // Low-level character & escape utilities
    // -------------------------------------------------------------------------

    private static boolean isNonQuoteBackslashEscapeTarget(int[] cps, int idx) {
        if (idx >= cps.length) {
            return false;
        }
        int nxt = cps[idx];
        if (decodeSimpleJsonEscape(nxt) >= 0) {
            return true;
        }
        if ((nxt == 'x' || nxt == 'X') && isNHex(cps, idx + 1, 2)) {
            return true;
        }
        if (nxt == 'U' && isNHex(cps, idx + 1, 8)) {
            int cp8 = parseNHex(cps, idx + 1, 8);
            if (cp8 >= 0 && cp8 <= Character.MAX_CODE_POINT) {
                return true;
            }
        }
        if (nxt == 'u' || nxt == 'U') {
            if (isNHex(cps, idx + 1, 4)) {
                return true;
            }
            return findBracedUnicodeEnd(cps, idx + 1) > 0;
        }
        return false;
    }

    private static int decodeSimpleJsonEscape(int nxt) {
        return switch (nxt) {
            case '/' -> '/';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'b' -> '\b';
            case 'f' -> '\f';
            default -> -1;
        };
    }

    private static int findBracedUnicodeEnd(int[] cps, int braceIdx) {
        int n = cps.length;
        if (braceIdx >= n || cps[braceIdx] != '{') {
            return -1;
        }
        int p = braceIdx + 1;
        boolean sawZero = false;
        while (p < n && cps[p] == '0') {
            sawZero = true;
            p++;
        }
        int sigDigits = 0;
        while (p < n && sigDigits < 6 && isHexCp(cps[p])) {
            p++;
            sigDigits++;
        }
        if ((!sawZero && sigDigits == 0) || p >= n || cps[p] != '}') {
            return -1;
        }
        return p;
    }

    private static int parseBracedUnicodeValue(int[] cps, int braceIdx, int closeIdx) {
        int p = braceIdx + 1;
        while (p < closeIdx && cps[p] == '0') {
            p++;
        }
        int val = 0;
        for (int k = p; k < closeIdx; k++) {
            val = (val << 4) | hexVal(cps[k]);
        }
        return val <= Character.MAX_CODE_POINT ? val : -1;
    }

    private static boolean isValidPercent(int[] cps, int i) {
        return i + 2 < cps.length && cps[i] == '%' && isHexCp(cps[i + 1]) && isHexCp(cps[i + 2]);
    }

    private static boolean isNHex(int[] cps, int start, int count) {
        if (start + count > cps.length) {
            return false;
        }
        for (int k = start; k < start + count; k++) {
            if (!isHexCp(cps[k])) {
                return false;
            }
        }
        return true;
    }

    private static int parseNHex(int[] cps, int start, int count) {
        int val = 0;
        for (int k = start; k < start + count; k++) {
            val = (val << 4) | hexVal(cps[k]);
        }
        return val;
    }

    private static String decodeUtf8Replace(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            return "\uFFFD";
        }
    }

    private static boolean startsWithAsciiCi(String text, int offset, String targetLower) {
        int tLen = targetLower.length();
        if (offset < 0 || offset + tLen > text.length()) {
            return false;
        }
        for (int k = 0; k < tLen; k++) {
            char c = text.charAt(offset + k);
            if (c >= 'A' && c <= 'Z') {
                c = (char) (c + 32);
            }
            if (c != targetLower.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithCps(int[] cps, int offset, int[] target) {
        if (offset < 0 || offset + target.length > cps.length) {
            return false;
        }
        for (int k = 0; k < target.length; k++) {
            if (cps[offset + k] != target[k]) {
                return false;
            }
        }
        return true;
    }

    private static boolean arraysEqualPrefix(int[] a, int[] b, int len) {
        for (int i = 0; i < len; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return true;
    }

    private static String cpsToAsciiLower(int[] cps, int start, int end) {
        StringBuilder sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            int c = cps[i];
            if (c >= 'A' && c <= 'Z') {
                c += 32;
            }
            sb.appendCodePoint(c);
        }
        return sb.toString();
    }

    private static int classify7BitCsKind(int cp) {
        return switch (cp) {
            case ']' -> CS_OSC;
            case 'P' -> CS_DCS;
            case 'X' -> CS_SOS;
            case '^' -> CS_PM;
            case '_' -> CS_APC;
            default -> CS_NONE;
        };
    }

    private static int classifyC1CsKind(int cp) {
        return switch (cp) {
            case 0x9D -> CS_OSC;
            case 0x90 -> CS_DCS;
            case 0x98 -> CS_SOS;
            case 0x9E -> CS_PM;
            case 0x9F -> CS_APC;
            default -> CS_NONE;
        };
    }

    private static boolean is2ByteEcma48Esc(int cp) {
        if (cp < 0x30 || cp > 0x7E) {
            return false;
        }
        return cp != '[' && cp != ']' && cp != 'P' && cp != 'X' && cp != '^' && cp != '_';
    }

    private static boolean isRawC1SequenceByte(int b) {
        return b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F;
    }

    private static boolean isDisallowedControl(int cp) {
        return cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F) || cp == 0x2028 || cp == 0x2029;
    }

    private static boolean isAsciiLower(int c) {
        return c >= 'a' && c <= 'z';
    }

    private static boolean isAsciiUpper(int c) {
        return c >= 'A' && c <= 'Z';
    }

    private static boolean isAsciiAlpha(int c) {
        return isAsciiLower(c) || isAsciiUpper(c);
    }

    private static boolean isAsciiDigit(int c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isAsciiAlnum(int c) {
        return isAsciiAlpha(c) || isAsciiDigit(c);
    }

    private static boolean isHexCp(int c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int hexVal(int c) {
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

    private static boolean isCredentialDelimiter(int c) {
        return switch (c) {
            case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&' -> true;
            default -> false;
        };
    }

    private static boolean isCredentialBodyCp(int c) {
        return c > 0x20 && c < 0x7F && !isCredentialDelimiter(c);
    }

    private static boolean isAuthTokenCp(int c) {
        return c > 0x20 && c < 0x7F && !isCredentialDelimiter(c);
    }

    private static boolean isBasicTokenCp(int c) {
        return isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == ':' || c == '-' || c == '_';
    }

    private static boolean isBasicTrailingDelimiter(int c) {
        return switch (c) {
            case '@', '?', '!', '#', '$', '*', '~', '|', '^' -> true;
            default -> false;
        };
    }

    private static boolean isAuthSeparator(int c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0B || c == 0x0C || c == '+';
    }

    private static boolean isV1Whitespace(int c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0B || c == 0x0C;
    }

    private static boolean isChallengeValueBadStart(int c) {
        return switch (c) {
            case ' ', '\t', '\n', '\r', ',', ';', ':', '}', ']', ')', '"', '\'', '\\', '<', '>', '&' -> true;
            default -> false;
        };
    }

    private static boolean isChallengeAfterCloseOk(int c) {
        return switch (c) {
            case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}', '"', '\'', '<' -> true;
            default -> false;
        };
    }
}
