package io.paymos.unomi.core;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Zero-dependency strict RFC 8259 JSON parser and compact serializer.
 *
 * <p>Eliminates third-party JSON dependency conflicts inside Apache Unomi OSGi bundle classloaders.
 * Rejects trailing content, duplicate object keys, leading zeros in numbers, {@code NaN}/{@code Infinity}
 * tokens, unescaped control characters, invalid UTF-8 sequences, lone UTF-16 surrogates,
 * non-finite numbers, and nesting deeper than {@value #MAX_DEPTH}. Exception messages never echo
 * raw tokens or secrets.
 */
public final class PaymosJson {

    /** Maximum accepted character length for JSON text inputs (4 MiB). */
    public static final int MAX_INPUT_CHARS = 4 * 1024 * 1024;

    /** Maximum permitted JSON object/array nesting depth. */
    public static final int MAX_DEPTH = 32;

    /** Maximum permitted character length of a single JSON number token. */
    public static final int MAX_NUMBER_CHARS = 128;

    private PaymosJson() {
    }

    /** Runtime exception thrown when JSON input violates strict RFC 8259 syntax or bounds. */
    public static final class JsonException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates a sanitized {@link JsonException}.
         *
         * @param message safe diagnostic message
         */
        public JsonException(String message) {
            super(message);
        }
    }

    /**
     * Parses any valid RFC 8259 JSON value (object, array, string, number, boolean, or {@code null}).
     *
     * @param json raw JSON text
     * @return parsed Java object representation
     */
    public static Object parse(String json) {
        if (json == null) {
            throw new JsonException("JSON input must not be null.");
        }
        if (json.length() > MAX_INPUT_CHARS) {
            throw new JsonException("JSON input exceeds maximum allowed size.");
        }
        return new Parser(json).parseRoot();
    }

    /**
     * Strictly decodes UTF-8 bytes up to {@value PaymosCatalog#MAX_PAYLOAD_BYTES} bytes and parses any JSON value.
     *
     * @param utf8Bytes raw UTF-8 JSON bytes
     * @return parsed Java object representation
     */
    public static Object parse(byte[] utf8Bytes) {
        return parse(utf8Bytes, PaymosCatalog.MAX_PAYLOAD_BYTES);
    }

    /**
     * Strictly decodes UTF-8 bytes (rejecting invalid sequences and UTF-8 BOM) within {@code maxBytes}
     * and parses any RFC 8259 JSON value.
     *
     * @param utf8Bytes raw UTF-8 JSON bytes
     * @param maxBytes maximum permitted payload size in bytes
     * @return parsed Java object representation
     */
    public static Object parse(byte[] utf8Bytes, int maxBytes) {
        String text = decodeStrictUtf8(utf8Bytes, maxBytes);
        return parse(text);
    }

    /**
     * Parses a strict RFC 8259 JSON root object into an immutable {@link Map}.
     *
     * @param json raw JSON object text
     * @return parsed immutable JSON object map
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        Object parsed = parse(json);
        if (!(parsed instanceof Map<?, ?>)) {
            throw new JsonException("Expected a JSON object.");
        }
        return (Map<String, Object>) parsed;
    }

    /**
     * Strictly decodes UTF-8 bytes up to {@value PaymosCatalog#MAX_PAYLOAD_BYTES} bytes and parses a JSON root object.
     *
     * @param utf8Bytes raw UTF-8 JSON bytes
     * @return parsed immutable JSON object map
     */
    public static Map<String, Object> parseObject(byte[] utf8Bytes) {
        return parseObject(utf8Bytes, PaymosCatalog.MAX_PAYLOAD_BYTES);
    }

    /**
     * Strictly decodes UTF-8 bytes within {@code maxBytes} and parses a JSON root object.
     *
     * @param utf8Bytes raw UTF-8 JSON bytes
     * @param maxBytes maximum permitted payload size in bytes
     * @return parsed immutable JSON object map
     */
    public static Map<String, Object> parseObject(byte[] utf8Bytes, int maxBytes) {
        return parseObject(decodeStrictUtf8(utf8Bytes, maxBytes));
    }

    /**
     * Parses a strict RFC 8259 JSON root array into an immutable {@link List}.
     *
     * @param json raw JSON array text
     * @return parsed immutable JSON list
     */
    @SuppressWarnings("unchecked")
    public static List<Object> parseArray(String json) {
        Object parsed = parse(json);
        if (!(parsed instanceof List<?>)) {
            throw new JsonException("Expected a JSON array.");
        }
        return (List<Object>) parsed;
    }

    /**
     * Strictly decodes UTF-8 bytes without BOM and rejects malformed byte sequences.
     *
     * @param utf8Bytes raw UTF-8 bytes
     * @param maxBytes maximum allowed byte count
     * @return decoded string
     */
    public static String decodeStrictUtf8(byte[] utf8Bytes, int maxBytes) {
        if (utf8Bytes == null) {
            throw new JsonException("JSON byte input must not be null.");
        }
        if (utf8Bytes.length > maxBytes) {
            throw new JsonException("JSON byte input exceeds maximum allowed size.");
        }
        if (utf8Bytes.length >= 3
                && (utf8Bytes[0] & 0xFF) == 0xEF
                && (utf8Bytes[1] & 0xFF) == 0xBB
                && (utf8Bytes[2] & 0xFF) == 0xBF) {
            throw new JsonException("UTF-8 BOM is not permitted in strict JSON input.");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8Bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new JsonException("JSON input contains invalid UTF-8 byte sequences.");
        }
    }

    /**
     * Serializes a Java value graph (maps, collections, strings, numbers, booleans, {@code null})
     * into compact RFC 8259 JSON, escaping {@code \u2028} and {@code \u2029} and rejecting
     * non-finite numbers and lone UTF-16 surrogates.
     *
     * @param value Java value to serialize
     * @return compact JSON string
     */
    public static String stringify(Object value) {
        StringBuilder out = new StringBuilder();
        writeValue(value, out, 0);
        return out.toString();
    }

    /**
     * Traverses nested maps along {@code path} segments.
     *
     * @param root root object
     * @param path key segments
     * @return value at path, or {@code null} when absent
     */
    public static Object getPath(Object root, String... path) {
        Object current = root;
        for (String segment : path) {
            if (!(current instanceof Map<?, ?> map) || !map.containsKey(segment)) {
                return null;
            }
            current = map.get(segment);
        }
        return current;
    }

    /**
     * Reads an optional string property from {@code map}.
     *
     * @param map JSON object map
     * @param key property name
     * @return string value or {@code null}
     */
    public static String getString(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return v instanceof String s ? s : null;
    }

    /**
     * Reads an optional boolean property from {@code map}.
     *
     * @param map JSON object map
     * @param key property name
     * @return boolean value or {@code null}
     */
    public static Boolean getBoolean(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return v instanceof Boolean b ? b : null;
    }

    /**
     * Reads a strict integer ({@code Long} or {@code Integer}) property from {@code map}.
     * Fractional {@link BigDecimal} values return {@code null}.
     *
     * @param map JSON object map
     * @param key property name
     * @return integer value as {@link Long}, or {@code null}
     */
    public static Long getLong(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        if (v instanceof Long l) {
            return l;
        }
        if (v instanceof Integer i) {
            return i.longValue();
        }
        return null;
    }

    /**
     * Reads a finite numeric property ({@link BigDecimal}, {@link Long}, or {@link Integer})
     * as an exact {@link BigDecimal}.
     *
     * @param map JSON object map
     * @param key property name
     * @return {@link BigDecimal} value or {@code null}
     */
    public static BigDecimal getDecimalNumber(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        if (v instanceof BigDecimal bd) {
            return bd;
        }
        if (v instanceof Long l) {
            return BigDecimal.valueOf(l);
        }
        if (v instanceof Integer i) {
            return BigDecimal.valueOf(i.longValue());
        }
        return null;
    }

    /**
     * Reads a nested JSON object property from {@code map}.
     *
     * @param map JSON object map
     * @param key property name
     * @return nested map or {@code null}
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> getObject(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return v instanceof Map<?, ?> ? (Map<String, Object>) v : null;
    }

    /**
     * Reads a nested JSON array property from {@code map}.
     *
     * @param map JSON object map
     * @param key property name
     * @return nested list or {@code null}
     */
    @SuppressWarnings("unchecked")
    public static List<Object> getArray(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return v instanceof List<?> ? (List<Object>) v : null;
    }

    private static void writeValue(Object value, StringBuilder out, int depth) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof Boolean b) {
            out.append(b ? "true" : "false");
        } else if (value instanceof Number n) {
            if (n instanceof Double d && !Double.isFinite(d)) {
                throw new JsonException("Non-finite double cannot be serialized to JSON.");
            }
            if (n instanceof Float f && !Float.isFinite(f)) {
                throw new JsonException("Non-finite float cannot be serialized to JSON.");
            }
            out.append(n instanceof BigDecimal bd ? bd.toString() : n.toString());
        } else if (value instanceof String s) {
            writeString(s, out);
        } else if (value instanceof Map<?, ?> map) {
            if (depth >= MAX_DEPTH) {
                throw new JsonException("JSON serialization depth limit exceeded.");
            }
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new JsonException("JSON object keys must be strings.");
                }
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeString(key, out);
                out.append(':');
                writeValue(entry.getValue(), out, depth + 1);
            }
            out.append('}');
        } else if (value instanceof Collection<?> list) {
            if (depth >= MAX_DEPTH) {
                throw new JsonException("JSON serialization depth limit exceeded.");
            }
            out.append('[');
            boolean first = true;
            for (Object item : list) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeValue(item, out, depth + 1);
            }
            out.append(']');
        } else {
            throw new JsonException("Unsupported JSON value type.");
        }
    }

    private static void writeString(String s, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    throw new JsonException("Unpaired high surrogate cannot be serialized to JSON.");
                }
                out.append(c).append(s.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                throw new JsonException("Unpaired low surrogate cannot be serialized to JSON.");
            }
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\u2028' -> out.append("\\u2028");
                case '\u2029' -> out.append("\\u2029");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    private static final class Parser {
        private final String src;
        private final int len;
        private int pos;

        Parser(String src) {
            this.src = src;
            this.len = src.length();
        }

        Object parseRoot() {
            skipWs();
            if (pos >= len) {
                throw new JsonException("Unexpected end of JSON input.");
            }
            Object value = parseValue(0);
            skipWs();
            if (pos != len) {
                throw new JsonException("Unexpected trailing content at position " + pos + ".");
            }
            return value;
        }

        private Object parseValue(int depth) {
            skipWs();
            if (pos >= len) {
                throw new JsonException("Unexpected end of JSON input.");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> {
                    if (depth >= MAX_DEPTH) {
                        throw new JsonException("JSON nesting depth exceeds limit (" + MAX_DEPTH + ").");
                    }
                    yield parseObjectValue(depth + 1);
                }
                case '[' -> {
                    if (depth >= MAX_DEPTH) {
                        throw new JsonException("JSON nesting depth exceeds limit (" + MAX_DEPTH + ").");
                    }
                    yield parseArrayValue(depth + 1);
                }
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw new JsonException("Unexpected token in JSON input at position " + pos + ".");
                }
            };
        }

        private Map<String, Object> parseObjectValue(int depth) {
            expect('{');
            skipWs();
            Map<String, Object> map = new LinkedHashMap<>();
            if (pos < len && src.charAt(pos) == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }
            while (true) {
                skipWs();
                if (pos >= len || src.charAt(pos) != '"') {
                    throw new JsonException("Expected string key in JSON object at position " + pos + ".");
                }
                String key = parseString();
                skipWs();
                expect(':');
                Object val = parseValue(depth);
                if (map.containsKey(key)) {
                    throw new JsonException("Duplicate key in JSON object.");
                }
                map.put(key, val);
                skipWs();
                if (pos >= len) {
                    throw new JsonException("Unterminated JSON object.");
                }
                char next = src.charAt(pos);
                if (next == ',') {
                    pos++;
                } else if (next == '}') {
                    pos++;
                    return Collections.unmodifiableMap(map);
                } else {
                    throw new JsonException("Expected ',' or '}' in JSON object at position " + pos + ".");
                }
            }
        }

        private List<Object> parseArrayValue(int depth) {
            expect('[');
            skipWs();
            List<Object> list = new ArrayList<>();
            if (pos < len && src.charAt(pos) == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }
            while (true) {
                list.add(parseValue(depth));
                skipWs();
                if (pos >= len) {
                    throw new JsonException("Unterminated JSON array.");
                }
                char next = src.charAt(pos);
                if (next == ',') {
                    pos++;
                } else if (next == ']') {
                    pos++;
                    return Collections.unmodifiableList(list);
                } else {
                    throw new JsonException("Expected ',' or ']' in JSON array at position " + pos + ".");
                }
            }
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < len) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new JsonException("Unescaped control character in JSON string at position " + (pos - 1) + ".");
                }
                if (c == '\\') {
                    if (pos >= len) {
                        throw new JsonException("Unterminated escape sequence in JSON string.");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            char codeUnit = parseHex4();
                            if (Character.isHighSurrogate(codeUnit)) {
                                if (pos + 6 <= len && src.charAt(pos) == '\\' && src.charAt(pos + 1) == 'u') {
                                    pos += 2;
                                    char low = parseHex4();
                                    if (!Character.isLowSurrogate(low)) {
                                        throw new JsonException("Invalid UTF-16 surrogate pair in JSON string.");
                                    }
                                    sb.append(codeUnit).append(low);
                                } else {
                                    throw new JsonException("Unpaired high surrogate in JSON string.");
                                }
                            } else if (Character.isLowSurrogate(codeUnit)) {
                                throw new JsonException("Unpaired low surrogate in JSON string.");
                            } else {
                                sb.append(codeUnit);
                            }
                        }
                        default -> throw new JsonException(
                                "Invalid escape sequence in JSON string at position " + (pos - 1) + ".");
                    }
                } else if (Character.isHighSurrogate(c)) {
                    if (pos >= len || !Character.isLowSurrogate(src.charAt(pos))) {
                        throw new JsonException("Unpaired high surrogate in JSON string at position " + (pos - 1) + ".");
                    }
                    sb.append(c).append(src.charAt(pos++));
                } else if (Character.isLowSurrogate(c)) {
                    throw new JsonException("Unpaired low surrogate in JSON string at position " + (pos - 1) + ".");
                } else {
                    sb.append(c);
                }
            }
            throw new JsonException("Unterminated JSON string.");
        }

        private char parseHex4() {
            if (pos + 4 > len) {
                throw new JsonException("Incomplete \\uXXXX escape in JSON string.");
            }
            int value = 0;
            for (int i = 0; i < 4; i++) {
                int digit = asciiHexDigit(src.charAt(pos++));
                if (digit < 0) {
                    throw new JsonException("Invalid ASCII hex digit in \\uXXXX escape.");
                }
                value = (value << 4) | digit;
            }
            return (char) value;
        }

        private static int asciiHexDigit(char ch) {
            if (ch >= '0' && ch <= '9') {
                return ch - '0';
            }
            if (ch >= 'a' && ch <= 'f') {
                return ch - 'a' + 10;
            }
            if (ch >= 'A' && ch <= 'F') {
                return ch - 'A' + 10;
            }
            return -1;
        }

        private Number parseNumber() {
            int start = pos;
            if (pos < len && src.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= len) {
                throw new JsonException("Invalid JSON number at position " + start + ".");
            }
            char firstDigit = src.charAt(pos);
            if (firstDigit == '0') {
                pos++;
                if (pos < len && isDigit(src.charAt(pos))) {
                    throw new JsonException("Leading zeros are not allowed in JSON numbers at position " + start + ".");
                }
            } else if (firstDigit >= '1' && firstDigit <= '9') {
                pos++;
                while (pos < len && isDigit(src.charAt(pos))) {
                    pos++;
                }
            } else {
                throw new JsonException("Invalid JSON number at position " + start + ".");
            }

            boolean isFloat = false;
            if (pos < len && src.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= len || !isDigit(src.charAt(pos))) {
                    throw new JsonException("Missing fractional digits in JSON number at position " + start + ".");
                }
                while (pos < len && isDigit(src.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < len && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < len && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= len || !isDigit(src.charAt(pos))) {
                    throw new JsonException("Missing exponent digits in JSON number at position " + start + ".");
                }
                while (pos < len && isDigit(src.charAt(pos))) {
                    pos++;
                }
            }

            int numLen = pos - start;
            if (numLen > MAX_NUMBER_CHARS) {
                throw new JsonException("JSON number token exceeds maximum length.");
            }
            String token = src.substring(start, pos);
            try {
                if (!isFloat) {
                    return Long.valueOf(Long.parseLong(token));
                }
                return new BigDecimal(token);
            } catch (NumberFormatException ex) {
                try {
                    return new BigDecimal(token);
                } catch (NumberFormatException ex2) {
                    throw new JsonException("Invalid JSON number at position " + start + ".");
                }
            }
        }

        private Object parseLiteral(String literal, Object value) {
            if (!src.startsWith(literal, pos)) {
                throw new JsonException("Invalid JSON literal at position " + pos + ".");
            }
            pos += literal.length();
            return value;
        }

        private void expect(char expected) {
            if (pos >= len || src.charAt(pos) != expected) {
                throw new JsonException("Expected '" + expected + "' at position " + pos + ".");
            }
            pos++;
        }

        private void skipWs() {
            while (pos < len) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }
}
