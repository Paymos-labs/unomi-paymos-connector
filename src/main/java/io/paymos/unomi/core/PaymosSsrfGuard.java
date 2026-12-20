package io.paymos.unomi.core;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Full IPv4 (32-bit unsigned {@link BigInteger}) denylist and IPv6 (128-bit unsigned
 * {@link BigInteger}) allowlist-first ({@code 2000::/3} minus all 9 special subranges) SSRF guard
 * and DNS host validator.
 *
 * <p>Security invariants:
 * <ul>
 *   <li>Rejects {@code %} IPv6 zone IDs and bracketed IPv4 literals ({@code [1.1.1.1]}, {@code [127.0.0.1]}).</li>
 *   <li>Blocks all 15 non-public IPv4 CIDR ranges including loopback ({@code 127.0.0.0/8}),
 *       RFC 1918 private, CGNAT ({@code 100.64.0.0/10}), link-local &amp; cloud metadata
 *       ({@code 169.254.0.0/16}), 6to4 relay ({@code 192.88.99.0/24}), TEST-NET-1/2/3,
 *       benchmarking, multicast, and reserved/broadcast.</li>
 *   <li>Allowlist-first IPv6 classifier permitting ONLY Global Unicast {@code 2000::/3} minus
 *       Teredo ({@code 2001::/32}), Benchmarking ({@code 2001:2::/48}), AMT ({@code 2001:3::/32}),
 *       AS112-v6 ({@code 2001:4:112::/48}), ORCHID ({@code 2001:10::/28}), ORCHIDv2 ({@code 2001:20::/28}),
 *       DRIP ({@code 2001:30::/28}), Documentation ({@code 2001:db8::/32}, {@code 3fff::/20}),
 *       and 6to4 ({@code 2002::/16}).</li>
 *   <li>Resolves hostnames via an injectable {@link DnsResolver} (defaulting to
 *       {@link InetAddress#getAllByName(String)}) and validates EVERY returned IP address.</li>
 * </ul>
 */
public final class PaymosSsrfGuard {

    /** Functional DNS resolver abstraction returning all resolved IP strings for a hostname. */
    @FunctionalInterface
    public interface DnsResolver {
        /**
         * Resolves all IP address strings (IPv4 and/or IPv6) for {@code hostname}.
         *
         * @param hostname DNS hostname to resolve
         * @return non-empty list of IP address strings
         * @throws UnknownHostException if resolution fails
         */
        List<String> resolveAll(String hostname) throws UnknownHostException;
    }

    /**
     * Pinned validated host resolution outcome.
     *
     * @param address canonical validated IP address string
     * @param family IP address family ({@code 4} or {@code 6})
     */
    public record PinnedHostResolution(String address, int family) {
        /**
         * Validates fields of {@link PinnedHostResolution}.
         *
         * @param address validated IP address string
         * @param family IP family ({@code 4} or {@code 6})
         */
        public PinnedHostResolution {
            Objects.requireNonNull(address, "address");
            if (family != 4 && family != 6) {
                throw new IllegalArgumentException("IP family must be 4 or 6.");
            }
        }
    }

    /** Exception thrown when the SSRF guard blocks a private, disallowed, or malformed host/IP. */
    public static final class SsrfBlockedException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates an {@link SsrfBlockedException}.
         *
         * @param message safe diagnostic message
         */
        public SsrfBlockedException(String message) {
            super(message);
        }
    }

    private record BigIntCidr(BigInteger base, BigInteger mask) {
    }

    private static final BigInteger MASK_32 = BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);
    private static final BigInteger MASK_128 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
    private static final Pattern IPV4_OCTET_PATTERN = Pattern.compile("\\A(?:0|[1-9][0-9]{0,2})\\z");
    private static final Pattern IPV6_HEXTET_PATTERN = Pattern.compile("\\A[0-9a-fA-F]{1,4}\\z");

    private static final List<BigIntCidr> IPV4_DENY_CIDRS = List.of(
            makeIpv4Cidr(0, 0, 0, 0, 8),         // This host / unspecified
            makeIpv4Cidr(10, 0, 0, 0, 8),        // RFC 1918 private
            makeIpv4Cidr(100, 64, 0, 0, 10),     // RFC 6598 CGNAT
            makeIpv4Cidr(127, 0, 0, 0, 8),       // Loopback
            makeIpv4Cidr(169, 254, 0, 0, 16),    // Link-local & cloud metadata
            makeIpv4Cidr(172, 16, 0, 0, 12),     // RFC 1918 private
            makeIpv4Cidr(192, 0, 0, 0, 24),      // IETF Protocol Assignments
            makeIpv4Cidr(192, 0, 2, 0, 24),      // TEST-NET-1
            makeIpv4Cidr(192, 88, 99, 0, 24),    // 6to4 Relay Anycast
            makeIpv4Cidr(192, 168, 0, 0, 16),    // RFC 1918 private
            makeIpv4Cidr(198, 18, 0, 0, 15),     // Benchmarking
            makeIpv4Cidr(198, 51, 100, 0, 24),   // TEST-NET-2
            makeIpv4Cidr(203, 0, 113, 0, 24),    // TEST-NET-3
            makeIpv4Cidr(224, 0, 0, 0, 4),       // Multicast
            makeIpv4Cidr(240, 0, 0, 0, 4)        // Reserved & broadcast
    );

    private static final BigIntCidr IPV6_GLOBAL_UNICAST_CIDR = makeIpv6Cidr("2000::", 3);

    private static final List<BigIntCidr> IPV6_SPECIAL_DENY_CIDRS = List.of(
            makeIpv6Cidr("2001::", 32),          // Teredo (RFC 4380)
            makeIpv6Cidr("2001:2::", 48),        // Benchmarking (RFC 5180)
            makeIpv6Cidr("2001:3::", 32),        // AMT (RFC 7450)
            makeIpv6Cidr("2001:4:112::", 48),    // AS112-v6 (RFC 7535)
            makeIpv6Cidr("2001:10::", 28),       // ORCHID (RFC 4843)
            makeIpv6Cidr("2001:20::", 28),       // ORCHIDv2 (RFC 7343)
            makeIpv6Cidr("2001:30::", 28),       // DRIP (RFC 9374)
            makeIpv6Cidr("2001:db8::", 32),      // Documentation (RFC 3849)
            makeIpv6Cidr("2002::", 16),          // 6to4 tunneling (RFC 3056)
            makeIpv6Cidr("3fff::", 20)           // Documentation (RFC 9637)
    );

    private PaymosSsrfGuard() {
    }

    /**
     * Returns the default JDK DNS resolver using {@link InetAddress#getAllByName(String)}.
     *
     * @return default {@link DnsResolver}
     */
    public static DnsResolver systemDnsResolver() {
        return hostname -> {
            InetAddress[] addrs = InetAddress.getAllByName(hostname);
            List<String> out = new ArrayList<>(addrs.length);
            for (InetAddress addr : addrs) {
                out.add(addr.getHostAddress());
            }
            return out;
        };
    }

    /**
     * Parses a strict dotted-quad IPv4 literal into an unsigned 32-bit {@link BigInteger}.
     * Rejects leading zeros, octal/hex forms, brackets, and whitespace.
     *
     * @param ip candidate IPv4 string
     * @return unsigned 32-bit {@link BigInteger}, or {@code null} if invalid
     */
    public static BigInteger parseIpv4ToBigInt(String ip) {
        if (ip == null || ip.length() < 7 || ip.length() > 15) {
            return null;
        }
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        long val = 0L;
        for (String part : parts) {
            if (!IPV4_OCTET_PATTERN.matcher(part).matches()) {
                return null;
            }
            int octet = Integer.parseInt(part);
            if (octet < 0 || octet > 255) {
                return null;
            }
            val = (val << 8) | octet;
        }
        return BigInteger.valueOf(val);
    }

    /**
     * Parses an RFC 4291 IPv6 literal (including compressed {@code ::} and IPv4-embedded tails)
     * into an unsigned 128-bit {@link BigInteger}. Rejects {@code %} zone identifiers and bracketed
     * IPv4 literals.
     *
     * @param rawIp candidate IPv6 string
     * @return unsigned 128-bit {@link BigInteger}, or {@code null} if invalid
     */
    public static BigInteger parseIpv6ToBigInt(String rawIp) {
        if (rawIp == null || rawIp.isEmpty() || rawIp.length() > 64) {
            return null;
        }
        String ip = rawIp.trim();
        if (ip.indexOf('%') >= 0) {
            return null;
        }
        if (ip.startsWith("[") && ip.endsWith("]")) {
            ip = ip.substring(1, ip.length() - 1);
        }
        if (ip.indexOf('[') >= 0 || ip.indexOf(']') >= 0 || ip.isEmpty() || ip.indexOf(':') < 0) {
            return null;
        }

        int firstDouble = ip.indexOf("::");
        if (firstDouble >= 0 && ip.indexOf("::", firstDouble + 2) >= 0) {
            return null;
        }

        int[] groups = new int[8];
        if (firstDouble >= 0) {
            String leftRaw = ip.substring(0, firstDouble);
            String rightRaw = ip.substring(firstDouble + 2);
            List<Integer> left = expandIpv6Side(leftRaw, false);
            List<Integer> right = expandIpv6Side(rightRaw, true);
            if (left == null || right == null) {
                return null;
            }
            int missing = 8 - (left.size() + right.size());
            if (missing < 1) {
                return null;
            }
            int idx = 0;
            for (int v : left) {
                groups[idx++] = v;
            }
            for (int i = 0; i < missing; i++) {
                groups[idx++] = 0;
            }
            for (int v : right) {
                groups[idx++] = v;
            }
        } else {
            List<Integer> parsed = expandIpv6Side(ip, true);
            if (parsed == null || parsed.size() != 8) {
                return null;
            }
            for (int i = 0; i < 8; i++) {
                groups[i] = parsed.get(i);
            }
        }

        BigInteger out = BigInteger.ZERO;
        for (int g : groups) {
            out = out.shiftLeft(16).or(BigInteger.valueOf(g & 0xFFFF));
        }
        return out;
    }

    private static List<Integer> expandIpv6Side(String side, boolean allowIpv4Tail) {
        if (side.isEmpty()) {
            return List.of();
        }
        String[] tokens = side.split(":", -1);
        List<Integer> hextets = new ArrayList<>(tokens.length + 1);
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (tok.indexOf('.') >= 0) {
                if (!allowIpv4Tail || i != tokens.length - 1) {
                    return null;
                }
                BigInteger v4 = parseIpv4ToBigInt(tok);
                if (v4 == null) {
                    return null;
                }
                long bits = v4.longValue();
                hextets.add((int) ((bits >>> 16) & 0xFFFFL));
                hextets.add((int) (bits & 0xFFFFL));
            } else {
                if (!IPV6_HEXTET_PATTERN.matcher(tok).matches()) {
                    return null;
                }
                hextets.add(Integer.parseInt(tok, 16));
            }
        }
        return hextets;
    }

    /**
     * Classifies a bare (unbracketed, zone-free) IP literal as {@code 4} (IPv4), {@code 6} (IPv6),
     * or {@code 0} (not an IP literal).
     *
     * @param raw candidate bare IP string
     * @return {@code 4}, {@code 6}, or {@code 0}
     */
    public static int classifyIpLiteral(String raw) {
        if (raw == null || raw.isEmpty() || raw.indexOf('%') >= 0
                || raw.indexOf('[') >= 0 || raw.indexOf(']') >= 0) {
            return 0;
        }
        if (parseIpv4ToBigInt(raw) != null) {
            return 4;
        }
        if (parseIpv6ToBigInt(raw) != null) {
            return 6;
        }
        return 0;
    }

    /**
     * Returns {@code true} if a 32-bit unsigned IPv4 address falls inside any non-public SSRF CIDR.
     *
     * @param ip unsigned 32-bit IPv4 integer
     * @return {@code true} if disallowed
     */
    public static boolean isDisallowedIpv4(BigInteger ip) {
        if (ip == null || ip.signum() < 0 || ip.compareTo(MASK_32) > 0) {
            return true;
        }
        for (BigIntCidr cidr : IPV4_DENY_CIDRS) {
            if (ip.and(cidr.mask()).equals(cidr.base())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Allowlist-first IPv6 classifier: returns {@code true} for ANY address outside Global Unicast
     * {@code 2000::/3} or inside any of the 9 special-purpose {@code 2000::/3} subranges.
     *
     * @param ip unsigned 128-bit IPv6 integer
     * @return {@code true} if disallowed
     */
    public static boolean isDisallowedIpv6(BigInteger ip) {
        if (ip == null || ip.signum() < 0 || ip.compareTo(MASK_128) > 0) {
            return true;
        }
        if (!ip.and(IPV6_GLOBAL_UNICAST_CIDR.mask()).equals(IPV6_GLOBAL_UNICAST_CIDR.base())) {
            return true;
        }
        for (BigIntCidr cidr : IPV6_SPECIAL_DENY_CIDRS) {
            if (ip.and(cidr.mask()).equals(cidr.base())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Fail-closed SSRF IP classifier returning {@code true} for any private/reserved/non-public
     * IPv4/IPv6 address, {@code %} zone ID, bracketed IPv4 literal ({@code [1.1.1.1]}), or
     * unparseable input.
     *
     * @param address candidate IP address string
     * @return {@code true} if disallowed
     */
    public static boolean isPrivateOrDisallowedIp(String address) {
        if (address == null || address.isEmpty()) {
            return true;
        }
        String trimmed = address.trim().toLowerCase(Locale.ROOT);
        if (trimmed.isEmpty() || trimmed.indexOf('%') >= 0) {
            return true;
        }
        boolean bracketed = false;
        String clean = trimmed;
        if (clean.startsWith("[") && clean.endsWith("]")) {
            bracketed = true;
            clean = clean.substring(1, clean.length() - 1);
        }
        if (clean.indexOf('[') >= 0 || clean.indexOf(']') >= 0) {
            return true;
        }
        int family = classifyIpLiteral(clean);
        if (family == 4) {
            if (bracketed) {
                return true;
            }
            BigInteger v4 = parseIpv4ToBigInt(clean);
            return v4 == null || isDisallowedIpv4(v4);
        }
        if (family == 6) {
            BigInteger v6 = parseIpv6ToBigInt(clean);
            return v6 == null || isDisallowedIpv6(v6);
        }
        return true;
    }

    /**
     * Returns {@code true} strictly for canonical loopback literals ({@code 127.0.0.1}, {@code ::1},
     * {@code [::1]}, {@code 0:0:0:0:0:0:0:1}, or {@code [0:0:0:0:0:0:0:1]}); rejects
     * {@code [127.0.0.1]}, IPv4-embedded forms, and {@code %} zone identifiers.
     *
     * @param address candidate loopback IP string
     * @return {@code true} if canonical loopback
     */
    public static boolean isCanonicalLoopbackIp(String address) {
        if (address == null) {
            return false;
        }
        String trimmed = address.trim().toLowerCase(Locale.ROOT);
        if (trimmed.isEmpty() || trimmed.indexOf('%') >= 0) {
            return false;
        }
        if ("127.0.0.1".equals(trimmed)) {
            return true;
        }
        String clean = trimmed;
        if (clean.startsWith("[") && clean.endsWith("]")) {
            clean = clean.substring(1, clean.length() - 1);
        }
        if (clean.indexOf('[') >= 0 || clean.indexOf(']') >= 0 || clean.indexOf('.') >= 0) {
            return false;
        }
        BigInteger v6 = parseIpv6ToBigInt(clean);
        return BigInteger.ONE.equals(v6);
    }

    /**
     * Validates a resolved IP address against the SSRF policy.
     *
     * @param address resolved IP address string
     * @param allowLoopbackHttp {@code true} ONLY in local loopback test mode
     */
    public static void assertResolvedIpAllowed(String address, boolean allowLoopbackHttp) {
        if (allowLoopbackHttp) {
            if (!isCanonicalLoopbackIp(address)) {
                throw new SsrfBlockedException("SSRF guard blocked non-loopback IP address in loopback test mode.");
            }
            return;
        }
        if (isPrivateOrDisallowedIp(address)) {
            throw new SsrfBlockedException("SSRF guard blocked connection to non-public IP address.");
        }
    }

    /**
     * Validates an outbound HTTP/HTTPS {@link java.net.URI} against the Paymos SSRF policy.
     *
     * @param uri target URI
     * @param allowLoopbackHttp {@code true} ONLY when canonical loopback HTTP test mode is enabled
     * @param resolver optional custom {@link DnsResolver}
     * @return pinned validated {@link PinnedHostResolution}
     */
    public static PinnedHostResolution validateOutboundUrl(
            java.net.URI uri,
            boolean allowLoopbackHttp,
            DnsResolver resolver
    ) {
        if (uri == null || uri.getHost() == null || uri.getHost().isEmpty()) {
            throw new SsrfBlockedException("SSRF guard blocked URI with missing host.");
        }
        try {
            return resolveAndPinHost(uri.getHost(), allowLoopbackHttp, resolver);
        } catch (UnknownHostException ex) {
            throw new SsrfBlockedException("SSRF guard blocked unresolvable host.");
        }
    }

    /**
     * Validates {@code hostname} against the SSRF policy, resolving DNS records via {@code resolver}
     * (or {@link #systemDnsResolver()} when {@code null}) and verifying EVERY returned IP address.
     *
     * @param hostname target host or IP literal
     * @param allowLoopbackHttp {@code true} ONLY when canonical loopback HTTP test mode is enabled
     * @param resolver optional custom {@link DnsResolver}
     * @return pinned validated {@link PinnedHostResolution}
     * @throws UnknownHostException if DNS resolution fails
     */
    public static PinnedHostResolution resolveAndPinHost(
            String hostname,
            boolean allowLoopbackHttp,
            DnsResolver resolver
    ) throws UnknownHostException {
        if (hostname == null) {
            throw new SsrfBlockedException("SSRF guard blocked null hostname.");
        }
        String trimmed = hostname.trim();
        if (trimmed.isEmpty() || trimmed.indexOf('%') >= 0) {
            throw new SsrfBlockedException("SSRF guard blocked empty host or IPv6 zone identifier.");
        }
        boolean bracketed = false;
        String cleanHost = trimmed;
        if (cleanHost.startsWith("[") && cleanHost.endsWith("]")) {
            bracketed = true;
            cleanHost = cleanHost.substring(1, cleanHost.length() - 1);
        }
        if (cleanHost.indexOf('[') >= 0 || cleanHost.indexOf(']') >= 0) {
            throw new SsrfBlockedException("SSRF guard blocked malformed bracketed hostname.");
        }
        int ipFamily = classifyIpLiteral(cleanHost);
        if (bracketed && ipFamily != 6) {
            throw new SsrfBlockedException("SSRF guard blocked bracketed non-IPv6 address.");
        }
        if (ipFamily == 4 || ipFamily == 6) {
            assertResolvedIpAllowed(cleanHost, allowLoopbackHttp);
            return new PinnedHostResolution(cleanHost, ipFamily);
        }
        if (allowLoopbackHttp && resolver == null && "localhost".equalsIgnoreCase(cleanHost)) {
            return new PinnedHostResolution("127.0.0.1", 4);
        }

        DnsResolver activeResolver = resolver != null ? resolver : systemDnsResolver();
        List<String> records = activeResolver.resolveAll(cleanHost);
        if (records == null || records.isEmpty()) {
            throw new SsrfBlockedException("SSRF guard blocked empty DNS lookup response.");
        }

        PinnedHostResolution selected = null;
        for (String entry : records) {
            if (entry == null || entry.isBlank()) {
                throw new SsrfBlockedException("SSRF guard blocked malformed DNS lookup record.");
            }
            assertResolvedIpAllowed(entry, allowLoopbackHttp);
            String cleanEntry = entry.trim();
            if (cleanEntry.startsWith("[") && cleanEntry.endsWith("]")) {
                cleanEntry = cleanEntry.substring(1, cleanEntry.length() - 1);
            }
            int fam = classifyIpLiteral(cleanEntry);
            if (fam != 4 && fam != 6) {
                throw new SsrfBlockedException("SSRF guard blocked unparseable DNS IP address.");
            }
            if (selected == null) {
                selected = new PinnedHostResolution(cleanEntry, fam);
            }
        }
        if (selected == null) {
            throw new SsrfBlockedException("SSRF guard blocked empty DNS lookup response.");
        }
        return selected;
    }

    private static BigIntCidr makeIpv4Cidr(int a, int b, int c, int d, int prefix) {
        long ipVal = ((long) a << 24) | ((long) b << 16) | ((long) c << 8) | (long) d;
        BigInteger ip = BigInteger.valueOf(ipVal);
        BigInteger mask = prefix == 0
                ? BigInteger.ZERO
                : MASK_32.shiftLeft(32 - prefix).and(MASK_32);
        return new BigIntCidr(ip.and(mask), mask);
    }

    private static BigIntCidr makeIpv6Cidr(String rawIpv6, int prefix) {
        BigInteger ip = parseIpv6ToBigInt(rawIpv6);
        if (ip == null) {
            throw new IllegalStateException("Invalid static IPv6 CIDR base.");
        }
        BigInteger mask = prefix == 0
                ? BigInteger.ZERO
                : MASK_128.shiftLeft(128 - prefix).and(MASK_128);
        return new BigIntCidr(ip.and(mask), mask);
    }
}
