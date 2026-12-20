package io.paymos.unomi.core;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.PriorityQueue;

/**
 * Thread-safe, bounded, binary min-heap {@code O(log N)} amortized TTL two-stage
 * {@link PaymosReplayStore} keyed on {@code <live|sandbox>:<event_id>}.
 *
 * <p>Handles out-of-order {@code nowSeconds} cleanly via ascending {@code expiresAtSeconds}
 * binary min-heaps, NEVER evicts active in-flight leases, generates 128-bit CSPRNG hex lease
 * tokens, and enforces strict lease ownership on {@link #complete(String, String, long)} and
 * {@link #release(String, String)}.
 */
public final class InMemoryReplayStore implements PaymosReplayStore {

    /** Default maximum total tracked keys ({@code 10_000}). */
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    /** Default processed-event deduplication TTL in seconds (24 hours). */
    public static final long DEFAULT_PROCESSED_TTL_SECONDS = 86_400L;

    /** Default in-flight lease TTL in seconds (60 seconds). */
    public static final long DEFAULT_IN_FLIGHT_TTL_SECONDS = 60L;

    /** Maximum permitted TTL in seconds (30 days). */
    public static final long MAX_TTL_SECONDS = 2_592_000L;

    private static final HexFormat LOWER_HEX = HexFormat.of();

    private record InFlightEntry(long expiresAtSeconds, String token, long seq) {
    }

    private record ProcessedEntry(long expiresAtSeconds, long seq) {
    }

    private record HeapNode(String key, long expiresAtSeconds, long seq) implements Comparable<HeapNode> {
        @Override
        public int compareTo(HeapNode other) {
            int cmp = Long.compare(this.expiresAtSeconds, other.expiresAtSeconds);
            return cmp != 0 ? cmp : Long.compare(this.seq, other.seq);
        }
    }

    private final Map<String, InFlightEntry> inFlight = new HashMap<>();
    private final Map<String, ProcessedEntry> processed = new HashMap<>();
    private final PriorityQueue<HeapNode> inFlightHeap = new PriorityQueue<>();
    private final PriorityQueue<HeapNode> processedHeap = new PriorityQueue<>();
    private final int maxEntries;
    private final long processedTtlSeconds;
    private final long inFlightTtlSeconds;
    private final SecureRandom secureRandom;
    private long seq = 0L;

    /**
     * Creates an {@link InMemoryReplayStore} with default bounds (10,000 entries, 24h processed TTL, 60s lease TTL).
     */
    public InMemoryReplayStore() {
        this(DEFAULT_MAX_ENTRIES, DEFAULT_PROCESSED_TTL_SECONDS, DEFAULT_IN_FLIGHT_TTL_SECONDS, new SecureRandom());
    }

    /**
     * Creates a configured {@link InMemoryReplayStore}.
     *
     * @param maxEntries maximum total active + processed keys ({@code >= 1})
     * @param processedTtlSeconds processed deduplication retention TTL in seconds ({@code 1..2592000})
     * @param inFlightTtlSeconds in-flight lease TTL in seconds ({@code 1..2592000})
     */
    public InMemoryReplayStore(int maxEntries, long processedTtlSeconds, long inFlightTtlSeconds) {
        this(maxEntries, processedTtlSeconds, inFlightTtlSeconds, new SecureRandom());
    }

    /**
     * Creates a configured {@link InMemoryReplayStore} with explicit CSPRNG.
     *
     * @param maxEntries maximum total active + processed keys ({@code >= 1})
     * @param processedTtlSeconds processed deduplication retention TTL in seconds ({@code 1..2592000})
     * @param inFlightTtlSeconds in-flight lease TTL in seconds ({@code 1..2592000})
     * @param secureRandom CSPRNG for 128-bit lease tokens
     */
    public InMemoryReplayStore(
            int maxEntries,
            long processedTtlSeconds,
            long inFlightTtlSeconds,
            SecureRandom secureRandom
    ) {
        if (maxEntries < 1 || maxEntries > 5_000_000) {
            throw new IllegalArgumentException("maxEntries must be between 1 and 5000000.");
        }
        if (processedTtlSeconds < 1L || processedTtlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("processedTtlSeconds must be between 1 and " + MAX_TTL_SECONDS + ".");
        }
        if (inFlightTtlSeconds < 1L || inFlightTtlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("inFlightTtlSeconds must be between 1 and " + MAX_TTL_SECONDS + ".");
        }
        this.maxEntries = maxEntries;
        this.processedTtlSeconds = processedTtlSeconds;
        this.inFlightTtlSeconds = inFlightTtlSeconds;
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
    }

    /**
     * Formats the canonical environment-partitioned replay key ({@code live:<event_id>} or {@code sandbox:<event_id>}).
     *
     * @param isTest {@code true} for sandbox, {@code false} for live production
     * @param eventId canonical webhook {@code event_id}
     * @return partitioned replay key
     */
    public static String formatReplayKey(boolean isTest, String eventId) {
        String safeId = PaymosCheckoutUrl.validateSafeIdentifier(eventId, "event_id");
        return (isTest ? "sandbox:" : "live:") + safeId;
    }

    @Override
    public synchronized BeginResult begin(String replayKey, long nowSeconds) {
        validateKey(replayKey);
        validateNow(nowSeconds);
        purgeExpired(nowSeconds);

        ProcessedEntry existingProcessed = processed.get(replayKey);
        if (existingProcessed != null) {
            if (existingProcessed.expiresAtSeconds() > nowSeconds) {
                return BeginResult.rejected(BeginStatus.PROCESSED);
            }
            processed.remove(replayKey);
        }

        InFlightEntry existingFlight = inFlight.get(replayKey);
        if (existingFlight != null) {
            if (existingFlight.expiresAtSeconds() > nowSeconds) {
                return BeginResult.rejected(BeginStatus.IN_FLIGHT);
            }
            inFlight.remove(replayKey);
        }

        while (inFlight.size() + processed.size() >= maxEntries) {
            if (!evictOldestProcessed()) {
                return BeginResult.rejected(BeginStatus.SATURATED);
            }
        }

        String token = generateLeaseToken();
        long expiresAt = saturatingAdd(nowSeconds, inFlightTtlSeconds);
        long mySeq = ++seq;
        inFlight.put(replayKey, new InFlightEntry(expiresAt, token, mySeq));
        inFlightHeap.offer(new HeapNode(replayKey, expiresAt, mySeq));
        compactHeapsIfNeeded();
        return BeginResult.acquired(token);
    }

    @Override
    public synchronized boolean complete(String replayKey, String leaseToken, long nowSeconds) {
        validateKey(replayKey);
        validateNow(nowSeconds);
        if (leaseToken == null || leaseToken.isEmpty()) {
            return false;
        }
        purgeExpired(nowSeconds);

        InFlightEntry entry = inFlight.get(replayKey);
        if (entry == null || !entry.token().equals(leaseToken)) {
            return false;
        }
        inFlight.remove(replayKey);
        long expiresAt = saturatingAdd(nowSeconds, processedTtlSeconds);
        long mySeq = ++seq;
        processed.put(replayKey, new ProcessedEntry(expiresAt, mySeq));
        processedHeap.offer(new HeapNode(replayKey, expiresAt, mySeq));
        compactHeapsIfNeeded();
        return true;
    }

    @Override
    public synchronized boolean release(String replayKey, String leaseToken) {
        if (replayKey == null || replayKey.isEmpty() || leaseToken == null || leaseToken.isEmpty()) {
            return false;
        }
        InFlightEntry entry = inFlight.get(replayKey);
        if (entry == null || !entry.token().equals(leaseToken)) {
            return false;
        }
        inFlight.remove(replayKey);
        compactHeapsIfNeeded();
        return true;
    }

    /**
     * Returns the current number of active in-flight leases (primarily for diagnostics and tests).
     *
     * @return active in-flight lease count
     */
    public synchronized int inFlightCount() {
        return inFlight.size();
    }

    /**
     * Returns the current number of tracked processed keys (primarily for diagnostics and tests).
     *
     * @return processed key count
     */
    public synchronized int processedCount() {
        return processed.size();
    }

    private void purgeExpired(long nowSeconds) {
        while (!inFlightHeap.isEmpty()) {
            HeapNode top = inFlightHeap.peek();
            InFlightEntry cur = inFlight.get(top.key());
            if (cur == null || cur.seq() != top.seq()) {
                inFlightHeap.poll();
                continue;
            }
            if (top.expiresAtSeconds() <= nowSeconds) {
                inFlightHeap.poll();
                inFlight.remove(top.key());
                continue;
            }
            break;
        }
        while (!processedHeap.isEmpty()) {
            HeapNode top = processedHeap.peek();
            ProcessedEntry cur = processed.get(top.key());
            if (cur == null || cur.seq() != top.seq()) {
                processedHeap.poll();
                continue;
            }
            if (top.expiresAtSeconds() <= nowSeconds) {
                processedHeap.poll();
                processed.remove(top.key());
                continue;
            }
            break;
        }
    }

    private boolean evictOldestProcessed() {
        while (!processedHeap.isEmpty()) {
            HeapNode top = processedHeap.poll();
            ProcessedEntry cur = processed.get(top.key());
            if (cur != null && cur.seq() == top.seq()) {
                processed.remove(top.key());
                return true;
            }
        }
        return false;
    }

    private void compactHeapsIfNeeded() {
        if (inFlightHeap.size() > Math.max(64, inFlight.size() * 4)) {
            inFlightHeap.clear();
            for (Map.Entry<String, InFlightEntry> e : inFlight.entrySet()) {
                inFlightHeap.offer(new HeapNode(e.getKey(), e.getValue().expiresAtSeconds(), e.getValue().seq()));
            }
        }
        if (processedHeap.size() > Math.max(64, processed.size() * 4)) {
            processedHeap.clear();
            for (Map.Entry<String, ProcessedEntry> e : processed.entrySet()) {
                processedHeap.offer(new HeapNode(e.getKey(), e.getValue().expiresAtSeconds(), e.getValue().seq()));
            }
        }
    }

    private String generateLeaseToken() {
        byte[] bytes = new byte[16];
        secureRandom.nextBytes(bytes);
        return LOWER_HEX.formatHex(bytes);
    }

    private static void validateKey(String replayKey) {
        if (replayKey == null || replayKey.isBlank() || replayKey.length() > 256
                || PaymosRedactor.containsControlChar(replayKey)
                || PaymosRedactor.containsUnpairedSurrogate(replayKey)) {
            throw new IllegalArgumentException("replayKey must be a clean non-blank identifier.");
        }
    }

    private static void validateNow(long nowSeconds) {
        if (nowSeconds < 0L || nowSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException("nowSeconds must be between 0 and " + PaymosCatalog.MAX_UNIX_TIMESTAMP + ".");
        }
    }

    private static long saturatingAdd(long a, long b) {
        long res = a + b;
        return ((a ^ res) & (b ^ res)) < 0L ? Long.MAX_VALUE : res;
    }
}
