package io.paymos.unomi.core;

/**
 * Two-stage webhook replay protection store ({@link #begin(String, long)},
 * {@link #complete(String, String, long)}, {@link #release(String, String)}) keyed on
 * environment-partitioned keys ({@code <live|sandbox>:<event_id>}).
 */
public interface PaymosReplayStore {

    /** Acquisition outcome status for {@link #begin(String, long)}. */
    enum BeginStatus {
        /** Lease acquired by this worker; caller owns {@code leaseToken}. */
        ACQUIRED,
        /** Another worker currently holds an active non-expired in-flight lease. */
        IN_FLIGHT,
        /** Event has already been durably marked processed. */
        PROCESSED,
        /** Store capacity is saturated by active in-flight leases. */
        SATURATED
    }

    /**
     * Outcome of {@link #begin(String, long)}.
     *
     * @param accepted {@code true} iff a new in-flight lease was acquired
     * @param status acquisition status
     * @param leaseToken cryptographically random 128-bit lease ownership token when {@code accepted == true}, else {@code null}
     */
    record BeginResult(boolean accepted, BeginStatus status, String leaseToken) {
        /**
         * Creates an acquired lease result.
         *
         * @param leaseToken 128-bit hex lease token
         * @return acquired {@link BeginResult}
         */
        public static BeginResult acquired(String leaseToken) {
            return new BeginResult(true, BeginStatus.ACQUIRED, leaseToken);
        }

        /**
         * Creates a rejected lease result.
         *
         * @param status rejection status ({@code IN_FLIGHT}, {@code PROCESSED}, or {@code SATURATED})
         * @return rejected {@link BeginResult}
         */
        public static BeginResult rejected(BeginStatus status) {
            return new BeginResult(false, status, null);
        }
    }

    /**
     * Attempts to acquire an in-flight lease for {@code replayKey} at {@code nowSeconds}.
     *
     * @param replayKey environment-partitioned replay key ({@code <live|sandbox>:<event_id>})
     * @param nowSeconds current Unix epoch seconds
     * @return structured {@link BeginResult}
     */
    BeginResult begin(String replayKey, long nowSeconds);

    /**
     * Promotes an active in-flight lease owned by {@code leaseToken} to {@code PROCESSED}.
     *
     * @param replayKey environment-partitioned replay key
     * @param leaseToken lease ownership token returned by {@link #begin(String, long)}
     * @param nowSeconds current Unix epoch seconds
     * @return {@code true} if the lease matched and transitioned to {@code PROCESSED}
     */
    boolean complete(String replayKey, String leaseToken, long nowSeconds);

    /**
     * Releases an active in-flight lease owned by {@code leaseToken} on pre-commit failure so
     * delivery can be safely retried without clobbering another worker's lease.
     *
     * @param replayKey environment-partitioned replay key
     * @param leaseToken lease ownership token returned by {@link #begin(String, long)}
     * @return {@code true} if an active matching lease was released
     */
    boolean release(String replayKey, String leaseToken);
}
