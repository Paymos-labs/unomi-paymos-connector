package io.paymos.unomi.core;

import java.util.Objects;

/**
 * Scrubbed runtime exceptions for Paymos Merchant API HTTP errors, domain state violations,
 * and cross-environment ({@code live} vs. {@code sandbox}) partition conflicts.
 */
public class PaymosApiException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** Scrubbed RFC 9457 problem details payload. */
    private final transient PaymosProblemDetails problemDetails;
    /** Optional {@code Retry-After} delay in seconds. */
    private final Long retryAfterSeconds;

    /**
     * Creates a {@link PaymosApiException} backed by scrubbed RFC 9457 {@link PaymosProblemDetails}.
     *
     * @param problemDetails scrubbed problem details
     * @param retryAfterSeconds optional {@code Retry-After} delay in seconds
     */
    public PaymosApiException(PaymosProblemDetails problemDetails, Long retryAfterSeconds) {
        super(Objects.requireNonNull(problemDetails, "problemDetails").toSafeSummary());
        this.problemDetails = problemDetails;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    /**
     * Creates a {@link PaymosApiException} without a {@code Retry-After} header.
     *
     * @param problemDetails scrubbed problem details
     */
    public PaymosApiException(PaymosProblemDetails problemDetails) {
        this(problemDetails, null);
    }

    /**
     * Creates a scrubbed {@link PaymosApiException} from status, code, detail, and optional trace ID.
     *
     * @param status HTTP status code ({@code 400..599})
     * @param code machine-readable error code
     * @param detail diagnostic detail message (scrubbed)
     * @param traceId optional trace ID
     */
    public PaymosApiException(int status, String code, String detail, String traceId) {
        this(PaymosProblemDetails.localError(
                Math.max(400, Math.min(599, status)), code, null, detail), null);
    }

    /**
     * Creates a scrubbed {@link PaymosApiException} with an underlying cause.
     *
     * @param status HTTP status code ({@code 400..599})
     * @param code machine-readable error code
     * @param detail diagnostic detail message (scrubbed)
     * @param traceId optional trace ID
     * @param cause underlying cause
     */
    public PaymosApiException(int status, String code, String detail, String traceId, Throwable cause) {
        super(PaymosProblemDetails.localError(
                Math.max(400, Math.min(599, status)), code, null, detail).toSafeSummary(), cause);
        this.problemDetails = PaymosProblemDetails.localError(
                Math.max(400, Math.min(599, status)), code, null, detail);
        this.retryAfterSeconds = null;
    }

    /**
     * Returns the scrubbed RFC 9457 {@link PaymosProblemDetails}.
     *
     * @return problem details
     */
    public PaymosProblemDetails problemDetails() {
        return problemDetails;
    }

    /**
     * Returns the HTTP status code.
     *
     * @return HTTP status code
     */
    public int status() {
        return problemDetails.status();
    }

    /**
     * Returns the machine-readable error code, or {@code null}.
     *
     * @return error code
     */
    public String code() {
        return problemDetails.code();
    }

    /**
     * Returns the optional {@code Retry-After} delay in seconds.
     *
     * @return retry-after seconds or {@code null}
     */
    public Long retryAfterSeconds() {
        return retryAfterSeconds;
    }

    /** Runtime exception thrown when an invoice or resource violates Paymos state invariants. */
    public static final class PaymosStateException extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates a {@link PaymosStateException}.
         *
         * @param message safe diagnostic message
         */
        public PaymosStateException(String message) {
            super(message);
        }
    }

    /** Runtime exception thrown when a {@code live} resource collides with a {@code sandbox} partition or vice versa. */
    public static final class PaymosPartitionConflictException extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        /** Colliding resource identifier. */
        private final String resourceId;
        /** Expected {@code is_test} environment flag. */
        private final boolean expectedIsTest;
        /** Observed {@code is_test} environment flag. */
        private final boolean actualIsTest;

        /**
         * Creates a {@link PaymosPartitionConflictException}.
         *
         * @param resourceId colliding resource identifier
         * @param expectedIsTest expected environment test flag
         * @param actualIsTest observed environment test flag
         */
        public PaymosPartitionConflictException(String resourceId, boolean expectedIsTest, boolean actualIsTest) {
            super("Environment partition conflict for resource '" + PaymosRedactor.sanitizeForDisplay(resourceId)
                    + "': expected " + (expectedIsTest ? "sandbox" : "live")
                    + " but received " + (actualIsTest ? "sandbox" : "live") + ".");
            this.resourceId = resourceId;
            this.expectedIsTest = expectedIsTest;
            this.actualIsTest = actualIsTest;
        }

        /**
         * Returns the colliding resource identifier.
         *
         * @return resource identifier
         */
        public String resourceId() {
            return resourceId;
        }

        /**
         * Returns the expected {@code is_test} flag.
         *
         * @return expected {@code is_test}
         */
        public boolean expectedIsTest() {
            return expectedIsTest;
        }

        /**
         * Returns the actual {@code is_test} flag.
         *
         * @return actual {@code is_test}
         */
        public boolean actualIsTest() {
            return actualIsTest;
        }
    }
}
