package io.paymos.unomi.core;

/**
 * Functional supplier resolving a Paymos signing secret ({@code whsec_*} or {@code sk_*})
 * dynamically at verification or signing time without storing plaintext credentials in static fields.
 */
@FunctionalInterface
public interface PaymosSecretSupplier {

    /**
     * Resolves the current signing secret string, or {@code null} when unconfigured.
     *
     * @return current signing secret or {@code null}
     */
    String get();

    /**
     * Alias for {@link #get()} returning the current signing secret.
     *
     * @return current signing secret or {@code null}
     */
    default String getSecret() {
        return get();
    }

    /**
     * Creates a supplier returning a constant secret value.
     *
     * @param secret signing secret value (may be {@code null})
     * @return secret supplier returning {@code secret}
     */
    static PaymosSecretSupplier of(String secret) {
        return () -> secret;
    }
}
