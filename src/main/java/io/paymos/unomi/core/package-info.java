/**
 * Zero-dependency standalone Java 17/21 core library implementing the canonical Paymos Merchant
 * API v1 wire contract, RFC 8259 duplicate-key-rejecting JSON codec, linear-time {@code O(N)}
 * secret redactor, HMAC-SHA256 request signer, DNS-pinned SSRF guard, RFC 9457 Problem Details
 * codec, constant-time dual-secret webhook verifier, binary min-heap replay store, and monotonic
 * 9-state invoice reconciler.
 *
 * <p>This package has zero compile-time or runtime imports on Apache Unomi or OSGi APIs and can
 * be used directly in standalone JVM services as well as inside an Apache Karaf / Unomi bundle.
 */
package io.paymos.unomi.core;
