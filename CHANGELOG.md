# Changelog

All notable changes to `io.paymos:unomi-paymos-connector` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Apache Unomi 2.x/3.x OSGi bundle (`Bundle-SymbolicName: io.paymos.unomi.connector`) with `OSGI-INF/blueprint/blueprint.xml`, `META-INF/cxs/actions/paymosRecordPaymentAction.json`, `META-INF/cxs/rules/paymosConversionRule.json`, and Paymos profile property definitions under `META-INF/cxs/properties/profiles/paymos/`.
- `PaymosRecordPaymentActionExecutor` implementing `org.apache.unomi.api.actions.ActionExecutor` with monotonic `paymosUpdatedAt`, idempotent conversion counting, live vs. sandbox (`is_test`) partition isolation, and zero-secret profile sanitization.
- `PaymosUnomiEventMapper` mapping verified Paymos webhook events (invoices, payment channel deposits, withdrawals, refunds) to canonical `paymosPayment` Apache Unomi `Event` and `CustomItem` records.
- `PaymosWebhookIngressHandler` with exact `405 -> 413 -> 415 -> 400` pre-body preflight, `Connection: close`, strict raw UTF-8 framing, constant-time dual-secret HMAC-SHA256 verification, `403` environment isolation before replay admission, binary min-heap `InMemoryReplayStore` (`nowSeconds >= 0`), stale-event suppression, and scrubbed RFC 9457 `503` + `Retry-After: 5` on downstream failures.
- Standalone zero-runtime-dependency `io.paymos.unomi.core` package covering the full Paymos Merchant API v1 client, strict RFC 8259 duplicate-key-rejecting `PaymosJson`, `O(N)` `PaymosRedactor`, `PaymosSigner`, `PaymosSsrfGuard`, `PaymosCheckoutUrl`, `PaymosProblemDetails`, `PaymosCatalog`, `PaymosWebhookVerifier`, and `PaymosInvoiceReconciler` verified against all 20 conformance vectors in `contract.json`.
