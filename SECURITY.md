# Security Policy

## Supported Versions

Security fixes are released for the latest `1.x` release of `io.paymos:unomi-paymos-connector`.

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Affected version (`io.paymos:unomi-paymos-connector`) and Apache Unomi / JVM version
- Minimal reproduction steps or failing test vector
- Expected vs. observed security impact

We acknowledge reports within 2 business days and coordinate a patched release before public disclosure.

## Security Guarantees

- **Zero secrets in Apache Unomi profiles or events:** API keys (`pk_*`, `rk_*`), signing secrets (`sk_*`), webhook signing secrets (`whsec_*`), raw authorization headers, wallet private keys, and raw webhook bodies are never written to Unomi `Profile` or `Event` properties.
- **Strict Live vs. Sandbox (`is_test`) partition isolation:** Sandbox webhook deliveries (`is_test = true`) are rejected with HTTP `403` on live endpoints before touching the replay store, and `PaymosRecordPaymentActionExecutor` never mutates live conversion counters from sandbox events.
- **Constant-time dual-secret webhook verification:** `X-Webhook-Signature` (`t=<unix>,v1=<hex>`) is verified in branchless constant time across active and rotating secrets with strict replay protection (`InMemoryReplayStore` binary min-heap).
- **SSRF & transport hardening:** `PaymosClient` locks outbound requests to `https://api.paymos.io` (with explicit loopback-only opt-in for local automated tests), disables ambient JVM proxy inheritance (`ProxySelector.of(null)`) and HTTP redirects (`Redirect.NEVER`), validates DNS resolution via `PaymosSsrfGuard` (IPv4 denylist + IPv6 `2000::/3` allowlist-first), and enforces a wall-clock timeout and 1 MiB response cap.
- **Scrubbed RFC 9457 Problem Details:** Error responses never echo raw exception messages, stack traces, or credentials.
