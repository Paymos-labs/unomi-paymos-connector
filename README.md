# Apache Unomi Connector for Paymos

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-17%20%7C%2021-orange.svg)](pom.xml)
[![Apache Unomi](https://img.shields.io/badge/Apache%20Unomi-2.x%20%7C%203.x-brightgreen.svg)](https://unomi.apache.org/)

Apache-2.0 licensed Java 17/21 OSGi bundle and standalone zero-runtime-dependency core library connecting [Paymos](https://paymos.io/) custodial crypto payments, Payment Channels, payouts, and verified webhooks with [Apache Unomi](https://unomi.apache.org/) Customer Data Platform (CDP) profiles, events, and conversion rules.

## Features

- **Genuine Apache Unomi 2.x/3.x OSGi Plugin (`Bundle-SymbolicName: io.paymos.unomi.connector`):**
  - `OSGI-INF/blueprint/blueprint.xml` registers `PaymosRecordPaymentActionExecutor` (`org.apache.unomi.api.actions.ActionExecutor`) under `actionExecutorId=paymosRecordPaymentAction`.
  - `META-INF/cxs/actions/paymosRecordPaymentAction.json` defines the `paymosRecordPaymentAction` Unomi action type.
  - `META-INF/cxs/rules/paymosConversionRule.json` triggers `paymosRecordPaymentAction` automatically on incoming `paymosPayment` events.
  - `META-INF/cxs/properties/profiles/paymos/*.json` registers all 24 Paymos profile property types covering invoices, late payments, Payment Channel deposits, withdrawals, refunds, and isolated `paymosSandbox*` telemetry.
- **Strict Live vs. Sandbox (`is_test`) Partition Isolation:**
  - Live webhook ingress rejects sandbox deliveries (`is_test = true`) with RFC 9457 HTTP `403` before touching the replay store.
  - `PaymosRecordPaymentActionExecutor` never mutates live conversion counters (`paymosPaidCount`, `paymosLastInvoiceId`, `paymosLastPaymentStatus`) from sandbox events; optional sandbox telemetry is strictly isolated to `paymosSandbox*` properties.
- **Zero Secrets in Unomi Profiles & Events:**
  - API keys (`pk_*`, `rk_*`), signing secrets (`sk_*`), webhook signing secrets (`whsec_*`), raw authorization headers, wallet addresses, and raw webhook JSON bodies are never written to Unomi `Profile`, `Event`, or `CustomItem` properties.
- **Hardened Webhook Ingress (`PaymosWebhookIngressHandler`):**
  - Exact pre-body HTTP preflight (`405 -> 413 -> 415 -> 400`) with `Connection: close` before reading a single byte of the body stream.
  - Branchless constant-time dual-secret HMAC-SHA256 verification (`X-Webhook-Signature: t=<unix>,v1=<hex>`).
  - Binary min-heap two-stage `InMemoryReplayStore` (`nowSeconds >= 0`).
  - Monotonic 9-state invoice reconciliation suppressing stale/regressive webhooks before dispatching Unomi conversion events.
  - Scrubbed RFC 9457 `503 Service Unavailable` + `Retry-After: 5` on downstream handler failures.
- **Standalone Zero-Runtime-Dependency Core (`io.paymos.unomi.core`):**
  - Usable cleanly outside Apache Karaf / OSGi with zero third-party runtime dependencies.
  - Complete Paymos Merchant API v1 `PaymosClient` (invoices, `confirm-payment`, cancellations with required `reason`, Payment Channels, confirmed channel deposit polling feed with `confirmed_from` auto-resending and paired `blocked`, Payout-only `GET /v1/balances` and withdrawals with TRON Base58Check / EVM / TON / Solana validation, server-calculated refunds with strict Gregorian + sub-second RFC 3339 date filters, and all 4 Sandbox simulators).
  - Strict RFC 8259 duplicate-key-rejecting `PaymosJson`, `O(N)` `PaymosRedactor`, `PaymosSigner`, DNS-pinned `PaymosSsrfGuard` (IPv4 denylist + IPv6 `2000::/3` allowlist-first), `PaymosCheckoutUrl`, `PaymosProblemDetails`, and `PaymosCatalog`.

## Installation

### Apache Unomi / Apache Karaf OSGi Deployment

1. Build the OSGi bundle JAR:

```bash
mvn -B clean verify
```

2. Deploy `target/unomi-paymos-connector-1.0.0.jar` into Apache Unomi's Karaf `deploy/` directory (or via Karaf console):

```text
karaf@root()> bundle:install -s file:/path/to/unomi-paymos-connector-1.0.0.jar
```

Apache Unomi automatically loads `OSGI-INF/blueprint/blueprint.xml`, registers `paymosRecordPaymentAction`, activates `paymosConversionRule`, and registers the Paymos profile property definitions.

### Maven Dependency

```xml
<dependency>
    <groupId>io.paymos</groupId>
    <artifactId>unomi-paymos-connector</artifactId>
    <version>1.0.0</version>
</dependency>
```

> `org.apache.unomi:unomi-api` is declared with `<scope>provided</scope>`, keeping the connector JAR free of bundled third-party runtime dependencies.

## Quick Start

### 1. Receive Verified Paymos Webhooks into Apache Unomi

```java
import io.paymos.unomi.PaymosWebhookIngressHandler;
import io.paymos.unomi.PaymosWebhookIngressHandler.HttpRequestView;
import io.paymos.unomi.PaymosWebhookIngressHandler.HttpResponseView;
import io.paymos.unomi.PaymosWebhookIngressHandler.UnomiEventDispatcher;
import org.apache.unomi.api.services.EventService;
import org.apache.unomi.api.services.ProfileService;

EventService eventService = ...; // injected from Apache Unomi OSGi container
ProfileService profileService = ...;

PaymosWebhookIngressHandler ingress = PaymosWebhookIngressHandler
        .builder(UnomiEventDispatcher.fromEventService(eventService))
        .sandbox(false) // live production partition (rejects is_test=true with HTTP 403)
        .primarySecretSupplier(() -> System.getenv("PAYMOS_WEBHOOK_SECRET"))
        .secondarySecretSupplier(() -> System.getenv("PAYMOS_WEBHOOK_SECRET_PREVIOUS"))
        .unomiScope("storefront")
        .profileResolver(verified -> {
            Object orderObj = verified.data().get("order");
            if (orderObj instanceof java.util.Map<?, ?> m && m.get("client_id") instanceof String clientId) {
                return profileService.load(clientId);
            }
            return null;
        })
        .build();

HttpResponseView response = ingress.handle(new HttpRequestView(method, rawRequestUri, headers, () -> bodyStream));
```

### 2. Standalone Paymos Merchant API v1 Client (`io.paymos.unomi.core`)

```java
import io.paymos.unomi.core.PaymosClient;
import io.paymos.unomi.core.PaymosInvoiceReconciler;
import java.util.Map;

try (PaymosClient client = PaymosClient.builder()
        .credentials(System.getenv("PAYMOS_API_KEY"), System.getenv("PAYMOS_API_SECRET"))
        .defaultProjectId(System.getenv("PAYMOS_PROJECT_ID"))
        .build()) {

    PaymosClient.TimeResponse serverTime = client.getTime();
    PaymosInvoiceReconciler.InvoiceState invoice = client.createInvoice(Map.of(
            "amount", "49.99",
            "currency", "USD",
            "external_order_id", "order-2026-1001",
            "client_id", "unomi-profile-42"
    ));
    System.out.println("Checkout URL: " + invoice.hostedCheckoutUrl() + " @ " + serverTime.serverTime());
}
```

## Supported Currencies & Networks

- **4 Stablecoins** (2 invoice decimal places): `USDT`, `USDC`, `USD1`, `DAI`
- **Gold-backed Asset** (6 invoice decimal places, `ERC20`-only): `XAUT`
- **45 ISO 4217 Fiat Currencies** (`0`, `2`, or `3` decimal places; fiat invoices never specify a pre-selected `network`)
- **13 Invoice Deposit Networks:** `TRC20` (`728126428`), `ERC20` (`1`), `BEP20` (`56`), `POLYGON` (`137`), `ARBITRUM` (`42161`), `OPTIMISM` (`10`), `BASE` (`8453`), `TON` (`-239`), `AVAX` (`43114`), `SOL` (`-2`), `NEAR` (`-15`, deposit-only), `SUI` (`-21`, deposit-only), `PLASMA` (`9745`)
- **11 Payment Channel & Withdrawal Networks:** all deposit networks except deposit-only `NEAR` and `SUI`
- **Single Shared API Origin:** `https://api.paymos.io` (Production vs. Sandbox selected strictly by API key prefix `pk_live_*`/`rk_live_*` vs. `pk_test_*`/`rk_test_*`)

## Building & Verification

```bash
mvn -B -V clean verify javadoc:javadoc
```

Verified on Temurin JDK 17 and JDK 21 with `-release 17 -Xlint:all -Werror` and strict `<doclint>all</doclint>`, covering all 20 conformance vectors in `src/test/resources/fixtures/contract.json`.

## Resources

- [Paymos Homepage](https://paymos.io/)
- [Paymos Documentation](https://paymos.io/docs)
- [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- [Apache Unomi](https://unomi.apache.org/)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
