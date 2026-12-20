package io.paymos.unomi.core;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Immutable Paymos Merchant API v1 canonical domain catalog: 45 ISO 4217 fiat currencies
 * ({@code 0}/{@code 2}/{@code 3} dp), 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1},
 * {@code DAI}; 2 dp) strictly separated from gold-backed {@code XAUT} ({@code ERC20}-only, 6 dp),
 * 13 mainnet invoice deposit networks vs. 11 Payment Channel and withdrawal networks
 * ({@code NEAR} and {@code SUI} are deposit-only), exact signed {@code chain_id} catalog and
 * coupled {@code (network, chain_id)} validation, 9 strict lowercase wire invoice statuses,
 * 7 withdrawal statuses, 3 Payment Channel statuses, 3 deposit statuses, 18 webhook event types,
 * and pure zero-dependency EVM / TRON Base58Check / TON CRC16-CCITT / Solana Base58 destination
 * address validation.
 */
public final class PaymosCatalog {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Alias for {@link #API_BASE_URL}. */
    public static final String DEFAULT_API_BASE_URL = API_BASE_URL;

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard origin. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical Hosted Checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical short Hosted Checkout URL prefix ({@code https://pay.paymos.io/i/{invoice_id}}). */
    public static final String SHORT_CHECKOUT_BASE_URL = "https://pay.paymos.io/i/";

    /** Canonical Paymos RFC 9457 error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Unsigned public system-time endpoint path. */
    public static final String TIME_PATH = "/v1/time";

    /** Library semantic version matching {@code pom.xml}. */
    public static final String LIBRARY_VERSION = "1.0.0";

    /** Canonical User-Agent header value (prefixed with {@code paymos-} per contract). */
    public static final String USER_AGENT = "paymos-unomi-connector/" + LIBRARY_VERSION;

    /** Maximum positive Unix timestamp in seconds accepted by request signing and webhooks (12 digits). */
    public static final long MAX_UNIX_TIMESTAMP = 999_999_999_999L;

    /** Maximum Unix timestamp accepted by list query range filters ({@code 9999-12-31T23:59:59Z}). */
    public static final long MAX_LIST_UNIX_TIMESTAMP = 253_402_300_799L;

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final int DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;

    /** Minimum allowed webhook replay tolerance window in seconds. */
    public static final int MIN_WEBHOOK_TOLERANCE_SECONDS = 0;

    /** Maximum allowed webhook replay tolerance window in seconds (1 hour). */
    public static final int MAX_WEBHOOK_TOLERANCE_SECONDS = 3_600;

    /** Hard ceiling for raw webhook payload and HTTP response bodies in bytes (1 MiB). */
    public static final int MAX_PAYLOAD_BYTES = 1024 * 1024;

    /** Alias for {@link #MAX_PAYLOAD_BYTES} for inbound webhook bodies (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = MAX_PAYLOAD_BYTES;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_WEBHOOK_HEADER_BYTES = 4096;

    /** Maximum {@code v1} signatures accepted in a single {@code X-Webhook-Signature} header. */
    public static final int MAX_WEBHOOK_SIGNATURES = 8;

    /** Maximum simultaneous webhook signing secrets supported during rotation. */
    public static final int MAX_ROTATION_SECRETS = 4;

    /** Signed chain ID for Tron mainnet ({@code 728126428}). */
    public static final long CHAIN_ID_TRC20 = 728_126_428L;

    /** Signed chain ID for TON mainnet ({@code -239}). */
    public static final long CHAIN_ID_TON = -239L;

    /** Signed chain ID for TON testnet ({@code -3}, strictly rejected when {@code is_test == false}). */
    public static final long CHAIN_ID_TON_TESTNET = -3L;

    /** Signed chain ID for Solana mainnet ({@code -2}). */
    public static final long CHAIN_ID_SOL = -2L;

    /** Signed chain ID for NEAR mainnet ({@code -15}, deposit-only). */
    public static final long CHAIN_ID_NEAR = -15L;

    /** Signed chain ID for Sui mainnet ({@code -21}, deposit-only). */
    public static final long CHAIN_ID_SUI = -21L;

    private static final Pattern STRICT_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");
    private static final Pattern EVM_ADDRESS_PATTERN = Pattern.compile("\\A0x[0-9a-fA-F]{40}\\z");
    private static final Pattern TRON_ADDRESS_PATTERN = Pattern.compile("\\AT[1-9A-HJ-NP-Za-km-z]{33}\\z");
    private static final Pattern TON_RAW_ADDRESS_PATTERN = Pattern.compile("\\A0:[0-9a-fA-F]{64}\\z");
    private static final Pattern TON_ANY_WORKCHAIN_PATTERN = Pattern.compile("\\A-?[0-9]+:.*\\z");
    private static final Pattern TON_B64URL_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{48}\\z");
    private static final Pattern TON_B64STD_PATTERN = Pattern.compile("\\A[A-Za-z0-9+/]{48}\\z");
    private static final Pattern SOL_BASE58_PATTERN = Pattern.compile("\\A[1-9A-HJ-NP-Za-km-z]{32,44}\\z");
    private static final String BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private static final String BASE64_STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final String BASE64_URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /** Exact 9 canonical Paymos lowercase wire invoice lifecycle statuses. */
    public enum InvoiceStatus {
        /** Invoice created; waiting for payer to select asset and network. */
        AWAITING_CLIENT("awaiting_client", "Awaiting client", false, false, 0),
        /** Deposit address assigned; waiting for incoming on-chain transfer. */
        AWAITING_PAYMENT("awaiting_payment", "Awaiting payment", false, false, 1),
        /** On-chain transfer detected; waiting for network confirmations. */
        CONFIRMING("confirming", "Confirming", false, false, 2),
        /** Partial payment received; invoice still accepts remaining amount before deadline. */
        UNDERPAID_WAITING("underpaid_waiting", "Underpaid (waiting)", false, false, 2),
        /** Invoice paid in full and credited to the merchant balance. */
        PAID("paid", "Paid", true, true, 3),
        /** Invoice overpaid and credited in full to the merchant balance. */
        PAID_OVER("paid_over", "Paid (overpaid)", true, true, 3),
        /** Invoice deadline elapsed with less than the expected amount received. */
        UNDERPAID("underpaid", "Underpaid", true, false, 3),
        /** Invoice deadline elapsed with no qualifying payment confirmed. */
        EXPIRED("expired", "Expired", true, false, 3),
        /** Invoice cancelled by the merchant before payment address selection. */
        CANCELLED("cancelled", "Cancelled", true, false, 3);

        private final String wireValue;
        private final String displayLabel;
        private final boolean terminal;
        private final boolean paid;
        private final int lifecycleRank;

        InvoiceStatus(String wireValue, String displayLabel, boolean terminal, boolean paid, int lifecycleRank) {
            this.wireValue = wireValue;
            this.displayLabel = displayLabel;
            this.terminal = terminal;
            this.paid = paid;
            this.lifecycleRank = lifecycleRank;
        }

        /**
         * Returns the exact lowercase wire value emitted by the Paymos API.
         *
         * @return canonical lowercase wire status string
         */
        public String wireValue() {
            return wireValue;
        }

        /**
         * Alias for {@link #wireValue()}.
         *
         * @return canonical lowercase wire status string
         */
        public String wireName() {
            return wireValue;
        }

        /**
         * Returns a clean human-readable display label.
         *
         * @return display label
         */
        public String displayLabel() {
            return displayLabel;
        }

        /**
         * Returns {@code true} if this status represents a terminal invoice state.
         *
         * @return {@code true} when terminal
         */
        public boolean isTerminal() {
            return terminal;
        }

        /**
         * Returns {@code true} if this status represents a settled paid state ({@link #PAID} or {@link #PAID_OVER}).
         *
         * @return {@code true} when paid
         */
        public boolean isPaid() {
            return paid;
        }

        /**
         * Returns the monotonic lifecycle phase rank ({@code 0..3}).
         *
         * @return lifecycle rank
         */
        public int lifecycleRank() {
            return lifecycleRank;
        }

        /**
         * Reports whether moving from {@code current} to {@code next} is a legitimate blockchain
         * reorg rewind ({@link #CONFIRMING} or {@link #UNDERPAID_WAITING} back to
         * {@link #AWAITING_PAYMENT}).
         *
         * @param current current status
         * @param next candidate next status
         * @return {@code true} for canonical reorg rewinds
         */
        public static boolean isReorgRewind(InvoiceStatus current, InvoiceStatus next) {
            return (current == CONFIRMING || current == UNDERPAID_WAITING) && next == AWAITING_PAYMENT;
        }

        /**
         * Enforces canonical Paymos 9-state invoice transitions:
         * <ul>
         *   <li>Identical states are idempotent.</li>
         *   <li>Terminal states NEVER transition to any other state.</li>
         *   <li>Cancellation ({@link #CANCELLED}) is permitted ONLY from {@link #AWAITING_CLIENT}.</li>
         *   <li>Once past {@link #AWAITING_CLIENT}, invoices never regress back to {@link #AWAITING_CLIENT}.</li>
         *   <li>Reorg rewinds ({@link #CONFIRMING} / {@link #UNDERPAID_WAITING} to {@link #AWAITING_PAYMENT}) are permitted.</li>
         * </ul>
         *
         * @param current current invoice status
         * @param next candidate next invoice status
         * @return {@code true} if the transition is permitted
         */
        public static boolean canTransition(InvoiceStatus current, InvoiceStatus next) {
            if (current == null || next == null) {
                return false;
            }
            if (current == next) {
                return true;
            }
            if (current.isTerminal()) {
                return false;
            }
            if (next == CANCELLED) {
                return current == AWAITING_CLIENT;
            }
            if (next.isTerminal()) {
                return true;
            }
            if (next == AWAITING_CLIENT) {
                return false;
            }
            return true;
        }

        /**
         * Strictly parses an exact lowercase wire invoice status without trimming or case folding.
         *
         * @param value candidate wire status
         * @return matching {@link InvoiceStatus}, or {@code null}
         */
        public static InvoiceStatus fromWireValue(String value) {
            if (value == null || value.isEmpty()) {
                return null;
            }
            for (InvoiceStatus status : values()) {
                if (status.wireValue.equals(value)) {
                    return status;
                }
            }
            return null;
        }

        /**
         * Alias for {@link #fromWireValue(String)}.
         *
         * @param value candidate wire status
         * @return matching {@link InvoiceStatus}, or {@code null}
         */
        public static InvoiceStatus fromWire(String value) {
            return fromWireValue(value);
        }
    }

    /** Exact 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel deposit). */
    public enum WebhookEventType {
        /** Invoice transitioned to {@code awaiting_payment}. */
        INVOICE_AWAITING_PAYMENT("invoice.awaiting_payment", "invoice"),
        /** On-chain invoice transfer detected and confirming. */
        INVOICE_CONFIRMING("invoice.confirming", "invoice"),
        /** Partial payment received; invoice waiting for remaining balance. */
        INVOICE_UNDERPAID_WAITING("invoice.underpaid_waiting", "invoice"),
        /** Invoice paid in full and credited. */
        INVOICE_PAID("invoice.paid", "invoice"),
        /** Invoice overpaid and credited in full. */
        INVOICE_PAID_OVER("invoice.paid_over", "invoice"),
        /** Invoice closed underpaid at deadline. */
        INVOICE_UNDERPAID("invoice.underpaid", "invoice"),
        /** Invoice expired without qualifying payment. */
        INVOICE_EXPIRED("invoice.expired", "invoice"),
        /** Invoice cancelled before payment selection. */
        INVOICE_CANCELLED("invoice.cancelled", "invoice"),
        /** Late payment credited after invoice closed as {@code expired} or {@code underpaid}. */
        INVOICE_PAID_LATE("invoice.paid_late", "invoice"),
        /** Merchant withdrawal created. */
        WITHDRAWAL_CREATED("withdrawal.created", "withdrawal"),
        /** Merchant withdrawal in processing stage ({@code pending_review}, {@code signed}, or {@code cancelling}). */
        WITHDRAWAL_PROCESSING("withdrawal.processing", "withdrawal"),
        /** Merchant withdrawal confirmed and completed on-chain. */
        WITHDRAWAL_COMPLETED("withdrawal.completed", "withdrawal"),
        /** Merchant withdrawal failed and reserved funds returned. */
        WITHDRAWAL_FAILED("withdrawal.failed", "withdrawal"),
        /** Merchant withdrawal cancelled and reserved funds returned. */
        WITHDRAWAL_CANCELLED("withdrawal.cancelled", "withdrawal"),
        /** Previously completed withdrawal rewound by chain reorganization (status {@code signed}). */
        WITHDRAWAL_COMPLETION_REWOUND("withdrawal.completion_rewound", "withdrawal"),
        /** Payment Channel deposit detected and awaiting confirmations. */
        PAYMENT_CHANNEL_DEPOSIT_CONFIRMING("payment_channel.deposit.confirming", "payment_channel"),
        /** Unconfirmed Payment Channel deposit displaced by a chain reorganization. */
        PAYMENT_CHANNEL_DEPOSIT_REORGED("payment_channel.deposit.reorged", "payment_channel"),
        /** Payment Channel deposit confirmed and credited to the merchant balance. */
        PAYMENT_CHANNEL_DEPOSIT_CONFIRMED("payment_channel.deposit.confirmed", "payment_channel");

        private final String wireValue;
        private final String category;

        WebhookEventType(String wireValue, String category) {
            this.wireValue = wireValue;
            this.category = category;
        }

        /**
         * Returns the exact canonical wire event type string.
         *
         * @return canonical wire event type
         */
        public String wireValue() {
            return wireValue;
        }

        /**
         * Alias for {@link #wireValue()}.
         *
         * @return canonical lowercase wire status string
         */
        public String wireName() {
            return wireValue;
        }

        /**
         * Returns the resource category ({@code invoice}, {@code withdrawal}, or {@code payment_channel}).
         *
         * @return resource category
         */
        public String category() {
            return category;
        }

        /**
         * Strictly parses an exact lowercase canonical webhook event type.
         *
         * @param value candidate wire event type string
         * @return matching {@link WebhookEventType}, or {@code null}
         */
        public static WebhookEventType fromWireValue(String value) {
            if (value == null || value.isEmpty()) {
                return null;
            }
            for (WebhookEventType type : values()) {
                if (type.wireValue.equals(value)) {
                    return type;
                }
            }
            return null;
        }
    }

    /**
     * Supported Paymos settlement crypto asset metadata.
     *
     * @param symbol canonical uppercase asset symbol
     * @param category asset category ({@code "Stablecoin"} or {@code "Gold-backed asset"})
     * @param invoiceDecimals maximum invoice decimal precision ({@code 2} for stablecoins, {@code 6} for {@code XAUT})
     * @param description human-readable asset description
     */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        /**
         * Validates non-null asset metadata fields.
         *
         * @param symbol canonical uppercase asset symbol
         * @param category asset category
         * @param invoiceDecimals invoice decimal places
         * @param description human-readable description
         */
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /**
     * Supported Paymos mainnet blockchain network metadata.
     *
     * @param code canonical uppercase network wire code
     * @param displayName human-readable network name
     * @param chainId signed chain ID used on Paymos wire contracts
     * @param invoiceDepositsEnabled {@code true} if invoice deposits are enabled
     * @param paymentChannelsEnabled {@code true} if Payment Channels are enabled
     * @param withdrawalsEnabled {@code true} if merchant withdrawals are enabled
     */
    public record SupportedNetwork(
            String code,
            String displayName,
            long chainId,
            boolean invoiceDepositsEnabled,
            boolean paymentChannelsEnabled,
            boolean withdrawalsEnabled
    ) {
        /**
         * Validates non-null network metadata fields.
         *
         * @param code network wire code
         * @param displayName display name
         * @param chainId signed chain ID
         * @param invoiceDepositsEnabled invoice deposit flag
         * @param paymentChannelsEnabled payment channel flag
         * @param withdrawalsEnabled withdrawal flag
         */
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }

        /**
         * Returns {@code true} for deposit-only networks ({@code NEAR}, {@code SUI}).
         *
         * @return {@code true} if deposit-only
         */
        public boolean isDepositOnly() {
            return invoiceDepositsEnabled && !paymentChannelsEnabled && !withdrawalsEnabled;
        }
    }

    /**
     * Structured outcome of destination withdrawal address validation.
     *
     * @param valid {@code true} if address satisfies all network and checksum rules
     * @param family address family ({@code evm}, {@code tron}, {@code ton}, or {@code solana}), or {@code null}
     * @param format canonical address format label, or {@code null}
     * @param reason failure diagnostic reason when {@code valid == false}, else {@code null}
     */
    public record DestinationAddressValidation(boolean valid, String family, String format, String reason) {
        static DestinationAddressValidation ok(String family, String format) {
            return new DestinationAddressValidation(true, family, format, null);
        }

        static DestinationAddressValidation fail(String family, String reason) {
            return new DestinationAddressValidation(false, family, null, reason);
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places; {@code XAUT} is NEVER a stablecoin). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset ({@code XAUT}, {@code ERC20}-only, 6 invoice decimal places). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /** All 5 supported Paymos crypto settlement assets. */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset, ERC20-only)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /** All 13 supported mainnet invoice deposit networks (11 Payment Channel and withdrawal networks). */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", CHAIN_ID_TRC20, true, true, true),
            new SupportedNetwork("ERC20", "Ethereum", 1L, true, true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", 56L, true, true, true),
            new SupportedNetwork("POLYGON", "Polygon", 137L, true, true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", 42_161L, true, true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", 10L, true, true, true),
            new SupportedNetwork("BASE", "Base", 8_453L, true, true, true),
            new SupportedNetwork("TON", "TON", CHAIN_ID_TON, true, true, true),
            new SupportedNetwork("AVAX", "Avalanche", 43_114L, true, true, true),
            new SupportedNetwork("SOL", "Solana", CHAIN_ID_SOL, true, true, true),
            new SupportedNetwork("NEAR", "NEAR", CHAIN_ID_NEAR, true, false, false),
            new SupportedNetwork("SUI", "Sui", CHAIN_ID_SUI, true, false, false),
            new SupportedNetwork("PLASMA", "Plasma", 9_745L, true, true, true)
    );

    /** Canonical wire codes of all 13 mainnet invoice deposit networks. */
    public static final List<String> INVOICE_DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet Payment Channel networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> PAYMENT_CHANNEL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> WITHDRAWAL_NETWORKS = PAYMENT_CHANNEL_NETWORKS;

    /** Deposit-only networks ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /** EVM-compatible Paymos mainnet networks ({@code 0x} + 40 hex addresses). */
    public static final List<String> EVM_NETWORKS = List.of(
            "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "AVAX", "PLASMA"
    );

    /** Exact mainnet deposit network matrix per crypto settlement asset. */
    public static final Map<String, List<String>> ASSET_DEPOSIT_NETWORKS = Map.of(
            "USDT", List.of("TRC20", "BEP20", "ERC20", "POLYGON", "ARBITRUM", "OPTIMISM", "TON", "AVAX", "SOL", "NEAR", "PLASMA"),
            "USDC", List.of("ERC20", "BASE", "ARBITRUM", "OPTIMISM", "POLYGON", "BEP20", "AVAX", "SOL", "NEAR", "SUI"),
            "USD1", List.of("ERC20", "SOL"),
            "DAI", List.of("ERC20"),
            "XAUT", List.of("ERC20")
    );

    /** Exact mainnet withdrawal &amp; Payment Channel network matrix per crypto settlement asset ({@code NEAR}/{@code SUI} excluded). */
    public static final Map<String, List<String>> ASSET_WITHDRAWAL_NETWORKS = Map.of(
            "USDT", List.of("TRC20", "BEP20", "ERC20", "POLYGON", "ARBITRUM", "OPTIMISM", "TON", "AVAX", "SOL", "PLASMA"),
            "USDC", List.of("ERC20", "BASE", "ARBITRUM", "OPTIMISM", "POLYGON", "BEP20", "AVAX", "SOL"),
            "USD1", List.of("ERC20", "SOL"),
            "DAI", List.of("ERC20"),
            "XAUT", List.of("ERC20")
    );

    /** Mainnet network code to canonical signed {@code chain_id} mapping. */
    public static final Map<String, Long> NETWORK_TO_CHAIN_ID;

    /** Known signed {@code chain_id} to canonical network code mapping (includes mainnet + {@code TON_TESTNET = -3}). */
    public static final Map<Long, String> CHAIN_ID_TO_NETWORK;

    static {
        Map<String, Long> netToChain = new LinkedHashMap<>();
        Map<Long, String> chainToNet = new LinkedHashMap<>();
        for (SupportedNetwork net : SUPPORTED_NETWORKS) {
            netToChain.put(net.code(), net.chainId());
            chainToNet.put(net.chainId(), net.code());
        }
        chainToNet.put(CHAIN_ID_TON_TESTNET, "TON");
        NETWORK_TO_CHAIN_ID = Collections.unmodifiableMap(netToChain);
        CHAIN_ID_TO_NETWORK = Collections.unmodifiableMap(chainToNet);
    }

    /** Supported server-calculated refund modes ({@code full} and {@code overpayment}). */
    public static final List<String> REFUND_MODES = List.of("full", "overpayment");

    /** Exact 7 canonical withdrawal &amp; refund wire statuses. */
    public static final List<String> WITHDRAWAL_STATUSES = List.of(
            "created", "pending_review", "signed", "cancelling", "completed", "failed", "cancelled"
    );

    /** Terminal withdrawal &amp; refund statuses ({@code is_final == true}). */
    public static final Set<String> TERMINAL_WITHDRAWAL_STATUSES = Set.of("completed", "failed", "cancelled");

    /** Exact 3 canonical Payment Channel statuses. */
    public static final Set<String> PAYMENT_CHANNEL_STATUSES = Set.of("active", "blocked", "provisioning");

    /** Exact 3 canonical Payment Channel deposit statuses. */
    public static final Set<String> PAYMENT_CHANNEL_DEPOSIT_STATUSES = Set.of("confirming", "reorged", "confirmed");

    /** Exact 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision. */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical HTTP status to contract error category mapping from {@code contract.json}. */
    public static final Map<Integer, String> HTTP_ERROR_CATEGORIES = Map.of(
            400, "validation",
            401, "authentication",
            403, "permission",
            404, "not_found",
            409, "conflict",
            410, "gone",
            429, "rate_limit",
            500, "server",
            503, "unavailable"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> INVOICE_DEPOSIT_NETWORK_SET = Set.copyOf(INVOICE_DEPOSIT_NETWORKS);
    private static final Set<String> PAYMENT_CHANNEL_NETWORK_SET = Set.copyOf(PAYMENT_CHANNEL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> EVM_NETWORK_SET = Set.copyOf(EVM_NETWORKS);
    private static final Set<String> WITHDRAWAL_STATUS_SET = Set.copyOf(WITHDRAWAL_STATUSES);
    private static final Set<String> REFUND_MODE_SET = Set.copyOf(REFUND_MODES);
    private static final Set<Long> NON_EVM_MAINNET_CHAIN_IDS = Set.of(
            CHAIN_ID_TON, CHAIN_ID_SOL, CHAIN_ID_NEAR, CHAIN_ID_SUI
    );

    private PaymosCatalog() {
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 4 supported stablecoins (never {@code XAUT}).
     *
     * @param symbol candidate uppercase asset symbol
     * @return {@code true} if stablecoin
     */
    public static boolean isStablecoin(String symbol) {
        return symbol != null && STABLECOIN_SET.contains(symbol);
    }

    /**
     * Returns {@code true} if {@code symbol} is the gold-backed asset {@code XAUT}.
     *
     * @param symbol candidate uppercase asset symbol
     * @return {@code true} if {@code XAUT}
     */
    public static boolean isGoldBackedAsset(String symbol) {
        return symbol != null && GOLD_BACKED_SET.contains(symbol);
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 5 supported Paymos crypto settlement assets.
     *
     * @param symbol candidate uppercase asset symbol
     * @return {@code true} if supported crypto asset
     */
    public static boolean isCryptoAsset(String symbol) {
        return symbol != null && CRYPTO_ASSET_DECIMALS.containsKey(symbol);
    }

    /**
     * Returns {@code true} if {@code code} is one of the 45 supported ISO 4217 fiat currencies.
     *
     * @param code candidate uppercase currency code
     * @return {@code true} if supported fiat currency
     */
    public static boolean isFiatCurrency(String code) {
        return code != null && FIAT_CURRENCIES.containsKey(code);
    }

    /**
     * Returns {@code true} if {@code code} is a supported Paymos invoice currency (45 fiats, 4 stablecoins, or {@code XAUT}).
     *
     * @param code candidate uppercase currency code
     * @return {@code true} if supported
     */
    public static boolean isSupportedInvoiceCurrency(String code) {
        return isCryptoAsset(code) || isFiatCurrency(code);
    }

    /**
     * Classifies a currency symbol into {@code "stablecoin"}, {@code "gold_backed"}, {@code "fiat"}, or {@code "other"},
     * keeping the 4 stablecoins strictly separate from gold-backed {@code XAUT}.
     *
     * @param currency currency symbol
     * @return canonical asset kind label
     */
    public static String assetKindOf(String currency) {
        if (isStablecoin(currency)) {
            return "stablecoin";
        }
        if (isGoldBackedAsset(currency)) {
            return "gold_backed";
        }
        if (isFiatCurrency(currency)) {
            return "fiat";
        }
        return "other";
    }

    /**
     * Returns the exact maximum decimal precision ({@code 0}, {@code 2}, {@code 3}, or {@code 6})
     * for a supported uppercase currency code.
     *
     * @param currency supported currency code
     * @return maximum decimal places
     */
    public static int getCurrencyDecimals(String currency) {
        if (currency == null || currency.isEmpty()
                || PaymosRedactor.containsControlChar(currency)
                || PaymosRedactor.containsUnpairedSurrogate(currency)) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(currency);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(currency);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency.");
    }

    /**
     * Returns {@code true} if {@code value} is a canonical non-negative decimal string with up to
     * 20 integer digits and 18 fractional digits.
     *
     * @param value candidate decimal string
     * @return {@code true} if valid
     */
    public static boolean isCanonicalNonNegativeDecimal18(String value) {
        return value != null
                && !value.isEmpty()
                && value.length() <= 39
                && STRICT_DECIMAL_PATTERN.matcher(value).matches();
    }

    /**
     * Returns {@code true} if {@code value} is a strictly positive ({@code > 0}) canonical decimal
     * string with up to 20 integer digits and 18 fractional digits.
     *
     * @param value candidate decimal string
     * @return {@code true} if strictly positive
     */
    public static boolean isCanonicalPositiveDecimal18(String value) {
        if (!isCanonicalNonNegativeDecimal18(value)) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= '1' && c <= '9') {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates a positive canonical decimal invoice amount against the exact currency decimal precision.
     *
     * @param rawAmount canonical positive decimal string (no whitespace, leading zeros, or float drift)
     * @param currency exact uppercase supported currency code
     * @return validated decimal string
     */
    public static String validateInvoiceAmount(String rawAmount, String currency) {
        int maxDecimals = getCurrencyDecimals(currency);
        if (rawAmount == null || rawAmount.isEmpty()
                || PaymosRedactor.containsControlChar(rawAmount)
                || PaymosRedactor.containsUnpairedSurrogate(rawAmount)) {
            throw new IllegalArgumentException("Invoice amount must be a canonical positive decimal string.");
        }
        if (!rawAmount.equals(rawAmount.trim())) {
            throw new IllegalArgumentException("Invoice amount must not contain leading or trailing whitespace.");
        }
        if (!isCanonicalPositiveDecimal18(rawAmount)) {
            throw new IllegalArgumentException("Invoice amount must be a canonical positive decimal number without leading zeros.");
        }
        int dot = rawAmount.indexOf('.');
        int decimals = dot < 0 ? 0 : rawAmount.length() - dot - 1;
        if (decimals > maxDecimals) {
            throw new IllegalArgumentException("Currency " + currency + " allows at most " + maxDecimals + " decimal places.");
        }
        return rawAmount;
    }

    /**
     * Formats a validated invoice amount with exact minor-unit padding.
     *
     * @param rawAmount validated positive decimal string
     * @param currency uppercase supported currency
     * @return formatted amount and currency string
     */
    public static String formatInvoiceAmount(String rawAmount, String currency) {
        String valid = validateInvoiceAmount(rawAmount, currency);
        int decimals = getCurrencyDecimals(currency);
        BigDecimal scaled = new BigDecimal(valid).setScale(decimals, RoundingMode.UNNECESSARY);
        return scaled.toPlainString() + " " + currency;
    }

    /**
     * Returns {@code true} if {@code network} is one of the 13 supported mainnet deposit networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported deposit network
     */
    public static boolean isInvoiceDepositNetwork(String network) {
        return network != null && INVOICE_DEPOSIT_NETWORK_SET.contains(network);
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported Payment Channel and withdrawal networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported Payment Channel / withdrawal network
     */
    public static boolean isPaymentChannelNetwork(String network) {
        return network != null && PAYMENT_CHANNEL_NETWORK_SET.contains(network);
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported withdrawal networks.
     *
     * @param network candidate network wire code
     * @return {@code true} if supported withdrawal network
     */
    public static boolean isWithdrawalNetwork(String network) {
        return isPaymentChannelNetwork(network);
    }

    /**
     * Returns {@code true} if {@code network} is deposit-only ({@code NEAR} or {@code SUI}).
     *
     * @param network candidate network wire code
     * @return {@code true} if deposit-only
     */
    public static boolean isDepositOnlyNetwork(String network) {
        return network != null && DEPOSIT_ONLY_NETWORK_SET.contains(network);
    }

    /**
     * Returns {@code true} if {@code network} is an EVM-compatible Paymos mainnet network.
     *
     * @param network candidate network wire code
     * @return {@code true} if EVM network
     */
    public static boolean isEvmNetwork(String network) {
        return network != null && EVM_NETWORK_SET.contains(network);
    }

    /**
     * Returns {@code true} if {@code chainId} belongs to a deposit-only network ({@code -15} NEAR or {@code -21} SUI).
     *
     * @param chainId signed chain ID
     * @return {@code true} if deposit-only
     */
    public static boolean isDepositOnlyChainId(long chainId) {
        return chainId == CHAIN_ID_NEAR || chainId == CHAIN_ID_SUI;
    }

    /**
     * Returns {@code true} if {@code chainId} is a valid Paymos chain ID for the given environment.
     * Rejects {@code TON_TESTNET = -3} whenever {@code isTest} is {@code false}.
     *
     * @param chainId signed integer chain ID
     * @param isTest {@code true} for sandbox, {@code false} for live production
     * @return {@code true} if valid
     */
    public static boolean isValidChainId(long chainId, boolean isTest) {
        if (chainId > 0L) {
            return true;
        }
        if (NON_EVM_MAINNET_CHAIN_IDS.contains(chainId)) {
            return true;
        }
        return isTest && chainId == CHAIN_ID_TON_TESTNET;
    }

    /**
     * Validates a coupled {@code (network, chainId)} pair under strict production vs. sandbox rules:
     * <ul>
     *   <li>Rejects {@code TON_TESTNET} ({@code -3}) and network {@code "TON_TESTNET"} when {@code isTest == false}.</li>
     *   <li>Enforces exact canonical {@code (network, chain_id)} pairing ({@code TRC20=728126428}, {@code ERC20=1},
     *       {@code TON=-239} or {@code -3} in sandbox, {@code SOL=-2}, {@code NEAR=-15}, {@code SUI=-21}, etc.).</li>
     * </ul>
     *
     * @param network optional network wire code ({@code null} validates {@code chainId} standalone)
     * @param chainId signed integer chain ID
     * @param isTest {@code true} for sandbox, {@code false} for live production
     * @return {@code true} if valid and coupled
     */
    public static boolean isValidCoupledNetworkChainId(String network, long chainId, boolean isTest) {
        if (!isValidChainId(chainId, isTest)) {
            return false;
        }
        if (network == null) {
            return true;
        }
        if ("TON_TESTNET".equals(network)) {
            return isTest && chainId == CHAIN_ID_TON_TESTNET;
        }
        if (!isInvoiceDepositNetwork(network)) {
            return false;
        }
        if ("TON".equals(network)) {
            return chainId == CHAIN_ID_TON || (isTest && chainId == CHAIN_ID_TON_TESTNET);
        }
        Long expected = NETWORK_TO_CHAIN_ID.get(network);
        return expected != null && expected.longValue() == chainId;
    }

    /**
     * Resolves the canonical signed mainnet {@code chain_id} for a supported network wire code.
     *
     * @param network canonical network wire code
     * @return signed chain ID, or {@code null} if unknown
     */
    public static Long chainIdForNetwork(String network) {
        return network == null ? null : NETWORK_TO_CHAIN_ID.get(network);
    }

    /**
     * Resolves the canonical network wire code for a known signed {@code chain_id}.
     *
     * @param chainId signed chain ID
     * @return canonical network wire code, or {@code null}
     */
    public static String networkForChainId(long chainId) {
        return CHAIN_ID_TO_NETWORK.get(chainId);
    }

    /**
     * Returns {@code true} if {@code currency} is supported on {@code network} for the requested
     * flow ({@code withdrawalOrChannel = true} checks withdrawal/channel compatibility;
     * {@code false} checks invoice deposit compatibility). Gold-backed {@code XAUT} is strictly
     * {@code ERC20}-only.
     *
     * @param currency uppercase crypto asset symbol
     * @param network uppercase network wire code
     * @param withdrawalOrChannel {@code true} for withdrawal / Payment Channel, {@code false} for invoice deposit
     * @return {@code true} if asset and network are compatible
     */
    public static boolean isAssetCompatibleWithNetwork(
            String currency,
            String network,
            boolean withdrawalOrChannel
    ) {
        if (!isCryptoAsset(currency) || network == null) {
            return false;
        }
        List<String> allowed = withdrawalOrChannel
                ? ASSET_WITHDRAWAL_NETWORKS.get(currency)
                : ASSET_DEPOSIT_NETWORKS.get(currency);
        return allowed != null && allowed.contains(network);
    }

    /** Network scope used to check asset-network compatibility. */
    public enum NetworkScope {
        /** Invoice deposit scope (13 networks, including {@code NEAR} and {@code SUI}). */
        DEPOSIT,
        /** Withdrawal scope (11 networks; {@code NEAR} and {@code SUI} excluded). */
        WITHDRAWAL,
        /** Payment Channel scope (11 networks; {@code NEAR} and {@code SUI} excluded). */
        CHANNEL
    }

    /**
     * Returns {@code true} if {@code code} is a supported Paymos currency (45 fiats, 4 stablecoins, or {@code XAUT}).
     *
     * @param code candidate uppercase currency code
     * @return {@code true} if supported
     */
    public static boolean isCurrency(String code) {
        return isSupportedInvoiceCurrency(code);
    }

    /**
     * Validates a positive canonical decimal amount for {@code currency}.
     *
     * @param rawAmount canonical decimal string
     * @param currency uppercase supported currency code
     * @return validated decimal string
     */
    public static String validateDecimalAmount(String rawAmount, String currency) {
        return validateInvoiceAmount(rawAmount, currency);
    }

    /**
     * Alias for {@link #isInvoiceDepositNetwork(String)}.
     *
     * @param network candidate network wire code
     * @return {@code true} if one of the 13 deposit networks
     */
    public static boolean isDepositNetwork(String network) {
        return isInvoiceDepositNetwork(network);
    }

    /**
     * Alias for {@link #isPaymentChannelNetwork(String)}.
     *
     * @param network candidate network wire code
     * @return {@code true} if one of the 11 channel networks
     */
    public static boolean isChannelNetwork(String network) {
        return isPaymentChannelNetwork(network);
    }

    /**
     * Returns {@code true} if {@code status} is a valid Payment Channel status.
     *
     * @param status candidate status string
     * @return {@code true} if valid
     */
    public static boolean isChannelStatus(String status) {
        return status != null && PAYMENT_CHANNEL_STATUSES.contains(status);
    }

    /**
     * Returns {@code true} if {@code status} is a valid Payment Channel deposit status.
     *
     * @param status candidate status string
     * @return {@code true} if valid
     */
    public static boolean isDepositStatus(String status) {
        return status != null && PAYMENT_CHANNEL_DEPOSIT_STATUSES.contains(status);
    }

    /**
     * Returns {@code true} if {@code eventType} is one of the 18 canonical Paymos webhook event types.
     *
     * @param eventType candidate event type string
     * @return {@code true} if canonical
     */
    public static boolean isWebhookEvent(String eventType) {
        return WebhookEventType.fromWireValue(eventType) != null;
    }

    /**
     * Checks asset-network compatibility for the given {@link NetworkScope}.
     *
     * @param currency uppercase crypto asset symbol
     * @param network uppercase network code
     * @param scope deposit, withdrawal, or channel scope
     * @return {@code true} if compatible
     */
    public static boolean isAssetCompatibleWithNetwork(String currency, String network, NetworkScope scope) {
        return isAssetCompatibleWithNetwork(currency, network, scope != NetworkScope.DEPOSIT);
    }

    /**
     * Checks monotonic 9-state invoice status transitions.
     *
     * @param current current status
     * @param next incoming status
     * @return {@code true} if allowed
     */
    public static boolean canTransitionInvoiceStatus(InvoiceStatus current, InvoiceStatus next) {
        return InvoiceStatus.canTransition(current, next);
    }

    /**
     * Reports whether transitioning from {@code current} to {@code next} is a valid reorg rewind.
     *
     * @param current current status
     * @param next incoming status
     * @return {@code true} if reorg rewind
     */
    public static boolean isReorgRewindTransition(InvoiceStatus current, InvoiceStatus next) {
        return InvoiceStatus.isReorgRewind(current, next);
    }

    /**
     * Returns {@code true} if {@code status} is one of the 7 canonical withdrawal/refund statuses.
     *
     * @param status candidate status string
     * @return {@code true} if valid
     */
    public static boolean isWithdrawalStatus(String status) {
        return status != null && WITHDRAWAL_STATUS_SET.contains(status);
    }

    /**
     * Returns {@code true} if {@code status} is a terminal withdrawal/refund status.
     *
     * @param status candidate status string
     * @return {@code true} if terminal
     */
    public static boolean isTerminalWithdrawalStatus(String status) {
        return status != null && TERMINAL_WITHDRAWAL_STATUSES.contains(status);
    }

    /**
     * Returns {@code true} if {@code mode} is a valid Paymos refund mode ({@code "full"} or {@code "overpayment"}).
     *
     * @param mode candidate refund mode
     * @return {@code true} if valid
     */
    public static boolean isRefundMode(String mode) {
        return mode != null && REFUND_MODE_SET.contains(mode);
    }

    /**
     * Returns {@code true} if {@code status} is a valid Payment Channel status.
     *
     * @param status candidate status string
     * @return {@code true} if valid
     */
    public static boolean isPaymentChannelStatus(String status) {
        return status != null && PAYMENT_CHANNEL_STATUSES.contains(status);
    }

    /**
     * Returns {@code true} if {@code status} is a valid Payment Channel deposit status.
     *
     * @param status candidate status string
     * @return {@code true} if valid
     */
    public static boolean isPaymentChannelDepositStatus(String status) {
        return status != null && PAYMENT_CHANNEL_DEPOSIT_STATUSES.contains(status);
    }

    /**
     * Returns the canonical contract error category for an HTTP status code, or {@code null}.
     *
     * @param httpStatus HTTP status code
     * @return canonical category string or {@code null}
     */
    public static String httpErrorCategory(int httpStatus) {
        return HTTP_ERROR_CATEGORIES.get(httpStatus);
    }

    /**
     * Validates a destination withdrawal address matching Paymos backend rules:
     * <ul>
     *   <li>EVM ({@code ERC20}, {@code BEP20}, {@code POLYGON}, {@code ARBITRUM}, {@code OPTIMISM},
     *       {@code BASE}, {@code AVAX}, {@code PLASMA}): {@code 0x} + 40 hex chars.</li>
     *   <li>TRON ({@code TRC20}): {@code T} + 33 Base58Check chars decoding to 25 bytes with
     *       {@code 0x41} mainnet prefix and verified double-SHA-256 checksum.</li>
     *   <li>TON ({@code TON}): raw workchain-0 ({@code 0:} + 64 hex) OR 48-char mainnet
     *       user-friendly Base64/Base64url with verified CRC16-CCITT XMODEM checksum, workchain
     *       {@code 0}, and mainnet tag {@code 0x11} (EQ) or {@code 0x51} (UQ).</li>
     *   <li>Solana ({@code SOL}): Base58 decoding to exactly 32 bytes.</li>
     *   <li>Deposit-only networks ({@code NEAR}, {@code SUI}): always rejected.</li>
     * </ul>
     *
     * @param address candidate destination address
     * @param network canonical uppercase withdrawal network code
     * @return structured {@link DestinationAddressValidation}
     */
    public static DestinationAddressValidation validateDestinationAddress(String address, String network) {
        if (address == null || address.isEmpty()) {
            return DestinationAddressValidation.fail(null, "Destination address is required.");
        }
        if (!address.equals(address.trim())
                || PaymosRedactor.containsControlChar(address)
                || PaymosRedactor.containsUnpairedSurrogate(address)) {
            return DestinationAddressValidation.fail(null,
                    "Destination address must not contain whitespace, control characters, or unpaired surrogates.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(address)) {
            return DestinationAddressValidation.fail(null,
                    "Destination address must not resemble a Paymos API or webhook credential.");
        }
        if (isDepositOnlyNetwork(network)) {
            return DestinationAddressValidation.fail(null,
                    "Network " + network + " is deposit-only and does not support withdrawals.");
        }
        if (!isWithdrawalNetwork(network)) {
            return DestinationAddressValidation.fail(null, "Unsupported Paymos withdrawal network.");
        }

        if (isEvmNetwork(network)) {
            if (!EVM_ADDRESS_PATTERN.matcher(address).matches()) {
                return DestinationAddressValidation.fail("evm",
                        network + " requires a 42-character EVM address starting with 0x followed by 40 hex characters.");
            }
            return DestinationAddressValidation.ok("evm", "hex40");
        }

        if ("TRC20".equals(network)) {
            if (!TRON_ADDRESS_PATTERN.matcher(address).matches()) {
                return DestinationAddressValidation.fail("tron",
                        "TRC20 requires a 34-character TRON Base58Check address starting with 'T'.");
            }
            byte[] decoded = decodeBase58(address);
            if (decoded == null || decoded.length != 25 || (decoded[0] & 0xFF) != 0x41) {
                return DestinationAddressValidation.fail("tron",
                        "Invalid TRON Base58Check payload (expected 25 bytes with 0x41 mainnet prefix).");
            }
            byte[] payload = new byte[21];
            System.arraycopy(decoded, 0, payload, 0, 21);
            byte[] checksum = sha256(sha256(payload));
            if (checksum[0] != decoded[21]
                    || checksum[1] != decoded[22]
                    || checksum[2] != decoded[23]
                    || checksum[3] != decoded[24]) {
                return DestinationAddressValidation.fail("tron",
                        "Invalid TRON Base58Check double-SHA-256 checksum.");
            }
            return DestinationAddressValidation.ok("tron", "tron_base58check");
        }

        if ("TON".equals(network)) {
            if (TON_RAW_ADDRESS_PATTERN.matcher(address).matches()) {
                return DestinationAddressValidation.ok("ton", "ton_raw_wc0");
            }
            if (TON_ANY_WORKCHAIN_PATTERN.matcher(address).matches()) {
                return DestinationAddressValidation.fail("ton",
                        "TON raw address must target basechain workchain 0 ('0:' followed by 64 hex characters).");
            }
            boolean isUrlSafe = TON_B64URL_PATTERN.matcher(address).matches();
            boolean isStd = TON_B64STD_PATTERN.matcher(address).matches();
            if (!isUrlSafe && !isStd) {
                return DestinationAddressValidation.fail("ton",
                        "TON requires a workchain-0 raw address or a 48-character mainnet user-friendly address (EQ.../UQ...).");
            }
            byte[] decoded = decodeTon48Base64(address, isUrlSafe && address.indexOf('+') < 0 && address.indexOf('/') < 0);
            if (decoded == null) {
                return DestinationAddressValidation.fail("ton", "Invalid TON user-friendly Base64 encoding.");
            }
            int tag = decoded[0] & 0xFF;
            int workchain = decoded[1] & 0xFF;
            if (tag != 0x11 && tag != 0x51) {
                return DestinationAddressValidation.fail("ton",
                        "TON user-friendly address must use a mainnet tag (0x11 EQ or 0x51 UQ; testnet tags are rejected).");
            }
            if (workchain != 0x00) {
                return DestinationAddressValidation.fail("ton",
                        "TON user-friendly address must target basechain workchain 0.");
            }
            int expectedCrc = ((decoded[34] & 0xFF) << 8) | (decoded[35] & 0xFF);
            int actualCrc = crc16CcittXmodem(decoded, 34);
            if (expectedCrc != actualCrc) {
                return DestinationAddressValidation.fail("ton",
                        "Invalid TON user-friendly address CRC16-CCITT checksum.");
            }
            return DestinationAddressValidation.ok(
                    "ton",
                    tag == 0x11 ? "ton_mainnet_bounceable" : "ton_mainnet_non_bounceable"
            );
        }

        // SOL
        if (!SOL_BASE58_PATTERN.matcher(address).matches()) {
            return DestinationAddressValidation.fail("solana",
                    "SOL requires a 32-byte Base58 Solana public key (32-44 Base58 characters).");
        }
        byte[] decodedSol = decodeBase58(address);
        if (decodedSol == null || decodedSol.length != 32) {
            return DestinationAddressValidation.fail("solana",
                    "Invalid SOL Base58 public key (must decode to exactly 32 bytes).");
        }
        return DestinationAddressValidation.ok("solana", "solana_base58_32");
    }

    private static byte[] decodeBase58(String input) {
        int leadingZeros = 0;
        while (leadingZeros < input.length() && input.charAt(leadingZeros) == '1') {
            leadingZeros++;
        }
        BigInteger value = BigInteger.ZERO;
        BigInteger base58 = BigInteger.valueOf(58L);
        for (int i = leadingZeros; i < input.length(); i++) {
            int digit = BASE58_ALPHABET.indexOf(input.charAt(i));
            if (digit < 0) {
                return null;
            }
            value = value.multiply(base58).add(BigInteger.valueOf(digit));
        }
        byte[] raw = value.signum() == 0 ? new byte[0] : value.toByteArray();
        int stripSign = (raw.length > 0 && raw[0] == 0) ? 1 : 0;
        byte[] out = new byte[leadingZeros + (raw.length - stripSign)];
        System.arraycopy(raw, stripSign, out, leadingZeros, raw.length - stripSign);
        return out;
    }

    private static byte[] decodeTon48Base64(String input, boolean urlSafe) {
        if (input.length() != 48) {
            return null;
        }
        String alphabet = urlSafe ? BASE64_URL_ALPHABET : BASE64_STD_ALPHABET;
        byte[] out = new byte[36];
        int outIdx = 0;
        for (int i = 0; i < 48; i += 4) {
            int c0 = alphabet.indexOf(input.charAt(i));
            int c1 = alphabet.indexOf(input.charAt(i + 1));
            int c2 = alphabet.indexOf(input.charAt(i + 2));
            int c3 = alphabet.indexOf(input.charAt(i + 3));
            if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
                return null;
            }
            int triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
            out[outIdx++] = (byte) ((triple >>> 16) & 0xFF);
            out[outIdx++] = (byte) ((triple >>> 8) & 0xFF);
            out[outIdx++] = (byte) (triple & 0xFF);
        }
        return out;
    }

    private static int crc16CcittXmodem(byte[] bytes, int length) {
        int crc = 0x0000;
        for (int i = 0; i < length; i++) {
            crc ^= (bytes[i] & 0xFF) << 8;
            for (int bit = 0; bit < 8; bit++) {
                if ((crc & 0x8000) != 0) {
                    crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
                } else {
                    crc = (crc << 1) & 0xFFFF;
                }
            }
        }
        return crc;
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Normalizes an expected environment policy string ({@code "live"}, {@code "sandbox"},
     * {@code "test"}, or {@code "any"}).
     *
     * @param expectedEnvironment candidate environment string (or {@code null}/blank for {@code "any"})
     * @return canonical {@code "live"}, {@code "sandbox"}, or {@code "any"}
     */
    public static String normalizeExpectedEnvironment(String expectedEnvironment) {
        if (expectedEnvironment == null || expectedEnvironment.isBlank()) {
            return "any";
        }
        if (PaymosRedactor.containsControlChar(expectedEnvironment)
                || PaymosRedactor.containsUnpairedSurrogate(expectedEnvironment)) {
            throw new IllegalArgumentException("expectedEnvironment must not contain control characters.");
        }
        String norm = expectedEnvironment.trim().toLowerCase(Locale.ROOT);
        return switch (norm) {
            case "live", "prod", "production" -> "live";
            case "sandbox", "test" -> "sandbox";
            case "any" -> "any";
            default -> throw new IllegalArgumentException(
                    "expectedEnvironment must be 'live', 'sandbox', 'test', or 'any'.");
        };
    }
}
