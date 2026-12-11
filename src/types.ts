export const PAYMOS_DEFAULT_BASE_URL = 'https://api.paymos.io';
export const PAYMOS_USER_AGENT = 'paymos-hapi/1.0.0';
export const PAYMOS_DEFAULT_TIMEOUT_MS = 30_000;
export const PAYMOS_DEFAULT_MAX_RETRIES = 2;
export const PAYMOS_MAX_RETRIES_LIMIT = 10;
export const PAYMOS_DEFAULT_BASE_DELAY_MS = 150;
export const PAYMOS_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB

/** The 4 accepted stablecoins on Paymos. XAUT is a gold-backed token and listed separately. */
export const PAYMOS_STABLECOINS = ['USDT', 'USDC', 'USD1', 'DAI'] as const;

/** The 1 accepted gold-backed token on Paymos. */
export const PAYMOS_GOLD_ASSETS = ['XAUT'] as const;

/** All 5 accepted crypto assets on Paymos (4 stablecoins + 1 gold-backed token XAUT). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_ASSETS,
] as const;

/** All 13 mainnet networks supported for deposits on Paymos. */
export const PAYMOS_DEPOSIT_NETWORKS = [
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'PLASMA',
  'SUI',
] as const;

/** All 11 mainnet networks supported for withdrawals on Paymos (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
] as const;

/** All 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel). */
export const PAYMOS_WEBHOOK_EVENT_TYPES = [
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
] as const;

export const PAYMOS_INVOICE_STATUSES = [
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
] as const;

export const PAYMOS_WITHDRAWAL_STATUSES = [
  'created',
  'pending_review',
  'signed',
  'cancelling',
  'completed',
  'failed',
  'cancelled',
] as const;

export const PAYMOS_PAYMENT_CHANNEL_STATUSES = [
  'active',
  'blocked',
  'provisioning',
] as const;

export const PAYMOS_DEPOSIT_STATUSES = [
  'confirming',
  'reorged',
  'confirmed',
] as const;

export const PAYMOS_REFUND_MODES = ['full', 'overpayment'] as const;

export const PAYMOS_SIMULATE_INVOICE_STAGES = [
  'paid',
  'overpaid',
  'underpay',
  'cancel',
  'paid_late',
] as const;

export const PAYMOS_SIMULATE_REFUND_STATUSES = [
  'completed',
  'failed',
  'cancelled',
] as const;

export const PAYMOS_SIMULATE_DEPOSIT_STAGES = [
  'confirming',
  'reorged',
  'confirmed',
] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldAsset = (typeof PAYMOS_GOLD_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number] | (string & {});
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number] | (string & {});
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENT_TYPES)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {});
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number] | (string & {});
export type PaymosPaymentChannelStatus =
  | (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number]
  | (string & {});
export type PaymosPaymentChannelNetworkStatus = 'provisioning' | 'active' | (string & {});
export type PaymosPaymentChannelDepositStatus =
  | (typeof PAYMOS_DEPOSIT_STATUSES)[number]
  | (string & {});
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosSimulateInvoiceStage = (typeof PAYMOS_SIMULATE_INVOICE_STAGES)[number];
export type PaymosSimulateRefundStatus = (typeof PAYMOS_SIMULATE_REFUND_STATUSES)[number];
export type PaymosSimulateDepositStage = (typeof PAYMOS_SIMULATE_DEPOSIT_STAGES)[number];

export type QueryParamValue =
  | string
  | number
  | readonly (string | number)[]
  | null
  | undefined;

export type QueryParams = Record<string, QueryParamValue>;

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export interface PaymosInvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface PaymosInvoiceOrder {
  external_id: string;
  client_id?: string;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork;
  products?: PaymosInvoiceProduct[];
  [key: string]: unknown;
}

export interface PaymosInvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: 'confirming' | 'confirmed' | (string & {});
  created_at: number;
  confirmed_at?: number;
  required_confirmations?: number;
  estimated_confirmation_at?: number;
  explorer_url?: string;
}

export interface PaymosInvoicePayment {
  currency: string;
  network: PaymosDepositNetwork;
  chain_id?: number;
  contract_address?: string;
  expected: string;
  address?: string;
  exchange_rate?: string;
  paid?: string;
  remaining?: string;
  fee?: string;
  net?: string;
  transfers?: PaymosInvoiceTransfer[];
}

export interface PaymosInvoice {
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: PaymosInvoiceOrder;
  payment?: PaymosInvoicePayment;
  created_at: number;
  updated_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
  [key: string]: unknown;
}

export interface PaymosInvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork;
  created_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
  [key: string]: unknown;
}

export interface PaymosInvoiceListPage {
  items: PaymosInvoiceListItem[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: PaymosDepositNetwork | null;
  customer_fee_percent?: number | null;
  client_id?: string | null;
  products?: readonly PaymosInvoiceProduct[] | null;
}

export interface ConfirmInvoicePaymentInput {
  currency: string;
  network: PaymosDepositNetwork;
}

export interface ListInvoicesParams {
  project_id?: string;
  status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
  limit?: number;
  cursor?: string;
}

export interface PaymosPaymentChannelToken {
  symbol: string;
  minimum_deposit?: string | null;
}

export interface PaymosPaymentChannelNetwork {
  network: PaymosDepositNetwork;
  status: PaymosPaymentChannelNetworkStatus;
  address?: string;
  tokens: PaymosPaymentChannelToken[];
}

export interface PaymosPaymentChannel {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymosPaymentChannelStatus;
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  applied_fee_percent: number;
  customer_fee_percent: number;
  networks: PaymosPaymentChannelNetwork[];
  created_at: number;
  updated_at: number;
  [key: string]: unknown;
}

export interface PaymosPaymentChannelListPage {
  items: PaymosPaymentChannel[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface CreatePaymentChannelInput {
  project_id: string;
  external_id: string;
}

export interface ListPaymentChannelsParams {
  project_id?: string;
  external_id?: string;
  status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[];
  limit?: number;
  cursor?: string;
}

export interface SimulatePaymentChannelDepositInput {
  amount: string;
  currency: string;
  network: PaymosDepositNetwork;
  stage?: PaymosSimulateDepositStage;
}

export interface PaymosPaymentChannelDeposit {
  id: string;
  payment_channel_id: string;
  project_id: string;
  payment_channel_external_id: string;
  status: PaymosPaymentChannelDepositStatus;
  is_final: boolean;
  is_test: boolean;
  currency: string;
  network: PaymosDepositNetwork;
  chain_id?: number;
  contract_address?: string;
  gross: string;
  fee: string;
  net: string;
  applied_fee_percent?: number;
  customer_fee_percent?: number;
  tx_hash: string;
  transfer_id?: string;
  source_address?: string;
  destination_address: string;
  block_height?: number;
  first_included_block_timestamp?: number;
  explorer_url?: string;
  created_at: number;
  updated_at: number;
  confirmed_at?: number;
  [key: string]: unknown;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  deposit_id: string;
  reason: string;
}

export interface PaymosPaymentChannelDepositFeedPage {
  items: PaymosPaymentChannelDeposit[];
  next_cursor: string;
  blocked?: PaymosPaymentChannelDepositFeedBlockage;
  [key: string]: unknown;
}

export interface ReadPaymentChannelDepositsParams {
  project_id?: string;
  payment_channel_id?: string;
  confirmed_from?: number;
  limit?: number;
  cursor?: string;
}

export interface CreateRefundInput {
  invoice_id: string;
  mode: PaymosRefundMode;
  external_order_id: string;
}

export interface PaymosRefund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: 'refund';
  mode: PaymosRefundMode;
  external_order_id?: string;
  status: PaymosWithdrawalStatus;
  is_final?: boolean;
  is_test?: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: PaymosDepositNetwork;
  destination_address?: string;
  first_sender: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
  [key: string]: unknown;
}

export interface PaymosRefundListPage {
  items: PaymosRefund[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface ListRefundsParams {
  invoice_id?: string;
  status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[];
  /** Inclusive lower bound, RFC 3339 timestamp string. */
  created_from?: string;
  /** Exclusive upper bound, RFC 3339 timestamp string. */
  created_to?: string;
  limit?: number;
  cursor?: string;
}

export interface CreateWithdrawalInput {
  destination_address: string;
  /** Canonical Paymos withdrawal network code (e.g. `"TRC20"`, `"ERC20"`, `"TON"`, `"SOL"`). */
  network: PaymosWithdrawalNetwork;
  currency: string;
  amount: string;
  external_order_id: string;
}

export interface PaymosWithdrawal {
  withdrawal_id: string;
  external_order_id: string;
  status: PaymosWithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: PaymosWithdrawalNetwork;
  destination_address: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
  [key: string]: unknown;
}

export type PaymosWithdrawalListItem = Omit<PaymosWithdrawal, 'tx_hash' | 'explorer_url'>;

export interface PaymosWithdrawalListPage {
  items: PaymosWithdrawalListItem[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface ListWithdrawalsParams {
  status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
  limit?: number;
  cursor?: string;
}

export interface PaymosBalance {
  currency: string;
  available: string;
  [key: string]: unknown;
}

export interface PaymosServerTimeResponse {
  server_time: number;
  [key: string]: unknown;
}

export interface PaymosRetryOptions {
  /** Maximum number of retries (`0..10`). Defaults to `2`. */
  maxRetries?: number;
  /** Initial exponential backoff delay in milliseconds. Defaults to `150`. */
  baseDelayMs?: number;
  /** Upper bound in milliseconds for any single retry delay. Defaults to `30000`. */
  maxRetryDelayMs?: number;
}

export interface PaymosClientOptions {
  /** Paymos Payment (`pk_test_*` / `pk_live_*`) or Payout (`rk_test_*` / `rk_live_*`) API key. */
  apiKey: string;
  /** Paymos API secret (`sk_test_*` / `sk_live_*`) used for canonical HMAC-SHA256 signing. */
  apiSecret: string;
  /** Paymos API origin. Defaults to `"https://api.paymos.io"` for both Sandbox and Production. */
  baseUrl?: string;
  /** Per-attempt total timeout across headers + body in milliseconds. Defaults to `30000`. */
  timeoutMs?: number;
  /** Maximum retries (`0..10`). Defaults to `2`. */
  maxRetries?: number;
  /** Optional retry configuration object, or `false` to disable retries. */
  retry?: PaymosRetryOptions | false;
  /** Maximum response body size in bytes before aborting. Defaults to `10485760` (10 MiB). */
  maxResponseBytes?: number;
  /** Optional custom User-Agent header value. */
  userAgent?: string;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry delays (useful in tests). */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export interface PaymosRequestOptions {
  method: 'GET' | 'POST' | 'HEAD' | 'OPTIONS';
  path: string;
  query?: QueryParams;
  body?: unknown;
  maxRetries?: number;
  signal?: AbortSignal;
  /** Set `false` for unauthenticated public endpoints such as `GET /v1/time`. Defaults to `true`. */
  authenticated?: boolean;
}
