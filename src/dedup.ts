import { PaymosConfigurationError } from './errors.js';

export type WebhookDedupAcquireResult = 'acquired' | 'in_flight' | 'processed';

/**
 * Storage contract for webhook event deduplication with in-flight concurrency protection.
 *
 * Implementations MUST guarantee:
 * - Concurrent deliveries for the same `eventId` do NOT both receive `'acquired'`.
 * - A failed handler calls `release(eventId)` without marking `eventId` processed so
 *   Paymos retries can succeed cleanly.
 */
export interface WebhookDedupStore {
  tryAcquire(eventId: string): WebhookDedupAcquireResult | Promise<WebhookDedupAcquireResult>;
  markProcessed(eventId: string): void | Promise<void>;
  release(eventId: string): void | Promise<void>;
}

export interface InMemoryDedupStoreOptions {
  /** Maximum total entries (`inFlight + processed`) retained in memory. Defaults to `10000`. */
  maxEntries?: number;
  /** Time-to-live for processed event IDs in milliseconds. Defaults to `86400000` (24 hours). */
  ttlMs?: number;
  /** Time-to-live for in-flight locks in milliseconds before stale lock expiry. Defaults to `300000` (5 minutes). */
  inFlightTtlMs?: number;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
}

export const DEFAULT_DEDUP_MAX_ENTRIES = 10_000;
export const DEFAULT_DEDUP_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const DEFAULT_DEDUP_IN_FLIGHT_TTL_MS = 5 * 60 * 1000; // 5 minutes
const LAZY_PRUNE_BUDGET = 16;

/**
 * Bounded in-memory deduplication store tracking both TTL-bounded `inFlight` locks and
 * monotonically TTL-ordered `processed` event IDs with O(1) amortized eviction.
 * Enforces `inFlight.size + processed.size <= maxEntries` to guarantee bounded memory.
 *
 * Suitable for single-instance services and tests; multi-instance production deployments
 * should supply a shared `WebhookDedupStore` backed by Redis or PostgreSQL.
 */
export class InMemoryDedupStore implements WebhookDedupStore {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly inFlightTtlMs: number;
  private readonly clock: () => number;
  // Both Maps stay monotonically ordered by insertion / expiration timestamp so head
  // pruning and capacity eviction are O(1) amortized with zero full-Map scans.
  private readonly inFlight = new Map<string, number>();
  private readonly processed = new Map<string, number>();

  constructor(options: InMemoryDedupStoreOptions = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new PaymosConfigurationError('InMemoryDedupStore options must be an object.');
    }

    const maxEntries = options.maxEntries ?? DEFAULT_DEDUP_MAX_ENTRIES;
    if (typeof maxEntries !== 'number' || !Number.isSafeInteger(maxEntries) || maxEntries < 1) {
      throw new PaymosConfigurationError('InMemoryDedupStore maxEntries must be a positive integer.');
    }

    const ttlMs = options.ttlMs ?? DEFAULT_DEDUP_TTL_MS;
    if (typeof ttlMs !== 'number' || !Number.isSafeInteger(ttlMs) || ttlMs < 1) {
      throw new PaymosConfigurationError('InMemoryDedupStore ttlMs must be a positive integer.');
    }

    const inFlightTtlMs = options.inFlightTtlMs ?? DEFAULT_DEDUP_IN_FLIGHT_TTL_MS;
    if (
      typeof inFlightTtlMs !== 'number' ||
      !Number.isSafeInteger(inFlightTtlMs) ||
      inFlightTtlMs < 1
    ) {
      throw new PaymosConfigurationError(
        'InMemoryDedupStore inFlightTtlMs must be a positive integer.',
      );
    }

    if (options.clock !== undefined && typeof options.clock !== 'function') {
      throw new PaymosConfigurationError('InMemoryDedupStore clock must be a function.');
    }

    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.inFlightTtlMs = inFlightTtlMs;
    this.clock = options.clock ?? Date.now;
  }

  get processedCount(): number {
    this.pruneHeadExpired(this.processed, this.clock(), Number.POSITIVE_INFINITY);
    return this.processed.size;
  }

  get inFlightCount(): number {
    this.pruneHeadExpired(this.inFlight, this.clock(), Number.POSITIVE_INFINITY);
    return this.inFlight.size;
  }

  tryAcquire(eventId: string): WebhookDedupAcquireResult {
    const now = this.clock();
    this.pruneHeadExpired(this.processed, now, LAZY_PRUNE_BUDGET);
    this.pruneHeadExpired(this.inFlight, now, LAZY_PRUNE_BUDGET);

    const processedExpiresAt = this.processed.get(eventId);
    if (processedExpiresAt !== undefined) {
      if (processedExpiresAt > now) {
        return 'processed';
      }
      this.processed.delete(eventId);
    }

    const inFlightExpiresAt = this.inFlight.get(eventId);
    if (inFlightExpiresAt !== undefined) {
      if (inFlightExpiresAt > now) {
        return 'in_flight';
      }
      this.inFlight.delete(eventId);
    }

    // Enforce global bound `inFlight.size + processed.size <= maxEntries`.
    if (this.inFlight.size >= this.maxEntries) {
      this.pruneHeadExpired(this.inFlight, now, Number.POSITIVE_INFINITY);
      if (this.inFlight.size >= this.maxEntries) {
        return 'in_flight';
      }
    }

    while (this.inFlight.size + this.processed.size >= this.maxEntries && this.processed.size > 0) {
      const oldest = this.processed.keys().next();
      if (oldest.done) {
        break;
      }
      this.processed.delete(oldest.value);
    }

    this.inFlight.set(eventId, now + this.inFlightTtlMs);
    return 'acquired';
  }

  markProcessed(eventId: string): void {
    this.inFlight.delete(eventId);
    const now = this.clock();
    this.pruneHeadExpired(this.processed, now, LAZY_PRUNE_BUDGET);
    this.pruneHeadExpired(this.inFlight, now, LAZY_PRUNE_BUDGET);

    this.processed.delete(eventId);
    this.processed.set(eventId, now + this.ttlMs);

    while (this.inFlight.size + this.processed.size > this.maxEntries && this.processed.size > 0) {
      const oldest = this.processed.keys().next();
      if (oldest.done) {
        break;
      }
      this.processed.delete(oldest.value);
    }
  }

  release(eventId: string): void {
    this.inFlight.delete(eventId);
  }

  clear(): void {
    this.inFlight.clear();
    this.processed.clear();
  }

  private pruneHeadExpired(map: Map<string, number>, now: number, budget: number): void {
    let checked = 0;
    for (const [id, expiresAt] of map) {
      if (checked >= budget) {
        break;
      }
      checked += 1;
      if (expiresAt <= now) {
        map.delete(id);
      } else {
        break;
      }
    }
  }
}
