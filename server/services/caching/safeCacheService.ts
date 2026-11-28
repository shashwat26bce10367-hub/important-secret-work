/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export interface CacheEntry<T> {
  value: T;
  expiresAt: number;
  tags: string[];
  accessedAt: number;
  approxBytes: number;
}

export interface CacheStats {
  hits: number;
  misses: number;
  hit_ratio_pct: number;
  current_entries: number;
  max_entries: number;
  approx_bytes: number;
  max_memory_bytes: number;
  evictions: number;
  invalidations: number;
}

export type CacheDomainTag =
  | 'agents'
  | 'policies'
  | 'credentials'
  | 'containment'
  | 'evidence'
  | 'oracle'
  | 'proofloop'
  | 'phantomnet'
  | 'intelligence'
  | 'behavioral'
  | 'resources'
  | 'decoys'
  | 'datashadow'
  | 'gateway'
  | 'health';

function estimatePayloadBytes(value: unknown): number {
  if (value === null || value === undefined) return 32;
  if (typeof value === 'string') return 32 + value.length * 2;
  if (typeof value === 'number' || typeof value === 'boolean') return 32;
  try {
    return 64 + JSON.stringify(value).length * 2;
  } catch {
    return 512;
  }
}

export class SafeCacheService {
  private static instance: SafeCacheService | null = null;
  private cache = new Map<string, CacheEntry<unknown>>();
  private versionMap = new Map<string, number>();
  private maxEntries: number;
  private maxMemoryBytes: number;
  private defaultTtlMs: number;
  private approxBytes = 0;
  private hits = 0;
  private misses = 0;
  private evictions = 0;
  private invalidations = 0;

  private constructor(
    maxEntries = 500,
    defaultTtlMs = 15000,
    maxMemoryBytes = 16 * 1024 * 1024
  ) {
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
    this.maxMemoryBytes = maxMemoryBytes;
  }

  public static getInstance(): SafeCacheService {
    if (!SafeCacheService.instance) {
      SafeCacheService.instance = new SafeCacheService();
    }
    return SafeCacheService.instance;
  }

  /**
   * Monotonic version counters for reactive cache invalidation.
   */
  public getVersion(tag: string): number {
    return this.versionMap.get(tag) ?? 1;
  }

  public bumpVersion(tag: string): number {
    const current = this.getVersion(tag);
    this.versionMap.set(tag, current + 1);
    return current + 1;
  }

  /**
   * Retrieves a cached value if present and unexpired in O(1) time.
   * Promotes hit entry to most-recently-used position in O(1) via Map deletion + re-insertion.
   * Fails open (returns null) on any unexpected internal error.
   */
  public get<T>(key: string): T | null {
    try {
      const entry = this.cache.get(key) as CacheEntry<T> | undefined;
      if (!entry) {
        this.misses++;
        return null;
      }

      const now = Date.now();
      if (entry.expiresAt <= now) {
        this.deleteEntry(key, entry);
        this.misses++;
        return null;
      }

      entry.accessedAt = now;
      // O(1) LRU promotion in JavaScript Map iteration order
      this.cache.delete(key);
      this.cache.set(key, entry);
      this.hits++;
      return entry.value;
    } catch {
      this.misses++;
      return null;
    }
  }

  /**
   * Stores a non-sensitive aggregate/read-only value with explicit tags and TTL.
   * NEVER store unverified authorization or raw credentials.
   */
  public set<T>(key: string, value: T, ttlMs?: number, tags: string[] = []): void {
    try {
      const now = Date.now();
      const effectiveTtl = Math.max(1000, ttlMs ?? this.defaultTtlMs);
      const entryBytes = estimatePayloadBytes(value);

      const existing = this.cache.get(key);
      if (existing) {
        this.deleteEntry(key, existing);
      }

      while (
        this.cache.size > 0 &&
        (this.cache.size >= this.maxEntries ||
          this.approxBytes + entryBytes > this.maxMemoryBytes)
      ) {
        if (!this.evictOldest()) break;
      }

      if (entryBytes > this.maxMemoryBytes) {
        // Single payload exceeds entire cache budget; skip caching cleanly
        return;
      }

      this.cache.set(key, {
        value,
        expiresAt: now + effectiveTtl,
        tags,
        accessedAt: now,
        approxBytes: entryBytes,
      });
      this.approxBytes += entryBytes;
    } catch {
      // Fail open safely — cache write errors must never break request handling
    }
  }

  /**
   * Race-safe conditional cache write: only commits if no concurrent invalidation
   * bumped `versionTag` since the reader captured `expectedVersion`.
   */
  public setIfVersionMatches<T>(
    key: string,
    value: T,
    versionTag: string,
    expectedVersion: number,
    ttlMs?: number,
    tags: string[] = []
  ): boolean {
    try {
      if (this.getVersion(versionTag) !== expectedVersion) {
        return false;
      }
      this.set(key, value, ttlMs, tags);
      return true;
    } catch {
      return false;
    }
  }

  private deleteEntry(key: string, entry?: CacheEntry<unknown>): void {
    const target = entry ?? this.cache.get(key);
    if (!target) return;
    if (this.cache.delete(key)) {
      this.approxBytes = Math.max(0, this.approxBytes - target.approxBytes);
    }
  }

  /**
   * O(1) LRU eviction using Map insertion/access order.
   */
  private evictOldest(): boolean {
    const oldestKey = this.cache.keys().next().value as string | undefined;
    if (!oldestKey) return false;
    const entry = this.cache.get(oldestKey);
    this.deleteEntry(oldestKey, entry);
    this.evictions++;
    return true;
  }

  /**
   * Immediately invalidates all entries containing the given tag and increments its monotonic version.
   */
  public invalidateTag(tag: string): number {
    try {
      this.bumpVersion(tag);
      let count = 0;
      for (const [key, entry] of this.cache.entries()) {
        if (entry.tags.includes(tag)) {
          this.deleteEntry(key, entry);
          count++;
        }
      }
      this.invalidations += count;
      return count;
    } catch {
      return 0;
    }
  }

  /**
   * Invalidate a specific cache key directly.
   */
  public invalidateKey(key: string): boolean {
    const entry = this.cache.get(key);
    if (!entry) return false;
    this.deleteEntry(key, entry);
    this.invalidations++;
    return true;
  }

  /**
   * Domain-specific invalidation helpers
   */
  public invalidateAgents(): void {
    this.invalidateTag('agents');
    this.invalidateTag('intelligence');
    this.invalidateTag('behavioral');
  }

  public invalidateCredentials(): void {
    this.invalidateTag('credentials');
    this.invalidateTag('agents');
    this.invalidateTag('gateway');
  }

  public invalidateResources(): void {
    this.invalidateTag('resources');
    this.invalidateTag('decoys');
    this.invalidateTag('datashadow');
  }

  public invalidatePolicies(): void {
    this.invalidateTag('policies');
    this.invalidateTag('gateway');
  }

  public invalidateContainment(): void {
    this.invalidateTag('containment');
    this.invalidateTag('agents');
    this.invalidateTag('intelligence');
    this.invalidateTag('phantomnet');
  }

  public invalidateEvidence(): void {
    this.invalidateTag('evidence');
    this.invalidateTag('oracle');
    this.invalidateTag('proofloop');
    this.invalidateTag('intelligence');
  }

  public invalidateAll(): void {
    const size = this.cache.size;
    this.cache.clear();
    this.versionMap.clear();
    this.approxBytes = 0;
    this.invalidations += size;
  }

  public getStats(): CacheStats {
    const total = this.hits + this.misses;
    const hit_ratio_pct = total > 0 ? Number(((this.hits / total) * 100).toFixed(1)) : 0;

    return {
      hits: this.hits,
      misses: this.misses,
      hit_ratio_pct,
      current_entries: this.cache.size,
      max_entries: this.maxEntries,
      approx_bytes: this.approxBytes,
      max_memory_bytes: this.maxMemoryBytes,
      evictions: this.evictions,
      invalidations: this.invalidations,
    };
  }

  public resetStatsForTests(): void {
    this.cache.clear();
    this.versionMap.clear();
    this.approxBytes = 0;
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
    this.invalidations = 0;
  }
}

export const safeCache = SafeCacheService.getInstance();
