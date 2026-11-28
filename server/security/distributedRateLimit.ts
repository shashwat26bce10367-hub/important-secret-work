/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { isProductionEnvironment } from '../config.ts';
import {
  getSharedRedisAdapter,
  InMemoryRedisClusterAdapter,
  type RedisAdapter,
} from './redisClient.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';
import { getRequestCorrelationId, securityLog } from './logger.ts';

export type RateLimitEndpointCategory =
  | 'auth'
  | 'admin'
  | 'agent_registration'
  | 'credentials'
  | 'ai_requests'
  | 'ai_inference'
  | 'file_uploads'
  | 'websocket'
  | 'tool_execution'
  | 'public';

export interface RateLimitPolicy {
  category: RateLimitEndpointCategory;
  windowMs: number;
  maxRequests: number;
  burstAllowance: number;
  maxConcurrent: number;
  abuseBlockThreshold: number;
  abuseBlockDurationMs: number;
  failClosedInProd: boolean;
}

export const DEFAULT_RATE_LIMIT_POLICIES: Record<RateLimitEndpointCategory, RateLimitPolicy> = {
  auth: {
    category: 'auth',
    windowMs: 60_000,
    maxRequests: 20,
    burstAllowance: 5,
    maxConcurrent: 10,
    abuseBlockThreshold: 15,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  admin: {
    category: 'admin',
    windowMs: 60_000,
    maxRequests: 120,
    burstAllowance: 20,
    maxConcurrent: 20,
    abuseBlockThreshold: 30,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  agent_registration: {
    category: 'agent_registration',
    windowMs: 60_000,
    maxRequests: 30,
    burstAllowance: 5,
    maxConcurrent: 10,
    abuseBlockThreshold: 15,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  credentials: {
    category: 'credentials',
    windowMs: 60_000,
    maxRequests: 40,
    burstAllowance: 5,
    maxConcurrent: 10,
    abuseBlockThreshold: 12,
    abuseBlockDurationMs: 10 * 60_000,
    failClosedInProd: true,
  },
  ai_requests: {
    category: 'ai_requests',
    windowMs: 60_000,
    maxRequests: 60,
    burstAllowance: 10,
    maxConcurrent: 12,
    abuseBlockThreshold: 25,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  ai_inference: {
    category: 'ai_inference',
    windowMs: 60_000,
    maxRequests: 30,
    burstAllowance: 5,
    maxConcurrent: 6,
    abuseBlockThreshold: 15,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  file_uploads: {
    category: 'file_uploads',
    windowMs: 60_000,
    maxRequests: 20,
    burstAllowance: 3,
    maxConcurrent: 4,
    abuseBlockThreshold: 10,
    abuseBlockDurationMs: 10 * 60_000,
    failClosedInProd: true,
  },
  websocket: {
    category: 'websocket',
    windowMs: 60_000,
    maxRequests: 120,
    burstAllowance: 20,
    maxConcurrent: 25,
    abuseBlockThreshold: 30,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  tool_execution: {
    category: 'tool_execution',
    windowMs: 60_000,
    maxRequests: 45,
    burstAllowance: 5,
    maxConcurrent: 8,
    abuseBlockThreshold: 15,
    abuseBlockDurationMs: 5 * 60_000,
    failClosedInProd: true,
  },
  public: {
    category: 'public',
    windowMs: 60_000,
    maxRequests: 180,
    burstAllowance: 30,
    maxConcurrent: 40,
    abuseBlockThreshold: 50,
    abuseBlockDurationMs: 3 * 60_000,
    failClosedInProd: false,
  },
};

export interface DistributedRateLimitCheckInput {
  category: RateLimitEndpointCategory;
  clientIp: string;
  userId?: string | null;
  agentId?: string | null;
  apiKeyId?: string | null;
  tenantId?: string | null;
  policyOverride?: Partial<RateLimitPolicy>;
  nowMs?: number;
  /**
   * Optional namespace applied ONLY when using process-local DEV_LOCAL_MEMORY_ADAPTER
   * (never applied when DISTRIBUTED_REDIS is active, preserving strict multi-instance sharing).
   */
  localFallbackNamespace?: string;
}

export interface DistributedRateLimitDecision {
  allowed: boolean;
  statusCode: 200 | 429 | 503;
  backend: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER';
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  retryAfterSeconds: number;
  temporarilyBlocked: boolean;
  reason: string;
  dimensionKey: string;
}

export interface DistributedRateLimitHealth {
  backend: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER' | 'UNCONFIGURED';
  status: 'OPERATIONAL' | 'DEGRADED' | 'BLOCKED' | 'CRITICAL';
  redis_connected: boolean;
  redis_last_ping_ms: number | null;
  last_error: string | null;
  total_checks: number;
  total_blocked: number;
  abuse_temp_blocks: number;
  concurrency_blocks: number;
  redis_outage_fail_closed_denials: number;
  active_policies: number;
}

function normalizeClientIp(rawIp: string | undefined, trustProxy: boolean, xffHeader?: string): string {
  // Never blindly trust client-supplied X-Forwarded-For unless proxy trust is explicitly configured
  if (trustProxy && xffHeader) {
    const firstHop = xffHeader.split(',')[0]?.trim();
    if (firstHop && /^[0-9a-fA-F:.]+$/.test(firstHop)) {
      return firstHop;
    }
  }
  const clean = (rawIp || 'unknown').replace(/^::ffff:/, '').trim();
  return clean || 'unknown';
}

export function extractSafeClientIp(req: Request): string {
  const trustProxy = Boolean(req.app?.get('trust proxy'));
  const xff = typeof req.headers['x-forwarded-for'] === 'string'
    ? req.headers['x-forwarded-for']
    : undefined;
  return normalizeClientIp(req.ip || req.socket?.remoteAddress, trustProxy, xff);
}

export class DistributedRateLimitEngine {
  private readonly devAdapter = new InMemoryRedisClusterAdapter();
  private injectedAdapter: RedisAdapter | null = null;
  private forceProductionModeForTests: boolean | null = null;
  private readonly activeConcurrency = new Map<string, number>();

  private totalChecks = 0;
  private totalBlocked = 0;
  private abuseTempBlocks = 0;
  private concurrencyBlocks = 0;
  private redisOutageFailClosedDenials = 0;

  setAdapterForTests(adapter: RedisAdapter | null): void {
    this.injectedAdapter = adapter;
  }

  setProductionModeForTests(flag: boolean | null): void {
    this.forceProductionModeForTests = flag;
  }

  resetForTests(): void {
    this.devAdapter.clear();
    this.activeConcurrency.clear();
    this.totalChecks = 0;
    this.totalBlocked = 0;
    this.abuseTempBlocks = 0;
    this.concurrencyBlocks = 0;
    this.redisOutageFailClosedDenials = 0;
  }

  private isProd(): boolean {
    if (this.forceProductionModeForTests !== null) {
      return this.forceProductionModeForTests;
    }
    return isProductionEnvironment();
  }

  private resolveAdapter(): {
    adapter: RedisAdapter | null;
    backend: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER';
  } {
    if (this.injectedAdapter) {
      return { adapter: this.injectedAdapter, backend: 'DISTRIBUTED_REDIS' };
    }
    const shared = getSharedRedisAdapter();
    if (shared) {
      return { adapter: shared, backend: 'DISTRIBUTED_REDIS' };
    }
    if (this.isProd()) {
      return { adapter: null, backend: 'DISTRIBUTED_REDIS' };
    }
    return { adapter: this.devAdapter, backend: 'DEV_LOCAL_MEMORY_ADAPTER' };
  }

  private buildDimensionKey(input: DistributedRateLimitCheckInput): string {
    const tenant = (input.tenantId || 'default').replace(/[^a-zA-Z0-9_-]/g, '_');
    const principal =
      (input.agentId && `agent:${input.agentId}`) ||
      (input.userId && `user:${input.userId}`) ||
      (input.apiKeyId && `key:${input.apiKeyId}`) ||
      `ip:${input.clientIp}`;
    return `${input.category}:${tenant}:${principal}`;
  }

  acquireConcurrencySlot(dimensionKey: string, maxConcurrent: number): boolean {
    const current = this.activeConcurrency.get(dimensionKey) ?? 0;
    if (current >= maxConcurrent) {
      this.concurrencyBlocks += 1;
      return false;
    }
    this.activeConcurrency.set(dimensionKey, current + 1);
    return true;
  }

  releaseConcurrencySlot(dimensionKey: string): void {
    const current = this.activeConcurrency.get(dimensionKey) ?? 0;
    if (current <= 1) {
      this.activeConcurrency.delete(dimensionKey);
    } else {
      this.activeConcurrency.set(dimensionKey, current - 1);
    }
  }

  async check(input: DistributedRateLimitCheckInput): Promise<DistributedRateLimitDecision> {
    this.totalChecks += 1;
    const basePolicy = DEFAULT_RATE_LIMIT_POLICIES[input.category];
    const policy: RateLimitPolicy = { ...basePolicy, ...input.policyOverride };
    const nowMs = input.nowMs ?? Date.now();
    const effectiveLimit = policy.maxRequests + policy.burstAllowance;
    const dimensionKey = this.buildDimensionKey(input);
    const { adapter, backend } = this.resolveAdapter();
    const keyScopePrefix =
      backend === 'DEV_LOCAL_MEMORY_ADAPTER' && input.localFallbackNamespace
        ? `${input.localFallbackNamespace}:`
        : '';
    const redisKey = `tf:rl:sw:${keyScopePrefix}${dimensionKey}`;
    const blockKey = `tf:rl:blk:${keyScopePrefix}${dimensionKey}`;
    const violationsKey = `tf:rl:vio:${keyScopePrefix}${dimensionKey}`;

    if (!adapter) {
      if (policy.failClosedInProd) {
        this.redisOutageFailClosedDenials += 1;
        this.totalBlocked += 1;
        SecurityTelemetryService.record({
          category: 'RATE_LIMIT_VIOLATION',
          severity: 'CRITICAL',
          source_module: 'DISTRIBUTED_RATE_LIMITER',
          agent_id: input.agentId ?? null,
          actor: input.userId || input.clientIp,
          tenant_id: input.tenantId || 'default',
          resource: `RATE_LIMIT:${policy.category}`,
          decision: 'DENY',
          summary: `Distributed Redis rate limiter unavailable in production for '${policy.category}'; failing closed.`,
          metadata: { category: policy.category, fail_closed: true },
        });
        return {
          allowed: false,
          statusCode: 503,
          backend: 'DISTRIBUTED_REDIS',
          limit: effectiveLimit,
          remaining: 0,
          resetAtEpochSeconds: Math.ceil((nowMs + policy.windowMs) / 1000),
          retryAfterSeconds: Math.max(1, Math.ceil(policy.windowMs / 1000)),
          temporarilyBlocked: false,
          reason: 'Distributed rate limiting service unavailable; failing closed.',
          dimensionKey,
        };
      }
      return {
        allowed: true,
        statusCode: 200,
        backend: 'DEV_LOCAL_MEMORY_ADAPTER',
        limit: effectiveLimit,
        remaining: effectiveLimit,
        resetAtEpochSeconds: Math.ceil((nowMs + policy.windowMs) / 1000),
        retryAfterSeconds: 0,
        temporarilyBlocked: false,
        reason: 'Public read endpoint permitted while distributed limiter is unconfigured.',
        dimensionKey,
      };
    }

    try {
      // 1. Check active abuse temporary block
      const blockedUntilRaw = await adapter.get(blockKey);
      if (blockedUntilRaw) {
        const blockedUntilMs = Number.parseInt(blockedUntilRaw, 10);
        if (Number.isFinite(blockedUntilMs) && blockedUntilMs > nowMs) {
          this.totalBlocked += 1;
          const retryAfterSeconds = Math.max(1, Math.ceil((blockedUntilMs - nowMs) / 1000));
          return {
            allowed: false,
            statusCode: 429,
            backend,
            limit: effectiveLimit,
            remaining: 0,
            resetAtEpochSeconds: Math.ceil(blockedUntilMs / 1000),
            retryAfterSeconds,
            temporarilyBlocked: true,
            reason: `Principal temporarily blocked due to sustained rate-limit abuse on '${policy.category}'.`,
            dimensionKey,
          };
        }
      }

      // 2. Atomic sliding window evaluation
      const member = `${nowMs}:${crypto.randomBytes(6).toString('hex')}`;
      const sw = await adapter.evalAtomicSlidingWindow({
        key: redisKey,
        nowMs,
        windowMs: policy.windowMs,
        maxAllowed: effectiveLimit,
        member,
      });

      const resetAtMs = sw.oldestMs + policy.windowMs;
      const resetAtEpochSeconds = Math.ceil(resetAtMs / 1000);

      if (!sw.allowed) {
        this.totalBlocked += 1;
        const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
        const violationCount = await adapter.incr(violationsKey);
        await adapter.pexpire(violationsKey, policy.abuseBlockDurationMs);

        let temporarilyBlocked = false;
        if (violationCount >= policy.abuseBlockThreshold) {
          temporarilyBlocked = true;
          this.abuseTempBlocks += 1;
          await adapter.set(blockKey, String(nowMs + policy.abuseBlockDurationMs), {
            px: policy.abuseBlockDurationMs,
          });
        }

        SecurityTelemetryService.record({
          category: 'RATE_LIMIT_VIOLATION',
          severity: temporarilyBlocked ? 'HIGH' : 'MEDIUM',
          source_module: 'DISTRIBUTED_RATE_LIMITER',
          agent_id: input.agentId ?? null,
          actor: input.userId || input.clientIp,
          tenant_id: input.tenantId || 'default',
          resource: `RATE_LIMIT:${policy.category}`,
          decision: 'DENY',
          summary: temporarilyBlocked
            ? `Abuse threshold reached on '${policy.category}'; temporary block enforced for ${Math.ceil(policy.abuseBlockDurationMs / 1000)}s.`
            : `Rate limit exceeded on '${policy.category}' (${sw.count}/${effectiveLimit}).`,
          metadata: {
            category: policy.category,
            count: sw.count,
            limit: effectiveLimit,
            violations: violationCount,
            temporarily_blocked: temporarilyBlocked,
          },
        });

        return {
          allowed: false,
          statusCode: 429,
          backend,
          limit: effectiveLimit,
          remaining: 0,
          resetAtEpochSeconds,
          retryAfterSeconds,
          temporarilyBlocked,
          reason: temporarilyBlocked
            ? 'Sustained abuse detected; principal temporarily blocked.'
            : 'Rate limit exceeded. Retry after backoff.',
          dimensionKey,
        };
      }

      return {
        allowed: true,
        statusCode: 200,
        backend,
        limit: effectiveLimit,
        remaining: Math.max(0, effectiveLimit - sw.count),
        resetAtEpochSeconds,
        retryAfterSeconds: 0,
        temporarilyBlocked: false,
        reason: 'Within distributed sliding-window rate limit.',
        dimensionKey,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Redis rate limiter error';
      if (policy.failClosedInProd && this.isProd()) {
        this.redisOutageFailClosedDenials += 1;
        this.totalBlocked += 1;
        return {
          allowed: false,
          statusCode: 503,
          backend,
          limit: effectiveLimit,
          remaining: 0,
          resetAtEpochSeconds: Math.ceil((nowMs + policy.windowMs) / 1000),
          retryAfterSeconds: 5,
          temporarilyBlocked: false,
          reason: `Distributed rate limit backend failed (${msg}); failing closed.`,
          dimensionKey,
        };
      }
      // In non-production or public non-critical routes, fall back safely to isolated local window
      const fallbackMember = `${nowMs}:${crypto.randomBytes(6).toString('hex')}`;
      const sw = await this.devAdapter.evalAtomicSlidingWindow({
        key: redisKey,
        nowMs,
        windowMs: policy.windowMs,
        maxAllowed: effectiveLimit,
        member: fallbackMember,
      });
      return {
        allowed: sw.allowed,
        statusCode: sw.allowed ? 200 : 429,
        backend: 'DEV_LOCAL_MEMORY_ADAPTER',
        limit: effectiveLimit,
        remaining: Math.max(0, effectiveLimit - sw.count),
        resetAtEpochSeconds: Math.ceil((sw.oldestMs + policy.windowMs) / 1000),
        retryAfterSeconds: sw.allowed ? 0 : Math.max(1, Math.ceil((sw.oldestMs + policy.windowMs - nowMs) / 1000)),
        temporarilyBlocked: false,
        reason: sw.allowed ? 'Allowed via isolated local fallback.' : 'Rate limit exceeded.',
        dimensionKey,
      };
    }
  }

  middleware(
    category: RateLimitEndpointCategory,
    policyOverride?: Partial<RateLimitPolicy>,
    localFallbackNamespace?: string
  ) {
    const policy: RateLimitPolicy = {
      ...DEFAULT_RATE_LIMIT_POLICIES[category],
      ...policyOverride,
    };
    return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      let allowNext = false;

      try {
        const clientIp = extractSafeClientIp(req);
        const userId =
          (req as Request & { operator?: { uid?: string } }).operator?.uid ?? null;
        const agentId =
          typeof req.headers['x-trustfabric-agent-id'] === 'string'
            ? req.headers['x-trustfabric-agent-id']
            : null;
        const tenantId =
          typeof req.headers['x-trustfabric-tenant-id'] === 'string'
            ? req.headers['x-trustfabric-tenant-id']
            : 'default';

        const decision = await this.check({
          category,
          clientIp,
          userId,
          agentId,
          tenantId,
          policyOverride,
          localFallbackNamespace,
        });

        res.setHeader('X-RateLimit-Limit', String(decision.limit));
        res.setHeader('X-RateLimit-Remaining', String(decision.remaining));
        res.setHeader('X-RateLimit-Reset', String(decision.resetAtEpochSeconds));

        if (!decision.allowed) {
          res.setHeader('Retry-After', String(decision.retryAfterSeconds));
          securityLog('warn', 'distributed_rate_limit_denied', {
            correlationId: getRequestCorrelationId(req),
            category,
            statusCode: decision.statusCode,
            temporarilyBlocked: decision.temporarilyBlocked,
            path: req.originalUrl || req.path,
          });
          res.status(decision.statusCode).json({
            detail: decision.reason,
            category,
            retry_after_seconds: decision.retryAfterSeconds,
            temporarily_blocked: decision.temporarilyBlocked,
          });
          return;
        }

        if (!this.acquireConcurrencySlot(decision.dimensionKey, policy.maxConcurrent)) {
          res.setHeader('Retry-After', '2');
          res.status(429).json({
            detail: `Concurrent request limit (${policy.maxConcurrent}) exceeded for '${category}'.`,
            category,
            retry_after_seconds: 2,
          });
          return;
        }

        let released = false;
        const release = () => {
          if (!released) {
            released = true;
            this.releaseConcurrencySlot(decision.dimensionKey);
          }
        };
        res.on('finish', release);
        res.on('close', release);
        allowNext = true;
      } catch (err) {
        next(err);
        return;
      }

      if (allowNext) {
        next();
      }
    };
  }

  getHealth(): DistributedRateLimitHealth {
    const { adapter, backend } = this.resolveAdapter();
    if (!adapter) {
      return {
        backend: 'UNCONFIGURED',
        status: this.isProd() ? 'BLOCKED' : 'DEGRADED',
        redis_connected: false,
        redis_last_ping_ms: null,
        last_error: 'TRUSTFABRIC_REDIS_URL is not configured.',
        total_checks: this.totalChecks,
        total_blocked: this.totalBlocked,
        abuse_temp_blocks: this.abuseTempBlocks,
        concurrency_blocks: this.concurrencyBlocks,
        redis_outage_fail_closed_denials: this.redisOutageFailClosedDenials,
        active_policies: Object.keys(DEFAULT_RATE_LIMIT_POLICIES).length,
      };
    }

    const adapterHealth = adapter.getHealth();
    const isRemote = backend === 'DISTRIBUTED_REDIS';
    const isConnected = isRemote && adapterHealth.connected;
    const status: DistributedRateLimitHealth['status'] = !isRemote
      ? 'DEGRADED'
      : isConnected
        ? 'OPERATIONAL'
        : 'BLOCKED';

    return {
      backend,
      status,
      redis_connected: isConnected,
      redis_last_ping_ms: isRemote ? adapterHealth.last_ping_ms : null,
      last_error: isRemote ? adapterHealth.last_error : null,
      total_checks: this.totalChecks,
      total_blocked: this.totalBlocked,
      abuse_temp_blocks: this.abuseTempBlocks,
      concurrency_blocks: this.concurrencyBlocks,
      redis_outage_fail_closed_denials: this.redisOutageFailClosedDenials,
      active_policies: Object.keys(DEFAULT_RATE_LIMIT_POLICIES).length,
    };
  }

  async checkHealth(timeoutMs = 1500): Promise<DistributedRateLimitHealth> {
    const { adapter, backend } = this.resolveAdapter();
    if (!adapter) {
      return {
        backend: 'UNCONFIGURED',
        status: this.isProd() ? 'BLOCKED' : 'DEGRADED',
        redis_connected: false,
        redis_last_ping_ms: null,
        last_error: 'TRUSTFABRIC_REDIS_URL is not configured.',
        total_checks: this.totalChecks,
        total_blocked: this.totalBlocked,
        abuse_temp_blocks: this.abuseTempBlocks,
        concurrency_blocks: this.concurrencyBlocks,
        redis_outage_fail_closed_denials: this.redisOutageFailClosedDenials,
        active_policies: Object.keys(DEFAULT_RATE_LIMIT_POLICIES).length,
      };
    }

    const isRemote = backend === 'DISTRIBUTED_REDIS';
    const ping = isRemote ? await adapter.ping(timeoutMs) : { ok: true, latencyMs: 0, error: undefined };
    const adapterHealth = adapter.getHealth();
    const status: DistributedRateLimitHealth['status'] = !isRemote
      ? 'DEGRADED'
      : ping.ok
        ? 'OPERATIONAL'
        : 'BLOCKED';

    return {
      backend,
      status,
      redis_connected: isRemote && ping.ok,
      redis_last_ping_ms: isRemote ? (ping.ok ? ping.latencyMs : adapterHealth.last_ping_ms) : null,
      last_error: isRemote ? (ping.ok ? null : (ping.error ?? adapterHealth.last_error ?? 'Redis PING failed')) : null,
      total_checks: this.totalChecks,
      total_blocked: this.totalBlocked,
      abuse_temp_blocks: this.abuseTempBlocks,
      concurrency_blocks: this.concurrencyBlocks,
      redis_outage_fail_closed_denials: this.redisOutageFailClosedDenials,
      active_policies: Object.keys(DEFAULT_RATE_LIMIT_POLICIES).length,
    };
  }
}

export const DistributedRateLimiter = new DistributedRateLimitEngine();
