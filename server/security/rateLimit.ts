import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { isProductionEnvironment } from '../config.ts';
import { getRequestCorrelationId, securityLog } from './logger.ts';
import { getSharedRedisAdapter } from './redisClient.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';

export interface RateLimiterOptions {
  windowMs: number;
  max: number;
  keyPrefix: string;
  envMaxVar?: string;
  keyResolver?: (req: Request) => string;
  /**
   * When true (default for non-read prefixes), Redis outages fail closed with HTTP 503.
   */
  failClosedOnRedisOutage?: boolean;
  /**
   * When true, missing Redis in production fails closed with HTTP 503.
   */
  failClosedWhenUnconfiguredInProd?: boolean;
}

interface BucketEntry {
  timestamps: number[];
}

const activeStores: Array<Map<string, BucketEntry>> = [];

export function resetRateLimitersForTests(): void {
  for (const map of activeStores) {
    map.clear();
  }
}

/**
 * Resolves the authoritative client IP strictly from Express's proxy-aware
 * `req.ip` (governed by `app.set('trust proxy', ...)`), falling back to
 * `req.socket.remoteAddress`. Never reads raw client-controlled
 * `X-Forwarded-For` headers directly.
 */
export function resolveClientIp(req: Request): string {
  const rawIp = (req.ip || req.socket?.remoteAddress || 'unknown').trim();
  if (rawIp.startsWith('::ffff:')) {
    return rawIp.slice(7);
  }
  return rawIp || 'unknown';
}

function resolveClientKey(req: Request, keyPrefix: string): string {
  return `${keyPrefix}:${resolveClientIp(req)}`;
}

function isSensitivePrefix(keyPrefix: string): boolean {
  const lower = keyPrefix.toLowerCase();
  if (lower.endsWith('-read') || lower === 'datashadow-resources') {
    return false;
  }
  return true;
}

export function createRateLimiter(options: RateLimiterOptions) {
  const buckets = new Map<string, BucketEntry>();
  activeStores.push(buckets);
  const sensitive = isSensitivePrefix(options.keyPrefix);
  const failClosedOnOutage = options.failClosedOnRedisOutage ?? sensitive;
  // Preserve admin-session 403 production guard while failing closed on all other sensitive routes
  const failClosedUnconfiguredProd =
    options.failClosedWhenUnconfiguredInProd ??
    (sensitive && options.keyPrefix !== 'admin-session');

  return async function rateLimitMiddleware(
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> {
    let allowNext = false;

    try {
      const now = Date.now();
      let maxAllowed = options.max;
      if (options.envMaxVar) {
        const envRaw = Number(process.env[options.envMaxVar]);
        if (Number.isFinite(envRaw) && envRaw >= 1) {
          maxAllowed = Math.floor(envRaw);
        }
      }

      const clientIp = resolveClientIp(req);
      const customSuffix = options.keyResolver ? options.keyResolver(req) : null;
      const key = customSuffix
        ? `${options.keyPrefix}:${customSuffix}:${clientIp}`
        : resolveClientKey(req, options.keyPrefix);

      const redis = getSharedRedisAdapter();
      const isProd = isProductionEnvironment();

      // Shared distributed Redis sliding window path (used by all 21 route limiters)
      if (redis) {
        const redisKey = `tf:rl:route:${key}`;
        const member = `${now}:${crypto.randomBytes(6).toString('hex')}`;
        try {
          const sw = await redis.evalAtomicSlidingWindow({
            key: redisKey,
            nowMs: now,
            windowMs: options.windowMs,
            maxAllowed,
            member,
          });

          if (!sw.allowed) {
            const retryAfterSeconds = Math.max(
              1,
              Math.ceil((sw.oldestMs + options.windowMs - now) / 1000)
            );
            securityLog('warn', 'rate_limit_exceeded', {
              correlationId: getRequestCorrelationId(req),
              keyPrefix: options.keyPrefix,
              backend: 'DISTRIBUTED_REDIS',
              clientIp,
              method: req.method,
              path: req.originalUrl || req.path,
              retryAfterSeconds,
            });
            SecurityTelemetryService.record({
              category: 'RATE_LIMIT_VIOLATION',
              severity: 'MEDIUM',
              source_module: 'DISTRIBUTED_ROUTE_RATE_LIMITER',
              actor: clientIp,
              resource: `${options.keyPrefix}:${req.originalUrl || req.path}`,
              decision: 'DENY',
              summary: `Distributed rate limit exceeded on '${options.keyPrefix}' (${maxAllowed}/${Math.round(options.windowMs / 1000)}s).`,
              metadata: {
                key_prefix: options.keyPrefix,
                backend: 'DISTRIBUTED_REDIS',
                method: req.method,
                retry_after_seconds: retryAfterSeconds,
              },
            });
            res.setHeader('X-RateLimit-Limit', String(maxAllowed));
            res.setHeader('X-RateLimit-Remaining', '0');
            res.setHeader('Retry-After', String(retryAfterSeconds));
            res.status(429).json({
              detail: 'Rate limit exceeded. Please retry after the cooldown window.',
              retry_after_seconds: retryAfterSeconds,
            });
            return;
          }

          res.setHeader('X-RateLimit-Limit', String(maxAllowed));
          res.setHeader(
            'X-RateLimit-Remaining',
            String(Math.max(0, maxAllowed - sw.count))
          );
          allowNext = true;
        } catch (err) {
          const errMsg =
            err instanceof Error ? err.message : 'Distributed Redis rate limiter error';
          if (failClosedOnOutage) {
            securityLog('error', 'distributed_rate_limit_redis_unavailable', {
              correlationId: getRequestCorrelationId(req),
              keyPrefix: options.keyPrefix,
              method: req.method,
              path: req.originalUrl || req.path,
              error: errMsg,
            });
            SecurityTelemetryService.record({
              category: 'RATE_LIMIT_VIOLATION',
              severity: 'CRITICAL',
              source_module: 'DISTRIBUTED_ROUTE_RATE_LIMITER',
              actor: clientIp,
              resource: `${options.keyPrefix}:${req.originalUrl || req.path}`,
              decision: 'DENY',
              summary: `Distributed Redis rate limiter failed on '${options.keyPrefix}' (${errMsg}); failing closed.`,
              metadata: {
                key_prefix: options.keyPrefix,
                fail_closed: true,
                error: errMsg,
              },
            });
            res.setHeader('Retry-After', '5');
            res.status(503).json({
              detail:
                'Distributed rate limiting backend unavailable; failing closed.',
              error_code: 'RATE_LIMIT_BACKEND_UNAVAILABLE',
              retry_after_seconds: 5,
            });
            return;
          }
          // Non-sensitive read routes may fall back to isolated local bucket
        }
      } else if (isProd && failClosedUnconfiguredProd) {
        SecurityTelemetryService.record({
          category: 'RATE_LIMIT_VIOLATION',
          severity: 'CRITICAL',
          source_module: 'DISTRIBUTED_ROUTE_RATE_LIMITER',
          actor: clientIp,
          resource: `${options.keyPrefix}:${req.originalUrl || req.path}`,
          decision: 'DENY',
          summary: `Distributed Redis rate limiter unconfigured in production on '${options.keyPrefix}'; failing closed.`,
          metadata: { key_prefix: options.keyPrefix, fail_closed: true },
        });
        res.setHeader('Retry-After', '5');
        res.status(503).json({
          detail:
            'Distributed Redis rate limiting is required in production; failing closed.',
          error_code: 'RATE_LIMIT_BACKEND_UNCONFIGURED',
          retry_after_seconds: 5,
        });
        return;
      }

      if (!allowNext) {
        // Isolated local fallback (development/test or non-sensitive read fallback)
        const cutoff = now - options.windowMs;
        const entry = buckets.get(key) ?? { timestamps: [] };
        entry.timestamps = entry.timestamps.filter((ts) => ts > cutoff);

        if (entry.timestamps.length >= maxAllowed) {
          const oldest = entry.timestamps[0] ?? now;
          const retryAfterSeconds = Math.max(
            1,
            Math.ceil((oldest + options.windowMs - now) / 1000)
          );
          securityLog('warn', 'rate_limit_exceeded', {
            correlationId: getRequestCorrelationId(req),
            keyPrefix: options.keyPrefix,
            backend: 'DEV_LOCAL_MEMORY_ADAPTER',
            clientIp,
            method: req.method,
            path: req.originalUrl || req.path,
            retryAfterSeconds,
          });
          SecurityTelemetryService.record({
            category: 'RATE_LIMIT_VIOLATION',
            severity: 'MEDIUM',
            source_module: 'API_RATE_LIMITER',
            actor: clientIp,
            resource: `${options.keyPrefix}:${req.originalUrl || req.path}`,
            decision: 'DENY',
            summary: `Rate limit exceeded on '${options.keyPrefix}' (${maxAllowed}/${Math.round(options.windowMs / 1000)}s).`,
            metadata: {
              key_prefix: options.keyPrefix,
              method: req.method,
              retry_after_seconds: retryAfterSeconds,
            },
          });
          res.setHeader('X-RateLimit-Limit', String(maxAllowed));
          res.setHeader('X-RateLimit-Remaining', '0');
          res.setHeader('Retry-After', String(retryAfterSeconds));
          res.status(429).json({
            detail: 'Rate limit exceeded. Please retry after the cooldown window.',
            retry_after_seconds: retryAfterSeconds,
          });
          return;
        }

        entry.timestamps.push(now);
        buckets.set(key, entry);

        // Opportunistic pruning to bound memory usage
        if (buckets.size > 1000) {
          for (const [k, v] of buckets.entries()) {
            if (v.timestamps.length === 0 || v.timestamps[v.timestamps.length - 1] <= cutoff) {
              buckets.delete(k);
            }
          }
        }

        res.setHeader('X-RateLimit-Limit', String(maxAllowed));
        res.setHeader(
          'X-RateLimit-Remaining',
          String(Math.max(0, maxAllowed - entry.timestamps.length))
        );
        allowNext = true;
      }
    } catch (err) {
      next(err);
      return;
    }

    if (allowNext) {
      next();
    }
  };
}
