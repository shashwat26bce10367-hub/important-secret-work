/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import { isProductionEnvironment } from '../config.ts';
import { canonicalJsonStringify, sha256Hex } from './hashing.ts';
import {
  getSharedRedisAdapter,
  InMemoryRedisClusterAdapter,
  type RedisAdapter,
} from './redisClient.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';

export type DistributedReplayOutcome =
  | 'MESSAGE_ACCEPTED'
  | 'REPLAY_DETECTED'
  | 'NONCE_ALREADY_USED'
  | 'CROSS_AGENT_NONCE_REUSE'
  | 'CREDENTIAL_REUSE_DETECTED'
  | 'FINGERPRINT_MISMATCH'
  | 'INVALID_SIGNATURE'
  | 'MESSAGE_EXPIRED'
  | 'MESSAGE_NOT_YET_VALID'
  | 'REPLAY_SERVICE_UNAVAILABLE';

export interface DistributedReplayInput {
  agent_id: string;
  receiver_agent_id?: string;
  message_id: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  request_fingerprint?: string;
  payload_for_fingerprint?: Record<string, unknown>;
  credential_token_hash?: string;
  signature_base64?: string;
  signing_bytes?: Buffer;
  public_key_spki_pem?: string;
  nowMs?: number;
  tenant_id?: string;
}

export interface DistributedReplayResult {
  accepted: boolean;
  outcome: DistributedReplayOutcome;
  scope: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER';
  fail_closed: boolean;
  checked_at: string;
  request_fingerprint: string;
  reason: string;
}

export interface DistributedReplayMetrics {
  backend_mode: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER' | 'UNCONFIGURED';
  status: 'OPERATIONAL' | 'DEGRADED' | 'UNCONFIGURED' | 'CRITICAL';
  fail_closed: boolean;
  ttl_seconds: number;
  max_clock_skew_seconds: number;
  checks_total: number;
  accepted_total: number;
  replays_blocked: number;
  cross_agent_nonce_blocked: number;
  expired_blocked: number;
  future_skew_blocked: number;
  service_unavailable_denials: number;
  redis_connected: boolean;
  redis_last_ping_ms: number | null;
  last_error: string | null;
}

const DEFAULT_REPLAY_TTL_SECONDS = 900; // 15 min
const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300; // 5 min

export function getReplayConfig(): {
  ttlSeconds: number;
  maxClockSkewSeconds: number;
  failClosed: boolean;
} {
  const rawTtl = Number(process.env.TRUSTFABRIC_REPLAY_TTL_SECONDS);
  const ttlSeconds =
    Number.isFinite(rawTtl) && rawTtl >= 10 && rawTtl <= 86_400
      ? Math.floor(rawTtl)
      : DEFAULT_REPLAY_TTL_SECONDS;

  const rawSkew = Number(process.env.TRUSTFABRIC_REPLAY_MAX_CLOCK_SKEW_SECONDS);
  const maxClockSkewSeconds =
    Number.isFinite(rawSkew) && rawSkew >= 0 && rawSkew <= 3600
      ? Math.floor(rawSkew)
      : DEFAULT_MAX_CLOCK_SKEW_SECONDS;

  const rawFailClosed = (process.env.TRUSTFABRIC_REPLAY_FAIL_CLOSED ?? 'true')
    .trim()
    .toLowerCase();
  const failClosed = rawFailClosed !== 'false';

  return { ttlSeconds, maxClockSkewSeconds, failClosed };
}

export function computeRequestFingerprint(params: {
  agent_id: string;
  receiver_agent_id?: string;
  message_id: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  payload?: Record<string, unknown>;
}): string {
  return sha256Hex(
    canonicalJsonStringify({
      agent_id: params.agent_id,
      receiver_agent_id: params.receiver_agent_id ?? 'CONTROL_PLANE',
      message_id: params.message_id,
      nonce: params.nonce,
      issued_at: params.issued_at,
      expires_at: params.expires_at,
      payload: params.payload ?? {},
    })
  );
}

/**
 * Centralized Distributed Replay Protection Service.
 * - Uses atomic Redis `SET key value NX PX ttlMs` so concurrent replay attempts
 *   across multiple backend instances can NEVER both succeed.
 * - Fails closed in production if Redis is unavailable (never silently falls back
 *   to unsafe process-local RAM in production).
 * - Provides a clearly isolated development/test adapter in non-production mode.
 */
export class DistributedReplayProtectionEngine {
  private readonly devAdapter = new InMemoryRedisClusterAdapter();
  private injectedAdapter: RedisAdapter | null = null;
  private forceProductionModeForTests: boolean | null = null;

  private checksTotal = 0;
  private acceptedTotal = 0;
  private replaysBlocked = 0;
  private crossAgentNonceBlocked = 0;
  private expiredBlocked = 0;
  private futureSkewBlocked = 0;
  private serviceUnavailableDenials = 0;
  private lastError: string | null = null;

  constructor(adapter?: RedisAdapter) {
    if (adapter) {
      this.injectedAdapter = adapter;
    }
  }

  setAdapterForTests(adapter: RedisAdapter | null): void {
    this.injectedAdapter = adapter;
  }

  setProductionModeForTests(flag: boolean | null): void {
    this.forceProductionModeForTests = flag;
  }

  resetForTests(): void {
    this.devAdapter.clear();
    this.checksTotal = 0;
    this.acceptedTotal = 0;
    this.replaysBlocked = 0;
    this.crossAgentNonceBlocked = 0;
    this.expiredBlocked = 0;
    this.futureSkewBlocked = 0;
    this.serviceUnavailableDenials = 0;
    this.lastError = null;
  }

  private isProd(): boolean {
    if (this.forceProductionModeForTests !== null) {
      return this.forceProductionModeForTests;
    }
    return isProductionEnvironment();
  }

  private resolveAdapter(): {
    adapter: RedisAdapter | null;
    scope: 'DISTRIBUTED_REDIS' | 'DEV_LOCAL_MEMORY_ADAPTER';
  } {
    if (this.injectedAdapter) {
      return {
        adapter: this.injectedAdapter,
        scope:
          this.injectedAdapter.mode === 'REDIS_REMOTE'
            ? 'DISTRIBUTED_REDIS'
            : 'DISTRIBUTED_REDIS',
      };
    }
    const shared = getSharedRedisAdapter();
    if (shared) {
      return { adapter: shared, scope: 'DISTRIBUTED_REDIS' };
    }
    if (this.isProd()) {
      return { adapter: null, scope: 'DISTRIBUTED_REDIS' };
    }
    return { adapter: this.devAdapter, scope: 'DEV_LOCAL_MEMORY_ADAPTER' };
  }

  async checkAndRegister(input: DistributedReplayInput): Promise<DistributedReplayResult> {
    this.checksTotal += 1;
    const cfg = getReplayConfig();
    const nowMs = input.nowMs ?? Date.now();
    const checkedAt = new Date(nowMs).toISOString();

    const computedFingerprint = computeRequestFingerprint({
      agent_id: input.agent_id,
      receiver_agent_id: input.receiver_agent_id,
      message_id: input.message_id,
      nonce: input.nonce,
      issued_at: input.issued_at,
      expires_at: input.expires_at,
      payload: input.payload_for_fingerprint,
    });

    const { adapter, scope } = this.resolveAdapter();

    // 1. Validate request fingerprint if caller supplied one
    if (
      input.request_fingerprint &&
      input.request_fingerprint !== computedFingerprint
    ) {
      this.replaysBlocked += 1;
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'HIGH',
        source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
        agent_id: input.agent_id,
        tenant_id: input.tenant_id,
        decision: 'DENY',
        summary: `Request fingerprint mismatch detected for message '${input.message_id}' from '${input.agent_id}'.`,
        metadata: { message_id: input.message_id, outcome: 'FINGERPRINT_MISMATCH' },
      });
      return {
        accepted: false,
        outcome: 'FINGERPRINT_MISMATCH',
        scope,
        fail_closed: cfg.failClosed,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: 'Request fingerprint does not match canonical signed envelope.',
      };
    }

    // 2. Verify Ed25519 signature when public key and signature are provided
    if (input.signature_base64 && input.signing_bytes && input.public_key_spki_pem) {
      try {
        const pubKey = crypto.createPublicKey(input.public_key_spki_pem);
        const sigBuf = Buffer.from(input.signature_base64, 'base64');
        const valid = crypto.verify(null, input.signing_bytes, pubKey, sigBuf);
        if (!valid) {
          this.replaysBlocked += 1;
          SecurityTelemetryService.record({
            category: 'SIGNATURE_VERIFICATION_FAILURE',
            severity: 'CRITICAL',
            source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
            agent_id: input.agent_id,
            tenant_id: input.tenant_id,
            decision: 'DENY',
            summary: `Invalid Ed25519 signature rejected on message '${input.message_id}' from '${input.agent_id}'.`,
            metadata: { message_id: input.message_id },
          });
          return {
            accepted: false,
            outcome: 'INVALID_SIGNATURE',
            scope,
            fail_closed: cfg.failClosed,
            checked_at: checkedAt,
            request_fingerprint: computedFingerprint,
            reason: 'Cryptographic Ed25519 signature verification failed.',
          };
        }
      } catch {
        this.replaysBlocked += 1;
        return {
          accepted: false,
          outcome: 'INVALID_SIGNATURE',
          scope,
          fail_closed: cfg.failClosed,
          checked_at: checkedAt,
          request_fingerprint: computedFingerprint,
          reason: 'Malformed signature or public key material.',
        };
      }
    }

    // 3. Validate timestamps, clock skew, and expiration
    const issuedMs = Date.parse(input.issued_at);
    const expiresMs = Date.parse(input.expires_at);
    const maxSkewMs = cfg.maxClockSkewSeconds * 1000;

    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
      this.expiredBlocked += 1;
      return {
        accepted: false,
        outcome: 'MESSAGE_EXPIRED',
        scope,
        fail_closed: cfg.failClosed,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: 'Unparseable issued_at or expires_at timestamp.',
      };
    }

    if (issuedMs > nowMs + maxSkewMs) {
      this.futureSkewBlocked += 1;
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'MEDIUM',
        source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
        agent_id: input.agent_id,
        tenant_id: input.tenant_id,
        decision: 'DENY',
        summary: `Rejected future-dated message '${input.message_id}' exceeding ${cfg.maxClockSkewSeconds}s clock skew.`,
        metadata: { issued_at: input.issued_at, max_skew_seconds: cfg.maxClockSkewSeconds },
      });
      return {
        accepted: false,
        outcome: 'MESSAGE_NOT_YET_VALID',
        scope,
        fail_closed: cfg.failClosed,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: `Message issued_at exceeds allowed clock skew (${cfg.maxClockSkewSeconds}s).`,
      };
    }

    if (expiresMs <= nowMs) {
      this.expiredBlocked += 1;
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'MEDIUM',
        source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
        agent_id: input.agent_id,
        tenant_id: input.tenant_id,
        decision: 'DENY',
        summary: `Rejected expired message '${input.message_id}' from '${input.agent_id}'.`,
        metadata: { expires_at: input.expires_at },
      });
      return {
        accepted: false,
        outcome: 'MESSAGE_EXPIRED',
        scope,
        fail_closed: cfg.failClosed,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: `Message expired at ${input.expires_at}.`,
      };
    }

    // 4. Fail-closed check when distributed Redis adapter is missing in production
    if (!adapter) {
      this.serviceUnavailableDenials += 1;
      this.lastError = 'Distributed Redis replay store is not configured in production.';
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'CRITICAL',
        source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
        agent_id: input.agent_id,
        tenant_id: input.tenant_id,
        decision: 'DENY',
        summary:
          'CRITICAL: Distributed Redis replay backend is unavailable in production; failing closed.',
        metadata: { fail_closed: true, outcome: 'REPLAY_SERVICE_UNAVAILABLE' },
      });
      return {
        accepted: false,
        outcome: 'REPLAY_SERVICE_UNAVAILABLE',
        scope: 'DISTRIBUTED_REDIS',
        fail_closed: true,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason:
          'Distributed replay store unavailable in production; failing closed per zero-trust policy.',
      };
    }

    const ttlMs = Math.max(
      10_000,
      Math.min(Math.max(expiresMs - nowMs, cfg.ttlSeconds * 1000), 86_400_000)
    );

    const tenantPrefix = (input.tenant_id || 'default').replace(/[^a-zA-Z0-9_-]/g, '_');
    const globalNonceKey = `tf:replay:${tenantPrefix}:nonce:${sha256Hex(input.nonce)}`;
    const msgKey = `tf:replay:${tenantPrefix}:msg:${sha256Hex(`${input.agent_id}:${input.receiver_agent_id ?? ''}:${input.message_id}`)}`;
    const credKey = input.credential_token_hash
      ? `tf:replay:${tenantPrefix}:cred:${sha256Hex(`${input.credential_token_hash}:${input.nonce}`)}`
      : null;

    const bindingRecord = JSON.stringify({
      agent_id: input.agent_id,
      receiver_agent_id: input.receiver_agent_id ?? null,
      message_id: input.message_id,
      fingerprint: computedFingerprint,
      recorded_at: checkedAt,
    });

    try {
      // Atomic SET NX PX on global nonce key prevents BOTH same-agent replay AND cross-agent nonce reuse
      const nonceClaim = await adapter.set(globalNonceKey, bindingRecord, {
        nx: true,
        px: ttlMs,
      });

      if (nonceClaim !== 'OK') {
        const existingRaw = await adapter.get(globalNonceKey);
        let existingAgent: string | null = null;
        if (existingRaw) {
          try {
            existingAgent = (JSON.parse(existingRaw) as { agent_id?: string }).agent_id ?? null;
          } catch {
            existingAgent = null;
          }
        }
        const isCrossAgent = Boolean(existingAgent && existingAgent !== input.agent_id);
        this.replaysBlocked += 1;
        if (isCrossAgent) {
          this.crossAgentNonceBlocked += 1;
        }
        const outcome: DistributedReplayOutcome = isCrossAgent
          ? 'CROSS_AGENT_NONCE_REUSE'
          : 'NONCE_ALREADY_USED';

        SecurityTelemetryService.record({
          category: 'REPLAY_ATTEMPT',
          severity: isCrossAgent ? 'CRITICAL' : 'HIGH',
          source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
          agent_id: input.agent_id,
          tenant_id: input.tenant_id,
          decision: 'DENY',
          summary: isCrossAgent
            ? `Cross-agent nonce reuse blocked: agent '${input.agent_id}' attempted to reuse nonce owned by '${existingAgent}'.`
            : `Atomic replay protection blocked duplicate nonce on message '${input.message_id}' from '${input.agent_id}'.`,
          metadata: {
            outcome,
            message_id: input.message_id,
            existing_agent_id: existingAgent,
          },
        });

        return {
          accepted: false,
          outcome,
          scope,
          fail_closed: cfg.failClosed,
          checked_at: checkedAt,
          request_fingerprint: computedFingerprint,
          reason: isCrossAgent
            ? `Cross-agent nonce reuse detected (bound to '${existingAgent}').`
            : 'Nonce has already been atomically consumed.',
        };
      }

      // Atomic SET NX PX on message_id key
      const msgClaim = await adapter.set(msgKey, bindingRecord, {
        nx: true,
        px: ttlMs,
      });

      if (msgClaim !== 'OK') {
        this.replaysBlocked += 1;
        SecurityTelemetryService.record({
          category: 'REPLAY_ATTEMPT',
          severity: 'HIGH',
          source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
          agent_id: input.agent_id,
          tenant_id: input.tenant_id,
          decision: 'DENY',
          summary: `Duplicate message_id '${input.message_id}' blocked by atomic distributed replay guard.`,
          metadata: { outcome: 'REPLAY_DETECTED', message_id: input.message_id },
        });
        return {
          accepted: false,
          outcome: 'REPLAY_DETECTED',
          scope,
          fail_closed: cfg.failClosed,
          checked_at: checkedAt,
          request_fingerprint: computedFingerprint,
          reason: `Message ID '${input.message_id}' has already been processed.`,
        };
      }

      if (credKey) {
        const credClaim = await adapter.set(credKey, bindingRecord, {
          nx: true,
          px: ttlMs,
        });
        if (credClaim !== 'OK') {
          this.replaysBlocked += 1;
          SecurityTelemetryService.record({
            category: 'CREDENTIAL_MISUSE',
            severity: 'CRITICAL',
            source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
            agent_id: input.agent_id,
            tenant_id: input.tenant_id,
            decision: 'DENY',
            summary: `Reused credential + nonce pair blocked for agent '${input.agent_id}'.`,
            metadata: { outcome: 'CREDENTIAL_REUSE_DETECTED' },
          });
          return {
            accepted: false,
            outcome: 'CREDENTIAL_REUSE_DETECTED',
            scope,
            fail_closed: cfg.failClosed,
            checked_at: checkedAt,
            request_fingerprint: computedFingerprint,
            reason: 'Credential replay detected.',
          };
        }
      }

      this.acceptedTotal += 1;
      this.lastError = null;
      return {
        accepted: true,
        outcome: 'MESSAGE_ACCEPTED',
        scope,
        fail_closed: cfg.failClosed,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: 'Nonce, message_id, and request fingerprint registered atomically.',
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Distributed replay backend error';
      this.lastError = msg;
      this.serviceUnavailableDenials += 1;
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'CRITICAL',
        source_module: 'DISTRIBUTED_REPLAY_PROTECTION',
        agent_id: input.agent_id,
        tenant_id: input.tenant_id,
        decision: 'DENY',
        summary: `Shared distributed replay protection service failed (${msg}); failing closed.`,
        metadata: { outcome: 'REPLAY_SERVICE_UNAVAILABLE', error: msg },
      });
      return {
        accepted: false,
        outcome: 'REPLAY_SERVICE_UNAVAILABLE',
        scope,
        fail_closed: true,
        checked_at: checkedAt,
        request_fingerprint: computedFingerprint,
        reason: `Distributed replay protection unavailable (${msg}); failing closed.`,
      };
    }
  }

  async checkHealth(): Promise<DistributedReplayMetrics> {
    const cfg = getReplayConfig();
    const { adapter, scope } = this.resolveAdapter();
    if (!adapter) {
      return {
        backend_mode: 'UNCONFIGURED',
        status: this.isProd() ? 'CRITICAL' : 'UNCONFIGURED',
        fail_closed: cfg.failClosed,
        ttl_seconds: cfg.ttlSeconds,
        max_clock_skew_seconds: cfg.maxClockSkewSeconds,
        checks_total: this.checksTotal,
        accepted_total: this.acceptedTotal,
        replays_blocked: this.replaysBlocked,
        cross_agent_nonce_blocked: this.crossAgentNonceBlocked,
        expired_blocked: this.expiredBlocked,
        future_skew_blocked: this.futureSkewBlocked,
        service_unavailable_denials: this.serviceUnavailableDenials,
        redis_connected: false,
        redis_last_ping_ms: null,
        last_error: this.lastError ?? 'TRUSTFABRIC_REDIS_URL is not configured.',
      };
    }
    const isRedisBackend = scope === 'DISTRIBUTED_REDIS';
    const ping = isRedisBackend ? await adapter.ping(2000) : { ok: true, latencyMs: 0, error: undefined };
    const redisHealth = adapter.getHealth();
    const status = isRedisBackend
      ? (ping.ok ? 'OPERATIONAL' : 'CRITICAL')
      : 'DEGRADED';

    return {
      backend_mode: scope,
      status,
      fail_closed: cfg.failClosed,
      ttl_seconds: cfg.ttlSeconds,
      max_clock_skew_seconds: cfg.maxClockSkewSeconds,
      checks_total: this.checksTotal,
      accepted_total: this.acceptedTotal,
      replays_blocked: this.replaysBlocked,
      cross_agent_nonce_blocked: this.crossAgentNonceBlocked,
      expired_blocked: this.expiredBlocked,
      future_skew_blocked: this.futureSkewBlocked,
      service_unavailable_denials: this.serviceUnavailableDenials,
      redis_connected: isRedisBackend && ping.ok,
      redis_last_ping_ms: isRedisBackend ? (ping.ok ? ping.latencyMs : redisHealth.last_ping_ms) : null,
      last_error: isRedisBackend ? (ping.ok ? null : (ping.error ?? redisHealth.last_error)) : null,
    };
  }
}

export const DistributedReplayService = new DistributedReplayProtectionEngine();
