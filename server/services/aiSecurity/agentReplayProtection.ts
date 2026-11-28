import type { TrustFabricStore } from '../../store.ts';
import type { AgentReplayCheckResult } from '../../types.ts';
import {
  DistributedReplayService,
  type DistributedReplayInput,
  type DistributedReplayResult,
} from '../../security/distributedReplay.ts';
import { SecurityTelemetryService } from '../../security/securityTelemetryService.ts';
import { MAX_A2A_CLOCK_SKEW_MS } from './agentMessageProtocol.ts';

export const REPLAY_SCOPE = 'PROCESS_LOCAL_RAM' as const;
export const REPLAY_SCOPE_DISCLAIMER =
  'Replay and nonce uniqueness are enforced atomically in process-local RAM for this Node instance; multi-instance deployments require shared distributed atomic nonce storage.';

const MAX_RETAINED_REPLAY_ENTRIES = 10_000;

function pruneReplayMapIfNeeded(map: Map<string, number>, nowMs: number): void {
  if (map.size < MAX_RETAINED_REPLAY_ENTRIES) {
    return;
  }
  for (const [key, expMs] of map.entries()) {
    if (expMs <= nowMs) {
      map.delete(key);
    }
  }
  while (map.size >= MAX_RETAINED_REPLAY_ENTRIES) {
    const oldestKey = map.keys().next().value;
    if (!oldestKey) break;
    map.delete(oldestKey);
  }
}

export const AgentReplayProtectionService = {
  /**
   * Synchronously validates freshness, message_id uniqueness, and nonce uniqueness
   * BEFORE any async yield so concurrent replay requests cannot both win.
   * Fails closed if store.agentReplayCheckAvailable is false.
   */
  checkAndRecordReplaySync(
    store: TrustFabricStore,
    params: {
      sender_agent_id: string;
      receiver_agent_id: string;
      message_id: string;
      nonce: string;
      issued_at: string;
      expires_at: string;
      record?: boolean;
      nowMs?: number;
    }
  ): AgentReplayCheckResult {
    const nowMs = params.nowMs ?? Date.now();
    const checkedAt = new Date(nowMs).toISOString();

    if (!store.agentReplayCheckAvailable) {
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'CRITICAL',
        source_module: 'AGENT_REPLAY_PROTECTION',
        agent_id: params.sender_agent_id,
        decision: 'DENY',
        summary: 'Replay protection store unavailable; failing closed.',
        metadata: { message_id: params.message_id },
      });
      return {
        outcome: 'REPLAY_CHECK_UNAVAILABLE',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason:
          'Replay protection store is unavailable; failing closed per zero-trust policy.',
      };
    }

    const issuedMs = Date.parse(params.issued_at);
    const expiresMs = Date.parse(params.expires_at);

    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
      return {
        outcome: 'MESSAGE_EXPIRED',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason: 'Envelope timestamps are unparseable; failing closed.',
      };
    }

    if (issuedMs > nowMs + MAX_A2A_CLOCK_SKEW_MS) {
      return {
        outcome: 'MESSAGE_NOT_YET_VALID',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason: `Envelope issued_at (${params.issued_at}) exceeds allowed clock skew.`,
      };
    }

    if (expiresMs <= nowMs) {
      return {
        outcome: 'MESSAGE_EXPIRED',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason: `Envelope expired at ${params.expires_at}.`,
      };
    }

    const msgScopeKey = `${params.sender_agent_id}::${params.receiver_agent_id}::${params.message_id}`;
    const nonceScopeKey = `${params.sender_agent_id}::${params.receiver_agent_id}::${params.nonce}`;

    const seenMsgExp = store.agentReplaySeenMessageIds.get(msgScopeKey);
    if (seenMsgExp !== undefined) {
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'HIGH',
        source_module: 'AGENT_REPLAY_PROTECTION',
        agent_id: params.sender_agent_id,
        decision: 'DENY',
        summary: `Replay detected for message_id '${params.message_id}'.`,
        metadata: {
          outcome: 'REPLAY_DETECTED',
          receiver_agent_id: params.receiver_agent_id,
        },
      });
      return {
        outcome: 'REPLAY_DETECTED',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason: `Replay detected: message_id '${params.message_id}' was already consumed for (${params.sender_agent_id} -> ${params.receiver_agent_id}).`,
      };
    }

    const seenNonceExp = store.agentReplaySeenNonces.get(nonceScopeKey);
    if (seenNonceExp !== undefined) {
      SecurityTelemetryService.record({
        category: 'REPLAY_ATTEMPT',
        severity: 'HIGH',
        source_module: 'AGENT_REPLAY_PROTECTION',
        agent_id: params.sender_agent_id,
        decision: 'DENY',
        summary: `Nonce reuse detected for '${params.sender_agent_id}' -> '${params.receiver_agent_id}'.`,
        metadata: {
          outcome: 'NONCE_ALREADY_USED',
          message_id: params.message_id,
        },
      });
      return {
        outcome: 'NONCE_ALREADY_USED',
        accepted: false,
        checked_at: checkedAt,
        sender_agent_id: params.sender_agent_id,
        receiver_agent_id: params.receiver_agent_id,
        message_id: params.message_id,
        nonce: params.nonce,
        replay_scope: REPLAY_SCOPE,
        replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
        reason: `Replay detected: nonce '${params.nonce}' has already been used for (${params.sender_agent_id} -> ${params.receiver_agent_id}).`,
      };
    }

    if (params.record !== false) {
      pruneReplayMapIfNeeded(store.agentReplaySeenMessageIds, nowMs);
      pruneReplayMapIfNeeded(store.agentReplaySeenNonces, nowMs);
      store.agentReplaySeenMessageIds.set(msgScopeKey, expiresMs);
      store.agentReplaySeenNonces.set(nonceScopeKey, expiresMs);
    }

    return {
      outcome: 'MESSAGE_ACCEPTED',
      accepted: true,
      checked_at: checkedAt,
      sender_agent_id: params.sender_agent_id,
      receiver_agent_id: params.receiver_agent_id,
      message_id: params.message_id,
      nonce: params.nonce,
      replay_scope: REPLAY_SCOPE,
      replay_scope_disclaimer: REPLAY_SCOPE_DISCLAIMER,
      reason: 'Fresh message_id and nonce claimed atomically.',
    };
  },

  /**
   * Async distributed replay check backed by shared Redis (SET NX PX) with
   * fail-closed behavior and cross-agent nonce collision protection.
   */
  async checkAndRecordReplayDistributed(
    input: DistributedReplayInput
  ): Promise<DistributedReplayResult> {
    return DistributedReplayService.checkAndRegister(input);
  },
};
