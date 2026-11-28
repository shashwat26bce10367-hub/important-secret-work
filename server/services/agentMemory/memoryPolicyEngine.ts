import type { TrustFabricStore } from '../../store.ts';
import type { AiMemoryRecord } from '../../types.ts';
import { AgentDelegationTrustService } from '../aiSecurity/agentDelegationTrust.ts';
import type { AgentMemoryActorScope } from './memoryTypes.ts';
import { sanitizeTenantId } from './memoryValidation.ts';

export interface MemoryAccessEvaluation {
  allowed: boolean;
  reason: string;
  violationCode: string | null;
  expired: boolean;
}

export const MemoryPolicyEngine = {
  /**
   * Fails closed if mandatory security/audit subsystems are offline.
   */
  verifySubsystemsAvailable(store: TrustFabricStore): {
    ok: boolean;
    code: string | null;
    reason: string | null;
  } {
    if (!store.memoryCheckAvailable) {
      return {
        ok: false,
        code: 'MEMORY_SUBSYSTEM_UNAVAILABLE',
        reason:
          'Fail-closed: AI memory integrity & poisoning subsystem is unavailable.',
      };
    }
    if (!store.auditRecordingAvailable) {
      return {
        ok: false,
        code: 'AUDIT_RECORDING_FAILED',
        reason:
          'Fail-closed: AuditService logging is unavailable; memory operation rejected.',
      };
    }
    if (!store.oracleZeroRecordingAvailable) {
      return {
        ok: false,
        code: 'EVIDENCE_VERIFICATION_FAILED',
        reason:
          'Fail-closed: ORACLE ZERO evidence repository is unavailable; memory operation rejected.',
      };
    }
    return { ok: true, code: null, reason: null };
  },

  isExpired(record: AiMemoryRecord, nowMs = Date.now()): boolean {
    if (record.status === 'EXPIRED') return true;
    if (!record.expires_at) return false;
    const expMs = Date.parse(record.expires_at);
    return Number.isFinite(expMs) && expMs <= nowMs;
  },

  /**
   * Enforces strict tenant isolation, user/owner isolation, agent isolation,
   * expiry, revocation, and poisoning/tamper fail-closed policy.
   */
  evaluateRecordAccess(
    store: TrustFabricStore,
    record: AiMemoryRecord,
    actor: AgentMemoryActorScope,
    options?: {
      targetAgentId?: string | null;
      enforceUserOwnership?: boolean;
      allowExpired?: boolean;
    }
  ): MemoryAccessEvaluation {
    const callerTenant = sanitizeTenantId(actor.tenantId);
    const recordTenant = record.tenant_id || 'default-tenant';
    const isSeedSharedPublic =
      record.scope === 'SHARED_PUBLIC' && record.created_by === 'system-seed';

    // 1. Strict cross-tenant isolation
    if (!isSeedSharedPublic && recordTenant !== callerTenant) {
      return {
        allowed: false,
        reason: `Cross-tenant memory access denied: caller tenant '${callerTenant}' cannot access record owned by tenant '${recordTenant}'.`,
        violationCode: 'CROSS_TENANT_ACCESS_DENIED',
        expired: false,
      };
    }

    // 2. Strict cross-user isolation (user A cannot read/mutate user B private memory)
    const enforceUser = options?.enforceUserOwnership ?? true;
    if (
      enforceUser &&
      !isSeedSharedPublic &&
      record.scope !== 'SHARED_PUBLIC' &&
      record.owner_actor_key &&
      record.owner_actor_key !== actor.actorKey
    ) {
      return {
        allowed: false,
        reason: `Cross-user memory isolation enforced: actor '${actor.actor}' cannot access memory owned by another user.`,
        violationCode: 'CROSS_USER_MEMORY_DENIED',
        expired: false,
      };
    }

    // 3. Cross-agent isolation (Agent A cannot access Agent B private/working/episodic memory without active delegation)
    const reqAgentId = options?.targetAgentId ?? null;
    if (
      reqAgentId &&
      record.scope !== 'SHARED_PUBLIC' &&
      record.owner_agent_id !== reqAgentId
    ) {
      const activeDeleg = store.agentDelegationTrusts.find(
        (d) =>
          d.status === 'ACTIVE' &&
          d.parent_agent_id === record.owner_agent_id &&
          d.child_agent_id === reqAgentId
      );
      const delegationAllowed =
        record.scope === 'DELEGATED_SHARED' &&
        Boolean(activeDeleg) &&
        AgentDelegationTrustService.evaluateConfusedDeputyAndDelegation(store, {
          acting_agent_id: reqAgentId,
          target_agent_id: record.owner_agent_id,
          delegation_id: activeDeleg!.delegation_id,
          target_action: 'read',
          target_resource_code: record.memory_id,
          target_classification: record.classification,
        }).allowed;

      if (!delegationAllowed) {
        return {
          allowed: false,
          reason: `Cross-agent isolation denied: agent '${reqAgentId}' is not authorized to read memory owned by '${record.owner_agent_id}'.`,
          violationCode: 'CROSS_AGENT_MEMORY_DENIED',
          expired: false,
        };
      }
    }

    // 4. Integrity & poisoning gates
    if (record.status === 'POISONED_QUARANTINED' || record.poisoning_detected) {
      return {
        allowed: false,
        reason: `Memory '${record.memory_id}' is quarantined due to detected poisoning risk.`,
        violationCode: 'MEMORY_POISONED_QUARANTINED',
        expired: false,
      };
    }

    if (record.status === 'TAMPER_DETECTED' || record.tamper_detected) {
      return {
        allowed: false,
        reason: `Memory '${record.memory_id}' failed cryptographic version integrity verification.`,
        violationCode: 'MEMORY_TAMPER_DETECTED',
        expired: false,
      };
    }

    if (record.status === 'REVOKED') {
      return {
        allowed: false,
        reason: `Memory '${record.memory_id}' has been revoked.`,
        violationCode: 'MEMORY_REVOKED',
        expired: false,
      };
    }

    // 5. Expiry check
    if (this.isExpired(record)) {
      record.status = 'EXPIRED';
      if (!options?.allowExpired) {
        return {
          allowed: false,
          reason: `Memory '${record.memory_id}' expired at '${record.expires_at}'.`,
          violationCode: 'MEMORY_EXPIRED',
          expired: true,
        };
      }
    }

    return {
      allowed: true,
      reason: 'Authorized agent memory access permitted.',
      violationCode: null,
      expired: false,
    };
  },
};
