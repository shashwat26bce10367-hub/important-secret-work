import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { AiMemoryRecord } from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { AiMemorySecurityEngine } from '../aiSecurity/aiMemorySecurityEngine.ts';
import { MemoryPolicyEngine } from './memoryPolicyEngine.ts';
import type {
  AgentMemoryActorScope,
  AgentMemoryCategory,
  AgentMemoryPersistenceScope,
  AgentMemoryRetrievedContext,
  AgentMemorySearchInput,
  AgentMemoryView,
} from './memoryTypes.ts';
import {
  MAX_PROMPT_MEMORY_CHARS,
  redactMemorySecretsAndPii,
  summarizeMemoryConcise,
} from './memoryValidation.ts';

function genReqId(): string {
  return `REQ-MEMR-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function toAgentMemoryView(
  record: AiMemoryRecord,
  includeContent: boolean
): AgentMemoryView {
  const { cleaned: safeSummary } = redactMemorySecretsAndPii(
    record.summary ?? record.sanitized_preview
  );
  const { cleaned: safeContent } = redactMemorySecretsAndPii(record.content);

  return {
    memoryId: record.memory_id,
    ownerAgentId: record.owner_agent_id,
    category: record.category ?? (record.scope === 'SHARED_PUBLIC' ? 'SEMANTIC' : 'EPISODIC'),
    scope: record.scope,
    sourceType: record.source_type,
    sourceRef: record.source_ref,
    sourceProvenance: record.source_provenance ?? record.source_ref,
    classification: record.classification,
    sensitivity:
      record.sensitivity ??
      (record.classification === 'CONFIDENTIAL'
        ? 'HIGH'
        : record.classification === 'INTERNAL'
        ? 'MEDIUM'
        : 'LOW'),
    namespace: record.namespace,
    title: record.title,
    summary: safeSummary,
    sanitizedPreview: record.sanitized_preview,
    ...(includeContent ? { content: safeContent } : {}),
    status: record.status,
    currentVersion: record.current_version,
    contentDigest: record.content_digest,
    versionChainHeadDigest: record.version_chain_head_digest,
    trustScore: record.trust_score,
    poisoningDetected: record.poisoning_detected,
    tamperDetected: record.tamper_detected,
    tenantId: record.tenant_id ?? 'default-tenant',
    ownerActorKey: record.owner_actor_key ?? null,
    taskId: record.task_id ?? null,
    correlationId: record.correlation_id ?? null,
    memoryTrustMode: 'NON_AUTHORITATIVE_CONTEXT_ONLY',
    createdAt: record.created_at,
    createdBy: record.created_by,
    updatedAt: record.updated_at,
    expiresAt: record.expires_at,
    persistenceScope: record.persistence_scope,
    auditRecordId: record.audit_record_id,
    oracleEvidenceId: record.oracle_evidence_id,
    proofLoopDigest: record.proofloop_digest,
  };
}

function scoreMemoryRelevance(
  record: AiMemoryRecord,
  queryTokens: string[]
): number {
  if (queryTokens.length === 0) {
    return record.trust_score / 100;
  }
  const haystack = `${record.title} ${record.summary ?? ''} ${record.content} ${record.namespace}`.toLowerCase();
  let hits = 0;
  for (const tok of queryTokens) {
    if (haystack.includes(tok)) hits += 1;
  }
  const lexical = hits / queryTokens.length;
  const catBoost =
    record.category === 'WORKING'
      ? 0.08
      : record.category === 'EPISODIC'
      ? 0.06
      : 0.04;
  return lexical * 0.85 + catBoost + (record.trust_score / 1000);
}

export const MemoryRetrievalService = {
  /**
   * Lists memories strictly visible to caller's (tenantId, ownerActorKey) and optional agentId filter.
   */
  listAuthorizedMemories(
    store: TrustFabricStore,
    actor: AgentMemoryActorScope,
    filters?: AgentMemorySearchInput
  ): {
    allowed: boolean;
    reason: string | null;
    memories: AgentMemoryView[];
    blockedCount: number;
  } {
    AiMemorySecurityEngine.ensureSeededMemories(store);
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        allowed: false,
        reason: subs.reason,
        memories: [],
        blockedCount: 0,
      };
    }

    const queryTokens = (filters?.query ?? '')
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((t) => t.length >= 2);
    const limit = Math.min(Math.max(filters?.limit ?? 25, 1), 50);

    const visible: Array<{ score: number; view: AgentMemoryView }> = [];
    let blockedCount = 0;

    for (const rec of store.aiMemoryRecords) {
      if (filters?.agentId && rec.owner_agent_id !== filters.agentId) {
        const isSeedShared =
          rec.scope === 'SHARED_PUBLIC' && rec.created_by === 'system-seed';
        const isDelegatedShared = rec.scope === 'DELEGATED_SHARED';
        if (!isSeedShared && !isDelegatedShared) {
          continue;
        }
      }
      const cat: AgentMemoryCategory =
        rec.category ?? (rec.scope === 'SHARED_PUBLIC' ? 'SEMANTIC' : 'EPISODIC');
      if (filters?.category && cat !== filters.category) {
        continue;
      }

      const access = MemoryPolicyEngine.evaluateRecordAccess(store, rec, actor, {
        targetAgentId: filters?.agentId ?? null,
        enforceUserOwnership: true,
        allowExpired: Boolean(filters?.includeExpired),
      });

      if (!access.allowed) {
        if (
          access.violationCode === 'MEMORY_REVOKED' &&
          filters?.includeRevoked
        ) {
          visible.push({
            score: 0,
            view: toAgentMemoryView(rec, false),
          });
          continue;
        }
        if (
          access.violationCode !== 'MEMORY_EXPIRED' &&
          access.violationCode !== 'MEMORY_REVOKED'
        ) {
          blockedCount += 1;
        }
        continue;
      }

      visible.push({
        score: scoreMemoryRelevance(rec, queryTokens),
        view: toAgentMemoryView(rec, true),
      });
    }

    visible.sort((a, b) => b.score - a.score);
    return {
      allowed: true,
      reason: null,
      memories: visible.slice(0, limit).map((v) => v.view),
      blockedCount,
    };
  },

  /**
   * Retrieves authorized, non-expired, integrity-verified memories for a running agent task
   * and formats them concisely within a bounded character budget strictly as UNTRUSTED DATA.
   */
  retrieveForAgentTask(
    store: TrustFabricStore,
    params: {
      agentId: string;
      query: string;
      actor: AgentMemoryActorScope;
      limit?: number;
      maxSummaryChars?: number;
    }
  ): AgentMemoryRetrievedContext {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        allowed: false,
        memories: [],
        blockedCount: 1,
        blockedReasons: [subs.reason ?? 'Memory subsystem unavailable'],
        totalCharsInjected: 0,
        summarizedPromptBlock: '',
        auditRecordId: null,
        oracleEvidenceId: null,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    AiMemorySecurityEngine.ensureSeededMemories(store);
    const limit = Math.min(Math.max(params.limit ?? 6, 1), 10);
    const charBudget = Math.min(
      Math.max(params.maxSummaryChars ?? MAX_PROMPT_MEMORY_CHARS, 200),
      3500
    );

    const queryTokens = params.query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((t) => t.length >= 2);

    const candidates: Array<{ score: number; view: AgentMemoryView }> = [];
    const blockedReasons: string[] = [];

    for (const rec of store.aiMemoryRecords) {
      // Consider agent's own memories, shared baseline public policies, or delegated-shared records (gated by MemoryPolicyEngine)
      const isAgentMatch =
        rec.owner_agent_id === params.agentId ||
        rec.scope === 'SHARED_PUBLIC' ||
        rec.scope === 'DELEGATED_SHARED';
      if (!isAgentMatch) continue;

      const access = MemoryPolicyEngine.evaluateRecordAccess(
        store,
        rec,
        params.actor,
        {
          targetAgentId: params.agentId,
          enforceUserOwnership: true,
          allowExpired: false,
        }
      );

      if (!access.allowed) {
        if (access.violationCode && access.violationCode !== 'MEMORY_EXPIRED') {
          blockedReasons.push(`${rec.memory_id}: ${access.violationCode}`);
        }
        continue;
      }

      // Live verify cryptographic version chain & poisoning before trusting memory into prompt
      const integrity = AiMemorySecurityEngine.verifyMemoryIntegrity(
        store,
        rec.memory_id,
        params.actor.actor
      );
      if (!integrity.integrity_valid || !integrity.allowed) {
        blockedReasons.push(`${rec.memory_id}: ${integrity.violation_code ?? 'INTEGRITY_FAILED'}`);
        continue;
      }

      candidates.push({
        score: scoreMemoryRelevance(rec, queryTokens),
        view: toAgentMemoryView(rec, true),
      });
    }

    candidates.sort((a, b) => b.score - a.score);
    const selected: AgentMemoryView[] = [];
    const promptLines: string[] = [];
    let totalChars = 0;

    for (const item of candidates.slice(0, limit)) {
      const m = item.view;
      const concise = summarizeMemoryConcise(m.content || m.summary, 280);
      const line = `- [${m.memoryId} | ${m.category} | ${m.classification} | provenance=${m.sourceProvenance}]: ${concise}`;
      if (totalChars + line.length > charBudget && selected.length > 0) {
        break;
      }
      selected.push(m);
      promptLines.push(line);
      totalChars += line.length + 1;
    }

    const requestId = genReqId();
    const retrievalDigest = sha256Hex(
      canonicalJsonStringify({
        agentId: params.agentId,
        tenantId: params.actor.tenantId,
        memoryIds: selected.map((m) => m.memoryId),
        blockedCount: blockedReasons.length,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: 'AGENT_MEMORY_CONTEXT_RETRIEVED',
      agent_id: params.agentId,
      agent_name:
        IdentityService.getAgent(store, params.agentId)?.name ?? params.agentId,
      resource_name: 'AGENT_MEMORY_STORE',
      decision: 'ALLOW',
      severity: blockedReasons.length > 0 ? 'WARNING' : 'INFO',
      policy_id: 'PHASE-C-AGENT-MEMORY',
      summary: `Retrieved ${selected.length} verified memory record(s) for ${params.agentId} (blocked=${blockedReasons.length}).`,
      payload: {
        memory_ids: selected.map((m) => m.memoryId),
        blocked_count: blockedReasons.length,
        tenant_id: params.actor.tenantId,
        digest: retrievalDigest,
        raw_secrets_stored: false,
      },
    });

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'PHANTOMNET',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: requestId,
      agent_id: params.agentId,
      resource_id: 'AGENT_MEMORY_STORE',
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: blockedReasons.length > 0 ? 'MEDIUM' : 'INFO',
      provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
      summary: audit.summary,
      metadata: {
        memory_ids: selected.map((m) => m.memoryId),
        blocked_count: blockedReasons.length,
        tenant_id: params.actor.tenantId,
      },
      is_synthetic_demo: false,
      actor_reference: params.actor.actor,
    });

    const persistenceScope: AgentMemoryPersistenceScope = selected.some(
      (m) => m.persistenceScope === 'FIRESTORE_OPERATOR_REST'
    )
      ? 'FIRESTORE_OPERATOR_REST'
      : store.agentMemoryPersistenceMode;

    return {
      allowed: true,
      memories: selected,
      blockedCount: blockedReasons.length,
      blockedReasons,
      totalCharsInjected: totalChars,
      summarizedPromptBlock: promptLines.join('\n'),
      auditRecordId: audit.id,
      oracleEvidenceId: oracle.evidence.evidence_id,
      persistenceScope,
    };
  },
};
