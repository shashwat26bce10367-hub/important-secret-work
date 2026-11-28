import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type { AiMemoryRecord } from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { AiMemorySecurityEngine } from '../aiSecurity/aiMemorySecurityEngine.ts';
import { AgentRealtimeEventBus } from '../agentRuntime/agentRealtimeEventBus.ts';
import { MemoryPolicyEngine } from './memoryPolicyEngine.ts';
import { MemoryRepository } from './memoryRepository.ts';
import { MemoryRetrievalService, toAgentMemoryView } from './memoryRetrievalService.ts';
import type {
  AgentMemoryActorScope,
  AgentMemoryCategory,
  AgentMemoryCreateInput,
  AgentMemoryOperationResult,
  AgentMemoryPersistenceDiagnostics,
  AgentMemoryRetrievedContext,
  AgentMemorySearchInput,
  AgentMemoryUpdateInput,
  AgentMemoryView,
} from './memoryTypes.ts';
import {
  assertSafeMemoryStrings,
  inferSensitivity,
  redactMemorySecretsAndPii,
  resolveDefaultTtlMinutes,
  sanitizeTenantId,
  summarizeMemoryConcise,
} from './memoryValidation.ts';

function genOpId(): string {
  return `MEMOP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const AgentMemoryService = {
  async createMemory(
    store: TrustFabricStore,
    input: AgentMemoryCreateInput,
    actor: AgentMemoryActorScope
  ): Promise<AgentMemoryOperationResult> {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 503,
        reason: subs.reason ?? 'Memory subsystem unavailable.',
        violationCode: subs.code,
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const unsafeStrErr = assertSafeMemoryStrings([
      input.title,
      input.content,
      input.summary,
      input.namespace,
      input.sourceRef,
    ]);
    if (unsafeStrErr) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 400,
        reason: unsafeStrErr,
        violationCode: 'INVALID_MEMORY_CONTROL_CHARS',
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    // Fail-closed block if raw private key material is attempted directly
    if (/-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----/i.test(input.content)) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 403,
        reason:
          'Memory write rejected by Stage 7D DLP: raw cryptographic private key material cannot be persisted.',
        violationCode: 'DLP_SECRET_PERSISTENCE_BLOCKED',
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const tenantId = sanitizeTenantId(actor.tenantId);
    const category: AgentMemoryCategory = input.category ?? 'EPISODIC';
    const classification = input.classification ?? 'INTERNAL';
    const sensitivity = inferSensitivity(classification, input.sensitivity);
    const ttlMinutes =
      input.ttlMinutes !== undefined && input.ttlMinutes !== null
        ? input.ttlMinutes
        : input.retentionDays !== undefined && input.retentionDays !== null
        ? input.retentionDays * 24 * 60
        : resolveDefaultTtlMinutes(category);

    const { cleaned: safeContent } = redactMemorySecretsAndPii(input.content);
    const { cleaned: safeTitle } = redactMemorySecretsAndPii(input.title);
    const conciseSummary = summarizeMemoryConcise(
      input.summary ?? safeContent
    );

    const engineRes = AiMemorySecurityEngine.createMemory(store, {
      owner_agent_id: input.agentId,
      scope: input.scope ?? 'AGENT_PRIVATE',
      source_type: input.sourceType ?? 'AGENT_OBSERVATION',
      source_ref: input.sourceRef ?? `agent-runtime://${input.agentId}/${category.toLowerCase()}`,
      classification,
      namespace: input.namespace ?? `agent.${category.toLowerCase()}`,
      title: safeTitle,
      content: safeContent,
      ttl_minutes: ttlMinutes,
      write_nonce: input.writeNonce,
      delegation_id_required: input.delegationIdRequired ?? true,
      actor: actor.actor,
      is_synthetic_demo: input.isSyntheticDemo,
    });

    const storedRecord = store.aiMemoryRecords.find(
      (m) => m.memory_id === engineRes.memory_id
    );

    if (!engineRes.allowed || !storedRecord) {
      return {
        ok: false,
        decision: engineRes.decision,
        statusCode: engineRes.violation_code === 'MEMORY_POISONING_DETECTED' || engineRes.violation_code === 'DLP_SECRET_PERSISTENCE_BLOCKED' ? 403 : 400,
        reason: engineRes.reason,
        violationCode: engineRes.violation_code,
        memory: storedRecord ? toAgentMemoryView(storedRecord, false) : null,
        poisoningAssessment: engineRes.poisoning_assessment,
        dlpEventId: engineRes.dlp_event_id,
        auditRecordId: engineRes.audit_record_id,
        oracleEvidenceId: engineRes.oracle_evidence_id,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    // Attach Phase C metadata atomically onto the canonical store record
    storedRecord.category = category;
    storedRecord.tenant_id = tenantId;
    storedRecord.owner_actor_key = actor.actorKey;
    storedRecord.task_id = input.taskId ?? null;
    storedRecord.correlation_id = input.correlationId ?? null;
    storedRecord.sensitivity = sensitivity;
    storedRecord.summary = conciseSummary;
    storedRecord.source_provenance =
      input.sourceProvenance ?? storedRecord.source_ref;
    storedRecord.memory_trust_mode = 'NON_AUTHORITATIVE_CONTEXT_ONLY';

    MemoryRepository.enforceCapacityLimit(
      store,
      input.agentId,
      tenantId,
      actor.actorKey
    );

    let persistedToFirestore = false;
    if (input.persistToFirestore !== false && actor.firebaseIdToken) {
      const sync = await MemoryRepository.syncRecordIfAuthenticated(
        store,
        storedRecord,
        actor.actorKey,
        actor.firebaseIdToken
      );
      persistedToFirestore = sync.persistedToFirestore;
    }

    AgentRealtimeEventBus.emit(store, {
      eventType: 'agent.memory.updated',
      taskId: input.taskId ?? null,
      rootTaskId: input.taskId ?? null,
      agentId: input.agentId,
      correlationId: input.correlationId ?? genOpId(),
      ownerActorKey: actor.actorKey,
      payload: {
        action: 'CREATE',
        memoryId: storedRecord.memory_id,
        category,
        classification,
        persistenceScope: storedRecord.persistence_scope,
      },
    });

    return {
      ok: true,
      decision: engineRes.decision,
      statusCode: 201,
      reason: engineRes.reason,
      violationCode: null,
      memory: toAgentMemoryView(storedRecord, true),
      poisoningAssessment: engineRes.poisoning_assessment,
      dlpEventId: engineRes.dlp_event_id,
      auditRecordId: engineRes.audit_record_id,
      oracleEvidenceId: engineRes.oracle_evidence_id,
      persistedToFirestore,
      persistenceScope: storedRecord.persistence_scope,
    };
  },

  async updateMemory(
    store: TrustFabricStore,
    memoryId: string,
    input: AgentMemoryUpdateInput,
    actor: AgentMemoryActorScope
  ): Promise<AgentMemoryOperationResult> {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 503,
        reason: subs.reason ?? 'Memory subsystem unavailable.',
        violationCode: subs.code,
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const existing = store.aiMemoryRecords.find((m) => m.memory_id === memoryId);
    if (!existing) {
      return {
        ok: false,
        decision: 'DENY',
        statusCode: 404,
        reason: `Memory '${memoryId}' not found.`,
        violationCode: 'MEMORY_NOT_FOUND',
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const policyCheck = MemoryPolicyEngine.evaluateRecordAccess(
      store,
      existing,
      actor,
      {
        targetAgentId: existing.owner_agent_id,
        enforceUserOwnership: true,
        allowExpired: false,
      }
    );
    if (!policyCheck.allowed) {
      return {
        ok: false,
        decision: 'DENY',
        statusCode: 403,
        reason: policyCheck.reason,
        violationCode: policyCheck.violationCode,
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: existing.persistence_scope,
      };
    }

    const { cleaned: safeContent } = redactMemorySecretsAndPii(input.content);
    const engineRes = AiMemorySecurityEngine.updateMemory(store, {
      memory_id: memoryId,
      requester_agent_id: existing.owner_agent_id,
      content: safeContent,
      reason: input.reason,
      actor: actor.actor,
    });

    if (!engineRes.allowed) {
      return {
        ok: false,
        decision: engineRes.decision,
        statusCode: 403,
        reason: engineRes.reason,
        violationCode: engineRes.violation_code,
        memory: toAgentMemoryView(existing, false),
        poisoningAssessment: engineRes.poisoning_assessment,
        dlpEventId: engineRes.dlp_event_id,
        auditRecordId: engineRes.audit_record_id,
        oracleEvidenceId: engineRes.oracle_evidence_id,
        persistedToFirestore: false,
        persistenceScope: existing.persistence_scope,
      };
    }

    if (input.title) {
      existing.title = redactMemorySecretsAndPii(input.title).cleaned;
    }
    if (input.sensitivity) {
      existing.sensitivity = input.sensitivity;
    }
    existing.summary = summarizeMemoryConcise(input.summary ?? safeContent);
    if (typeof input.ttlMinutes === 'number' && input.ttlMinutes > 0) {
      existing.expires_at = new Date(
        Date.now() + input.ttlMinutes * 60_000
      ).toISOString();
    }

    let persistedToFirestore = false;
    if (input.persistToFirestore !== false && actor.firebaseIdToken) {
      const sync = await MemoryRepository.syncRecordIfAuthenticated(
        store,
        existing,
        actor.actorKey,
        actor.firebaseIdToken,
        true
      );
      persistedToFirestore = sync.persistedToFirestore;
    }

    return {
      ok: true,
      decision: engineRes.decision,
      statusCode: 200,
      reason: engineRes.reason,
      violationCode: null,
      memory: toAgentMemoryView(existing, true),
      poisoningAssessment: engineRes.poisoning_assessment,
      dlpEventId: engineRes.dlp_event_id,
      auditRecordId: engineRes.audit_record_id,
      oracleEvidenceId: engineRes.oracle_evidence_id,
      persistedToFirestore,
      persistenceScope: existing.persistence_scope,
    };
  },

  async deleteMemory(
    store: TrustFabricStore,
    memoryId: string,
    actor: AgentMemoryActorScope
  ): Promise<AgentMemoryOperationResult> {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 503,
        reason: subs.reason ?? 'Memory subsystem unavailable.',
        violationCode: subs.code,
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const existing = store.aiMemoryRecords.find((m) => m.memory_id === memoryId);
    if (!existing) {
      return {
        ok: false,
        decision: 'DENY',
        statusCode: 404,
        reason: `Memory '${memoryId}' not found.`,
        violationCode: 'MEMORY_NOT_FOUND',
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: store.agentMemoryPersistenceMode,
      };
    }

    const tenantCheck = MemoryPolicyEngine.evaluateRecordAccess(
      store,
      existing,
      actor,
      {
        targetAgentId: null,
        enforceUserOwnership: true,
        allowExpired: true,
      }
    );
    if (!tenantCheck.allowed) {
      return {
        ok: false,
        decision: 'DENY',
        statusCode: 403,
        reason: tenantCheck.reason,
        violationCode: tenantCheck.violationCode,
        memory: null,
        poisoningAssessment: null,
        dlpEventId: null,
        auditRecordId: null,
        oracleEvidenceId: null,
        persistedToFirestore: false,
        persistenceScope: existing.persistence_scope,
      };
    }

    const agentId = existing.owner_agent_id;
    const removed = await MemoryRepository.deleteMemory(
      store,
      memoryId,
      actor.firebaseIdToken
    );
    const reqId = genOpId();
    const audit = AuditService.recordAuditEvent(store, {
      request_id: reqId,
      event_type: 'AGENT_MEMORY_DELETED',
      agent_id: agentId,
      agent_name: IdentityService.getAgent(store, agentId)?.name ?? agentId,
      resource_name: memoryId,
      decision: removed ? 'ALLOW' : 'DENY',
      severity: 'INFO',
      policy_id: 'PHASE-C-AGENT-MEMORY',
      summary: `Agent memory '${memoryId}' deleted by '${actor.actor}'.`,
      payload: {
        memory_id: memoryId,
        tenant_id: actor.tenantId,
        raw_secrets_stored: false,
      },
    });
    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'PHANTOMNET',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: reqId,
      agent_id: agentId,
      resource_id: memoryId,
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: 'INFO',
      provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
      summary: audit.summary,
      metadata: { memory_id: memoryId, tenant_id: actor.tenantId },
      is_synthetic_demo: false,
      actor_reference: actor.actor,
    });

    AgentRealtimeEventBus.emit(store, {
      eventType: 'agent.memory.updated',
      agentId,
      correlationId: reqId,
      ownerActorKey: actor.actorKey,
      payload: {
        action: 'DELETE',
        memoryId,
      },
    });

    return {
      ok: true,
      decision: 'ALLOW',
      statusCode: 200,
      reason: `Memory '${memoryId}' permanently deleted.`,
      violationCode: null,
      memory: null,
      poisoningAssessment: null,
      dlpEventId: null,
      auditRecordId: audit.id,
      oracleEvidenceId: oracle.evidence.evidence_id,
      persistedToFirestore: Boolean(actor.firebaseIdToken),
      persistenceScope: store.agentMemoryPersistenceMode,
    };
  },

  purgeExpired(
    store: TrustFabricStore,
    actor: AgentMemoryActorScope
  ): { purgedCount: number; auditRecordId: string | null } {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      throw new Error(subs.reason ?? 'Memory subsystem unavailable.');
    }
    const purgedCount = MemoryRepository.purgeExpired(store);
    const audit = AuditService.recordAuditEvent(store, {
      request_id: genOpId(),
      event_type: 'AGENT_MEMORY_EXPIRED_PURGED',
      agent_id: 'AI-MEMORY-SECURITY',
      agent_name: 'Agent Memory Retention Service',
      resource_name: 'AGENT_MEMORY_STORE',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'PHASE-C-AGENT-MEMORY',
      summary: `Purged ${purgedCount} expired agent memory record(s) per retention policy.`,
      payload: { purged_count: purgedCount, actor: actor.actor },
    });
    return { purgedCount, auditRecordId: audit.id };
  },

  async rehydrateMemories(
    store: TrustFabricStore,
    actor: AgentMemoryActorScope
  ): Promise<{
    ok: boolean;
    loadedCount: number;
    persistenceScope: string;
    reason: string;
  }> {
    const subs = MemoryPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        loadedCount: 0,
        persistenceScope: store.agentMemoryPersistenceMode,
        reason: subs.reason ?? 'Memory subsystem unavailable.',
      };
    }
    if (!actor.firebaseIdToken) {
      return {
        ok: false,
        loadedCount: 0,
        persistenceScope: store.agentMemoryPersistenceMode,
        reason:
          'Firebase ID token is required to rehydrate memories from Firestore.',
      };
    }
    const res = await MemoryRepository.rehydrateFromFirestore(
      store,
      actor.actorKey,
      actor.firebaseIdToken
    );
    return {
      ok: true,
      loadedCount: res.loadedCount,
      persistenceScope: res.scope,
      reason: `Rehydrated ${res.loadedCount} memory record(s) from Firestore.`,
    };
  },

  listMemories(
    store: TrustFabricStore,
    actor: AgentMemoryActorScope,
    filters?: AgentMemorySearchInput
  ): {
    allowed: boolean;
    reason: string | null;
    memories: AgentMemoryView[];
    blockedCount: number;
  } {
    return MemoryRetrievalService.listAuthorizedMemories(store, actor, filters);
  },

  retrieveForTask(
    store: TrustFabricStore,
    params: {
      agentId: string;
      query: string;
      actor: AgentMemoryActorScope;
      limit?: number;
      maxSummaryChars?: number;
    }
  ): AgentMemoryRetrievedContext {
    return MemoryRetrievalService.retrieveForAgentTask(store, params);
  },

  async persistTaskOutcomeMemory(
    store: TrustFabricStore,
    params: {
      agentId: string;
      taskId: string;
      correlationId: string;
      objective: string;
      summary: string;
      findingsCount: number;
      citedDocIds: string[];
      isSyntheticDemo: boolean;
      actor: AgentMemoryActorScope;
    }
  ): Promise<AgentMemoryOperationResult> {
    const title = `Task ${params.taskId} Episodic Outcome`.slice(0, 120);
    const contentBody = [
      `Objective: ${summarizeMemoryConcise(params.objective, 180)}`,
      `Verified Outcome: ${summarizeMemoryConcise(params.summary, 320)}`,
      `Findings Count: ${params.findingsCount}`,
      params.citedDocIds.length > 0
        ? `Cited Knowledge Docs: ${params.citedDocIds.join(', ')}`
        : 'Cited Knowledge Docs: none',
    ].join(' | ');

    return this.createMemory(
      store,
      {
        agentId: params.agentId,
        category: 'EPISODIC',
        scope: 'AGENT_PRIVATE',
        sourceType: 'AGENT_OBSERVATION',
        sourceRef: `agent-task://${params.taskId}`,
        sourceProvenance: `task:${params.taskId}`,
        classification: params.agentId === 'AGT-FIN-001' ? 'CONFIDENTIAL' : 'INTERNAL',
        namespace: `agent.${params.agentId.toLowerCase()}.episodic`,
        title,
        content: contentBody,
        summary: summarizeMemoryConcise(params.summary, 240),
        taskId: params.taskId,
        correlationId: params.correlationId,
        retentionDays: 30,
        isSyntheticDemo: params.isSyntheticDemo,
        persistToFirestore: Boolean(params.actor.firebaseIdToken),
      },
      params.actor
    );
  },

  getDiagnostics(
    store: TrustFabricStore,
    actor?: AgentMemoryActorScope
  ): AgentMemoryPersistenceDiagnostics {
    AiMemorySecurityEngine.ensureSeededMemories(store);
    const records: AiMemoryRecord[] = actor
      ? store.aiMemoryRecords.filter((r) => {
          const isSeedPublic =
            r.scope === 'SHARED_PUBLIC' && r.created_by === 'system-seed';
          if (isSeedPublic) return true;
          return (
            (r.tenant_id ?? 'default-tenant') === actor.tenantId &&
            (!r.owner_actor_key || r.owner_actor_key === actor.actorKey)
          );
        })
      : store.aiMemoryRecords;

    const nowMs = Date.now();
    const categoryCounts: Record<AgentMemoryCategory, number> = {
      WORKING: 0,
      EPISODIC: 0,
      SEMANTIC: 0,
      PROCEDURAL: 0,
    };
    let activeMemories = 0;
    let expiredMemories = 0;
    let quarantinedMemories = 0;

    for (const r of records) {
      const cat: AgentMemoryCategory =
        r.category ?? (r.scope === 'SHARED_PUBLIC' ? 'SEMANTIC' : 'EPISODIC');
      categoryCounts[cat] += 1;
      if (r.status === 'POISONED_QUARANTINED' || r.status === 'TAMPER_DETECTED') {
        quarantinedMemories += 1;
      } else if (MemoryPolicyEngine.isExpired(r, nowMs)) {
        expiredMemories += 1;
      } else if (r.status === 'ACTIVE') {
        activeMemories += 1;
      }
    }

    return {
      persistenceScope: store.agentMemoryPersistenceMode,
      firestoreRestConfigured:
        store.agentMemoryPersistenceMode === 'FIRESTORE_OPERATOR_REST',
      lastSyncAt: store.agentMemoryLastPersistenceSyncAt,
      lastError: store.agentMemoryFirestoreError,
      disclaimer:
        store.agentMemoryPersistenceMode === 'FIRESTORE_OPERATOR_REST'
          ? 'Authenticated operator mutations are synchronized to Firestore (/agent_memories) alongside SHA-256 integrity chains.'
          : 'Running in verified process-local store (`PROCESS_LOCAL_RAM`). Supply a verified Firebase operator session token for Firestore REST synchronization.',
      totalMemories: records.length,
      activeMemories,
      expiredMemories,
      quarantinedMemories,
      categoryCounts,
    };
  },
};
