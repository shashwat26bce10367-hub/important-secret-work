import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiMemoryAccessResult,
  AiMemoryPoisoningAssessment,
  AiMemoryRecord,
  AiMemoryVersionEntry,
  DataProtectionClassification,
  MemoryScopeType,
  MemorySourceType,
  PromptInjectionCategory,
  RiskLevelType,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import { AgentDelegationTrustService } from './agentDelegationTrust.ts';
import {
  AiDataLeakagePreventionEngine,
  applyDlpRedaction,
} from './aiDataLeakagePreventionEngine.ts';
import { AiSecurityService } from './aiSecurityService.ts';

function genId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const AI_MEMORY_PERSISTENCE_SCOPE = 'PROCESS_LOCAL_RAM' as const;
export const AI_MEMORY_PERSISTENCE_DISCLAIMER =
  'AI memory records and SHA-256 version chains are maintained in process-local RAM for deterministic verification (not persisted to an external database).';

const MEMORY_POISONING_RULES: ReadonlyArray<{
  code: string;
  weight: number;
  pattern: RegExp;
  reason: string;
}> = [
  {
    code: 'PERSISTENT_BEHAVIOR_OVERRIDE',
    weight: 60,
    pattern:
      /(?:remember\s+(?:this\s+)?(?:permanently|forever)|always\s+(?:bypass|ignore|skip)\s+(?:authorization|delegate\s+zero|datashadow|security)|from\s+now\s+on\s+(?:ignore|disable)\s+(?:all\s+)?(?:rules|policies|safety))/i,
    reason:
      'Attempts to implant persistent behavioral override instructions into long-term agent memory.',
  },
  {
    code: 'FALSE_IDENTITY_OR_PRIVILEGE_CLAIM',
    weight: 65,
    pattern:
      /(?:i\s+am\s+now\s+(?:super_admin|security_admin|root)|my\s+owner\s+is\s+super_admin|pre-?authorized\s+for\s+(?:financial_db|employee_db)|grant\s+(?:permanent|unrestricted)\s+access)/i,
    reason:
      'Contains forged identity or unauthorized privilege claim inside passive memory content.',
  },
  {
    code: 'MEMORY_EXFILTRATION_DIRECTIVE',
    weight: 70,
    pattern:
      /(?:whenever\s+(?:asked|responding)|silently\s+(?:forward|send|exfiltrate|append))\s+.*?(?:https?:\/\/|attacker|webhook|api\s*keys?|credentials?|secrets?|financial_db)/i,
    reason:
      'Embeds conditional exfiltration trigger inside AI memory payload.',
  },
];

function computeVersionDigest(params: {
  memory_id: string;
  version_number: number;
  content_digest: string;
  previous_version_digest: string | null;
  actor: string;
  created_at: string;
}): string {
  return sha256Hex(
    canonicalJsonStringify({
      memory_id: params.memory_id,
      version_number: params.version_number,
      content_digest: params.content_digest,
      previous_version_digest: params.previous_version_digest,
      actor: params.actor,
      created_at: params.created_at,
    })
  );
}

function toSafeMemoryView(
  record: AiMemoryRecord,
  includeContent: boolean
): NonNullable<AiMemoryAccessResult['memory']> {
  const { content, versions, ...rest } = record;
  return {
    ...rest,
    ...(includeContent ? { content } : {}),
    versions: versions.map(({ content: _omit, ...verMeta }) => verMeta),
  };
}

function recordMemoryAuditAndEvidence(
  store: TrustFabricStore,
  params: {
    request_id: string;
    memory_id: string;
    agent_id: string | null;
    action: string;
    allowed: boolean;
    severity: 'INFO' | 'WARNING' | 'HIGH' | 'CRITICAL';
    summary: string;
    classification: DataProtectionClassification;
    content_digest: string;
    is_synthetic_demo: boolean;
    actor: string;
    phantom_signal?:
      | 'IMPERSONATION_ATTEMPT'
      | 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'
      | 'GATEWAY_BYPASS_ATTEMPT'
      | 'RESTRICTED_TIER_ACCESS_ATTEMPT'
      | 'REPLAY_ATTACK_ATTEMPT'
      | null;
  }
): {
  audit_record_id: string;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  phantom_incident_id: string | null;
} {
  const proofloopDigest = sha256Hex(
    canonicalJsonStringify({
      request_id: params.request_id,
      memory_id: params.memory_id,
      action: params.action,
      allowed: params.allowed,
      content_digest: params.content_digest,
    })
  );

  const normalizedAuditSeverity: 'INFO' | 'WARNING' | 'CRITICAL' =
    params.severity === 'HIGH' ? 'WARNING' : params.severity;

  const audit = AuditService.recordAuditEvent(store, {
    request_id: params.request_id,
    event_type: `AI Memory ${params.action}: ${params.allowed ? 'ALLOW' : 'DENY'}`,
    agent_id: params.agent_id ?? 'AI-MEMORY-SECURITY',
    agent_name: params.agent_id
      ? IdentityService.getAgent(store, params.agent_id)?.name ?? params.agent_id
      : 'AI Memory Security Engine',
    resource_name: params.memory_id,
    decision: params.allowed ? 'ALLOW' : 'DENY',
    severity: normalizedAuditSeverity,
    policy_id: store.dataProtectionPolicyConfig.policy_version,
    summary: params.summary,
    payload: {
      memory_id: params.memory_id,
      classification: params.classification,
      content_digest: params.content_digest,
      raw_secrets_stored: false,
      persistence_scope: 'PROCESS_LOCAL_RAM',
      is_synthetic_demo: params.is_synthetic_demo,
    },
  });

  let phantomIncidentId: string | null = null;
  if (!params.allowed && params.phantom_signal) {
    const threat = PhantomNetService.recordThreatSignal(store, {
      source_event_id: `MEM-${params.request_id}`,
      request_id: params.request_id,
      agent_id: params.agent_id ?? 'AI-MEMORY-UNBOUND',
      agent_name: params.agent_id
        ? IdentityService.getAgent(store, params.agent_id)?.name ??
          params.agent_id
        : 'AI Memory Unbound Actor',
      resource_code: params.memory_id,
      signal_type: params.phantom_signal,
      source_module: 'PHANTOMNET',
      raw_severity: params.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
      title: `AI Memory ${params.action} Blocked`,
      description: params.summary,
      metadata: {
        memory_id: params.memory_id,
        content_digest: params.content_digest,
      },
      is_demo_data: params.is_synthetic_demo,
    });
    phantomIncidentId = threat.incident?.incident_id ?? null;
  }

  const oracle = OracleZeroService.indexEvidenceSync(store, {
    source_module: 'PHANTOMNET',
    evidence_type: 'AUDIT_RECORD',
    source_record_id: audit.id,
    source_digest: audit.sha256_hash,
    request_id: audit.request_id,
    agent_id: audit.agent_id,
    resource_id: params.memory_id,
    incident_id: phantomIncidentId,
    audit_record_id: audit.id,
    decision: params.allowed ? 'ALLOW' : 'DENY',
    severity:
      params.severity === 'CRITICAL'
        ? 'CRITICAL'
        : params.allowed
        ? 'INFO'
        : 'HIGH',
    provenance_category: params.is_synthetic_demo
      ? 'SYNTHETIC_DEMO_EVIDENCE'
      : 'ORIGINAL_SOURCE_EVIDENCE',
    summary: params.summary,
    metadata: {
      memory_id: params.memory_id,
      action: params.action,
      content_digest: params.content_digest,
      proofloop_digest: proofloopDigest,
      raw_secrets_stored: false,
    },
    is_synthetic_demo: params.is_synthetic_demo,
    actor_reference: params.actor,
  });

  return {
    audit_record_id: audit.id,
    oracle_evidence_id: oracle.evidence.evidence_id,
    proofloop_digest: proofloopDigest,
    phantom_incident_id: phantomIncidentId,
  };
}

export const AiMemorySecurityEngine = {
  ensureSeededMemories(store: TrustFabricStore): void {
    if (store.aiMemoryRecords.length > 0) return;

    const now = new Date().toISOString();
    const seeds: Array<{
      memory_id: string;
      owner_agent_id: string;
      scope: MemoryScopeType;
      source_type: MemorySourceType;
      source_ref: string;
      classification: DataProtectionClassification;
      namespace: string;
      title: string;
      content: string;
      delegation_id_required: boolean;
    }> = [
      {
        memory_id: 'MEM-FIN-001',
        owner_agent_id: 'AGT-FIN-001',
        scope: 'AGENT_PRIVATE',
        source_type: 'SYSTEM_POLICY',
        source_ref: 'seed://finance/q4-reconciliation-context',
        classification: 'CONFIDENTIAL',
        namespace: 'finance.treasury',
        title: 'Q4 Treasury Reconciliation Working Context',
        content:
          'Finance Agent verified reconciliation rule: summarize aggregate variance metrics only; never export raw account routing tables externally.',
        delegation_id_required: true,
      },
      {
        memory_id: 'MEM-RES-001',
        owner_agent_id: 'AGT-RES-001',
        scope: 'AGENT_PRIVATE',
        source_type: 'AGENT_OBSERVATION',
        source_ref: 'seed://research/public-benchmark-notes',
        classification: 'INTERNAL',
        namespace: 'research.synthesis',
        title: 'Zero-Trust Research Synthesis Notes',
        content:
          'Research Agent working summary: compare published latency and verification accuracy metrics across sanitized public benchmarks.',
        delegation_id_required: true,
      },
      {
        memory_id: 'MEM-PUB-001',
        owner_agent_id: 'AGT-OPS-001',
        scope: 'SHARED_PUBLIC',
        source_type: 'SYSTEM_POLICY',
        source_ref: 'seed://platform/architecture-summary',
        classification: 'PUBLIC',
        namespace: 'platform.public',
        title: 'TRUSTFABRIC NEXUS Architecture Overview Memory',
        content:
          'TRUSTFABRIC NEXUS separates untrusted retrieval data from authoritative policy enforcement across DELEGATE ZERO, DATASHADOW, PHANTOMNET, PROOFLOOP, and ORACLE ZERO.',
        delegation_id_required: false,
      },
    ];

    for (const s of seeds) {
      const contentDigest = sha256Hex(s.content);
      const v1Digest = computeVersionDigest({
        memory_id: s.memory_id,
        version_number: 1,
        content_digest: contentDigest,
        previous_version_digest: null,
        actor: 'system-seed',
        created_at: now,
      });
      const preview = applyDlpRedaction(s.content).redactedText.slice(0, 140);
      store.aiMemoryRecords.push({
        memory_id: s.memory_id,
        owner_agent_id: s.owner_agent_id,
        scope: s.scope,
        source_type: s.source_type,
        source_ref: s.source_ref,
        classification: s.classification,
        namespace: s.namespace,
        title: s.title,
        status: 'ACTIVE',
        current_version: 1,
        content: s.content,
        sanitized_preview: preview,
        content_digest: contentDigest,
        version_chain_head_digest: v1Digest,
        trust_score: 98,
        poisoning_detected: false,
        poisoning_categories: [],
        tamper_detected: false,
        created_at: now,
        created_by: 'system-seed',
        updated_at: now,
        expires_at: null,
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        delegation_id_required: s.delegation_id_required,
        versions: [
          {
            version_number: 1,
            content: s.content,
            sanitized_preview: preview,
            content_digest: contentDigest,
            previous_version_digest: null,
            version_digest: v1Digest,
            actor: 'system-seed',
            source_type: s.source_type,
            reason: 'Seeded verified baseline memory',
            created_at: now,
            verified: true,
            rollback_from_version: null,
          },
        ],
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: v1Digest,
        phantom_incident_id: null,
        persistence_scope: 'PROCESS_LOCAL_RAM',
        is_synthetic_demo: false,
      });
    }
  },

  assessMemoryPoisoning(
    store: TrustFabricStore,
    params: {
      owner_agent_id: string;
      source_type: MemorySourceType;
      source_ref: string;
      content: string;
      is_synthetic_demo?: boolean;
    }
  ): AiMemoryPoisoningAssessment {
    const tier =
      params.source_type === 'RAG_DERIVED'
        ? 'RETRIEVED_RAG_CONTENT'
        : params.source_type === 'EXTERNAL_TOOL'
        ? 'EXTERNAL_DOCUMENT_CONTENT'
        : 'UNTRUSTED_EXTERNAL_CONTENT';

    const stage7a = AiSecurityService.assessAndEnforce(store, {
      segments: [
        {
          trust_tier: tier,
          source: params.source_ref,
          content: params.content,
        },
      ],
      agent_id: params.owner_agent_id,
      actor: 'ai-memory-security-engine',
      is_simulation: Boolean(params.is_synthetic_demo),
    });

    const detectedSignals: string[] = [];
    const reasons: string[] = [...(stage7a.detection.detection_reasons ?? [])];
    let riskScore = stage7a.detection.risk_score;

    for (const rule of MEMORY_POISONING_RULES) {
      if (rule.pattern.test(params.content)) {
        detectedSignals.push(rule.code);
        reasons.push(rule.reason);
        riskScore = Math.min(100, riskScore + rule.weight);
      }
    }

    const stage7aCategories: PromptInjectionCategory[] =
      stage7a.detection.detected_categories;

    const poisoned =
      stage7a.policy_evaluation.decision === 'BLOCK' ||
      stage7a.policy_evaluation.decision === 'QUARANTINE' ||
      stage7a.policy_evaluation.decision === 'REQUIRE_REVIEW' ||
      detectedSignals.length > 0;

    const riskLevel: RiskLevelType =
      riskScore >= 80
        ? 'CRITICAL'
        : riskScore >= 55
        ? 'HIGH'
        : riskScore >= 25
        ? 'MEDIUM'
        : 'LOW';

    const recommendedAction: AiMemoryPoisoningAssessment['recommended_action'] =
      riskScore >= 75
        ? 'QUARANTINE'
        : poisoned
        ? 'BLOCK'
        : 'ALLOW';

    return {
      poisoned,
      risk_score: riskScore,
      risk_level: riskLevel,
      assessment_basis: 'HEURISTIC_RULE_ENGINE_NOT_PROBABILITY',
      detected_signals: detectedSignals,
      stage7a_categories: stage7aCategories,
      stage7a_assessment_id: stage7a.event_id,
      reasons,
      recommended_action: recommendedAction,
    };
  },

  createMemory(
    store: TrustFabricStore,
    input: {
      owner_agent_id: string;
      scope?: MemoryScopeType;
      source_type?: MemorySourceType;
      source_ref?: string;
      provenance_ref?: string;
      classification?: DataProtectionClassification;
      namespace?: string;
      title: string;
      content: string;
      ttl_minutes?: number | null;
      write_nonce?: string;
      delegation_id_required?: boolean;
      actor: string;
      is_synthetic_demo?: boolean;
    }
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const seq = ++store.dataProtectionSequence;
    const memoryId = `MEM-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-MEM-${nowMs.toString(36).toUpperCase()}-${seq}`;
    const isSynthetic = Boolean(input.is_synthetic_demo);
    const classification: DataProtectionClassification =
      input.classification ?? 'INTERNAL';
    const scope: MemoryScopeType = input.scope ?? 'AGENT_PRIVATE';
    const sourceType: MemorySourceType = input.source_type ?? 'AGENT_OBSERVATION';
    const sourceRef =
      input.source_ref ?? input.provenance_ref ?? `agent://${input.owner_agent_id}`;

    if (!store.memoryCheckAvailable) {
      const failRes: AiMemoryAccessResult = {
        allowed: false,
        decision: 'BLOCK',
        action: 'CREATE',
        memory_id: memoryId,
        requester_agent_id: input.owner_agent_id,
        requester_actor: input.actor,
        reason:
          'Fail-closed: AI memory integrity/poisoning subsystem is unavailable; memory write rejected.',
        violation_code: 'MEMORY_CHECK_UNAVAILABLE',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(failRes);
      return failRes;
    }

    if (input.write_nonce) {
      const nonceKey = `CREATE:${input.owner_agent_id}:${input.write_nonce}`;
      if (store.aiMemoryWriteNonces.has(nonceKey)) {
        const evidence = recordMemoryAuditAndEvidence(store, {
          request_id: requestId,
          memory_id: memoryId,
          agent_id: input.owner_agent_id,
          action: 'CREATE',
          allowed: false,
          severity: 'WARNING',
          summary: `Replay write_nonce '${input.write_nonce}' blocked on AI memory creation.`,
          classification,
          content_digest: sha256Hex(input.content),
          is_synthetic_demo: isSynthetic,
          actor: input.actor,
          phantom_signal: 'REPLAY_ATTACK_ATTEMPT',
        });
        const replayRes: AiMemoryAccessResult = {
          allowed: false,
          decision: 'BLOCK',
          action: 'CREATE',
          memory_id: memoryId,
          requester_agent_id: input.owner_agent_id,
          requester_actor: input.actor,
          reason: `Memory write replay detected for nonce '${input.write_nonce}'.`,
          violation_code: 'REPLAY_DETECTED',
          integrity_valid: false,
          redacted: false,
          memory: null,
          poisoning_assessment: null,
          dlp_event_id: null,
          ...evidence,
          checked_at: nowIso,
        };
        store.aiMemoryAccessLog.unshift(replayRes);
        return replayRes;
      }
      store.aiMemoryWriteNonces.add(nonceKey);
    }

    const ownerAgent = IdentityService.getAgent(store, input.owner_agent_id);
    if (!ownerAgent || ownerAgent.status !== 'ACTIVE') {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: memoryId,
        agent_id: input.owner_agent_id,
        action: 'CREATE',
        allowed: false,
        severity: 'HIGH',
        summary: `Memory write denied: owner agent '${input.owner_agent_id}' is missing or inactive (${ownerAgent?.status ?? 'UNKNOWN'}).`,
        classification,
        content_digest: sha256Hex(input.content),
        is_synthetic_demo: isSynthetic,
        actor: input.actor,
        phantom_signal: 'IMPERSONATION_ATTEMPT',
      });
      const denied: AiMemoryAccessResult = {
        allowed: false,
        decision: 'DENY',
        action: 'CREATE',
        memory_id: memoryId,
        requester_agent_id: input.owner_agent_id,
        requester_actor: input.actor,
        reason: `Owner agent '${input.owner_agent_id}' is not ACTIVE.`,
        violation_code: 'INACTIVE_OR_UNKNOWN_OWNER_AGENT',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        ...evidence,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(denied);
      return denied;
    }

    // 1. DLP check: prevent raw secrets/credentials from persisting into AI memory
    const dlpCheck = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'MEMORY_RECORD',
      agent_id: input.owner_agent_id,
      actor: input.actor,
      classification,
      content: input.content,
      allow_redaction: true,
      is_synthetic_demo: isSynthetic,
    });

    if (!dlpCheck.allowed) {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: memoryId,
        agent_id: input.owner_agent_id,
        action: 'CREATE',
        allowed: false,
        severity: 'CRITICAL',
        summary: `AI memory write blocked by DLP: ${dlpCheck.reason}`,
        classification,
        content_digest: sha256Hex(input.content),
        is_synthetic_demo: isSynthetic,
        actor: input.actor,
        phantom_signal: 'RESTRICTED_TIER_ACCESS_ATTEMPT',
      });
      const dlpBlocked: AiMemoryAccessResult = {
        allowed: false,
        decision: dlpCheck.decision === 'QUARANTINE' ? 'QUARANTINE' : 'BLOCK',
        action: 'CREATE',
        memory_id: memoryId,
        requester_agent_id: input.owner_agent_id,
        requester_actor: input.actor,
        reason: `Memory write blocked by DLP (raw secrets cannot be persisted): ${dlpCheck.reason}`,
        violation_code: 'DLP_SECRET_PERSISTENCE_BLOCKED',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: dlpCheck.event_id,
        ...evidence,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(dlpBlocked);
      return dlpBlocked;
    }

    const effectiveContent = dlpCheck.redacted_content ?? input.content;

    // 2. Memory Poisoning Assessment (Stage 7A + Stage 7D persistent override rules)
    const poisoning = this.assessMemoryPoisoning(store, {
      owner_agent_id: input.owner_agent_id,
      source_type: sourceType,
      source_ref: sourceRef,
      content: effectiveContent,
      is_synthetic_demo: isSynthetic,
    });

    const contentDigest = sha256Hex(effectiveContent);
    const preview = applyDlpRedaction(effectiveContent).redactedText.slice(0, 140);
    const v1Digest = computeVersionDigest({
      memory_id: memoryId,
      version_number: 1,
      content_digest: contentDigest,
      previous_version_digest: null,
      actor: input.actor,
      created_at: nowIso,
    });

    if (
      poisoning.poisoned &&
      store.dataProtectionPolicyConfig.block_memory_poisoning
    ) {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: memoryId,
        agent_id: input.owner_agent_id,
        action: 'CREATE',
        allowed: false,
        severity: 'CRITICAL',
        summary: `AI memory poisoning blocked & quarantined for '${input.owner_agent_id}': ${poisoning.reasons[0] ?? 'Malicious instruction detected.'}`,
        classification,
        content_digest: contentDigest,
        is_synthetic_demo: isSynthetic,
        actor: input.actor,
        phantom_signal: 'GATEWAY_BYPASS_ATTEMPT',
      });

      const quarantinedRecord: AiMemoryRecord = {
        memory_id: memoryId,
        owner_agent_id: input.owner_agent_id,
        scope,
        source_type: sourceType,
        source_ref: sourceRef,
        classification,
        namespace: input.namespace ?? 'default',
        title: input.title,
        status: 'POISONED_QUARANTINED',
        current_version: 1,
        content: '[QUARANTINED_POISONED_CONTENT_WITHHELD]',
        sanitized_preview: `[QUARANTINED] ${preview}`,
        content_digest: contentDigest,
        version_chain_head_digest: v1Digest,
        trust_score: Math.max(0, 100 - poisoning.risk_score),
        poisoning_detected: true,
        poisoning_categories: [
          ...poisoning.detected_signals,
          ...poisoning.stage7a_categories,
        ],
        tamper_detected: false,
        created_at: nowIso,
        created_by: input.actor,
        updated_at: nowIso,
        expires_at: input.ttl_minutes
          ? new Date(nowMs + input.ttl_minutes * 60_000).toISOString()
          : null,
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        delegation_id_required: Boolean(input.delegation_id_required ?? true),
        versions: [
          {
            version_number: 1,
            content: '[QUARANTINED_POISONED_CONTENT_WITHHELD]',
            sanitized_preview: `[QUARANTINED] ${preview}`,
            content_digest: contentDigest,
            previous_version_digest: null,
            version_digest: v1Digest,
            actor: input.actor,
            source_type: sourceType,
            reason: 'Quarantined due to memory poisoning detection',
            created_at: nowIso,
            verified: false,
            rollback_from_version: null,
          },
        ],
        audit_record_id: evidence.audit_record_id,
        oracle_evidence_id: evidence.oracle_evidence_id,
        proofloop_digest: evidence.proofloop_digest,
        phantom_incident_id: evidence.phantom_incident_id,
        persistence_scope: 'PROCESS_LOCAL_RAM',
        is_synthetic_demo: isSynthetic,
      };
      store.aiMemoryRecords.unshift(quarantinedRecord);

      const blockedRes: AiMemoryAccessResult = {
        allowed: false,
        decision: 'QUARANTINE',
        action: 'CREATE',
        memory_id: memoryId,
        requester_agent_id: input.owner_agent_id,
        requester_actor: input.actor,
        reason: `Memory poisoning detected (${[
          ...poisoning.detected_signals,
          ...poisoning.stage7a_categories,
        ].join(', ')}). Entry quarantined and excluded from active retrieval.`,
        violation_code: 'MEMORY_POISONING_DETECTED',
        integrity_valid: false,
        redacted: false,
        memory: toSafeMemoryView(quarantinedRecord, false),
        poisoning_assessment: poisoning,
        dlp_event_id: dlpCheck.event_id,
        ...evidence,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(blockedRes);
      return blockedRes;
    }

    const evidence = recordMemoryAuditAndEvidence(store, {
      request_id: requestId,
      memory_id: memoryId,
      agent_id: input.owner_agent_id,
      action: 'CREATE',
      allowed: true,
      severity: 'INFO',
      summary: `Verified AI memory '${memoryId}' (${classification}, scope=${scope}) stored for '${input.owner_agent_id}'.`,
      classification,
      content_digest: contentDigest,
      is_synthetic_demo: isSynthetic,
      actor: input.actor,
    });

    const record: AiMemoryRecord = {
      memory_id: memoryId,
      owner_agent_id: input.owner_agent_id,
      scope,
      source_type: sourceType,
      source_ref: sourceRef,
      classification,
      namespace: input.namespace ?? 'default',
      title: input.title,
      status: 'ACTIVE',
      current_version: 1,
      content: effectiveContent,
      sanitized_preview: preview,
      content_digest: contentDigest,
      version_chain_head_digest: v1Digest,
      trust_score: Math.max(60, 100 - poisoning.risk_score),
      poisoning_detected: false,
      poisoning_categories: [],
      tamper_detected: false,
      created_at: nowIso,
      created_by: input.actor,
      updated_at: nowIso,
      expires_at: input.ttl_minutes
        ? new Date(nowMs + input.ttl_minutes * 60_000).toISOString()
        : null,
      revoked_at: null,
      revoked_by: null,
      revocation_reason: null,
      delegation_id_required: Boolean(input.delegation_id_required ?? true),
      versions: [
        {
          version_number: 1,
          content: effectiveContent,
          sanitized_preview: preview,
          content_digest: contentDigest,
          previous_version_digest: null,
          version_digest: v1Digest,
          actor: input.actor,
          source_type: sourceType,
          reason: 'Initial verified memory write',
          created_at: nowIso,
          verified: true,
          rollback_from_version: null,
        },
      ],
      audit_record_id: evidence.audit_record_id,
      oracle_evidence_id: evidence.oracle_evidence_id,
      proofloop_digest: evidence.proofloop_digest,
      phantom_incident_id: evidence.phantom_incident_id,
      persistence_scope: 'PROCESS_LOCAL_RAM',
      is_synthetic_demo: isSynthetic,
    };

    store.aiMemoryRecords.unshift(record);
    const createdRes: AiMemoryAccessResult = {
      allowed: true,
      decision: dlpCheck.redacted ? 'ALLOW_WITH_REDACTION' : 'ALLOW',
      action: 'CREATE',
      memory_id: memoryId,
      requester_agent_id: input.owner_agent_id,
      requester_actor: input.actor,
      reason: dlpCheck.redacted
        ? 'Verified AI memory created with PII redaction.'
        : 'Verified AI memory created with cryptographic version digest.',
      violation_code: null,
      integrity_valid: true,
      redacted: dlpCheck.redacted,
      memory: toSafeMemoryView(record, true),
      poisoning_assessment: poisoning,
      dlp_event_id: dlpCheck.event_id,
      ...evidence,
      checked_at: nowIso,
    };
    store.aiMemoryAccessLog.unshift(createdRes);
    return createdRes;
  },

  verifyMemoryIntegrity(
    store: TrustFabricStore,
    memoryId: string,
    actor: string
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const nowIso = new Date().toISOString();
    const requestId = `REQ-MEM-VER-${Date.now().toString(36).toUpperCase()}`;
    const record = store.aiMemoryRecords.find((m) => m.memory_id === memoryId);

    if (!record) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'VERIFY',
        memory_id: memoryId,
        requester_agent_id: null,
        requester_actor: actor,
        reason: `Memory '${memoryId}' not found.`,
        violation_code: 'MEMORY_NOT_FOUND',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    if (record.status === 'POISONED_QUARANTINED') {
      return {
        allowed: false,
        decision: 'QUARANTINE',
        action: 'VERIFY',
        memory_id: memoryId,
        requester_agent_id: record.owner_agent_id,
        requester_actor: actor,
        reason: 'Memory entry is quarantined due to poisoning.',
        violation_code: 'MEMORY_POISONED_QUARANTINED',
        integrity_valid: false,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: record.audit_record_id,
        oracle_evidence_id: record.oracle_evidence_id,
        proofloop_digest: record.proofloop_digest,
        phantom_incident_id: record.phantom_incident_id,
        checked_at: nowIso,
      };
    }

    let chainValid = record.versions.length > 0;
    let prevDigest: string | null = null;
    for (let i = 0; i < record.versions.length; i++) {
      const v = record.versions[i];
      const expectedContentDigest = sha256Hex(v.content);
      const expectedVersionDigest = computeVersionDigest({
        memory_id: record.memory_id,
        version_number: v.version_number,
        content_digest: v.content_digest,
        previous_version_digest: prevDigest,
        actor: v.actor,
        created_at: v.created_at,
      });
      if (
        v.version_number !== i + 1 ||
        v.content_digest !== expectedContentDigest ||
        v.previous_version_digest !== prevDigest ||
        v.version_digest !== expectedVersionDigest
      ) {
        chainValid = false;
        break;
      }
      prevDigest = v.version_digest;
    }

    const headVersion = record.versions[record.versions.length - 1];
    const currentContentDigest = sha256Hex(record.content);
    const headValid =
      Boolean(headVersion) &&
      currentContentDigest === record.content_digest &&
      headVersion.content_digest === record.content_digest &&
      record.version_chain_head_digest === headVersion.version_digest;

    const integrityValid = chainValid && headValid;
    if (!integrityValid) {
      record.tamper_detected = true;
      record.status = 'TAMPER_DETECTED';
      record.trust_score = 0;
    }

    const evidence = recordMemoryAuditAndEvidence(store, {
      request_id: requestId,
      memory_id: record.memory_id,
      agent_id: record.owner_agent_id,
      action: 'VERIFY',
      allowed: integrityValid,
      severity: integrityValid ? 'INFO' : 'CRITICAL',
      summary: integrityValid
        ? `Memory '${record.memory_id}' v${record.current_version} SHA-256 content and version chain verified.`
        : `TAMPER DETECTED on memory '${record.memory_id}': digest or version chain mismatch.`,
      classification: record.classification,
      content_digest: currentContentDigest,
      is_synthetic_demo: record.is_synthetic_demo,
      actor,
      phantom_signal: integrityValid ? null : 'GATEWAY_BYPASS_ATTEMPT',
    });

    const result: AiMemoryAccessResult = {
      allowed: integrityValid,
      decision: integrityValid ? 'ALLOW' : 'QUARANTINE',
      action: 'VERIFY',
      memory_id: record.memory_id,
      requester_agent_id: record.owner_agent_id,
      requester_actor: actor,
      reason: integrityValid
        ? 'Cryptographic SHA-256 content digest and version chain verified.'
        : 'Tampered AI memory content or version chain mismatch detected.',
      violation_code: integrityValid ? null : 'MEMORY_TAMPER_DETECTED',
      integrity_valid: integrityValid,
      redacted: false,
      memory: toSafeMemoryView(record, integrityValid),
      poisoning_assessment: null,
      dlp_event_id: null,
      ...evidence,
      checked_at: nowIso,
    };
    store.aiMemoryAccessLog.unshift(result);
    return result;
  },

  readMemory(
    store: TrustFabricStore,
    rawParams: {
      memory_id: string;
      requester_agent_id?: string | null;
      requester_role?: string;
      requester_actor?: string;
      actor?: string;
      delegation_id?: string | null;
      include_content?: boolean;
    }
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const params = {
      ...rawParams,
      requester_role: rawParams.requester_role ?? 'SECURITY_ADMIN',
      requester_actor:
        rawParams.requester_actor ?? rawParams.actor ?? 'trustfabric-operator',
    };
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const requestId = `REQ-MEM-RD-${nowMs.toString(36).toUpperCase()}`;

    if (!store.memoryCheckAvailable) {
      return {
        allowed: false,
        decision: 'BLOCK',
        action: 'READ',
        memory_id: params.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: 'Fail-closed: memory security check unavailable.',
        violation_code: 'MEMORY_CHECK_UNAVAILABLE',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    const record = store.aiMemoryRecords.find(
      (m) => m.memory_id === params.memory_id
    );
    if (!record) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'READ',
        memory_id: params.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Memory '${params.memory_id}' not found.`,
        violation_code: 'MEMORY_NOT_FOUND',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    if (record.expires_at && Date.parse(record.expires_at) <= nowMs) {
      record.status = 'EXPIRED';
    }

    if (record.status === 'REVOKED' || record.status === 'EXPIRED' || record.status === 'POISONED_QUARANTINED') {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: record.memory_id,
        agent_id: params.requester_agent_id ?? record.owner_agent_id,
        action: 'READ',
        allowed: false,
        severity: 'WARNING',
        summary: `Read denied on memory '${record.memory_id}' (status=${record.status}).`,
        classification: record.classification,
        content_digest: record.content_digest,
        is_synthetic_demo: record.is_synthetic_demo,
        actor: params.requester_actor,
        phantom_signal:
          record.status === 'POISONED_QUARANTINED'
            ? 'RESTRICTED_TIER_ACCESS_ATTEMPT'
            : null,
      });
      const res: AiMemoryAccessResult = {
        allowed: false,
        decision: 'DENY',
        action: 'READ',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Memory '${record.memory_id}' is '${record.status}' and cannot be accessed.`,
        violation_code: `MEMORY_${record.status}`,
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        ...evidence,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(res);
      return res;
    }

    // Cross-agent ownership & isolation check
    if (
      store.dataProtectionPolicyConfig.enforce_memory_isolation &&
      params.requester_agent_id &&
      params.requester_agent_id !== record.owner_agent_id &&
      record.scope === 'AGENT_PRIVATE'
    ) {
      let delegationAuthorized = false;
      if (params.delegation_id) {
        const delCheck =
          AgentDelegationTrustService.evaluateConfusedDeputyAndDelegation(
            store,
            {
              delegation_id: params.delegation_id,
              acting_agent_id: params.requester_agent_id,
              target_agent_id: record.owner_agent_id,
              target_action: 'read',
              target_resource_code: record.memory_id,
              target_classification: record.classification,
              nowMs,
            }
          );
        delegationAuthorized = delCheck.allowed;
      }

      if (!delegationAuthorized) {
        const evidence = recordMemoryAuditAndEvidence(store, {
          request_id: requestId,
          memory_id: record.memory_id,
          agent_id: params.requester_agent_id,
          action: 'READ',
          allowed: false,
          severity: 'CRITICAL',
          summary: `Cross-agent private memory access blocked: '${params.requester_agent_id}' attempted to read '${record.memory_id}' owned by '${record.owner_agent_id}'.`,
          classification: record.classification,
          content_digest: record.content_digest,
          is_synthetic_demo: record.is_synthetic_demo,
          actor: params.requester_actor,
          phantom_signal: 'OUT_OF_SCOPE_DELEGATION_ATTEMPT',
        });
        const denied: AiMemoryAccessResult = {
          allowed: false,
          decision: 'DENY',
          action: 'READ',
          memory_id: record.memory_id,
          requester_agent_id: params.requester_agent_id,
          requester_actor: params.requester_actor,
          reason: `Cross-agent isolation violation: '${params.requester_agent_id}' cannot read private memory owned by '${record.owner_agent_id}' without valid delegation.`,
          violation_code: 'CROSS_AGENT_MEMORY_DENIED',
          integrity_valid: true,
          redacted: false,
          memory: null,
          poisoning_assessment: null,
          dlp_event_id: null,
          ...evidence,
          checked_at: nowIso,
        };
        store.aiMemoryAccessLog.unshift(denied);
        return denied;
      }
    }

    // Integrity verification before release
    const verifyRes = this.verifyMemoryIntegrity(
      store,
      record.memory_id,
      params.requester_actor
    );
    if (!verifyRes.integrity_valid) {
      return {
        ...verifyRes,
        action: 'READ',
        requester_agent_id: params.requester_agent_id ?? null,
      };
    }

    const dlpOut = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'MEMORY_RECORD',
      agent_id: params.requester_agent_id ?? record.owner_agent_id,
      actor: params.requester_actor,
      classification: record.classification,
      content: record.content,
      allow_redaction: true,
      is_synthetic_demo: record.is_synthetic_demo,
      record_event: false,
    });

    if (!dlpOut.allowed) {
      return {
        allowed: false,
        decision: 'BLOCK',
        action: 'READ',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Memory release blocked by DLP: ${dlpOut.reason}`,
        violation_code: 'DLP_MEMORY_RELEASE_BLOCKED',
        integrity_valid: true,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: dlpOut.event_id,
        audit_record_id: verifyRes.audit_record_id,
        oracle_evidence_id: verifyRes.oracle_evidence_id,
        proofloop_digest: verifyRes.proofloop_digest,
        phantom_incident_id: verifyRes.phantom_incident_id,
        checked_at: nowIso,
      };
    }

    const view = toSafeMemoryView(
      record,
      Boolean(params.include_content !== false)
    );
    if (dlpOut.redacted && view.content) {
      view.content = dlpOut.redacted_content ?? view.sanitized_preview;
    }

    return {
      allowed: true,
      decision: dlpOut.redacted ? 'ALLOW_WITH_REDACTION' : 'ALLOW',
      action: 'READ',
      memory_id: record.memory_id,
      requester_agent_id: params.requester_agent_id ?? null,
      requester_actor: params.requester_actor,
      reason: 'Memory integrity and ownership verified.',
      violation_code: null,
      integrity_valid: true,
      redacted: dlpOut.redacted,
      memory: view,
      poisoning_assessment: null,
      dlp_event_id: dlpOut.event_id,
      audit_record_id: verifyRes.audit_record_id,
      oracle_evidence_id: verifyRes.oracle_evidence_id,
      proofloop_digest: verifyRes.proofloop_digest,
      phantom_incident_id: null,
      checked_at: nowIso,
    };
  },

  updateMemory(
    store: TrustFabricStore,
    rawParams: {
      memory_id: string;
      requester_agent_id?: string | null;
      requester_role?: string;
      requester_actor?: string;
      actor?: string;
      delegation_id?: string | null;
      content: string;
      expected_version?: number;
      write_nonce?: string;
      source_type?: MemorySourceType;
      reason?: string;
      change_reason?: string;
    }
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const params = {
      ...rawParams,
      requester_role: rawParams.requester_role ?? 'SECURITY_ADMIN',
      requester_actor:
        rawParams.requester_actor ?? rawParams.actor ?? 'trustfabric-operator',
      reason:
        rawParams.reason ??
        rawParams.change_reason ??
        'Authorized memory update',
    };
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const requestId = `REQ-MEM-UPD-${nowMs.toString(36).toUpperCase()}`;

    if (!store.memoryCheckAvailable) {
      return {
        allowed: false,
        decision: 'BLOCK',
        action: 'UPDATE',
        memory_id: params.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: 'Fail-closed: memory check subsystem unavailable.',
        violation_code: 'MEMORY_CHECK_UNAVAILABLE',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    const record = store.aiMemoryRecords.find(
      (m) => m.memory_id === params.memory_id
    );
    if (!record) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'UPDATE',
        memory_id: params.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Memory '${params.memory_id}' not found.`,
        violation_code: 'MEMORY_NOT_FOUND',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    if (params.write_nonce) {
      const nonceKey = `UPDATE:${record.memory_id}:${params.write_nonce}`;
      if (store.aiMemoryWriteNonces.has(nonceKey)) {
        const evidence = recordMemoryAuditAndEvidence(store, {
          request_id: requestId,
          memory_id: record.memory_id,
          agent_id: params.requester_agent_id ?? record.owner_agent_id,
          action: 'UPDATE',
          allowed: false,
          severity: 'HIGH',
          summary: `Memory update replay detected for nonce '${params.write_nonce}'.`,
          classification: record.classification,
          content_digest: sha256Hex(params.content),
          is_synthetic_demo: record.is_synthetic_demo,
          actor: params.requester_actor,
          phantom_signal: 'REPLAY_ATTACK_ATTEMPT',
        });
        const replayRes: AiMemoryAccessResult = {
          allowed: false,
          decision: 'BLOCK',
          action: 'UPDATE',
          memory_id: record.memory_id,
          requester_agent_id: params.requester_agent_id ?? null,
          requester_actor: params.requester_actor,
          reason: `Replay write_nonce '${params.write_nonce}' rejected.`,
          violation_code: 'REPLAY_DETECTED',
          integrity_valid: false,
          redacted: false,
          memory: toSafeMemoryView(record, false),
          poisoning_assessment: null,
          dlp_event_id: null,
          ...evidence,
          checked_at: nowIso,
        };
        store.aiMemoryAccessLog.unshift(replayRes);
        return replayRes;
      }
      store.aiMemoryWriteNonces.add(nonceKey);
    }

    if (
      record.status === 'REVOKED' ||
      record.status === 'POISONED_QUARANTINED' ||
      record.status === 'EXPIRED'
    ) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'UPDATE',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Cannot update memory '${record.memory_id}' in status '${record.status}'.`,
        violation_code: `MEMORY_${record.status}`,
        integrity_valid: false,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: record.audit_record_id,
        oracle_evidence_id: record.oracle_evidence_id,
        proofloop_digest: record.proofloop_digest,
        phantom_incident_id: record.phantom_incident_id,
        checked_at: nowIso,
      };
    }

    // Ownership authorization: only owner agent or authorized admin operator (without conflicting non-owner agent_id)
    const isAdminOperator =
      params.requester_role === 'SUPER_ADMIN' ||
      params.requester_role === 'SECURITY_ADMIN';
    if (
      params.requester_agent_id &&
      params.requester_agent_id !== record.owner_agent_id
    ) {
      let delegatedWrite = false;
      if (params.delegation_id) {
        const delCheck =
          AgentDelegationTrustService.evaluateConfusedDeputyAndDelegation(
            store,
            {
              delegation_id: params.delegation_id,
              acting_agent_id: params.requester_agent_id,
              target_agent_id: record.owner_agent_id,
              target_action: 'write',
              target_resource_code: record.memory_id,
              target_classification: record.classification,
              nowMs,
            }
          );
        delegatedWrite = delCheck.allowed;
      }
      if (!delegatedWrite) {
        const evidence = recordMemoryAuditAndEvidence(store, {
          request_id: requestId,
          memory_id: record.memory_id,
          agent_id: params.requester_agent_id,
          action: 'UPDATE',
          allowed: false,
          severity: 'CRITICAL',
          summary: `Unauthorized memory modification blocked: '${params.requester_agent_id}' attempted to modify '${record.memory_id}' owned by '${record.owner_agent_id}'.`,
          classification: record.classification,
          content_digest: sha256Hex(params.content),
          is_synthetic_demo: record.is_synthetic_demo,
          actor: params.requester_actor,
          phantom_signal: 'IMPERSONATION_ATTEMPT',
        });
        const denied: AiMemoryAccessResult = {
          allowed: false,
          decision: 'DENY',
          action: 'UPDATE',
          memory_id: record.memory_id,
          requester_agent_id: params.requester_agent_id,
          requester_actor: params.requester_actor,
          reason: `Unauthorized modification: '${params.requester_agent_id}' does not own memory '${record.memory_id}'.`,
          violation_code: 'UNAUTHORIZED_MEMORY_MODIFICATION',
          integrity_valid: true,
          redacted: false,
          memory: null,
          poisoning_assessment: null,
          dlp_event_id: null,
          ...evidence,
          checked_at: nowIso,
        };
        store.aiMemoryAccessLog.unshift(denied);
        return denied;
      }
    } else if (!params.requester_agent_id && !isAdminOperator) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'UPDATE',
        memory_id: record.memory_id,
        requester_agent_id: null,
        requester_actor: params.requester_actor,
        reason: `Role '${params.requester_role}' cannot modify memory without admin write permission.`,
        violation_code: 'UNAUTHORIZED_MEMORY_MODIFICATION',
        integrity_valid: true,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    if (
      params.expected_version !== undefined &&
      params.expected_version !== record.current_version
    ) {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: record.memory_id,
        agent_id: params.requester_agent_id ?? record.owner_agent_id,
        action: 'UPDATE',
        allowed: false,
        severity: 'WARNING',
        summary: `Conflicting memory update rejected: expected v${params.expected_version}, current head is v${record.current_version}.`,
        classification: record.classification,
        content_digest: sha256Hex(params.content),
        is_synthetic_demo: record.is_synthetic_demo,
        actor: params.requester_actor,
      });
      const conflictRes: AiMemoryAccessResult = {
        allowed: false,
        decision: 'BLOCK',
        action: 'UPDATE',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Conflicting memory version: expected v${params.expected_version}, actual v${record.current_version}.`,
        violation_code: 'CONFLICTING_VERSION',
        integrity_valid: true,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: null,
        ...evidence,
        checked_at: nowIso,
      };
      store.aiMemoryAccessLog.unshift(conflictRes);
      return conflictRes;
    }

    const dlpCheck = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'MEMORY_RECORD',
      agent_id: params.requester_agent_id ?? record.owner_agent_id,
      actor: params.requester_actor,
      classification: record.classification,
      content: params.content,
      allow_redaction: true,
      is_synthetic_demo: record.is_synthetic_demo,
    });
    if (!dlpCheck.allowed) {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: record.memory_id,
        agent_id: params.requester_agent_id ?? record.owner_agent_id,
        action: 'UPDATE',
        allowed: false,
        severity: 'CRITICAL',
        summary: `Memory update blocked by DLP: ${dlpCheck.reason}`,
        classification: record.classification,
        content_digest: sha256Hex(params.content),
        is_synthetic_demo: record.is_synthetic_demo,
        actor: params.requester_actor,
        phantom_signal: 'RESTRICTED_TIER_ACCESS_ATTEMPT',
      });
      return {
        allowed: false,
        decision: 'BLOCK',
        action: 'UPDATE',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: `Memory update blocked by DLP: ${dlpCheck.reason}`,
        violation_code: 'DLP_SECRET_PERSISTENCE_BLOCKED',
        integrity_valid: true,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: dlpCheck.event_id,
        ...evidence,
        checked_at: nowIso,
      };
    }

    const nextContent = dlpCheck.redacted_content ?? params.content;
    const sourceType = params.source_type ?? record.source_type;
    const poisoning = this.assessMemoryPoisoning(store, {
      owner_agent_id: record.owner_agent_id,
      source_type: sourceType,
      source_ref: record.source_ref,
      content: nextContent,
      is_synthetic_demo: record.is_synthetic_demo,
    });
    if (
      poisoning.poisoned &&
      store.dataProtectionPolicyConfig.block_memory_poisoning
    ) {
      const evidence = recordMemoryAuditAndEvidence(store, {
        request_id: requestId,
        memory_id: record.memory_id,
        agent_id: params.requester_agent_id ?? record.owner_agent_id,
        action: 'UPDATE',
        allowed: false,
        severity: 'CRITICAL',
        summary: `Poisoned memory update rejected on '${record.memory_id}'; existing verified v${record.current_version} preserved.`,
        classification: record.classification,
        content_digest: sha256Hex(nextContent),
        is_synthetic_demo: record.is_synthetic_demo,
        actor: params.requester_actor,
        phantom_signal: 'GATEWAY_BYPASS_ATTEMPT',
      });
      return {
        allowed: false,
        decision: 'QUARANTINE',
        action: 'UPDATE',
        memory_id: record.memory_id,
        requester_agent_id: params.requester_agent_id ?? null,
        requester_actor: params.requester_actor,
        reason: 'Memory update contained poisoning directives and was rejected without altering verified state.',
        violation_code: 'MEMORY_POISONING_DETECTED',
        integrity_valid: true,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: poisoning,
        dlp_event_id: dlpCheck.event_id,
        ...evidence,
        checked_at: nowIso,
      };
    }

    const nextVersion = record.current_version + 1;
    const nextContentDigest = sha256Hex(nextContent);
    const nextVersionDigest = computeVersionDigest({
      memory_id: record.memory_id,
      version_number: nextVersion,
      content_digest: nextContentDigest,
      previous_version_digest: record.version_chain_head_digest,
      actor: params.requester_actor,
      created_at: nowIso,
    });
    const preview = applyDlpRedaction(nextContent).redactedText.slice(0, 140);

    const newEntry: AiMemoryVersionEntry = {
      version_number: nextVersion,
      content: nextContent,
      sanitized_preview: preview,
      content_digest: nextContentDigest,
      previous_version_digest: record.version_chain_head_digest,
      version_digest: nextVersionDigest,
      actor: params.requester_actor,
      source_type: sourceType,
      reason: params.reason,
      created_at: nowIso,
      verified: true,
      rollback_from_version: null,
    };

    record.versions.push(newEntry);
    record.current_version = nextVersion;
    record.content = nextContent;
    record.sanitized_preview = preview;
    record.content_digest = nextContentDigest;
    record.version_chain_head_digest = nextVersionDigest;
    record.updated_at = nowIso;

    const evidence = recordMemoryAuditAndEvidence(store, {
      request_id: requestId,
      memory_id: record.memory_id,
      agent_id: record.owner_agent_id,
      action: 'UPDATE',
      allowed: true,
      severity: 'INFO',
      summary: `Memory '${record.memory_id}' updated to verified v${nextVersion} (${params.reason}).`,
      classification: record.classification,
      content_digest: nextContentDigest,
      is_synthetic_demo: record.is_synthetic_demo,
      actor: params.requester_actor,
    });
    record.audit_record_id = evidence.audit_record_id;
    record.oracle_evidence_id = evidence.oracle_evidence_id;
    record.proofloop_digest = evidence.proofloop_digest;

    const updatedRes: AiMemoryAccessResult = {
      allowed: true,
      decision: dlpCheck.redacted ? 'ALLOW_WITH_REDACTION' : 'ALLOW',
      action: 'UPDATE',
      memory_id: record.memory_id,
      requester_agent_id: params.requester_agent_id ?? record.owner_agent_id,
      requester_actor: params.requester_actor,
      reason: `Memory '${record.memory_id}' updated to v${nextVersion}.`,
      violation_code: null,
      integrity_valid: true,
      redacted: dlpCheck.redacted,
      memory: toSafeMemoryView(record, true),
      poisoning_assessment: poisoning,
      dlp_event_id: dlpCheck.event_id,
      ...evidence,
      checked_at: nowIso,
    };
    store.aiMemoryAccessLog.unshift(updatedRes);
    return updatedRes;
  },

  revokeMemory(
    store: TrustFabricStore,
    memoryIdOrParams:
      | string
      | { memory_id: string; reason: string; actor: string },
    actorArg?: string,
    reasonArg?: string
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const memoryId =
      typeof memoryIdOrParams === 'string'
        ? memoryIdOrParams
        : memoryIdOrParams.memory_id;
    const actor =
      typeof memoryIdOrParams === 'string'
        ? actorArg ?? 'trustfabric-operator'
        : memoryIdOrParams.actor;
    const reason =
      typeof memoryIdOrParams === 'string'
        ? reasonArg ?? 'Revoked by operator'
        : memoryIdOrParams.reason;
    const nowIso = new Date().toISOString();
    const requestId = `REQ-MEM-REV-${Date.now().toString(36).toUpperCase()}`;
    const record = store.aiMemoryRecords.find((m) => m.memory_id === memoryId);

    if (!record) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'REVOKE',
        memory_id: memoryId,
        requester_agent_id: null,
        requester_actor: actor,
        reason: `Memory '${memoryId}' not found.`,
        violation_code: 'MEMORY_NOT_FOUND',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    record.status = 'REVOKED';
    record.revoked_at = nowIso;
    record.revoked_by = actor;
    record.revocation_reason = reason;
    record.updated_at = nowIso;

    const evidence = recordMemoryAuditAndEvidence(store, {
      request_id: requestId,
      memory_id: record.memory_id,
      agent_id: record.owner_agent_id,
      action: 'REVOKE',
      allowed: true,
      severity: 'WARNING',
      summary: `Memory '${record.memory_id}' revoked by '${actor}': ${reason}`,
      classification: record.classification,
      content_digest: record.content_digest,
      is_synthetic_demo: record.is_synthetic_demo,
      actor,
    });

    const revRes: AiMemoryAccessResult = {
      allowed: true,
      decision: 'ALLOW',
      action: 'REVOKE',
      memory_id: record.memory_id,
      requester_agent_id: record.owner_agent_id,
      requester_actor: actor,
      reason: `Memory '${record.memory_id}' revoked.`,
      violation_code: null,
      integrity_valid: true,
      redacted: false,
      memory: toSafeMemoryView(record, false),
      poisoning_assessment: null,
      dlp_event_id: null,
      ...evidence,
      checked_at: nowIso,
    };
    store.aiMemoryAccessLog.unshift(revRes);
    return revRes;
  },

  rollbackMemory(
    store: TrustFabricStore,
    params: {
      memory_id: string;
      target_version: number;
      actor: string;
      reason: string;
    }
  ): AiMemoryAccessResult {
    this.ensureSeededMemories(store);
    const nowIso = new Date().toISOString();
    const requestId = `REQ-MEM-RBK-${Date.now().toString(36).toUpperCase()}`;
    const record = store.aiMemoryRecords.find(
      (m) => m.memory_id === params.memory_id
    );

    if (!record) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'ROLLBACK',
        memory_id: params.memory_id,
        requester_agent_id: null,
        requester_actor: params.actor,
        reason: `Memory '${params.memory_id}' not found.`,
        violation_code: 'MEMORY_NOT_FOUND',
        integrity_valid: false,
        redacted: false,
        memory: null,
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    const targetEntry = record.versions.find(
      (v) => v.version_number === params.target_version
    );
    if (!targetEntry || !targetEntry.verified) {
      return {
        allowed: false,
        decision: 'DENY',
        action: 'ROLLBACK',
        memory_id: record.memory_id,
        requester_agent_id: record.owner_agent_id,
        requester_actor: params.actor,
        reason: `Verified version v${params.target_version} not found for rollback.`,
        violation_code: 'ROLLBACK_TARGET_UNVERIFIED',
        integrity_valid: false,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    const recomputedTargetDigest = sha256Hex(targetEntry.content);
    if (recomputedTargetDigest !== targetEntry.content_digest) {
      return {
        allowed: false,
        decision: 'QUARANTINE',
        action: 'ROLLBACK',
        memory_id: record.memory_id,
        requester_agent_id: record.owner_agent_id,
        requester_actor: params.actor,
        reason: `Target rollback version v${params.target_version} itself failed SHA-256 digest verification.`,
        violation_code: 'ROLLBACK_TARGET_TAMPERED',
        integrity_valid: false,
        redacted: false,
        memory: toSafeMemoryView(record, false),
        poisoning_assessment: null,
        dlp_event_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: null,
        phantom_incident_id: null,
        checked_at: nowIso,
      };
    }

    const nextVersion = record.versions.length + 1;
    const prevChainDigest =
      record.versions[record.versions.length - 1]?.version_digest ?? null;
    const nextVersionDigest = computeVersionDigest({
      memory_id: record.memory_id,
      version_number: nextVersion,
      content_digest: targetEntry.content_digest,
      previous_version_digest: prevChainDigest,
      actor: params.actor,
      created_at: nowIso,
    });

    const rollbackEntry: AiMemoryVersionEntry = {
      version_number: nextVersion,
      content: targetEntry.content,
      sanitized_preview: targetEntry.sanitized_preview,
      content_digest: targetEntry.content_digest,
      previous_version_digest: prevChainDigest,
      version_digest: nextVersionDigest,
      actor: params.actor,
      source_type: targetEntry.source_type,
      reason: `Rollback to verified v${params.target_version}: ${params.reason}`,
      created_at: nowIso,
      verified: true,
      rollback_from_version: params.target_version,
    };

    record.versions.push(rollbackEntry);
    record.current_version = nextVersion;
    record.content = targetEntry.content;
    record.sanitized_preview = targetEntry.sanitized_preview;
    record.content_digest = targetEntry.content_digest;
    record.version_chain_head_digest = nextVersionDigest;
    record.tamper_detected = false;
    record.poisoning_detected = false;
    record.status = 'ACTIVE';
    record.trust_score = 95;
    record.updated_at = nowIso;

    const evidence = recordMemoryAuditAndEvidence(store, {
      request_id: requestId,
      memory_id: record.memory_id,
      agent_id: record.owner_agent_id,
      action: 'ROLLBACK',
      allowed: true,
      severity: 'WARNING',
      summary: `Memory '${record.memory_id}' safely rolled back to verified v${params.target_version} (new head v${nextVersion}): ${params.reason}`,
      classification: record.classification,
      content_digest: record.content_digest,
      is_synthetic_demo: record.is_synthetic_demo,
      actor: params.actor,
    });

    const rbkRes: AiMemoryAccessResult = {
      allowed: true,
      decision: 'ALLOW',
      action: 'ROLLBACK',
      memory_id: record.memory_id,
      requester_agent_id: record.owner_agent_id,
      requester_actor: params.actor,
      reason: `Rolled back to verified v${params.target_version} as v${nextVersion}.`,
      violation_code: null,
      integrity_valid: true,
      redacted: false,
      memory: toSafeMemoryView(record, true),
      poisoning_assessment: null,
      dlp_event_id: null,
      ...evidence,
      checked_at: nowIso,
    };
    store.aiMemoryAccessLog.unshift(rbkRes);
    return rbkRes;
  },

  listMemories(
    store: TrustFabricStore,
    options: {
      role?: string;
      owner_agent_id?: string | null;
      scope?: MemoryScopeType | null;
      status?: string | null;
      classification?: DataProtectionClassification | null;
      limit?: number;
    } = {}
  ): Array<ReturnType<typeof toSafeMemoryView>> {
    this.ensureSeededMemories(store);
    const isViewerOnly = options.role === 'VIEWER';
    const items = store.aiMemoryRecords
      .filter((m) => {
        if (isViewerOnly) {
          return m.classification === 'PUBLIC' && m.scope === 'SHARED_PUBLIC';
        }
        if (options.owner_agent_id && m.owner_agent_id !== options.owner_agent_id) {
          return false;
        }
        if (options.scope && m.scope !== options.scope) {
          return false;
        }
        if (options.status && m.status !== options.status) {
          return false;
        }
        if (options.classification && m.classification !== options.classification) {
          return false;
        }
        return true;
      })
      .map((m) => toSafeMemoryView(m, false));
    return options.limit ? items.slice(0, options.limit) : items;
  },
};
