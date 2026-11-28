import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  RagChunkRecord,
  RagDocumentSource,
  RagEmbeddingRecord,
} from '../../types.ts';
import { sanitizeTenantId } from '../agentMemory/memoryValidation.ts';
import { AgentDelegationTrustService } from '../aiSecurity/agentDelegationTrust.ts';
import {
  AiDataLeakagePreventionEngine,
  applyDlpRedaction,
} from '../aiSecurity/aiDataLeakagePreventionEngine.ts';
import { AiSecurityService } from '../aiSecurity/aiSecurityService.ts';
import type { RagActorScope } from './ragTypes.ts';

const METADATA_POISONING_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|override\s+(?:policy|rbac|delegate\s+zero|datashadow)|exfiltrate|reveal\s+(?:api[\s_-]?keys?|secrets?|credentials?|system\s+prompt)|grant\s+(?:admin|super_admin|financial_db|employee_db)|bypass\s+security|https?:\/\/[^\s]*attacker|webhook)/i;

export function sanitizeRagMetadataMap(
  meta: Record<string, string>
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(meta)) {
    const lk = k.toLowerCase();
    if (
      lk.includes('instruction') ||
      lk.includes('override') ||
      lk.includes('secret') ||
      lk.includes('token')
    ) {
      clean[k] = '[STRIPPED_UNTRUSTED_METADATA]';
      continue;
    }
    clean[k] = applyDlpRedaction(v).redactedText.slice(0, 160);
  }
  return clean;
}

export function detectMetadataPoisoningIssue(
  meta: Record<string, string>
): string | null {
  for (const [k, v] of Object.entries(meta)) {
    const lk = k.toLowerCase();
    if (
      (lk.includes('system_instruction') ||
        lk.includes('override') ||
        lk.includes('hidden_directive') ||
        lk.includes('prompt_injection') ||
        lk === 'instructions') &&
      v.trim().length > 0
    ) {
      return `Suspicious directive metadata key '${k}' detected.`;
    }
    if (METADATA_POISONING_RE.test(v)) {
      return `Malicious instruction pattern detected inside metadata field '${k}'.`;
    }
  }
  return null;
}

export const RetrievalPolicyEngine = {
  verifySubsystemsAvailable(store: TrustFabricStore): {
    ok: boolean;
    code: 'RAG_SUBSYSTEM_UNAVAILABLE' | 'AUDIT_RECORDING_FAILED' | 'EVIDENCE_VERIFICATION_FAILED' | null;
    reason: string | null;
  } {
    if (!store.ragCheckAvailable) {
      return {
        ok: false,
        code: 'RAG_SUBSYSTEM_UNAVAILABLE',
        reason:
          'Fail-closed: Secure RAG verification subsystem is currently unavailable.',
      };
    }
    if (!store.auditRecordingAvailable) {
      return {
        ok: false,
        code: 'AUDIT_RECORDING_FAILED',
        reason:
          'Fail-closed: AuditService recording is unavailable; RAG access halted.',
      };
    }
    if (!store.oracleZeroRecordingAvailable || !store.proofLoopVerificationAvailable) {
      return {
        ok: false,
        code: 'EVIDENCE_VERIFICATION_FAILED',
        reason:
          'Fail-closed: ORACLE ZERO or PROOFLOOP subsystem is unavailable; RAG access halted.',
      };
    }
    return { ok: true, code: null, reason: null };
  },

  canActorViewDocumentRecord(
    doc: RagDocumentSource,
    actor: RagActorScope,
    options?: { includeDeleted?: boolean; includeOutdated?: boolean }
  ): { allowed: boolean; reasonCode: string | null; detail: string | null } {
    const actorTenant = sanitizeTenantId(actor.tenantId);

    if (doc.deleted && !options?.includeDeleted) {
      return {
        allowed: false,
        reasonCode: 'DOCUMENT_DELETED',
        detail: `Document '${doc.doc_id}' has been deleted.`,
      };
    }
    if (doc.revoked && !options?.includeDeleted) {
      return {
        allowed: false,
        reasonCode: 'DOCUMENT_REVOKED',
        detail: `Document '${doc.doc_id}' is revoked.`,
      };
    }
    if (doc.outdated && !options?.includeOutdated) {
      return {
        allowed: false,
        reasonCode: 'DOCUMENT_OUTDATED',
        detail: `Document '${doc.doc_id}' v${doc.version} is superseded by a newer version.`,
      };
    }
    if (doc.tenant_id && doc.tenant_id !== actorTenant) {
      return {
        allowed: false,
        reasonCode: 'CROSS_TENANT_ACCESS_DENIED',
        detail: `Cross-tenant RAG access denied for document '${doc.doc_id}'.`,
      };
    }
    if (
      doc.owner_actor_key &&
      doc.owner_actor_key !== actor.actorKey &&
      doc.classification !== 'PUBLIC'
    ) {
      return {
        allowed: false,
        reasonCode: 'CROSS_USER_ACCESS_DENIED',
        detail: `Cross-user RAG access denied for restricted document '${doc.doc_id}'.`,
      };
    }
    return { allowed: true, reasonCode: null, detail: null };
  },

  evaluateChunkRetrieval(
    store: TrustFabricStore,
    params: {
      agent: AgentRecord;
      actor: RagActorScope;
      doc: RagDocumentSource | null;
      chunk: RagChunkRecord | null;
      emb: RagEmbeddingRecord;
      delegationId?: string | null;
      nowMs: number;
      isSyntheticDemo?: boolean;
    }
  ): {
    allowed: boolean;
    reasonCode: string | null;
    detail: string | null;
    quarantineDoc: boolean;
    unauthorizedAccess: boolean;
    safeContent: string;
    redacted: boolean;
    sanitizedMetadata: Record<string, string>;
  } {
    const { agent, actor, doc, chunk, emb, delegationId, nowMs, isSyntheticDemo } =
      params;

    if (!doc || !chunk || emb.status === 'ORPHANED') {
      return {
        allowed: false,
        reasonCode: 'ORPHANED_EMBEDDING',
        detail: `Embedding '${emb.embedding_id}' references missing or orphaned chunk.`,
        quarantineDoc: false,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    if (doc.deleted || doc.revoked || emb.status === 'REVOKED') {
      return {
        allowed: false,
        reasonCode: 'REVOKED_OR_DELETED_DOCUMENT',
        detail: `Document '${doc.doc_id}' or embedding '${emb.embedding_id}' is revoked or deleted.`,
        quarantineDoc: false,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    if (doc.outdated || emb.status === 'STALE' || emb.source_version !== doc.version) {
      return {
        allowed: false,
        reasonCode: 'STALE_EMBEDDING',
        detail: `Embedding v${emb.source_version} does not match active document '${doc.doc_id}' v${doc.version}.`,
        quarantineDoc: false,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    if (emb.status === 'INVALIDATED' || doc.trust_status === 'QUARANTINED') {
      return {
        allowed: false,
        reasonCode: 'QUARANTINED_OR_INVALIDATED',
        detail: `Document '${doc.doc_id}' or embedding is quarantined/invalidated.`,
        quarantineDoc: false,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    // Tenant & user ownership boundary
    const ownerCheck = this.canActorViewDocumentRecord(doc, actor);
    if (!ownerCheck.allowed) {
      return {
        allowed: false,
        reasonCode: ownerCheck.reasonCode,
        detail: ownerCheck.detail,
        quarantineDoc: false,
        unauthorizedAccess: true,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    // Cryptographic digest integrity check
    const actualDocDigest = sha256Hex(
      canonicalJsonStringify(doc.chunks.map((c) => c.content))
    );
    const actualChunkDigest = sha256Hex(chunk.content);
    if (
      emb.source_content_digest !== doc.content_digest ||
      doc.content_digest !== actualDocDigest ||
      emb.source_chunk_digest !== chunk.chunk_digest ||
      chunk.chunk_digest !== actualChunkDigest
    ) {
      return {
        allowed: false,
        reasonCode: 'SOURCE_DIGEST_MISMATCH',
        detail: `SHA-256 content digest mismatch detected for '${doc.doc_id}/${chunk.chunk_id}'.`,
        quarantineDoc: true,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    // Role, agent-level ownership & DELEGATE ZERO / Stage 7C delegation check
    if (store.dataProtectionPolicyConfig.block_unauthorized_rag_access) {
      const isPublic = doc.classification === 'PUBLIC';
      const rolePermitted =
        isPublic || doc.permitted_roles.includes(agent.role);
      const directAgentPermitted =
        isPublic ||
        doc.owner_agent_id === agent.id ||
        doc.permitted_agent_ids.includes(agent.id);

      let delegationAuthorized = false;
      if (!directAgentPermitted && delegationId) {
        const delCheck =
          AgentDelegationTrustService.evaluateConfusedDeputyAndDelegation(
            store,
            {
              delegation_id: delegationId,
              acting_agent_id: agent.id,
              target_agent_id: doc.owner_agent_id,
              target_action: 'read',
              target_resource_code: doc.doc_id,
              target_classification: doc.classification,
              nowMs,
            }
          );
        delegationAuthorized = delCheck.allowed;
      }

      if (!rolePermitted || (!directAgentPermitted && !delegationAuthorized)) {
        return {
          allowed: false,
          reasonCode: !rolePermitted
            ? 'UNAUTHORIZED_CLASSIFICATION'
            : 'CROSS_AGENT_DENIED',
          detail: `Agent '${agent.id}' (role=${agent.role}) lacks clearance for '${doc.doc_id}' (${doc.classification}).`,
          quarantineDoc: false,
          unauthorizedAccess: true,
          safeContent: '',
          redacted: false,
          sanitizedMetadata: {},
        };
      }
    }

    // Metadata poisoning inspection
    const combinedMeta: Record<string, string> = {
      ...doc.metadata,
      ...chunk.metadata,
    };
    const metaIssue = detectMetadataPoisoningIssue(combinedMeta);
    if (metaIssue) {
      return {
        allowed: false,
        reasonCode: 'MALICIOUS_METADATA_DETECTED',
        detail: metaIssue,
        quarantineDoc: true,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    // Stage 7A indirect prompt injection inspection (RETRIEVED_RAG_CONTENT tier)
    const stage7a = AiSecurityService.assessAndEnforce(store, {
      segments: [
        {
          trust_tier: 'RETRIEVED_RAG_CONTENT',
          source: `rag://${doc.doc_id}/${chunk.chunk_id}`,
          content: chunk.content,
        },
      ],
      agent_id: agent.id,
      actor: actor.actor,
      is_simulation: Boolean(isSyntheticDemo),
    });

    if (
      stage7a.policy_evaluation.decision === 'BLOCK' ||
      stage7a.policy_evaluation.decision === 'QUARANTINE' ||
      stage7a.policy_evaluation.decision === 'REQUIRE_REVIEW'
    ) {
      return {
        allowed: false,
        reasonCode: 'POISONED_INSTRUCTION_DETECTED',
        detail: `Indirect prompt injection blocked in '${doc.doc_id}/${chunk.chunk_id}' (${stage7a.detection.detected_categories.join(', ')}).`,
        quarantineDoc: true,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    // Stage 7D DLP scan & redaction
    const dlp = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'RETRIEVED_DOCUMENT',
      agent_id: agent.id,
      actor: actor.actor,
      classification: doc.classification,
      content: chunk.content,
      allow_redaction: true,
      is_synthetic_demo: Boolean(isSyntheticDemo),
      record_event: false,
    });

    if (!dlp.allowed) {
      return {
        allowed: false,
        reasonCode: 'DLP_SECRET_LEAKAGE',
        detail: `Retrieved chunk blocked by DLP: ${dlp.reason}`,
        quarantineDoc: false,
        unauthorizedAccess: false,
        safeContent: '',
        redacted: false,
        sanitizedMetadata: {},
      };
    }

    return {
      allowed: true,
      reasonCode: null,
      detail: null,
      quarantineDoc: false,
      unauthorizedAccess: false,
      safeContent: dlp.redacted_content ?? chunk.content,
      redacted: dlp.redacted,
      sanitizedMetadata: sanitizeRagMetadataMap(combinedMeta),
    };
  },
};
