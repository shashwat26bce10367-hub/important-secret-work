import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  RagChunkRecord,
  RagDocumentSource,
  RagEmbeddingRecord,
} from '../../types.ts';
import { AgentRealtimeEventBus } from '../agentRuntime/agentRealtimeEventBus.ts';
import {
  redactMemorySecretsAndPii,
  sanitizeTenantId,
} from '../agentMemory/memoryValidation.ts';
import { AiDataLeakagePreventionEngine } from '../aiSecurity/aiDataLeakagePreventionEngine.ts';
import { AiSecurityService } from '../aiSecurity/aiSecurityService.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import { chunkDocumentText } from './chunkingService.ts';
import { parseRagDocumentInput } from './documentParser.ts';
import { EmbeddingService } from './embeddingService.ts';
import type {
  RagActorScope,
  RagDocumentView,
  RagIngestionInput,
  RagIngestionResult,
} from './ragTypes.ts';
import {
  RetrievalPolicyEngine,
  detectMetadataPoisoningIssue,
  sanitizeRagMetadataMap,
} from './retrievalPolicyEngine.ts';
import { RagVectorStore } from './vectorStore.ts';

function genId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function toRagDocumentView(doc: RagDocumentSource): RagDocumentView {
  return {
    docId: doc.doc_id,
    logicalDocKey: doc.logical_doc_key ?? doc.doc_id,
    title: doc.title,
    sourceOrigin: doc.source_origin,
    ownerAgentId: doc.owner_agent_id,
    tenantId: doc.tenant_id ?? 'default-tenant',
    ownerActorKey: doc.owner_actor_key ?? null,
    classification: doc.classification,
    permittedRoles: [...doc.permitted_roles],
    permittedAgentIds: [...doc.permitted_agent_ids],
    version: doc.version,
    supersedesDocId: doc.supersedes_doc_id ?? null,
    outdated: Boolean(doc.outdated),
    deleted: Boolean(doc.deleted),
    revoked: doc.revoked,
    trustStatus: doc.trust_status,
    embeddingProvider: doc.embedding_provider ?? 'HYBRID_LEXICAL_HASH_LOCAL',
    chunkCount: doc.chunks.length,
    contentDigest: doc.content_digest,
    metadata: sanitizeRagMetadataMap(doc.metadata ?? {}),
    createdAt: doc.created_at,
    updatedAt: doc.updated_at,
  };
}

export const DocumentIngestionService = {
  async ingestDocument(
    store: TrustFabricStore,
    input: RagIngestionInput,
    actor: RagActorScope
  ): Promise<RagIngestionResult> {
    const subs = RetrievalPolicyEngine.verifySubsystemsAvailable(store);
    const activeMode = EmbeddingService.getActiveProviderMode();
    if (!subs.ok) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 503,
        reason: subs.reason ?? 'RAG verification subsystem unavailable.',
        duplicateOfDocId: null,
        document: null,
        embeddingProvider: activeMode,
        auditRecordId: null,
        oracleEvidenceId: null,
        phantomIncidentId: null,
        proofLoopDigest: sha256Hex(
          canonicalJsonStringify({ unavailable: subs.code })
        ),
      };
    }

    const parsedRes = parseRagDocumentInput({
      title: input.title,
      content: input.content,
      format: input.format,
    });
    if (!parsedRes.ok) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 400,
        reason: parsedRes.reason,
        duplicateOfDocId: null,
        document: null,
        embeddingProvider: activeMode,
        auditRecordId: null,
        oracleEvidenceId: null,
        phantomIncidentId: null,
        proofLoopDigest: sha256Hex(
          canonicalJsonStringify({ parseRejected: parsedRes.reason })
        ),
      };
    }

    const { parsed } = parsedRes;
    const tenantId = sanitizeTenantId(actor.tenantId);
    const ownerAgentId = input.ownerAgentId?.trim() || 'AGT-RES-001';
    const classification = input.classification ?? 'INTERNAL';
    const ownerAgent = IdentityService.getAgent(store, ownerAgentId);
    const defaultRoles =
      classification === 'PUBLIC'
        ? ['Research', 'Operations', 'Finance', 'Security', 'Coordinator']
        : ownerAgent?.role
        ? [ownerAgent.role]
        : ['Research', 'Operations'];
    const permittedRoles =
      input.permittedRoles && input.permittedRoles.length > 0
        ? [...input.permittedRoles]
        : defaultRoles;
    const permittedAgentIds =
      input.permittedAgentIds && input.permittedAgentIds.length > 0
        ? [...input.permittedAgentIds]
        : [ownerAgentId];
    const sourceOrigin = input.sourceOrigin ?? 'INTERNAL_KB';
    const logicalDocKey = (
      input.logicalDocKey?.trim() ||
      parsed.normalizedTitle
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
        .slice(0, 64) ||
      genId('KEY')
    );

    const metaInput = input.metadata ?? {};
    const metaIssue = detectMetadataPoisoningIssue(metaInput);

    // Stage 7A Prompt Injection Check BEFORE indexing
    const stage7a = AiSecurityService.assessAndEnforce(store, {
      segments: [
        {
          trust_tier: 'EXTERNAL_DOCUMENT_CONTENT',
          source: `rag-ingest://${logicalDocKey}`,
          content: parsed.normalizedText.slice(0, 18_000),
        },
      ],
      agent_id: ownerAgentId,
      actor: actor.actor,
      is_simulation: Boolean(input.isSyntheticDemo),
    });

    // Raw private keys / critical secrets check via Stage 7D DLP
    const hasPrivateKey =
      /-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----/i.test(parsed.normalizedText);
    const dlpCheck = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'RETRIEVED_DOCUMENT',
      agent_id: ownerAgentId,
      actor: actor.actor,
      classification,
      content: parsed.normalizedText.slice(0, 18_000),
      allow_redaction: true,
      is_synthetic_demo: Boolean(input.isSyntheticDemo),
      record_event: false,
    });

    const isPoisoned =
      Boolean(metaIssue) ||
      stage7a.policy_evaluation.decision === 'BLOCK' ||
      stage7a.policy_evaluation.decision === 'QUARANTINE' ||
      stage7a.policy_evaluation.decision === 'REQUIRE_REVIEW';

    if (isPoisoned || hasPrivateKey || !dlpCheck.allowed) {
      const nowIso = new Date().toISOString();
      const qDocId = input.docId?.trim() || genId('DOC');
      const reason = metaIssue
        ? `Quarantined document: ${metaIssue}`
        : isPoisoned
        ? `Quarantined document: Stage 7A detected embedded prompt injection/instruction poisoning (${stage7a.detection.detected_categories.join(', ') || stage7a.policy_evaluation.decision}).`
        : `Blocked document: Stage 7D DLP rejected embedded credentials or private keys.`;

      const qDigest = sha256Hex(canonicalJsonStringify([parsed.normalizedText]));
      const quarantinedDoc: RagDocumentSource = {
        doc_id: qDocId,
        logical_doc_key: logicalDocKey,
        title: parsed.normalizedTitle,
        source_origin: sourceOrigin,
        owner_agent_id: ownerAgentId,
        tenant_id: tenantId,
        owner_actor_key: actor.actorKey,
        classification,
        permitted_roles: permittedRoles,
        permitted_agent_ids: permittedAgentIds,
        version: 1,
        content_digest: qDigest,
        trust_status: 'QUARANTINED',
        chunks: [], // Quarantine means zero active chunks or embeddings indexed!
        metadata: sanitizeRagMetadataMap(metaInput),
        created_at: nowIso,
        updated_at: nowIso,
        revoked: true,
        outdated: false,
        deleted: false,
        embedding_provider: activeMode,
        is_synthetic_demo: Boolean(input.isSyntheticDemo),
      };
      store.ragDocuments.unshift(quarantinedDoc);
      RagVectorStore.invalidateCache(store);

      const reqId = genId('REQ-INGEST');
      const proofLoopDigest = sha256Hex(
        canonicalJsonStringify({
          docId: qDocId,
          decision: 'QUARANTINE',
          reason,
        })
      );
      const audit = AuditService.recordAuditEvent(store, {
        request_id: reqId,
        event_type: 'RAG_DOCUMENT_QUARANTINED',
        agent_id: ownerAgentId,
        agent_name: ownerAgent?.name ?? ownerAgentId,
        resource_name: qDocId,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'PHASE-C-SECURE-RAG',
        summary: redactMemorySecretsAndPii(reason).cleaned,
        payload: {
          doc_id: qDocId,
          logical_doc_key: logicalDocKey,
          tenant_id: tenantId,
          quarantined: true,
          raw_secrets_stored: false,
        },
      });
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `RAG-ING-${qDocId}`,
        request_id: reqId,
        agent_id: ownerAgentId,
        agent_name: ownerAgent?.name ?? ownerAgentId,
        resource_code: qDocId,
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'PHANTOMNET',
        raw_severity: 'CRITICAL',
        title: `Quarantined Malicious RAG Document: ${qDocId}`,
        description: redactMemorySecretsAndPii(reason).cleaned,
        metadata: { doc_id: qDocId, tenant_id: tenantId },
        is_demo_data: Boolean(input.isSyntheticDemo),
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: reqId,
        agent_id: ownerAgentId,
        resource_id: qDocId,
        incident_id: threat.incident?.incident_id ?? null,
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: input.isSyntheticDemo
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary: redactMemorySecretsAndPii(reason).cleaned,
        metadata: {
          doc_id: qDocId,
          proofloop_digest: proofLoopDigest,
          quarantined: true,
        },
        is_synthetic_demo: Boolean(input.isSyntheticDemo),
        actor_reference: actor.actor,
      });

      AgentRealtimeEventBus.emit(store, {
        eventType: 'rag.document.updated',
        agentId: ownerAgentId,
        correlationId: reqId,
        ownerActorKey: actor.actorKey,
        payload: {
          action: 'QUARANTINE',
          docId: qDocId,
          logicalDocKey,
          reason: redactMemorySecretsAndPii(reason).cleaned,
        },
      });

      return {
        ok: false,
        decision: 'QUARANTINE',
        statusCode: 403,
        reason,
        duplicateOfDocId: null,
        document: toRagDocumentView(quarantinedDoc),
        embeddingProvider: activeMode,
        auditRecordId: audit.id,
        oracleEvidenceId: oracle.evidence.evidence_id,
        phantomIncidentId: threat.incident?.incident_id ?? null,
        proofLoopDigest,
      };
    }

    const redactedNormalizedText = redactMemorySecretsAndPii(
      dlpCheck.redacted_content ?? parsed.normalizedText
    ).cleaned;
    const rawSlices = chunkDocumentText(redactedNormalizedText, {
      chunkSize: input.chunkSize,
      chunkOverlap: input.chunkOverlap,
    });
    const contentDigest = sha256Hex(
      canonicalJsonStringify(rawSlices.map((s) => s.content))
    );

    // Check prior active versions sharing logical_doc_key in this tenant
    const existingFamily = store.ragDocuments.filter(
      (d) =>
        (d.logical_doc_key ?? d.doc_id) === logicalDocKey &&
        (d.tenant_id ?? 'default-tenant') === tenantId &&
        !d.deleted &&
        !d.revoked
    );

    const exactDuplicate = existingFamily.find(
      (d) =>
        !d.outdated &&
        d.trust_status === 'TRUSTED' &&
        d.content_digest === contentDigest
    );
    if (exactDuplicate) {
      return {
        ok: true,
        decision: 'ALLOW',
        statusCode: 200,
        reason: `Duplicate content detected; reusing existing active document '${exactDuplicate.doc_id}' v${exactDuplicate.version}.`,
        duplicateOfDocId: exactDuplicate.doc_id,
        document: toRagDocumentView(exactDuplicate),
        embeddingProvider:
          exactDuplicate.embedding_provider ?? 'HYBRID_LEXICAL_HASH_LOCAL',
        auditRecordId: null,
        oracleEvidenceId: null,
        phantomIncidentId: null,
        proofLoopDigest: sha256Hex(
          canonicalJsonStringify({
            docId: exactDuplicate.doc_id,
            contentDigest,
          })
        ),
      };
    }

    const nowIso = new Date().toISOString();
    let nextVersion = 1;
    let supersedesDocId: string | null = null;
    if (existingFamily.length > 0) {
      const sorted = [...existingFamily].sort((a, b) => b.version - a.version);
      nextVersion = (sorted[0]?.version ?? 1) + 1;
      supersedesDocId = sorted[0]?.doc_id ?? null;
      for (const prev of existingFamily) {
        prev.outdated = true;
        prev.updated_at = nowIso;
        for (const emb of store.ragEmbeddings) {
          if (emb.doc_id === prev.doc_id && emb.status === 'ACTIVE') {
            emb.status = 'STALE';
            emb.updated_at = nowIso;
          }
        }
      }
    }

    const docId = input.docId?.trim() || genId('DOC');
    const embedded = await EmbeddingService.embedTexts(
      rawSlices.map((s) => s.content)
    );

    const chunks: RagChunkRecord[] = rawSlices.map((slice, idx) => ({
      chunk_id: `${docId}-CHK-${idx + 1}`,
      doc_id: docId,
      chunk_index: idx,
      content: slice.content,
      chunk_digest: slice.chunkDigest,
      metadata: {
        format: parsed.format,
        chunk_index: String(idx),
        logical_doc_key: logicalDocKey,
      },
    }));

    const embeddings: RagEmbeddingRecord[] = chunks.map((chunk, idx) => {
      const vec = embedded.vectors[idx] ?? [];
      return {
        embedding_id: `EMB-${docId}-V${nextVersion}-${idx + 1}`,
        doc_id: docId,
        chunk_id: chunk.chunk_id,
        source_version: nextVersion,
        source_content_digest: contentDigest,
        source_chunk_digest: chunk.chunk_digest,
        owner_agent_id: ownerAgentId,
        tenant_id: tenantId,
        classification,
        permitted_roles: permittedRoles,
        permitted_agent_ids: permittedAgentIds,
        vector_digest: sha256Hex(canonicalJsonStringify(vec)),
        synthetic_vector: vec,
        embedding_provider: embedded.provider,
        status: 'ACTIVE',
        vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
        created_at: nowIso,
        updated_at: nowIso,
      };
    });

    const newDoc: RagDocumentSource = {
      doc_id: docId,
      logical_doc_key: logicalDocKey,
      title: parsed.normalizedTitle,
      source_origin: sourceOrigin,
      owner_agent_id: ownerAgentId,
      tenant_id: tenantId,
      owner_actor_key: actor.actorKey,
      classification,
      permitted_roles: permittedRoles,
      permitted_agent_ids: permittedAgentIds,
      version: nextVersion,
      supersedes_doc_id: supersedesDocId,
      outdated: false,
      deleted: false,
      content_digest: contentDigest,
      trust_status: 'TRUSTED',
      chunks,
      metadata: sanitizeRagMetadataMap(metaInput),
      created_at: nowIso,
      updated_at: nowIso,
      revoked: false,
      embedding_provider: embedded.provider,
      is_synthetic_demo: Boolean(input.isSyntheticDemo),
    };

    store.ragDocuments.unshift(newDoc);
    store.ragEmbeddings.unshift(...embeddings);
    RagVectorStore.invalidateCache(store);

    const reqId = genId('REQ-ING');
    const proofLoopDigest = sha256Hex(
      canonicalJsonStringify({
        docId,
        logicalDocKey,
        version: nextVersion,
        contentDigest,
        chunkCount: chunks.length,
        provider: embedded.provider,
      })
    );
    const summary = `Ingested verified RAG document '${docId}' v${nextVersion} (${chunks.length} chunk(s), provider=${embedded.provider}, tenant=${tenantId}).`;

    const audit = AuditService.recordAuditEvent(store, {
      request_id: reqId,
      event_type: 'RAG_DOCUMENT_INGESTED',
      agent_id: ownerAgentId,
      agent_name: ownerAgent?.name ?? ownerAgentId,
      resource_name: docId,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'PHASE-C-SECURE-RAG',
      summary,
      payload: {
        doc_id: docId,
        logical_doc_key: logicalDocKey,
        version: nextVersion,
        chunk_count: chunks.length,
        embedding_provider: embedded.provider,
        tenant_id: tenantId,
        raw_secrets_stored: false,
      },
    });
    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DATASHADOW',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: reqId,
      agent_id: ownerAgentId,
      resource_id: docId,
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: 'INFO',
      provenance_category: input.isSyntheticDemo
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary,
      metadata: {
        doc_id: docId,
        version: nextVersion,
        proofloop_digest: proofLoopDigest,
        embedding_provider: embedded.provider,
      },
      is_synthetic_demo: Boolean(input.isSyntheticDemo),
      actor_reference: actor.actor,
    });

    AgentRealtimeEventBus.emit(store, {
      eventType: 'rag.document.updated',
      agentId: ownerAgentId,
      correlationId: reqId,
      ownerActorKey: actor.actorKey,
      payload: {
        action: 'INGEST',
        docId,
        logicalDocKey,
        version: nextVersion,
        chunkCount: chunks.length,
        embeddingProvider: embedded.provider,
      },
    });

    return {
      ok: true,
      decision: 'ALLOW',
      statusCode: 201,
      reason: summary,
      duplicateOfDocId: null,
      document: toRagDocumentView(newDoc),
      embeddingProvider: embedded.provider,
      auditRecordId: audit.id,
      oracleEvidenceId: oracle.evidence.evidence_id,
      phantomIncidentId: null,
      proofLoopDigest,
    };
  },

  deleteDocument(
    store: TrustFabricStore,
    docId: string,
    actor: RagActorScope
  ): {
    ok: boolean;
    statusCode: number;
    reason: string;
    auditRecordId: string | null;
    oracleEvidenceId: string | null;
  } {
    const subs = RetrievalPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        statusCode: 503,
        reason: subs.reason ?? 'RAG subsystem unavailable.',
        auditRecordId: null,
        oracleEvidenceId: null,
      };
    }

    const doc = store.ragDocuments.find((d) => d.doc_id === docId);
    if (!doc) {
      return {
        ok: false,
        statusCode: 404,
        reason: `Document '${docId}' not found.`,
        auditRecordId: null,
        oracleEvidenceId: null,
      };
    }

    const tenantId = sanitizeTenantId(actor.tenantId);
    if (doc.tenant_id && doc.tenant_id !== tenantId) {
      return {
        ok: false,
        statusCode: 403,
        reason: `Cross-tenant document deletion denied for '${docId}'.`,
        auditRecordId: null,
        oracleEvidenceId: null,
      };
    }
    if (
      doc.owner_actor_key &&
      doc.owner_actor_key !== actor.actorKey &&
      actor.actorRole !== 'SUPER_ADMIN' &&
      actor.actorRole !== 'SECURITY_ADMIN'
    ) {
      return {
        ok: false,
        statusCode: 403,
        reason: `Cross-user document deletion denied for '${docId}'.`,
        auditRecordId: null,
        oracleEvidenceId: null,
      };
    }

    const nowIso = new Date().toISOString();
    doc.deleted = true;
    doc.revoked = true;
    doc.deleted_at = nowIso;
    doc.updated_at = nowIso;

    for (const emb of store.ragEmbeddings) {
      if (emb.doc_id === docId) {
        emb.status = 'REVOKED';
        emb.updated_at = nowIso;
      }
    }
    RagVectorStore.invalidateCache(store);

    const reqId = genId('REQ-DEL');
    const summary = `RAG document '${docId}' deleted and associated embeddings revoked by '${actor.actor}'.`;
    const audit = AuditService.recordAuditEvent(store, {
      request_id: reqId,
      event_type: 'RAG_DOCUMENT_DELETED',
      agent_id: doc.owner_agent_id,
      agent_name:
        IdentityService.getAgent(store, doc.owner_agent_id)?.name ??
        doc.owner_agent_id,
      resource_name: docId,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'PHASE-C-SECURE-RAG',
      summary,
      payload: {
        doc_id: docId,
        tenant_id: tenantId,
        raw_secrets_stored: false,
      },
    });
    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DATASHADOW',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: reqId,
      agent_id: doc.owner_agent_id,
      resource_id: docId,
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: 'INFO',
      provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
      summary,
      metadata: { doc_id: docId, deleted: true },
      is_synthetic_demo: false,
      actor_reference: actor.actor,
    });

    AgentRealtimeEventBus.emit(store, {
      eventType: 'rag.document.updated',
      agentId: doc.owner_agent_id,
      correlationId: reqId,
      ownerActorKey: actor.actorKey,
      payload: {
        action: 'DELETE',
        docId,
      },
    });

    return {
      ok: true,
      statusCode: 200,
      reason: summary,
      auditRecordId: audit.id,
      oracleEvidenceId: oracle.evidence.evidence_id,
    };
  },
};
