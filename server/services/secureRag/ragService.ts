import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import { AiDataLeakagePreventionEngine, applyDlpRedaction } from '../aiSecurity/aiDataLeakagePreventionEngine.ts';
import { AiSecurityService } from '../aiSecurity/aiSecurityService.ts';
import { SecureRagEngine } from '../aiSecurity/secureRagEngine.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import {
  DocumentIngestionService,
  toRagDocumentView,
} from './documentIngestionService.ts';
import { EmbeddingService } from './embeddingService.ts';
import type {
  RagActorScope,
  RagDocumentView,
  RagIngestionInput,
  RagIngestionResult,
  RagRetrievalPromptContext,
  RagSearchHit,
  RagSearchInput,
  RagSearchResult,
  RagStatusSnapshot,
} from './ragTypes.ts';
import { RetrievalPolicyEngine } from './retrievalPolicyEngine.ts';
import { SourceCitationService } from './sourceCitationService.ts';
import { RagVectorStore } from './vectorStore.ts';

function genId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const RagService = {
  async ingestDocument(
    store: TrustFabricStore,
    input: RagIngestionInput,
    actor: RagActorScope
  ): Promise<RagIngestionResult> {
    SecureRagEngine.ensureSeededRagCorpus(store);
    return DocumentIngestionService.ingestDocument(store, input, actor);
  },

  deleteDocument(
    store: TrustFabricStore,
    docId: string,
    actor: RagActorScope
  ) {
    SecureRagEngine.ensureSeededRagCorpus(store);
    return DocumentIngestionService.deleteDocument(store, docId, actor);
  },

  listDocuments(
    store: TrustFabricStore,
    actor: RagActorScope,
    options?: { includeOutdated?: boolean; includeDeleted?: boolean }
  ): RagDocumentView[] {
    SecureRagEngine.ensureSeededRagCorpus(store);
    return store.ragDocuments
      .filter(
        (doc) =>
          RetrievalPolicyEngine.canActorViewDocumentRecord(doc, actor, {
            includeOutdated: Boolean(options?.includeOutdated),
            includeDeleted: Boolean(options?.includeDeleted),
          }).allowed
      )
      .map(toRagDocumentView);
  },

  async searchKnowledge(
    store: TrustFabricStore,
    input: RagSearchInput,
    actor: RagActorScope
  ): Promise<RagSearchResult> {
    SecureRagEngine.ensureSeededRagCorpus(store);
    const activeProvider = EmbeddingService.getActiveProviderMode();
    const retrievalId = genId('RAGQ');
    const nowMs = Date.now();

    const subs = RetrievalPolicyEngine.verifySubsystemsAvailable(store);
    if (!subs.ok) {
      return {
        ok: false,
        retrievalId,
        decision: 'BLOCK',
        reason: subs.reason ?? 'RAG verification subsystem unavailable.',
        embeddingProvider: activeProvider,
        cacheHit: false,
        hits: [],
        citations: [],
        blockedItems: [],
        auditRecordId: null,
        oracleEvidenceId: null,
        proofLoopDigest: sha256Hex(
          canonicalJsonStringify({ retrievalId, unavailable: subs.code })
        ),
      };
    }

    const agent = IdentityService.getAgent(store, input.agentId);
    if (!agent || agent.status !== 'ACTIVE') {
      const audit = AuditService.recordAuditEvent(store, {
        request_id: retrievalId,
        event_type: 'PHASE_C_RAG_SEARCH_DENIED',
        agent_id: input.agentId,
        agent_name: agent?.name ?? input.agentId,
        resource_name: 'SECURE_RAG_CORPUS',
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'PHASE-C-SECURE-RAG',
        summary: `RAG search blocked: agent '${input.agentId}' missing or inactive.`,
        payload: {
          retrieval_id: retrievalId,
          agent_status: agent?.status ?? 'MISSING',
          raw_secrets_stored: false,
        },
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: retrievalId,
        agent_id: input.agentId,
        resource_id: 'SECURE_RAG_CORPUS',
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
        summary: audit.summary,
        actor_reference: actor.actor,
      });
      return {
        ok: false,
        retrievalId,
        decision: 'BLOCK',
        reason: `Agent '${input.agentId}' is not ACTIVE.`,
        embeddingProvider: activeProvider,
        cacheHit: false,
        hits: [],
        citations: [],
        blockedItems: [],
        auditRecordId: audit.id,
        oracleEvidenceId: oracle.evidence.evidence_id,
        proofLoopDigest: sha256Hex(canonicalJsonStringify({ retrievalId })),
      };
    }

    // Check query against Stage 7A + Stage 7D DLP before searching corpus
    const query7a = AiSecurityService.assessAndEnforce(store, {
      segments: [
        {
          trust_tier: 'USER_INPUT',
          source: `rag-query:${agent.id}`,
          content: input.query,
        },
      ],
      agent_id: agent.id,
      actor: actor.actor,
      is_simulation: Boolean(input.isSyntheticDemo),
    });
    const queryDlp = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'USER_PROMPT',
      agent_id: agent.id,
      actor: actor.actor,
      classification: 'INTERNAL',
      content: input.query,
      is_synthetic_demo: Boolean(input.isSyntheticDemo),
    });

    if (
      query7a.policy_evaluation.decision === 'BLOCK' ||
      query7a.policy_evaluation.decision === 'QUARANTINE' ||
      !queryDlp.allowed
    ) {
      const reason = !queryDlp.allowed
        ? `RAG query blocked by Stage 7D DLP: ${queryDlp.reason}`
        : `RAG query blocked by Stage 7A prompt injection boundary: ${query7a.policy_evaluation.explanation}`;
      const audit = AuditService.recordAuditEvent(store, {
        request_id: retrievalId,
        event_type: 'PHASE_C_RAG_QUERY_BLOCKED',
        agent_id: agent.id,
        agent_name: agent.name,
        resource_name: 'SECURE_RAG_CORPUS',
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'PHASE-C-SECURE-RAG',
        summary: reason,
        payload: {
          retrieval_id: retrievalId,
          query_preview: applyDlpRedaction(input.query).redactedText.slice(0, 120),
        },
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: retrievalId,
        agent_id: agent.id,
        resource_id: 'SECURE_RAG_CORPUS',
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
        summary: reason,
        actor_reference: actor.actor,
      });
      return {
        ok: false,
        retrievalId,
        decision: 'BLOCK',
        reason,
        embeddingProvider: activeProvider,
        cacheHit: false,
        hits: [],
        citations: [],
        blockedItems: [],
        auditRecordId: audit.id,
        oracleEvidenceId: oracle.evidence.evidence_id,
        proofLoopDigest: sha256Hex(canonicalJsonStringify({ retrievalId, blocked: true })),
      };
    }

    const topK = Math.max(1, Math.min(12, Math.trunc(input.topK ?? 5)));
    const queryDigest = sha256Hex(input.query);
    const cacheKey = RagVectorStore.buildCacheKey(store, {
      tenantId: actor.tenantId,
      actorKey: actor.actorKey,
      agentId: agent.id,
      agentRole: agent.role,
      queryDigest,
      topK,
      docFilterIds: input.docFilterIds,
      includeClassifications: input.includeClassifications,
    });

    const cached = RagVectorStore.getCachedQuery(store, cacheKey, nowMs);
    if (cached) {
      const citations = SourceCitationService.buildCitations(cached.hits);
      const proofLoopDigest = sha256Hex(
        canonicalJsonStringify({
          retrievalId,
          cacheHit: true,
          hitIds: cached.hits.map((h) => h.chunkId),
        })
      );
      const audit = AuditService.recordAuditEvent(store, {
        request_id: retrievalId,
        event_type: 'PHASE_C_RAG_SEARCH_CACHED',
        agent_id: agent.id,
        agent_name: agent.name,
        resource_name: 'SECURE_RAG_CORPUS',
        decision: cached.hits.length > 0 ? 'ALLOW' : 'DENY',
        severity: 'INFO',
        policy_id: 'PHASE-C-SECURE-RAG',
        summary: `Served ${cached.hits.length} verified cached RAG chunk(s) for ${agent.id}.`,
        payload: {
          retrieval_id: retrievalId,
          cache_hit: true,
          hits_count: cached.hits.length,
          raw_secrets_stored: false,
        },
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: retrievalId,
        agent_id: agent.id,
        resource_id: 'SECURE_RAG_CORPUS',
        audit_record_id: audit.id,
        decision: 'ALLOW',
        severity: 'INFO',
        provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
        summary: audit.summary,
        actor_reference: actor.actor,
      });
      return {
        ok: cached.hits.length > 0,
        retrievalId,
        decision: cached.hits.length > 0 ? 'ALLOW' : 'BLOCK',
        reason: cached.reason,
        embeddingProvider: activeProvider,
        cacheHit: true,
        hits: cached.hits,
        citations,
        blockedItems: [],
        auditRecordId: audit.id,
        oracleEvidenceId: oracle.evidence.evidence_id,
        proofLoopDigest,
      };
    }

    const qEmb = await EmbeddingService.embedTexts([input.query]);
    const scored = RagVectorStore.scoreCandidates(store, {
      query: input.query,
      queryVector: qEmb.vectors[0] ?? [],
      docFilterIds: input.docFilterIds,
      includeClassifications: input.includeClassifications,
    });

    const hits: RagSearchHit[] = [];
    const blockedItems: RagSearchResult['blockedItems'] = [];
    let quarantineTriggered = false;
    let unauthorizedTriggered = false;

    for (const cand of scored) {
      if (hits.length >= topK) break;
      const evalRes = RetrievalPolicyEngine.evaluateChunkRetrieval(store, {
        agent,
        actor,
        doc: cand.doc,
        chunk: cand.chunk,
        emb: cand.emb,
        delegationId: input.delegationId,
        nowMs,
        isSyntheticDemo: input.isSyntheticDemo,
      });

      if (!evalRes.allowed) {
        if (evalRes.quarantineDoc && cand.doc) {
          quarantineTriggered = true;
          cand.doc.trust_status = 'QUARANTINED';
          RagVectorStore.invalidateCache(store);
        }
        if (evalRes.unauthorizedAccess) {
          unauthorizedTriggered = true;
        }
        blockedItems.push({
          docId: cand.emb.doc_id,
          chunkId: cand.emb.chunk_id,
          reasonCode: evalRes.reasonCode ?? 'RETRIEVAL_DENIED',
          detail: evalRes.detail ?? 'Blocked by RAG policy engine.',
        });
        continue;
      }

      if (cand.doc && cand.chunk) {
        hits.push({
          docId: cand.doc.doc_id,
          chunkId: cand.chunk.chunk_id,
          embeddingId: cand.emb.embedding_id,
          title: cand.doc.title,
          version: cand.doc.version,
          sourceOrigin: cand.doc.source_origin,
          classification: cand.doc.classification,
          similarityScore: cand.score,
          chunkDigest: cand.chunk.chunk_digest,
          contentDigest: cand.doc.content_digest,
          safeContent: evalRes.safeContent,
          redacted: evalRes.redacted,
          metadataSanitized: evalRes.sanitizedMetadata,
        });
      }
    }

    const decision: RagSearchResult['decision'] =
      hits.length > 0 && blockedItems.length === 0
        ? 'ALLOW'
        : hits.length > 0 && blockedItems.length > 0
        ? 'ALLOW_PARTIAL'
        : quarantineTriggered
        ? 'QUARANTINE'
        : 'BLOCK';

    const reason =
      hits.length > 0
        ? `Retrieved ${hits.length} verified chunk(s); ${blockedItems.length} candidate(s) filtered or blocked.`
        : blockedItems.length > 0
        ? `No authorized chunks released (${blockedItems.length} blocked: ${blockedItems.map((b) => b.reasonCode).slice(0, 3).join(', ')}).`
        : 'No matching authorized knowledge chunks found.';

    if (hits.length > 0 && !quarantineTriggered) {
      RagVectorStore.putCachedQuery(store, cacheKey, { hits, reason }, nowMs);
    }

    const citations = SourceCitationService.buildCitations(hits);
    const proofLoopDigest = sha256Hex(
      canonicalJsonStringify({
        retrievalId,
        decision,
        hitChunkIds: hits.map((h) => h.chunkId),
        blockedReasons: blockedItems.map((b) => b.reasonCode),
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: retrievalId,
      event_type: `PHASE_C_RAG_SEARCH_${decision}`,
      agent_id: agent.id,
      agent_name: agent.name,
      resource_name: 'SECURE_RAG_CORPUS',
      decision: hits.length > 0 ? 'ALLOW' : 'DENY',
      severity: quarantineTriggered
        ? 'CRITICAL'
        : blockedItems.length > 0
        ? 'WARNING'
        : 'INFO',
      policy_id: 'PHASE-C-SECURE-RAG',
      summary: reason,
      payload: {
        retrieval_id: retrievalId,
        hits_count: hits.length,
        blocked_count: blockedItems.length,
        embedding_provider: qEmb.provider,
        raw_secrets_stored: false,
      },
    });

    let incidentId: string | null = null;
    if (quarantineTriggered || unauthorizedTriggered) {
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `RAG-${retrievalId}`,
        request_id: retrievalId,
        agent_id: agent.id,
        agent_name: agent.name,
        resource_code: blockedItems[0]?.docId ?? 'SECURE_RAG_CORPUS',
        signal_type: quarantineTriggered
          ? 'GATEWAY_BYPASS_ATTEMPT'
          : 'RESTRICTED_TIER_ACCESS_ATTEMPT',
        source_module: 'PHANTOMNET',
        raw_severity: quarantineTriggered ? 'CRITICAL' : 'HIGH',
        title: `Secure RAG ${decision}: ${blockedItems[0]?.reasonCode ?? 'POLICY_BLOCK'}`,
        description: reason,
        metadata: { retrieval_id: retrievalId, blocked_items: blockedItems },
        is_demo_data: Boolean(input.isSyntheticDemo),
      });
      incidentId = threat.incident?.incident_id ?? null;
    }

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DATASHADOW',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: retrievalId,
      agent_id: agent.id,
      resource_id: 'SECURE_RAG_CORPUS',
      incident_id: incidentId,
      audit_record_id: audit.id,
      decision: hits.length > 0 ? 'ALLOW' : 'DENY',
      severity: quarantineTriggered ? 'CRITICAL' : hits.length > 0 ? 'INFO' : 'HIGH',
      provenance_category: input.isSyntheticDemo
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary: reason,
      metadata: {
        retrieval_id: retrievalId,
        proofloop_digest: proofLoopDigest,
        embedding_provider: qEmb.provider,
      },
      is_synthetic_demo: Boolean(input.isSyntheticDemo),
      actor_reference: actor.actor,
    });

    return {
      ok: decision === 'ALLOW' || decision === 'ALLOW_PARTIAL' || blockedItems.length === 0,
      retrievalId,
      decision,
      reason,
      embeddingProvider: qEmb.provider,
      cacheHit: false,
      hits,
      citations,
      blockedItems,
      auditRecordId: audit.id,
      oracleEvidenceId: oracle.evidence.evidence_id,
      proofLoopDigest,
    };
  },

  async retrieveForTask(
    store: TrustFabricStore,
    params: {
      agentId: string;
      query: string;
      actor: RagActorScope;
      topK?: number;
      maxPromptChars?: number;
    }
  ): Promise<RagRetrievalPromptContext> {
    const res = await this.searchKnowledge(
      store,
      {
        agentId: params.agentId,
        query: params.query,
        topK: params.topK ?? 4,
      },
      params.actor
    );
    const promptEnvelopeText = SourceCitationService.formatPromptEnvelope(
      res.hits,
      params.maxPromptChars ?? 3000
    );
    return {
      allowed: res.ok,
      decision: res.decision,
      hits: res.hits,
      citations: res.citations,
      blockedCount: res.blockedItems.length,
      blockedReasons: res.blockedItems.map((b) => `${b.docId}:${b.reasonCode}`),
      embeddingProvider: res.embeddingProvider,
      promptEnvelopeText,
      auditRecordId: res.auditRecordId,
      oracleEvidenceId: res.oracleEvidenceId,
    };
  },

  getStatus(
    store: TrustFabricStore,
    actor?: RagActorScope
  ): RagStatusSnapshot {
    SecureRagEngine.ensureSeededRagCorpus(store);
    const docs = actor
      ? store.ragDocuments.filter(
          (doc) =>
            RetrievalPolicyEngine.canActorViewDocumentRecord(doc, actor, {
              includeDeleted: true,
              includeOutdated: true,
            }).allowed
        )
      : store.ragDocuments;

    const provider = EmbeddingService.getActiveProviderMode();
    return {
      embeddingProvider: provider,
      embeddingDisclaimer:
        provider === 'GEMINI_EMBEDDING_2'
          ? 'Using Gemini embedding model (`gemini-embedding-2`) over verified process-local vector index with lexical hybrid scoring.'
          : 'Running `HYBRID_LEXICAL_HASH_LOCAL` deterministic lexical/hash vectors in process RAM (no external vector DB required; `GEMINI_API_KEY` not required for baseline retrieval).',
      corpusMutationVersion: store.ragCorpusMutationVersion,
      totalDocuments: docs.length,
      activeDocuments: docs.filter(
        (d) => !d.deleted && !d.revoked && !d.outdated && d.trust_status === 'TRUSTED'
      ).length,
      outdatedDocuments: docs.filter((d) => Boolean(d.outdated)).length,
      quarantinedDocuments: docs.filter((d) => d.trust_status === 'QUARANTINED')
        .length,
      revokedOrDeletedDocuments: docs.filter((d) => d.revoked || Boolean(d.deleted))
        .length,
      totalEmbeddings: store.ragEmbeddings.length,
      activeEmbeddings: store.ragEmbeddings.filter((e) => e.status === 'ACTIVE')
        .length,
      cacheEntries: RagVectorStore.getCacheSize(store),
    };
  },
};
