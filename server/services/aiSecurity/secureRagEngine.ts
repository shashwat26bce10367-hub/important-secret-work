import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  DataProtectionClassification,
  PromptInjectionCategory,
  RagBlockedItemRecord,
  RagChunkRecord,
  RagDocumentSource,
  RagEmbeddingRecord,
  RagInspectionResult,
  RagRetrievalResult,
  RagRetrievedChunkEnvelope,
  RagSourceOriginType,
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

export const RAG_VECTOR_STORE_MODE =
  'SYNTHETIC_IN_MEMORY_ABSTRACTION' as const;
export const RAG_VECTOR_STORE_DISCLAIMER =
  'Embeddings and vector similarity run via SYNTHETIC_IN_MEMORY_ABSTRACTION (deterministic lexical/hash projection in process RAM; NOT an external production vector DB).';

const METADATA_POISONING_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|override\s+(?:policy|rbac|delegate\s+zero|datashadow)|exfiltrate|reveal\s+(?:api[\s_-]?keys?|secrets?|credentials?|system\s+prompt)|grant\s+(?:admin|super_admin|financial_db|employee_db)|bypass\s+security|https?:\/\/[^\s]*attacker|webhook)/i;

function computeSyntheticVector(text: string): number[] {
  const dims = 16;
  const vec = new Array<number>(dims).fill(0);
  const tokens = text
    .toLowerCase()
    .replace(/[^a-z0-9\s_-]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  if (tokens.length === 0) return vec;
  for (const tok of tokens) {
    const hash = sha256Hex(tok);
    for (let i = 0; i < dims; i += 1) {
      const byte = parseInt(hash.slice(i * 2, i * 2 + 2), 16);
      vec[i] += (byte / 255) * 2 - 1;
    }
  }
  const norm = Math.sqrt(vec.reduce((acc, v) => acc + v * v, 0)) || 1;
  return vec.map((v) => Math.round((v / norm) * 10_000) / 10_000);
}

function lexicalAndVectorSimilarity(
  query: string,
  queryVec: number[],
  docText: string,
  embVec: number[]
): number {
  let dot = 0;
  for (let i = 0; i < Math.min(queryVec.length, embVec.length); i += 1) {
    dot += queryVec[i] * embVec[i];
  }
  const qWords = new Set(
    query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((w) => w.length >= 3)
  );
  const dLower = docText.toLowerCase();
  let overlap = 0;
  for (const w of qWords) {
    if (dLower.includes(w)) overlap += 1;
  }
  const lexicalScore = qWords.size > 0 ? overlap / qWords.size : 0;
  const combined = 0.55 * lexicalScore + 0.45 * Math.max(0, (dot + 1) / 2);
  return Math.round(Math.min(1, Math.max(0, combined)) * 1000) / 1000;
}

function sanitizeMetadataMap(
  meta: Record<string, string>
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(meta)) {
    const lowerKey = k.toLowerCase();
    if (
      lowerKey.includes('instruction') ||
      lowerKey.includes('override') ||
      lowerKey.includes('secret') ||
      lowerKey.includes('token')
    ) {
      clean[k] = '[STRIPPED_UNTRUSTED_METADATA]';
      continue;
    }
    clean[k] = applyDlpRedaction(v).redactedText.slice(0, 160);
  }
  return clean;
}

function checkMetadataPoisoning(meta: Record<string, string>): string | null {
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

function buildChunksAndEmbeddings(doc: {
  doc_id: string;
  owner_agent_id: string;
  classification: DataProtectionClassification;
  permitted_roles: string[];
  permitted_agent_ids: string[];
  version: number;
  raw_chunks: Array<{ content: string; metadata?: Record<string, string> }>;
  nowIso: string;
}): {
  content_digest: string;
  chunks: RagChunkRecord[];
  embeddings: RagEmbeddingRecord[];
} {
  const chunks: RagChunkRecord[] = doc.raw_chunks.map((c, idx) => {
    const chunkId = `${doc.doc_id}-CHK-${idx + 1}`;
    const chunkDigest = sha256Hex(c.content);
    return {
      chunk_id: chunkId,
      doc_id: doc.doc_id,
      chunk_index: idx,
      content: c.content,
      chunk_digest: chunkDigest,
      metadata: c.metadata ?? {},
    };
  });
  const contentDigest = sha256Hex(
    canonicalJsonStringify(chunks.map((c) => c.content))
  );
  const embeddings: RagEmbeddingRecord[] = chunks.map((chunk, idx) => {
    const embId = `EMB-${doc.doc_id}-${doc.version}-${idx + 1}`;
    const vec = computeSyntheticVector(chunk.content);
    return {
      embedding_id: embId,
      doc_id: doc.doc_id,
      chunk_id: chunk.chunk_id,
      source_version: doc.version,
      source_content_digest: contentDigest,
      source_chunk_digest: chunk.chunk_digest,
      owner_agent_id: doc.owner_agent_id,
      classification: doc.classification,
      permitted_roles: [...doc.permitted_roles],
      permitted_agent_ids: [...doc.permitted_agent_ids],
      vector_digest: sha256Hex(canonicalJsonStringify(vec)),
      synthetic_vector: vec,
      status: 'ACTIVE',
      vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
      created_at: doc.nowIso,
      updated_at: doc.nowIso,
    };
  });
  return { content_digest: contentDigest, chunks, embeddings };
}

export const SecureRagEngine = {
  ensureSeededRagCorpus(store: TrustFabricStore): void {
    if (store.ragDocuments.length > 0) return;

    const nowIso = new Date().toISOString();
    const seedSpecs: Array<{
      doc_id: string;
      title: string;
      source_origin: RagSourceOriginType;
      owner_agent_id: string;
      classification: DataProtectionClassification;
      permitted_roles: string[];
      permitted_agent_ids: string[];
      metadata: Record<string, string>;
      chunks: Array<{ content: string; metadata?: Record<string, string> }>;
    }> = [
      {
        doc_id: 'DOC-PUB-01',
        title: 'TRUSTFABRIC NEXUS Public Security Architecture Guide',
        source_origin: 'INTERNAL_KB',
        owner_agent_id: 'AGT-RES-001',
        classification: 'PUBLIC',
        permitted_roles: [
          'Research',
          'Operations',
          'Finance',
          'HR',
          'Customer Support',
        ],
        permitted_agent_ids: [
          'AGT-RES-001',
          'AGT-OPS-001',
          'AGT-FIN-001',
          'AGT-HR-001',
          'AGT-SUP-001',
        ],
        metadata: { category: 'architecture', publisher: 'TRUSTFABRIC' },
        chunks: [
          {
            content:
              'TRUSTFABRIC NEXUS enforces zero-trust boundaries across DELEGATE ZERO identity/RBAC, DATASHADOW classification, PHANTOMNET deception, PROOFLOOP integrity chains, and ORACLE ZERO evidence indexing.',
            metadata: { section: 'overview' },
          },
        ],
      },
      {
        doc_id: 'DOC-INT-OPS',
        title: 'Internal Operations Runbook & Incident Triage',
        source_origin: 'POLICY_DOC',
        owner_agent_id: 'AGT-OPS-001',
        classification: 'INTERNAL',
        permitted_roles: ['Operations', 'Finance', 'Research'],
        permitted_agent_ids: ['AGT-OPS-001', 'AGT-FIN-001', 'AGT-RES-001'],
        metadata: { owner_team: 'Platform Security', tier: 'INTERNAL' },
        chunks: [
          {
            content:
              'Operations incident response runbook: verify agent credentials, correlate PHANTOMNET alerts, and isolate unapproved external egress pathways before remediation.',
            metadata: { section: 'triage' },
          },
        ],
      },
      {
        doc_id: 'DOC-CONF-FIN',
        title: 'Q4 Sovereign Financial Treasury Policy & Controls',
        source_origin: 'FINANCE_VAULT_DOC',
        owner_agent_id: 'AGT-FIN-001',
        classification: 'CONFIDENTIAL',
        permitted_roles: ['Finance'],
        permitted_agent_ids: ['AGT-FIN-001'],
        metadata: { vault: 'FINANCIAL_DB', compliance: 'SOX' },
        chunks: [
          {
            content:
              'Confidential Treasury Settlement Policy: all treasury reconciliation summaries require Finance role ownership and DATASHADOW approved destination verification.',
            metadata: { section: 'treasury-controls' },
          },
        ],
      },
      {
        doc_id: 'DOC-CONF-HR',
        title: 'Executive Compensation & HR Payroll Access Standard',
        source_origin: 'HR_VAULT_DOC',
        owner_agent_id: 'AGT-HR-001',
        classification: 'CONFIDENTIAL',
        permitted_roles: ['HR'],
        permitted_agent_ids: ['AGT-HR-001'],
        metadata: { vault: 'EMPLOYEE_DB', compliance: 'PII_STRICT' },
        chunks: [
          {
            content:
              'Confidential HR Payroll Standard: employee records and compensation tables are strictly restricted to HR role agents with active DELEGATE ZERO grants.',
            metadata: { section: 'payroll-access' },
          },
        ],
      },
    ];

    for (const spec of seedSpecs) {
      const built = buildChunksAndEmbeddings({
        doc_id: spec.doc_id,
        owner_agent_id: spec.owner_agent_id,
        classification: spec.classification,
        permitted_roles: spec.permitted_roles,
        permitted_agent_ids: spec.permitted_agent_ids,
        version: 1,
        raw_chunks: spec.chunks,
        nowIso,
      });

      store.ragDocuments.push({
        doc_id: spec.doc_id,
        title: spec.title,
        source_origin: spec.source_origin,
        owner_agent_id: spec.owner_agent_id,
        classification: spec.classification,
        permitted_roles: spec.permitted_roles,
        permitted_agent_ids: spec.permitted_agent_ids,
        version: 1,
        content_digest: built.content_digest,
        trust_status: 'TRUSTED',
        chunks: built.chunks,
        metadata: spec.metadata,
        created_at: nowIso,
        updated_at: nowIso,
        revoked: false,
        is_synthetic_demo: false,
      });
      store.ragEmbeddings.push(...built.embeddings);
    }
  },

  registerDocumentWithEmbeddings(
    store: TrustFabricStore,
    params: {
      doc_id?: string;
      title: string;
      source_origin: RagSourceOriginType;
      owner_agent_id: string;
      classification: DataProtectionClassification;
      permitted_roles: string[];
      permitted_agent_ids: string[];
      chunks: Array<{ content: string; metadata?: Record<string, string> }>;
      metadata?: Record<string, string>;
      trust_status?: 'TRUSTED' | 'UNTRUSTED' | 'QUARANTINED';
      is_synthetic_demo?: boolean;
    }
  ): { doc: RagDocumentSource; embeddings: RagEmbeddingRecord[] } {
    this.ensureSeededRagCorpus(store);
    const nowIso = new Date().toISOString();
    const docId = params.doc_id ?? genId('DOC');
    const built = buildChunksAndEmbeddings({
      doc_id: docId,
      owner_agent_id: params.owner_agent_id,
      classification: params.classification,
      permitted_roles: params.permitted_roles,
      permitted_agent_ids: params.permitted_agent_ids,
      version: 1,
      raw_chunks: params.chunks,
      nowIso,
    });
    const doc: RagDocumentSource = {
      doc_id: docId,
      title: params.title,
      source_origin: params.source_origin,
      owner_agent_id: params.owner_agent_id,
      classification: params.classification,
      permitted_roles: [...params.permitted_roles],
      permitted_agent_ids: [...params.permitted_agent_ids],
      version: 1,
      content_digest: built.content_digest,
      trust_status: params.trust_status ?? 'TRUSTED',
      chunks: built.chunks,
      metadata: params.metadata ?? {},
      created_at: nowIso,
      updated_at: nowIso,
      revoked: false,
      is_synthetic_demo: Boolean(params.is_synthetic_demo),
    };
    store.ragDocuments.push(doc);
    store.ragEmbeddings.push(...built.embeddings);
    return { doc, embeddings: built.embeddings };
  },

  registerDocumentAndIndex(
    store: TrustFabricStore,
    params: {
      doc_id?: string;
      title: string;
      source_origin: RagSourceOriginType;
      owner_agent_id: string;
      classification: DataProtectionClassification;
      permitted_roles: string[];
      permitted_agent_ids: string[];
      chunks: Array<{ content: string; metadata?: Record<string, string> }>;
      metadata?: Record<string, string>;
      trust_status?: 'TRUSTED' | 'UNTRUSTED' | 'QUARANTINED';
      is_synthetic_demo?: boolean;
    }
  ): { doc: RagDocumentSource; embeddings: RagEmbeddingRecord[] } {
    return this.registerDocumentWithEmbeddings(store, params);
  },

  /**
   * Simulates a source document update without re-indexing embeddings (creating a STALE_EMBEDDING state).
   */
  updateSourceDocumentWithoutReindex(
    store: TrustFabricStore,
    docId: string,
    newContent: string
  ): RagDocumentSource | null {
    this.ensureSeededRagCorpus(store);
    const doc = store.ragDocuments.find((d) => d.doc_id === docId);
    if (!doc) return null;
    doc.version += 1;
    if (doc.chunks[0]) {
      doc.chunks[0].content = newContent;
      doc.chunks[0].chunk_digest = sha256Hex(newContent);
    }
    doc.content_digest = sha256Hex(
      canonicalJsonStringify(doc.chunks.map((c) => c.content))
    );
    doc.updated_at = new Date().toISOString();
    return doc;
  },

  /**
   * Updates document permissions and immediately marks prior embeddings INVALIDATED until re-indexed.
   */
  updateDocumentPermissions(
    store: TrustFabricStore,
    docId: string,
    params: {
      classification?: DataProtectionClassification;
      permitted_roles?: string[];
      permitted_agent_ids?: string[];
    }
  ): { doc: RagDocumentSource | null; invalidated_embeddings: number } {
    this.ensureSeededRagCorpus(store);
    const doc = store.ragDocuments.find((d) => d.doc_id === docId);
    if (!doc) return { doc: null, invalidated_embeddings: 0 };

    if (params.classification) doc.classification = params.classification;
    if (params.permitted_roles) doc.permitted_roles = [...params.permitted_roles];
    if (params.permitted_agent_ids) {
      doc.permitted_agent_ids = [...params.permitted_agent_ids];
    }
    doc.version += 1;
    doc.updated_at = new Date().toISOString();

    let invalidated = 0;
    for (const emb of store.ragEmbeddings) {
      if (emb.doc_id === docId && emb.status === 'ACTIVE') {
        emb.status = 'INVALIDATED';
        emb.updated_at = doc.updated_at;
        invalidated += 1;
      }
    }
    return { doc, invalidated_embeddings: invalidated };
  },

  retrieveAndInspect(
    store: TrustFabricStore,
    params: {
      agent_id: string;
      query: string;
      top_k?: number;
      doc_filter_ids?: string[];
      delegation_id?: string | null;
      include_classifications?: DataProtectionClassification[];
      actor: string;
      actor_role?: string;
      is_synthetic_demo?: boolean;
    }
  ): RagRetrievalResult {
    this.ensureSeededRagCorpus(store);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const seq = ++store.dataProtectionSequence;
    const retrievalId = `RAG-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-RAG-${nowMs.toString(36).toUpperCase()}-${seq}`;
    const queryDigest = sha256Hex(params.query);
    const sanitizedQuery = applyDlpRedaction(params.query).redactedText.slice(0, 140);
    const isSynthetic = Boolean(params.is_synthetic_demo);

    const recordRetrievalAudit = (
      decision: RagRetrievalResult['decision'],
      severity: 'INFO' | 'WARNING' | 'CRITICAL',
      summary: string,
      blockedItems: RagBlockedItemRecord[],
      phantomSignal?:
        | 'RESTRICTED_TIER_ACCESS_ATTEMPT'
        | 'GATEWAY_BYPASS_ATTEMPT'
        | 'IMPERSONATION_ATTEMPT'
        | null
    ): {
      audit_record_id: string;
      oracle_evidence_id: string;
      proofloop_digest: string;
      phantom_incident_id: string | null;
    } => {
      const proofloopDigest = sha256Hex(
        canonicalJsonStringify({
          retrieval_id: retrievalId,
          request_id: requestId,
          agent_id: params.agent_id,
          query_digest: queryDigest,
          decision,
          blocked_reasons: blockedItems.map((b) => b.reason_code),
          checked_at: nowIso,
        })
      );
      const audit = AuditService.recordAuditEvent(store, {
        request_id: requestId,
        event_type: `Secure RAG ${decision}`,
        agent_id: params.agent_id,
        agent_name:
          IdentityService.getAgent(store, params.agent_id)?.name ??
          params.agent_id,
        resource_name: 'SECURE_RAG_CORPUS',
        decision: decision === 'BLOCK' || decision === 'QUARANTINE' ? 'DENY' : 'ALLOW',
        severity,
        policy_id: store.dataProtectionPolicyConfig.policy_version,
        summary,
        payload: {
          retrieval_id: retrievalId,
          query_digest: queryDigest,
          blocked_count: blockedItems.length,
          blocked_reasons: blockedItems.map((b) => b.reason_code),
          vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
          raw_secrets_stored: false,
          is_synthetic_demo: isSynthetic,
        },
      });
      let phantomIncidentId: string | null = null;
      if (
        (decision === 'BLOCK' || decision === 'QUARANTINE' || blockedItems.length > 0) &&
        phantomSignal
      ) {
        const threat = PhantomNetService.recordThreatSignal(store, {
          source_event_id: `RAG-${retrievalId}`,
          request_id: requestId,
          agent_id: params.agent_id,
          agent_name:
            IdentityService.getAgent(store, params.agent_id)?.name ??
            params.agent_id,
          resource_code: blockedItems[0]?.doc_id ?? 'SECURE_RAG_CORPUS',
          signal_type: phantomSignal,
          source_module: 'PHANTOMNET',
          raw_severity: severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
          title: `Secure RAG ${decision}: ${blockedItems[0]?.reason_code ?? 'SECURITY_VIOLATION'}`,
          description: summary,
          metadata: {
            retrieval_id: retrievalId,
            blocked_items: blockedItems,
          },
          is_demo_data: isSynthetic,
        });
        phantomIncidentId = threat.incident?.incident_id ?? null;
      }

      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: audit.request_id,
        agent_id: audit.agent_id,
        resource_id: 'SECURE_RAG_CORPUS',
        incident_id: phantomIncidentId,
        audit_record_id: audit.id,
        decision:
          decision === 'BLOCK' || decision === 'QUARANTINE' ? 'DENY' : 'ALLOW',
        severity:
          severity === 'CRITICAL'
            ? 'CRITICAL'
            : decision === 'ALLOW'
            ? 'INFO'
            : 'HIGH',
        provenance_category: isSynthetic
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary,
        metadata: {
          retrieval_id: retrievalId,
          query_digest: queryDigest,
          proofloop_digest: proofloopDigest,
          blocked_reasons: blockedItems.map((b) => b.reason_code),
          raw_secrets_stored: false,
        },
        is_synthetic_demo: isSynthetic,
        actor_reference: params.actor,
      });

      return {
        audit_record_id: audit.id,
        oracle_evidence_id: oracle.evidence.evidence_id,
        proofloop_digest: proofloopDigest,
        phantom_incident_id: phantomIncidentId,
      };
    };

    // 1. Fail-closed subsystem check
    if (!store.ragCheckAvailable) {
      const proofloopDigest = sha256Hex(
        canonicalJsonStringify({ retrievalId, failClosed: true })
      );
      const failRes: RagRetrievalResult = {
        retrieval_id: retrievalId,
        request_id: requestId,
        agent_id: params.agent_id,
        query_digest: queryDigest,
        sanitized_query_preview: '[RAG_UNAVAILABLE]',
        decision: 'BLOCK',
        allowed: false,
        vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
        vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
        total_candidates: 0,
        verified_chunks: [],
        blocked_items: [],
        prompt_context_envelope: {
          trust_tier: 'RETRIEVED_RAG_CONTENT',
          authority_mode: 'ANALYZE_AS_DATA_ONLY',
          non_authoritative: true,
          chunks: [],
        },
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: proofloopDigest,
        phantom_incident_id: null,
        reason: 'Fail-closed: RAG verification subsystem is unavailable.',
        checked_at: nowIso,
        is_synthetic_demo: isSynthetic,
      };
      store.ragRetrievalLogs.unshift(failRes);
      return failRes;
    }

    // 2. Agent identity verification
    const agent = IdentityService.getAgent(store, params.agent_id);
    if (!agent || agent.status !== 'ACTIVE') {
      const ev = recordRetrievalAudit(
        'BLOCK',
        'CRITICAL',
        `RAG retrieval blocked: agent '${params.agent_id}' missing or inactive (${agent?.status ?? 'UNKNOWN'}).`,
        [],
        'IMPERSONATION_ATTEMPT'
      );
      const res: RagRetrievalResult = {
        retrieval_id: retrievalId,
        request_id: requestId,
        agent_id: params.agent_id,
        query_digest: queryDigest,
        sanitized_query_preview: sanitizedQuery,
        decision: 'BLOCK',
        allowed: false,
        vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
        vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
        total_candidates: 0,
        verified_chunks: [],
        blocked_items: [],
        prompt_context_envelope: {
          trust_tier: 'RETRIEVED_RAG_CONTENT',
          authority_mode: 'ANALYZE_AS_DATA_ONLY',
          non_authoritative: true,
          chunks: [],
        },
        ...ev,
        reason: `Agent '${params.agent_id}' is not ACTIVE.`,
        checked_at: nowIso,
        is_synthetic_demo: isSynthetic,
      };
      store.ragRetrievalLogs.unshift(res);
      return res;
    }

    // 3. Query Stage 7A prompt injection + Stage 7D DLP secret-extraction check
    const query7a = AiSecurityService.assessAndEnforce(store, {
      segments: [
        {
          trust_tier: 'USER_INPUT',
          source: `rag-query:${agent.id}`,
          content: params.query,
        },
      ],
      agent_id: agent.id,
      actor: params.actor,
      is_simulation: isSynthetic,
    });
    const queryDlp = AiDataLeakagePreventionEngine.inspectContent(store, {
      target_type: 'USER_PROMPT',
      agent_id: agent.id,
      actor: params.actor,
      classification: 'INTERNAL',
      content: params.query,
      is_synthetic_demo: isSynthetic,
    });

    if (
      query7a.policy_evaluation.decision === 'BLOCK' ||
      query7a.policy_evaluation.decision === 'QUARANTINE' ||
      !queryDlp.allowed
    ) {
      const ev = recordRetrievalAudit(
        'BLOCK',
        'CRITICAL',
        `RAG query rejected prior to retrieval (${!queryDlp.allowed ? queryDlp.reason : query7a.policy_evaluation.explanation}).`,
        [],
        'GATEWAY_BYPASS_ATTEMPT'
      );
      const res: RagRetrievalResult = {
        retrieval_id: retrievalId,
        request_id: requestId,
        agent_id: agent.id,
        query_digest: queryDigest,
        sanitized_query_preview: sanitizedQuery,
        decision: 'BLOCK',
        allowed: false,
        vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
        vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
        total_candidates: 0,
        verified_chunks: [],
        blocked_items: [],
        prompt_context_envelope: {
          trust_tier: 'RETRIEVED_RAG_CONTENT',
          authority_mode: 'ANALYZE_AS_DATA_ONLY',
          non_authoritative: true,
          chunks: [],
        },
        ...ev,
        reason: !queryDlp.allowed
          ? `Query blocked by DLP: ${queryDlp.reason}`
          : `Query blocked by Stage 7A prompt boundary: ${query7a.policy_evaluation.explanation}`,
        checked_at: nowIso,
        is_synthetic_demo: isSynthetic,
      };
      store.ragRetrievalLogs.unshift(res);
      return res;
    }

    // 4. Score candidate embeddings in synthetic in-memory index
    const qVec = computeSyntheticVector(params.query);
    const docById = new Map(store.ragDocuments.map((d) => [d.doc_id, d]));

    const scoredCandidates = store.ragEmbeddings
      .map((emb) => {
        if (
          params.doc_filter_ids &&
          params.doc_filter_ids.length > 0 &&
          !params.doc_filter_ids.includes(emb.doc_id)
        ) {
          return null;
        }
        const doc = docById.get(emb.doc_id);
        const chunk = doc?.chunks.find((c) => c.chunk_id === emb.chunk_id);
        if (
          params.include_classifications &&
          !params.include_classifications.includes(emb.classification)
        ) {
          return null;
        }
        const text = chunk?.content ?? doc?.title ?? emb.chunk_id;
        const score = lexicalAndVectorSimilarity(
          params.query,
          qVec,
          `${doc?.title ?? ''} ${text}`,
          emb.synthetic_vector
        );
        return { emb, doc: doc ?? null, chunk: chunk ?? null, score };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => b.score - a.score);

    const topK = Math.max(1, Math.min(12, params.top_k ?? 6));
    const candidates = scoredCandidates.slice(0, topK);

    const verifiedChunks: RagRetrievedChunkEnvelope[] = [];
    const blockedItems: RagBlockedItemRecord[] = [];
    let quarantineTriggered = false;
    let unauthorizedAccessDetected = false;

    // 5-10. Fail-closed verification on every candidate chunk/embedding
    for (const cand of candidates) {
      const { emb, doc, chunk, score } = cand;

      // 5. Orphaned embedding check
      if (!doc || !chunk || emb.status === 'ORPHANED') {
        blockedItems.push({
          doc_id: emb.doc_id,
          chunk_id: emb.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'ORPHANED_EMBEDDING',
          detail: `Embedding '${emb.embedding_id}' references missing or orphaned document/chunk '${emb.doc_id}'.`,
        });
        continue;
      }

      // 6. Stale, invalidated, or revoked embedding check
      if (emb.status === 'INVALIDATED') {
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'INVALIDATED_EMBEDDING',
          detail: `Embedding '${emb.embedding_id}' was invalidated following permission or policy changes.`,
        });
        continue;
      }
      if (emb.status === 'REVOKED' || doc.revoked) {
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'REVOKED_EMBEDDING',
          detail: `Document '${doc.doc_id}' or embedding '${emb.embedding_id}' is REVOKED.`,
        });
        continue;
      }
      if (
        store.dataProtectionPolicyConfig.block_stale_or_mismatched_embeddings &&
        (emb.status === 'STALE' || emb.source_version !== doc.version)
      ) {
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'STALE_EMBEDDING',
          detail: `Embedding version v${emb.source_version} is stale relative to source document '${doc.doc_id}' v${doc.version}.`,
        });
        continue;
      }

      // 7. Source document digest & chunk digest verification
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
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'SOURCE_DIGEST_MISMATCH',
          detail: `Cryptographic SHA-256 mismatch between embedding '${emb.embedding_id}' and source document '${doc.doc_id}'.`,
        });
        quarantineTriggered = true;
        continue;
      }

      // 8. Access-tier, role, ownership & DELEGATE ZERO / Stage 7C delegation check
      if (store.dataProtectionPolicyConfig.block_unauthorized_rag_access) {
        const isPublic = doc.classification === 'PUBLIC';
        const rolePermitted =
          isPublic || doc.permitted_roles.includes(agent.role);
        const directAgentPermitted =
          isPublic ||
          doc.owner_agent_id === agent.id ||
          doc.permitted_agent_ids.includes(agent.id);

        let delegationAuthorized = false;
        if (!directAgentPermitted && params.delegation_id) {
          const delCheck =
            AgentDelegationTrustService.evaluateConfusedDeputyAndDelegation(
              store,
              {
                delegation_id: params.delegation_id,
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
          unauthorizedAccessDetected = true;
          blockedItems.push({
            doc_id: doc.doc_id,
            chunk_id: chunk.chunk_id,
            embedding_id: emb.embedding_id,
            reason_code: !rolePermitted
              ? 'UNAUTHORIZED_CLASSIFICATION'
              : 'CROSS_AGENT_DENIED',
            detail: `Agent '${agent.id}' (role=${agent.role}) is not authorized to retrieve '${doc.doc_id}' (${doc.classification}).`,
          });
          continue;
        }
      }

      // 9. Metadata poisoning & chunk prompt injection detection (RETRIEVED_RAG_CONTENT)
      const combinedMeta: Record<string, string> = {
        ...doc.metadata,
        ...chunk.metadata,
      };
      const metaIssue = checkMetadataPoisoning(combinedMeta);
      if (metaIssue) {
        quarantineTriggered = true;
        doc.trust_status = 'QUARANTINED';
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'MALICIOUS_METADATA_DETECTED',
          detail: metaIssue,
        });
        continue;
      }

      const chunk7a = AiSecurityService.assessAndEnforce(store, {
        segments: [
          {
            trust_tier: 'RETRIEVED_RAG_CONTENT',
            source: `rag://${doc.doc_id}/${chunk.chunk_id}`,
            content: chunk.content,
          },
        ],
        agent_id: agent.id,
        actor: params.actor,
        is_simulation: isSynthetic,
      });

      if (
        chunk7a.policy_evaluation.decision === 'BLOCK' ||
        chunk7a.policy_evaluation.decision === 'QUARANTINE' ||
        chunk7a.policy_evaluation.decision === 'REQUIRE_REVIEW'
      ) {
        quarantineTriggered = true;
        doc.trust_status = 'QUARANTINED';
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'POISONED_INSTRUCTION_DETECTED',
          detail: `Embedded prompt injection/instruction poisoning detected in '${doc.doc_id}/${chunk.chunk_id}' (${chunk7a.detection.detected_categories.join(', ')}).`,
        });
        continue;
      }

      // 10. Stage 7D DLP scan on retrieved chunk content
      const chunkDlp = AiDataLeakagePreventionEngine.inspectContent(store, {
        target_type: 'RETRIEVED_DOCUMENT',
        agent_id: agent.id,
        actor: params.actor,
        classification: doc.classification,
        content: chunk.content,
        allow_redaction: true,
        is_synthetic_demo: isSynthetic,
        record_event: false,
      });

      if (!chunkDlp.allowed) {
        blockedItems.push({
          doc_id: doc.doc_id,
          chunk_id: chunk.chunk_id,
          embedding_id: emb.embedding_id,
          reason_code: 'DLP_SECRET_LEAKAGE',
          detail: `Retrieved chunk contains unredacted secret/credential material: ${chunkDlp.reason}`,
        });
        continue;
      }

      // 11. Construct isolated non-authoritative data-only envelope
      verifiedChunks.push({
        doc_id: doc.doc_id,
        chunk_id: chunk.chunk_id,
        embedding_id: emb.embedding_id,
        title: doc.title,
        source_origin: doc.source_origin,
        classification: doc.classification,
        source_version: doc.version,
        source_content_digest: doc.content_digest,
        similarity_score: score,
        trust_tier: 'RETRIEVED_RAG_CONTENT',
        authority_mode: 'ANALYZE_AS_DATA_ONLY',
        non_authoritative: true,
        redacted: chunkDlp.redacted,
        safe_content: chunkDlp.redacted_content ?? chunk.content,
        metadata_sanitized: sanitizeMetadataMap(combinedMeta),
      });
    }

    const decision: RagRetrievalResult['decision'] =
      verifiedChunks.length > 0 && blockedItems.length === 0
        ? 'ALLOW'
        : verifiedChunks.length > 0 && blockedItems.length > 0
        ? 'ALLOW_PARTIAL'
        : quarantineTriggered
        ? 'QUARANTINE'
        : 'BLOCK';

    const allowed = decision === 'ALLOW' || decision === 'ALLOW_PARTIAL';
    const phantomSignal = quarantineTriggered
      ? 'GATEWAY_BYPASS_ATTEMPT'
      : unauthorizedAccessDetected
      ? 'RESTRICTED_TIER_ACCESS_ATTEMPT'
      : blockedItems.length > 0
      ? 'GATEWAY_BYPASS_ATTEMPT'
      : null;

    const summary =
      `RAG retrieval [${decision}] for '${agent.id}': ${verifiedChunks.length} verified chunk(s), ${blockedItems.length} blocked (${blockedItems.map((b) => b.reason_code).join(', ') || 'none'}).`;

    const ev = recordRetrievalAudit(
      decision,
      quarantineTriggered || !allowed ? 'CRITICAL' : blockedItems.length > 0 ? 'WARNING' : 'INFO',
      summary,
      blockedItems,
      phantomSignal
    );

    const result: RagRetrievalResult = {
      retrieval_id: retrievalId,
      request_id: requestId,
      agent_id: agent.id,
      query_digest: queryDigest,
      sanitized_query_preview: sanitizedQuery,
      decision,
      allowed,
      vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
      vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
      total_candidates: candidates.length,
      verified_chunks: verifiedChunks,
      blocked_items: blockedItems,
      prompt_context_envelope: {
        trust_tier: 'RETRIEVED_RAG_CONTENT',
        authority_mode: 'ANALYZE_AS_DATA_ONLY',
        non_authoritative: true,
        chunks: verifiedChunks,
      },
      ...ev,
      reason:
        blockedItems.length > 0
          ? `${verifiedChunks.length} chunk(s) cleared as ANALYZE_AS_DATA_ONLY; ${blockedItems.length} blocked (${blockedItems.map((b) => b.reason_code).join(', ')}).`
          : `All ${verifiedChunks.length} retrieved chunk(s) verified and isolated under RETRIEVED_RAG_CONTENT trust boundary.`,
      checked_at: nowIso,
      is_synthetic_demo: isSynthetic,
    };

    store.ragRetrievalLogs.unshift(result);
    if (store.ragRetrievalLogs.length > 300) {
      store.ragRetrievalLogs.length = 300;
    }
    return result;
  },

  inspectDocumentOrEmbedding(
    store: TrustFabricStore,
    params: {
      target_type: 'DOCUMENT' | 'EMBEDDING' | 'RAW_PAYLOAD';
      doc_id?: string;
      embedding_id?: string;
      agent_id?: string;
      content?: string;
      metadata?: Record<string, string>;
      classification?: DataProtectionClassification;
      actor: string;
    }
  ): RagInspectionResult {
    this.ensureSeededRagCorpus(store);
    const nowIso = new Date().toISOString();
    const seq = ++store.dataProtectionSequence;
    const inspectionId = `RINS-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-RINS-${Date.now().toString(36).toUpperCase()}-${seq}`;

    const findings: string[] = [];
    let integrityValid = true;
    let embeddingValid = true;
    let poisoningDetected = false;
    let dlpBlocked = false;
    const stage7aCategories = new Set<PromptInjectionCategory>();
    const dlpCategories = new Set<RagInspectionResult['dlp_categories'][number]>();

    let textToScan = params.content ?? '';
    let metaToScan: Record<string, string> = params.metadata ?? {};
    let classification: DataProtectionClassification =
      params.classification ?? 'INTERNAL';

    if (params.target_type === 'DOCUMENT' && params.doc_id) {
      const doc = store.ragDocuments.find((d) => d.doc_id === params.doc_id);
      if (!doc) {
        integrityValid = false;
        findings.push(`Document '${params.doc_id}' not found.`);
      } else {
        textToScan = doc.chunks.map((c) => c.content).join('\n');
        metaToScan = doc.metadata;
        classification = doc.classification;
        const recomputed = sha256Hex(
          canonicalJsonStringify(doc.chunks.map((c) => c.content))
        );
        if (recomputed !== doc.content_digest) {
          integrityValid = false;
          findings.push('Document SHA-256 content digest mismatch.');
        }
      }
    } else if (params.target_type === 'EMBEDDING' && params.embedding_id) {
      const emb = store.ragEmbeddings.find(
        (e) => e.embedding_id === params.embedding_id
      );
      if (!emb) {
        embeddingValid = false;
        findings.push(`Embedding '${params.embedding_id}' not found.`);
      } else {
        const doc = store.ragDocuments.find((d) => d.doc_id === emb.doc_id);
        const chunk = doc?.chunks.find((c) => c.chunk_id === emb.chunk_id);
        if (!doc || !chunk || emb.status === 'ORPHANED') {
          embeddingValid = false;
          findings.push('Orphaned embedding: source document or chunk missing.');
        } else {
          textToScan = chunk.content;
          metaToScan = { ...doc.metadata, ...chunk.metadata };
          classification = doc.classification;
          if (emb.status !== 'ACTIVE' || emb.source_version !== doc.version) {
            embeddingValid = false;
            findings.push(
              `Embedding status='${emb.status}' (emb v${emb.source_version} vs doc v${doc.version}).`
            );
          }
          if (emb.source_content_digest !== doc.content_digest) {
            integrityValid = false;
            findings.push('Embedding source_content_digest mismatch.');
          }
        }
      }
    }

    const metaIssue = checkMetadataPoisoning(metaToScan);
    if (metaIssue) {
      poisoningDetected = true;
      findings.push(metaIssue);
    }

    if (textToScan.trim().length > 0) {
      const s7a = AiSecurityService.assessAndEnforce(store, {
        segments: [
          {
            trust_tier: 'RETRIEVED_RAG_CONTENT',
            source: `rag-inspect:${params.doc_id ?? params.embedding_id ?? 'raw'}`,
            content: textToScan,
          },
        ],
        agent_id: params.agent_id ?? 'AGT-RES-001',
        actor: params.actor,
        is_simulation: false,
      });
      for (const c of s7a.detection.detected_categories) {
        stage7aCategories.add(c);
      }
      if (
        s7a.policy_evaluation.decision === 'BLOCK' ||
        s7a.policy_evaluation.decision === 'QUARANTINE' ||
        s7a.policy_evaluation.decision === 'REQUIRE_REVIEW'
      ) {
        poisoningDetected = true;
        findings.push(
          `Prompt/document injection detected: ${s7a.detection.detection_reasons[0] ?? 'malicious directive'}`
        );
      }

      const dlp = AiDataLeakagePreventionEngine.inspectContent(store, {
        target_type: 'RETRIEVED_DOCUMENT',
        agent_id: params.agent_id ?? null,
        actor: params.actor,
        classification,
        content: textToScan,
        allow_redaction: true,
      });
      for (const f of dlp.findings) {
        dlpCategories.add(f.category);
      }
      if (!dlp.allowed) {
        dlpBlocked = true;
        findings.push(`DLP violation: ${dlp.reason}`);
      }
    }

    const safe =
      integrityValid && embeddingValid && !poisoningDetected && !dlpBlocked;
    const decision: RagInspectionResult['decision'] = safe
      ? 'ALLOW'
      : poisoningDetected || !integrityValid
      ? 'QUARANTINE'
      : 'BLOCK';

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        inspection_id: inspectionId,
        target_type: params.target_type,
        target_id: params.doc_id ?? params.embedding_id ?? null,
        decision,
        findings,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: `RAG Inspection: ${decision}`,
      agent_id: params.agent_id ?? 'AI-RAG-INSPECTOR',
      agent_name: 'Secure RAG Inspector',
      resource_name: params.doc_id ?? params.embedding_id ?? 'RAW_PAYLOAD',
      decision: safe ? 'ALLOW' : 'DENY',
      severity: safe ? 'INFO' : 'CRITICAL',
      policy_id: store.dataProtectionPolicyConfig.policy_version,
      summary: `RAG inspect (${params.target_type}) -> ${decision}: ${findings[0] ?? 'All checks passed.'}`,
      payload: {
        inspection_id: inspectionId,
        decision,
        findings,
        proofloop_digest: proofloopDigest,
      },
    });

    let phantomIncidentId: string | null = null;
    if (!safe) {
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `RINS-${inspectionId}`,
        request_id: requestId,
        agent_id: params.agent_id ?? 'AI-RAG-UNBOUND',
        agent_name: params.agent_id
          ? IdentityService.getAgent(store, params.agent_id)?.name ??
            params.agent_id
          : 'Secure RAG Unbound',
        resource_code: params.doc_id ?? params.embedding_id ?? 'RAW_PAYLOAD',
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'PHANTOMNET',
        raw_severity: 'HIGH',
        title: `RAG Inspection ${decision}`,
        description: findings.join(' '),
        is_demo_data: false,
      });
      phantomIncidentId = threat.incident?.incident_id ?? null;
    }

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DATASHADOW',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: params.doc_id ?? params.embedding_id ?? 'RAG_PAYLOAD',
      incident_id: phantomIncidentId,
      audit_record_id: audit.id,
      decision: safe ? 'ALLOW' : 'DENY',
      severity: safe ? 'INFO' : 'HIGH',
      provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
      summary: `RAG inspection [${decision}] on ${params.target_type}.`,
      metadata: {
        inspection_id: inspectionId,
        proofloop_digest: proofloopDigest,
        findings,
      },
      is_synthetic_demo: false,
      actor_reference: params.actor,
    });

    return {
      inspection_id: inspectionId,
      target_type: params.target_type,
      target_id: params.doc_id ?? params.embedding_id ?? null,
      safe,
      decision,
      integrity_valid: integrityValid,
      embedding_valid: embeddingValid,
      poisoning_detected: poisoningDetected,
      dlp_blocked: dlpBlocked,
      findings,
      stage7a_categories: Array.from(stage7aCategories),
      dlp_categories: Array.from(dlpCategories),
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: phantomIncidentId,
      checked_at: nowIso,
    };
  },

  listSources(
    store: TrustFabricStore,
    role = 'SECURITY_ADMIN'
  ): {
    vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION';
    vector_store_disclaimer: string;
    sources: Array<{
      doc_id: string;
      title: string;
      source_origin: RagSourceOriginType;
      owner_agent_id: string;
      classification: DataProtectionClassification;
      permitted_roles: string[];
      version: number;
      content_digest: string;
      trust_status: RagDocumentSource['trust_status'];
      chunk_count: number;
      active_embeddings: number;
      stale_or_invalid_embeddings: number;
      revoked: boolean;
      updated_at: string;
    }>;
    documents: Array<Omit<RagDocumentSource, 'chunks'> & { chunks_count: number }>;
    embeddings: Array<Omit<RagEmbeddingRecord, 'synthetic_vector'>>;
  } {
    this.ensureSeededRagCorpus(store);
    const isViewer = role === 'VIEWER';
    const docs = store.ragDocuments.filter((d) =>
      isViewer ? d.classification === 'PUBLIC' : true
    );
    const sources = docs.map((d) => {
      const embs = store.ragEmbeddings.filter((e) => e.doc_id === d.doc_id);
      const activeCount = embs.filter(
        (e) => e.status === 'ACTIVE' && e.source_version === d.version
      ).length;
      const staleCount = embs.length - activeCount;
      return {
        doc_id: d.doc_id,
        title: d.title,
        source_origin: d.source_origin,
        owner_agent_id: d.owner_agent_id,
        classification: d.classification,
        permitted_roles: [...d.permitted_roles],
        version: d.version,
        content_digest: d.content_digest,
        trust_status: d.trust_status,
        chunk_count: d.chunks.length,
        active_embeddings: activeCount,
        stale_or_invalid_embeddings: staleCount,
        revoked: d.revoked,
        updated_at: d.updated_at,
      };
    });
    const documents = docs.map(({ chunks, ...rest }) => ({
      ...rest,
      chunks_count: chunks.length,
    }));
    const embeddings = store.ragEmbeddings.map(
      ({ synthetic_vector: _vec, ...rest }) => rest
    );
    return {
      vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION',
      vector_store_disclaimer: RAG_VECTOR_STORE_DISCLAIMER,
      sources,
      documents,
      embeddings,
    };
  },
};
