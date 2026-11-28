import { getConfig } from '../../config.ts';
import { safeOutboundFetch } from '../../security/outboundGuard.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { AiMemoryRecord } from '../../types.ts';
import type {
  AgentMemoryCategory,
  AgentMemoryPersistenceScope,
  AgentMemorySensitivity,
} from './memoryTypes.ts';
import { MAX_MEMORIES_PER_AGENT_USER } from './memoryValidation.ts';

export interface PersistedAgentMemoryPayload {
  memory_id: string;
  owner_agent_id: string;
  category: AgentMemoryCategory;
  scope: AiMemoryRecord['scope'];
  source_type: AiMemoryRecord['source_type'];
  source_ref: string;
  source_provenance: string;
  classification: AiMemoryRecord['classification'];
  sensitivity: AgentMemorySensitivity;
  namespace: string;
  title: string;
  summary: string;
  content: string;
  sanitized_preview: string;
  status: AiMemoryRecord['status'];
  current_version: number;
  content_digest: string;
  version_chain_head_digest: string;
  trust_score: number;
  tenant_id: string;
  owner_actor_key: string;
  ownerUid: string;
  task_id: string | null;
  correlation_id: string | null;
  memory_trust_mode: 'NON_AUTHORITATIVE_CONTEXT_ONLY';
  created_by: string;
  created_at: string;
  updated_at: string;
  expires_at: string | null;
  proofloop_digest: string;
}

export interface AgentMemoryFirestoreTransport {
  upsertMemory(
    payload: PersistedAgentMemoryPayload,
    firebaseIdToken: string,
    isUpdate?: boolean
  ): Promise<void>;
  deleteMemory(
    memoryId: string,
    firebaseIdToken: string
  ): Promise<void>;
  listMemoriesForOwner(opts: {
    firebaseIdToken: string;
    ownerUid: string;
  }): Promise<PersistedAgentMemoryPayload[]>;
}

let customMemoryTransport: AgentMemoryFirestoreTransport | null = null;

export function setMemoryRepositoryTransportForTests(
  transport: AgentMemoryFirestoreTransport | null
): void {
  customMemoryTransport = transport;
}

function fsDocName(
  projectId: string,
  databaseId: string,
  memoryId: string
): string {
  const safeId = memoryId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return `projects/${projectId}/databases/${databaseId}/documents/agent_memories/${safeId}`;
}

function toFirestoreValue(val: unknown): Record<string, unknown> {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') {
    return Number.isInteger(val)
      ? { integerValue: String(val) }
      : { doubleValue: val };
  }
  return { stringValue: String(val) };
}

function fromFirestoreValue(v: Record<string, unknown> | undefined): unknown {
  if (!v) return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return Boolean(v.booleanValue);
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('timestampValue' in v) return String(v.timestampValue);
  if ('stringValue' in v) return String(v.stringValue);
  return null;
}

const defaultFirestoreMemoryTransport: AgentMemoryFirestoreTransport = {
  async upsertMemory(payload, firebaseIdToken, isUpdate = false) {
    const cfg = getConfig();
    const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      cfg.firebaseProjectId
    )}/databases/${encodeURIComponent(cfg.firestoreDatabaseId)}/documents`;
    const docName = fsDocName(
      cfg.firebaseProjectId,
      cfg.firestoreDatabaseId,
      payload.memory_id
    );
    const fields: Record<string, unknown> = {
      memory_id: toFirestoreValue(payload.memory_id),
      owner_agent_id: toFirestoreValue(payload.owner_agent_id),
      category: toFirestoreValue(payload.category),
      scope: toFirestoreValue(payload.scope),
      source_type: toFirestoreValue(payload.source_type),
      source_ref: toFirestoreValue(payload.source_ref),
      source_provenance: toFirestoreValue(payload.source_provenance),
      classification: toFirestoreValue(payload.classification),
      sensitivity: toFirestoreValue(payload.sensitivity),
      namespace: toFirestoreValue(payload.namespace),
      title: toFirestoreValue(payload.title),
      summary: toFirestoreValue(payload.summary),
      content: toFirestoreValue(payload.content),
      sanitized_preview: toFirestoreValue(payload.sanitized_preview),
      status: toFirestoreValue(payload.status),
      current_version: toFirestoreValue(payload.current_version),
      content_digest: toFirestoreValue(payload.content_digest),
      version_chain_head_digest: toFirestoreValue(payload.version_chain_head_digest),
      trust_score: toFirestoreValue(payload.trust_score),
      tenant_id: toFirestoreValue(payload.tenant_id),
      owner_actor_key: toFirestoreValue(payload.owner_actor_key),
      ownerUid: toFirestoreValue(payload.ownerUid),
      task_id: toFirestoreValue(payload.task_id ?? ''),
      correlation_id: toFirestoreValue(payload.correlation_id ?? ''),
      memory_trust_mode: toFirestoreValue(payload.memory_trust_mode),
      created_by: toFirestoreValue(payload.created_by),
      expires_at: toFirestoreValue(payload.expires_at ?? ''),
      proofloop_digest: toFirestoreValue(payload.proofloop_digest),
    };

    const writeEntry: Record<string, unknown> = isUpdate
      ? {
          update: { name: docName, fields },
          updateMask: { fieldPaths: Object.keys(fields) },
          updateTransforms: [
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        }
      : {
          update: { name: docName, fields },
          updateTransforms: [
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        };

    const res = await safeOutboundFetch(
      `${baseUrl}:commit`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${firebaseIdToken}`,
        },
        body: JSON.stringify({
          writes: [writeEntry],
        }),
      },
      { timeoutMs: 6000, expectJsonContentType: true }
    );
    if (!res.ok) {
      throw new Error(`Firestore agent_memories commit failed (${res.status}).`);
    }
  },

  async deleteMemory(memoryId, firebaseIdToken) {
    const cfg = getConfig();
    const docUrl = `https://firestore.googleapis.com/v1/${fsDocName(
      cfg.firebaseProjectId,
      cfg.firestoreDatabaseId,
      memoryId
    )}`;
    const res = await safeOutboundFetch(
      docUrl,
      {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${firebaseIdToken}`,
        },
      },
      { timeoutMs: 6000, expectJsonContentType: true }
    );
    if (!res.ok && res.status !== 404) {
      throw new Error(`Firestore agent_memories delete failed (${res.status}).`);
    }
  },

  async listMemoriesForOwner({ firebaseIdToken, ownerUid }) {
    const cfg = getConfig();
    const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      cfg.firebaseProjectId
    )}/databases/${encodeURIComponent(cfg.firestoreDatabaseId)}/documents`;
    const res = await safeOutboundFetch(
      `${baseUrl}:runQuery`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${firebaseIdToken}`,
        },
        body: JSON.stringify({
          structuredQuery: {
            from: [{ collectionId: 'agent_memories' }],
            where: {
              fieldFilter: {
                field: { fieldPath: 'ownerUid' },
                op: 'EQUAL',
                value: { stringValue: ownerUid },
              },
            },
            limit: 100,
          },
        }),
      },
      { timeoutMs: 6000, expectJsonContentType: true }
    );
    if (!res.ok) {
      throw new Error(`Firestore agent_memories query failed (${res.status}).`);
    }
    const rows = (await res.json()) as Array<{
      document?: { fields?: Record<string, Record<string, unknown>> };
    }>;
    const out: PersistedAgentMemoryPayload[] = [];
    for (const row of rows) {
      const f = row.document?.fields;
      if (!f) continue;
      const memoryId = String(fromFirestoreValue(f.memory_id) ?? '');
      if (!memoryId) continue;
      out.push({
        memory_id: memoryId,
        owner_agent_id: String(fromFirestoreValue(f.owner_agent_id) ?? 'AGT-RES-001'),
        category: (fromFirestoreValue(f.category) as AgentMemoryCategory) ?? 'EPISODIC',
        scope: (fromFirestoreValue(f.scope) as AiMemoryRecord['scope']) ?? 'AGENT_PRIVATE',
        source_type:
          (fromFirestoreValue(f.source_type) as AiMemoryRecord['source_type']) ??
          'AGENT_OBSERVATION',
        source_ref: String(fromFirestoreValue(f.source_ref) ?? 'firestore://agent_memories'),
        source_provenance: String(
          fromFirestoreValue(f.source_provenance) ?? 'firestore_rest_rehydrated'
        ),
        classification:
          (fromFirestoreValue(f.classification) as AiMemoryRecord['classification']) ??
          'INTERNAL',
        sensitivity:
          (fromFirestoreValue(f.sensitivity) as AgentMemorySensitivity) ?? 'MEDIUM',
        namespace: String(fromFirestoreValue(f.namespace) ?? 'agent.runtime'),
        title: String(fromFirestoreValue(f.title) ?? memoryId),
        summary: String(fromFirestoreValue(f.summary) ?? ''),
        content: String(fromFirestoreValue(f.content) ?? ''),
        sanitized_preview: String(fromFirestoreValue(f.sanitized_preview) ?? ''),
        status: (fromFirestoreValue(f.status) as AiMemoryRecord['status']) ?? 'ACTIVE',
        current_version: Number(fromFirestoreValue(f.current_version) ?? 1),
        content_digest: String(fromFirestoreValue(f.content_digest) ?? ''),
        version_chain_head_digest: String(
          fromFirestoreValue(f.version_chain_head_digest) ?? ''
        ),
        trust_score: Number(fromFirestoreValue(f.trust_score) ?? 90),
        tenant_id: String(fromFirestoreValue(f.tenant_id) ?? 'default-tenant'),
        owner_actor_key: String(fromFirestoreValue(f.owner_actor_key) ?? ownerUid),
        ownerUid: String(fromFirestoreValue(f.ownerUid) ?? ownerUid),
        task_id: String(fromFirestoreValue(f.task_id) ?? '') || null,
        correlation_id: String(fromFirestoreValue(f.correlation_id) ?? '') || null,
        memory_trust_mode: 'NON_AUTHORITATIVE_CONTEXT_ONLY',
        created_by: String(fromFirestoreValue(f.created_by) ?? ownerUid),
        created_at: String(fromFirestoreValue(f.created_at) ?? new Date().toISOString()),
        updated_at: String(fromFirestoreValue(f.updated_at) ?? new Date().toISOString()),
        expires_at: String(fromFirestoreValue(f.expires_at) ?? '') || null,
        proofloop_digest: String(fromFirestoreValue(f.proofloop_digest) ?? ''),
      });
    }
    return out;
  },
};

function getTransport(): AgentMemoryFirestoreTransport {
  return customMemoryTransport ?? defaultFirestoreMemoryTransport;
}

export const MemoryRepository = {
  toPersistedPayload(
    record: AiMemoryRecord,
    ownerUid: string
  ): PersistedAgentMemoryPayload {
    return {
      memory_id: record.memory_id,
      owner_agent_id: record.owner_agent_id,
      category: record.category ?? 'EPISODIC',
      scope: record.scope,
      source_type: record.source_type,
      source_ref: record.source_ref,
      source_provenance: record.source_provenance ?? record.source_ref,
      classification: record.classification,
      sensitivity: record.sensitivity ?? 'MEDIUM',
      namespace: record.namespace,
      title: record.title,
      summary: record.summary ?? record.sanitized_preview,
      content: record.content,
      sanitized_preview: record.sanitized_preview,
      status: record.status,
      current_version: record.current_version,
      content_digest: record.content_digest,
      version_chain_head_digest: record.version_chain_head_digest,
      trust_score: record.trust_score,
      tenant_id: record.tenant_id ?? 'default-tenant',
      owner_actor_key: record.owner_actor_key ?? ownerUid,
      ownerUid,
      task_id: record.task_id ?? null,
      correlation_id: record.correlation_id ?? null,
      memory_trust_mode: 'NON_AUTHORITATIVE_CONTEXT_ONLY',
      created_by: record.created_by,
      created_at: record.created_at,
      updated_at: record.updated_at,
      expires_at: record.expires_at,
      proofloop_digest: record.proofloop_digest,
    };
  },

  async syncRecordIfAuthenticated(
    store: TrustFabricStore,
    record: AiMemoryRecord,
    ownerUid: string,
    firebaseIdToken?: string | null,
    isUpdate = false
  ): Promise<{ persistedToFirestore: boolean; scope: AgentMemoryPersistenceScope }> {
    if (!firebaseIdToken || !firebaseIdToken.trim()) {
      return {
        persistedToFirestore: false,
        scope: 'PROCESS_LOCAL_RAM',
      };
    }

    try {
      await getTransport().upsertMemory(
        this.toPersistedPayload(record, ownerUid),
        firebaseIdToken.trim(),
        isUpdate
      );
      record.persistence_scope = 'FIRESTORE_OPERATOR_REST';
      store.agentMemoryPersistenceMode = 'FIRESTORE_OPERATOR_REST';
      store.agentMemoryLastPersistenceSyncAt = new Date().toISOString();
      store.agentMemoryFirestoreError = null;
      return {
        persistedToFirestore: true,
        scope: 'FIRESTORE_OPERATOR_REST',
      };
    } catch (err) {
      store.agentMemoryFirestoreError =
        err instanceof Error ? err.message : 'Firestore REST sync unavailable';
      return {
        persistedToFirestore: false,
        scope: 'PROCESS_LOCAL_RAM',
      };
    }
  },

  async rehydrateFromFirestore(
    store: TrustFabricStore,
    ownerUid: string,
    firebaseIdToken: string
  ): Promise<{ loadedCount: number; scope: AgentMemoryPersistenceScope }> {
    const items = await getTransport().listMemoriesForOwner({
      firebaseIdToken,
      ownerUid,
    });
    let loadedCount = 0;
    for (const item of items) {
      if (store.aiMemoryRecords.some((m) => m.memory_id === item.memory_id)) {
        continue;
      }
      store.aiMemoryRecords.unshift({
        memory_id: item.memory_id,
        owner_agent_id: item.owner_agent_id,
        scope: item.scope,
        source_type: item.source_type,
        source_ref: item.source_ref,
        source_provenance: item.source_provenance,
        classification: item.classification,
        sensitivity: item.sensitivity,
        namespace: item.namespace,
        title: item.title,
        summary: item.summary,
        status: item.status,
        current_version: item.current_version,
        content: item.content,
        sanitized_preview: item.sanitized_preview,
        content_digest: item.content_digest,
        version_chain_head_digest: item.version_chain_head_digest,
        trust_score: item.trust_score,
        poisoning_detected: false,
        poisoning_categories: [],
        tamper_detected: false,
        created_at: item.created_at,
        created_by: item.created_by,
        updated_at: item.updated_at,
        expires_at: item.expires_at,
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        delegation_id_required: true,
        versions: [
          {
            version_number: item.current_version,
            content: item.content,
            sanitized_preview: item.sanitized_preview,
            content_digest: item.content_digest,
            previous_version_digest: null,
            version_digest: item.version_chain_head_digest,
            actor: item.created_by,
            source_type: item.source_type,
            reason: 'Rehydrated from Firestore agent_memories',
            created_at: item.created_at,
            verified: true,
            rollback_from_version: null,
          },
        ],
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: item.proofloop_digest,
        phantom_incident_id: null,
        persistence_scope: 'FIRESTORE_OPERATOR_REST',
        is_synthetic_demo: false,
        category: item.category,
        tenant_id: item.tenant_id,
        owner_actor_key: item.owner_actor_key,
        task_id: item.task_id,
        correlation_id: item.correlation_id,
        memory_trust_mode: 'NON_AUTHORITATIVE_CONTEXT_ONLY',
      });
      loadedCount += 1;
    }
    store.agentMemoryPersistenceMode = 'FIRESTORE_OPERATOR_REST';
    store.agentMemoryLastPersistenceSyncAt = new Date().toISOString();
    return {
      loadedCount,
      scope: 'FIRESTORE_OPERATOR_REST',
    };
  },

  async deleteMemory(
    store: TrustFabricStore,
    memoryId: string,
    firebaseIdToken?: string | null
  ): Promise<boolean> {
    const idx = store.aiMemoryRecords.findIndex((m) => m.memory_id === memoryId);
    if (idx === -1) return false;
    store.aiMemoryRecords.splice(idx, 1);

    if (firebaseIdToken && firebaseIdToken.trim()) {
      try {
        await getTransport().deleteMemory(memoryId, firebaseIdToken.trim());
      } catch {
        // Local state already removed cleanly
      }
    }
    return true;
  },

  purgeExpired(store: TrustFabricStore, nowMs = Date.now()): number {
    const before = store.aiMemoryRecords.length;
    store.aiMemoryRecords = store.aiMemoryRecords.filter((rec) => {
      if (rec.status === 'EXPIRED') return false;
      if (rec.expires_at) {
        const expMs = Date.parse(rec.expires_at);
        if (Number.isFinite(expMs) && expMs <= nowMs) {
          return false;
        }
      }
      return true;
    });
    return Math.max(0, before - store.aiMemoryRecords.length);
  },

  enforceCapacityLimit(
    store: TrustFabricStore,
    agentId: string,
    tenantId: string,
    ownerActorKey: string
  ): number {
    const matching = store.aiMemoryRecords.filter(
      (r) =>
        r.owner_agent_id === agentId &&
        (r.tenant_id ?? 'default-tenant') === tenantId &&
        (r.owner_actor_key ?? '') === ownerActorKey &&
        r.status === 'ACTIVE'
    );
    if (matching.length <= MAX_MEMORIES_PER_AGENT_USER) return 0;

    // Sort oldest WORKING first, then oldest records overall
    const sorted = [...matching].sort((a, b) => {
      const aWorking = (a.category ?? 'EPISODIC') === 'WORKING' ? 0 : 1;
      const bWorking = (b.category ?? 'EPISODIC') === 'WORKING' ? 0 : 1;
      if (aWorking !== bWorking) return aWorking - bWorking;
      return Date.parse(a.updated_at) - Date.parse(b.updated_at);
    });

    const excess = sorted.slice(0, matching.length - MAX_MEMORIES_PER_AGENT_USER);
    const excessIds = new Set(excess.map((r) => r.memory_id));
    store.aiMemoryRecords = store.aiMemoryRecords.filter(
      (r) => !excessIds.has(r.memory_id)
    );
    return excess.length;
  },
};
