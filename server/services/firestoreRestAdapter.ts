import { getConfig } from '../config.ts';
import { safeOutboundFetch } from '../security/outboundGuard.ts';
import type {
  AccessRequestRecord,
  AuditRecord,
  DataEventRecord,
  IngestExportRecord,
  IngestNonceRecord,
  IngestReplayRecord,
} from '../types.ts';

const MAX_FIRESTORE_DOC_BYTES = 900_000;

export interface FirestoreRestCommitBundle {
  ownerUid: string;
  firebaseIdToken: string;
  replayRecord: IngestReplayRecord;
  nonceRecord: IngestNonceRecord;
  exportEvent: IngestExportRecord;
  dataEvent: DataEventRecord | null;
  accessRequest: AccessRequestRecord;
  auditRecord: AuditRecord;
}

type FsValue =
  | { stringValue: string }
  | { integerValue: string }
  | { booleanValue: boolean }
  | { mapValue: { fields: Record<string, FsValue> } };

function toFsValue(val: unknown): FsValue {
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number' && Number.isInteger(val)) {
    return { integerValue: String(val) };
  }
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    const fields: Record<string, FsValue> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (v !== undefined) {
        fields[k] = toFsValue(v);
      }
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val ?? '') };
}

function docName(
  projectId: string,
  databaseId: string,
  collectionPath: string,
  docId: string
): string {
  return `projects/${projectId}/databases/${databaseId}/documents/${collectionPath}/${docId}`;
}

export async function commitIngestBundleToFirestoreRest(
  bundle: FirestoreRestCommitBundle
): Promise<void> {
  const cfg = getConfig();
  const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    cfg.firebaseProjectId
  )}/databases/${encodeURIComponent(cfg.firestoreDatabaseId)}/documents`;

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${bundle.firebaseIdToken}`,
  };

  // Enforce 1 MiB Firestore document safety ceiling prior to commit
  const approxDocSize = Buffer.byteLength(
    JSON.stringify(bundle.exportEvent),
    'utf8'
  );
  if (approxDocSize > MAX_FIRESTORE_DOC_BYTES) {
    throw new Error('Firestore document size ceiling exceeded.');
  }

  // 1. Begin Firestore read-write transaction
  const beginRes = await safeOutboundFetch(
    `${baseUrl}:beginTransaction`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ options: { readWrite: {} } }),
    },
    { timeoutMs: 5000, expectJsonContentType: true }
  );
  if (!beginRes.ok) {
    throw new Error(`Firestore beginTransaction failed (${beginRes.status}).`);
  }
  const { transaction } = (await beginRes.json()) as { transaction?: string };
  if (!transaction) {
    throw new Error('Firestore beginTransaction returned no transaction token.');
  }

  const writes: Array<Record<string, unknown>> = [];

  // Only create ingest_requests & ingest_nonces if preconditions didn't already exist
  if (
    bundle.exportEvent.error_code !== 'DUPLICATE_REQUEST_ID' &&
    bundle.exportEvent.error_code !== 'REPLAYED_NONCE'
  ) {
    writes.push({
      update: {
        name: docName(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'ingest_requests',
          bundle.replayRecord.request_id
        ),
        fields: {
          request_id: toFsValue(bundle.replayRecord.request_id),
          nonce: toFsValue(bundle.replayRecord.nonce),
          agent_id: toFsValue(bundle.replayRecord.agent_id),
          destination_id: toFsValue(bundle.replayRecord.destination_id),
          decision: toFsValue(bundle.replayRecord.decision),
          payload_sha256: toFsValue(bundle.replayRecord.payload_sha256),
          payload_bytes: toFsValue(bundle.replayRecord.payload_bytes),
          ownerUid: toFsValue(bundle.ownerUid),
        },
      },
      currentDocument: { exists: false },
      updateTransforms: [
        { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
      ],
    });

    writes.push({
      update: {
        name: docName(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'ingest_nonces',
          bundle.nonceRecord.nonce_key
        ),
        fields: {
          nonce_key: toFsValue(bundle.nonceRecord.nonce_key),
          agent_id: toFsValue(bundle.nonceRecord.agent_id),
          nonce: toFsValue(bundle.nonceRecord.nonce),
          request_id: toFsValue(bundle.nonceRecord.request_id),
          ownerUid: toFsValue(bundle.ownerUid),
        },
      },
      currentDocument: { exists: false },
      updateTransforms: [
        { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
      ],
    });
  }

  writes.push({
    update: {
      name: docName(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'ingest_exports',
        bundle.exportEvent.event_id
      ),
      fields: {
        event_id: toFsValue(bundle.exportEvent.event_id),
        request_id: toFsValue(bundle.exportEvent.request_id),
        agent_id: toFsValue(bundle.exportEvent.agent_id),
        destination_id: toFsValue(bundle.exportEvent.destination_id),
        resource_code: toFsValue(bundle.exportEvent.resource_code),
        data_classification: toFsValue(bundle.exportEvent.data_classification),
        decision: toFsValue(bundle.exportEvent.decision),
        error_code: toFsValue(bundle.exportEvent.error_code),
        reason: toFsValue(bundle.exportEvent.reason.slice(0, 500)),
        payload_sha256: toFsValue(bundle.exportEvent.payload_sha256),
        payload_bytes: toFsValue(bundle.exportEvent.payload_bytes),
        payload_stored: toFsValue(bundle.exportEvent.payload_stored),
        audit_record_id: toFsValue(bundle.exportEvent.audit_record_id),
        audit_sha256: toFsValue(bundle.exportEvent.audit_sha256),
        ownerUid: toFsValue(bundle.ownerUid),
      },
    },
    currentDocument: { exists: false },
    updateTransforms: [
      { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
    ],
  });

  writes.push({
    update: {
      name: docName(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'audit_records',
        bundle.auditRecord.id
      ),
      fields: {
        id: toFsValue(bundle.auditRecord.id),
        request_id: toFsValue(bundle.auditRecord.request_id ?? ''),
        event_type: toFsValue(bundle.auditRecord.event_type.slice(0, 160)),
        agent_id: toFsValue(bundle.auditRecord.agent_id.slice(0, 64)),
        agent_name: toFsValue(bundle.auditRecord.agent_name.slice(0, 120)),
        resource_name: toFsValue(bundle.auditRecord.resource_name.slice(0, 160)),
        decision: toFsValue(bundle.auditRecord.decision),
        severity: toFsValue(bundle.auditRecord.severity),
        policy_id: toFsValue(bundle.auditRecord.policy_id.slice(0, 64)),
        summary: toFsValue(bundle.auditRecord.summary.slice(0, 500)),
        payload: toFsValue(bundle.auditRecord.payload),
        sha256_hash: toFsValue(bundle.auditRecord.sha256_hash),
        prev_hash: toFsValue(bundle.auditRecord.prev_hash),
        ownerUid: toFsValue(bundle.ownerUid),
      },
    },
    currentDocument: { exists: false },
    updateTransforms: [
      { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
    ],
  });

  if (bundle.dataEvent) {
    writes.push({
      update: {
        name: docName(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'data_events',
          bundle.dataEvent.id
        ),
        fields: {
          id: toFsValue(bundle.dataEvent.id),
          request_id: toFsValue(bundle.dataEvent.request_id),
          agent_id: toFsValue(bundle.dataEvent.agent_id ?? ''),
          agent_name: toFsValue(bundle.dataEvent.agent_name.slice(0, 120)),
          source_resource: toFsValue(bundle.dataEvent.source_resource.slice(0, 80)),
          destination: toFsValue((bundle.dataEvent.destination ?? '').slice(0, 160)),
          action: toFsValue(bundle.dataEvent.action),
          classification: toFsValue(bundle.dataEvent.classification),
          policy_result: toFsValue(bundle.dataEvent.policy_result.slice(0, 80)),
          decision: toFsValue(bundle.dataEvent.decision),
          risk_signal: toFsValue((bundle.dataEvent.risk_signal ?? '').slice(0, 255)),
          interrupted: toFsValue(bundle.dataEvent.interrupted),
          ownerUid: toFsValue(bundle.ownerUid),
        },
      },
      currentDocument: { exists: false },
      updateTransforms: [
        { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
      ],
    });
  }

  const commitRes = await safeOutboundFetch(
    `${baseUrl}:commit`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ transaction, writes }),
    },
    { timeoutMs: 5000, expectJsonContentType: true }
  );
  if (!commitRes.ok) {
    throw new Error(`Firestore transaction commit failed (${commitRes.status}).`);
  }
}
