import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AccessRequestRecord,
  AuditRecord,
  DataEventRecord,
  DecisionType,
  IngestExportRecord,
  OracleEvidenceRecord,
  OracleEvidenceType,
  OraclePersistenceScope,
  OracleProvenanceCategory,
  OracleRetentionClassification,
  OracleSourceModule,
  OracleStatistics,
  ProofLoopVerificationRecord,
  ThreatEventRecord,
  ThreatIncidentRecord,
} from '../../types.ts';
import {
  OracleAuditLedger,
  computeOracleEvidenceDigest,
  runSerializedOracleAppend,
} from './oracleAuditLedger.ts';
import { OracleComplianceService } from './oracleComplianceService.ts';
import { OracleCorrelationEngine } from './oracleCorrelationEngine.ts';
import {
  OracleEvidenceRepository,
  sanitizeOracleMetadata,
} from './oracleEvidenceRepository.ts';
import { OracleExportService } from './oracleExportService.ts';
import { OracleForensicService } from './oracleForensicService.ts';
import {
  ORACLE_INTEGRITY_DISCLAIMER,
  OracleIntegrityService,
} from './oracleIntegrityService.ts';
import { OracleProvenanceService } from './oracleProvenanceService.ts';

function genEvidenceId(): string {
  return `OEV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export interface IndexEvidenceInput {
  evidence_id?: string;
  evidence_type: OracleEvidenceType;
  source_module: OracleSourceModule;
  source_record_id: string;
  request_id?: string | null;
  agent_id?: string | null;
  resource_id?: string | null;
  event_timestamp?: string;
  provenance_category?: OracleProvenanceCategory;
  provenance_reference?: string;
  source_digest?: string | null;
  decision?: DecisionType | null;
  severity?: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  retention_classification?: OracleRetentionClassification;
  proofloop_verification_id?: string | null;
  proofloop_status?: ProofLoopVerificationRecord['verification_status'] | null;
  audit_record_id?: string | null;
  incident_id?: string | null;
  summary: string;
  metadata?: Record<string, unknown>;
  is_synthetic_demo?: boolean;
  actor_reference?: string;
  persistence_scope?: OraclePersistenceScope;
}

export const OracleZeroService = {
  /**
   * Synchronously indexes an evidence record and appends a linked sequential entry
   * to the ORACLE ZERO SHA-256 ledger.
   * Never modifies Gateway decisions, permissions, credentials, or PROOFLOOP outcomes.
   */
  indexEvidenceSync(
    store: TrustFabricStore,
    input: IndexEvidenceInput
  ): {
    evidence: OracleEvidenceRecord;
    ledger_entry: ReturnType<typeof OracleAuditLedger.appendEntrySync>;
  } {
    const nowIso = new Date().toISOString();
    const isSynthetic = Boolean(input.is_synthetic_demo);

    // Stage 3A: Strict pre-acceptance timestamp validation (fail-closed)
    if (input.event_timestamp !== undefined) {
      const parsedMs = Date.parse(input.event_timestamp);
      if (!Number.isFinite(parsedMs)) {
        throw new Error(
          `Invalid evidence event_timestamp '${String(input.event_timestamp)}'.`
        );
      }
    }
    if (
      input.source_digest !== undefined &&
      input.source_digest !== null &&
      !/^[a-f0-9]{64}$/.test(input.source_digest)
    ) {
      throw new Error('Invalid source_digest format: expected 64-char lowercase hex SHA-256.');
    }

    // Enforce honest provenance classification: synthetic demo data can NEVER be ORIGINAL_SOURCE_EVIDENCE or LIVE_BACKEND_EVIDENCE
    let provenanceCategory: OracleProvenanceCategory =
      input.provenance_category ??
      (isSynthetic ? 'SYNTHETIC_DEMO_EVIDENCE' : 'ORIGINAL_SOURCE_EVIDENCE');
    if (
      isSynthetic &&
      (provenanceCategory === 'ORIGINAL_SOURCE_EVIDENCE' ||
        provenanceCategory === 'LIVE_BACKEND_EVIDENCE')
    ) {
      provenanceCategory = 'SYNTHETIC_DEMO_EVIDENCE';
    }

    const retention: OracleRetentionClassification =
      input.retention_classification ??
      (isSynthetic
        ? 'DEMO_EPHEMERAL'
        : input.severity === 'CRITICAL' || input.severity === 'HIGH'
        ? 'FORENSIC_CRITICAL'
        : 'REGULATED_SECURITY');

    const evidenceId = input.evidence_id ?? genEvidenceId();
    const prevDigest = OracleEvidenceRepository.latestEvidenceDigest(store);
    const sanitizedMeta = sanitizeOracleMetadata(input.metadata);
    const scope: OraclePersistenceScope =
      input.persistence_scope ?? 'PROCESS_LOCAL_RAM';

    const core = {
      evidence_id: evidenceId,
      evidence_type: input.evidence_type,
      source_module: input.source_module,
      source_record_id: input.source_record_id,
      request_id: input.request_id ?? null,
      agent_id: input.agent_id ?? null,
      resource_id: input.resource_id ?? null,
      event_timestamp: input.event_timestamp ?? nowIso,
      recorded_timestamp: nowIso,
      provenance_category: provenanceCategory,
      provenance_reference:
        input.provenance_reference ??
        `${input.source_module}:${input.evidence_type}:${input.source_record_id}`,
      source_digest: input.source_digest ?? null,
      previous_evidence_digest: prevDigest,
      retention_classification: retention,
      decision: input.decision ?? null,
      severity: input.severity ?? 'INFO',
      proofloop_verification_id: input.proofloop_verification_id ?? null,
      proofloop_status: input.proofloop_status ?? null,
      audit_record_id: input.audit_record_id ?? null,
      incident_id: input.incident_id ?? null,
      summary: input.summary.slice(0, 500),
      metadata: sanitizedMeta,
      is_synthetic_demo: isSynthetic,
    };

    const digest = computeOracleEvidenceDigest(core);
    const evidenceStatus: OracleEvidenceRecord['evidence_status'] =
      input.proofloop_status === 'VERIFIED'
        ? 'VERIFIED'
        : input.proofloop_status === 'VERIFICATION_FAILED' ||
          input.proofloop_status === 'INTEGRITY_ERROR'
        ? 'FLAGGED'
        : input.proofloop_status === 'VERIFICATION_INCOMPLETE'
        ? 'INCOMPLETE'
        : 'INDEXED';

    const record: OracleEvidenceRecord = {
      ...core,
      evidence_status: evidenceStatus,
      evidence_digest: digest,
      integrity_status: 'INTACT',
      persistence_scope: scope,
      exported_count: 0,
      last_verified_at: null,
    };

    OracleEvidenceRepository.appendEvidence(store, record);

    const ledgerEntry = OracleAuditLedger.appendEntrySync(store, {
      evidence_id: record.evidence_id,
      event_type: `${record.source_module}_${record.evidence_type}`,
      source_module: record.source_module,
      event_timestamp: record.event_timestamp,
      recorded_timestamp: record.recorded_timestamp,
      actor_reference:
        input.actor_reference ?? record.agent_id ?? 'system-security-engine',
      request_reference: record.request_id,
      evidence_digest: record.evidence_digest,
      persistence_scope: scope,
      is_synthetic_demo: isSynthetic,
    });

    return { evidence: record, ledger_entry: ledgerEntry };
  },

  /**
   * Concurrency-safe async indexing serialized per store to prevent sequence/hash races.
   */
  indexEvidenceAsync(
    store: TrustFabricStore,
    input: IndexEvidenceInput
  ): Promise<{
    evidence: OracleEvidenceRecord;
    ledger_entry: ReturnType<typeof OracleAuditLedger.appendEntrySync>;
  }> {
    return runSerializedOracleAppend(store, () =>
      this.indexEvidenceSync(store, input)
    );
  },

  /**
   * Automatically indexes correlated evidence from a completed Security Gateway transaction.
   * Preserves original source record IDs and digests across Gateway, DATASHADOW, PHANTOMNET, PROOFLOOP, and AuditService.
   */
  indexGatewayTransaction(
    store: TrustFabricStore,
    params: {
      accessRequest: AccessRequestRecord;
      auditRecord: AuditRecord;
      dataEvent: DataEventRecord | null;
      proofLoopRecord: ProofLoopVerificationRecord;
      threatEvents: ThreatEventRecord[];
      incidents: ThreatIncidentRecord[];
      isSyntheticDemo: boolean;
    }
  ): OracleEvidenceRecord[] {
    const created: OracleEvidenceRecord[] = [];
    const {
      accessRequest,
      auditRecord,
      dataEvent,
      proofLoopRecord,
      threatEvents,
      incidents,
      isSyntheticDemo,
    } = params;

    const agentId =
      accessRequest.authenticated_agent_id ?? accessRequest.claimed_agent_id;
    const primaryIncidentId = incidents[0]?.incident_id ?? null;

    // 1. Security Gateway Access Decision Evidence
    if (
      !OracleEvidenceRepository.findBySourceRecord(
        store,
        'SECURITY_GATEWAY',
        accessRequest.request_id,
        'ACCESS_DECISION'
      )
    ) {
      created.push(
        this.indexEvidenceSync(store, {
          evidence_type: 'ACCESS_DECISION',
          source_module: 'SECURITY_GATEWAY',
          source_record_id: accessRequest.request_id,
          request_id: accessRequest.request_id,
          agent_id: agentId,
          resource_id: accessRequest.resource_code,
          event_timestamp: accessRequest.created_at,
          provenance_category: isSyntheticDemo
            ? 'SYNTHETIC_DEMO_EVIDENCE'
            : 'ORIGINAL_SOURCE_EVIDENCE',
          provenance_reference: `SECURITY_GATEWAY:access_request:${accessRequest.request_id}`,
          source_digest: auditRecord.sha256_hash,
          decision: accessRequest.decision,
          severity:
            accessRequest.risk_level === 'CRITICAL'
              ? 'CRITICAL'
              : accessRequest.risk_level === 'HIGH'
              ? 'HIGH'
              : accessRequest.decision === 'DENY'
              ? 'MEDIUM'
              : 'INFO',
          proofloop_verification_id: proofLoopRecord.verification_id,
          proofloop_status: proofLoopRecord.verification_status,
          audit_record_id: auditRecord.id,
          incident_id: primaryIncidentId,
          summary: `Gateway ${accessRequest.decision} for ${agentId} → ${accessRequest.action.toUpperCase()} ${accessRequest.resource_code}: ${accessRequest.reason}`,
          metadata: {
            action: accessRequest.action,
            destination: accessRequest.destination,
            risk_level: accessRequest.risk_level,
            claimed_agent_id: accessRequest.claimed_agent_id,
            authenticated_agent_id: accessRequest.authenticated_agent_id,
          },
          is_synthetic_demo: isSyntheticDemo,
        }).evidence
      );
    }

    // 2. DATASHADOW Data Movement Evidence (when present)
    if (
      dataEvent &&
      !OracleEvidenceRepository.findBySourceRecord(
        store,
        'DATASHADOW',
        dataEvent.id,
        'DATA_MOVEMENT_EVIDENCE'
      )
    ) {
      created.push(
        this.indexEvidenceSync(store, {
          evidence_type: 'DATA_MOVEMENT_EVIDENCE',
          source_module: 'DATASHADOW',
          source_record_id: dataEvent.id,
          request_id: dataEvent.request_id,
          agent_id: dataEvent.agent_id ?? agentId,
          resource_id: dataEvent.source_resource,
          event_timestamp: dataEvent.created_at,
          provenance_category: isSyntheticDemo
            ? 'SYNTHETIC_DEMO_EVIDENCE'
            : 'ORIGINAL_SOURCE_EVIDENCE',
          provenance_reference: `DATASHADOW:data_event:${dataEvent.id}`,
          decision: dataEvent.decision,
          severity: dataEvent.interrupted ? 'HIGH' : 'INFO',
          proofloop_verification_id: proofLoopRecord.verification_id,
          proofloop_status: proofLoopRecord.verification_status,
          audit_record_id: auditRecord.id,
          incident_id: primaryIncidentId,
          summary: `DATASHADOW ${dataEvent.decision} (${dataEvent.classification}) on ${dataEvent.source_resource} [${dataEvent.policy_result}]`,
          metadata: {
            classification: dataEvent.classification,
            destination: dataEvent.destination,
            policy_result: dataEvent.policy_result,
            interrupted: dataEvent.interrupted,
            risk_signal: dataEvent.risk_signal,
          },
          is_synthetic_demo: isSyntheticDemo,
        }).evidence
      );
    }

    // 3. PHANTOMNET Threat Signals & Incidents (when present)
    for (const te of threatEvents) {
      if (
        !OracleEvidenceRepository.findBySourceRecord(
          store,
          'PHANTOMNET',
          te.event_id,
          'THREAT_SIGNAL'
        )
      ) {
        created.push(
          this.indexEvidenceSync(store, {
            evidence_type: 'THREAT_SIGNAL',
            source_module: 'PHANTOMNET',
            source_record_id: te.event_id,
            request_id: te.request_id,
            agent_id: te.agent_id,
            resource_id: te.resource_code,
            event_timestamp: te.created_at,
            provenance_category: isSyntheticDemo
              ? 'SYNTHETIC_DEMO_EVIDENCE'
              : 'ORIGINAL_SOURCE_EVIDENCE',
            provenance_reference: `PHANTOMNET:threat_event:${te.event_id}`,
            decision: 'DENY',
            severity:
              te.raw_severity === 'CRITICAL'
                ? 'CRITICAL'
                : te.raw_severity === 'HIGH'
                ? 'HIGH'
                : te.raw_severity === 'MEDIUM'
                ? 'MEDIUM'
                : 'LOW',
            proofloop_verification_id: proofLoopRecord.verification_id,
            proofloop_status: proofLoopRecord.verification_status,
            audit_record_id: auditRecord.id,
            incident_id: primaryIncidentId,
            summary: `PHANTOMNET ${te.raw_severity} signal ${te.signal_type}: ${te.description}`,
            metadata: {
              signal_type: te.signal_type,
              weight: te.base_weight,
            },
            is_synthetic_demo: isSyntheticDemo,
          }).evidence
        );
      }
    }

    for (const inc of incidents) {
      if (
        !OracleEvidenceRepository.findBySourceRecord(
          store,
          'PHANTOMNET',
          inc.incident_id,
          'SECURITY_INCIDENT'
        )
      ) {
        created.push(
          this.indexEvidenceSync(store, {
            evidence_type: 'SECURITY_INCIDENT',
            source_module: 'PHANTOMNET',
            source_record_id: inc.incident_id,
            request_id: accessRequest.request_id,
            agent_id: inc.agent_id,
            resource_id: accessRequest.resource_code,
            event_timestamp: inc.created_at,
            provenance_category: isSyntheticDemo
              ? 'SYNTHETIC_DEMO_EVIDENCE'
              : 'CORRELATED_EVIDENCE',
            provenance_reference: `PHANTOMNET:incident:${inc.incident_id}`,
            decision: 'DENY',
            severity:
              inc.severity === 'CRITICAL'
                ? 'CRITICAL'
                : inc.severity === 'HIGH'
                ? 'HIGH'
                : 'MEDIUM',
            proofloop_verification_id: proofLoopRecord.verification_id,
            proofloop_status: proofLoopRecord.verification_status,
            audit_record_id: auditRecord.id,
            incident_id: inc.incident_id,
            summary: `PHANTOMNET incident '${inc.title}' (${inc.severity}, status ${inc.status})`,
            metadata: {
              incident_status: inc.status,
              incident_type: inc.incident_type,
            },
            is_synthetic_demo: isSyntheticDemo,
          }).evidence
        );
      }
    }

    // 4. PROOFLOOP Independent Verification Record
    created.push(
      ...this.indexProofLoopRecordIfMissing(store, proofLoopRecord, primaryIncidentId)
    );

    // 5. AuditService SHA-256 Record
    if (
      !OracleEvidenceRepository.findBySourceRecord(
        store,
        'ORACLE_ZERO',
        auditRecord.id,
        'AUDIT_RECORD'
      )
    ) {
      created.push(
        this.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: auditRecord.id,
          request_id: auditRecord.request_id,
          agent_id: auditRecord.agent_id ?? agentId,
          resource_id: accessRequest.resource_code,
          event_timestamp: auditRecord.created_at,
          provenance_category: isSyntheticDemo
            ? 'SYNTHETIC_DEMO_EVIDENCE'
            : 'ORIGINAL_SOURCE_EVIDENCE',
          provenance_reference: `AUDIT_SERVICE:audit_record:${auditRecord.id}`,
          source_digest: auditRecord.sha256_hash,
          decision: auditRecord.decision,
          severity:
            auditRecord.severity === 'CRITICAL'
              ? 'CRITICAL'
              : auditRecord.severity === 'WARNING'
              ? 'HIGH'
              : 'INFO',
          proofloop_verification_id: proofLoopRecord.verification_id,
          proofloop_status: proofLoopRecord.verification_status,
          audit_record_id: auditRecord.id,
          incident_id: primaryIncidentId,
          summary: `AuditService SHA-256 entry ${auditRecord.id}: ${auditRecord.summary}`,
          metadata: {
            event_type: auditRecord.event_type,
            policy_id: auditRecord.policy_id,
            prev_hash: auditRecord.prev_hash,
          },
          is_synthetic_demo: isSyntheticDemo,
        }).evidence
      );
    }

    return created;
  },

  /**
   * Automatically indexes correlated evidence from a Secure Data Receiver (Phase 4A) transaction.
   */
  indexSecureIngestTransaction(
    store: TrustFabricStore,
    params: {
      exportEvent: IngestExportRecord;
      auditRecord: AuditRecord;
      proofLoopRecord: ProofLoopVerificationRecord;
    }
  ): OracleEvidenceRecord[] {
    const created: OracleEvidenceRecord[] = [];
    const { exportEvent, auditRecord, proofLoopRecord } = params;

    const relatedThreatEvents = store.phantomThreatEvents.filter(
      (te) => te.request_id === exportEvent.request_id
    );
    const relatedThreatIds = new Set(relatedThreatEvents.map((te) => te.event_id));
    const relatedIncidents = store.phantomIncidents.filter((inc) =>
      inc.related_event_ids.some((eid) => relatedThreatIds.has(eid))
    );
    const primaryIncidentId = relatedIncidents[0]?.incident_id ?? null;

    if (
      !OracleEvidenceRepository.findBySourceRecord(
        store,
        'SECURE_DATA_RECEIVER',
        exportEvent.event_id,
        'EXPORT_EVIDENCE'
      )
    ) {
      created.push(
        this.indexEvidenceSync(store, {
          evidence_type: 'EXPORT_EVIDENCE',
          source_module: 'SECURE_DATA_RECEIVER',
          source_record_id: exportEvent.event_id,
          request_id: exportEvent.request_id,
          agent_id: exportEvent.agent_id,
          resource_id: exportEvent.resource_code || null,
          event_timestamp: exportEvent.created_at,
          provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
          provenance_reference: `SECURE_DATA_RECEIVER:ingest_export:${exportEvent.event_id}`,
          source_digest: exportEvent.payload_sha256,
          decision: exportEvent.decision,
          severity:
            exportEvent.decision === 'DENY'
              ? exportEvent.data_classification === 'CONFIDENTIAL'
                ? 'CRITICAL'
                : 'HIGH'
              : 'INFO',
          proofloop_verification_id: proofLoopRecord.verification_id,
          proofloop_status: proofLoopRecord.verification_status,
          audit_record_id: auditRecord.id,
          incident_id: primaryIncidentId,
          summary: `Secure Data Receiver ${exportEvent.decision} (${exportEvent.data_classification}) to '${exportEvent.destination_id}': ${exportEvent.reason}`,
          metadata: {
            destination_id: exportEvent.destination_id,
            data_classification: exportEvent.data_classification,
            error_code: exportEvent.error_code,
            payload_bytes: exportEvent.payload_bytes,
            payload_stored: false,
          },
          is_synthetic_demo: false,
        }).evidence
      );
    }

    for (const te of relatedThreatEvents) {
      if (
        !OracleEvidenceRepository.findBySourceRecord(
          store,
          'PHANTOMNET',
          te.event_id,
          'THREAT_SIGNAL'
        )
      ) {
        created.push(
          this.indexEvidenceSync(store, {
            evidence_type: 'THREAT_SIGNAL',
            source_module: 'PHANTOMNET',
            source_record_id: te.event_id,
            request_id: te.request_id,
            agent_id: te.agent_id,
            resource_id: te.resource_code,
            event_timestamp: te.created_at,
            provenance_category: te.is_demo_data
              ? 'SYNTHETIC_DEMO_EVIDENCE'
              : 'ORIGINAL_SOURCE_EVIDENCE',
            provenance_reference: `PHANTOMNET:threat_event:${te.event_id}`,
            decision: 'DENY',
            severity:
              te.raw_severity === 'CRITICAL'
                ? 'CRITICAL'
                : te.raw_severity === 'HIGH'
                ? 'HIGH'
                : te.raw_severity === 'MEDIUM'
                ? 'MEDIUM'
                : 'LOW',
            proofloop_verification_id: proofLoopRecord.verification_id,
            proofloop_status: proofLoopRecord.verification_status,
            audit_record_id: auditRecord.id,
            incident_id: primaryIncidentId,
            summary: `PHANTOMNET ${te.raw_severity} signal ${te.signal_type}: ${te.description}`,
            metadata: {
              signal_type: te.signal_type,
              weight: te.base_weight,
            },
            is_synthetic_demo: te.is_demo_data,
          }).evidence
        );
      }
    }

    for (const inc of relatedIncidents) {
      if (
        !OracleEvidenceRepository.findBySourceRecord(
          store,
          'PHANTOMNET',
          inc.incident_id,
          'SECURITY_INCIDENT'
        )
      ) {
        created.push(
          this.indexEvidenceSync(store, {
            evidence_type: 'SECURITY_INCIDENT',
            source_module: 'PHANTOMNET',
            source_record_id: inc.incident_id,
            request_id: exportEvent.request_id,
            agent_id: inc.agent_id,
            resource_id: exportEvent.resource_code || null,
            event_timestamp: inc.created_at,
            provenance_category: inc.is_demo_data
              ? 'SYNTHETIC_DEMO_EVIDENCE'
              : 'CORRELATED_EVIDENCE',
            provenance_reference: `PHANTOMNET:incident:${inc.incident_id}`,
            decision: 'DENY',
            severity:
              inc.severity === 'CRITICAL'
                ? 'CRITICAL'
                : inc.severity === 'HIGH'
                ? 'HIGH'
                : 'MEDIUM',
            proofloop_verification_id: proofLoopRecord.verification_id,
            proofloop_status: proofLoopRecord.verification_status,
            audit_record_id: auditRecord.id,
            incident_id: inc.incident_id,
            summary: `PHANTOMNET incident '${inc.title}' (${inc.severity}, status ${inc.status})`,
            metadata: {
              incident_status: inc.status,
              incident_type: inc.incident_type,
            },
            is_synthetic_demo: inc.is_demo_data,
          }).evidence
        );
      }
    }

    created.push(
      ...this.indexProofLoopRecordIfMissing(
        store,
        proofLoopRecord,
        primaryIncidentId
      )
    );

    if (
      !OracleEvidenceRepository.findBySourceRecord(
        store,
        'ORACLE_ZERO',
        auditRecord.id,
        'AUDIT_RECORD'
      )
    ) {
      created.push(
        this.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'ORACLE_ZERO',
          source_record_id: auditRecord.id,
          request_id: auditRecord.request_id,
          agent_id: auditRecord.agent_id,
          resource_id: auditRecord.resource_name,
          event_timestamp: auditRecord.created_at,
          provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
          provenance_reference: `AUDIT_SERVICE:audit_record:${auditRecord.id}`,
          source_digest: auditRecord.sha256_hash,
          decision: auditRecord.decision,
          severity:
            auditRecord.severity === 'CRITICAL'
              ? 'CRITICAL'
              : auditRecord.severity === 'WARNING'
              ? 'HIGH'
              : 'INFO',
          proofloop_verification_id: proofLoopRecord.verification_id,
          proofloop_status: proofLoopRecord.verification_status,
          audit_record_id: auditRecord.id,
          incident_id: primaryIncidentId,
          summary: `AuditService SHA-256 entry ${auditRecord.id}: ${auditRecord.summary}`,
          metadata: {
            event_type: auditRecord.event_type,
            policy_id: auditRecord.policy_id,
            prev_hash: auditRecord.prev_hash,
          },
          is_synthetic_demo: false,
        }).evidence
      );
    }

    return created;
  },

  /**
   * Indexes a PROOFLOOP verification record (including VERIFICATION_FAILED / VERIFICATION_INCOMPLETE
   * from manual admin verifications) if not already indexed.
   */
  indexProofLoopRecordIfMissing(
    store: TrustFabricStore,
    plRecord: ProofLoopVerificationRecord,
    incidentId: string | null = null
  ): OracleEvidenceRecord[] {
    if (
      OracleEvidenceRepository.findBySourceRecord(
        store,
        'PROOFLOOP',
        plRecord.verification_id,
        'VERIFICATION_RECORD'
      )
    ) {
      return [];
    }

    const resolvedIncidentId =
      incidentId ?? plRecord.evidence_references.incident_ids[0] ?? null;

    const severity: OracleEvidenceRecord['severity'] =
      plRecord.verification_status === 'INTEGRITY_ERROR'
        ? 'CRITICAL'
        : plRecord.verification_status === 'VERIFICATION_FAILED'
        ? 'HIGH'
        : plRecord.verification_status === 'VERIFICATION_INCOMPLETE'
        ? 'MEDIUM'
        : 'INFO';

    const { evidence } = this.indexEvidenceSync(store, {
      evidence_type: 'VERIFICATION_RECORD',
      source_module: 'PROOFLOOP',
      source_record_id: plRecord.verification_id,
      request_id: plRecord.request_id,
      agent_id: plRecord.agent_id,
      resource_id: plRecord.resource_id,
      event_timestamp: plRecord.verification_timestamp,
      provenance_category: plRecord.is_demo_data
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'DERIVED_EVIDENCE',
      provenance_reference: `PROOFLOOP:verification:${plRecord.verification_id}`,
      source_digest: plRecord.evidence_digest,
      decision: plRecord.original_gateway_decision,
      severity,
      proofloop_verification_id: plRecord.verification_id,
      proofloop_status: plRecord.verification_status,
      audit_record_id: plRecord.evidence_references.audit_record_id,
      incident_id: resolvedIncidentId,
      summary: `PROOFLOOP ${plRecord.verification_status} for ${plRecord.request_id} (original decision: ${plRecord.original_gateway_decision}, ${plRecord.failed_checks.length} failed check(s)).`,
      metadata: {
        verification_status: plRecord.verification_status,
        failed_checks: plRecord.failed_checks,
        incomplete_checks: plRecord.incomplete_checks,
        source_channel: plRecord.source_channel,
      },
      is_synthetic_demo: plRecord.is_demo_data,
    });

    return [evidence];
  },

  getStatistics(store: TrustFabricStore): OracleStatistics {
    const bySourceModule: Record<OracleSourceModule, number> = {
      SECURITY_GATEWAY: 0,
      DELEGATE_ZERO: 0,
      DATASHADOW: 0,
      SECURE_DATA_RECEIVER: 0,
      PHANTOMNET: 0,
      PROOFLOOP: 0,
      ORACLE_ZERO: 0,
    };
    const byEvidenceType: Record<string, number> = {};
    const byProvenanceCategory: Record<OracleProvenanceCategory, number> = {
      ORIGINAL_SOURCE_EVIDENCE: 0,
      LIVE_BACKEND_EVIDENCE: 0,
      CORRELATED_EVIDENCE: 0,
      DERIVED_EVIDENCE: 0,
      SYNTHETIC_DEMO_EVIDENCE: 0,
      OPERATOR_IMPORTED_EVIDENCE: 0,
      UNVERIFIED_EVIDENCE: 0,
    };
    const byRetention: Record<OracleRetentionClassification, number> = {
      STANDARD_AUDIT: 0,
      REGULATED_SECURITY: 0,
      FORENSIC_CRITICAL: 0,
      DEMO_EPHEMERAL: 0,
    };
    const byPersistenceScope: Record<OraclePersistenceScope, number> = {
      PROCESS_LOCAL_RAM: 0,
      OPERATOR_FIRESTORE_REST: 0,
    };

    let verifiedCount = 0;
    let unverifiedCount = 0;
    let flaggedOrCorruptedCount = 0;
    let syntheticCount = 0;

    for (const ev of store.oracleEvidence) {
      bySourceModule[ev.source_module] = (bySourceModule[ev.source_module] ?? 0) + 1;
      byEvidenceType[ev.evidence_type] = (byEvidenceType[ev.evidence_type] ?? 0) + 1;
      byProvenanceCategory[ev.provenance_category] =
        (byProvenanceCategory[ev.provenance_category] ?? 0) + 1;
      byRetention[ev.retention_classification] =
        (byRetention[ev.retention_classification] ?? 0) + 1;
      byPersistenceScope[ev.persistence_scope] =
        (byPersistenceScope[ev.persistence_scope] ?? 0) + 1;

      if (ev.is_synthetic_demo) syntheticCount += 1;
      if (
        ev.evidence_status === 'FLAGGED' ||
        ev.evidence_status === 'CORRUPTED' ||
        ev.integrity_status === 'TAMPERED' ||
        ev.integrity_status === 'BROKEN_CHAIN'
      ) {
        flaggedOrCorruptedCount += 1;
      } else if (
        ev.evidence_status === 'VERIFIED' ||
        ev.proofloop_status === 'VERIFIED'
      ) {
        verifiedCount += 1;
      } else {
        unverifiedCount += 1;
      }
    }

    return {
      total_indexed_evidence: store.oracleEvidence.length,
      total_ledger_entries: store.oracleLedger.length,
      verified_evidence_count: verifiedCount,
      unverified_evidence_count: unverifiedCount,
      flagged_or_corrupted_count: flaggedOrCorruptedCount,
      integrity_incidents_count: store.oracleIntegrityIncidents.length,
      investigations_count: store.oracleInvestigations.length,
      exports_count: store.oracleExports.length,
      synthetic_demo_count: syntheticCount,
      live_evidence_count: store.oracleEvidence.length - syntheticCount,
      by_source_module: bySourceModule,
      by_evidence_type: byEvidenceType,
      by_provenance_category: byProvenanceCategory,
      by_retention_classification: byRetention,
      by_persistence_scope: byPersistenceScope,
      ledger_status: store.oracleLastIntegrityReport?.status ?? 'NOT_VERIFIED',
      last_integrity_check_at: store.oracleLastIntegrityReport?.checked_at ?? null,
      autonomous_durable_persistence: false,
      persistence_disclaimer: ORACLE_INTEGRITY_DISCLAIMER,
    };
  },

  getHealth(store: TrustFabricStore) {
    const stats = this.getStatistics(store);
    return {
      module: 'ORACLE_ZERO',
      tagline: 'INTELLIGENCE WITHOUT BLIND TRUST',
      status:
        stats.ledger_status === 'TAMPERED' || stats.ledger_status === 'BROKEN_CHAIN'
          ? 'INTEGRITY_DEGRADED'
          : 'OPERATIONAL',
      total_indexed_evidence: stats.total_indexed_evidence,
      total_ledger_entries: stats.total_ledger_entries,
      integrity_incidents_count: stats.integrity_incidents_count,
      ledger_status: stats.ledger_status,
      last_integrity_check_at: stats.last_integrity_check_at,
      autonomous_durable_persistence: false,
      runtime_storage_mode: 'IN_MEMORY_WITH_OPERATOR_FIRESTORE_REST',
      persistence_disclaimer: ORACLE_INTEGRITY_DISCLAIMER,
      timestamp: new Date().toISOString(),
    };
  },

  // Re-export cohesive sub-services
  repository: OracleEvidenceRepository,
  ledger: OracleAuditLedger,
  provenance: OracleProvenanceService,
  integrity: OracleIntegrityService,
  correlation: OracleCorrelationEngine,
  forensics: OracleForensicService,
  exporter: OracleExportService,
  compliance: OracleComplianceService,
};
