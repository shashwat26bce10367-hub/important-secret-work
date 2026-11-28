import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleEvidenceRecord,
  OracleForensicInvestigation,
  OracleForensicQuery,
  OracleForensicTimelineStep,
  OraclePersistenceScope,
} from '../../types.ts';
import { computeOracleEvidenceDigest } from './oracleAuditLedger.ts';
import { OracleCorrelationEngine } from './oracleCorrelationEngine.ts';
import { OracleEvidenceRepository } from './oracleEvidenceRepository.ts';

function genInvestigationId(): string {
  return `OINV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const OracleForensicService = {
  /**
   * Executes a multi-dimensional forensic investigation over actual ORACLE ZERO evidence
   * and correlated source records. Missing relationships are explicitly labeled UNKNOWN
   * or NOT_AVAILABLE — events are NEVER invented to fill gaps.
   */
  investigate(
    store: TrustFabricStore,
    query: OracleForensicQuery,
    actor = 'trustfabric-admin'
  ): OracleForensicInvestigation {
    const createdAt = new Date().toISOString();
    const investigationId = genInvestigationId();

    // 1. Collect matching evidence strictly from repository
    let matched: OracleEvidenceRecord[] = [];
    if (query.evidence_id) {
      const single = OracleEvidenceRepository.getById(store, query.evidence_id);
      if (single) {
        matched = [single];
        // Also pull sibling evidence sharing the same request_id or incident_id if present
        if (single.request_id) {
          const siblings = store.oracleEvidence.filter(
            (e) => e.request_id === single.request_id && e.evidence_id !== single.evidence_id
          );
          matched.push(...siblings);
        } else if (single.incident_id) {
          const siblings = store.oracleEvidence.filter(
            (e) => e.incident_id === single.incident_id && e.evidence_id !== single.evidence_id
          );
          matched.push(...siblings);
        }
      }
    } else {
      const res = OracleEvidenceRepository.listEvidence(store, {
        agent_id: query.agent_id ?? null,
        request_id: query.request_id ?? null,
        resource_id: query.resource_id ?? null,
        incident_id: query.incident_id ?? null,
        verification_id: query.verification_id ?? null,
        source_module: query.source_module ?? null,
        decision: query.decision ?? null,
        severity: query.severity ?? null,
        from_timestamp: query.from_timestamp ?? null,
        to_timestamp: query.to_timestamp ?? null,
        limit: 250,
      });
      matched = [...res.items].reverse(); // chronological order
    }

    // Extract unique entity references strictly from matched records
    const matchedRequestIds = Array.from(
      new Set(
        matched.map((e) => e.request_id).filter((x): x is string => Boolean(x))
      )
    );
    const matchedAgentIds = Array.from(
      new Set(
        matched.map((e) => e.agent_id).filter((x): x is string => Boolean(x))
      )
    );
    const matchedResourceIds = Array.from(
      new Set(
        matched.map((e) => e.resource_id).filter((x): x is string => Boolean(x))
      )
    );
    const matchedIncidentIds = Array.from(
      new Set(
        matched.map((e) => e.incident_id).filter((x): x is string => Boolean(x))
      )
    );
    const matchedVerificationIds = Array.from(
      new Set(
        matched
          .map((e) => e.proofloop_verification_id)
          .filter((x): x is string => Boolean(x))
      )
    );

    // 2. Construct deterministic correlated forensic timeline
    const timeline: OracleForensicTimelineStep[] = [];
    const missingRelationships: OracleForensicInvestigation['missing_relationships'] = [];
    let stepIndex = 1;

    const focusRequestId = query.request_id ?? (matchedRequestIds.length === 1 ? matchedRequestIds[0] : null);

    if (focusRequestId) {
      // Single-transaction forensic chain reconstruction
      const reqRecord = store.accessRequests.find((r) => r.request_id === focusRequestId);
      const exportRecord = store.ingestExports.find((x) => x.request_id === focusRequestId);
      const dataEvent = store.dataEvents.find((d) => d.request_id === focusRequestId);
      const threatEvents = store.phantomThreatEvents.filter(
        (t) => t.request_id === focusRequestId
      );
      const incidents = store.phantomIncidents.filter((i) =>
        i.related_request_ids.includes(focusRequestId)
      );
      const plRecord = store.proofLoopRecords.find((p) => p.request_id === focusRequestId);
      const auditRecord = store.auditRecords.find((a) => a.request_id === focusRequestId);
      const reqEvidence = matched.filter((e) => e.request_id === focusRequestId);

      // Step 1: Agent Identity & Credential
      const idEv = reqEvidence.find(
        (e) =>
          e.evidence_type === 'IDENTITY_EVIDENCE' ||
          e.evidence_type === 'CREDENTIAL_EVIDENCE'
      );
      if (idEv || reqRecord || exportRecord) {
        const agentRef =
          reqRecord?.authenticated_agent_id ??
          reqRecord?.claimed_agent_id ??
          exportRecord?.agent_id ??
          idEv?.agent_id ??
          'UNKNOWN';
        timeline.push({
          step_index: stepIndex++,
          stage: 'Agent Identity & Credential Check',
          source_module: 'DELEGATE_ZERO',
          timestamp: reqRecord?.created_at ?? exportRecord?.created_at ?? idEv?.event_timestamp ?? null,
          status:
            reqRecord?.authenticated_agent_id || exportRecord?.decision === 'ALLOW'
              ? 'VERIFIED'
              : 'FAILED',
          summary: idEv
            ? idEv.summary
            : `Identity evaluated for agent '${agentRef}'.`,
          record_id: reqRecord?.request_id ?? exportRecord?.event_id ?? idEv?.source_record_id ?? null,
          evidence_id: idEv?.evidence_id ?? null,
          digest: idEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(idEv?.is_synthetic_demo ?? plRecord?.is_demo_data),
        });
      } else {
        timeline.push({
          step_index: stepIndex++,
          stage: 'Agent Identity & Credential Check',
          source_module: 'UNKNOWN',
          timestamp: null,
          status: 'NOT_AVAILABLE',
          summary: `Identity verification evidence is NOT_AVAILABLE for request '${focusRequestId}'.`,
          record_id: null,
          evidence_id: null,
          digest: null,
          is_synthetic_demo: false,
        });
        missingRelationships.push({
          stage: 'Agent Identity & Credential Check',
          status: 'NOT_AVAILABLE',
          reason: `No identity/credential source record found for request '${focusRequestId}'.`,
        });
      }

      // Step 2: Authorization / Permission Evaluation
      const authzEv = reqEvidence.find(
        (e) => e.evidence_type === 'AUTHORIZATION_EVIDENCE'
      );
      if (authzEv || plRecord?.authorization_verification) {
        const authzStatus = plRecord?.authorization_verification.status;
        timeline.push({
          step_index: stepIndex++,
          stage: 'Permission & Policy Evaluation',
          source_module: 'DELEGATE_ZERO',
          timestamp: authzEv?.event_timestamp ?? plRecord?.verification_timestamp ?? null,
          status:
            authzStatus === 'PASS'
              ? 'VERIFIED'
              : authzStatus === 'FAIL'
              ? 'FAILED'
              : 'RECORDED',
          summary:
            authzEv?.summary ??
            plRecord?.authorization_verification.summary ??
            'Authorization evidence recorded.',
          record_id: authzEv?.source_record_id ?? plRecord?.evidence_references.permission_id ?? null,
          evidence_id: authzEv?.evidence_id ?? null,
          digest: authzEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(authzEv?.is_synthetic_demo ?? plRecord?.is_demo_data),
        });
      } else {
        missingRelationships.push({
          stage: 'Permission & Policy Evaluation',
          status: 'UNKNOWN',
          reason: `Authorization stage record not directly recorded for request '${focusRequestId}'.`,
        });
      }

      // Step 3: Security Gateway / Secure Receiver Decision
      const decEv = reqEvidence.find(
        (e) =>
          e.evidence_type === 'ACCESS_DECISION' || e.evidence_type === 'EXPORT_EVIDENCE'
      );
      if (reqRecord || exportRecord || decEv) {
        const decision = reqRecord?.decision ?? exportRecord?.decision ?? decEv?.decision ?? 'DENY';
        timeline.push({
          step_index: stepIndex++,
          stage: exportRecord && !reqRecord ? 'Secure Data Receiver Decision' : 'Security Gateway Decision',
          source_module: exportRecord && !reqRecord ? 'SECURE_DATA_RECEIVER' : 'SECURITY_GATEWAY',
          timestamp: reqRecord?.created_at ?? exportRecord?.created_at ?? decEv?.event_timestamp ?? null,
          status: decision === 'ALLOW' ? 'VERIFIED' : 'FAILED',
          summary: `Decision ${decision}: ${reqRecord?.reason ?? exportRecord?.reason ?? decEv?.summary ?? 'No reason recorded.'}`,
          record_id: reqRecord?.request_id ?? exportRecord?.event_id ?? decEv?.source_record_id ?? null,
          evidence_id: decEv?.evidence_id ?? null,
          digest: decEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(decEv?.is_synthetic_demo ?? plRecord?.is_demo_data),
        });
      } else {
        timeline.push({
          step_index: stepIndex++,
          stage: 'Security Gateway Decision',
          source_module: 'UNKNOWN',
          timestamp: null,
          status: 'UNKNOWN',
          summary: `Gateway decision record is UNKNOWN for request '${focusRequestId}'.`,
          record_id: null,
          evidence_id: null,
          digest: null,
          is_synthetic_demo: false,
        });
        missingRelationships.push({
          stage: 'Security Gateway Decision',
          status: 'UNKNOWN',
          reason: `No Gateway AccessRequest or Secure Data Receiver export found for '${focusRequestId}'.`,
        });
      }

      // Step 4: DATASHADOW Data Movement (if present)
      if (dataEvent) {
        const dsEv = reqEvidence.find(
          (e) => e.evidence_type === 'DATA_MOVEMENT_EVIDENCE'
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'DATASHADOW Data Governance Check',
          source_module: 'DATASHADOW',
          timestamp: dataEvent.created_at,
          status: dataEvent.decision === 'ALLOW' ? 'VERIFIED' : 'FAILED',
          summary: `${dataEvent.classification} ${dataEvent.action} on ${dataEvent.source_resource} (${dataEvent.policy_result})`,
          record_id: dataEvent.id,
          evidence_id: dsEv?.evidence_id ?? null,
          digest: dsEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(dsEv?.is_synthetic_demo),
        });
      }

      // Step 5: PHANTOMNET Threat Signals & Incidents (only if actual records exist)
      for (const te of threatEvents) {
        const teEv = reqEvidence.find(
          (e) => e.source_record_id === te.event_id && e.evidence_type === 'THREAT_SIGNAL'
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'PHANTOMNET Threat Signal',
          source_module: 'PHANTOMNET',
          timestamp: te.created_at,
          status: 'FAILED',
          summary: `${te.raw_severity} signal ${te.signal_type}: ${te.description}`,
          record_id: te.event_id,
          evidence_id: teEv?.evidence_id ?? null,
          digest: teEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(teEv?.is_synthetic_demo),
        });
      }
      for (const inc of incidents) {
        const incEv = reqEvidence.find(
          (e) => e.source_record_id === inc.incident_id && e.evidence_type === 'SECURITY_INCIDENT'
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'PHANTOMNET Security Incident',
          source_module: 'PHANTOMNET',
          timestamp: inc.created_at,
          status: 'FAILED',
          summary: `${inc.severity} incident '${inc.title}' (status: ${inc.status})`,
          record_id: inc.incident_id,
          evidence_id: incEv?.evidence_id ?? null,
          digest: incEv?.evidence_digest ?? null,
          is_synthetic_demo: Boolean(incEv?.is_synthetic_demo),
        });
      }

      // Step 6: PROOFLOOP Independent Verification
      if (plRecord) {
        const plEv = reqEvidence.find(
          (e) =>
            e.evidence_type === 'VERIFICATION_RECORD' &&
            e.source_record_id === plRecord.verification_id
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'PROOFLOOP Independent Verification',
          source_module: 'PROOFLOOP',
          timestamp: plRecord.verification_timestamp,
          status:
            plRecord.verification_status === 'VERIFIED'
              ? 'VERIFIED'
              : plRecord.verification_status === 'VERIFICATION_FAILED' ||
                plRecord.verification_status === 'INTEGRITY_ERROR'
              ? 'FAILED'
              : 'UNKNOWN',
          summary: `PROOFLOOP verdict: ${plRecord.verification_status} (${plRecord.failed_checks.length} failed, ${plRecord.incomplete_checks.length} incomplete).`,
          record_id: plRecord.verification_id,
          evidence_id: plEv?.evidence_id ?? null,
          digest: plRecord.evidence_digest,
          is_synthetic_demo: plRecord.is_demo_data,
        });
      } else {
        timeline.push({
          step_index: stepIndex++,
          stage: 'PROOFLOOP Independent Verification',
          source_module: 'PROOFLOOP',
          timestamp: null,
          status: 'NOT_AVAILABLE',
          summary: `PROOFLOOP verification record is NOT_AVAILABLE for request '${focusRequestId}'.`,
          record_id: null,
          evidence_id: null,
          digest: null,
          is_synthetic_demo: false,
        });
        missingRelationships.push({
          stage: 'PROOFLOOP Independent Verification',
          status: 'NOT_AVAILABLE',
          reason: `No PROOFLOOP verification record found for '${focusRequestId}'.`,
        });
      }

      // Step 7: Audit Service Entry
      if (auditRecord) {
        const audEv = reqEvidence.find(
          (e) =>
            e.evidence_type === 'AUDIT_RECORD' && e.source_record_id === auditRecord.id
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'Audit Service SHA-256 Record',
          source_module: 'ORACLE_ZERO',
          timestamp: auditRecord.created_at,
          status: 'RECORDED',
          summary: `${auditRecord.event_type}: ${auditRecord.summary}`,
          record_id: auditRecord.id,
          evidence_id: audEv?.evidence_id ?? null,
          digest: auditRecord.sha256_hash,
          is_synthetic_demo: Boolean(audEv?.is_synthetic_demo),
        });
      } else {
        timeline.push({
          step_index: stepIndex++,
          stage: 'Audit Service SHA-256 Record',
          source_module: 'UNKNOWN',
          timestamp: null,
          status: 'NOT_AVAILABLE',
          summary: `Audit record is NOT_AVAILABLE for request '${focusRequestId}'.`,
          record_id: null,
          evidence_id: null,
          digest: null,
          is_synthetic_demo: false,
        });
        missingRelationships.push({
          stage: 'Audit Service SHA-256 Record',
          status: 'NOT_AVAILABLE',
          reason: `No AuditService entry correlated to '${focusRequestId}'.`,
        });
      }

      // Step 8: ORACLE ZERO Evidence Indexed & Ledger Entry
      if (reqEvidence.length > 0) {
        const latestEv = reqEvidence[reqEvidence.length - 1];
        const ledger = store.oracleLedger.find(
          (l) => l.evidence_id === latestEv.evidence_id
        );
        timeline.push({
          step_index: stepIndex++,
          stage: 'ORACLE ZERO Evidence Indexed',
          source_module: 'ORACLE_ZERO',
          timestamp: latestEv.recorded_timestamp,
          status: latestEv.integrity_status === 'TAMPERED' ? 'FAILED' : 'VERIFIED',
          summary: `Indexed ${reqEvidence.length} correlated evidence item(s)${ledger ? ` · Ledger seq #${ledger.sequence_number}` : ''}.`,
          record_id: ledger?.ledger_entry_id ?? latestEv.evidence_id,
          evidence_id: latestEv.evidence_id,
          digest: ledger?.current_ledger_hash ?? latestEv.evidence_digest,
          is_synthetic_demo: reqEvidence.some((e) => e.is_synthetic_demo),
        });
      }
    } else {
      // Multi-record forensic timeline ordered chronologically from actual matched evidence only
      for (const ev of matched) {
        const digestOk = computeOracleEvidenceDigest(ev) === ev.evidence_digest;
        timeline.push({
          step_index: stepIndex++,
          stage: `${ev.source_module} · ${ev.evidence_type}`,
          source_module: ev.source_module,
          timestamp: ev.event_timestamp,
          status: !digestOk
            ? 'FAILED'
            : ev.evidence_status === 'FLAGGED' || ev.evidence_status === 'CORRUPTED'
            ? 'FAILED'
            : ev.evidence_status === 'VERIFIED'
            ? 'VERIFIED'
            : 'RECORDED',
          summary: ev.summary,
          record_id: ev.source_record_id,
          evidence_id: ev.evidence_id,
          digest: ev.evidence_digest,
          is_synthetic_demo: ev.is_synthetic_demo,
        });
      }

      if (matched.length === 0) {
        missingRelationships.push({
          stage: 'Evidence Retrieval',
          status: 'NOT_AVAILABLE',
          reason: 'No ORACLE ZERO evidence records matched the specified forensic filters.',
        });
      }
    }

    // 3. Check integrity across matched evidence without mutating records
    let tamperedCount = 0;
    for (const ev of matched) {
      if (computeOracleEvidenceDigest(ev) !== ev.evidence_digest) {
        tamperedCount += 1;
      }
    }

    const graph = OracleCorrelationEngine.buildCorrelationGraph(store, matched, {
      agent_id: query.agent_id ?? null,
      request_id: query.request_id ?? null,
      resource_id: query.resource_id ?? null,
      incident_id: query.incident_id ?? null,
      evidence_id: query.evidence_id ?? null,
    });

    const persistenceScope: OraclePersistenceScope =
      matched.some((e) => e.persistence_scope === 'OPERATOR_FIRESTORE_REST')
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';

    const autoTitle =
      query.title?.trim() ||
      (query.request_id
        ? `Transaction Forensics: ${query.request_id}`
        : query.agent_id
        ? `Agent Investigation: ${query.agent_id}`
        : query.incident_id
        ? `Incident Investigation: ${query.incident_id}`
        : query.resource_id
        ? `Resource Audit: ${query.resource_id}`
        : 'ORACLE ZERO Multi-Module Forensic Investigation');

    const investigation: OracleForensicInvestigation = {
      investigation_id: investigationId,
      title: autoTitle,
      created_at: createdAt,
      created_by: actor,
      query,
      matched_evidence_ids: matched.map((e) => e.evidence_id),
      matched_request_ids: matchedRequestIds,
      matched_agent_ids: matchedAgentIds,
      matched_resource_ids: matchedResourceIds,
      matched_incident_ids: matchedIncidentIds,
      matched_verification_ids: matchedVerificationIds,
      timeline,
      missing_relationships: missingRelationships,
      graph,
      integrity_summary: {
        ledger_status: store.oracleLastIntegrityReport?.status ?? 'NOT_VERIFIED',
        all_matched_evidence_intact: tamperedCount === 0 && matched.length > 0,
        tampered_count: tamperedCount,
      },
      contains_synthetic_demo_data: matched.some((e) => e.is_synthetic_demo),
      persistence_scope: persistenceScope,
      notes:
        missingRelationships.length > 0
          ? `Forensic timeline completed with ${missingRelationships.length} explicitly disclosed missing/unknown relationship(s).`
          : `Forensic timeline correlated ${matched.length} evidence item(s) across ${graph.total_nodes} verified graph node(s).`,
    };

    store.oracleInvestigations.push(investigation);
    return investigation;
  },

  getInvestigationById(
    store: TrustFabricStore,
    investigationId: string
  ): OracleForensicInvestigation | null {
    return (
      store.oracleInvestigations.find(
        (i) => i.investigation_id === investigationId
      ) ?? null
    );
  },

  listInvestigations(
    store: TrustFabricStore,
    limit = 50
  ): OracleForensicInvestigation[] {
    return [...store.oracleInvestigations].reverse().slice(0, Math.min(limit, 200));
  },
};
