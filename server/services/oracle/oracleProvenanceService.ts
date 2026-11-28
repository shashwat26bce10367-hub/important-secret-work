import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleEvidenceRecord,
  OracleProvenanceReport,
  OracleSourceModule,
} from '../../types.ts';
import { computeOracleEvidenceDigest } from './oracleAuditLedger.ts';
import { OracleEvidenceRepository } from './oracleEvidenceRepository.ts';

export interface SourceRecordLookup {
  exists: boolean;
  digest: string | null;
  request_id: string | null;
  agent_id: string | null;
  resource_id: string | null;
  reason: string | null;
}

/**
 * Resolves the authoritative upstream source record referenced by an ORACLE ZERO evidence item
 * across Security Gateway, DELEGATE ZERO, DATASHADOW, Secure Data Receiver, PHANTOMNET, PROOFLOOP, and ORACLE ZERO.
 */
export function lookupUpstreamSourceRecord(
  store: TrustFabricStore,
  evidence: OracleEvidenceRecord
): SourceRecordLookup {
  const id = evidence.source_record_id;

  // 1. Audit Record
  if (evidence.evidence_type === 'AUDIT_RECORD') {
    const audit = store.auditRecords.find((a) => a.id === id);
    if (!audit) {
      return {
        exists: false,
        digest: null,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: `Referenced audit record '${id}' not found in AuditService store.`,
      };
    }
    return {
      exists: true,
      digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: audit.resource_name,
      reason: null,
    };
  }

  // 2. PROOFLOOP Verification Record
  if (
    evidence.source_module === 'PROOFLOOP' &&
    evidence.evidence_type === 'VERIFICATION_RECORD'
  ) {
    const pl = store.proofLoopRecords.find((r) => r.verification_id === id);
    if (!pl) {
      return {
        exists: false,
        digest: null,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: `Referenced PROOFLOOP verification '${id}' not found.`,
      };
    }
    return {
      exists: true,
      digest: pl.evidence_digest,
      request_id: pl.request_id,
      agent_id: pl.agent_id,
      resource_id: pl.resource_id,
      reason: null,
    };
  }

  // 3. PROOFLOOP or ORACLE ZERO Integrity Incident
  if (evidence.evidence_type === 'INTEGRITY_INCIDENT') {
    const plInc = store.proofLoopIntegrityIncidents.find((i) => i.incident_id === id);
    if (plInc) {
      return {
        exists: true,
        digest: plInc.actual_digest,
        request_id: plInc.request_id,
        agent_id: null,
        resource_id: null,
        reason: null,
      };
    }
    const oInc = store.oracleIntegrityIncidents.find((i) => i.incident_id === id);
    if (oInc) {
      return {
        exists: true,
        digest: oInc.actual_hash,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: null,
      };
    }
    return {
      exists: false,
      digest: null,
      request_id: null,
      agent_id: null,
      resource_id: null,
      reason: `Referenced integrity incident '${id}' not found.`,
    };
  }

  // 4. Security Gateway Access Request
  if (
    evidence.source_module === 'SECURITY_GATEWAY' ||
    (evidence.source_module !== 'ORACLE_ZERO' &&
      (evidence.evidence_type === 'ACCESS_DECISION' ||
        evidence.evidence_type === 'IDENTITY_EVIDENCE' ||
        evidence.evidence_type === 'CREDENTIAL_EVIDENCE' ||
        evidence.evidence_type === 'AUTHORIZATION_EVIDENCE'))
  ) {
    const ar = store.accessRequests.find((r) => r.request_id === id);
    if (ar) {
      return {
        exists: true,
        digest: null,
        request_id: ar.request_id,
        agent_id: ar.authenticated_agent_id ?? ar.claimed_agent_id,
        resource_id: ar.resource_code,
        reason: null,
      };
    }
    const ag = store.agents.find((a) => a.id === id);
    if (ag) {
      return {
        exists: true,
        digest: null,
        request_id: evidence.request_id,
        agent_id: ag.id,
        resource_id: null,
        reason: null,
      };
    }
    const perm = store.permissions.find((p) => p.id === id);
    if (perm) {
      return {
        exists: true,
        digest: null,
        request_id: evidence.request_id,
        agent_id: perm.agent_id,
        resource_id: perm.resource_target,
        reason: null,
      };
    }
    const cred = store.credentials.find((c) => c.id === id);
    if (cred) {
      return {
        exists: true,
        digest: null,
        request_id: evidence.request_id,
        agent_id: cred.agent_id,
        resource_id: null,
        reason: null,
      };
    }
    return {
      exists: false,
      digest: null,
      request_id: null,
      agent_id: null,
      resource_id: null,
      reason: `Referenced ${evidence.source_module} source record '${id}' not found.`,
    };
  }

  // 5. DATASHADOW Data Event
  if (
    evidence.source_module === 'DATASHADOW' ||
    evidence.evidence_type === 'DATA_MOVEMENT_EVIDENCE'
  ) {
    const de = store.dataEvents.find((d) => d.id === id);
    if (!de) {
      return {
        exists: false,
        digest: null,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: `Referenced DATASHADOW event '${id}' not found.`,
      };
    }
    return {
      exists: true,
      digest: null,
      request_id: de.request_id,
      agent_id: de.agent_id,
      resource_id: de.source_resource,
      reason: null,
    };
  }

  // 6. Secure Data Receiver Export
  if (
    evidence.source_module === 'SECURE_DATA_RECEIVER' ||
    evidence.evidence_type === 'EXPORT_EVIDENCE'
  ) {
    const ex = store.ingestExports.find((x) => x.event_id === id || x.request_id === id);
    if (!ex) {
      return {
        exists: false,
        digest: null,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: `Referenced Secure Data Receiver export '${id}' not found.`,
      };
    }
    return {
      exists: true,
      digest: ex.payload_sha256,
      request_id: ex.request_id,
      agent_id: ex.agent_id,
      resource_id: ex.resource_code,
      reason: null,
    };
  }

  // 7. PHANTOMNET signals, incidents, containment actions
  if (evidence.source_module === 'PHANTOMNET') {
    const te = store.phantomThreatEvents.find((t) => t.event_id === id);
    if (te) {
      return {
        exists: true,
        digest: null,
        request_id: te.request_id,
        agent_id: te.agent_id,
        resource_id: te.resource_code,
        reason: null,
      };
    }
    const inc = store.phantomIncidents.find((i) => i.incident_id === id);
    if (inc) {
      return {
        exists: true,
        digest: null,
        request_id: inc.related_request_ids[0] ?? null,
        agent_id: inc.agent_id,
        resource_id: null,
        reason: null,
      };
    }
    const act = store.phantomContainmentActions.find((a) => a.action_id === id);
    if (act) {
      return {
        exists: true,
        digest: null,
        request_id: null,
        agent_id: act.agent_id,
        resource_id: null,
        reason: null,
      };
    }
    return {
      exists: false,
      digest: null,
      request_id: null,
      agent_id: null,
      resource_id: null,
      reason: `Referenced PHANTOMNET record '${id}' not found.`,
    };
  }

  // 8. ORACLE ZERO self-generated records (exports / investigations / Stage 4E response records)
  if (evidence.source_module === 'ORACLE_ZERO') {
    const exp = store.oracleExports.find((x) => x.export_id === id || x.report_id === id);
    if (exp) {
      return {
        exists: true,
        digest: exp.export_digest,
        request_id: null,
        agent_id: null,
        resource_id: null,
        reason: null,
      };
    }
    const inv = store.oracleInvestigations.find((x) => x.investigation_id === id);
    if (inv) {
      return {
        exists: true,
        digest: null,
        request_id: inv.query.request_id ?? null,
        agent_id: inv.query.agent_id ?? null,
        resource_id: inv.query.resource_id ?? null,
        reason: null,
      };
    }
    const respExec = store.responseExecutions.find((x) => x.response_id === id);
    if (respExec) {
      return {
        exists: true,
        digest: respExec.execution_digest,
        request_id: respExec.target.request_id,
        agent_id: respExec.target.agent_id,
        resource_id: respExec.target.resource_code,
        reason: null,
      };
    }
    const respPlan = store.responsePlans.find((x) => x.plan_id === id);
    if (respPlan) {
      return {
        exists: true,
        digest: respPlan.binding_digest,
        request_id: respPlan.target.request_id,
        agent_id: respPlan.target.agent_id,
        resource_id: respPlan.target.resource_code,
        reason: null,
      };
    }
    const riskAssess = store.aiRiskAssessments.find((x) => x.assessmentId === id);
    if (riskAssess) {
      return {
        exists: true,
        digest: riskAssess.evidenceReferences.proofLoopDigest,
        request_id: riskAssess.assessmentId,
        agent_id: riskAssess.agentId,
        resource_id: null,
        reason: null,
      };
    }
    const riskDec = store.aiRiskEnforcementDecisions.find(
      (x) => x.decisionId === id || x.approvalReferences.approvalId === id
    );
    if (riskDec) {
      const isApprovalRef = riskDec.approvalReferences.approvalId === id;
      let expectedDigest = isApprovalRef
        ? riskDec.approvalReferences.bindingDigest
        : riskDec.evidenceReferences.proofLoopDigest;

      if (
        !isApprovalRef &&
        typeof evidence.metadata?.executionStatus === 'string' &&
        evidence.metadata.executionStatus !== riskDec.executionResult.status
      ) {
        expectedDigest = sha256Hex(
          canonicalJsonStringify({
            decisionId: riskDec.decisionId,
            policyId: riskDec.policyId,
            policyVersion: riskDec.policyVersion,
            agentId: riskDec.agentId,
            riskAssessmentId: riskDec.riskAssessmentId,
            selectedAction: riskDec.selectedAction,
            executionStatus: evidence.metadata.executionStatus,
          })
        );
      }

      return {
        exists: true,
        digest: expectedDigest,
        request_id: riskDec.decisionId,
        agent_id: riskDec.agentId,
        resource_id: null,
        reason: null,
      };
    }
    const agentTask = store.agentRuntimeTasks.find((x) => x.taskId === id);
    if (agentTask) {
      return {
        exists: true,
        digest: agentTask.resultDigest,
        request_id: agentTask.taskId,
        agent_id: agentTask.agentId,
        resource_id: null,
        reason: null,
      };
    }
    const auditEventByReq = store.auditRecords.find((a) => a.request_id === id);
    if (auditEventByReq) {
      return {
        exists: true,
        digest: null,
        request_id: auditEventByReq.request_id,
        agent_id: auditEventByReq.agent_id,
        resource_id: auditEventByReq.resource_name,
        reason: null,
      };
    }
    const riskCamp = store.aiRiskCampaigns.find((x) => x.campaignId === id);
    if (riskCamp) {
      return {
        exists: true,
        digest: null,
        request_id: riskCamp.campaignId,
        agent_id: riskCamp.involvedAgents[0] ?? null,
        resource_id: riskCamp.targetResources[0] ?? null,
        reason: null,
      };
    }
    const riskRep = store.aiRiskInvestigationReports.find((x) => x.reportId === id);
    if (riskRep) {
      return {
        exists: true,
        digest: riskRep.reportDigest,
        request_id: riskRep.reportId,
        agent_id: riskRep.targetType === 'AGENT' ? riskRep.targetId : null,
        resource_id: null,
        reason: null,
      };
    }
    return {
      exists: false,
      digest: null,
      request_id: null,
      agent_id: null,
      resource_id: null,
      reason: `Referenced ORACLE ZERO record '${id}' not found.`,
    };
  }

  return {
    exists: false,
    digest: null,
    request_id: null,
    agent_id: null,
    resource_id: null,
    reason: `Unable to resolve source record '${id}' for module '${evidence.source_module}'.`,
  };
}

export const OracleProvenanceService = {
  getProvenance(
    store: TrustFabricStore,
    evidenceId: string
  ): OracleProvenanceReport | null {
    const evidence = OracleEvidenceRepository.getById(store, evidenceId);
    if (!evidence) return null;

    const sourceLookup = lookupUpstreamSourceRecord(store, evidence);
    const provenanceIssues: string[] = [];

    // Verify source record existence
    if (!sourceLookup.exists) {
      provenanceIssues.push(
        sourceLookup.reason ?? `Source record '${evidence.source_record_id}' missing.`
      );
    }

    // Verify synthetic demo evidence is never falsely labeled ORIGINAL_SOURCE_EVIDENCE or LIVE_BACKEND_EVIDENCE
    if (
      evidence.is_synthetic_demo &&
      (evidence.provenance_category === 'ORIGINAL_SOURCE_EVIDENCE' ||
        evidence.provenance_category === 'LIVE_BACKEND_EVIDENCE')
    ) {
      provenanceIssues.push(
        `Synthetic demo evidence cannot be classified as ${evidence.provenance_category}.`
      );
    }

    // Verify source digest preservation if both exist
    let sourceDigestPreserved = true;
    if (
      sourceLookup.exists &&
      sourceLookup.digest &&
      evidence.source_digest &&
      sourceLookup.digest !== evidence.source_digest
    ) {
      sourceDigestPreserved = false;
      provenanceIssues.push(
        `Source digest mismatch: recorded '${evidence.source_digest.slice(0, 12)}...' vs source '${sourceLookup.digest.slice(0, 12)}...'.`
      );
    }

    // Verify claimed agent_id / request_id match source record if source record specifies them
    if (
      sourceLookup.exists &&
      sourceLookup.agent_id &&
      evidence.agent_id &&
      sourceLookup.agent_id !== evidence.agent_id
    ) {
      provenanceIssues.push(
        `Provenance agent mismatch: evidence claims '${evidence.agent_id}' but source record belongs to '${sourceLookup.agent_id}'.`
      );
    }
    if (
      sourceLookup.exists &&
      sourceLookup.request_id &&
      evidence.request_id &&
      sourceLookup.request_id !== evidence.request_id
    ) {
      provenanceIssues.push(
        `Provenance request mismatch: evidence claims '${evidence.request_id}' but source record belongs to '${sourceLookup.request_id}'.`
      );
    }

    // Check digest self-integrity
    const recomputedDigest = computeOracleEvidenceDigest(evidence);
    const digestIntact = recomputedDigest === evidence.evidence_digest;
    if (!digestIntact) {
      provenanceIssues.push(
        'Evidence record SHA-256 digest does not match recomputed canonical digest.'
      );
    }

    // Correlate PROOFLOOP record
    const plRecord =
      (evidence.proofloop_verification_id
        ? store.proofLoopRecords.find(
            (r) => r.verification_id === evidence.proofloop_verification_id
          )
        : null) ??
      (evidence.request_id
        ? store.proofLoopRecords.find((r) => r.request_id === evidence.request_id)
        : null) ??
      null;

    // Correlate Audit record
    const auditRecord =
      (evidence.audit_record_id
        ? store.auditRecords.find((a) => a.id === evidence.audit_record_id)
        : null) ??
      (evidence.request_id
        ? store.auditRecords.find((a) => a.request_id === evidence.request_id)
        : null) ??
      null;

    // Correlate Ledger entry
    const ledgerEntry =
      store.oracleLedger.find((l) => l.evidence_id === evidence.evidence_id) ?? null;

    // Correlate Exports referencing this evidence
    const relatedExports = store.oracleExports.filter((ex) =>
      ex.evidence_ids.includes(evidence.evidence_id)
    );

    // Gather associated security checks from real records only
    const associatedChecks: Array<{
      module: OracleSourceModule;
      check_name: string;
      outcome: string;
      record_id: string | null;
    }> = [];

    if (evidence.request_id) {
      const gwReq = store.accessRequests.find((r) => r.request_id === evidence.request_id);
      if (gwReq) {
        associatedChecks.push({
          module: 'SECURITY_GATEWAY',
          check_name: 'Gateway Access Evaluation',
          outcome: gwReq.decision,
          record_id: gwReq.request_id,
        });
      }
      const dsEvt = store.dataEvents.find((d) => d.request_id === evidence.request_id);
      if (dsEvt) {
        associatedChecks.push({
          module: 'DATASHADOW',
          check_name: `Data Policy (${dsEvt.classification})`,
          outcome: `${dsEvt.decision} (${dsEvt.policy_result})`,
          record_id: dsEvt.id,
        });
      }
      const ingExp = store.ingestExports.find((x) => x.request_id === evidence.request_id);
      if (ingExp) {
        associatedChecks.push({
          module: 'SECURE_DATA_RECEIVER',
          check_name: 'Secure Export Validation',
          outcome: `${ingExp.decision}${ingExp.error_code ? ` (${ingExp.error_code})` : ''}`,
          record_id: ingExp.event_id,
        });
      }
      const threats = store.phantomThreatEvents.filter(
        (t) => t.request_id === evidence.request_id
      );
      for (const t of threats) {
        associatedChecks.push({
          module: 'PHANTOMNET',
          check_name: `Threat Signal (${t.signal_type})`,
          outcome: t.raw_severity,
          record_id: t.event_id,
        });
      }
    }

    if (plRecord) {
      associatedChecks.push({
        module: 'PROOFLOOP',
        check_name: '7-Stage Independent Verification',
        outcome: plRecord.verification_status,
        record_id: plRecord.verification_id,
      });
    }

    if (auditRecord) {
      associatedChecks.push({
        module: 'ORACLE_ZERO',
        check_name: 'SHA-256 Audit Chain Link',
        outcome: 'RECORDED',
        record_id: auditRecord.id,
      });
    }

    const integrityStatus = !digestIntact
      ? 'TAMPERED'
      : !sourceLookup.exists
      ? 'MISSING_EVIDENCE'
      : provenanceIssues.length > 0
      ? 'INCOMPLETE'
      : evidence.integrity_status;

    return {
      evidence_id: evidence.evidence_id,
      source_module: evidence.source_module,
      source_record_id: evidence.source_record_id,
      provenance_category: evidence.provenance_category,
      provenance_reference: evidence.provenance_reference,
      is_synthetic_demo: evidence.is_synthetic_demo,
      transaction_request_id: evidence.request_id,
      initiating_agent_id: evidence.agent_id,
      target_resource_id: evidence.resource_id,
      associated_security_checks: associatedChecks,
      proofloop_verified: plRecord?.verification_status === 'VERIFIED',
      proofloop_verification_id: plRecord?.verification_id ?? evidence.proofloop_verification_id,
      proofloop_status: plRecord?.verification_status ?? 'NOT_VERIFIED',
      audit_record_id: auditRecord?.id ?? evidence.audit_record_id,
      audit_record_hash: auditRecord?.sha256_hash ?? null,
      ledger_entry_id: ledgerEntry?.ledger_entry_id ?? null,
      ledger_sequence_number: ledgerEntry?.sequence_number ?? null,
      source_record_exists: sourceLookup.exists,
      source_digest_preserved: sourceDigestPreserved,
      provenance_valid: provenanceIssues.length === 0,
      provenance_issues: provenanceIssues,
      exported: relatedExports.length > 0 || evidence.exported_count > 0,
      export_ids: relatedExports.map((e) => e.export_id),
      integrity_verified: digestIntact && provenanceIssues.length === 0,
      integrity_status: integrityStatus,
      last_verified_at: evidence.last_verified_at,
      persistence_scope: evidence.persistence_scope,
    };
  },
};
