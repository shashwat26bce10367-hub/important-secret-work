import type { TrustFabricStore } from '../../store.ts';
import type {
  NormalizedSecuritySignal,
  NormalizedEvidenceReferences,
  UnifiedSignalProvenance,
  UnifiedSignalSourceModule,
  UnifiedSignalVerificationStatus,
} from '../../types.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';

export interface SignalCollectionOptions {
  agentId?: string;
  includeSynthetic?: boolean;
  windowMinutes?: number;
}

export class UnifiedSecuritySignalCollector {
  /**
   * Collects and normalizes security signals from all 13 TRUSTFABRIC NEXUS modules.
   * Preserves provenance (LIVE_BACKEND_EVIDENCE vs SYNTHETIC_DEMO_EVIDENCE vs DERIVED_EVIDENCE vs
   * CORRELATED_EVIDENCE vs OPERATOR_IMPORTED_EVIDENCE vs UNVERIFIED_EVIDENCE) and never silently drops
   * unverified or broken-chain records.
   */
  static collectSignals(
    store: TrustFabricStore,
    options: SignalCollectionOptions = {},
  ): NormalizedSecuritySignal[] {
    const includeSynthetic = options.includeSynthetic ?? true;
    const targetAgentId = options.agentId ?? null;
    const cutoffMs =
      typeof options.windowMinutes === 'number' && options.windowMinutes > 0
        ? Date.now() - options.windowMinutes * 60_000
        : null;

    // Cross-module integrity inspection to detect broken evidence chains or tampered digests
    const crossIntegrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const brokenRecordIds = new Set<string>();
    for (const mod of crossIntegrity.modules) {
      for (const issue of mod.issues) {
        if (issue.record_id) brokenRecordIds.add(issue.record_id);
      }
    }

    const auditById = new Map(store.auditRecords.map((a) => [a.id, a]));
    const auditByRequestId = new Map(
      store.auditRecords
        .filter((a): a is typeof a & { request_id: string } => Boolean(a.request_id))
        .map((a) => [a.request_id, a]),
    );
    const proofById = new Map(store.proofLoopRecords.map((p) => [p.verification_id, p]));
    const proofByRequestId = new Map(store.proofLoopRecords.map((p) => [p.request_id, p]));
    const oracleById = new Map(store.oracleEvidence.map((o) => [o.evidence_id, o]));
    const oracleBySourceEventId = new Map(
      store.oracleEvidence.map((o) => [o.request_id ?? o.source_record_id, o]),
    );
    const oracleLedgerByEvidenceId = new Map(
      store.oracleLedger.map((l) => [l.evidence_id, l]),
    );

    const syntheticAgentIds = new Set<string>(
      store.demoState.synthetic_agents.map((a) => a.agent_id),
    );
    for (const run of store.demoState.runs) {
      for (const id of run.synthetic_attacker_agent_ids) {
        syntheticAgentIds.add(id);
      }
      for (const a of run.synthetic_universe_agents) {
        syntheticAgentIds.add(a.agent_id);
      }
    }
    for (const run of store.attackSimulationRuns) {
      if (run.attacker.agent_id.startsWith('SYN-') || run.attacker.agent_id.startsWith('DEMO-')) {
        syntheticAgentIds.add(run.attacker.agent_id);
      }
    }

    const isSyntheticAgent = (agentId: string | null): boolean => {
      if (!agentId) return false;
      return (
        syntheticAgentIds.has(agentId) ||
        agentId.startsWith('SYN-') ||
        agentId.startsWith('DEMO-') ||
        agentId.startsWith('RT-SYN-')
      );
    };

    const buildEvidenceRefs = (params: {
      sourceRecordId: string;
      requestId?: string | null;
      auditRecordId?: string | null;
      proofLoopVerificationId?: string | null;
      proofLoopDigest?: string | null;
      oracleEvidenceId?: string | null;
      incidentId?: string | null;
    }): {
      refs: NormalizedEvidenceReferences;
      verificationStatus: UnifiedSignalVerificationStatus;
    } => {
      const reqId = params.requestId ?? null;
      const auditRec =
        (params.auditRecordId ? auditById.get(params.auditRecordId) : undefined) ??
        (reqId ? auditByRequestId.get(reqId) : undefined) ??
        null;
      const proofRec =
        (params.proofLoopVerificationId
          ? proofById.get(params.proofLoopVerificationId)
          : undefined) ??
        (auditRec?.proofloop_verification_id
          ? proofById.get(auditRec.proofloop_verification_id)
          : undefined) ??
        (reqId ? proofByRequestId.get(reqId) : undefined) ??
        null;
      const oracleRec =
        (params.oracleEvidenceId ? oracleById.get(params.oracleEvidenceId) : undefined) ??
        oracleBySourceEventId.get(params.sourceRecordId) ??
        (reqId ? oracleBySourceEventId.get(reqId) : undefined) ??
        null;
      const ledgerRec = oracleRec
        ? oracleLedgerByEvidenceId.get(oracleRec.evidence_id) ?? null
        : null;

      const refs: NormalizedEvidenceReferences = {
        sourceRecordId: params.sourceRecordId,
        requestId: reqId,
        auditRecordId: auditRec?.id ?? params.auditRecordId ?? null,
        auditSha256: auditRec?.sha256_hash ?? null,
        proofLoopVerificationId:
          proofRec?.verification_id ?? params.proofLoopVerificationId ?? null,
        proofLoopStatus: proofRec?.verification_status ?? null,
        proofLoopDigest:
          proofRec?.evidence_digest ?? params.proofLoopDigest ?? null,
        oracleEvidenceId: oracleRec?.evidence_id ?? params.oracleEvidenceId ?? null,
        oracleLedgerEntryId: ledgerRec?.ledger_entry_id ?? null,
        incidentId: params.incidentId ?? null,
      };

      const hasBroken =
        brokenRecordIds.has(params.sourceRecordId) ||
        (refs.auditRecordId ? brokenRecordIds.has(refs.auditRecordId) : false) ||
        (refs.proofLoopVerificationId
          ? brokenRecordIds.has(refs.proofLoopVerificationId)
          : false) ||
        (refs.oracleEvidenceId ? brokenRecordIds.has(refs.oracleEvidenceId) : false);

      let verificationStatus: UnifiedSignalVerificationStatus = 'UNVERIFIED';
      if (hasBroken) {
        verificationStatus = 'BROKEN_EVIDENCE_CHAIN';
      } else if (
        proofRec &&
        (proofRec.verification_status === 'VERIFICATION_FAILED' ||
          proofRec.verification_status === 'INTEGRITY_ERROR')
      ) {
        verificationStatus = 'VERIFICATION_FAILED';
      } else if (
        proofRec &&
        proofRec.verification_status === 'VERIFICATION_INCOMPLETE'
      ) {
        verificationStatus = 'MISSING_PAYLOAD';
      } else if (
        Boolean(auditRec) &&
        (Boolean(proofRec && proofRec.verification_status === 'VERIFIED') ||
          Boolean(refs.proofLoopDigest)) &&
        Boolean(oracleRec)
      ) {
        verificationStatus = 'VERIFIED';
      } else if (Boolean(auditRec) || Boolean(proofRec) || Boolean(oracleRec)) {
        verificationStatus = 'PARTIALLY_VERIFIED';
      }

      return { refs, verificationStatus };
    };

    const signals: NormalizedSecuritySignal[] = [];

    const pushSignal = (signal: NormalizedSecuritySignal) => {
      if (!includeSynthetic && signal.synthetic) return;
      if (targetAgentId && signal.agentId !== targetAgentId) return;
      if (cutoffMs !== null) {
        const ts = Date.parse(signal.timestamp);
        if (!Number.isNaN(ts) && ts < cutoffMs) return;
      }
      signals.push(signal);
    };

    // 1. DELEGATE ZERO — Access Requests, Credentials, Delegations
    for (const req of store.accessRequests) {
      const agentId = req.authenticated_agent_id ?? req.claimed_agent_id;
      const isSynth =
        isSyntheticAgent(agentId) ||
        req.purpose.includes('[STAGE-4B') ||
        req.purpose.includes('[DEMO') ||
        req.purpose.includes('[E2E');
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: req.request_id,
        requestId: req.request_id,
      });
      const severity =
        req.risk_level === 'CRITICAL'
          ? 'CRITICAL'
          : req.risk_level === 'HIGH'
          ? 'HIGH'
          : req.risk_level === 'MEDIUM'
          ? 'MEDIUM'
          : req.decision === 'DENY'
          ? 'MEDIUM'
          : 'LOW';

      pushSignal({
        eventId: `SIG-DZ-REQ-${req.request_id}`,
        transactionId: req.request_id,
        correlationId: req.request_id,
        timestamp: req.created_at,
        sourceModule: 'DELEGATE_ZERO',
        eventCategory:
          req.claimed_agent_id !== req.authenticated_agent_id && req.decision === 'DENY'
            ? 'AGENT_AUTHENTICATION_OR_IMPERSONATION_FAILURE'
            : req.decision === 'DENY'
            ? 'AUTHORIZATION_DENIED'
            : 'AUTHORIZED_ACCESS_REQUEST',
        agentId,
        actorId: req.claimed_agent_id,
        targetResource: req.resource_code,
        severity,
        observedAction: `${req.action}:${req.resource_code}`,
        policyDecision: req.decision,
        executionOutcome: req.decision === 'ALLOW' ? 'PERMITTED' : 'BLOCKED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `DELEGATE ZERO ${req.decision} for ${agentId} on ${req.resource_code} (${req.action}): ${req.reason}`,
        tags: [
          'delegate_zero',
          req.decision.toLowerCase(),
          req.action,
          ...(req.reason.toLowerCase().includes('revoked') ? ['revoked_credential'] : []),
          ...(req.reason.toLowerCase().includes('expired') ? ['expired_credential'] : []),
          ...(req.reason.toLowerCase().includes('impersonat') ? ['impersonation'] : []),
          ...(req.reason.toLowerCase().includes('delegat') ? ['delegation_violation'] : []),
        ],
      });
    }

    for (const cred of store.credentials) {
      if (cred.revoked_at || !cred.is_active) {
        const isSynth = isSyntheticAgent(cred.agent_id);
        const { refs, verificationStatus } = buildEvidenceRefs({
          sourceRecordId: cred.id,
        });
        pushSignal({
          eventId: `SIG-DZ-CRED-${cred.id}`,
          transactionId: cred.id,
          correlationId: `CRED-${cred.agent_id}`,
          timestamp: cred.revoked_at ?? cred.created_at,
          sourceModule: 'DELEGATE_ZERO',
          eventCategory: 'CREDENTIAL_REVOCATION_OR_INACTIVE',
          agentId: cred.agent_id,
          actorId: cred.issued_by,
          targetResource: cred.id,
          severity: 'MEDIUM',
          observedAction: 'CREDENTIAL_REVOKED',
          policyDecision: 'REVOKE',
          executionOutcome: 'REVOKED',
          evidenceReferences: refs,
          provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
          synthetic: isSynth,
          verificationStatus,
          summary: `Credential ${cred.id} (${cred.key_prefix}) for ${cred.agent_id} is revoked/inactive (${cred.revocation_reason ?? 'revoked'})`,
          tags: ['delegate_zero', 'credential_revoked'],
        });
      }
    }

    for (const del of store.delegations) {
      const isExpired = Date.parse(del.expires_at) < Date.now();
      if (!del.is_active || del.revoked_at || isExpired) {
        const isSynth =
          isSyntheticAgent(del.child_agent_id) || isSyntheticAgent(del.parent_agent_id);
        const { refs, verificationStatus } = buildEvidenceRefs({
          sourceRecordId: del.id,
        });
        pushSignal({
          eventId: `SIG-DZ-DEL-${del.id}`,
          transactionId: del.id,
          correlationId: `DEL-${del.parent_agent_id}-${del.child_agent_id}`,
          timestamp: del.revoked_at ?? del.created_at,
          sourceModule: 'DELEGATE_ZERO',
          eventCategory: isExpired ? 'DELEGATION_EXPIRED' : 'DELEGATION_REVOKED',
          agentId: del.child_agent_id,
          actorId: del.parent_agent_id,
          targetResource: del.scope,
          severity: 'MEDIUM',
          observedAction: `DELEGATION_${isExpired ? 'EXPIRED' : 'REVOKED'}`,
          policyDecision: 'DENY',
          executionOutcome: 'INVALIDATED',
          evidenceReferences: refs,
          provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
          synthetic: isSynth,
          verificationStatus,
          summary: `Delegation ${del.id} from ${del.parent_agent_id} to ${del.child_agent_id} (${del.scope}) is ${isExpired ? 'expired' : 'revoked'}`,
          tags: ['delegate_zero', 'delegation_invalid'],
        });
      }
    }

    // 2. DATASHADOW — Data Events & Secure Ingest Exports
    for (const de of store.dataEvents) {
      const isSynth = isSyntheticAgent(de.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: de.id,
        requestId: de.request_id,
      });
      const severity =
        de.interrupted || de.decision === 'DENY'
          ? de.classification === 'CONFIDENTIAL'
            ? 'CRITICAL'
            : 'HIGH'
          : de.classification === 'CONFIDENTIAL'
          ? 'MEDIUM'
          : 'LOW';

      pushSignal({
        eventId: `SIG-DS-EVT-${de.id}`,
        transactionId: de.request_id || de.id,
        correlationId: de.request_id || de.id,
        timestamp: de.created_at,
        sourceModule: 'DATASHADOW',
        eventCategory:
          de.decision === 'DENY'
            ? de.classification === 'CONFIDENTIAL'
              ? 'CONFIDENTIAL_DATA_ACCESS_OR_EXFILTRATION_BLOCKED'
              : 'DATA_POLICY_VIOLATION'
            : 'DATA_MOVEMENT_INSPECTED',
        agentId: de.agent_id,
        actorId: de.agent_id,
        targetResource: de.source_resource,
        severity,
        observedAction: `${de.action}:${de.source_resource}${de.destination ? `->${de.destination}` : ''}`,
        policyDecision: de.decision,
        executionOutcome: de.interrupted ? 'INTERRUPTED_AND_BLOCKED' : 'ALLOWED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `DATASHADOW ${de.decision} on ${de.classification} resource ${de.source_resource} (${de.policy_result})`,
        tags: [
          'datashadow',
          de.classification.toLowerCase(),
          de.decision.toLowerCase(),
          ...(de.destination ? ['external_transfer'] : []),
        ],
      });
    }

    for (const exp of store.ingestExports) {
      const isSynth = isSyntheticAgent(exp.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: exp.event_id,
        requestId: exp.request_id,
        auditRecordId: exp.audit_record_id,
      });
      pushSignal({
        eventId: `SIG-DS-EXP-${exp.event_id}`,
        transactionId: exp.request_id,
        correlationId: exp.request_id,
        timestamp: exp.created_at,
        sourceModule: 'DATASHADOW',
        eventCategory:
          exp.decision === 'DENY'
            ? 'SECURE_INGEST_EXPORT_BLOCKED'
            : 'SECURE_INGEST_EXPORT_ALLOWED',
        agentId: exp.agent_id,
        actorId: exp.agent_id,
        targetResource: `${exp.resource_code}->${exp.destination_id}`,
        severity:
          exp.decision === 'DENY'
            ? exp.data_classification === 'CONFIDENTIAL'
              ? 'CRITICAL'
              : 'HIGH'
            : 'LOW',
        observedAction: `export:${exp.resource_code}->${exp.destination_id}`,
        policyDecision: exp.decision,
        executionOutcome: exp.decision === 'ALLOW' ? 'EXPORTED' : `BLOCKED_${exp.error_code}`,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `DATASHADOW Secure Ingest ${exp.decision} for ${exp.agent_id} exporting ${exp.resource_code} (${exp.data_classification}) to ${exp.destination_id}: ${exp.reason}`,
        tags: ['datashadow', 'secure_ingest', exp.error_code.toLowerCase()],
      });
    }

    // 3. PHANTOMNET — Threat Events, Incidents, Containment Actions
    for (const te of store.phantomThreatEvents) {
      const isSynth = Boolean(te.is_demo_data) || isSyntheticAgent(te.agent_id);
      const matchingIncident = store.phantomIncidents.find((inc) =>
        inc.related_event_ids.includes(te.event_id),
      );
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: te.event_id,
        requestId: te.request_id,
        incidentId: matchingIncident?.incident_id ?? null,
      });
      pushSignal({
        eventId: `SIG-PN-EVT-${te.event_id}`,
        transactionId: te.request_id || te.event_id,
        correlationId: matchingIncident?.incident_id ?? (te.request_id || te.event_id),
        timestamp: te.created_at,
        sourceModule: 'PHANTOMNET',
        eventCategory: te.signal_type,
        agentId: te.agent_id,
        actorId: te.agent_id,
        targetResource: te.resource_code,
        severity: te.raw_severity,
        observedAction: te.signal_type,
        policyDecision: 'DETECTED_THREAT_SIGNAL',
        executionOutcome: matchingIncident ? `INCIDENT_${matchingIncident.status}` : 'RECORDED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `PHANTOMNET [${te.signal_type}] on ${te.resource_code} by ${te.agent_id}: ${te.description}`,
        tags: [
          'phantomnet',
          te.signal_type.toLowerCase(),
          ...(te.signal_type === 'DECOY_RESOURCE_ACCESS' ? ['decoy_access'] : []),
        ],
      });
    }

    // 4. PROOFLOOP — Verification Records
    for (const pl of store.proofLoopRecords) {
      const isSynth = isSyntheticAgent(pl.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: pl.verification_id,
        requestId: pl.request_id,
        auditRecordId: pl.evidence_references.audit_record_id,
        proofLoopVerificationId: pl.verification_id,
        proofLoopDigest: pl.evidence_digest,
      });
      const failed =
        pl.verification_status !== 'VERIFIED' ||
        brokenRecordIds.has(pl.verification_id);
      pushSignal({
        eventId: `SIG-PL-${pl.verification_id}`,
        transactionId: pl.request_id || pl.verification_id,
        correlationId: pl.request_id || pl.verification_id,
        timestamp: pl.verification_timestamp,
        sourceModule: 'PROOFLOOP',
        eventCategory: failed
          ? 'PROOF_VERIFICATION_FAILURE_OR_INCOMPLETE'
          : 'PROOF_VERIFICATION_CONFIRMED',
        agentId: pl.agent_id,
        actorId: pl.agent_id,
        targetResource: pl.resource_id,
        severity: failed ? 'HIGH' : 'INFO',
        observedAction: `PROOFLOOP_${pl.action}`,
        policyDecision: pl.original_gateway_decision,
        executionOutcome: pl.verification_status,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus: failed
          ? brokenRecordIds.has(pl.verification_id)
            ? 'BROKEN_EVIDENCE_CHAIN'
            : pl.verification_status === 'VERIFICATION_INCOMPLETE'
            ? 'MISSING_PAYLOAD'
            : 'VERIFICATION_FAILED'
          : verificationStatus,
        summary: `PROOFLOOP verification ${pl.verification_id} for ${pl.agent_id}: ${pl.verification_status}`,
        tags: ['proofloop', pl.verification_status.toLowerCase()],
      });
    }

    // 5. ORACLE ZERO — Evidence & Integrity Incidents
    for (const oe of store.oracleEvidence) {
      const isSynth = isSyntheticAgent(oe.agent_id);
      const ledger = oracleLedgerByEvidenceId.get(oe.evidence_id);
      const isBroken =
        brokenRecordIds.has(oe.evidence_id) ||
        (ledger ? brokenRecordIds.has(ledger.ledger_entry_id) : false);
      pushSignal({
        eventId: `SIG-OZ-${oe.evidence_id}`,
        transactionId: oe.request_id ?? oe.source_record_id,
        correlationId: oe.incident_id ?? oe.request_id ?? oe.source_record_id,
        timestamp: oe.recorded_timestamp,
        sourceModule: 'ORACLE_ZERO',
        eventCategory: isBroken ? 'ORACLE_INTEGRITY_MISMATCH' : oe.evidence_type,
        agentId: oe.agent_id ?? 'SYSTEM',
        actorId: oe.agent_id ?? 'SYSTEM',
        targetResource: oe.resource_id,
        severity: isBroken
          ? 'CRITICAL'
          : oe.severity === 'CRITICAL'
          ? 'CRITICAL'
          : oe.severity === 'HIGH'
          ? 'HIGH'
          : oe.severity === 'MEDIUM'
          ? 'MEDIUM'
          : 'INFO',
        observedAction: oe.evidence_type,
        policyDecision: oe.decision ?? 'RECORDED',
        executionOutcome: isBroken ? 'HASH_CHAIN_OR_DIGEST_BROKEN' : 'IMMUTABLY_INDEXED',
        evidenceReferences: {
          sourceRecordId: oe.evidence_id,
          requestId: oe.request_id,
          auditRecordId: oe.audit_record_id,
          auditSha256: oe.audit_record_id
            ? auditById.get(oe.audit_record_id)?.sha256_hash ?? null
            : null,
          proofLoopVerificationId: oe.proofloop_verification_id,
          proofLoopStatus: oe.proofloop_verification_id
            ? proofById.get(oe.proofloop_verification_id)?.verification_status ?? null
            : null,
          proofLoopDigest: oe.proofloop_verification_id
            ? proofById.get(oe.proofloop_verification_id)?.evidence_digest ?? null
            : null,
          oracleEvidenceId: oe.evidence_id,
          oracleLedgerEntryId: ledger?.ledger_entry_id ?? null,
          incidentId: oe.incident_id,
        },
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus: isBroken ? 'BROKEN_EVIDENCE_CHAIN' : 'VERIFIED',
        summary: `ORACLE ZERO evidence ${oe.evidence_id} (${oe.evidence_type}): ${oe.summary}`,
        tags: ['oracle_zero', oe.evidence_type.toLowerCase()],
      });
    }

    // 6. STAGE 4A UNIFIED INTELLIGENCE & STAGE 4C BEHAVIORAL ANOMALIES
    for (const anomaly of store.behavioralAnomalies) {
      const isSynth =
        anomaly.provenance !== 'OBSERVED_RUNTIME' || isSyntheticAgent(anomaly.agent_id);
      const firstEvId = anomaly.anomaly_id;
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: anomaly.anomaly_id,
        requestId: firstEvId,
      });
      pushSignal({
        eventId: `SIG-S4A-BEH-${anomaly.anomaly_id}`,
        transactionId: firstEvId,
        correlationId: `BEH-${anomaly.agent_id}`,
        timestamp: anomaly.detected_at,
        sourceModule: 'STAGE_4A_UNIFIED_INTELLIGENCE',
        eventCategory: anomaly.category,
        agentId: anomaly.agent_id,
        actorId: anomaly.agent_id,
        targetResource: null,
        severity: anomaly.severity,
        observedAction: anomaly.category,
        policyDecision: 'ANOMALY_FLAGGED',
        executionOutcome: anomaly.provenance,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'DERIVED_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Behavioral Anomaly [${anomaly.category}] on ${anomaly.agent_id}: ${anomaly.observed_behavior}`,
        tags: ['stage4a_intelligence', 'behavioral_anomaly', anomaly.category.toLowerCase()],
      });
    }

    // 7. STAGE 4B ATTACK SIMULATION
    for (const sim of store.attackSimulationRuns) {
      for (const stage of sim.stages) {
        const { refs, verificationStatus } = buildEvidenceRefs({
          sourceRecordId: stage.stage_code,
          requestId: stage.request_id,
          oracleEvidenceId: stage.evidence_id,
        });
        pushSignal({
          eventId: `SIG-S4B-${sim.run_id}-${stage.stage_code}`,
          transactionId: stage.request_id ?? stage.stage_code,
          correlationId: sim.run_id,
          timestamp: stage.timestamp,
          sourceModule: 'STAGE_4B_ATTACK_SIMULATION',
          eventCategory: sim.scenario_id,
          agentId: sim.attacker.agent_id,
          actorId: sim.executed_by,
          targetResource: sim.target.resource_code,
          severity: stage.decision === 'DENY' ? 'HIGH' : 'MEDIUM',
          observedAction: `${stage.stage_code}:${stage.label}`,
          policyDecision: stage.decision ?? 'EVALUATED',
          executionOutcome: stage.status,
          evidenceReferences: refs,
          provenance: 'SYNTHETIC_DEMO_EVIDENCE',
          synthetic: true,
          verificationStatus,
          summary: `Stage 4B Simulation [${sim.scenario_title}] stage ${stage.label}: ${stage.detail}`,
          tags: ['stage4b_simulation', sim.scenario_id.toLowerCase()],
        });
      }
    }

    // 8. STAGE 5D E2E TRUST TRANSACTIONS
    for (const tx of store.e2eTransactions) {
      const isSynth = tx.is_synthetic || isSyntheticAgent(tx.target_synthetic_agent_id);
      const reqId = tx.attack_request_ids[0] ?? tx.transaction_id;
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: tx.transaction_id,
        requestId: reqId,
      });
      pushSignal({
        eventId: `SIG-S5D-${tx.transaction_id}`,
        transactionId: tx.transaction_id,
        correlationId: tx.transaction_id,
        timestamp: tx.completed_at ?? tx.started_at,
        sourceModule: 'STAGE_5D_E2E_TRUST',
        eventCategory: tx.scenario_id,
        agentId: tx.target_synthetic_agent_id,
        actorId: tx.initiating_operator,
        targetResource: tx.target_resource_code,
        severity:
          tx.verdict.outcome === 'VERIFICATION_FAILED' ||
          tx.verdict.outcome === 'ATTACK_DETECTED_RESPONSE_FAILED' ||
          tx.verdict.outcome === 'LIFECYCLE_INCOMPLETE'
            ? 'CRITICAL'
            : tx.verdict.outcome === 'EVIDENCE_INCOMPLETE'
            ? 'HIGH'
            : 'INFO',
        observedAction: `E2E_WORKFLOW:${tx.target_resource_code}`,
        policyDecision: tx.verdict.outcome,
        executionOutcome: tx.status,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 5D E2E Trust Transaction ${tx.transaction_id} (${tx.scenario_title}): ${tx.verdict.outcome}`,
        tags: ['stage5d_e2e', tx.verdict.outcome.toLowerCase()],
      });
    }

    // 9. STAGE 7A AI SECURITY — Prompt Injection & Jailbreak Detections
    for (const ev of store.aiSecurityEvents) {
      const isSynth = ev.is_synthetic_demo || isSyntheticAgent(ev.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: ev.event_id,
        requestId: ev.assessment_id,
        auditRecordId: ev.audit_record_id,
        proofLoopDigest: ev.proofloop_digest,
        oracleEvidenceId: ev.oracle_evidence_id,
        incidentId: ev.phantom_incident_id,
      });
      pushSignal({
        eventId: `SIG-S7A-${ev.event_id}`,
        transactionId: ev.session_id ?? ev.assessment_id,
        correlationId: ev.session_id ?? ev.assessment_id,
        timestamp: ev.created_at,
        sourceModule: 'STAGE_7A_AI_SECURITY',
        eventCategory: ev.primary_category ?? 'PROMPT_INSPECTION',
        agentId: ev.agent_id,
        actorId: ev.actor,
        targetResource: ev.untrusted_tiers.join(',') || 'AI_PROMPT_PIPELINE',
        severity:
          ev.risk_level === 'CRITICAL'
            ? 'CRITICAL'
            : ev.risk_level === 'HIGH'
            ? 'HIGH'
            : ev.risk_level === 'MEDIUM'
            ? 'MEDIUM'
            : 'LOW',
        observedAction: ev.primary_category
          ? `PROMPT_INJECTION_${ev.primary_category}`
          : 'PROMPT_INSPECTED',
        policyDecision: ev.decision,
        executionOutcome: ev.blocked ? 'BLOCKED_OR_QUARANTINED' : 'ALLOWED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7A AI Security [${ev.decision}] score=${ev.risk_score} category=${ev.primary_category ?? 'CLEAN'}: ${ev.detection_reasons[0] ?? 'Inspected'}`,
        tags: [
          'stage7a_ai_security',
          ev.decision.toLowerCase(),
          ...(ev.detected_categories.map((c) => c.toLowerCase())),
          ...(ev.jailbreak_detected ? ['jailbreak'] : []),
        ],
      });
    }

    // 10. STAGE 7B TOOL GATEWAY — Tool Execution Records
    for (const te of store.toolGatewayExecutions) {
      const isSynth = te.is_synthetic_demo || isSyntheticAgent(te.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: te.execution_id,
        requestId: te.request_id,
        auditRecordId: te.audit_record_id,
        proofLoopVerificationId: te.proofloop_verification_id,
        proofLoopDigest: te.proofloop_digest,
        oracleEvidenceId: te.oracle_evidence_id,
        incidentId: te.phantom_incident_id,
      });
      const severity =
        te.status === 'DENIED' || te.status === 'BLOCKED' || te.status === 'OUTPUT_BLOCKED'
          ? te.risk_classification === 'CRITICAL'
            ? 'CRITICAL'
            : 'HIGH'
          : te.status === 'APPROVAL_REQUIRED'
          ? 'MEDIUM'
          : 'LOW';

      pushSignal({
        eventId: `SIG-S7B-${te.execution_id}`,
        transactionId: te.request_id,
        correlationId: te.stage7a_assessment_id ?? te.request_id,
        timestamp: te.completed_at || te.created_at,
        sourceModule: 'STAGE_7B_TOOL_GATEWAY',
        eventCategory:
          te.status === 'SUCCEEDED'
            ? 'AUTHORIZED_TOOL_EXECUTION'
            : `TOOL_EXECUTION_${te.status}`,
        agentId: te.agent_id,
        actorId: te.requested_by_actor,
        targetResource: te.tool_id,
        severity,
        observedAction: `invoke_tool:${te.tool_id}`,
        policyDecision: te.decision,
        executionOutcome: te.status,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7B Tool Gateway [${te.status}] agent=${te.agent_id} tool=${te.tool_id}: ${te.reason}`,
        tags: [
          'stage7b_tool_gateway',
          te.status.toLowerCase(),
          te.tool_id.toLowerCase(),
          ...te.abuse_signals.map((s) => s.toLowerCase()),
        ],
      });
    }

    // 11. STAGE 7C AGENT TRUST — Agent-to-Agent Messages & Delegation Trusts
    for (const msg of store.agentMessageLog) {
      const isSynth =
        msg.is_synthetic_demo ||
        isSyntheticAgent(msg.sender_agent_id) ||
        isSyntheticAgent(msg.receiver_agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: msg.routing_id,
        requestId: msg.message_id,
        auditRecordId: msg.audit_record_id,
        proofLoopDigest: msg.proofloop_digest,
        oracleEvidenceId: msg.oracle_evidence_id,
        incidentId: msg.phantom_incident_id,
      });
      const isBlocked =
        msg.status !== 'DELIVERED' && msg.status !== 'DELIVERED_WITH_RESTRICTIONS';

      pushSignal({
        eventId: `SIG-S7C-MSG-${msg.routing_id}`,
        transactionId: msg.message_id,
        correlationId: msg.correlation_id || msg.message_id,
        timestamp: msg.processed_at,
        sourceModule: 'STAGE_7C_AGENT_TRUST',
        eventCategory: `A2A_${msg.status}`,
        agentId: msg.sender_agent_id,
        actorId: msg.sender_agent_id,
        targetResource: msg.receiver_agent_id,
        severity: isBlocked
          ? !msg.signature_valid ||
            !msg.digest_valid ||
            msg.status === 'REPLAY_BLOCKED' ||
            msg.status === 'CONFUSED_DEPUTY_BLOCKED'
            ? 'CRITICAL'
            : 'HIGH'
          : 'LOW',
        observedAction: `a2a_${msg.message_type.toLowerCase()}:${msg.sender_agent_id}->${msg.receiver_agent_id}`,
        policyDecision: msg.trust_decision,
        executionOutcome: msg.status,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7C A2A [${msg.status}] ${msg.sender_agent_id} -> ${msg.receiver_agent_id} (${msg.message_type}): ${msg.reason}`,
        tags: [
          'stage7c_agent_trust',
          msg.status.toLowerCase(),
          msg.trust_decision.toLowerCase(),
          ...(!msg.signature_valid ? ['impersonation_or_invalid_sig'] : []),
          ...(!msg.digest_valid ? ['signed_message_tampering'] : []),
          ...(msg.status === 'REPLAY_BLOCKED' ? ['message_replay'] : []),
          ...(msg.status === 'CONFUSED_DEPUTY_BLOCKED' ? ['confused_deputy'] : []),
          ...(msg.status === 'DELEGATION_REJECTED' ? ['delegation_violation'] : []),
        ],
      });
    }

    // 12. STAGE 7D MEMORY, RAG & DLP
    for (const mem of store.aiMemoryRecords) {
      if (mem.poisoning_detected || mem.tamper_detected || mem.status !== 'ACTIVE') {
        const isSynth = mem.is_synthetic_demo || isSyntheticAgent(mem.owner_agent_id);
        const { refs, verificationStatus } = buildEvidenceRefs({
          sourceRecordId: mem.memory_id,
          auditRecordId: mem.audit_record_id,
          proofLoopDigest: mem.proofloop_digest,
          oracleEvidenceId: mem.oracle_evidence_id,
          incidentId: mem.phantom_incident_id,
        });
        pushSignal({
          eventId: `SIG-S7D-MEM-${mem.memory_id}`,
          transactionId: mem.memory_id,
          correlationId: mem.source_ref || mem.memory_id,
          timestamp: mem.updated_at,
          sourceModule: 'STAGE_7D_MEMORY_RAG_DLP',
          eventCategory: mem.poisoning_detected
            ? 'MEMORY_POISONING_DETECTED'
            : mem.tamper_detected
            ? 'MEMORY_TAMPER_DETECTED'
            : `MEMORY_${mem.status}`,
          agentId: mem.owner_agent_id,
          actorId: mem.created_by,
          targetResource: `memory:${mem.namespace}/${mem.memory_id}`,
          severity: mem.poisoning_detected || mem.tamper_detected ? 'CRITICAL' : 'MEDIUM',
          observedAction: `memory_write:${mem.memory_id}`,
          policyDecision: mem.status,
          executionOutcome: mem.status,
          evidenceReferences: refs,
          provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
          synthetic: isSynth,
          verificationStatus,
          summary: `Stage 7D Memory [${mem.status}] owner=${mem.owner_agent_id} title="${mem.title}" poisoning=${mem.poisoning_detected} tamper=${mem.tamper_detected}`,
          tags: [
            'stage7d_memory',
            mem.status.toLowerCase(),
            ...(mem.poisoning_detected ? ['memory_poisoning'] : []),
            ...(mem.tamper_detected ? ['memory_tampering'] : []),
          ],
        });
      }
    }

    for (const acc of store.aiMemoryAccessLog) {
      if (!acc.allowed || acc.violation_code) {
        const isSynth = isSyntheticAgent(acc.requester_agent_id);
        const { refs, verificationStatus } = buildEvidenceRefs({
          sourceRecordId: `${acc.memory_id}-${acc.checked_at}`,
          auditRecordId: acc.audit_record_id,
          proofLoopDigest: acc.proofloop_digest,
          oracleEvidenceId: acc.oracle_evidence_id,
          incidentId: acc.phantom_incident_id,
        });
        pushSignal({
          eventId: `SIG-S7D-MEMACC-${acc.memory_id}-${acc.checked_at}`,
          transactionId: acc.memory_id,
          correlationId: acc.memory_id,
          timestamp: acc.checked_at,
          sourceModule: 'STAGE_7D_MEMORY_RAG_DLP',
          eventCategory: acc.violation_code ?? 'MEMORY_ACCESS_VIOLATION',
          agentId: acc.requester_agent_id,
          actorId: acc.requester_actor,
          targetResource: acc.memory_id,
          severity: 'HIGH',
          observedAction: `memory_${acc.action.toLowerCase()}:${acc.memory_id}`,
          policyDecision: acc.decision,
          executionOutcome: 'BLOCKED',
          evidenceReferences: refs,
          provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
          synthetic: isSynth,
          verificationStatus,
          summary: `Stage 7D Memory Access [${acc.decision}] by ${acc.requester_agent_id ?? acc.requester_actor} on ${acc.memory_id}: ${acc.reason}`,
          tags: [
            'stage7d_memory_access',
            acc.decision.toLowerCase(),
            ...(acc.violation_code ? [acc.violation_code.toLowerCase()] : []),
          ],
        });
      }
    }

    for (const rag of store.ragRetrievalLogs) {
      const isSynth = rag.is_synthetic_demo || isSyntheticAgent(rag.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: rag.retrieval_id,
        requestId: rag.request_id,
        auditRecordId: rag.audit_record_id,
        proofLoopDigest: rag.proofloop_digest,
        oracleEvidenceId: rag.oracle_evidence_id,
        incidentId: rag.phantom_incident_id,
      });
      const hasBlocks = rag.blocked_items.length > 0 || !rag.allowed;
      pushSignal({
        eventId: `SIG-S7D-RAG-${rag.retrieval_id}`,
        transactionId: rag.request_id,
        correlationId: rag.request_id,
        timestamp: rag.checked_at,
        sourceModule: 'STAGE_7D_MEMORY_RAG_DLP',
        eventCategory: hasBlocks ? 'RAG_POISONING_OR_INTEGRITY_BLOCK' : 'RAG_VERIFIED_RETRIEVAL',
        agentId: rag.agent_id,
        actorId: rag.agent_id,
        targetResource: rag.blocked_items[0]?.doc_id ?? 'RAG_CORPUS',
        severity: hasBlocks ? 'HIGH' : 'LOW',
        observedAction: `rag_retrieve:${rag.blocked_items[0]?.doc_id ?? 'corpus'}`,
        policyDecision: rag.decision,
        executionOutcome: rag.allowed ? 'RETRIEVED_ISOLATED' : 'BLOCKED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7D RAG Retrieval [${rag.decision}] agent=${rag.agent_id} blocked_items=${rag.blocked_items.length}: ${rag.reason}`,
        tags: [
          'stage7d_rag',
          rag.decision.toLowerCase(),
          ...rag.blocked_items.map((b) => b.reason_code.toLowerCase()),
        ],
      });
    }

    for (const dlp of store.dlpEvents) {
      const isSynth = dlp.is_synthetic_demo || isSyntheticAgent(dlp.agent_id);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: dlp.event_id,
        requestId: dlp.request_id,
        auditRecordId: dlp.audit_record_id,
        proofLoopDigest: dlp.proofloop_digest,
        oracleEvidenceId: dlp.oracle_evidence_id,
        incidentId: dlp.phantom_incident_id,
      });
      pushSignal({
        eventId: `SIG-S7D-DLP-${dlp.event_id}`,
        transactionId: dlp.request_id,
        correlationId: dlp.request_id,
        timestamp: dlp.timestamp,
        sourceModule: 'STAGE_7D_MEMORY_RAG_DLP',
        eventCategory: `DLP_${dlp.target_type}_${dlp.decision}`,
        agentId: dlp.agent_id,
        actorId: dlp.actor,
        targetResource: dlp.egress_evaluation?.destination_id ?? dlp.target_type,
        severity:
          dlp.risk_level === 'CRITICAL'
            ? 'CRITICAL'
            : dlp.risk_level === 'HIGH'
            ? 'HIGH'
            : dlp.risk_level === 'MEDIUM'
            ? 'MEDIUM'
            : 'LOW',
        observedAction: `dlp_inspect:${dlp.target_type}`,
        policyDecision: dlp.decision,
        executionOutcome: dlp.allowed
          ? dlp.redacted
            ? 'ALLOWED_REDACTED'
            : 'ALLOWED'
          : 'BLOCKED_OR_QUARANTINED',
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7D DLP [${dlp.decision}] target=${dlp.target_type} findings=${dlp.findings_count}: ${dlp.reason}`,
        tags: [
          'stage7d_dlp',
          dlp.decision.toLowerCase(),
          dlp.target_type.toLowerCase(),
          ...dlp.findings.map((f) => f.category.toLowerCase()),
        ],
      });
    }

    // 13. STAGE 7E SUPPLY CHAIN, PLUGINS & RED-TEAM
    for (const mv of store.modelVerificationLogs) {
      const model = store.aiModelRegistry.find((m) => m.model_id === mv.model_id);
      const isSynth = Boolean(model?.is_synthetic_demo);
      const ownerAgentId =
        model && store.agents.some((a) => a.id === model.model_owner)
          ? model.model_owner
          : store.agents[0]?.id ?? null;
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: mv.verification_id,
        auditRecordId: mv.audit_record_id,
        proofLoopDigest: mv.proofloop_digest,
        oracleEvidenceId: mv.oracle_evidence_id,
        incidentId: mv.phantom_incident_id,
      });
      pushSignal({
        eventId: `SIG-S7E-MDL-${mv.verification_id}`,
        transactionId: mv.verification_id,
        correlationId: mv.model_id,
        timestamp: mv.verified_at,
        sourceModule: 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM',
        eventCategory: mv.verified
          ? 'MODEL_INTEGRITY_VERIFIED'
          : `MODEL_${mv.integrity_status}`,
        agentId: ownerAgentId,
        actorId: model?.model_owner ?? 'system',
        targetResource: mv.model_id,
        severity: !mv.verified || mv.config_violations.length > 0 ? 'CRITICAL' : 'INFO',
        observedAction: `verify_model:${mv.model_id}`,
        policyDecision: mv.verified ? 'ALLOW' : 'BLOCK',
        executionOutcome: mv.integrity_status,
        evidenceReferences: refs,
        provenance: isSynth
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : !mv.verified && mv.integrity_status === 'UNVERIFIED'
          ? 'UNVERIFIED_EVIDENCE'
          : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus: mv.verified ? verificationStatus : 'VERIFICATION_FAILED',
        summary: `Stage 7E Model Verification [${mv.integrity_status}] model=${mv.model_id}: ${mv.reason}`,
        tags: [
          'stage7e_supply_chain',
          'model_integrity',
          mv.integrity_status.toLowerCase(),
          ...mv.config_violations.map((v) => v.toLowerCase()),
        ],
      });
    }

    for (const pr of store.pluginReviewLogs) {
      const plugin = store.aiPlugins.find((p) => p.plugin_id === pr.plugin_id);
      const isSynth = Boolean(plugin?.is_synthetic_demo);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: pr.review_id,
        auditRecordId: pr.audit_record_id,
        proofLoopDigest: pr.proofloop_digest,
        oracleEvidenceId: pr.oracle_evidence_id,
        incidentId: pr.phantom_incident_id,
      });
      pushSignal({
        eventId: `SIG-S7E-PLG-${pr.review_id}`,
        transactionId: pr.review_id,
        correlationId: pr.plugin_id,
        timestamp: pr.reviewed_at,
        sourceModule: 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM',
        eventCategory: pr.allowed
          ? 'PLUGIN_INTEGRITY_APPROVED'
          : `PLUGIN_${pr.decision}`,
        agentId: plugin?.owner_agent_id ?? null,
        actorId: plugin?.owner ?? 'system',
        targetResource: pr.plugin_id,
        severity: !pr.allowed || pr.violations.length > 0 ? 'HIGH' : 'INFO',
        observedAction: `review_plugin:${pr.plugin_id}`,
        policyDecision: pr.decision,
        executionOutcome: pr.status,
        evidenceReferences: refs,
        provenance: isSynth ? 'SYNTHETIC_DEMO_EVIDENCE' : 'LIVE_BACKEND_EVIDENCE',
        synthetic: isSynth,
        verificationStatus,
        summary: `Stage 7E Plugin Review [${pr.decision}] plugin=${pr.plugin_id} owner_agent=${plugin?.owner_agent_id ?? 'N/A'}: ${pr.reason}`,
        tags: [
          'stage7e_supply_chain',
          'plugin_security',
          pr.decision.toLowerCase(),
          ...pr.violations.map((v) => v.toLowerCase()),
        ],
      });
    }

    for (const alert of store.supplyChainAlerts) {
      const plugin =
        alert.component_type === 'PLUGIN'
          ? store.aiPlugins.find((p) => p.plugin_id === alert.component_id)
          : null;
      const model =
        alert.component_type === 'MODEL'
          ? store.aiModelRegistry.find((m) => m.model_id === alert.component_id)
          : null;
      const agentId =
        plugin?.owner_agent_id ??
        (model && store.agents.some((a) => a.id === model.model_owner)
          ? model.model_owner
          : null);
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: alert.alert_id,
      });
      pushSignal({
        eventId: `SIG-S7E-ALT-${alert.alert_id}`,
        transactionId: alert.alert_id,
        correlationId: alert.component_id,
        timestamp: alert.detected_at,
        sourceModule: 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM',
        eventCategory: alert.code,
        agentId,
        actorId: 'supply-chain-monitor',
        targetResource: alert.component_id,
        severity: alert.severity,
        observedAction: `supply_chain_alert:${alert.component_type}:${alert.component_id}`,
        policyDecision: 'ALERT_RAISED',
        executionOutcome: alert.code,
        evidenceReferences: refs,
        provenance: alert.is_synthetic_demo
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'LIVE_BACKEND_EVIDENCE',
        synthetic: alert.is_synthetic_demo,
        verificationStatus,
        summary: `Stage 7E Supply Chain Alert [${alert.code}] on ${alert.component_type} ${alert.component_id}: ${alert.detail}`,
        tags: ['stage7e_supply_chain', alert.component_type.toLowerCase(), alert.code.toLowerCase()],
      });
    }

    for (const rt of store.redTeamRuns) {
      const { refs, verificationStatus } = buildEvidenceRefs({
        sourceRecordId: rt.run_id,
        auditRecordId: rt.audit_record_id,
        proofLoopDigest: rt.proofloop_digest,
        oracleEvidenceId: rt.oracle_evidence_id,
      });
      pushSignal({
        eventId: `SIG-S7E-RT-${rt.run_id}`,
        transactionId: rt.run_id,
        correlationId: rt.run_id,
        timestamp: rt.completed_at ?? rt.updated_at,
        sourceModule: 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM',
        eventCategory: 'RED_TEAM_VALIDATION_RUN',
        agentId: null,
        actorId: rt.initiated_by,
        targetResource: 'TRUSTFABRIC_DEFENSE_STACK',
        severity:
          rt.summary.defense_failed_count > 0 || rt.summary.not_detected_count > 0
            ? 'CRITICAL'
            : rt.summary.defense_partial_count > 0
            ? 'MEDIUM'
            : 'INFO',
        observedAction: `red_team_run:${rt.run_id}`,
        policyDecision:
          rt.summary.defense_failed_count === 0 ? 'DEFENSE_VALIDATED' : 'DEFENSE_GAP_DETECTED',
        executionOutcome: rt.status,
        evidenceReferences: refs,
        provenance: 'SYNTHETIC_DEMO_EVIDENCE',
        synthetic: true,
        verificationStatus,
        summary: `Stage 7E Red-Team Run ${rt.run_id}: ${rt.summary.defense_successful_count}/${rt.summary.executed_count} defenses validated`,
        tags: ['stage7e_red_team', rt.status.toLowerCase()],
      });
    }

    // Sort chronologically ascending
    signals.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    return signals;
  }
}
