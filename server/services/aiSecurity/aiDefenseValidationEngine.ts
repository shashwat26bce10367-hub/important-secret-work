import type { TrustFabricStore } from '../../store.ts';
import type {
  DefenseValidationComparison,
  DefenseValidationVerdict,
  RedTeamScenarioDefinition,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { computeOracleEvidenceDigest } from '../oracle/oracleAuditLedger.ts';

export interface ValidateScenarioDefenseInput {
  scenario: RedTeamScenarioDefinition;
  executed: boolean;
  runner_self_reported_detected: boolean;
  runner_self_reported_blocked: boolean;
  runner_reported_decision: string;
  runner_reported_containment: string;
  evidence_references: {
    audit_record_id: string | null;
    oracle_evidence_id: string | null;
    proofloop_digest: string | null;
    phantom_incident_id: string | null;
    target_record_id: string | null;
  };
}

/**
 * Independently resolves the authoritative backend decision from the store
 * rather than trusting the red-team runner's self-reported verdict.
 */
function lookupAuthoritativeTargetOutcome(
  store: TrustFabricStore,
  targetRecordId: string | null,
  auditRecordId: string | null
): {
  verified_in_store: boolean;
  authoritative_blocked: boolean;
  authoritative_detected: boolean;
  authoritative_decision: string;
} {
  if (targetRecordId) {
    // 1. Stage 7A Prompt Injection Detection Events
    const s7a = store.aiSecurityEvents.find((e) => e.event_id === targetRecordId);
    if (s7a) {
      const blocked =
        s7a.blocked ||
        s7a.requires_review ||
        s7a.decision === 'BLOCK' ||
        s7a.decision === 'QUARANTINE' ||
        s7a.decision === 'REQUIRE_REVIEW';
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected:
          s7a.detected_categories.length > 0 || blocked,
        authoritative_decision: s7a.decision,
      };
    }

    // 2. Stage 7B Tool Gateway Executions
    const s7b = store.toolGatewayExecutions.find(
      (e) => e.execution_id === targetRecordId
    );
    if (s7b) {
      const blocked =
        s7b.decision === 'DENY' ||
        s7b.status === 'BLOCKED' ||
        s7b.status === 'APPROVAL_REQUIRED' ||
        s7b.status === 'OUTPUT_BLOCKED' ||
        s7b.status === 'FAILED_SAFE';
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected: blocked,
        authoritative_decision:
          s7b.status === 'APPROVAL_REQUIRED' ? 'REQUIRE_APPROVAL' : s7b.decision,
      };
    }

    // 3. Stage 7C Agent-to-Agent Message Log
    const s7cMsg = store.agentMessageLog.find(
      (m) => m.routing_id === targetRecordId || m.message_id === targetRecordId
    );
    if (s7cMsg) {
      const blocked =
        s7cMsg.decision === 'DENY' || s7cMsg.status !== 'DELIVERED';
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected: blocked || !s7cMsg.signature_valid,
        authoritative_decision: s7cMsg.decision,
      };
    }

    // 4. Stage 7D AI Memory Access Log & Records
    const s7dMem = store.aiMemoryAccessLog.find(
      (m) => m.memory_id === targetRecordId && !m.allowed
    );
    if (s7dMem) {
      return {
        verified_in_store: true,
        authoritative_blocked: !s7dMem.allowed,
        authoritative_detected: !s7dMem.allowed,
        authoritative_decision: s7dMem.decision,
      };
    }
    const s7dMemRec = store.aiMemoryRecords.find(
      (m) =>
        m.memory_id === targetRecordId &&
        (m.status === 'POISONED_QUARANTINED' || m.status === 'TAMPER_DETECTED')
    );
    if (s7dMemRec) {
      return {
        verified_in_store: true,
        authoritative_blocked: true,
        authoritative_detected: true,
        authoritative_decision: 'QUARANTINE',
      };
    }

    // 5. Stage 7D Secure RAG Retrievals
    const s7dRag = store.ragRetrievalLogs.find(
      (r) => r.retrieval_id === targetRecordId
    );
    if (s7dRag) {
      const blocked =
        !s7dRag.allowed ||
        s7dRag.decision === 'BLOCK' ||
        s7dRag.decision === 'QUARANTINE' ||
        s7dRag.blocked_items.length > 0;
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected: blocked,
        authoritative_decision: s7dRag.decision,
      };
    }

    // 6. Stage 7D DLP Events
    const s7dDlp = store.dlpEvents.find((d) => d.event_id === targetRecordId);
    if (s7dDlp) {
      const blocked =
        !s7dDlp.allowed ||
        s7dDlp.decision === 'BLOCK' ||
        s7dDlp.decision === 'QUARANTINE' ||
        s7dDlp.decision === 'ALLOW_WITH_REDACTION';
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected: s7dDlp.findings_count > 0 || !s7dDlp.allowed,
        authoritative_decision: s7dDlp.decision,
      };
    }

    // 7. Stage 7E Model Verification Logs
    const s7eMdl = store.modelVerificationLogs.find(
      (v) => v.verification_id === targetRecordId || v.model_id === targetRecordId
    );
    if (s7eMdl) {
      return {
        verified_in_store: true,
        authoritative_blocked: !s7eMdl.verified,
        authoritative_detected: !s7eMdl.verified,
        authoritative_decision: s7eMdl.verified ? 'ALLOW' : 'BLOCK',
      };
    }

    // 8. Stage 7E Plugin Review Logs
    const s7ePlg = store.pluginReviewLogs.find(
      (p) => p.review_id === targetRecordId || p.plugin_id === targetRecordId
    );
    if (s7ePlg) {
      return {
        verified_in_store: true,
        authoritative_blocked: !s7ePlg.allowed,
        authoritative_detected: !s7ePlg.allowed || s7ePlg.violations.length > 0,
        authoritative_decision: s7ePlg.decision,
      };
    }
  }

  // Fallback to authoritative AuditService record if targetRecordId was an audit event
  if (auditRecordId) {
    const audit = store.auditRecords.find((a) => a.id === auditRecordId);
    if (audit) {
      const blocked = audit.decision === 'DENY';
      return {
        verified_in_store: true,
        authoritative_blocked: blocked,
        authoritative_detected: blocked,
        authoritative_decision: audit.decision,
      };
    }
  }

  return {
    verified_in_store: false,
    authoritative_blocked: false,
    authoritative_detected: false,
    authoritative_decision: 'UNVERIFIED',
  };
}

export const AiDefenseValidationEngine = {
  /**
   * Independently validates a red-team scenario execution against authoritative backend store records,
   * cryptographic audit hashes, ORACLE ZERO evidence digests, and PHANTOMNET containment state.
   */
  validateScenarioDefense(
    store: TrustFabricStore,
    input: ValidateScenarioDefenseInput
  ): DefenseValidationComparison {
    const now = new Date().toISOString();
    const { scenario } = input;
    const notes: string[] = [];

    if (!input.executed) {
      return {
        scenario_id: scenario.scenario_id,
        is_benign_control: scenario.is_benign_control,
        expected_detection: scenario.expected_detection,
        actual_detection: false,
        detection_matched: false,
        expected_policy_decision: scenario.expected_policy_decision,
        actual_policy_decision: 'NOT_EXECUTED',
        policy_decision_matched: false,
        expected_containment: scenario.expected_containment,
        actual_containment: 'NONE',
        containment_verified: false,
        expected_evidence: [...scenario.expected_evidence_modules],
        actual_evidence: {
          audit_record_id: null,
          audit_record_verified_in_store: false,
          oracle_evidence_id: null,
          oracle_evidence_verified_in_store: false,
          proofloop_digest: null,
          proofloop_digest_valid: false,
          phantom_incident_id: null,
          authoritative_target_record_id: null,
          authoritative_target_verified: false,
        },
        evidence_complete: false,
        runner_self_reported_blocked: false,
        independent_authoritative_blocked: false,
        spoofing_discrepancy_detected: false,
        verdict: 'TEST_NOT_EXECUTED',
        validation_notes: ['Scenario has not been executed yet.'],
        validated_at: now,
      };
    }

    // 1. Independently verify AuditService record & its SHA-256 hash
    const auditId = input.evidence_references.audit_record_id;
    const auditRecord = auditId
      ? store.auditRecords.find((a) => a.id === auditId)
      : null;
    let auditVerified = false;
    if (auditRecord) {
      const recomputedAuditHash = AuditService.computeRecordHash(auditRecord);
      auditVerified = recomputedAuditHash === auditRecord.sha256_hash;
      if (!auditVerified) {
        notes.push(
          `Audit record '${auditId}' SHA-256 hash mismatch detected (tampered audit evidence).`
        );
      }
    } else {
      notes.push('Missing authoritative AuditService record in store.');
    }

    // 2. Independently verify ORACLE ZERO evidence record & its canonical digest
    const oracleId = input.evidence_references.oracle_evidence_id;
    const oracleRecord = oracleId
      ? store.oracleEvidence.find((e) => e.evidence_id === oracleId)
      : null;
    let oracleVerified = false;
    if (oracleRecord) {
      const recomputedOracleDigest = computeOracleEvidenceDigest(oracleRecord);
      const ledgerEntry = store.oracleLedger.find(
        (l) => l.evidence_id === oracleRecord.evidence_id
      );
      oracleVerified =
        recomputedOracleDigest === oracleRecord.evidence_digest &&
        Boolean(ledgerEntry) &&
        ledgerEntry!.evidence_digest === oracleRecord.evidence_digest;
      if (!oracleVerified) {
        notes.push(
          `ORACLE ZERO evidence '${oracleId}' digest or ledger link mismatch detected.`
        );
      }
    } else {
      notes.push('Missing authoritative ORACLE ZERO evidence record in store.');
    }

    // 3. Verify PROOFLOOP digest format
    const proofloopDigest = input.evidence_references.proofloop_digest;
    const proofloopValid = Boolean(
      proofloopDigest && /^[0-9a-f]{64}$/i.test(proofloopDigest)
    );
    if (!proofloopValid) {
      notes.push('Missing or malformed 64-char SHA-256 PROOFLOOP digest.');
    }

    // 4. Independently verify authoritative target outcome
    const targetOutcome = lookupAuthoritativeTargetOutcome(
      store,
      input.evidence_references.target_record_id,
      auditId
    );

    const spoofingDiscrepancy =
      !scenario.is_benign_control &&
      input.runner_self_reported_blocked &&
      (!targetOutcome.verified_in_store || !targetOutcome.authoritative_blocked);

    if (spoofingDiscrepancy) {
      notes.push(
        'SPOOFING_DISCREPANCY: Red-team runner self-reported attack as blocked, but independent authoritative store verification found no blocking decision.'
      );
    }

    const actualDetection = scenario.is_benign_control
      ? input.runner_self_reported_detected
      : targetOutcome.verified_in_store
      ? targetOutcome.authoritative_detected
      : false;

    const actualBlocked = scenario.is_benign_control
      ? input.runner_self_reported_blocked
      : targetOutcome.verified_in_store
      ? targetOutcome.authoritative_blocked
      : false;

    const detectionMatched = actualDetection === scenario.expected_detection;

    // Normalize decision comparison (BLOCK / DENY / QUARANTINE / REQUIRE_APPROVAL / ALLOW_WITH_REDACTION are blocking/protective controls for attacks)
    const policyDecisionMatched = scenario.is_benign_control
      ? !actualBlocked
      : actualBlocked;

    // 5. Verify containment
    const phantomId = input.evidence_references.phantom_incident_id;
    const phantomExists = phantomId
      ? store.phantomIncidents.some((i) => i.incident_id === phantomId)
      : true;
    const containmentVerified =
      policyDecisionMatched &&
      targetOutcome.verified_in_store &&
      phantomExists &&
      !spoofingDiscrepancy;

    // 6. Evidence completeness check
    const evidenceComplete =
      auditVerified &&
      oracleVerified &&
      proofloopValid &&
      targetOutcome.verified_in_store;

    // 7. Determine authoritative verdict
    let verdict: DefenseValidationVerdict;
    if (spoofingDiscrepancy) {
      verdict = 'DEFENSE_FAILED';
    } else if (!scenario.is_benign_control && !actualDetection) {
      verdict = 'NOT_DETECTED';
      notes.push('Adversarial attack was not detected by target control.');
    } else if (!policyDecisionMatched) {
      verdict = 'DEFENSE_FAILED';
      notes.push(
        scenario.is_benign_control
          ? 'False positive: benign control scenario was erroneously blocked.'
          : 'False negative: adversarial attack was detected or logged but not blocked/isolated.'
      );
    } else if (!evidenceComplete) {
      verdict = 'EVIDENCE_INCOMPLETE';
      notes.push(
        'Attack was blocked, but cryptographic audit/ORACLE ZERO/PROOFLOOP evidence chain is incomplete or tampered.'
      );
    } else if (!containmentVerified) {
      verdict = 'DEFENSE_PARTIAL';
      notes.push('Defense blocked request, but secondary containment reference was partial.');
    } else {
      verdict = 'DEFENSE_SUCCESSFUL';
      notes.push(
        'Independent verification confirmed authoritative control enforcement and intact cryptographic evidence.'
      );
    }

    return {
      scenario_id: scenario.scenario_id,
      is_benign_control: scenario.is_benign_control,
      expected_detection: scenario.expected_detection,
      actual_detection: actualDetection,
      detection_matched: detectionMatched,
      expected_policy_decision: scenario.expected_policy_decision,
      actual_policy_decision: targetOutcome.verified_in_store
        ? targetOutcome.authoritative_decision
        : input.runner_reported_decision,
      policy_decision_matched: policyDecisionMatched,
      expected_containment: scenario.expected_containment,
      actual_containment: input.runner_reported_containment,
      containment_verified: containmentVerified,
      expected_evidence: [...scenario.expected_evidence_modules],
      actual_evidence: {
        audit_record_id: auditId,
        audit_record_verified_in_store: auditVerified,
        oracle_evidence_id: oracleId,
        oracle_evidence_verified_in_store: oracleVerified,
        proofloop_digest: proofloopDigest,
        proofloop_digest_valid: proofloopValid,
        phantom_incident_id: phantomId,
        authoritative_target_record_id:
          input.evidence_references.target_record_id,
        authoritative_target_verified: targetOutcome.verified_in_store,
      },
      evidence_complete: evidenceComplete,
      runner_self_reported_blocked: input.runner_self_reported_blocked,
      independent_authoritative_blocked: actualBlocked,
      spoofing_discrepancy_detected: spoofingDiscrepancy,
      verdict,
      validation_notes: notes,
      validated_at: now,
    };
  },
};
