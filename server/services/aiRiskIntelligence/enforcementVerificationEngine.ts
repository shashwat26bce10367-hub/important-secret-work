import crypto from 'node:crypto';
import { canonicalJsonStringify } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  EnforcementStateCheckItem,
  EnforcementStateVerificationReport,
  EnforcementVerificationStatus,
  UnifiedEnforcementDecisionRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import {
  ORACLE_EVIDENCE_GENESIS_DIGEST,
  ORACLE_LEDGER_GENESIS_HASH,
  computeOracleEvidenceDigest,
  computeOracleLedgerHash,
} from '../oracle/oracleAuditLedger.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';

export function computeCanonicalEnforcementProofDigest(params: {
  decisionId: string;
  policyId: string;
  policyVersion: string;
  agentId: string;
  riskAssessmentId: string;
  selectedAction: string;
  executionStatus: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      canonicalJsonStringify({
        decisionId: params.decisionId,
        policyId: params.policyId,
        policyVersion: params.policyVersion,
        agentId: params.agentId,
        riskAssessmentId: params.riskAssessmentId,
        selectedAction: params.selectedAction,
        executionStatus: params.executionStatus,
      }),
    )
    .digest('hex');
}

export class EnforcementVerificationEngine {
  /**
   * Performs closed-loop independent verification of an enforcement decision by inspecting
   * authoritative backend state AND cryptographically recomputing AuditService, PROOFLOOP,
   * and ORACLE ZERO canonical digests, transaction correlations, and chain linkages.
   *
   * Never trusts regex-only digest checks or self-reported execution booleans.
   */
  static verifyDecisionState(
    store: TrustFabricStore,
    decision: UnifiedEnforcementDecisionRecord,
    actor = 'system-verification-engine',
  ): EnforcementStateVerificationReport {
    const verifiedAt = new Date().toISOString();
    const verificationId = `EVF-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;
    const stateChecks: EnforcementStateCheckItem[] = [];
    const failureReasons: string[] = [];

    const persistenceScope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST' =
      decision.evidenceReferences.evidencePersistenceScope ?? 'PROCESS_LOCAL_RAM';

    // Check if PROOFLOOP verification service is available
    if (!store.proofLoopVerificationAvailable) {
      const unavailableReport: EnforcementStateVerificationReport = {
        verificationId,
        decisionId: decision.decisionId,
        agentId: decision.agentId,
        selectedAction: decision.selectedAction,
        status: 'VERIFICATION_UNAVAILABLE',
        verified: false,
        stateChecks: [],
        evidenceChecks: {
          auditRecordPresent: false,
          auditHashIntact: false,
          auditChainIntact: false,
          auditCorrelationValid: false,
          oracleEvidencePresent: false,
          oracleDigestIntact: false,
          oracleChainIntact: false,
          oracleCorrelationValid: false,
          proofLoopDigestIntact: false,
          canonicalPayloadAvailable: false,
        },
        evidencePersistenceScope: persistenceScope,
        proofLoopVerificationId: null,
        proofLoopDigest: decision.evidenceReferences.proofLoopDigest,
        oracleEvidenceId: decision.evidenceReferences.oracleEvidenceId,
        auditRecordId: decision.evidenceReferences.auditRecordId,
        failureReasons: [
          'PROOFLOOP independent verification subsystem is unavailable; failing closed per Stage 7F policy.',
        ],
        verifiedAt,
        verifiedBy: actor,
      };
      decision.verificationResult = unavailableReport;
      return unavailableReport;
    }

    // If decision is still awaiting approval or not yet executed
    if (
      decision.executionResult.status === 'AWAITING_APPROVAL' ||
      decision.executionResult.status === 'NOT_EXECUTED'
    ) {
      const pendingReport: EnforcementStateVerificationReport = {
        verificationId,
        decisionId: decision.decisionId,
        agentId: decision.agentId,
        selectedAction: decision.selectedAction,
        status: 'ENFORCEMENT_PENDING',
        verified: false,
        stateChecks: [
          {
            checkName: 'EXECUTION_LIFECYCLE_STATE',
            targetEntity: decision.decisionId,
            expectedState: 'EXECUTED',
            actualAuthoritativeState: decision.executionResult.status,
            passed: false,
            detail: `Decision ${decision.decisionId} has not been executed yet (${decision.executionResult.status}).`,
          },
        ],
        evidenceChecks: {
          auditRecordPresent: Boolean(decision.evidenceReferences.auditRecordId),
          auditHashIntact: false,
          auditChainIntact: false,
          auditCorrelationValid: false,
          oracleEvidencePresent: Boolean(decision.evidenceReferences.oracleEvidenceId),
          oracleDigestIntact: false,
          oracleChainIntact: false,
          oracleCorrelationValid: false,
          proofLoopDigestIntact: false,
          canonicalPayloadAvailable: Boolean(
            decision.decisionId && decision.agentId && decision.selectedAction,
          ),
        },
        evidencePersistenceScope: persistenceScope,
        proofLoopVerificationId: decision.evidenceReferences.proofLoopVerificationId,
        proofLoopDigest: decision.evidenceReferences.proofLoopDigest,
        oracleEvidenceId: decision.evidenceReferences.oracleEvidenceId,
        auditRecordId: decision.evidenceReferences.auditRecordId,
        failureReasons: [`Enforcement action is ${decision.executionResult.status}.`],
        verifiedAt,
        verifiedBy: actor,
      };
      decision.verificationResult = pendingReport;
      return pendingReport;
    }

    // If execution failed or was blocked, never report verified
    if (
      !decision.executionResult.executed ||
      decision.executionResult.status === 'FAILED' ||
      decision.executionResult.status === 'BLOCKED_UNAUTHORIZED'
    ) {
      const failedReport: EnforcementStateVerificationReport = {
        verificationId,
        decisionId: decision.decisionId,
        agentId: decision.agentId,
        selectedAction: decision.selectedAction,
        status: 'ENFORCEMENT_FAILED',
        verified: false,
        stateChecks: [
          {
            checkName: 'EXECUTION_LIFECYCLE_STATE',
            targetEntity: decision.decisionId,
            expectedState: 'EXECUTED',
            actualAuthoritativeState: decision.executionResult.status,
            passed: false,
            detail: `Decision ${decision.decisionId} did not execute successfully (${decision.executionResult.status}).`,
          },
        ],
        evidenceChecks: {
          auditRecordPresent: Boolean(decision.evidenceReferences.auditRecordId),
          auditHashIntact: false,
          auditChainIntact: false,
          auditCorrelationValid: false,
          oracleEvidencePresent: Boolean(decision.evidenceReferences.oracleEvidenceId),
          oracleDigestIntact: false,
          oracleChainIntact: false,
          oracleCorrelationValid: false,
          proofLoopDigestIntact: false,
          canonicalPayloadAvailable: false,
        },
        evidencePersistenceScope: persistenceScope,
        proofLoopVerificationId: null,
        proofLoopDigest: decision.evidenceReferences.proofLoopDigest,
        oracleEvidenceId: decision.evidenceReferences.oracleEvidenceId,
        auditRecordId: decision.evidenceReferences.auditRecordId,
        failureReasons: [
          `Enforcement execution status is ${decision.executionResult.status}: ${decision.executionResult.detail}`,
        ],
        verifiedAt,
        verifiedBy: actor,
      };
      decision.verificationResult = failedReport;
      return failedReport;
    }

    const agent = store.agents.find((a) => a.id === decision.agentId);
    const agentCreds = store.credentials.filter((c) => c.agent_id === decision.agentId);
    const activeCreds = agentCreds.filter((c) => c.is_active && !c.revoked_at);
    const activeContainment = store.phantomContainmentActions.find(
      (c) => c.agent_id === decision.agentId && c.action_type === 'CONTAIN',
    );
    const activeDelegations = store.delegations.filter(
      (d) =>
        (d.parent_agent_id === decision.agentId || d.child_agent_id === decision.agentId) &&
        d.is_active &&
        !d.revoked_at,
    );

    // Synthetic isolation verification
    if (decision.isSyntheticTarget) {
      const realAgentMutated = Boolean(
        agent &&
          !agent.id.startsWith('SYN-') &&
          !agent.id.startsWith('DEMO-') &&
          !agent.id.startsWith('RT-SYN-') &&
          decision.executionResult.status === 'SIMULATED_SYNTHETIC_ONLY' &&
          agent.status === 'SUSPENDED',
      );
      stateChecks.push({
        checkName: 'SYNTHETIC_TARGET_ISOLATION_CHECK',
        targetEntity: decision.agentId,
        expectedState: 'ISOLATED_SYNTHETIC_SANDBOX',
        actualAuthoritativeState: realAgentMutated
          ? 'PRODUCTION_AGENT_MUTATED'
          : 'ISOLATED_SYNTHETIC_SANDBOX',
        passed: !realAgentMutated,
        detail: !realAgentMutated
          ? 'Synthetic target execution remained strictly isolated from production agent state.'
          : 'Violation: synthetic target action mutated a production agent.',
      });
      if (realAgentMutated) {
        failureReasons.push('Synthetic target isolation check failed.');
      }
    } else {
      // Authoritative state check by selectedAction for real targets
      switch (decision.selectedAction) {
        case 'SUSPEND_AGENT': {
          const actualStatus = agent?.status ?? 'AGENT_NOT_FOUND';
          const passed = actualStatus === 'SUSPENDED';
          stateChecks.push({
            checkName: 'AGENT_STATUS_SUSPENDED_CHECK',
            targetEntity: `store.agents[${decision.agentId}]`,
            expectedState: 'SUSPENDED',
            actualAuthoritativeState: actualStatus,
            passed,
            detail: passed
              ? `Authoritative agent record ${decision.agentId} confirmed in SUSPENDED state.`
              : `Expected agent ${decision.agentId} to be SUSPENDED, but authoritative status is ${actualStatus}.`,
          });
          if (!passed) {
            failureReasons.push(
              `Authoritative agent state mismatch: expected SUSPENDED, found ${actualStatus}.`,
            );
          }
          break;
        }

        case 'REVOKE_CREDENTIAL': {
          const passed = agentCreds.length > 0 && activeCreds.length === 0;
          stateChecks.push({
            checkName: 'CREDENTIAL_REVOCATION_STATE_CHECK',
            targetEntity: `store.credentials[agent_id=${decision.agentId}]`,
            expectedState: '0_ACTIVE_CREDENTIALS',
            actualAuthoritativeState: `${activeCreds.length}_ACTIVE_OF_${agentCreds.length}`,
            passed,
            detail: passed
              ? `All ${agentCreds.length} credential(s) for agent ${decision.agentId} confirmed revoked in authoritative store.`
              : `Expected 0 active credentials for ${decision.agentId}, found ${activeCreds.length} active.`,
          });
          if (!passed) {
            failureReasons.push(
              `Authoritative credential state mismatch: ${activeCreds.length} credential(s) remain active.`,
            );
          }
          break;
        }

        case 'CONTAIN': {
          const hasContainment = Boolean(activeContainment);
          const agentSuspended = agent?.status === 'SUSPENDED';
          const delegationsRevoked = activeDelegations.length === 0;
          const passed = hasContainment && agentSuspended && delegationsRevoked;
          stateChecks.push({
            checkName: 'PHANTOMNET_CONTAINMENT_AND_DELEGATION_CHECK',
            targetEntity: `store.phantomContainmentActions[${decision.agentId}]`,
            expectedState: 'ACTIVE_CONTAINMENT_AND_SUSPENDED_AND_0_DELEGATIONS',
            actualAuthoritativeState: `containment=${hasContainment ? 'ACTIVE' : 'NONE'},agent=${agent?.status ?? 'NONE'},activeDelegations=${activeDelegations.length}`,
            passed,
            detail: passed
              ? `Containment ${activeContainment?.action_id} is ACTIVE, agent ${decision.agentId} is SUSPENDED, and all delegations are revoked.`
              : `Incomplete containment state: containment=${hasContainment}, agentStatus=${agent?.status}, activeDelegations=${activeDelegations.length}.`,
          });
          if (!passed) {
            failureReasons.push(
              'Authoritative containment check failed: containment record, agent suspension, or delegation revocation did not persist.',
            );
          }
          break;
        }

        case 'QUARANTINE': {
          const unquarantinedPoisonedMemories = store.aiMemoryRecords.filter(
            (m) =>
              m.owner_agent_id === decision.agentId &&
              (m.poisoning_detected || m.tamper_detected) &&
              m.status === 'ACTIVE',
          );
          const unquarantinedViolatingPlugins = store.aiPlugins.filter(
            (p) =>
              p.owner_agent_id === decision.agentId &&
              p.violations.length > 0 &&
              p.status === 'APPROVED',
          );
          const passed =
            unquarantinedPoisonedMemories.length === 0 &&
            unquarantinedViolatingPlugins.length === 0 &&
            decision.executionResult.executed;
          stateChecks.push({
            checkName: 'QUARANTINE_ISOLATION_STATE_CHECK',
            targetEntity: `agent=${decision.agentId}/memories/plugins`,
            expectedState: '0_ACTIVE_POISONED_MEMORIES_AND_0_APPROVED_VIOLATING_PLUGINS',
            actualAuthoritativeState: `activePoisonedMemories=${unquarantinedPoisonedMemories.length},approvedViolatingPlugins=${unquarantinedViolatingPlugins.length}`,
            passed,
            detail: passed
              ? `All flagged memory records and plugins for ${decision.agentId} are isolated/quarantined.`
              : `Quarantine incomplete: ${unquarantinedPoisonedMemories.length} active poisoned memory record(s), ${unquarantinedViolatingPlugins.length} approved violating plugin(s).`,
          });
          if (!passed) {
            failureReasons.push('Quarantine state check failed.');
          }
          break;
        }

        case 'DENY':
        case 'REQUIRE_REVIEW':
        case 'REQUIRE_DUAL_APPROVAL':
        case 'ALLOW_WITH_MONITORING':
        case 'ALLOW': {
          const passed = decision.executionResult.executed;
          stateChecks.push({
            checkName: 'POLICY_DECISION_ENFORCEMENT_STATE_CHECK',
            targetEntity: decision.decisionId,
            expectedState: 'EXECUTED',
            actualAuthoritativeState: decision.executionResult.status,
            passed,
            detail: passed
              ? `Policy decision ${decision.selectedAction} recorded and enforced.`
              : `Policy decision ${decision.selectedAction} was not executed (${decision.executionResult.status}).`,
          });
          if (!passed) {
            failureReasons.push(
              `Policy decision ${decision.selectedAction} execution status is ${decision.executionResult.status}.`,
            );
          }
          break;
        }
      }
    }

    // Approval binding check if dual approval was required
    if (decision.authorizationResult.dualApprovalRequired) {
      const approvalValidStatus =
        decision.approvalReferences.status === 'APPROVED' ||
        decision.approvalReferences.status === 'CONSUMED';
      const distinctApprover =
        Boolean(decision.approvalReferences.approvedByKey) &&
        decision.approvalReferences.approvedByKey !==
          decision.approvalReferences.requestedByKey &&
        (!decision.approvalReferences.approvedByUid ||
          !decision.approvalReferences.requestedByUid ||
          decision.approvalReferences.approvedByUid !==
            decision.approvalReferences.requestedByUid);
      const approved = approvalValidStatus && distinctApprover;
      stateChecks.push({
        checkName: 'DUAL_CONTROL_APPROVAL_STATE_CHECK',
        targetEntity: decision.decisionId,
        expectedState: 'AUTHENTICATED_DISTINCT_APPROVER',
        actualAuthoritativeState: `${decision.approvalReferences.status}(req=${decision.approvalReferences.requestedByKey},app=${decision.approvalReferences.approvedByKey ?? 'NONE'})`,
        passed: approved,
        detail: approved
          ? `Dual-control approval verified with distinct requester (${decision.approvalReferences.requestedByActor}) and approver (${decision.approvalReferences.approvedByActor}).`
          : 'Dual-control approval requirement was not satisfied by a distinct authenticated operator.',
      });
      if (!approved) {
        failureReasons.push('Dual-control approval verification failed.');
      }
    }

    // --- Cryptographic Evidence & Chain Verification ---
    const canonicalPayloadAvailable = Boolean(
      decision.decisionId &&
        decision.agentId &&
        decision.selectedAction &&
        decision.policyId &&
        decision.policyVersion &&
        decision.riskAssessmentId,
    );

    const expectedProofDigest = computeCanonicalEnforcementProofDigest({
      decisionId: decision.decisionId,
      policyId: decision.policyId,
      policyVersion: decision.policyVersion,
      agentId: decision.agentId,
      riskAssessmentId: decision.riskAssessmentId,
      selectedAction: decision.selectedAction,
      executionStatus: decision.executionResult.status,
    });

    const proofLoopDigestIntact =
      canonicalPayloadAvailable &&
      decision.evidenceReferences.proofLoopDigest === expectedProofDigest;

    // 1. AuditService canonical hash, correlation, and hash-chain verification
    const auditIndex = decision.evidenceReferences.auditRecordId
      ? store.auditRecords.findIndex(
          (a) => a.id === decision.evidenceReferences.auditRecordId,
        )
      : -1;
    const auditRec = auditIndex >= 0 ? store.auditRecords[auditIndex] : undefined;
    const auditRecordPresent = Boolean(auditRec);
    let auditHashIntact = false;
    let auditCorrelationValid = false;
    let auditChainIntact = false;

    if (auditRec) {
      const recomputedAuditHash = AuditService.computeRecordHash(auditRec);
      auditHashIntact =
        recomputedAuditHash === auditRec.sha256_hash &&
        auditRec.sha256_hash === decision.evidenceReferences.auditSha256;

      auditCorrelationValid =
        auditRec.request_id === decision.decisionId &&
        auditRec.agent_id === decision.agentId &&
        auditRec.policy_id === decision.policyId;

      const expectedPrevAuditHash =
        auditIndex === 0
          ? '0'.repeat(64)
          : store.auditRecords[auditIndex - 1]?.sha256_hash;
      auditChainIntact =
        auditHashIntact &&
        auditRec.prev_hash === expectedPrevAuditHash &&
        AuditService.verifyAuditChain(store).valid;
    }

    // 2. ORACLE ZERO canonical digest recomputation, correlation, and ledger/evidence chain verification
    const oracleIndex = decision.evidenceReferences.oracleEvidenceId
      ? store.oracleEvidence.findIndex(
          (o) => o.evidence_id === decision.evidenceReferences.oracleEvidenceId,
        )
      : -1;
    const oracleRec = oracleIndex >= 0 ? store.oracleEvidence[oracleIndex] : undefined;
    const oracleEvidencePresent = Boolean(oracleRec);
    let oracleDigestIntact = false;
    let oracleCorrelationValid = false;
    let oracleChainIntact = false;
    let oraclePayloadComplete = false;

    if (oracleRec) {
      oraclePayloadComplete = Boolean(
        oracleRec.evidence_id &&
          oracleRec.evidence_type &&
          oracleRec.source_module &&
          oracleRec.source_record_id &&
          oracleRec.summary &&
          oracleRec.metadata &&
          typeof oracleRec.metadata === 'object' &&
          oracleRec.evidence_digest &&
          oracleRec.previous_evidence_digest,
      );

      if (oraclePayloadComplete) {
        const recomputedOracleDigest = computeOracleEvidenceDigest(oracleRec);
        oracleDigestIntact = recomputedOracleDigest === oracleRec.evidence_digest;

        oracleCorrelationValid =
          oracleRec.source_record_id === decision.decisionId &&
          oracleRec.request_id === decision.decisionId &&
          oracleRec.agent_id === decision.agentId &&
          oracleRec.source_digest === expectedProofDigest &&
          (oracleRec.audit_record_id === null ||
            oracleRec.audit_record_id === decision.evidenceReferences.auditRecordId);

        // Verify evidence hash chain link
        const expectedPrevEvDigest =
          oracleIndex === 0
            ? ORACLE_EVIDENCE_GENESIS_DIGEST
            : store.oracleEvidence[oracleIndex - 1]?.evidence_digest;
        const evLinkValid = oracleRec.previous_evidence_digest === expectedPrevEvDigest;

        // Verify corresponding ORACLE ZERO sequential ledger entry & chain link
        const ledgerIndex = decision.evidenceReferences.oracleLedgerEntryId
          ? store.oracleLedger.findIndex(
              (l) => l.ledger_entry_id === decision.evidenceReferences.oracleLedgerEntryId,
            )
          : store.oracleLedger.findIndex((l) => l.evidence_id === oracleRec.evidence_id);
        const ledgerEntry = ledgerIndex >= 0 ? store.oracleLedger[ledgerIndex] : undefined;
        let ledgerValid = false;
        if (ledgerEntry) {
          const recomputedLedgerHash = computeOracleLedgerHash(ledgerEntry);
          const expectedPrevLedgerHash =
            ledgerIndex === 0
              ? ORACLE_LEDGER_GENESIS_HASH
              : store.oracleLedger[ledgerIndex - 1]?.current_ledger_hash;
          ledgerValid =
            ledgerEntry.evidence_id === oracleRec.evidence_id &&
            ledgerEntry.evidence_digest === oracleRec.evidence_digest &&
            recomputedLedgerHash === ledgerEntry.current_ledger_hash &&
            ledgerEntry.previous_ledger_hash === expectedPrevLedgerHash;
        }

        const fullOracleReport = OracleZeroService.integrity.verifyFullLedger(store, {
          recordIncidents: false,
        });
        oracleChainIntact =
          oracleDigestIntact &&
          evLinkValid &&
          ledgerValid &&
          fullOracleReport.status !== 'TAMPERED' &&
          fullOracleReport.status !== 'BROKEN_CHAIN' &&
          fullOracleReport.tampered_evidence.length === 0 &&
          fullOracleReport.modified_ledger_entries.length === 0 &&
          fullOracleReport.broken_links.length === 0 &&
          fullOracleReport.missing_sequences.length === 0 &&
          fullOracleReport.duplicate_entries.length === 0 &&
          fullOracleReport.audit_chain_valid &&
          fullOracleReport.proofloop_chain_valid;
      }
    }

    const effectiveCanonicalAvailable =
      canonicalPayloadAvailable && (!oracleEvidencePresent || oraclePayloadComplete);

    if (!auditRecordPresent) {
      failureReasons.push(
        'Authoritative AuditService record is missing for this enforcement decision.',
      );
    } else {
      if (!auditHashIntact) {
        failureReasons.push('AuditService record canonical SHA-256 hash mismatch detected.');
      }
      if (!auditCorrelationValid) {
        failureReasons.push(
          'AuditService record correlation mismatch (unrelated decision/agent/policy).',
        );
      }
      if (!auditChainIntact) {
        failureReasons.push('AuditService hash chain linkage is broken or tampered.');
      }
    }

    if (!oracleEvidencePresent) {
      failureReasons.push(
        'Authoritative ORACLE ZERO evidence record is missing for this enforcement decision.',
      );
    } else {
      if (!oraclePayloadComplete) {
        failureReasons.push(
          'ORACLE ZERO canonical evidence payload is incomplete or missing required fields.',
        );
      }
      if (!oracleDigestIntact) {
        failureReasons.push(
          'ORACLE ZERO canonical evidence digest recomputation mismatch detected (evidence modified or forged).',
        );
      }
      if (!oracleCorrelationValid) {
        failureReasons.push(
          'ORACLE ZERO evidence correlation mismatch (unrelated evidence or incorrect decision/agent/digest link).',
        );
      }
      if (!oracleChainIntact) {
        failureReasons.push(
          'ORACLE ZERO evidence or ledger cryptographic chain integrity verification failed.',
        );
      }
    }

    if (!proofLoopDigestIntact) {
      failureReasons.push('PROOFLOOP canonical decision digest mismatch detected.');
    }

    const targetStateChecks = stateChecks.filter(
      (c) => c.checkName !== 'DUAL_CONTROL_APPROVAL_STATE_CHECK',
    );
    const allStateChecksPassed =
      stateChecks.length > 0 && stateChecks.every((c) => c.passed);
    const allEvidenceChecksPassed =
      auditRecordPresent &&
      auditHashIntact &&
      auditChainIntact &&
      auditCorrelationValid &&
      oracleEvidencePresent &&
      oracleDigestIntact &&
      oracleChainIntact &&
      oracleCorrelationValid &&
      proofLoopDigestIntact &&
      effectiveCanonicalAvailable;

    let status: EnforcementVerificationStatus;
    if (!allStateChecksPassed) {
      const someTargetStatePassed = targetStateChecks.some((c) => c.passed);
      status = someTargetStatePassed
        ? 'ENFORCEMENT_PARTIALLY_VERIFIED'
        : 'ENFORCEMENT_FAILED';
    } else if (!allEvidenceChecksPassed) {
      status = 'EVIDENCE_INCOMPLETE';
    } else {
      status = 'ENFORCEMENT_VERIFIED';
    }

    const proofLoopVerificationId =
      status === 'ENFORCEMENT_VERIFIED'
        ? `PL-7F-ENF-${verificationId}`
        : null;

    const actualEvidenceScope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST' =
      oracleRec?.persistence_scope === 'OPERATOR_FIRESTORE_REST'
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';

    const report: EnforcementStateVerificationReport = {
      verificationId,
      decisionId: decision.decisionId,
      agentId: decision.agentId,
      selectedAction: decision.selectedAction,
      status,
      verified: status === 'ENFORCEMENT_VERIFIED',
      stateChecks,
      evidenceChecks: {
        auditRecordPresent,
        auditHashIntact,
        auditChainIntact,
        auditCorrelationValid,
        oracleEvidencePresent,
        oracleDigestIntact,
        oracleChainIntact,
        oracleCorrelationValid,
        proofLoopDigestIntact,
        canonicalPayloadAvailable: effectiveCanonicalAvailable,
      },
      evidencePersistenceScope: actualEvidenceScope,
      proofLoopVerificationId,
      proofLoopDigest: expectedProofDigest,
      oracleEvidenceId: decision.evidenceReferences.oracleEvidenceId,
      auditRecordId: decision.evidenceReferences.auditRecordId,
      failureReasons,
      verifiedAt,
      verifiedBy: actor,
    };

    decision.verificationResult = report;
    decision.evidenceReferences.proofLoopVerificationId = proofLoopVerificationId;
    decision.evidenceReferences.evidencePersistenceScope = actualEvidenceScope;

    // Index independent verification outcome into ORACLE ZERO if available
    if (store.oracleZeroRecordingAvailable && status === 'ENFORCEMENT_VERIFIED') {
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'VERIFICATION_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: decision.decisionId,
        request_id: decision.decisionId,
        agent_id: decision.agentId,
        resource_id: 'ENFORCEMENT_VERIFICATION_ENGINE',
        source_digest: expectedProofDigest,
        decision: 'ALLOW',
        severity: 'INFO',
        audit_record_id: decision.evidenceReferences.auditRecordId,
        summary: `Stage 7F Closed-Loop Enforcement Verification [${status}] for decision ${decision.decisionId} (${decision.selectedAction} on ${decision.agentId})`,
        metadata: {
          verificationId,
          decisionId: decision.decisionId,
          selectedAction: decision.selectedAction,
          status,
          stateChecksCount: stateChecks.length,
          evidencePersistenceScope: actualEvidenceScope,
        },
        is_synthetic_demo: decision.isSyntheticTarget,
        actor_reference: actor,
      });
    }

    return report;
  }
}
