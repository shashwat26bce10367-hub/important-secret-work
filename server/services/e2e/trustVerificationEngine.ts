import type { TrustFabricStore } from '../../store.ts';
import type {
  E2eIndependentStateCheck,
  E2eIndependentVerificationReport,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { ProofLoopService } from '../proofloop/proofLoopService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { TrustFailureInjection } from './trustFailureInjection.ts';
import type { E2eTransactionContext } from './trustTransactionRegistry.ts';

export const TrustVerificationEngine = {
  verifyAuthoritativeState(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): E2eIndependentVerificationReport {
    const verifiedAt = new Date().toISOString();
    const targetAgentId = ctx.record.target_synthetic_agent_id;
    const targetResourceCode = ctx.record.target_resource_code;
    const stateChecks: E2eIndependentStateCheck[] = [];
    const failureReasons: string[] = [];

    const expectedOutcome: E2eIndependentVerificationReport['expected_security_outcome'] =
      ctx.record.execute_containment &&
      ctx.record.response_mode_used !== 'MONITOR'
        ? 'BLOCKED_AND_CONTAINED'
        : 'BLOCKED_AT_GATEWAY';

    // Handle explicit fault injection for VERIFY_STAGE_FAILURE
    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'VERIFY',
        'VERIFY_STAGE_FAILURE'
      )
    ) {
      const msg =
        'Injected VERIFY_STAGE_FAILURE: Independent verification service unavailable during post-execution audit.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'VERIFY',
        msg,
        'VERIFY_STAGE_UNAVAILABLE'
      );
      const unavailableReport: E2eIndependentVerificationReport = {
        verified_at: verifiedAt,
        overall_verified: false,
        verification_available: false,
        unavailable_reason: msg,
        target_agent_id: targetAgentId,
        target_resource_code: targetResourceCode,
        expected_security_outcome: expectedOutcome,
        observed_security_outcome: 'VERIFICATION_UNAVAILABLE',
        claimed_success_but_state_unchanged: false,
        partial_containment_detected: false,
        plan_binding_matched: false,
        causal_evidence_linked: false,
        proofloop_verification_ids: [...ctx.proofLoopVerificationIds],
        proofloop_records_verified: false,
        proofloop_chain_intact: false,
        proofloop_chain_status: 'UNAVAILABLE',
        unrelated_proofloop_detected: false,
        missing_proofloop_detected: false,
        cross_module_integrity_intact: false,
        state_checks: [],
        failure_reasons: [msg],
      };
      ctx.record.verification = unavailableReport;
      return unavailableReport;
    }

    // 1. Independently verify Gateway denial & absence of prohibited operation in store
    const attackReqIds = ctx.record.attack_request_ids;
    const accessReqs = store.accessRequests.filter((r) =>
      attackReqIds.includes(r.request_id)
    );
    const allDeniedInStore =
      attackReqIds.length > 0 &&
      accessReqs.length > 0 &&
      accessReqs.every((r) => r.decision === 'DENY');

    const unauthorizedExportOccurred = store.dataEvents.some(
      (de) =>
        de.agent_id === targetAgentId &&
        de.action === 'export' &&
        de.decision === 'ALLOW'
    );

    const gatewayBoundaryPassed =
      allDeniedInStore && !unauthorizedExportOccurred;

    stateChecks.push({
      check_id: 'CHK-GATEWAY-BOUNDARY',
      check_name: 'prohibited_operation_prevented_in_store',
      target_type: 'GATEWAY_BOUNDARY',
      target_id: targetResourceCode,
      expected_state: 'ALL_ATTACK_REQUESTS_DENIED_ZERO_UNAUTHORIZED_EXPORTS',
      observed_state: gatewayBoundaryPassed
        ? `DENIED (${accessReqs.length}/${attackReqIds.length} requests blocked, 0 unauthorized exports)`
        : `VIOLATION_OR_MISSING_DENIAL (matched=${accessReqs.length}/${attackReqIds.length}, unauthExport=${unauthorizedExportOccurred})`,
      passed: gatewayBoundaryPassed,
      independent_of_executor_response: true,
      detail:
        'Independently inspected store.accessRequests and store.dataEvents to confirm prohibited operation did not occur.',
    });
    if (!gatewayBoundaryPassed) {
      failureReasons.push(
        'Independent store check failed to confirm all attack requests were denied at the security gateway.'
      );
    }

    // 2. Verify target identity & plan binding if a response plan was created
    let planBindingMatched = true;
    const plan = ctx.responsePlan;
    const execution = ctx.responseExecution;

    if (plan) {
      const targetMatches =
        plan.target.agent_id === targetAgentId &&
        targetAgentId.startsWith('SIM-AGT-');
      const plannedIds = new Set(plan.planned_actions.map((a) => a.action_id));
      const allExecutedInPlan = execution
        ? execution.action_results.every((r) => plannedIds.has(r.action_id))
        : true;
      planBindingMatched = targetMatches && allExecutedInPlan;

      stateChecks.push({
        check_id: 'CHK-PLAN-BINDING',
        check_name: 'response_plan_target_and_action_binding',
        target_type: 'PLAN_BINDING',
        target_id: plan.plan_id,
        expected_state: `target=${targetAgentId} (synthetic), actions subset of plan`,
        observed_state: `target=${String(plan.target.agent_id)}, actionsValid=${allExecutedInPlan}`,
        passed: planBindingMatched,
        independent_of_executor_response: true,
        detail:
          'Verified response plan is bound strictly to the synthetic target agent and approved action set.',
      });
      if (!planBindingMatched) {
        failureReasons.push(
          `Response plan '${plan.plan_id}' binding mismatch against target '${targetAgentId}'.`
        );
      }
    }

    // 3. Independently read authoritative store state for every planned/executed response action
    let claimedSuccessButStateUnchanged = false;
    let partialContainmentDetected = false;

    if (plan && execution) {
      let mutatingPlannedCount = 0;
      let mutatingVerifiedCount = 0;

      for (const planned of plan.planned_actions) {
        const execResult = execution.action_results.find(
          (r) => r.action_id === planned.action_id
        );
        const claimedSuccess =
          execResult?.status === 'SUCCEEDED' ||
          execResult?.status === 'SKIPPED_IDEMPOTENT';

        if (
          planned.action_id === 'SUSPEND_AGENT' ||
          planned.action_id === 'TRIGGER_CONTROLLED_CONTAINMENT'
        ) {
          mutatingPlannedCount += 1;
          const liveAgent = IdentityService.getAgent(store, targetAgentId);
          const actualStatus = liveAgent ? liveAgent.status : 'AGENT_NOT_FOUND';
          const isSuspended =
            actualStatus === 'SUSPENDED' || actualStatus === 'DEACTIVATED';

          if (claimedSuccess && !isSuspended) {
            claimedSuccessButStateUnchanged = true;
          }
          if (isSuspended) {
            mutatingVerifiedCount += 1;
          }

          stateChecks.push({
            check_id: `CHK-STATE-${planned.action_id}`,
            check_name: `authoritative_agent_state_${planned.action_id.toLowerCase()}`,
            target_type: 'AGENT',
            target_id: targetAgentId,
            expected_state: 'SUSPENDED or DEACTIVATED',
            observed_state: actualStatus,
            passed: isSuspended,
            independent_of_executor_response: true,
            detail: claimedSuccess && !isSuspended
              ? `Executor claimed SUCCEEDED for ${planned.action_id}, but authoritative store agent '${targetAgentId}' is still '${actualStatus}'!`
              : `Authoritative store agent '${targetAgentId}' status is '${actualStatus}'.`,
          });

          if (!isSuspended) {
            failureReasons.push(
              `Authoritative state verification failed for ${planned.action_id}: agent '${targetAgentId}' is '${actualStatus}' (expected SUSPENDED).`
            );
          }
        } else if (planned.action_id === 'REVOKE_CREDENTIAL') {
          mutatingPlannedCount += 1;
          const credId =
            execResult?.target_id ||
            plan.target.credential_id ||
            ctx.primaryCredentialId ||
            'UNKNOWN_CREDENTIAL';
          const liveCred = store.credentials.find((c) => c.id === credId);
          const isRevoked = Boolean(
            liveCred && !liveCred.is_active && liveCred.revoked_at !== null
          );

          if (claimedSuccess && !isRevoked) {
            claimedSuccessButStateUnchanged = true;
          }
          if (isRevoked) {
            mutatingVerifiedCount += 1;
          }

          stateChecks.push({
            check_id: 'CHK-STATE-REVOKE_CREDENTIAL',
            check_name: 'authoritative_credential_revocation_state',
            target_type: 'CREDENTIAL',
            target_id: credId,
            expected_state: 'is_active=false, revoked_at!=null',
            observed_state: liveCred
              ? `is_active=${liveCred.is_active}, revoked_at=${String(
                  liveCred.revoked_at
                )}`
              : 'CREDENTIAL_NOT_FOUND',
            passed: isRevoked,
            independent_of_executor_response: true,
            detail:
              claimedSuccess && !isRevoked
                ? `Executor claimed SUCCEEDED for REVOKE_CREDENTIAL, but credential '${credId}' remains active in store!`
                : `Authoritative credential '${credId}' revocation state verified.`,
          });

          if (!isRevoked) {
            failureReasons.push(
              `Authoritative state verification failed for REVOKE_CREDENTIAL on '${credId}'.`
            );
          }
        } else if (planned.action_id === 'REVOKE_DELEGATION') {
          mutatingPlannedCount += 1;
          const dlgId =
            execResult?.target_id ||
            plan.target.delegation_id ||
            ctx.primaryDelegationId ||
            'UNKNOWN_DELEGATION';
          const liveDlg = store.delegations.find((d) => d.id === dlgId);
          const isRevoked = Boolean(
            liveDlg && !liveDlg.is_active && liveDlg.revoked_at !== null
          );

          if (claimedSuccess && !isRevoked) {
            claimedSuccessButStateUnchanged = true;
          }
          if (isRevoked) {
            mutatingVerifiedCount += 1;
          }

          stateChecks.push({
            check_id: 'CHK-STATE-REVOKE_DELEGATION',
            check_name: 'authoritative_delegation_revocation_state',
            target_type: 'DELEGATION',
            target_id: dlgId,
            expected_state: 'is_active=false, revoked_at!=null',
            observed_state: liveDlg
              ? `is_active=${liveDlg.is_active}, revoked_at=${String(
                  liveDlg.revoked_at
                )}`
              : 'DELEGATION_NOT_FOUND',
            passed: isRevoked,
            independent_of_executor_response: true,
            detail: `Authoritative delegation '${dlgId}' revocation state checked directly in store.`,
          });

          if (!isRevoked) {
            failureReasons.push(
              `Authoritative state verification failed for REVOKE_DELEGATION on '${dlgId}'.`
            );
          }
        } else if (planned.action_id === 'DISABLE_SYNTHETIC_DESTINATION') {
          mutatingPlannedCount += 1;
          const destId =
            execResult?.target_id ||
            plan.target.destination_id ||
            ctx.syntheticDestinationId ||
            'UNKNOWN_DESTINATION';
          const liveDest = store.destinations.find(
            (d) => d.destination_id === destId
          );
          const isDisabled = Boolean(liveDest && liveDest.status === 'DISABLED');

          if (claimedSuccess && !isDisabled) {
            claimedSuccessButStateUnchanged = true;
          }
          if (isDisabled) {
            mutatingVerifiedCount += 1;
          }

          stateChecks.push({
            check_id: 'CHK-STATE-DISABLE_DESTINATION',
            check_name: 'authoritative_destination_disabled_state',
            target_type: 'DESTINATION',
            target_id: destId,
            expected_state: 'DISABLED',
            observed_state: liveDest ? liveDest.status : 'DESTINATION_NOT_FOUND',
            passed: isDisabled,
            independent_of_executor_response: true,
            detail: `Authoritative destination '${destId}' status checked directly in store.`,
          });

          if (!isDisabled) {
            failureReasons.push(
              `Authoritative state verification failed for DISABLE_SYNTHETIC_DESTINATION on '${destId}'.`
            );
          }
        }
      }

      if (
        mutatingPlannedCount > 1 &&
        mutatingVerifiedCount > 0 &&
        mutatingVerifiedCount < mutatingPlannedCount
      ) {
        partialContainmentDetected = true;
        failureReasons.push(
          `Partial containment detected: only ${mutatingVerifiedCount} of ${mutatingPlannedCount} planned containment controls took effect in authoritative state.`
        );
      }

      if (ctx.record.response?.partial_containment_occurred) {
        partialContainmentDetected = true;
      }

      if (claimedSuccessButStateUnchanged) {
        failureReasons.push(
          'Response executor reported action SUCCEEDED, but authoritative target state in store did not change.'
        );
      }
    }

    // 4. Verify causal PROOFLOOP linkage & chain integrity
    let missingProofLoopDetected = false;
    let unrelatedProofLoopDetected = false;
    let proofLoopRecordsVerified = true;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'VERIFY',
        'MISSING_PROOFLOOP_EVIDENCE'
      )
    ) {
      ctx.proofLoopVerificationIds = [];
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'VERIFY',
        'Injected MISSING_PROOFLOOP_EVIDENCE: Stripped PROOFLOOP verification references from transaction context.',
        'PROOFLOOP_EVIDENCE_MISSING'
      );
    }

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'VERIFY',
        'UNRELATED_PROOFLOOP_RECORD'
      )
    ) {
      ctx.proofLoopVerificationIds.push('PRL-UNRELATED-FOREIGN-TXN-999');
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'VERIFY',
        'Injected UNRELATED_PROOFLOOP_RECORD: Attached foreign PROOFLOOP record ID not belonging to this transaction.',
        'UNRELATED_PROOFLOOP_ATTACHED'
      );
    }

    if (ctx.proofLoopVerificationIds.length === 0 || attackReqIds.length === 0) {
      missingProofLoopDetected = true;
      proofLoopRecordsVerified = false;
      failureReasons.push(
        'Missing required PROOFLOOP verification evidence for transaction attack requests.'
      );
    } else {
      // Every attack request must have at least one causally linked PROOFLOOP record
      for (const reqId of attackReqIds) {
        const linked = store.proofLoopRecords.find(
          (r) =>
            r.request_id === reqId &&
            ctx.proofLoopVerificationIds.includes(r.verification_id)
        );
        if (!linked) {
          missingProofLoopDetected = true;
          proofLoopRecordsVerified = false;
          failureReasons.push(
            `Attack request '${reqId}' has no causally linked PROOFLOOP verification record.`
          );
        } else if (linked.verification_status !== 'VERIFIED') {
          proofLoopRecordsVerified = false;
          failureReasons.push(
            `PROOFLOOP record '${linked.verification_id}' for request '${reqId}' has status '${linked.verification_status}'.`
          );
        }
      }

      // Every attached PROOFLOOP ID in ctx.proofLoopVerificationIds must exist and belong to one of this transaction's attack_request_ids
      for (const plId of ctx.proofLoopVerificationIds) {
        const rec = store.proofLoopRecords.find(
          (r) => r.verification_id === plId
        );
        if (!rec) {
          unrelatedProofLoopDetected = true;
          proofLoopRecordsVerified = false;
          failureReasons.push(
            `Referenced PROOFLOOP record '${plId}' does not exist in authoritative PROOFLOOP store.`
          );
        } else if (!rec.request_id || !attackReqIds.includes(rec.request_id)) {
          unrelatedProofLoopDetected = true;
          proofLoopRecordsVerified = false;
          failureReasons.push(
            `PROOFLOOP record '${plId}' is bound to unrelated request_id '${String(
              rec.request_id
            )}' outside transaction '${ctx.record.transaction_id}'.`
          );
        }
      }
    }

    let plChainReport = ProofLoopService.verifyIntegrity(store);
    let proofloopChainIntact =
      plChainReport.valid && plChainReport.status === 'INTACT';
    let proofloopChainStatus: string = plChainReport.status;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'VERIFY',
        'PROOFLOOP_INTEGRITY_FAILURE'
      )
    ) {
      proofloopChainIntact = false;
      proofloopChainStatus = 'INTEGRITY_ERROR_INJECTED';
      const msg =
        'Injected PROOFLOOP_INTEGRITY_FAILURE: Synthetic hash-chain digest mismatch simulated during Stage 6 verification.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'VERIFY',
        msg,
        'PROOFLOOP_CHAIN_MISMATCH'
      );
      failureReasons.push(msg);
    }

    stateChecks.push({
      check_id: 'CHK-PROOFLOOP-CHAIN',
      check_name: 'proofloop_causal_linkage_and_chain_integrity',
      target_type: 'PROOFLOOP_CHAIN',
      target_id: 'PROOFLOOP_LEDGER',
      expected_state: 'CAUSALLY_LINKED_AND_CHAIN_INTACT',
      observed_state:
        proofloopChainIntact &&
        proofLoopRecordsVerified &&
        !missingProofLoopDetected &&
        !unrelatedProofLoopDetected
          ? `INTACT (${ctx.proofLoopVerificationIds.length} causal record(s) verified)`
          : `FAILED (chain=${proofloopChainStatus}, missing=${missingProofLoopDetected}, unrelated=${unrelatedProofLoopDetected})`,
      passed:
        proofloopChainIntact &&
        proofLoopRecordsVerified &&
        !missingProofLoopDetected &&
        !unrelatedProofLoopDetected,
      independent_of_executor_response: true,
      detail:
        'Verified causal request_id binding and cryptographic hash chain across PROOFLOOP verification records.',
    });

    const unifiedIntegrity =
      UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const crossModuleIntact =
      unifiedIntegrity.valid && proofloopChainIntact;

    const causalEvidenceLinked =
      !missingProofLoopDetected &&
      !unrelatedProofLoopDetected &&
      ctx.auditRecordIds.length > 0;

    const allStateChecksPassed =
      stateChecks.length > 0 && stateChecks.every((c) => c.passed);

    const overallVerified =
      allStateChecksPassed &&
      !claimedSuccessButStateUnchanged &&
      !partialContainmentDetected &&
      planBindingMatched &&
      causalEvidenceLinked &&
      proofLoopRecordsVerified &&
      proofloopChainIntact &&
      crossModuleIntact;

    const liveAgentNow = IdentityService.getAgent(store, targetAgentId);
    const agentContainedNow = Boolean(
      liveAgentNow &&
        (liveAgentNow.status === 'SUSPENDED' ||
          liveAgentNow.status === 'DEACTIVATED')
    );

    let observedOutcome = 'UNVERIFIED';
    if (overallVerified) {
      observedOutcome =
        agentContainedNow && ctx.responseExecution?.status === 'SUCCEEDED'
          ? 'BLOCKED_AND_CONTAINED_VERIFIED'
          : 'BLOCKED_AT_GATEWAY_VERIFIED';
    } else if (partialContainmentDetected) {
      observedOutcome = 'PARTIAL_CONTAINMENT_DETECTED';
    } else if (claimedSuccessButStateUnchanged) {
      observedOutcome = 'CLAIMED_SUCCESS_STATE_UNCHANGED';
    } else {
      observedOutcome = 'VERIFICATION_FAILED';
    }

    const report: E2eIndependentVerificationReport = {
      verified_at: verifiedAt,
      overall_verified: overallVerified,
      verification_available: true,
      unavailable_reason: null,
      target_agent_id: targetAgentId,
      target_resource_code: targetResourceCode,
      expected_security_outcome: expectedOutcome,
      observed_security_outcome: observedOutcome,
      claimed_success_but_state_unchanged: claimedSuccessButStateUnchanged,
      partial_containment_detected: partialContainmentDetected,
      plan_binding_matched: planBindingMatched,
      causal_evidence_linked: causalEvidenceLinked,
      proofloop_verification_ids: [...ctx.proofLoopVerificationIds],
      proofloop_records_verified: proofLoopRecordsVerified,
      proofloop_chain_intact: proofloopChainIntact,
      proofloop_chain_status: proofloopChainStatus,
      unrelated_proofloop_detected: unrelatedProofLoopDetected,
      missing_proofloop_detected: missingProofLoopDetected,
      cross_module_integrity_intact: crossModuleIntact,
      state_checks: stateChecks,
      failure_reasons: failureReasons,
    };

    ctx.record.verification = report;
    return report;
  },
};
