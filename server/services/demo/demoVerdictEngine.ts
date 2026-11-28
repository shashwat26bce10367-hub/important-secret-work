import type { TrustFabricStore } from '../../store.ts';
import type { DemoRunRecord, DemoVerdictOutcome } from '../../types.ts';
import { DEMO_LIFECYCLE_STAGES } from './demoScenarioRegistry.ts';

export interface DemoVerdictResult {
  outcome: DemoVerdictOutcome;
  summary: string;
  reasons: string[];
  missing_controls: string[];
  evaluated_at: string;
}

export const DemoVerdictEngine = {
  evaluate(_store: TrustFabricStore, run: DemoRunRecord): DemoVerdictResult {
    const evaluatedAt = new Date().toISOString();
    const reasons: string[] = [];
    const missingControls: string[] = [];

    if (run.internal_context.fatal_error) {
      reasons.push(
        `Fatal backend execution error prevented pipeline completion: ${run.internal_context.fatal_error}`
      );
      missingControls.push('COMPLETE_BACKEND_EXECUTION');
      return {
        outcome: 'DEMONSTRATION_FAILED',
        summary:
          'Demonstration failed due to an internal backend execution failure.',
        reasons,
        missing_controls: missingControls,
        evaluated_at: evaluatedAt,
      };
    }

    const coreStagesCount = DEMO_LIFECYCLE_STAGES.length - 1; // excluding FINAL_VERDICT
    const executedCoreStages = new Set(
      run.timeline
        .filter(
          (t) =>
            t.stage !== 'FINAL_VERDICT' &&
            !(t.module === 'DEMO_ORCHESTRATOR' && t.execution_status === 'INCOMPLETE')
        )
        .map((t) => t.stage)
    );

    if (run.status === 'STOPPED' || executedCoreStages.size < coreStagesCount) {
      reasons.push(
        `Lifecycle execution halted early (${executedCoreStages.size}/${coreStagesCount} pipeline stages completed).`
      );
      missingControls.push('FULL_LIFECYCLE_COMPLETION');
      return {
        outcome: 'DEMONSTRATION_INCOMPLETE',
        summary:
          'Demonstration stopped or remained incomplete before full security lifecycle verification finished.',
        reasons,
        missing_controls: missingControls,
        evaluated_at: evaluatedAt,
      };
    }

    const resp = run.response_summary;
    const execStatus = resp?.execution_status ?? null;
    if (
      execStatus === 'FAILED' ||
      execStatus === 'VERIFICATION_FAILED' ||
      execStatus === 'PARTIAL_FAILURE' ||
      execStatus === 'BLOCKED'
    ) {
      reasons.push(
        `Automated response execution did not succeed cleanly (status: ${execStatus}).`
      );
      missingControls.push('VERIFIED_RESPONSE_EXECUTION');
      return {
        outcome: 'ATTACK_DETECTED_RESPONSE_FAILED',
        summary:
          'Attack was detected by TRUSTFABRIC NEXUS, but automated response execution or post-action verification failed.',
        reasons,
        missing_controls: missingControls,
        evaluated_at: evaluatedAt,
      };
    }

    const proofloopOk =
      Boolean(run.proofloop_summary?.all_verified) &&
      (run.proofloop_summary?.verified_count ?? 0) > 0;
    const oracleOk =
      run.oracle_evidence_ids.length > 0 &&
      run.oracle_ledger_entry_ids.length > 0;
    const integrityOk = Boolean(run.cross_module_integrity?.valid);
    const evidenceComplete =
      !run.simulate_evidence_incomplete && proofloopOk && oracleOk && integrityOk;

    if (!proofloopOk) missingControls.push('PROOFLOOP_VERIFICATION');
    if (!oracleOk) missingControls.push('ORACLE_ZERO_EVIDENCE');
    if (!integrityOk) missingControls.push('CROSS_MODULE_INTEGRITY');
    if (run.simulate_evidence_incomplete) {
      missingControls.push('EVIDENCE_COMPLETENESS_SIMULATED_INCOMPLETE');
    }

    const containmentSucceededAndVerified =
      resp?.execution_status === 'SUCCEEDED' &&
      resp?.verification_passed === true &&
      resp?.synthetic_containment_applied === true;

    if (containmentSucceededAndVerified) {
      if (!evidenceComplete) {
        reasons.push(
          'Synthetic containment succeeded, but cryptographic evidence/verification chain is incomplete.'
        );
        return {
          outcome: 'ATTACK_BLOCKED_EVIDENCE_INCOMPLETE',
          summary:
            'Attack was blocked and synthetic containment applied, but PROOFLOOP / ORACLE ZERO evidence is incomplete.',
          reasons,
          missing_controls: missingControls,
          evaluated_at: evaluatedAt,
        };
      }
      reasons.push(
        'Attack blocked/detected across telemetry engines, deterministic policy authorized synthetic containment, post-action state verified, PROOFLOOP checks PASSED, and ORACLE ZERO ledger intact.'
      );
      return {
        outcome: 'ATTACK_CONTAINED_AND_VERIFIED',
        summary:
          'Attack was detected, synthetic agent containment executed and verified, PROOFLOOP passed, and ORACLE ZERO evidence chain is intact.',
        reasons,
        missing_controls: [],
        evaluated_at: evaluatedAt,
      };
    }

    // Never return ATTACK_CONTAINED_AND_VERIFIED when containment was NOT executed.
    const responsePending =
      resp?.plan_status === 'PENDING_APPROVAL' ||
      resp?.plan_status === 'APPROVED' ||
      (resp?.plan_status === 'MONITOR_ONLY' && run.response_mode_used !== 'MONITOR');

    if (responsePending) {
      reasons.push(
        `Response plan status is '${resp?.plan_status ?? 'UNKNOWN'}' under mode '${run.response_mode_used}' and has not executed containment.`
      );
      missingControls.push('CONTAINMENT_EXECUTION');
      return {
        outcome: 'ATTACK_DETECTED_RESPONSE_PENDING',
        summary:
          'Attack detected and response plan evaluated, awaiting operator approval or containment execution.',
        reasons,
        missing_controls: missingControls,
        evaluated_at: evaluatedAt,
      };
    }

    if (run.internal_context.attack_blocked) {
      if (!evidenceComplete) {
        reasons.push(
          'Attack was blocked at enforcement boundary, but PROOFLOOP / ORACLE ZERO evidence completeness checks failed or were skipped.'
        );
        return {
          outcome: 'ATTACK_BLOCKED_EVIDENCE_INCOMPLETE',
          summary:
            'Attack blocked at security boundary, but cryptographic evidence completeness could not be verified.',
          reasons,
          missing_controls: missingControls,
          evaluated_at: evaluatedAt,
        };
      }

      reasons.push(
        `Attack blocked at enforcement boundary (${run.response_mode_used} monitor mode; no active containment executed), PROOFLOOP verified, and ORACLE ZERO evidence intact.`
      );
      return {
        outcome: 'ATTACK_BLOCKED_AND_VERIFIED',
        summary:
          'Attack was blocked at the TRUSTFABRIC boundary and cryptographically verified in PROOFLOOP and ORACLE ZERO (monitor mode; containment not executed).',
        reasons,
        missing_controls:
          resp?.plan_status === 'MONITOR_ONLY'
            ? ['ACTIVE_CONTAINMENT_NOT_EXECUTED_MONITOR_MODE']
            : [],
        evaluated_at: evaluatedAt,
      };
    }

    reasons.push(
      'Demonstration completed without verified containment or verified boundary block.'
    );
    missingControls.push('VERIFIED_MITIGATION');
    return {
      outcome: 'DEMONSTRATION_INCOMPLETE',
      summary:
        'Attack lifecycle evaluated, but verified containment or boundary mitigation was not completed.',
      reasons,
      missing_controls: missingControls,
      evaluated_at: evaluatedAt,
    };
  },
};
