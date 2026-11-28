import type { TrustFabricStore } from '../../store.ts';
import type {
  ProofLoopVerificationStatus,
  ResponseActionExecutionResult,
  ResponsePlanRecord,
  ResponseVerificationResult,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { ProofLoopService } from '../proofloop/proofLoopService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';

export const ResponseVerificationService = {
  verifyPostExecution(
    store: TrustFabricStore,
    plan: ResponsePlanRecord,
    actionResults: ResponseActionExecutionResult[],
    resolvedIncidentId: string | null
  ): ResponseVerificationResult {
    const checkedAt = new Date().toISOString();
    const postStateChecks: ResponseVerificationResult['post_state_checks'] = [];

    // 1. Verify no mutating/enforcement action failed or was blocked unexpectedly
    const failedActions = actionResults.filter((r) => r.status === 'FAILED');
    for (const f of failedActions) {
      postStateChecks.push({
        check_name: `action:${f.action_id}`,
        target_id: f.target_id,
        expected: 'SUCCEEDED or SKIPPED_IDEMPOTENT',
        actual: `${f.status} (${f.error_code ?? 'ERROR'})`,
        passed: false,
      });
    }

    // 2. Verify actual persisted store state for each succeeded/idempotent mutating action
    for (const r of actionResults) {
      if (r.status !== 'SUCCEEDED' && r.status !== 'SKIPPED_IDEMPOTENT') {
        continue;
      }

      if (
        r.action_id === 'SUSPEND_AGENT' ||
        r.action_id === 'TRIGGER_CONTROLLED_CONTAINMENT'
      ) {
        const agent = plan.target.agent_id
          ? IdentityService.getAgent(store, plan.target.agent_id)
          : null;
        const ok = Boolean(
          agent && (agent.status === 'SUSPENDED' || agent.status === 'DEACTIVATED')
        );
        postStateChecks.push({
          check_name: 'agent_suspended_post_state',
          target_id: plan.target.agent_id ?? r.target_id,
          expected: 'SUSPENDED or DEACTIVATED',
          actual: agent ? agent.status : 'AGENT_NOT_FOUND',
          passed: ok,
        });
      }

      if (r.action_id === 'REVOKE_CREDENTIAL') {
        const cred =
          store.credentials.find((c) => c.id === r.target_id) ??
          (plan.target.credential_id
            ? store.credentials.find((c) => c.id === plan.target.credential_id)
            : null);
        const ok = Boolean(cred && !cred.is_active && cred.revoked_at !== null);
        postStateChecks.push({
          check_name: 'credential_revoked_post_state',
          target_id: r.target_id,
          expected: 'is_active=false, revoked_at!=null',
          actual: cred
            ? `is_active=${cred.is_active}, revoked_at=${String(cred.revoked_at)}`
            : 'CREDENTIAL_NOT_FOUND',
          passed: ok,
        });
      }

      if (r.action_id === 'REVOKE_DELEGATION') {
        const dlg =
          store.delegations.find((d) => d.id === r.target_id) ??
          (plan.target.delegation_id
            ? store.delegations.find((d) => d.id === plan.target.delegation_id)
            : null);
        const ok = Boolean(dlg && !dlg.is_active && dlg.revoked_at !== null);
        postStateChecks.push({
          check_name: 'delegation_revoked_post_state',
          target_id: r.target_id,
          expected: 'is_active=false, revoked_at!=null',
          actual: dlg
            ? `is_active=${dlg.is_active}, revoked_at=${String(dlg.revoked_at)}`
            : 'DELEGATION_NOT_FOUND',
          passed: ok,
        });
      }

      if (r.action_id === 'DISABLE_SYNTHETIC_DESTINATION') {
        const dest = store.destinations.find(
          (d) => d.destination_id === r.target_id
        );
        const ok = Boolean(dest && dest.status === 'DISABLED');
        postStateChecks.push({
          check_name: 'synthetic_destination_disabled_post_state',
          target_id: r.target_id,
          expected: 'DISABLED',
          actual: dest ? dest.status : 'DESTINATION_NOT_FOUND',
          passed: ok,
        });
      }

      if (r.action_id === 'CREATE_OR_UPDATE_INCIDENT') {
        const incId = resolvedIncidentId ?? r.target_id;
        const inc = store.phantomIncidents.find((i) => i.incident_id === incId);
        postStateChecks.push({
          check_name: 'phantomnet_incident_tracked',
          target_id: incId,
          expected: 'INCIDENT_PRESENT',
          actual: inc ? `${inc.incident_id} (${inc.status})` : 'INCIDENT_MISSING',
          passed: Boolean(inc),
        });
      }
    }

    // 3. Correlate PROOFLOOP check strictly to the causally linked request_id (never borrow unrelated historical records)
    let proofLoopId: string | null = null;
    let proofLoopStatus:
      | ProofLoopVerificationStatus
      | 'NOT_RUN'
      | 'UNLINKED_OR_NOT_APPLICABLE' = 'UNLINKED_OR_NOT_APPLICABLE';
    let proofLoopReason =
      'Response plan has no causally linked gateway request_id; historical PROOFLOOP records were not substituted.';

    if (plan.target.request_id) {
      const matchingRecords = store.proofLoopRecords.filter(
        (r) => r.request_id === plan.target.request_id
      );
      const existingPl = matchingRecords[matchingRecords.length - 1] ?? null;
      if (existingPl) {
        proofLoopId = existingPl.verification_id;
        proofLoopStatus = existingPl.verification_status;
        proofLoopReason = `Correlated strictly to causally linked PROOFLOOP record '${existingPl.verification_id}' for request '${plan.target.request_id}'.`;
        if (
          existingPl.verification_status === 'INTEGRITY_ERROR' ||
          existingPl.verification_status === 'VERIFICATION_FAILED'
        ) {
          postStateChecks.push({
            check_name: 'linked_proofloop_request_verification',
            target_id: plan.target.request_id,
            expected: 'VERIFIED or VERIFICATION_INCOMPLETE',
            actual: existingPl.verification_status,
            passed: false,
          });
        }
      } else {
        proofLoopStatus = 'NOT_RUN';
        proofLoopReason = `No PROOFLOOP verification record found for causally linked request_id '${plan.target.request_id}'.`;
      }
    }

    // Also run independent PROOFLOOP chain integrity verification (read-only)
    const plIntegrity = ProofLoopService.verifyIntegrity(store);
    const plChainOk = plIntegrity.valid || store.proofLoopRecords.length === 0;
    postStateChecks.push({
      check_name: 'proofloop_chain_integrity',
      target_id: 'PROOFLOOP',
      expected: 'INTACT or EMPTY',
      actual: plIntegrity.status,
      passed: plChainOk,
    });

    // 4. Verify cross-module integrity
    const unified = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    postStateChecks.push({
      check_name: 'unified_cross_module_integrity',
      target_id: 'TRUSTFABRIC_NEXUS',
      expected: 'INTACT',
      actual: unified.overall_status,
      passed: unified.valid,
    });

    const allChecksPassed = postStateChecks.every((c) => c.passed);
    const failureReasons = postStateChecks
      .filter((c) => !c.passed)
      .map((c) => `${c.check_name}: expected ${c.expected}, got ${c.actual}`);

    return {
      verified: allChecksPassed,
      checked_at: checkedAt,
      post_state_checks: postStateChecks,
      proofloop_verification_id: proofLoopId,
      proofloop_status: proofLoopStatus,
      proofloop_reason: proofLoopReason,
      unified_integrity_status: unified.overall_status,
      failure_reason:
        failureReasons.length > 0 ? failureReasons.join('; ') : null,
    };
  },
};
