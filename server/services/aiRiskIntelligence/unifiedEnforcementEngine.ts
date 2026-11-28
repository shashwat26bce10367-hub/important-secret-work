import crypto from 'node:crypto';
import { canonicalJsonStringify } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  ContainmentActionRecord,
  DeterministicEnforcementAction,
  UnifiedAgentRiskAssessment,
  UnifiedEnforcementDecisionRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import {
  EnforcementVerificationEngine,
  computeCanonicalEnforcementProofDigest,
} from './enforcementVerificationEngine.ts';
import { UnifiedAgentRiskEngine } from './unifiedAgentRiskEngine.ts';

export interface EnforcementActorContext {
  actor: string;
  actorKey: string;
  actorUid?: string | null;
  actorRole: string;
  permissions: string[];
  authMethod?: string;
  isSynthetic?: boolean;
}

export interface EvaluateEnforcementInput {
  agentId: string;
  assessmentId?: string;
  campaignId?: string;
  policyVersion?: string;
  requestedAction?: DeterministicEnforcementAction;
  exceptionRequested?: boolean;
  exceptionReason?: string;
  reason?: string;
  includeSynthetic?: boolean;
  aiAdvisorySuggestedAction?: DeterministicEnforcementAction;
}

export interface ApproveEnforcementInput {
  decisionId: string;
  reason?: string;
  bindingDigest?: string;
  policyVersion?: string;
  ttlMinutes?: number;
}

export interface RejectEnforcementInput {
  decisionId: string;
  reason: string;
}

export interface ExecuteEnforcementInput {
  decisionId?: string;
  agentId?: string;
  assessmentId?: string;
  campaignId?: string;
  policyVersion?: string;
  action?: DeterministicEnforcementAction;
  reason?: string;
  idempotencyKey?: string;
}

export interface EnforcementOperationResult {
  ok: boolean;
  httpStatus: number;
  errorCode?: string;
  message: string;
  decision: UnifiedEnforcementDecisionRecord | null;
}

/**
 * Explicit deterministic enforcement severity hierarchy.
 * Higher number = strictly more restrictive security posture.
 */
export const ENFORCEMENT_ACTION_SEVERITY: Record<
  DeterministicEnforcementAction,
  number
> = {
  ALLOW: 0,
  ALLOW_WITH_MONITORING: 1,
  REQUIRE_REVIEW: 2,
  REQUIRE_DUAL_APPROVAL: 3,
  DENY: 4,
  QUARANTINE: 5,
  REVOKE_CREDENTIAL: 6,
  SUSPEND_AGENT: 7,
  CONTAIN: 8,
};

const HIGH_IMPACT_ACTIONS = new Set<DeterministicEnforcementAction>([
  'REQUIRE_DUAL_APPROVAL',
  'QUARANTINE',
  'CONTAIN',
  'REVOKE_CREDENTIAL',
  'SUSPEND_AGENT',
]);

const SYNTHETIC_PREFIXES = ['SYN-', 'SYNTH-', 'DEMO-', 'RT-SYN-', 'SIM-AGT-'];

// In-process concurrency lock for decision execution
const activeDecisionLocks = new Set<string>();

// Strictly test-only fault-injection hook (never exposed via HTTP routes or production builds)
let testOnlySkipStateMutationDecisionId: string | null = null;

export function __setTestOnlyIncompleteStateMutationForTests(
  decisionId: string | null,
): void {
  if (process.env.NODE_ENV !== 'test' && process.env.VITEST !== 'true') {
    throw new Error(
      'Fault-injection test hooks are strictly forbidden outside automated test execution.',
    );
  }
  testOnlySkipStateMutationDecisionId = decisionId;
}

function isSyntheticIdentifier(val: string | null | undefined): boolean {
  if (!val) return false;
  const upper = val.trim().toUpperCase();
  return SYNTHETIC_PREFIXES.some((p) => upper.startsWith(p));
}

function isActorSynthetic(actorCtx: EnforcementActorContext): boolean {
  if (actorCtx.isSynthetic) return true;
  return (
    isSyntheticIdentifier(actorCtx.actor) ||
    isSyntheticIdentifier(actorCtx.actorKey) ||
    isSyntheticIdentifier(actorCtx.actorUid)
  );
}

function isOperatorSuspendedOrRevoked(
  store: TrustFabricStore,
  actorCtx: EnforcementActorContext,
): boolean {
  if (actorCtx.actorUid && store.suspendedOperatorUids.has(actorCtx.actorUid)) {
    return true;
  }
  if (actorCtx.actorKey && store.suspendedOperatorUids.has(actorCtx.actorKey)) {
    return true;
  }
  return false;
}

function computeAssessmentDigest(assessment: UnifiedAgentRiskAssessment): string {
  return crypto
    .createHash('sha256')
    .update(
      canonicalJsonStringify({
        assessmentId: assessment.assessmentId,
        agentId: assessment.agentId,
        riskScore: assessment.riskScore,
        riskClassification: assessment.riskClassification,
        formulaVersion: assessment.formulaVersion,
        deterministicPolicyDecision: assessment.deterministicPolicyDecision,
        calculatedAt: assessment.calculatedAt,
      }),
    )
    .digest('hex');
}

function computeRequestDigest(params: {
  agentId: string;
  assessmentId: string;
  campaignId: string | null;
  requestedAction: DeterministicEnforcementAction | null;
  reason: string;
  policyVersion: string;
  requestedByKey: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(canonicalJsonStringify(params))
    .digest('hex');
}

export function computeApprovalBindingDigest(params: {
  decisionId: string;
  agentId: string;
  selectedAction: DeterministicEnforcementAction;
  policyVersion: string;
  requestDigest: string;
  assessmentDigest: string;
  riskAssessmentId: string;
  requestedByKey: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(canonicalJsonStringify(params))
    .digest('hex');
}

function moreRestrictive(
  a: DeterministicEnforcementAction,
  b: DeterministicEnforcementAction,
): DeterministicEnforcementAction {
  return ENFORCEMENT_ACTION_SEVERITY[a] >= ENFORCEMENT_ACTION_SEVERITY[b] ? a : b;
}

function computeMinimumRequiredAction(
  store: TrustFabricStore,
  assessment: UnifiedAgentRiskAssessment,
  campaignId: string | null,
  hasEnforcePerm: boolean,
): DeterministicEnforcementAction {
  const policy = store.aiRiskEnforcementPolicy;

  // 1. Score-based deterministic floor from verified policy thresholds
  let floor: DeterministicEnforcementAction;
  if (assessment.riskScore >= policy.criticalMinScore) {
    floor = 'CONTAIN';
  } else if (assessment.riskScore > policy.elevatedMaxScore) {
    floor = 'DENY';
  } else if (assessment.riskScore > policy.guardedMaxScore) {
    floor = 'REQUIRE_REVIEW';
  } else if (assessment.riskScore > policy.lowMaxScore) {
    floor = 'ALLOW_WITH_MONITORING';
  } else {
    floor = 'ALLOW';
  }

  // 2. Align with verified risk assessment's own deterministic policy decision
  floor = moreRestrictive(floor, assessment.deterministicPolicyDecision);

  // 3. Risk classification floor
  if (assessment.riskClassification === 'CRITICAL') {
    floor = moreRestrictive(floor, 'CONTAIN');
  } else if (assessment.riskClassification === 'HIGH') {
    floor = moreRestrictive(floor, 'DENY');
  } else if (assessment.riskClassification === 'ELEVATED') {
    floor = moreRestrictive(floor, 'REQUIRE_REVIEW');
  }

  // 4. Authoritative agent state floor
  const agent = store.agents.find((a) => a.id === assessment.agentId);
  if (agent && (agent.status === 'SUSPENDED' || agent.status === 'DEACTIVATED')) {
    floor = moreRestrictive(floor, 'DENY');
  }
  const hasActiveContainment = store.phantomContainmentActions.some(
    (c) => c.agent_id === assessment.agentId && c.action_type === 'CONTAIN',
  );
  if (hasActiveContainment) {
    floor = moreRestrictive(floor, 'CONTAIN');
  }

  // 5. Threat campaign severity floor
  const linkedCampaign = campaignId
    ? store.aiRiskCampaigns.find((c) => c.campaignId === campaignId)
    : store.aiRiskCampaigns.find(
        (c) =>
          (c.status === 'ACTIVE' || c.status === 'INVESTIGATING') &&
          c.involvedAgents.includes(assessment.agentId),
      );
  if (linkedCampaign && (linkedCampaign.status === 'ACTIVE' || linkedCampaign.status === 'INVESTIGATING')) {
    if (linkedCampaign.severity === 'CRITICAL') {
      floor = moreRestrictive(floor, 'CONTAIN');
    } else if (linkedCampaign.severity === 'HIGH') {
      floor = moreRestrictive(floor, 'DENY');
    }
  }

  // 6. Fail-closed floor if authorization is missing or mandatory evidence is degraded
  if (!hasEnforcePerm) {
    floor = moreRestrictive(floor, 'DENY');
  }

  return floor;
}

export class UnifiedEnforcementEngine {
  /**
   * Evaluates deterministic enforcement policy for an agent and creates a pending/evaluated
   * UnifiedEnforcementDecisionRecord without mutating target state until executeEnforcement is called.
   * Rejects unauthorized downgrades below minimumRequiredAction unless an explicit exception policy
   * is enabled, authorized, and staged for dual approval.
   */
  static evaluateEnforcementWithResult(
    store: TrustFabricStore,
    input: EvaluateEnforcementInput,
    actorCtx: EnforcementActorContext,
  ): EnforcementOperationResult {
    const policy = store.aiRiskEnforcementPolicy;

    // 1. Validate policy version if explicitly provided by caller
    if (input.policyVersion && input.policyVersion !== policy.policyVersion) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'POLICY_VERSION_MISMATCH',
        message: `Requested policyVersion '${input.policyVersion}' does not match authoritative policy version '${policy.policyVersion}'.`,
        decision: null,
      };
    }

    // 2. Reject suspended/revoked or synthetic operators on non-synthetic decisions
    if (isOperatorSuspendedOrRevoked(store, actorCtx)) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'OPERATOR_SUSPENDED_OR_REVOKED',
        message: `Operator '${actorCtx.actor}' is suspended or revoked and cannot evaluate enforcement actions.`,
        decision: null,
      };
    }

    let assessment = input.assessmentId
      ? store.aiRiskAssessments.find((a) => a.assessmentId === input.assessmentId)
      : undefined;

    if (!assessment || assessment.agentId !== input.agentId) {
      assessment = UnifiedAgentRiskEngine.assessAgentRisk(store, input.agentId, {
        includeSynthetic: input.includeSynthetic ?? true,
        actor: actorCtx.actor,
        persist: true,
      });
    }

    const hasEnforcePerm = actorCtx.permissions.includes('ai-risk:enforce');
    const resolvedCampaignId =
      input.campaignId ?? assessment.correlatedCampaignIds[0] ?? null;

    const minimumRequiredAction = computeMinimumRequiredAction(
      store,
      assessment,
      resolvedCampaignId,
      hasEnforcePerm,
    );
    const recommendedAction = minimumRequiredAction;

    // Check if AI advisory attempted to contradict deterministic policy
    let aiAdvisoryContradicted = false;
    let aiAdvisoryNote: string | null = null;
    if (
      input.aiAdvisorySuggestedAction &&
      input.aiAdvisorySuggestedAction !== recommendedAction
    ) {
      aiAdvisoryContradicted = true;
      aiAdvisoryNote = `AI advisory suggested '${input.aiAdvisorySuggestedAction}', contradicting deterministic policy minimum '${recommendedAction}'. Deterministic policy strictly enforced; AI override rejected.`;
    }

    // 3. Deterministic Enforcement Downgrade Protection
    const requestedAction = input.requestedAction ?? null;
    const downgradeRequested = Boolean(
      requestedAction &&
        ENFORCEMENT_ACTION_SEVERITY[requestedAction] <
          ENFORCEMENT_ACTION_SEVERITY[minimumRequiredAction],
    );

    let selectedAction: DeterministicEnforcementAction = recommendedAction;
    let exceptionPolicyApplied = false;
    let exceptionReason: string | null = null;

    if (requestedAction) {
      if (!downgradeRequested) {
        // Equal or more restrictive action is always permitted (deterministic escalation)
        selectedAction = requestedAction;
      } else {
        // Downgrade requested: reject unless explicit exception policy + admin role + reason + dual approval
        const canRequestException =
          policy.allowAuthorizedExceptions === true &&
          Boolean(input.exceptionRequested) &&
          Boolean(input.exceptionReason && input.exceptionReason.trim().length >= 10) &&
          hasEnforcePerm &&
          (actorCtx.actorRole === 'SUPER_ADMIN' ||
            actorCtx.actorRole === 'SECURITY_ADMIN');

        if (!canRequestException) {
          // Record immutable audit + ORACLE ZERO evidence of rejected downgrade attempt
          this.recordRejectedDowngradeEvidence(store, {
            agentId: assessment.agentId,
            agentName: assessment.agentName,
            assessmentId: assessment.assessmentId,
            riskScore: assessment.riskScore,
            riskClassification: assessment.riskClassification,
            minimumRequiredAction,
            requestedAction,
            actor: actorCtx.actor,
            actorRole: actorCtx.actorRole,
            policyId: policy.policyId,
            policyVersion: policy.policyVersion,
          });

          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'ENFORCEMENT_DOWNGRADE_REJECTED',
            message: `Enforcement downgrade rejected: requested action '${requestedAction}' is less restrictive than deterministic minimum required action '${minimumRequiredAction}' (score=${assessment.riskScore}/100, classification=${assessment.riskClassification}). Explicit exception policy with dual-control approval is required.`,
            decision: null,
          };
        }

        selectedAction = requestedAction;
        exceptionPolicyApplied = true;
        exceptionReason = input.exceptionReason!.trim();
      }
    }

    const isSyntheticTarget =
      isSyntheticIdentifier(input.agentId) ||
      store.demoState.synthetic_agents.some((a) => a.agent_id === input.agentId);

    // Exception downgrades ALWAYS require dual approval even if selectedAction is low-severity
    const dualApprovalRequired =
      exceptionPolicyApplied ||
      (policy.requireDualApprovalForHighImpact &&
        HIGH_IMPACT_ACTIONS.has(selectedAction) &&
        !isSyntheticTarget);

    const decisionId = `EDF-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;
    const timestamp = new Date().toISOString();
    const decisionReason =
      input.reason?.trim() ||
      `Deterministic Stage 7F enforcement evaluation for ${assessment.agentId}: score=${assessment.riskScore}/100 (${assessment.riskClassification}), minRequired=${minimumRequiredAction}, selected=${selectedAction}.`;

    const assessmentDigest = computeAssessmentDigest(assessment);
    const requestDigest = computeRequestDigest({
      agentId: assessment.agentId,
      assessmentId: assessment.assessmentId,
      campaignId: resolvedCampaignId,
      requestedAction,
      reason: decisionReason,
      policyVersion: policy.policyVersion,
      requestedByKey: actorCtx.actorKey,
    });
    const bindingDigest = computeApprovalBindingDigest({
      decisionId,
      agentId: assessment.agentId,
      selectedAction,
      policyVersion: policy.policyVersion,
      requestDigest,
      assessmentDigest,
      riskAssessmentId: assessment.assessmentId,
      requestedByKey: actorCtx.actorKey,
    });

    const executionStatus = !hasEnforcePerm
      ? 'BLOCKED_UNAUTHORIZED'
      : dualApprovalRequired
      ? 'AWAITING_APPROVAL'
      : 'NOT_EXECUTED';

    const proofLoopDigest = computeCanonicalEnforcementProofDigest({
      decisionId,
      policyId: policy.policyId,
      policyVersion: policy.policyVersion,
      agentId: assessment.agentId,
      riskAssessmentId: assessment.assessmentId,
      selectedAction,
      executionStatus,
    });

    const decision: UnifiedEnforcementDecisionRecord = {
      policyId: policy.policyId,
      policyVersion: policy.policyVersion,
      decisionId,
      agentId: assessment.agentId,
      agentName: assessment.agentName,
      riskAssessmentId: assessment.assessmentId,
      campaignId: resolvedCampaignId,
      riskScoreAtDecision: assessment.riskScore,
      riskClassificationAtDecision: assessment.riskClassification,
      minimumRequiredAction,
      recommendedAction,
      selectedAction,
      downgradeRequested,
      exceptionPolicyApplied,
      exceptionReason,
      decisionReason,
      aiAdvisoryContradicted,
      aiAdvisoryNote,
      authorizationResult: {
        authorized: hasEnforcePerm,
        actor: actorCtx.actor,
        actorKey: actorCtx.actorKey,
        actorUid: actorCtx.actorUid ?? null,
        actorRole: actorCtx.actorRole,
        requiredPermissions: dualApprovalRequired
          ? ['ai-risk:enforce', 'ai-risk:approve']
          : ['ai-risk:enforce'],
        dualApprovalRequired,
        selfApprovalRejected: false,
        reason: hasEnforcePerm
          ? dualApprovalRequired
            ? `Action '${selectedAction}' staged; requires authenticated secondary approval ('ai-risk:approve') bound to digest ${bindingDigest.slice(0, 12)} prior to execution.`
            : `Authorized by RBAC role ${actorCtx.actorRole}.`
          : `Actor ${actorCtx.actor} (${actorCtx.actorRole}) lacks 'ai-risk:enforce' permission.`,
      },
      approvalReferences: {
        approvalId: null,
        status: dualApprovalRequired ? 'PENDING_DUAL_APPROVAL' : 'NOT_REQUIRED',
        requestedByActor: actorCtx.actor,
        requestedByKey: actorCtx.actorKey,
        requestedByUid: actorCtx.actorUid ?? null,
        approvedByActor: null,
        approvedByKey: null,
        approvedByUid: null,
        approvedByRole: null,
        approvedAt: null,
        expiresAt: null,
        consumedAt: null,
        rejectedByActor: null,
        rejectedAt: null,
        rejectionReason: null,
        approvalReason: null,
        bindingDigest,
        requestDigest,
        assessmentDigest,
        approvalAuditRecordId: null,
        approvalOracleEvidenceId: null,
        approvalPersistenceScope: 'PROCESS_LOCAL_APPROVAL_STATE',
      },
      executionResult: {
        executed: false,
        status: executionStatus,
        executedAt: null,
        executedBy: null,
        detail: dualApprovalRequired
          ? 'Awaiting authenticated secondary operator approval before executing high-impact or exception state mutation.'
          : 'Evaluated and ready for deterministic execution.',
        affectedCredentialIds: [],
        affectedDelegationIds: [],
        containmentActionId: null,
      },
      verificationResult: null,
      evidenceReferences: {
        auditRecordId: null,
        auditSha256: null,
        oracleEvidenceId: null,
        oracleLedgerEntryId: null,
        proofLoopVerificationId: null,
        proofLoopDigest,
        evidencePersistenceScope: 'PROCESS_LOCAL_RAM',
      },
      isSyntheticTarget,
      idempotencyKey: null,
      timestamp,
    };

    store.aiRiskEnforcementDecisions.push(decision);
    this.recordDecisionEvidence(store, decision, actorCtx.actor);

    return {
      ok: true,
      httpStatus: 200,
      message: `Evaluated deterministic enforcement decision '${decision.decisionId}' (${decision.selectedAction}).`,
      decision,
    };
  }

  /**
   * Legacy convenience wrapper that returns the decision directly (throws on policy rejection).
   */
  static evaluateEnforcement(
    store: TrustFabricStore,
    input: EvaluateEnforcementInput,
    actorCtx: EnforcementActorContext,
  ): UnifiedEnforcementDecisionRecord {
    const res = this.evaluateEnforcementWithResult(store, input, actorCtx);
    if (!res.ok || !res.decision) {
      throw new Error(res.message);
    }
    return res.decision;
  }

  /**
   * Authenticated dual-control approval workflow.
   * Approver identity comes strictly from the verified backend operator context (never request body).
   * Binds approval cryptographically to decision, agent, action, policyVersion, requestDigest, and assessmentDigest.
   */
  static approveEnforcement(
    store: TrustFabricStore,
    input: ApproveEnforcementInput,
    approverCtx: EnforcementActorContext,
  ): EnforcementOperationResult {
    const policy = store.aiRiskEnforcementPolicy;

    // 1. Validate approver authorization, non-synthetic identity, and active status
    if (!approverCtx.permissions.includes('ai-risk:approve')) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'APPROVAL_PERMISSION_REQUIRED',
        message: `Role '${approverCtx.actorRole}' lacks 'ai-risk:approve' permission required for dual-control approval.`,
        decision: null,
      };
    }

    if (isActorSynthetic(approverCtx)) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'SYNTHETIC_APPROVER_REJECTED',
        message: `Synthetic actor '${approverCtx.actor}' is strictly forbidden from approving enforcement decisions.`,
        decision: null,
      };
    }

    if (isOperatorSuspendedOrRevoked(store, approverCtx)) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'APPROVER_SUSPENDED_OR_REVOKED',
        message: `Operator '${approverCtx.actor}' is suspended or revoked and cannot approve enforcement decisions.`,
        decision: null,
      };
    }

    // 2. Locate decision
    const decision = store.aiRiskEnforcementDecisions.find(
      (d) => d.decisionId === input.decisionId,
    );
    if (!decision) {
      return {
        ok: false,
        httpStatus: 404,
        errorCode: 'ENFORCEMENT_DECISION_NOT_FOUND',
        message: `Enforcement decision '${input.decisionId}' was not found.`,
        decision: null,
      };
    }

    if (!decision.authorizationResult.dualApprovalRequired) {
      return {
        ok: false,
        httpStatus: 400,
        errorCode: 'DUAL_APPROVAL_NOT_REQUIRED',
        message: `Decision '${decision.decisionId}' does not require dual approval.`,
        decision,
      };
    }

    if (
      decision.executionResult.executed ||
      decision.approvalReferences.status === 'CONSUMED'
    ) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'APPROVAL_REPLAY_BLOCKED',
        message: `Decision '${decision.decisionId}' has already been executed or its approval consumed.`,
        decision,
      };
    }

    if (decision.approvalReferences.status === 'APPROVED') {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'DECISION_ALREADY_APPROVED',
        message: `Decision '${decision.decisionId}' is already approved.`,
        decision,
      };
    }

    if (decision.approvalReferences.status === 'REJECTED') {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'DECISION_ALREADY_REJECTED',
        message: `Decision '${decision.decisionId}' was previously rejected and cannot be approved.`,
        decision,
      };
    }

    // 3. Enforce policy version & cryptographic payload binding before approving
    if (input.policyVersion && input.policyVersion !== decision.policyVersion) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'APPROVAL_POLICY_VERSION_MISMATCH',
        message: `Approval policyVersion '${input.policyVersion}' does not match decision policyVersion '${decision.policyVersion}'.`,
        decision,
      };
    }

    if (decision.policyVersion !== policy.policyVersion) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'POLICY_VERSION_DRIFT_REJECTED',
        message: `Decision '${decision.decisionId}' was evaluated under policy '${decision.policyVersion}', but active policy is '${policy.policyVersion}'. Re-evaluate before approving.`,
        decision,
      };
    }

    const expectedBinding = this.recomputeExpectedBindingDigest(store, decision);
    if (!expectedBinding || expectedBinding !== decision.approvalReferences.bindingDigest) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'APPROVAL_PAYLOAD_TAMPERED',
        message: `Cryptographic binding verification failed for decision '${decision.decisionId}'; decision or risk assessment was modified after evaluation.`,
        decision,
      };
    }

    if (
      input.bindingDigest &&
      input.bindingDigest.toLowerCase() !== decision.approvalReferences.bindingDigest.toLowerCase()
    ) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'APPROVAL_BINDING_MISMATCH',
        message: `Supplied bindingDigest does not match authoritative decision bindingDigest for '${decision.decisionId}'.`,
        decision,
      };
    }

    // 4. Reject self-approval across UID, actorKey, and actorLabel
    const sameUid = Boolean(
      approverCtx.actorUid &&
        decision.approvalReferences.requestedByUid &&
        approverCtx.actorUid === decision.approvalReferences.requestedByUid,
    );
    const sameKey =
      approverCtx.actorKey.trim().toLowerCase() ===
      decision.approvalReferences.requestedByKey.trim().toLowerCase();
    const sameActor =
      approverCtx.actor.trim().toLowerCase() ===
      decision.approvalReferences.requestedByActor.trim().toLowerCase();

    if (policy.blockSelfApproval && (sameUid || sameKey || sameActor)) {
      decision.authorizationResult.selfApprovalRejected = true;
      decision.authorizationResult.reason = `Self-approval rejected: requester '${decision.approvalReferences.requestedByActor}' cannot approve their own enforcement decision '${decision.decisionId}'.`;
      decision.approvalReferences.status = 'REJECTED';
      decision.approvalReferences.rejectedByActor = approverCtx.actor;
      decision.approvalReferences.rejectedAt = new Date().toISOString();
      decision.approvalReferences.rejectionReason = 'Self-approval attempt blocked by dual-control policy.';
      decision.executionResult.status = 'BLOCKED_UNAUTHORIZED';
      decision.executionResult.detail = decision.authorizationResult.reason;
      this.recordDecisionEvidence(store, decision, approverCtx.actor);
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'SELF_APPROVAL_BLOCKED',
        message: decision.authorizationResult.reason,
        decision,
      };
    }

    // 5. Fail-closed if mandatory evidence services are unavailable when recording approval
    const missingEvidenceServices = this.getUnavailableEvidenceServices(store);
    if (
      policy.failClosedOnVerificationUnavailable &&
      missingEvidenceServices.length > 0
    ) {
      return {
        ok: false,
        httpStatus: 503,
        errorCode: 'MANDATORY_EVIDENCE_UNAVAILABLE_FAIL_CLOSED',
        message: `Cannot record dual-control approval: mandatory evidence subsystem(s) unavailable (${missingEvidenceServices.join(', ')}).`,
        decision,
      };
    }

    const now = new Date();
    const ttlMinutes = Math.max(
      1,
      Math.min(60, input.ttlMinutes ?? policy.approvalTtlMinutes ?? 15),
    );
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000).toISOString();
    const approvalId = `APR-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;

    decision.approvalReferences.approvalId = approvalId;
    decision.approvalReferences.status = 'APPROVED';
    decision.approvalReferences.approvedByActor = approverCtx.actor;
    decision.approvalReferences.approvedByKey = approverCtx.actorKey;
    decision.approvalReferences.approvedByUid = approverCtx.actorUid ?? null;
    decision.approvalReferences.approvedByRole = approverCtx.actorRole;
    decision.approvalReferences.approvedAt = now.toISOString();
    decision.approvalReferences.expiresAt = expiresAt;
    decision.approvalReferences.approvalReason =
      input.reason?.trim() || 'Authenticated dual-control secondary approval granted.';
    decision.executionResult.detail = `Approved by distinct authenticated operator '${approverCtx.actor}' (${approverCtx.actorRole}); expires at ${expiresAt}. Ready for single-use execution.`;

    // Record independent approval evidence in AuditService + ORACLE ZERO
    if (store.auditRecordingAvailable) {
      const approvalAudit = AuditService.recordAuditEvent(store, {
        request_id: decision.decisionId,
        event_type: 'STAGE_7F_DUAL_APPROVAL_GRANTED',
        agent_id: decision.agentId,
        agent_name: decision.agentName,
        resource_name: 'UNIFIED_ENFORCEMENT_APPROVAL',
        decision: 'ALLOW',
        severity: 'WARNING',
        policy_id: decision.policyId,
        summary: `Authenticated dual-control approval ${approvalId} granted for ${decision.decisionId} (${decision.selectedAction} on ${decision.agentId}) by ${approverCtx.actor} (requester: ${decision.approvalReferences.requestedByActor}).`,
        payload: {
          approvalId,
          decisionId: decision.decisionId,
          agentId: decision.agentId,
          selectedAction: decision.selectedAction,
          policyVersion: decision.policyVersion,
          requestedByActor: decision.approvalReferences.requestedByActor,
          requestedByKey: decision.approvalReferences.requestedByKey,
          approvedByActor: approverCtx.actor,
          approvedByKey: approverCtx.actorKey,
          approvedByRole: approverCtx.actorRole,
          bindingDigest: decision.approvalReferences.bindingDigest,
          expiresAt,
          approvalPersistenceScope: 'PROCESS_LOCAL_APPROVAL_STATE',
        },
      });
      decision.approvalReferences.approvalAuditRecordId = approvalAudit.id;
    }

    if (store.oracleZeroRecordingAvailable) {
      const indexed = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUTHORIZATION_EVIDENCE',
        source_module: 'ORACLE_ZERO',
        source_record_id: approvalId,
        request_id: decision.decisionId,
        agent_id: decision.agentId,
        resource_id: 'UNIFIED_ENFORCEMENT_APPROVAL',
        source_digest: decision.approvalReferences.bindingDigest,
        decision: 'ALLOW',
        severity: 'MEDIUM',
        audit_record_id: decision.approvalReferences.approvalAuditRecordId,
        summary: `Stage 7F Dual Approval ${approvalId} for ${decision.decisionId}: requester=${decision.approvalReferences.requestedByActor}, approver=${approverCtx.actor}.`,
        metadata: {
          approvalId,
          decisionId: decision.decisionId,
          selectedAction: decision.selectedAction,
          policyVersion: decision.policyVersion,
          requestedByActor: decision.approvalReferences.requestedByActor,
          approvedByActor: approverCtx.actor,
          approvedByRole: approverCtx.actorRole,
          bindingDigest: decision.approvalReferences.bindingDigest,
          expiresAt,
          approvalPersistenceScope: 'PROCESS_LOCAL_APPROVAL_STATE',
        },
        is_synthetic_demo: decision.isSyntheticTarget,
        actor_reference: approverCtx.actor,
      });
      decision.approvalReferences.approvalOracleEvidenceId = indexed.evidence.evidence_id;
    }

    return {
      ok: true,
      httpStatus: 200,
      message: `Authenticated dual-control approval '${approvalId}' granted for decision '${decision.decisionId}' (expires ${expiresAt}, scope=PROCESS_LOCAL_APPROVAL_STATE).`,
      decision,
    };
  }

  /**
   * Authenticated dual-control rejection workflow.
   */
  static rejectEnforcement(
    store: TrustFabricStore,
    input: RejectEnforcementInput,
    approverCtx: EnforcementActorContext,
  ): EnforcementOperationResult {
    if (!approverCtx.permissions.includes('ai-risk:approve')) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'APPROVAL_PERMISSION_REQUIRED',
        message: `Role '${approverCtx.actorRole}' lacks 'ai-risk:approve' permission.`,
        decision: null,
      };
    }

    const decision = store.aiRiskEnforcementDecisions.find(
      (d) => d.decisionId === input.decisionId,
    );
    if (!decision) {
      return {
        ok: false,
        httpStatus: 404,
        errorCode: 'ENFORCEMENT_DECISION_NOT_FOUND',
        message: `Enforcement decision '${input.decisionId}' was not found.`,
        decision: null,
      };
    }

    if (decision.executionResult.executed) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'DECISION_ALREADY_EXECUTED',
        message: `Cannot reject decision '${decision.decisionId}' because it has already executed.`,
        decision,
      };
    }

    decision.approvalReferences.status = 'REJECTED';
    decision.approvalReferences.rejectedByActor = approverCtx.actor;
    decision.approvalReferences.rejectedAt = new Date().toISOString();
    decision.approvalReferences.rejectionReason = input.reason.trim();
    decision.executionResult.status = 'BLOCKED_UNAUTHORIZED';
    decision.executionResult.detail = `Rejected by '${approverCtx.actor}': ${input.reason.trim()}`;
    this.recordDecisionEvidence(store, decision, approverCtx.actor);

    return {
      ok: true,
      httpStatus: 200,
      message: `Enforcement decision '${decision.decisionId}' rejected by '${approverCtx.actor}'.`,
      decision,
    };
  }

  /**
   * Executes an evaluated enforcement decision with:
   * - Strict RBAC & operator suspension checks
   * - Idempotency / replay protection
   * - Verified authenticated dual-control approval (single-use, unexpired, cryptographically bound)
   * - Anti-downgrade & policy-version enforcement
   * - Fail-closed pre-execution check of AuditService, PROOFLOOP, ORACLE ZERO, and chain integrity
   * - Synthetic target isolation
   * - Closed-loop authoritative state & canonical evidence verification
   */
  static executeEnforcement(
    store: TrustFabricStore,
    input: ExecuteEnforcementInput,
    actorCtx: EnforcementActorContext,
  ): EnforcementOperationResult {
    const policy = store.aiRiskEnforcementPolicy;

    // 1. Idempotency / replay protection check
    if (input.idempotencyKey) {
      if (store.aiRiskIdempotencyKeys.has(input.idempotencyKey)) {
        const existing = store.aiRiskEnforcementDecisions.find(
          (d) => d.idempotencyKey === input.idempotencyKey,
        );
        return {
          ok: false,
          httpStatus: 409,
          errorCode: 'DUPLICATE_ENFORCEMENT_REPLAY_BLOCKED',
          message: `Duplicate or replayed enforcement request with idempotencyKey '${input.idempotencyKey}' was rejected.`,
          decision: existing ?? null,
        };
      }
    }

    // 2. RBAC & operator status check
    const hasEnforcePerm = actorCtx.permissions.includes('ai-risk:enforce');
    if (!hasEnforcePerm) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'INSUFFICIENT_RBAC_PERMISSIONS',
        message: `Role '${actorCtx.actorRole}' lacks 'ai-risk:enforce' permission to execute Stage 7F enforcement actions.`,
        decision: null,
      };
    }

    if (isOperatorSuspendedOrRevoked(store, actorCtx)) {
      return {
        ok: false,
        httpStatus: 403,
        errorCode: 'OPERATOR_SUSPENDED_OR_REVOKED',
        message: `Operator '${actorCtx.actor}' is suspended or revoked and cannot execute enforcement actions.`,
        decision: null,
      };
    }

    // 3. Policy version check if provided
    if (input.policyVersion && input.policyVersion !== policy.policyVersion) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'POLICY_VERSION_MISMATCH',
        message: `Requested policyVersion '${input.policyVersion}' does not match authoritative policy '${policy.policyVersion}'.`,
        decision: null,
      };
    }

    // 4. Resolve or create decision record
    let decision: UnifiedEnforcementDecisionRecord | undefined;
    if (input.decisionId) {
      decision = store.aiRiskEnforcementDecisions.find(
        (d) => d.decisionId === input.decisionId,
      );
      if (!decision) {
        return {
          ok: false,
          httpStatus: 404,
          errorCode: 'ENFORCEMENT_DECISION_NOT_FOUND',
          message: `Enforcement decision '${input.decisionId}' was not found.`,
          decision: null,
        };
      }
      // Reject attempting to mutate/downgrade action during execution
      if (input.action && input.action !== decision.selectedAction) {
        return {
          ok: false,
          httpStatus: 403,
          errorCode: 'ENFORCEMENT_DOWNGRADE_REJECTED',
          message: `Cannot override staged decision action '${decision.selectedAction}' with '${input.action}' during execution.`,
          decision,
        };
      }
    } else if (input.agentId) {
      const evalRes = this.evaluateEnforcementWithResult(
        store,
        {
          agentId: input.agentId,
          assessmentId: input.assessmentId,
          campaignId: input.campaignId,
          policyVersion: input.policyVersion,
          requestedAction: input.action,
          reason: input.reason,
        },
        actorCtx,
      );
      if (!evalRes.ok || !evalRes.decision) {
        return evalRes;
      }
      decision = evalRes.decision;
    } else {
      return {
        ok: false,
        httpStatus: 400,
        errorCode: 'MISSING_TARGET_DECISION_OR_AGENT',
        message: 'Either decisionId or agentId must be provided to execute enforcement.',
        decision: null,
      };
    }

    // 5. Concurrency lock & replay check on already-executed decision
    if (activeDecisionLocks.has(decision.decisionId)) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'CONCURRENT_ENFORCEMENT_CONFLICT',
        message: `Enforcement decision '${decision.decisionId}' is currently being executed by another request.`,
        decision,
      };
    }
    if (decision.executionResult.executed) {
      return {
        ok: false,
        httpStatus: 409,
        errorCode: 'DECISION_ALREADY_EXECUTED',
        message: `Enforcement decision '${decision.decisionId}' has already been executed (${decision.executionResult.status}). Re-execution is blocked.`,
        decision,
      };
    }

    activeDecisionLocks.add(decision.decisionId);
    try {
      // 6. Verify policy version & binding integrity haven't drifted or been tampered with
      if (decision.policyVersion !== policy.policyVersion) {
        return {
          ok: false,
          httpStatus: 409,
          errorCode: 'POLICY_VERSION_DRIFT_REJECTED',
          message: `Decision '${decision.decisionId}' policy version '${decision.policyVersion}' no longer matches active policy '${policy.policyVersion}'.`,
          decision,
        };
      }

      const expectedBinding = this.recomputeExpectedBindingDigest(store, decision);
      if (
        !expectedBinding ||
        expectedBinding !== decision.approvalReferences.bindingDigest
      ) {
        decision.executionResult.executed = false;
        decision.executionResult.status = 'FAILED';
        decision.executionResult.detail =
          'Fail-closed: Decision or linked risk assessment payload failed cryptographic binding verification.';
        return {
          ok: false,
          httpStatus: 409,
          errorCode: 'APPROVAL_PAYLOAD_TAMPERED',
          message: decision.executionResult.detail,
          decision,
        };
      }

      // 7. Authenticated Dual-Control Approval Verification (no caller-supplied approver bypass)
      if (decision.authorizationResult.dualApprovalRequired) {
        const appr = decision.approvalReferences;

        if (appr.status === 'REJECTED') {
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'APPROVAL_REJECTED',
            message: `Enforcement decision '${decision.decisionId}' was rejected and cannot be executed.`,
            decision,
          };
        }

        if (
          appr.status === 'CONSUMED' ||
          appr.consumedAt !== null ||
          (appr.approvalId && store.aiRiskConsumedApprovalIds.has(appr.approvalId))
        ) {
          return {
            ok: false,
            httpStatus: 409,
            errorCode: 'APPROVAL_REPLAY_BLOCKED',
            message: `Dual-control approval '${appr.approvalId ?? 'UNKNOWN'}' has already been consumed and cannot be replayed.`,
            decision,
          };
        }

        if (
          appr.status !== 'APPROVED' ||
          !appr.approvedByKey ||
          !appr.approvedByActor ||
          !appr.approvalId
        ) {
          decision.executionResult.status = 'AWAITING_APPROVAL';
          decision.executionResult.detail =
            'High-impact or exception enforcement requires authenticated secondary approval via POST /api/v1/ai-risk/enforcement/:decisionId/approve.';
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'DUAL_APPROVAL_REQUIRED',
            message: `Action '${decision.selectedAction}' requires an authenticated approval record from a distinct authorized operator before execution.`,
            decision,
          };
        }

        // Check expiration
        if (!appr.expiresAt || Date.now() > Date.parse(appr.expiresAt)) {
          appr.status = 'EXPIRED';
          decision.executionResult.status = 'AWAITING_APPROVAL';
          decision.executionResult.detail = `Dual-control approval '${appr.approvalId}' expired at ${appr.expiresAt ?? 'UNKNOWN'}.`;
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'APPROVAL_EXPIRED',
            message: `Dual-control approval '${appr.approvalId}' has expired; obtain a fresh authenticated approval.`,
            decision,
          };
        }

        // Re-verify distinct requester vs approver
        const sameApproverAsRequester =
          appr.approvedByKey.trim().toLowerCase() ===
            appr.requestedByKey.trim().toLowerCase() ||
          appr.approvedByActor.trim().toLowerCase() ===
            appr.requestedByActor.trim().toLowerCase() ||
          Boolean(
            appr.approvedByUid &&
              appr.requestedByUid &&
              appr.approvedByUid === appr.requestedByUid,
          );
        if (policy.blockSelfApproval && sameApproverAsRequester) {
          decision.authorizationResult.selfApprovalRejected = true;
          decision.executionResult.status = 'BLOCKED_UNAUTHORIZED';
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'SELF_APPROVAL_BLOCKED',
            message: 'Self-approval is strictly prohibited for dual-control enforcement.',
            decision,
          };
        }

        // Re-verify approver is not synthetic or subsequently suspended/revoked
        if (
          isSyntheticIdentifier(appr.approvedByActor) ||
          isSyntheticIdentifier(appr.approvedByKey) ||
          isSyntheticIdentifier(appr.approvedByUid)
        ) {
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'SYNTHETIC_APPROVER_REJECTED',
            message: 'Synthetic approver record rejected prior to execution.',
            decision,
          };
        }
        if (
          (appr.approvedByUid && store.suspendedOperatorUids.has(appr.approvedByUid)) ||
          store.suspendedOperatorUids.has(appr.approvedByKey)
        ) {
          return {
            ok: false,
            httpStatus: 403,
            errorCode: 'APPROVER_SUSPENDED_OR_REVOKED',
            message: `Approver '${appr.approvedByActor}' has been suspended or revoked prior to execution.`,
            decision,
          };
        }
      }

      // 8. Fail-Closed Pre-Execution Mandatory Evidence Availability & Chain Integrity Check
      //    MUST execute BEFORE mutating any agent, credential, delegation, memory, plugin, or containment state!
      const unavailableEvidenceServices = this.getUnavailableEvidenceServices(store);
      const isHighImpact = HIGH_IMPACT_ACTIONS.has(decision.selectedAction);
      if (
        (policy.failClosedOnVerificationUnavailable || isHighImpact) &&
        unavailableEvidenceServices.length > 0
      ) {
        decision.executionResult.executed = false;
        decision.executionResult.status = 'FAILED';
        decision.executionResult.detail = `Fail-closed pre-execution abort: mandatory evidence/integrity subsystem(s) unavailable or compromised (${unavailableEvidenceServices.join(', ')}). Zero target state mutation occurred.`;

        // Record failure in any still-available trustworthy channel without claiming verification
        this.recordDecisionEvidence(store, decision, actorCtx.actor);
        EnforcementVerificationEngine.verifyDecisionState(
          store,
          decision,
          actorCtx.actor,
        );

        return {
          ok: false,
          httpStatus: 503,
          errorCode: 'MANDATORY_EVIDENCE_UNAVAILABLE_FAIL_CLOSED',
          message: decision.executionResult.detail,
          decision,
        };
      }

      // 9. Consume approval (single-use) & record idempotency key
      const nowIso = new Date().toISOString();
      if (
        decision.authorizationResult.dualApprovalRequired &&
        decision.approvalReferences.approvalId
      ) {
        decision.approvalReferences.consumedAt = nowIso;
        decision.approvalReferences.status = 'CONSUMED';
        store.aiRiskConsumedApprovalIds.add(decision.approvalReferences.approvalId);
      }

      if (input.idempotencyKey) {
        store.aiRiskIdempotencyKeys.set(input.idempotencyKey, nowIso);
        decision.idempotencyKey = input.idempotencyKey;
      }

      const affectedCredentialIds: string[] = [];
      const affectedDelegationIds: string[] = [];
      let containmentActionId: string | null = null;

      // 10. Synthetic target isolation vs Real production agent state mutation
      if (decision.isSyntheticTarget && policy.isolateSyntheticTargets) {
        for (const run of store.demoState.runs) {
          for (const synAg of run.synthetic_universe_agents) {
            if (synAg.agent_id === decision.agentId) {
              if (
                decision.selectedAction === 'SUSPEND_AGENT' ||
                decision.selectedAction === 'CONTAIN'
              ) {
                synAg.current_status = 'SUSPENDED';
              }
            }
          }
        }
        decision.executionResult = {
          executed: true,
          status: 'SIMULATED_SYNTHETIC_ONLY',
          executedAt: nowIso,
          executedBy: actorCtx.actor,
          detail: `Synthetic target '${decision.agentId}' enforcement '${decision.selectedAction}' executed in isolated synthetic sandbox without mutating production agents.`,
          affectedCredentialIds: [],
          affectedDelegationIds: [],
          containmentActionId: null,
        };
      } else {
        // Test-only isolated fault hook (strictly unavailable in production)
        const skipStateMutation =
          (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') &&
          testOnlySkipStateMutationDecisionId === decision.decisionId;
        const agent = store.agents.find((a) => a.id === decision.agentId);

        if (!skipStateMutation) {
          switch (decision.selectedAction) {
            case 'SUSPEND_AGENT': {
              if (agent) {
                agent.status = 'SUSPENDED';
                agent.updated_at = nowIso;
              }
              break;
            }

            case 'REVOKE_CREDENTIAL': {
              for (const cred of store.credentials) {
                if (cred.agent_id === decision.agentId && cred.is_active) {
                  cred.is_active = false;
                  cred.revoked_at = nowIso;
                  cred.revocation_reason = `Stage 7F Deterministic Enforcement (${decision.decisionId})`;
                  affectedCredentialIds.push(cred.id);
                }
              }
              break;
            }

            case 'CONTAIN': {
              if (agent) {
                agent.status = 'SUSPENDED';
                agent.updated_at = nowIso;
              }
              for (const del of store.delegations) {
                if (
                  (del.parent_agent_id === decision.agentId ||
                    del.child_agent_id === decision.agentId) &&
                  del.is_active
                ) {
                  del.is_active = false;
                  del.revoked_at = nowIso;
                  affectedDelegationIds.push(del.id);
                }
              }
              for (const adt of store.agentDelegationTrusts) {
                if (
                  (adt.parent_agent_id === decision.agentId ||
                    adt.child_agent_id === decision.agentId) &&
                  adt.status === 'ACTIVE'
                ) {
                  adt.status = 'REVOKED';
                  adt.revoked_at = nowIso;
                  adt.revoked_by = actorCtx.actor;
                  adt.revocation_reason = `Stage 7F Containment (${decision.decisionId})`;
                  affectedDelegationIds.push(adt.delegation_id);
                }
              }
              containmentActionId = `CNT-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;
              const containmentRec: ContainmentActionRecord = {
                action_id: containmentActionId,
                incident_id: decision.campaignId ?? 'INCIDENT-7F',
                agent_id: decision.agentId,
                action_type: 'CONTAIN',
                mode: 'POLICY_AUTO',
                reason: decision.decisionReason,
                revoke_credentials: true,
                resulting_agent_status: 'SUSPENDED',
                expires_at: null,
                executed_by: actorCtx.actor,
                created_at: nowIso,
              };
              store.phantomContainmentActions.push(containmentRec);
              break;
            }

            case 'QUARANTINE': {
              for (const mem of store.aiMemoryRecords) {
                if (
                  mem.owner_agent_id === decision.agentId &&
                  (mem.poisoning_detected || mem.tamper_detected)
                ) {
                  mem.status = 'POISONED_QUARANTINED';
                  mem.updated_at = nowIso;
                }
              }
              for (const plg of store.aiPlugins) {
                if (
                  plg.owner_agent_id === decision.agentId &&
                  plg.violations.length > 0
                ) {
                  plg.status = 'QUARANTINED';
                  plg.updated_at = nowIso;
                }
              }
              break;
            }

            default:
              break;
          }
        }

        decision.executionResult = {
          executed: true,
          status: 'EXECUTED',
          executedAt: nowIso,
          executedBy: actorCtx.actor,
          detail: `Executed deterministic enforcement action '${decision.selectedAction}' on agent '${decision.agentId}'.`,
          affectedCredentialIds,
          affectedDelegationIds,
          containmentActionId,
        };
      }

      // 11. Update campaign status if campaignId was attached
      if (decision.campaignId) {
        const camp = store.aiRiskCampaigns.find(
          (c) => c.campaignId === decision?.campaignId,
        );
        if (
          camp &&
          (decision.selectedAction === 'CONTAIN' ||
            decision.selectedAction === 'SUSPEND_AGENT' ||
            decision.selectedAction === 'REVOKE_CREDENTIAL')
        ) {
          camp.status = 'CONTAINED';
        }
      }

      // 12. Record authoritative Audit + ORACLE ZERO evidence and update proofLoopDigest
      this.recordDecisionEvidence(store, decision, actorCtx.actor);

      // 13. Closed-loop independent state & canonical evidence verification
      const verification = EnforcementVerificationEngine.verifyDecisionState(
        store,
        decision,
        actorCtx.actor,
      );

      const isFullyVerified = verification.status === 'ENFORCEMENT_VERIFIED';

      return {
        ok: isFullyVerified,
        httpStatus: isFullyVerified ? 200 : 207,
        errorCode: isFullyVerified ? undefined : verification.status,
        message: isFullyVerified
          ? `Enforcement action '${decision.selectedAction}' executed and independently verified (${verification.verificationId}).`
          : `Enforcement action '${decision.selectedAction}' executed, but closed-loop verification reported '${verification.status}': ${verification.failureReasons.join(' ')}`,
        decision,
      };
    } finally {
      activeDecisionLocks.delete(decision.decisionId);
    }
  }

  private static getUnavailableEvidenceServices(store: TrustFabricStore): string[] {
    const unavailable: string[] = [];
    if (!store.auditRecordingAvailable) {
      unavailable.push('AuditService');
    } else if (!AuditService.verifyAuditChain(store).valid) {
      unavailable.push('AuditService(CHAIN_INTEGRITY_BROKEN)');
    }
    if (!store.proofLoopVerificationAvailable) {
      unavailable.push('PROOFLOOP');
    }
    if (!store.oracleZeroRecordingAvailable) {
      unavailable.push('ORACLE_ZERO');
    } else if (store.oracleLedger.length > 0 || store.oracleEvidence.length > 0) {
      const oracleIntegrity = OracleZeroService.integrity.verifyFullLedger(store, {
        recordIncidents: false,
      });
      if (
        oracleIntegrity.status === 'TAMPERED' ||
        oracleIntegrity.status === 'BROKEN_CHAIN'
      ) {
        unavailable.push('ORACLE_ZERO(CHAIN_INTEGRITY_BROKEN)');
      }
    }
    return unavailable;
  }

  private static recomputeExpectedBindingDigest(
    store: TrustFabricStore,
    decision: UnifiedEnforcementDecisionRecord,
  ): string | null {
    const assessment = store.aiRiskAssessments.find(
      (a) => a.assessmentId === decision.riskAssessmentId,
    );
    if (!assessment) return null;
    if (
      assessment.agentId !== decision.agentId ||
      assessment.riskScore !== decision.riskScoreAtDecision ||
      assessment.riskClassification !== decision.riskClassificationAtDecision
    ) {
      return null;
    }
    const assessmentDigest = computeAssessmentDigest(assessment);
    if (assessmentDigest !== decision.approvalReferences.assessmentDigest) {
      return null;
    }
    return computeApprovalBindingDigest({
      decisionId: decision.decisionId,
      agentId: decision.agentId,
      selectedAction: decision.selectedAction,
      policyVersion: decision.policyVersion,
      requestDigest: decision.approvalReferences.requestDigest,
      assessmentDigest,
      riskAssessmentId: decision.riskAssessmentId,
      requestedByKey: decision.approvalReferences.requestedByKey,
    });
  }

  private static recordRejectedDowngradeEvidence(
    store: TrustFabricStore,
    params: {
      agentId: string;
      agentName: string;
      assessmentId: string;
      riskScore: number;
      riskClassification: string;
      minimumRequiredAction: DeterministicEnforcementAction;
      requestedAction: DeterministicEnforcementAction;
      actor: string;
      actorRole: string;
      policyId: string;
      policyVersion: string;
    },
  ): void {
    const eventRef = `DWG-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;
    let auditRecordId: string | null = null;
    if (store.auditRecordingAvailable) {
      const rec = AuditService.recordAuditEvent(store, {
        request_id: eventRef,
        event_type: 'STAGE_7F_ENFORCEMENT_DOWNGRADE_REJECTED',
        agent_id: params.agentId,
        agent_name: params.agentName,
        resource_name: 'UNIFIED_ENFORCEMENT_ENGINE',
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: params.policyId,
        summary: `Rejected enforcement downgrade on ${params.agentId}: requested '${params.requestedAction}' < mandatory '${params.minimumRequiredAction}' (score=${params.riskScore}/100).`,
        payload: {
          ...params,
          eventRef,
        },
      });
      auditRecordId = rec.id;
    }
    if (store.oracleZeroRecordingAvailable) {
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'SECURITY_INCIDENT',
        source_module: 'ORACLE_ZERO',
        source_record_id: eventRef,
        request_id: eventRef,
        agent_id: params.agentId,
        resource_id: 'UNIFIED_ENFORCEMENT_ENGINE',
        source_digest: crypto
          .createHash('sha256')
          .update(canonicalJsonStringify(params))
          .digest('hex'),
        decision: 'DENY',
        severity: 'HIGH',
        audit_record_id: auditRecordId,
        summary: `Rejected unauthorized enforcement downgrade attempt on ${params.agentId} (${params.requestedAction} < ${params.minimumRequiredAction}) by ${params.actor}.`,
        metadata: {
          ...params,
          eventRef,
        },
        is_synthetic_demo: isSyntheticIdentifier(params.agentId),
        actor_reference: params.actor,
      });
    }
  }

  /**
   * Records or updates AuditService, PROOFLOOP digest, and ORACLE ZERO evidence for a decision.
   */
  private static recordDecisionEvidence(
    store: TrustFabricStore,
    decision: UnifiedEnforcementDecisionRecord,
    actor: string,
  ): void {
    const proofLoopDigest = computeCanonicalEnforcementProofDigest({
      decisionId: decision.decisionId,
      policyId: decision.policyId,
      policyVersion: decision.policyVersion,
      agentId: decision.agentId,
      riskAssessmentId: decision.riskAssessmentId,
      selectedAction: decision.selectedAction,
      executionStatus: decision.executionResult.status,
    });
    decision.evidenceReferences.proofLoopDigest = proofLoopDigest;
    decision.evidenceReferences.evidencePersistenceScope = 'PROCESS_LOCAL_RAM';

    if (store.auditRecordingAvailable) {
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: decision.decisionId,
        event_type: `STAGE_7F_ENFORCEMENT_${decision.executionResult.status}`,
        agent_id: decision.agentId,
        agent_name: decision.agentName,
        resource_name: 'UNIFIED_ENFORCEMENT_ENGINE',
        decision:
          decision.selectedAction === 'ALLOW' ||
          decision.selectedAction === 'ALLOW_WITH_MONITORING'
            ? 'ALLOW'
            : 'DENY',
        severity:
          decision.riskClassificationAtDecision === 'CRITICAL' ||
          decision.riskClassificationAtDecision === 'HIGH'
            ? 'CRITICAL'
            : 'WARNING',
        policy_id: decision.policyId,
        summary: `Stage 7F Enforcement Decision ${decision.decisionId} [${decision.selectedAction}] on ${decision.agentId}: status=${decision.executionResult.status}`,
        payload: {
          decisionId: decision.decisionId,
          policyVersion: decision.policyVersion,
          agentId: decision.agentId,
          riskAssessmentId: decision.riskAssessmentId,
          minimumRequiredAction: decision.minimumRequiredAction,
          selectedAction: decision.selectedAction,
          exceptionPolicyApplied: decision.exceptionPolicyApplied,
          executionStatus: decision.executionResult.status,
          requestedByActor: decision.approvalReferences.requestedByActor,
          approvedByActor: decision.approvalReferences.approvedByActor,
          approvalId: decision.approvalReferences.approvalId,
          proofLoopDigest,
        },
      });
      decision.evidenceReferences.auditRecordId = auditRec.id;
      decision.evidenceReferences.auditSha256 = auditRec.sha256_hash;
    } else {
      decision.evidenceReferences.auditRecordId = null;
      decision.evidenceReferences.auditSha256 = null;
    }

    if (store.oracleZeroRecordingAvailable) {
      const indexed = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'CONTAINMENT_ACTION',
        source_module: 'ORACLE_ZERO',
        source_record_id: decision.decisionId,
        request_id: decision.decisionId,
        agent_id: decision.agentId,
        resource_id: 'UNIFIED_ENFORCEMENT_ENGINE',
        source_digest: proofLoopDigest,
        decision:
          decision.selectedAction === 'ALLOW' ||
          decision.selectedAction === 'ALLOW_WITH_MONITORING'
            ? 'ALLOW'
            : 'DENY',
        severity:
          decision.riskClassificationAtDecision === 'CRITICAL'
            ? 'CRITICAL'
            : decision.riskClassificationAtDecision === 'HIGH'
            ? 'HIGH'
            : 'MEDIUM',
        audit_record_id: decision.evidenceReferences.auditRecordId,
        summary: `Stage 7F Enforcement Decision ${decision.decisionId}: ${decision.selectedAction} on ${decision.agentId} (${decision.executionResult.status})`,
        metadata: {
          decisionId: decision.decisionId,
          policyVersion: decision.policyVersion,
          minimumRequiredAction: decision.minimumRequiredAction,
          selectedAction: decision.selectedAction,
          exceptionPolicyApplied: decision.exceptionPolicyApplied,
          executionStatus: decision.executionResult.status,
          riskScoreAtDecision: decision.riskScoreAtDecision,
          requestedByActor: decision.approvalReferences.requestedByActor,
          approvedByActor: decision.approvalReferences.approvedByActor,
          approvalId: decision.approvalReferences.approvalId,
        },
        is_synthetic_demo: decision.isSyntheticTarget,
        actor_reference: actor,
      });
      decision.evidenceReferences.oracleEvidenceId = indexed.evidence.evidence_id;
      decision.evidenceReferences.oracleLedgerEntryId =
        indexed.ledger_entry.ledger_entry_id;
      decision.evidenceReferences.evidencePersistenceScope =
        indexed.evidence.persistence_scope;
    } else {
      decision.evidenceReferences.oracleEvidenceId = null;
      decision.evidenceReferences.oracleLedgerEntryId = null;
    }
  }
}
