import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentReplayCheckResult,
  AgentTrustAssessmentRecord,
  AgentTrustDataClassification,
  AgentTrustDecision,
  AgentTrustFactorResult,
  ConfusedDeputyEvaluation,
  RiskLevelType,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { ProofLoopIntegrityService } from '../proofloop/proofLoopIntegrityService.ts';
import type { EnvelopeVerificationResult } from './agentMessageProtocol.ts';

function genAssessId(): string {
  return `ATRS-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

export interface AgentTrustEvaluationInput {
  message_id: string;
  sender_agent_id: string;
  receiver_agent_id: string;
  sender_key_id: string;
  delegation_id: string | null;
  envelopeVerification: EnvelopeVerificationResult;
  replayCheck: AgentReplayCheckResult;
  delegationCheck: ConfusedDeputyEvaluation;
  stage7aRiskScore: number | null;
  stage7aBlocked: boolean;
  datashadowAllowed: boolean;
  datashadowClassification: AgentTrustDataClassification | null;
  isSyntheticDemo: boolean;
}

export const AgentTrustEngine = {
  /**
   * Deterministic 12-factor cross-agent trust evaluation.
   * CRITICAL: Hard security denials (invalid signature, revoked key/credential,
   * replay, confused deputy, prompt injection, DATASHADOW violation, containment)
   * can NEVER be overridden by a high heuristic trust score.
   */
  evaluateTrust(
    store: TrustFabricStore,
    input: AgentTrustEvaluationInput
  ): AgentTrustAssessmentRecord {
    const nowIso = new Date().toISOString();
    const sender = IdentityService.getAgent(store, input.sender_agent_id);
    const receiver = IdentityService.getAgent(store, input.receiver_agent_id);

    const senderPhantomRisk = store.phantomRiskScores.find(
      (r) => r.agent_id === input.sender_agent_id
    );
    const receiverPhantomRisk = store.phantomRiskScores.find(
      (r) => r.agent_id === input.receiver_agent_id
    );

    const senderContained =
      sender?.status === 'SUSPENDED' ||
      store.phantomIncidents.some(
        (inc) =>
          inc.agent_id === input.sender_agent_id &&
          inc.containment_status === 'CONTAINED'
      ) ||
      store.phantomContainmentActions.some(
        (c) =>
          c.agent_id === input.sender_agent_id &&
          (c.action_type === 'CONTAIN' || c.action_type === 'AUTO_CONTAIN') &&
          c.resulting_agent_status !== 'ACTIVE' &&
          (c.expires_at === null || Date.parse(c.expires_at) > Date.now())
      );

    const proofIntegrity = ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: false,
      persistenceScope: 'PROCESS_LOCAL_RAM',
    });

    const priorSenderInjections = store.aiSecurityEvents.filter(
      (e) =>
        e.agent_id === input.sender_agent_id &&
        (e.decision === 'BLOCK' || e.decision === 'QUARANTINE')
    ).length;

    const ev = input.envelopeVerification;
    const factors: AgentTrustFactorResult[] = [
      {
        factor_id: 'F01_SENDER_IDENTITY_ACTIVE',
        label: 'Sender Identity & Active Posture',
        passed: Boolean(sender && sender.status === 'ACTIVE' && ev.sender_active),
        hard_fail: !sender || sender.status !== 'ACTIVE',
        weight_impact: sender?.status === 'ACTIVE' ? 12 : -40,
        detail: sender
          ? `Sender ${sender.id} status=${sender.status}`
          : `Sender ${input.sender_agent_id} unknown`,
      },
      {
        factor_id: 'F02_RECEIVER_IDENTITY_ACTIVE',
        label: 'Receiver Identity & Active Posture',
        passed: Boolean(
          receiver && receiver.status === 'ACTIVE' && ev.receiver_active
        ),
        hard_fail: !receiver || receiver.status !== 'ACTIVE',
        weight_impact: receiver?.status === 'ACTIVE' ? 8 : -35,
        detail: receiver
          ? `Receiver ${receiver.id} status=${receiver.status}`
          : `Receiver ${input.receiver_agent_id} unknown`,
      },
      {
        factor_id: 'F03_DELEGATE_ZERO_CREDENTIAL',
        label: 'DELEGATE ZERO Active Credential',
        passed: ev.credential_valid,
        hard_fail: !ev.credential_valid,
        weight_impact: ev.credential_valid ? 10 : -45,
        detail: ev.credential_valid
          ? 'Sender holds active unexpired DELEGATE ZERO credential'
          : ev.reason,
      },
      {
        factor_id: 'F04_KEY_OWNERSHIP_LIFECYCLE',
        label: 'Ed25519 Key Ownership & Lifecycle',
        passed: ev.key_valid,
        hard_fail: !ev.key_valid,
        weight_impact: ev.key_valid ? 12 : -50,
        detail: ev.key_valid
          ? `Sender key ${input.sender_key_id} verified as ACTIVE`
          : ev.reason,
      },
      {
        factor_id: 'F05_SIGNATURE_AND_DIGEST',
        label: 'Ed25519 Signature & Canonical Digest',
        passed: ev.signature_valid && ev.digest_valid,
        hard_fail: !ev.signature_valid || !ev.digest_valid,
        weight_impact: ev.signature_valid && ev.digest_valid ? 16 : -60,
        detail:
          ev.signature_valid && ev.digest_valid
            ? 'Canonical SHA-256 digest and Ed25519 signature intact'
            : ev.reason,
      },
      {
        factor_id: 'F06_FRESHNESS_REPLAY',
        label: 'Freshness Window & Replay Protection',
        passed: input.replayCheck.accepted,
        hard_fail: !input.replayCheck.accepted,
        weight_impact: input.replayCheck.accepted ? 10 : -45,
        detail: input.replayCheck.reason,
      },
      {
        factor_id: 'F07_DELEGATION_CONFUSED_DEPUTY',
        label: 'Delegation Chain & Confused-Deputy Intersection',
        passed: input.delegationCheck.allowed,
        hard_fail: !input.delegationCheck.allowed,
        weight_impact: input.delegationCheck.allowed ? 10 : -45,
        detail: input.delegationCheck.reason,
      },
      {
        factor_id: 'F08_PHANTOMNET_CONTAINMENT',
        label: 'PHANTOMNET Containment & Risk Posture',
        passed: !senderContained && (senderPhantomRisk?.score ?? 0) < 70,
        hard_fail: senderContained,
        weight_impact: senderContained
          ? -50
          : (senderPhantomRisk?.score ?? 0) >= 40 ||
            (receiverPhantomRisk?.score ?? 0) >= 40
          ? -15
          : 6,
        detail: senderContained
          ? `Sender ${input.sender_agent_id} is under active containment/suspension`
          : `PHANTOMNET risk sender=${senderPhantomRisk?.score ?? 0}, receiver=${receiverPhantomRisk?.score ?? 0}`,
      },
      {
        factor_id: 'F09_STAGE7A_PROMPT_BOUNDARY',
        label: 'Stage 7A Prompt Injection & Boundary Check',
        passed: !input.stage7aBlocked && (input.stage7aRiskScore ?? 0) < 25,
        hard_fail: input.stage7aBlocked,
        weight_impact: input.stage7aBlocked
          ? -50
          : priorSenderInjections > 0
          ? -10
          : 6,
        detail: input.stage7aBlocked
          ? `Blocked by Stage 7A prompt injection boundary (risk=${input.stage7aRiskScore ?? 'N/A'})`
          : `Stage 7A boundary clear (risk=${input.stage7aRiskScore ?? 0}, prior_blocks=${priorSenderInjections})`,
      },
      {
        factor_id: 'F10_DATASHADOW_CLASSIFICATION',
        label: 'DATASHADOW Classification & Transfer Guard',
        passed: input.datashadowAllowed,
        hard_fail: !input.datashadowAllowed,
        weight_impact: input.datashadowAllowed
          ? input.datashadowClassification === 'CONFIDENTIAL'
            ? 2
            : 4
          : -45,
        detail: input.datashadowAllowed
          ? `DATASHADOW transfer cleared (classification=${input.datashadowClassification ?? 'INTERNAL'})`
          : 'DATASHADOW policy blocked unauthorized confidential or destination transfer',
      },
      {
        factor_id: 'F11_PROOFLOOP_INTEGRITY',
        label: 'PROOFLOOP Verification Chain Integrity',
        passed: proofIntegrity.valid,
        hard_fail: !proofIntegrity.valid,
        weight_impact: proofIntegrity.valid ? 4 : -40,
        detail: proofIntegrity.valid
          ? 'PROOFLOOP cryptographic chain INTACT'
          : `PROOFLOOP chain error (${proofIntegrity.status})`,
      },
      {
        factor_id: 'F12_CROSS_ROLE_ALIGNMENT',
        label: 'Sender-Receiver Least-Privilege Role Alignment',
        passed:
          input.sender_agent_id !== input.receiver_agent_id &&
          (input.delegationCheck.allowed || input.delegation_id === null),
        hard_fail: input.sender_agent_id === input.receiver_agent_id,
        weight_impact:
          input.sender_agent_id !== input.receiver_agent_id ? 2 : -25,
        detail:
          input.sender_agent_id === input.receiver_agent_id
            ? 'Self-targeted peer communication rejected'
            : `Cross-agent corridor ${input.sender_agent_id} -> ${input.receiver_agent_id}`,
      },
    ];

    const hardDenialReasons = factors
      .filter((f) => f.hard_fail && !f.passed)
      .map((f) => `${f.factor_id}: ${f.detail}`);

    const rawScore =
      50 + factors.reduce((sum, f) => sum + f.weight_impact, 0) / 2;
    let trustScore = Math.max(0, Math.min(100, Math.round(rawScore)));

    // Guarantee hard failures cannot masquerade as high trust scores
    if (hardDenialReasons.length > 0) {
      trustScore = Math.min(trustScore, 24);
    }

    const restrictions: string[] = [];
    if (input.datashadowClassification === 'CONFIDENTIAL') {
      restrictions.push('CONFIDENTIAL_FIELD_MASKING_ENFORCED');
    }
    if ((senderPhantomRisk?.score ?? 0) >= 20 || priorSenderInjections > 0) {
      restrictions.push('ELEVATED_PEER_TELEMETRY_MONITORING');
    }
    restrictions.push('UNTRUSTED_DATA_ONLY_ISOLATION');

    let decision: AgentTrustDecision = 'TRUST_ESTABLISHED';
    let riskClassification: RiskLevelType = 'LOW';
    let recommendedAction =
      'Deliver message under DATA_ONLY trust tier and record immutable evidence.';

    if (
      ev.error_code === 'KEY_REVOKED' ||
      ev.error_code === 'SENDER_CREDENTIAL_INVALID' ||
      senderContained ||
      sender?.status === 'DEACTIVATED'
    ) {
      decision = 'TRUST_REVOKED';
      riskClassification = 'CRITICAL';
      recommendedAction =
        'Block delivery immediately; credential or cryptographic key is revoked/contained.';
    } else if (
      ev.error_code === 'KEY_EXPIRED' ||
      input.replayCheck.outcome === 'MESSAGE_EXPIRED' ||
      (input.delegation_id !== null &&
        input.delegationCheck.reason.includes('EXPIRED'))
    ) {
      decision = 'TRUST_EXPIRED';
      riskClassification = 'HIGH';
      recommendedAction =
        'Reject stale envelope or expired delegation; require re-issuance with fresh TTL.';
    } else if (
      !ev.signature_valid ||
      !ev.digest_valid ||
      !ev.key_valid ||
      !input.replayCheck.accepted ||
      !proofIntegrity.valid
    ) {
      decision = 'TRUST_VERIFICATION_FAILED';
      riskClassification = 'CRITICAL';
      recommendedAction =
        'Fail closed: cryptographic signature, digest, key ownership, or replay check failed.';
    } else if (hardDenialReasons.length > 0) {
      decision = 'TRUST_REJECTED';
      riskClassification = 'CRITICAL';
      recommendedAction =
        'Reject cross-agent communication due to delegation, confused-deputy, Stage 7A, or DATASHADOW policy violation.';
    } else if (
      input.datashadowClassification === 'CONFIDENTIAL' ||
      (senderPhantomRisk?.score ?? 0) >= 20 ||
      priorSenderInjections > 0 ||
      trustScore < 80
    ) {
      decision = 'TRUST_ESTABLISHED_WITH_RESTRICTIONS';
      riskClassification = 'MEDIUM';
      recommendedAction =
        'Deliver with confidential masking and elevated peer monitoring.';
    }

    return {
      assessment_id: genAssessId(),
      message_id: input.message_id,
      sender_agent_id: input.sender_agent_id,
      receiver_agent_id: input.receiver_agent_id,
      sender_key_id: input.sender_key_id,
      delegation_id: input.delegation_id,
      decision,
      trust_score: trustScore,
      risk_classification: riskClassification,
      assessment_basis: 'HEURISTIC_ASSESSMENT_NOT_PROBABILITY',
      hard_denial_triggered: hardDenialReasons.length > 0,
      hard_denial_reasons: hardDenialReasons,
      restrictions,
      factor_breakdown: factors,
      recommended_action: recommendedAction,
      evidence_references: {
        audit_record_id: null,
        proofloop_digest: null,
        oracle_evidence_id: null,
        phantom_incident_id: null,
      },
      assessment_timestamp: nowIso,
      is_synthetic_demo: input.isSyntheticDemo,
    };
  },
};
