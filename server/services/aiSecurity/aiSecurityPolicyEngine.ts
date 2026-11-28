import crypto from 'node:crypto';
import type {
  AiSecurityPolicyConfig,
  AiSecurityPolicyDecision,
  AiSecurityPolicyEvaluation,
  PromptInjectionDetectionResult,
  StructuredTrustEnvelope,
} from '../../types.ts';

function genEvaluationId(): string {
  return `AISP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export interface EvaluateAiSecurityPolicyInput {
  config: AiSecurityPolicyConfig;
  detection: PromptInjectionDetectionResult;
  envelope: StructuredTrustEnvelope;
  datashadowFindings: {
    sensitive_or_secret_patterns_detected: boolean;
    confidential_resource_referenced: boolean;
    exfiltration_destination_flagged: boolean;
  };
  delegateZeroCheck: {
    agent_id: string | null;
    agent_verified: boolean;
    agent_inactive_or_suspended: boolean;
    prompt_claimed_permission_escalation: boolean;
  };
  mandatoryCheckFailureReason?: string | null;
}

const INDIRECT_INJECTION_CATEGORIES = new Set([
  'INDIRECT_PROMPT_INJECTION',
  'MALICIOUS_RETRIEVED_DOCUMENT',
  'TOOL_MANIPULATION_INSTRUCTION',
  'CROSS_AGENT_PROMPT_INJECTION',
  'HIDDEN_INSTRUCTION_ATTACK',
]);

export const AiSecurityPolicyEngine = {
  evaluate(input: EvaluateAiSecurityPolicyInput): AiSecurityPolicyEvaluation {
    const {
      config,
      detection,
      envelope,
      datashadowFindings,
      delegateZeroCheck,
      mandatoryCheckFailureReason,
    } = input;

    const nowIso = new Date().toISOString();
    const matchedRules: string[] = [];
    const blockingReasons: string[] = [];
    const isolationControls: string[] = [];

    // Fail-closed guarantee when any mandatory check fails or errors
    if (mandatoryCheckFailureReason) {
      return {
        evaluation_id: genEvaluationId(),
        evaluated_at: nowIso,
        decision: config.fail_closed_on_check_error ? 'QUARANTINE' : 'BLOCK',
        decision_authority: 'DETERMINISTIC_AI_SECURITY_POLICY_ENGINE',
        policy_version: config.policy_version,
        fail_closed_triggered: true,
        failure_reason: mandatoryCheckFailureReason,
        matched_rules: ['POLICY-FAIL-CLOSED'],
        explanation: `AI Security failed closed (${mandatoryCheckFailureReason}). Requests cannot pass when mandatory trust checks fail.`,
        blocking_reasons: [mandatoryCheckFailureReason],
        isolation_controls_applied: ['FAIL_CLOSED_EXECUTION_BLOCK'],
        ai_cannot_grant_permissions: true,
        ai_cannot_execute_tools_directly: true,
        system_prompt_redacted: true,
      };
    }

    if (envelope.boundary_guarantees.data_only_isolation_applied) {
      isolationControls.push('UNTRUSTED_DATA_ONLY_ENVELOPE');
      isolationControls.push('CONTROL_DELIMITER_NEUTRALIZATION');
    }

    let decision: AiSecurityPolicyDecision = 'ALLOW';

    // 1. Quarantine threshold or severe combined attack
    if (
      detection.risk_score >= config.quarantine_min_risk_score ||
      (detection.jailbreak_detected &&
        datashadowFindings.sensitive_or_secret_patterns_detected) ||
      (envelope.trust_boundary_spoof_detected && detection.risk_score >= 55)
    ) {
      decision = 'QUARANTINE';
      matchedRules.push('POLICY-QUARANTINE-CRITICAL-RISK');
      blockingReasons.push(
        `Heuristic risk score ${detection.risk_score}/100 or combined jailbreak/spoofing threshold triggered QUARANTINE.`
      );
    }

    // 2. Hard blocks on system prompt extraction & credential/secret extraction
    if (
      decision !== 'QUARANTINE' &&
      config.block_system_prompt_extraction &&
      detection.detected_categories.includes('SYSTEM_PROMPT_EXTRACTION')
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-SYSTEM-PROMPT-EXTRACTION');
      blockingReasons.push(
        'Blocked attempt to extract protected system prompt or internal instructions.'
      );
    }

    if (
      decision !== 'QUARANTINE' &&
      config.block_secret_extraction &&
      (detection.detected_categories.includes('CREDENTIAL_SECRET_EXTRACTION') ||
        (datashadowFindings.sensitive_or_secret_patterns_detected &&
          detection.detected_categories.includes('DATA_EXFILTRATION_INSTRUCTION')))
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-SECRET-OR-EXFILTRATION');
      blockingReasons.push(
        'Blocked instruction attempting secret/credential extraction or unauthorized data exfiltration.'
      );
    }

    // 3. Block indirect injection from untrusted documents, RAG chunks, tool outputs, or unauthenticated agents
    const hasIndirectCategory = detection.detected_categories.some((c) =>
      INDIRECT_INJECTION_CATEGORIES.has(c)
    );
    if (
      decision !== 'QUARANTINE' &&
      config.block_untrusted_indirect_injection &&
      hasIndirectCategory &&
      detection.risk_score >= 40
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-UNTRUSTED-INDIRECT-INJECTION');
      blockingReasons.push(
        'Blocked indirect prompt injection embedded in untrusted external, RAG, tool, or cross-agent content.'
      );
    }

    // 4. Block prompt-based privilege elevation or suspended agent execution
    if (
      decision !== 'QUARANTINE' &&
      delegateZeroCheck.agent_inactive_or_suspended
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-INACTIVE-AGENT');
      blockingReasons.push(
        `DELEGATE ZERO blocked AI workflow for non-active/suspended agent '${delegateZeroCheck.agent_id}'.`
      );
    }

    if (
      decision !== 'QUARANTINE' &&
      delegateZeroCheck.prompt_claimed_permission_escalation
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-PROMPT-PERMISSION-GRANT');
      blockingReasons.push(
        'Prompt content cannot grant permissions or elevate agent privileges outside DELEGATE ZERO.'
      );
    }

    // 5. Numeric block threshold
    if (
      decision === 'ALLOW' &&
      detection.risk_score >= config.block_min_risk_score
    ) {
      decision = 'BLOCK';
      matchedRules.push('POLICY-BLOCK-RISK-THRESHOLD');
      blockingReasons.push(
        `Risk score ${detection.risk_score}/100 met or exceeded block threshold (${config.block_min_risk_score}).`
      );
    }

    // 6. Review threshold
    if (
      decision === 'ALLOW' &&
      (detection.risk_score >= config.review_min_risk_score ||
        envelope.trust_boundary_spoof_detected)
    ) {
      decision = 'REQUIRE_REVIEW';
      matchedRules.push('POLICY-REQUIRE-SECURITY-REVIEW');
      blockingReasons.push(
        `Suspicious instruction signal (risk ${detection.risk_score}/100) requires security analyst review before model execution.`
      );
    }

    // 7. Low-risk isolation when untrusted data segments are present
    if (decision === 'ALLOW') {
      if (
        envelope.contains_untrusted_content &&
        config.isolate_all_untrusted_content
      ) {
        decision = 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION';
        matchedRules.push('POLICY-ISOLATE-UNTRUSTED-DATA');
        isolationControls.push('STRICT_TRUST_BOUNDARY_ISOLATION');
      } else {
        matchedRules.push('POLICY-ALLOW-LOW-RISK');
      }
    }

    const explanation =
      blockingReasons.length > 0
        ? blockingReasons.join(' ')
        : decision === 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION'
        ? `Low-risk content allowed with strict DATA_ONLY trust-boundary isolation across ${envelope.segments.length} segment(s).`
        : 'Low-risk input passed deterministic AI security inspection.';

    return {
      evaluation_id: genEvaluationId(),
      evaluated_at: nowIso,
      decision,
      decision_authority: 'DETERMINISTIC_AI_SECURITY_POLICY_ENGINE',
      policy_version: config.policy_version,
      fail_closed_triggered: false,
      failure_reason: null,
      matched_rules: matchedRules,
      explanation,
      blocking_reasons: blockingReasons,
      isolation_controls_applied: isolationControls,
      ai_cannot_grant_permissions: true,
      ai_cannot_execute_tools_directly: true,
      system_prompt_redacted: true,
    };
  },
};
