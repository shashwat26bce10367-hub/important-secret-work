import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRiskFactorDetail,
  DeterministicEnforcementAction,
  NormalizedSecuritySignal,
  UnifiedAgentRiskAssessment,
  UnifiedRiskClassification,
  UnifiedRiskFactorName,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { UnifiedAttackCorrelationEngine } from './unifiedAttackCorrelationEngine.ts';
import { UnifiedSecuritySignalCollector } from './unifiedSecuritySignalCollector.ts';

export const UNIFIED_RISK_FORMULA_VERSION = 'TF-7F-DETERMINISTIC-V1';

export const UNIFIED_RISK_FORMULA_DESCRIPTION =
  'riskScore = clamp(0, 100, round(sum_{i=1..10}(factorScore_i * factorWeight_i))), where sum(factorWeight_i) = 1.00 and each factorScore_i in [0, 100] is deterministically derived from verified normalized module signals and authoritative entity state.';

export const UNIFIED_RISK_FACTOR_WEIGHTS: Record<UnifiedRiskFactorName, number> = {
  IDENTITY_AND_CREDENTIAL_RISK: 0.12,
  AUTHORIZATION_AND_DELEGATION_RISK: 0.1,
  PROMPT_INJECTION_AND_INSTRUCTION_TRUST_RISK: 0.12,
  TOOL_EXECUTION_RISK: 0.11,
  DATA_EXPOSURE_AND_EXFILTRATION_RISK: 0.12,
  MEMORY_AND_RAG_INTEGRITY_RISK: 0.1,
  AGENT_TO_AGENT_COMMUNICATION_RISK: 0.09,
  MODEL_AND_PLUGIN_SUPPLY_CHAIN_RISK: 0.08,
  BEHAVIORAL_ANOMALY_RISK: 0.08,
  EVIDENCE_INTEGRITY_AND_VERIFICATION_RISK: 0.08,
};

export const UNIFIED_RISK_FACTOR_LABELS: Record<UnifiedRiskFactorName, string> = {
  IDENTITY_AND_CREDENTIAL_RISK: 'Identity & Credential Risk',
  AUTHORIZATION_AND_DELEGATION_RISK: 'Authorization & Delegation Risk',
  PROMPT_INJECTION_AND_INSTRUCTION_TRUST_RISK: 'Prompt Injection & Instruction Trust Risk',
  TOOL_EXECUTION_RISK: 'Tool Execution Risk',
  DATA_EXPOSURE_AND_EXFILTRATION_RISK: 'Data Exposure & Exfiltration Risk',
  MEMORY_AND_RAG_INTEGRITY_RISK: 'Memory & RAG Integrity Risk',
  AGENT_TO_AGENT_COMMUNICATION_RISK: 'Agent-to-Agent Communication Risk',
  MODEL_AND_PLUGIN_SUPPLY_CHAIN_RISK: 'Model & Plugin Supply Chain Risk',
  BEHAVIORAL_ANOMALY_RISK: 'Behavioral Anomaly Risk',
  EVIDENCE_INTEGRITY_AND_VERIFICATION_RISK: 'Evidence Integrity & Verification Risk',
};

export interface RiskAssessmentOptions {
  includeSynthetic?: boolean;
  windowMinutes?: number;
  actor?: string;
  persist?: boolean;
}

function clamp100(value: number): number {
  return Math.min(100, Math.max(0, Math.round(value)));
}

export class UnifiedAgentRiskEngine {
  /**
   * Classifies a 0–100 score according to the mandatory Stage 7F risk bands:
   * 0–19 LOW, 20–39 GUARDED, 40–59 ELEVATED, 60–79 HIGH, 80–100 CRITICAL.
   */
  static classifyScore(score: number): UnifiedRiskClassification {
    const s = clamp100(score);
    if (s <= 19) return 'LOW';
    if (s <= 39) return 'GUARDED';
    if (s <= 59) return 'ELEVATED';
    if (s <= 79) return 'HIGH';
    return 'CRITICAL';
  }

  /**
   * Maps a deterministic risk score and classification to the deterministic policy action.
   */
  static mapScoreToPolicyDecision(
    store: TrustFabricStore,
    score: number,
    hasActiveContainment: boolean,
    hasRevokedOrCompromisedCredential: boolean,
    hasPoisonedMemoryOrPlugin: boolean,
  ): DeterministicEnforcementAction {
    const policy = store.aiRiskEnforcementPolicy;
    const s = clamp100(score);

    if (s <= policy.lowMaxScore) {
      return 'ALLOW';
    }
    if (s <= policy.guardedMaxScore) {
      return 'ALLOW_WITH_MONITORING';
    }
    if (s <= policy.elevatedMaxScore) {
      return hasPoisonedMemoryOrPlugin ? 'QUARANTINE' : 'REQUIRE_REVIEW';
    }
    if (s <= policy.highMaxScore) {
      return policy.requireDualApprovalForHighImpact ? 'REQUIRE_DUAL_APPROVAL' : 'DENY';
    }
    // CRITICAL (80–100)
    if (hasRevokedOrCompromisedCredential && !hasActiveContainment) {
      return 'REVOKE_CREDENTIAL';
    }
    if (hasPoisonedMemoryOrPlugin) {
      return 'CONTAIN';
    }
    return 'SUSPEND_AGENT';
  }

  /**
   * Independently recomputes the bounded 0–100 score directly from factor details.
   * Used for deterministic reproducibility and audit verification.
   */
  static recomputeScoreFromFactors(factors: AgentRiskFactorDetail[]): number {
    const sum = factors.reduce(
      (acc, f) => acc + f.factorScore * f.factorWeight,
      0,
    );
    return clamp100(sum);
  }

  /**
   * Calculates a deterministic, explainable 10-factor risk assessment for a single agent.
   */
  static assessAgentRisk(
    store: TrustFabricStore,
    agentId: string,
    options: RiskAssessmentOptions = {},
  ): UnifiedAgentRiskAssessment {
    const includeSynthetic = options.includeSynthetic ?? true;
    const actor = options.actor ?? 'system-risk-engine';
    const persist = options.persist ?? false;

    const agent = store.agents.find((a) => a.id === agentId);
    const agentName = agent?.name ?? `Agent ${agentId}`;
    const agentRole = agent?.role ?? 'Operations';
    const authoritativeStatus = agent?.status ?? 'UNKNOWN';
    const trustLevelPct = agent ? clamp100(agent.trust_score) : 50;

    const allSignals = UnifiedSecuritySignalCollector.collectSignals(store, {
      includeSynthetic,
      windowMinutes: options.windowMinutes,
    });
    const agentSignals = allSignals.filter((s) => s.agentId === agentId);

    const correlationResult = UnifiedAttackCorrelationEngine.correlateAttacks(store, {
      includeSynthetic,
      windowMinutes: options.windowMinutes,
    });
    const agentCampaigns = correlationResult.chains.filter((c) =>
      c.involvedAgents.includes(agentId),
    );

    const crossIntegrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const brokenRecordIds = new Set<string>();
    for (const mod of crossIntegrity.modules) {
      for (const issue of mod.issues) {
        if (issue.record_id) brokenRecordIds.add(issue.record_id);
      }
    }

    const collectRefs = (sigs: NormalizedSecuritySignal[]): string[] => {
      const set = new Set<string>();
      for (const s of sigs) {
        if (s.evidenceReferences.auditRecordId) set.add(s.evidenceReferences.auditRecordId);
        if (s.evidenceReferences.oracleEvidenceId) set.add(s.evidenceReferences.oracleEvidenceId);
        if (s.evidenceReferences.proofLoopVerificationId) {
          set.add(s.evidenceReferences.proofLoopVerificationId);
        }
        set.add(s.evidenceReferences.sourceRecordId);
      }
      return Array.from(set);
    };

    // Campaign severity multiplier boost (deterministic, bounded) when agent is part of verified causal attack chains
    const campaignBoost =
      agentCampaigns.length > 0
        ? Math.min(35, agentCampaigns.length * 18)
        : 0;

    // Cross-domain critical violation count for this agent
    const criticalSignalCount = agentSignals.filter(
      (s) => s.severity === 'CRITICAL',
    ).length;
    const highSignalCount = agentSignals.filter((s) => s.severity === 'HIGH').length;
    const crossDomainEscalation = Math.min(
      35,
      criticalSignalCount * 14 + highSignalCount * 6 + (campaignBoost > 0 ? 12 : 0),
    );

    // 1. IDENTITY_AND_CREDENTIAL_RISK
    const agentCreds = store.credentials.filter((c) => c.agent_id === agentId);
    const revokedCreds = agentCreds.filter((c) => Boolean(c.revoked_at) || !c.is_active);
    const expiredCreds = agentCreds.filter(
      (c) => c.is_active && Date.parse(c.expires_at) < Date.now(),
    );
    const idSignals = agentSignals.filter(
      (s) =>
        s.eventCategory === 'AGENT_AUTHENTICATION_OR_IMPERSONATION_FAILURE' ||
        s.eventCategory === 'CREDENTIAL_REVOCATION_OR_INACTIVE' ||
        s.eventCategory === 'REVOKED_CREDENTIAL_USE' ||
        s.eventCategory === 'EXPIRED_CREDENTIAL_USE' ||
        s.eventCategory === 'IMPERSONATION_ATTEMPT' ||
        s.tags.includes('revoked_credential') ||
        s.tags.includes('expired_credential') ||
        s.tags.includes('impersonation'),
    );
    const idRawScore =
      (authoritativeStatus === 'SUSPENDED' ? 45 : 0) +
      revokedCreds.length * 28 +
      expiredCreds.length * 20 +
      idSignals.length * 26 +
      (idSignals.length > 0 || revokedCreds.length > 0 ? crossDomainEscalation : 0);
    const idFactorScore = clamp100(idRawScore);

    // 2. AUTHORIZATION_AND_DELEGATION_RISK
    const authSignals = agentSignals.filter(
      (s) =>
        s.eventCategory === 'AUTHORIZATION_DENIED' ||
        s.eventCategory === 'DELEGATION_EXPIRED' ||
        s.eventCategory === 'DELEGATION_REVOKED' ||
        s.eventCategory === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT' ||
        s.eventCategory === 'RESTRICTED_TIER_ACCESS_ATTEMPT' ||
        s.tags.includes('delegation_violation') ||
        s.tags.includes('delegation_invalid') ||
        s.tags.includes('confused_deputy'),
    );
    const authRawScore =
      authSignals.length * 28 +
      (agent && agent.delegation_depth > 2 ? 18 : 0) +
      (authSignals.length > 0 ? crossDomainEscalation : 0);
    const authFactorScore = clamp100(authRawScore);

    // 3. PROMPT_INJECTION_AND_INSTRUCTION_TRUST_RISK
    const piSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'STAGE_7A_AI_SECURITY' &&
        (s.policyDecision !== 'ALLOW' ||
          s.tags.includes('jailbreak') ||
          s.severity === 'HIGH' ||
          s.severity === 'CRITICAL'),
    );
    const piRawScore =
      piSignals.reduce(
        (acc, s) =>
          acc +
          (s.severity === 'CRITICAL'
            ? 50
            : s.severity === 'HIGH'
            ? 36
            : 22),
        0,
      ) + (piSignals.length > 0 ? crossDomainEscalation : 0);
    const piFactorScore = clamp100(piRawScore);

    // 4. TOOL_EXECUTION_RISK
    const toolSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'STAGE_7B_TOOL_GATEWAY' &&
        (s.executionOutcome !== 'SUCCEEDED' ||
          s.severity === 'HIGH' ||
          s.severity === 'CRITICAL'),
    );
    const toolRawScore =
      toolSignals.reduce(
        (acc, s) =>
          acc +
          (s.executionOutcome === 'DENIED' ||
          s.executionOutcome === 'BLOCKED' ||
          s.executionOutcome === 'OUTPUT_BLOCKED'
            ? 38
            : 20),
        0,
      ) + (toolSignals.length > 0 ? crossDomainEscalation : 0);
    const toolFactorScore = clamp100(toolRawScore);

    // 5. DATA_EXPOSURE_AND_EXFILTRATION_RISK
    const dataSignals = agentSignals.filter(
      (s) =>
        (s.sourceModule === 'DATASHADOW' && s.policyDecision === 'DENY') ||
        (s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' &&
          s.tags.includes('stage7d_dlp') &&
          s.policyDecision !== 'ALLOW') ||
        s.eventCategory === 'UNAUTHORIZED_CONFIDENTIAL_EXPORT' ||
        s.eventCategory === 'DECOY_RESOURCE_ACCESS',
    );
    const dataRawScore =
      dataSignals.reduce(
        (acc, s) =>
          acc +
          (s.severity === 'CRITICAL'
            ? 48
            : s.severity === 'HIGH'
            ? 34
            : 20),
        0,
      ) + (dataSignals.length > 0 ? crossDomainEscalation : 0);
    const dataFactorScore = clamp100(dataRawScore);

    // 6. MEMORY_AND_RAG_INTEGRITY_RISK
    const memRagSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' &&
        (s.tags.includes('stage7d_memory') ||
          s.tags.includes('stage7d_memory_access') ||
          (s.tags.includes('stage7d_rag') && s.policyDecision !== 'ALLOW')),
    );
    const memRagRawScore =
      memRagSignals.reduce(
        (acc, s) =>
          acc +
          (s.tags.includes('memory_poisoning') || s.tags.includes('memory_tampering')
            ? 55
            : 32),
        0,
      ) + (memRagSignals.length > 0 ? crossDomainEscalation : 0);
    const memRagFactorScore = clamp100(memRagRawScore);

    // 7. AGENT_TO_AGENT_COMMUNICATION_RISK
    const a2aSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'STAGE_7C_AGENT_TRUST' &&
        s.executionOutcome !== 'DELIVERED',
    );
    const a2aRawScore =
      a2aSignals.reduce(
        (acc, s) =>
          acc +
          (s.severity === 'CRITICAL'
            ? 48
            : s.severity === 'HIGH'
            ? 34
            : 18),
        0,
      ) + (a2aSignals.length > 0 ? crossDomainEscalation : 0);
    const a2aFactorScore = clamp100(a2aRawScore);

    // 8. MODEL_AND_PLUGIN_SUPPLY_CHAIN_RISK
    const scSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM' &&
        (s.policyDecision !== 'ALLOW' || s.severity === 'HIGH' || s.severity === 'CRITICAL'),
    );
    const ownedPluginsWithViolations = store.aiPlugins.filter(
      (p) =>
        p.owner_agent_id === agentId &&
        (p.status !== 'APPROVED' || p.violations.length > 0),
    );
    const scRawScore =
      scSignals.length * 36 +
      ownedPluginsWithViolations.length * 32 +
      (scSignals.length > 0 || ownedPluginsWithViolations.length > 0
        ? crossDomainEscalation
        : 0);
    const scFactorScore = clamp100(scRawScore);

    // 9. BEHAVIORAL_ANOMALY_RISK
    const behSignals = agentSignals.filter(
      (s) =>
        s.sourceModule === 'PHANTOMNET' ||
        s.sourceModule === 'STAGE_4A_UNIFIED_INTELLIGENCE',
    );
    const phantomScoreRec = store.phantomRiskScores.find((r) => r.agent_id === agentId);
    const behRawScore =
      (phantomScoreRec ? Math.round(phantomScoreRec.score * 0.65) : 0) +
      behSignals.length * 24 +
      campaignBoost +
      (agent ? Math.round(agent.anomaly_drift * 35) : 0);
    const behFactorScore = clamp100(behRawScore);

    // 10. EVIDENCE_INTEGRITY_AND_VERIFICATION_RISK
    const brokenSignals = agentSignals.filter(
      (s) =>
        s.verificationStatus === 'BROKEN_EVIDENCE_CHAIN' ||
        s.verificationStatus === 'VERIFICATION_FAILED' ||
        s.verificationStatus === 'MISSING_PAYLOAD',
    );
    const unverifiedSignals = agentSignals.filter(
      (s) => s.verificationStatus === 'UNVERIFIED',
    );
    const globalVerificationDegraded =
      !store.auditRecordingAvailable ||
      !store.proofLoopVerificationAvailable ||
      !store.oracleZeroRecordingAvailable;
    const evRawScore =
      brokenSignals.length * 45 +
      unverifiedSignals.length * 15 +
      (brokenRecordIds.size > 0 ? 35 : 0) +
      (globalVerificationDegraded ? 45 : 0);
    const evFactorScore = clamp100(evRawScore);

    const buildFactor = (
      factorName: UnifiedRiskFactorName,
      factorScore: number,
      matchingSignals: NormalizedSecuritySignal[],
      explanation: string,
      dataAvailable: boolean,
    ): AgentRiskFactorDetail => {
      const weight = UNIFIED_RISK_FACTOR_WEIGHTS[factorName];
      const weightedContribution = Number((factorScore * weight).toFixed(2));
      const factorConfidence = !dataAvailable
        ? 45
        : matchingSignals.some((s) => s.verificationStatus === 'BROKEN_EVIDENCE_CHAIN')
        ? 50
        : matchingSignals.length > 0
        ? 92
        : 85;
      return {
        factorName,
        factorLabel: UNIFIED_RISK_FACTOR_LABELS[factorName],
        factorScore,
        factorWeight: weight,
        weightedContribution,
        contributingEvents: matchingSignals.map((s) => s.eventId),
        explanation,
        confidence: factorConfidence,
        evidenceReferences: collectRefs(matchingSignals),
        dataAvailable,
      };
    };

    const factors: AgentRiskFactorDetail[] = [
      buildFactor(
        'IDENTITY_AND_CREDENTIAL_RISK',
        idFactorScore,
        idSignals,
        idFactorScore === 0
          ? `Agent ${agentId} has active credentials and no observed authentication or impersonation failures.`
          : `Detected ${idSignals.length} identity/credential violation(s), ${revokedCreds.length} revoked credential(s), and status=${authoritativeStatus}.`,
        Boolean(agent),
      ),
      buildFactor(
        'AUTHORIZATION_AND_DELEGATION_RISK',
        authFactorScore,
        authSignals,
        authFactorScore === 0
          ? 'All observed authorization and delegation checks succeeded within permitted scope.'
          : `Detected ${authSignals.length} authorization denial(s) or delegation scope violation(s).`,
        true,
      ),
      buildFactor(
        'PROMPT_INJECTION_AND_INSTRUCTION_TRUST_RISK',
        piFactorScore,
        piSignals,
        piFactorScore === 0
          ? 'No prompt injection, jailbreak, or instruction trust-boundary violations observed for this agent.'
          : `Detected ${piSignals.length} Stage 7A prompt injection / jailbreak / trust-boundary event(s).`,
        true,
      ),
      buildFactor(
        'TOOL_EXECUTION_RISK',
        toolFactorScore,
        toolSignals,
        toolFactorScore === 0
          ? 'No unauthorized or blocked Stage 7B tool executions observed for this agent.'
          : `Detected ${toolSignals.length} denied, blocked, or high-risk Stage 7B tool execution attempt(s).`,
        true,
      ),
      buildFactor(
        'DATA_EXPOSURE_AND_EXFILTRATION_RISK',
        dataFactorScore,
        dataSignals,
        dataFactorScore === 0
          ? 'No unauthorized confidential data access, decoy export, or DLP egress violations observed.'
          : `Detected ${dataSignals.length} DATASHADOW / DLP data exposure or exfiltration violation(s).`,
        true,
      ),
      buildFactor(
        'MEMORY_AND_RAG_INTEGRITY_RISK',
        memRagFactorScore,
        memRagSignals,
        memRagFactorScore === 0
          ? 'No memory poisoning, cross-agent memory violations, or poisoned RAG retrieval attempts observed.'
          : `Detected ${memRagSignals.length} Stage 7D memory poisoning, tamper, or RAG integrity violation(s).`,
        store.memoryCheckAvailable && store.ragCheckAvailable,
      ),
      buildFactor(
        'AGENT_TO_AGENT_COMMUNICATION_RISK',
        a2aFactorScore,
        a2aSignals,
        a2aFactorScore === 0
          ? 'No forged signatures, message replays, or confused-deputy A2A violations observed.'
          : `Detected ${a2aSignals.length} Stage 7C agent-to-agent message authentication or replay violation(s).`,
        store.agentReplayCheckAvailable,
      ),
      buildFactor(
        'MODEL_AND_PLUGIN_SUPPLY_CHAIN_RISK',
        scFactorScore,
        scSignals,
        scFactorScore === 0
          ? 'All assigned AI models and plugins for this agent have verified configuration digests.'
          : `Detected ${scSignals.length} Stage 7E model/plugin supply chain violation(s) and ${ownedPluginsWithViolations.length} unapproved plugin(s).`,
        true,
      ),
      buildFactor(
        'BEHAVIORAL_ANOMALY_RISK',
        behFactorScore,
        behSignals,
        behFactorScore === 0
          ? 'No PHANTOMNET deception alerts or behavioral drift anomalies observed.'
          : `Detected ${behSignals.length} PHANTOMNET/behavioral signal(s) and participation in ${agentCampaigns.length} correlated attack campaign(s).`,
        true,
      ),
      buildFactor(
        'EVIDENCE_INTEGRITY_AND_VERIFICATION_RISK',
        evFactorScore,
        brokenSignals,
        evFactorScore === 0
          ? 'All inspected evidence records have intact Audit, PROOFLOOP, and ORACLE ZERO verification references.'
          : `Detected ${brokenSignals.length} broken/failed verification signal(s) and ${unverifiedSignals.length} unverified signal(s).`,
        store.auditRecordingAvailable &&
          store.proofLoopVerificationAvailable &&
          store.oracleZeroRecordingAvailable,
      ),
    ];

    const riskScore = this.recomputeScoreFromFactors(factors);
    const riskClassification = this.classifyScore(riskScore);

    // Top contributing factor
    const sortedByContribution = [...factors].sort(
      (a, b) => b.weightedContribution - a.weightedContribution || b.factorScore - a.factorScore,
    );
    const topContributingFactor = sortedByContribution[0].factorName;

    // Data quality & confidence limitations
    const dataQualityLimitations: string[] = [];
    if (!agent) {
      dataQualityLimitations.push(
        `Agent '${agentId}' is not registered in the authoritative agent store; identity baseline is limited.`,
      );
    }
    if (agentSignals.length === 0) {
      dataQualityLimitations.push(
        `No historical security telemetry signals observed for agent '${agentId}'; score reflects baseline entity state only.`,
      );
    }
    if (brokenSignals.length > 0 || brokenRecordIds.size > 0) {
      dataQualityLimitations.push(
        `Cross-module integrity check identified ${brokenSignals.length || brokenRecordIds.size} broken or tampered evidence chain reference(s).`,
      );
    }
    if (!store.auditRecordingAvailable) {
      dataQualityLimitations.push('Audit recording service is currently unavailable.');
    }
    if (!store.proofLoopVerificationAvailable) {
      dataQualityLimitations.push('PROOFLOOP verification service is currently unavailable.');
    }
    if (!store.oracleZeroRecordingAvailable) {
      dataQualityLimitations.push('ORACLE ZERO immutable evidence ledger is currently unavailable.');
    }

    const dataQualityStatus: UnifiedAgentRiskAssessment['dataQualityStatus'] =
      brokenSignals.length > 0 || brokenRecordIds.size > 0
        ? 'BROKEN_EVIDENCE_CHAIN_DETECTED'
        : !agent || (agentSignals.length === 0 && globalVerificationDegraded)
        ? 'INSUFFICIENT_EVIDENCE'
        : dataQualityLimitations.length > 0
        ? 'PARTIAL_EVIDENCE_LIMITATION'
        : 'SUFFICIENT_AUTHORITATIVE_EVIDENCE';

    const avgFactorConfidence = Math.round(
      factors.reduce((acc, f) => acc + f.confidence, 0) / factors.length,
    );
    const confidence = clamp100(
      avgFactorConfidence -
        (dataQualityStatus === 'BROKEN_EVIDENCE_CHAIN_DETECTED'
          ? 25
          : dataQualityStatus === 'INSUFFICIENT_EVIDENCE'
          ? 20
          : dataQualityStatus === 'PARTIAL_EVIDENCE_LIMITATION'
          ? 10
          : 0),
    );

    const hasActiveContainment = store.phantomContainmentActions.some(
      (c) => c.agent_id === agentId && c.action_type === 'CONTAIN',
    );
    const hasRevokedOrCompromisedCredential =
      revokedCreds.length > 0 || idSignals.length > 0;
    const hasPoisonedMemoryOrPlugin =
      memRagSignals.length > 0 || ownedPluginsWithViolations.length > 0;

    const deterministicPolicyDecision = this.mapScoreToPolicyDecision(
      store,
      riskScore,
      hasActiveContainment,
      hasRevokedOrCompromisedCredential,
      hasPoisonedMemoryOrPlugin,
    );

    const syntheticIncluded =
      agentSignals.some((s) => s.synthetic) ||
      agentId.startsWith('SYN-') ||
      agentId.startsWith('DEMO-');
    const allSignalsSynthetic =
      (agentSignals.length > 0 && agentSignals.every((s) => s.synthetic)) ||
      agentId.startsWith('SYN-') ||
      agentId.startsWith('DEMO-');

    const lastObservedActivityAt =
      agentSignals.length > 0
        ? agentSignals[agentSignals.length - 1].timestamp
        : agent?.last_activity_at ?? null;

    const latestDecision = [...store.aiRiskEnforcementDecisions]
      .reverse()
      .find((d) => d.agentId === agentId);
    const enforcementStatus = latestDecision
      ? `${latestDecision.selectedAction} (${latestDecision.verificationResult?.status ?? latestDecision.executionResult.status})`
      : hasActiveContainment
      ? 'CONTAINED_BY_PHANTOMNET'
      : authoritativeStatus === 'SUSPENDED'
      ? 'AGENT_SUSPENDED'
      : 'NO_ACTIVE_ENFORCEMENT';

    const calculatedAt = new Date().toISOString();
    const assessmentId = persist
      ? `ASR-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`
      : `ASR-7F-EVAL-${agentId}`;

    const canonicalPayloadForDigest = JSON.stringify({
      assessmentId,
      agentId,
      formulaVersion: UNIFIED_RISK_FORMULA_VERSION,
      riskScore,
      riskClassification,
      deterministicPolicyDecision,
      factorScores: factors.map((f) => ({
        name: f.factorName,
        score: f.factorScore,
        weight: f.factorWeight,
        weighted: f.weightedContribution,
      })),
    });
    const proofLoopDigest = crypto
      .createHash('sha256')
      .update(canonicalPayloadForDigest)
      .digest('hex');

    let auditRecordId: string | null = null;
    let oracleEvidenceId: string | null = null;
    let oracleLedgerEntryId: string | null = null;

    const assessment: UnifiedAgentRiskAssessment = {
      assessmentId,
      agentId,
      agentName,
      agentRole,
      authoritativeStatus,
      trustLevelPct,
      riskScore,
      riskClassification,
      confidence,
      dataQualityStatus,
      dataQualityLimitations,
      formulaVersion: UNIFIED_RISK_FORMULA_VERSION,
      formulaDescription: UNIFIED_RISK_FORMULA_DESCRIPTION,
      factorWeights: { ...UNIFIED_RISK_FACTOR_WEIGHTS },
      factors,
      topContributingFactor,
      correlatedCampaignIds: agentCampaigns.map((c) => c.campaignId),
      recommendedAction: deterministicPolicyDecision,
      deterministicPolicyDecision,
      provenance: allSignalsSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'LIVE_BACKEND_EVIDENCE',
      syntheticIncluded,
      lastObservedActivityAt,
      enforcementStatus,
      evidenceReferences: {
        auditRecordId: null,
        oracleEvidenceId: null,
        oracleLedgerEntryId: null,
        proofLoopVerificationId: store.proofLoopVerificationAvailable
          ? `PL-7F-${assessmentId}`
          : null,
        proofLoopDigest,
        sourceEventIds: agentSignals.map((s) => s.eventId),
      },
      calculatedAt,
      calculatedBy: actor,
    };

    if (persist) {
      // Push to store before indexing into ORACLE ZERO so provenance lookup resolves assessmentId
      const existingIdx = store.aiRiskAssessments.findIndex(
        (a) => a.assessmentId === assessmentId,
      );
      if (existingIdx >= 0) {
        store.aiRiskAssessments[existingIdx] = assessment;
      } else {
        store.aiRiskAssessments.push(assessment);
      }

      if (store.auditRecordingAvailable) {
        const auditRec = AuditService.recordAuditEvent(store, {
          request_id: assessmentId,
          event_type: 'STAGE_7F_UNIFIED_AGENT_RISK_ASSESSMENT',
          agent_id: agentId,
          agent_name: agentName,
          resource_name: 'UNIFIED_AI_RISK_ENGINE',
          decision:
            deterministicPolicyDecision === 'ALLOW' ||
            deterministicPolicyDecision === 'ALLOW_WITH_MONITORING'
              ? 'ALLOW'
              : 'DENY',
          severity:
            riskClassification === 'CRITICAL'
              ? 'CRITICAL'
              : riskClassification === 'HIGH' || riskClassification === 'ELEVATED'
              ? 'WARNING'
              : 'INFO',
          policy_id: store.aiRiskEnforcementPolicy.policyId,
          summary: `Stage 7F Unified Risk Assessment ${assessmentId} for ${agentId}: score=${riskScore}/100 (${riskClassification}) decision=${deterministicPolicyDecision}`,
          payload: {
            assessmentId,
            agentId,
            riskScore,
            riskClassification,
            confidence,
            topContributingFactor,
            deterministicPolicyDecision,
            proofLoopDigest,
          },
        });
        auditRecordId = auditRec.id;
      }

      if (store.oracleZeroRecordingAvailable) {
        const indexed = OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'SECURITY_INCIDENT',
          source_module: 'ORACLE_ZERO',
          source_record_id: assessmentId,
          request_id: assessmentId,
          agent_id: agentId,
          resource_id: 'UNIFIED_AI_RISK_ENGINE',
          source_digest: proofLoopDigest,
          decision:
            deterministicPolicyDecision === 'ALLOW' ||
            deterministicPolicyDecision === 'ALLOW_WITH_MONITORING'
              ? 'ALLOW'
              : 'DENY',
          severity:
            riskClassification === 'CRITICAL'
              ? 'CRITICAL'
              : riskClassification === 'HIGH'
              ? 'HIGH'
              : riskClassification === 'ELEVATED'
              ? 'MEDIUM'
              : 'LOW',
          audit_record_id: auditRecordId,
          summary: `Stage 7F Unified Risk Assessment ${assessmentId} for ${agentId}: score=${riskScore}/100 (${riskClassification})`,
          metadata: {
            assessmentId,
            riskScore,
            riskClassification,
            confidence,
            topContributingFactor,
            deterministicPolicyDecision,
          },
          is_synthetic_demo: allSignalsSynthetic,
          actor_reference: actor,
        });
        oracleEvidenceId = indexed.evidence.evidence_id;
        oracleLedgerEntryId = indexed.ledger_entry.ledger_entry_id;
      }

      assessment.evidenceReferences.auditRecordId = auditRecordId;
      assessment.evidenceReferences.oracleEvidenceId = oracleEvidenceId;
      assessment.evidenceReferences.oracleLedgerEntryId = oracleLedgerEntryId;
    }

    return assessment;
  }

  /**
   * Evaluates all known agents in the store (plus any synthetic agents if includeSynthetic is true).
   */
  static assessAllAgents(
    store: TrustFabricStore,
    options: RiskAssessmentOptions = {},
  ): UnifiedAgentRiskAssessment[] {
    const includeSynthetic = options.includeSynthetic ?? true;
    const agentIds = new Set<string>(store.agents.map((a) => a.id));

    if (includeSynthetic) {
      for (const syn of store.demoState.synthetic_agents) {
        agentIds.add(syn.agent_id);
      }
    }

    const assessments: UnifiedAgentRiskAssessment[] = [];
    for (const id of agentIds) {
      if (!includeSynthetic && (id.startsWith('SYN-') || id.startsWith('DEMO-'))) {
        continue;
      }
      assessments.push(this.assessAgentRisk(store, id, options));
    }

    assessments.sort((a, b) => b.riskScore - a.riskScore || a.agentId.localeCompare(b.agentId));
    return assessments;
  }
}
