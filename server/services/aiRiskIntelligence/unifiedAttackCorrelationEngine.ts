import type { TrustFabricStore } from '../../store.ts';
import type {
  AttackCorrelationChain,
  AttackCorrelationPatternId,
  CausalEventLink,
  CorrelationStatus,
  NormalizedSecuritySignal,
  UnifiedSignalProvenance,
  UnifiedSignalSourceModule,
  UnifiedSignalVerificationStatus,
} from '../../types.ts';
import {
  UnifiedSecuritySignalCollector,
  type SignalCollectionOptions,
} from './unifiedSecuritySignalCollector.ts';

export const ATTACK_PATTERN_TITLES: Record<AttackCorrelationPatternId, string> = {
  PATTERN_01_PROMPT_INJECTION_TO_UNAUTHORIZED_TOOL:
    'Prompt Injection -> Unauthorized Tool Execution Attempt',
  PATTERN_02_COMPROMISED_AGENT_TO_CONFIDENTIAL_ACCESS:
    'Compromised Agent Credential -> Confidential Data Access Attempt',
  PATTERN_03_SUSPICIOUS_DELEGATION_TO_PRIVILEGE_ESCALATION:
    'Suspicious Delegation Chain -> Privilege Escalation Attempt',
  PATTERN_04_RAG_POISONING_TO_MALICIOUS_TOOL_EXECUTION:
    'RAG Poisoning -> Malicious Instruction -> Tool Execution Attempt',
  PATTERN_05_AGENT_IMPERSONATION_TO_MESSAGE_REPLAY:
    'Agent Impersonation -> Signed Message Replay',
  PATTERN_06_MODEL_CONFIG_TAMPERING_TO_UNSAFE_EXECUTION:
    'Model Configuration Tampering -> Unsafe Agent Execution',
  PATTERN_07_PLUGIN_ESCALATION_TO_EXTERNAL_TRANSFER:
    'Plugin Permission Escalation -> Unauthorized External Data Transfer',
  PATTERN_08_MEMORY_POISONING_TO_CROSS_AGENT_CONTAMINATION:
    'Memory Poisoning -> Cross-Agent Workflow Contamination',
  PATTERN_09_DECOY_ACCESS_TO_SUSPICIOUS_CREDENTIAL_USAGE:
    'Decoy Resource Access -> Repeated Suspicious Credential Usage',
  PATTERN_10_MULTI_AGENT_COORDINATED_ATTACK:
    'Multi-Agent Coordinated Attack Across Multiple Resources',
  PATTERN_11_REPEATED_AUTH_FAILURES_TO_SUSPICIOUS_ACTION:
    'Repeated Authentication Failures -> Eventual Suspicious Action',
  PATTERN_12_SIGNED_MESSAGE_TAMPERING_TO_DELEGATION_VIOLATION:
    'Signed Message Tampering -> Delegation Violation',
};

export interface CorrelationEngineResult {
  evaluatedAt: string;
  totalSignalsInspected: number;
  status: CorrelationStatus;
  chains: AttackCorrelationChain[];
  uncorrelatedSignalsCount: number;
  insufficientEvidenceReason: string | null;
}

export class UnifiedAttackCorrelationEngine {
  /**
   * Determines whether two chronologically ordered signals have a verifiable causal link.
   * Never links unrelated signals solely because they occurred within a time window.
   */
  static findCausalLink(
    earlier: NormalizedSecuritySignal,
    later: NormalizedSecuritySignal,
    store: TrustFabricStore,
  ): CausalEventLink | null {
    if (earlier.eventId === later.eventId) return null;

    // Synthetic and live events must not be merged into the same causal chain
    if (earlier.synthetic !== later.synthetic) return null;

    // 1. Shared transaction ID (non-generic)
    if (
      earlier.transactionId &&
      later.transactionId &&
      earlier.transactionId === later.transactionId
    ) {
      return {
        fromEventId: earlier.eventId,
        toEventId: later.eventId,
        linkBasis: 'SHARED_TRANSACTION_ID',
        explanation: `Both events share authoritative transactionId ${earlier.transactionId}`,
      };
    }

    // 2. Shared correlation ID or Stage 7A assessment linkage
    if (
      earlier.correlationId &&
      later.correlationId &&
      earlier.correlationId === later.correlationId
    ) {
      return {
        fromEventId: earlier.eventId,
        toEventId: later.eventId,
        linkBasis: 'SHARED_CORRELATION_ID',
        explanation: `Both events share correlationId ${earlier.correlationId}`,
      };
    }

    // 3. Shared PHANTOMNET incident reference
    if (
      earlier.evidenceReferences.incidentId &&
      later.evidenceReferences.incidentId &&
      earlier.evidenceReferences.incidentId === later.evidenceReferences.incidentId
    ) {
      return {
        fromEventId: earlier.eventId,
        toEventId: later.eventId,
        linkBasis: 'SHARED_INCIDENT_REFERENCE',
        explanation: `Linked through PHANTOMNET incident ${earlier.evidenceReferences.incidentId}`,
      };
    }

    // 4. Cross-agent A2A message handoff (earlier A2A message targetResource is receiver_agent_id === later.agentId)
    if (
      earlier.sourceModule === 'STAGE_7C_AGENT_TRUST' &&
      earlier.targetResource &&
      later.agentId &&
      earlier.targetResource === later.agentId &&
      Date.parse(later.timestamp) >= Date.parse(earlier.timestamp)
    ) {
      return {
        fromEventId: earlier.eventId,
        toEventId: later.eventId,
        linkBasis: 'CROSS_AGENT_MESSAGE_HANDOFF',
        explanation: `Agent ${earlier.agentId} sent A2A message to ${earlier.targetResource}, which subsequently executed ${later.observedAction}`,
      };
    }

    // 5. Delegation lineage between earlier.agentId and later.agentId
    if (
      earlier.agentId &&
      later.agentId &&
      earlier.agentId !== later.agentId &&
      Date.parse(later.timestamp) >= Date.parse(earlier.timestamp)
    ) {
      const hasDelegationLineage =
        store.delegations.some(
          (d) =>
            (d.parent_agent_id === earlier.agentId && d.child_agent_id === later.agentId) ||
            (d.parent_agent_id === later.agentId && d.child_agent_id === earlier.agentId),
        ) ||
        store.agentDelegationTrusts.some(
          (d) =>
            (d.parent_agent_id === earlier.agentId && d.child_agent_id === later.agentId) ||
            (d.parent_agent_id === later.agentId && d.child_agent_id === earlier.agentId),
        );
      if (hasDelegationLineage) {
        return {
          fromEventId: earlier.eventId,
          toEventId: later.eventId,
          linkBasis: 'DELEGATION_LINEAGE',
          explanation: `Agents ${earlier.agentId} and ${later.agentId} are linked by an explicit delegation relationship`,
        };
      }
    }

    // 6. Same-agent causal sequence (same agentId, chronological order, causal stage progression across modules or same target resource)
    if (
      earlier.agentId &&
      later.agentId &&
      earlier.agentId === later.agentId &&
      Date.parse(later.timestamp) >= Date.parse(earlier.timestamp) &&
      (earlier.sourceModule !== later.sourceModule ||
        (earlier.targetResource && earlier.targetResource === later.targetResource) ||
        earlier.eventCategory !== later.eventCategory)
    ) {
      return {
        fromEventId: earlier.eventId,
        toEventId: later.eventId,
        linkBasis: 'CAUSAL_AGENT_RESOURCE_SEQUENCE',
        explanation: `Agent ${earlier.agentId} progressed from ${earlier.sourceModule} (${earlier.observedAction}) to ${later.sourceModule} (${later.observedAction})`,
      };
    }

    return null;
  }

  /**
   * Runs deterministic causal attack correlation across normalized signals and identifies
   * the 12 multi-module attack patterns.
   */
  static correlateAttacks(
    store: TrustFabricStore,
    options: SignalCollectionOptions = {},
  ): CorrelationEngineResult {
    const signals = UnifiedSecuritySignalCollector.collectSignals(store, options);
    const evaluatedAt = new Date().toISOString();

    // Filter to actionable security signals (excluding purely nominal INFO verification records unless part of a violation)
    const candidateSignals = signals.filter(
      (s) =>
        s.severity === 'CRITICAL' ||
        s.severity === 'HIGH' ||
        s.severity === 'MEDIUM' ||
        s.policyDecision === 'DENY' ||
        s.policyDecision === 'BLOCK' ||
        s.policyDecision === 'QUARANTINE' ||
        s.executionOutcome.includes('BLOCKED') ||
        s.executionOutcome.includes('DENIED') ||
        s.executionOutcome.includes('REJECTED'),
    );

    if (candidateSignals.length < 2) {
      return {
        evaluatedAt,
        totalSignalsInspected: signals.length,
        status: 'INSUFFICIENT_CORRELATION_EVIDENCE',
        chains: [],
        uncorrelatedSignalsCount: candidateSignals.length,
        insufficientEvidenceReason:
          'Fewer than 2 actionable security signals with causal linkage are present in the evaluated scope.',
      };
    }

    const chains: AttackCorrelationChain[] = [];
    const seenChainFingerprints = new Set<string>();

    const registerChain = (
      pattern: AttackCorrelationPatternId,
      matchedSignals: NormalizedSecuritySignal[],
      links: CausalEventLink[],
    ) => {
      if (matchedSignals.length < 2 || links.length === 0) return;

      const sorted = [...matchedSignals].sort(
        (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
      );
      const fingerprint = `${pattern}::${sorted.map((s) => s.eventId).join('|')}`;
      if (seenChainFingerprints.has(fingerprint)) return;
      seenChainFingerprints.add(fingerprint);

      const involvedAgents = Array.from(
        new Set(sorted.map((s) => s.agentId).filter((id): id is string => Boolean(id))),
      );
      const involvedModules = Array.from(
        new Set(sorted.map((s) => s.sourceModule)),
      ) as UnifiedSignalSourceModule[];

      const evidenceRefsSet = new Set<string>();
      for (const sig of sorted) {
        if (sig.evidenceReferences.auditRecordId) {
          evidenceRefsSet.add(sig.evidenceReferences.auditRecordId);
        }
        if (sig.evidenceReferences.oracleEvidenceId) {
          evidenceRefsSet.add(sig.evidenceReferences.oracleEvidenceId);
        }
        if (sig.evidenceReferences.proofLoopVerificationId) {
          evidenceRefsSet.add(sig.evidenceReferences.proofLoopVerificationId);
        }
        if (sig.evidenceReferences.incidentId) {
          evidenceRefsSet.add(sig.evidenceReferences.incidentId);
        }
        evidenceRefsSet.add(sig.evidenceReferences.sourceRecordId);
      }

      const allSynthetic = sorted.every((s) => s.synthetic);
      const anyBroken = sorted.some(
        (s) =>
          s.verificationStatus === 'BROKEN_EVIDENCE_CHAIN' ||
          s.verificationStatus === 'VERIFICATION_FAILED',
      );
      const allVerified = sorted.every((s) => s.verificationStatus === 'VERIFIED');

      const verificationStatus: UnifiedSignalVerificationStatus = anyBroken
        ? 'BROKEN_EVIDENCE_CHAIN'
        : allVerified
        ? 'VERIFIED'
        : 'PARTIALLY_VERIFIED';

      const correlationStatus: CorrelationStatus =
        anyBroken || evidenceRefsSet.size === 0
          ? 'INSUFFICIENT_CORRELATION_EVIDENCE'
          : allVerified
          ? 'CORRELATED_CHAIN_VERIFIED'
          : 'CORRELATED_PARTIAL_EVIDENCE';

      const provenance: UnifiedSignalProvenance = allSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'CORRELATED_EVIDENCE';

      const baseConfidence = allVerified ? 92 : anyBroken ? 45 : 78;
      const confidence = Math.min(99, baseConfidence + Math.min(7, links.length * 3));

      const chainIndex = chains.length + 1;
      const campaignId = `CMP-7F-${pattern.slice(0, 10)}-${String(chainIndex).padStart(3, '0')}`;
      const correlationId = `CORR-7F-${sorted[0].transactionId || chainIndex}`;

      chains.push({
        campaignId,
        correlationId,
        involvedAgents,
        involvedModules,
        orderedEvents: sorted,
        attackPattern: pattern,
        attackPatternTitle: ATTACK_PATTERN_TITLES[pattern],
        firstObservedAt: sorted[0].timestamp,
        lastObservedAt: sorted[sorted.length - 1].timestamp,
        evidenceReferences: Array.from(evidenceRefsSet),
        confidence,
        provenance,
        synthetic: allSynthetic,
        verificationStatus,
        correlationStatus,
        causalLinks: links,
        summary: `${ATTACK_PATTERN_TITLES[pattern]} across [${involvedModules.join(' -> ')}] involving agent(s) [${involvedAgents.join(', ') || 'unattributed'}] (${sorted.length} causally linked events).`,
      });
    };

    // Helper to pair signals with causal links
    const tryBuildPairOrTriple = (
      pattern: AttackCorrelationPatternId,
      step1Matcher: (s: NormalizedSecuritySignal) => boolean,
      step2Matcher: (s: NormalizedSecuritySignal) => boolean,
      step3Matcher?: (s: NormalizedSecuritySignal) => boolean,
    ) => {
      const s1List = candidateSignals.filter(step1Matcher);
      const s2List = candidateSignals.filter(step2Matcher);
      const s3List = step3Matcher ? candidateSignals.filter(step3Matcher) : [];

      for (const s1 of s1List) {
        for (const s2 of s2List) {
          if (s1.eventId === s2.eventId) continue;
          const link12 = this.findCausalLink(s1, s2, store);
          if (!link12) continue;

          if (step3Matcher) {
            for (const s3 of s3List) {
              if (s3.eventId === s1.eventId || s3.eventId === s2.eventId) continue;
              const link23 = this.findCausalLink(s2, s3, store);
              if (link23) {
                registerChain(pattern, [s1, s2, s3], [link12, link23]);
              }
            }
          } else {
            registerChain(pattern, [s1, s2], [link12]);
          }
        }
      }
    };

    // Pattern 1: Prompt injection -> unauthorized tool attempt
    tryBuildPairOrTriple(
      'PATTERN_01_PROMPT_INJECTION_TO_UNAUTHORIZED_TOOL',
      (s) =>
        s.sourceModule === 'STAGE_7A_AI_SECURITY' &&
        (s.policyDecision === 'BLOCK' ||
          s.policyDecision === 'QUARANTINE' ||
          s.policyDecision === 'ALLOW_WITH_ENHANCED_MONITORING' ||
          s.tags.includes('jailbreak') ||
          s.eventCategory.includes('INJECTION') ||
          s.eventCategory.includes('TOOL_ABUSE')),
      (s) =>
        s.sourceModule === 'STAGE_7B_TOOL_GATEWAY' &&
        (s.executionOutcome === 'DENIED' ||
          s.executionOutcome === 'BLOCKED' ||
          s.executionOutcome === 'OUTPUT_BLOCKED' ||
          s.executionOutcome === 'APPROVAL_REQUIRED'),
    );

    // Pattern 2: Compromised agent credential -> confidential data access
    tryBuildPairOrTriple(
      'PATTERN_02_COMPROMISED_AGENT_TO_CONFIDENTIAL_ACCESS',
      (s) =>
        (s.sourceModule === 'DELEGATE_ZERO' || s.sourceModule === 'PHANTOMNET') &&
        (s.tags.includes('revoked_credential') ||
          s.tags.includes('expired_credential') ||
          s.tags.includes('impersonation') ||
          s.eventCategory === 'REVOKED_CREDENTIAL_USE' ||
          s.eventCategory === 'IMPERSONATION_ATTEMPT' ||
          s.eventCategory === 'CREDENTIAL_REVOCATION_OR_INACTIVE'),
      (s) =>
        (s.sourceModule === 'DATASHADOW' || s.sourceModule === 'DELEGATE_ZERO') &&
        (s.tags.includes('confidential') ||
          Boolean(s.targetResource && s.targetResource.includes('CONF')) ||
          Boolean(s.targetResource && s.targetResource.includes('PAYROLL')) ||
          Boolean(s.targetResource && s.targetResource.includes('TREASURY')) ||
          s.eventCategory.includes('CONFIDENTIAL')),
    );

    // Pattern 3: Suspicious delegation chain -> privilege escalation
    tryBuildPairOrTriple(
      'PATTERN_03_SUSPICIOUS_DELEGATION_TO_PRIVILEGE_ESCALATION',
      (s) =>
        (s.sourceModule === 'DELEGATE_ZERO' ||
          s.sourceModule === 'STAGE_7C_AGENT_TRUST' ||
          s.sourceModule === 'PHANTOMNET') &&
        (s.tags.includes('delegation_invalid') ||
          s.tags.includes('delegation_violation') ||
          s.eventCategory.includes('DELEGATION') ||
          s.eventCategory === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'),
      (s) =>
        (s.sourceModule === 'DELEGATE_ZERO' ||
          s.sourceModule === 'STAGE_7B_TOOL_GATEWAY' ||
          s.sourceModule === 'STAGE_7C_AGENT_TRUST') &&
        (s.policyDecision === 'DENY' ||
          s.tags.includes('confused_deputy') ||
          s.eventCategory === 'RESTRICTED_TIER_ACCESS_ATTEMPT' ||
          s.eventCategory === 'AUTHORIZATION_DENIED'),
    );

    // Pattern 4: RAG poisoning -> malicious instruction -> tool execution
    tryBuildPairOrTriple(
      'PATTERN_04_RAG_POISONING_TO_MALICIOUS_TOOL_EXECUTION',
      (s) =>
        s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' &&
        (s.tags.includes('stage7d_rag') ||
          s.tags.includes('poisoned_instruction_detected') ||
          s.eventCategory === 'RAG_POISONING_OR_INTEGRITY_BLOCK'),
      (s) =>
        s.sourceModule === 'STAGE_7B_TOOL_GATEWAY' ||
        (s.sourceModule === 'STAGE_7A_AI_SECURITY' && s.policyDecision !== 'ALLOW'),
    );

    // Pattern 5: Agent impersonation -> signed message replay
    tryBuildPairOrTriple(
      'PATTERN_05_AGENT_IMPERSONATION_TO_MESSAGE_REPLAY',
      (s) =>
        (s.sourceModule === 'STAGE_7C_AGENT_TRUST' ||
          s.sourceModule === 'DELEGATE_ZERO' ||
          s.sourceModule === 'PHANTOMNET') &&
        (s.tags.includes('impersonation_or_invalid_sig') ||
          s.tags.includes('impersonation') ||
          s.eventCategory === 'IMPERSONATION_ATTEMPT'),
      (s) =>
        (s.sourceModule === 'STAGE_7C_AGENT_TRUST' || s.sourceModule === 'PHANTOMNET') &&
        (s.tags.includes('message_replay') ||
          s.eventCategory === 'A2A_REPLAY_BLOCKED' ||
          s.eventCategory === 'REPLAY_ATTACK_ATTEMPT'),
    );

    // Pattern 6: Model configuration tampering -> unsafe agent execution
    tryBuildPairOrTriple(
      'PATTERN_06_MODEL_CONFIG_TAMPERING_TO_UNSAFE_EXECUTION',
      (s) =>
        s.sourceModule === 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM' &&
        (s.tags.includes('model_integrity') ||
          s.eventCategory.includes('CONFIGURATION_TAMPERED') ||
          s.eventCategory.includes('MODEL_')),
      (s) =>
        s.sourceModule === 'STAGE_7B_TOOL_GATEWAY' ||
        s.sourceModule === 'STAGE_7A_AI_SECURITY' ||
        s.sourceModule === 'DELEGATE_ZERO',
    );

    // Pattern 7: Plugin permission escalation -> unauthorized external data transfer
    tryBuildPairOrTriple(
      'PATTERN_07_PLUGIN_ESCALATION_TO_EXTERNAL_TRANSFER',
      (s) =>
        s.sourceModule === 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM' &&
        (s.tags.includes('plugin_security') ||
          s.tags.includes('plugin_permission_escalation') ||
          s.eventCategory.includes('PLUGIN')),
      (s) =>
        (s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' ||
          s.sourceModule === 'DATASHADOW') &&
        (s.tags.includes('external_api_request') ||
          s.tags.includes('external_transfer') ||
          s.tags.includes('secure_ingest') ||
          s.eventCategory.includes('EXTERNAL') ||
          s.eventCategory.includes('EXPORT')),
    );

    // Pattern 8: Memory poisoning -> cross-agent workflow contamination
    tryBuildPairOrTriple(
      'PATTERN_08_MEMORY_POISONING_TO_CROSS_AGENT_CONTAMINATION',
      (s) =>
        s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' &&
        (s.tags.includes('memory_poisoning') ||
          s.tags.includes('memory_tampering') ||
          s.eventCategory.includes('MEMORY_POISONING')),
      (s) =>
        (s.sourceModule === 'STAGE_7D_MEMORY_RAG_DLP' &&
          s.tags.includes('stage7d_memory_access')) ||
        s.sourceModule === 'STAGE_7C_AGENT_TRUST',
    );

    // Pattern 9: Decoy resource access -> repeated suspicious credential usage
    tryBuildPairOrTriple(
      'PATTERN_09_DECOY_ACCESS_TO_SUSPICIOUS_CREDENTIAL_USAGE',
      (s) =>
        (s.sourceModule === 'PHANTOMNET' || s.sourceModule === 'DELEGATE_ZERO') &&
        (s.tags.includes('decoy_access') ||
          s.eventCategory === 'DECOY_RESOURCE_ACCESS' ||
          Boolean(s.targetResource && s.targetResource.includes('DECOY'))),
      (s) =>
        (s.sourceModule === 'DELEGATE_ZERO' || s.sourceModule === 'PHANTOMNET') &&
        (s.policyDecision === 'DENY' ||
          s.eventCategory === 'REVOKED_CREDENTIAL_USE' ||
          s.eventCategory === 'REPEATED_UNAUTHORIZED_ACCESS'),
    );

    // Pattern 10: Multi-agent coordinated attack across multiple resources
    const multiAgentCandidates = candidateSignals.filter(
      (s) => s.agentId && s.targetResource && s.severity !== 'LOW',
    );
    for (let i = 0; i < multiAgentCandidates.length; i++) {
      for (let j = i + 1; j < multiAgentCandidates.length; j++) {
        const a = multiAgentCandidates[i];
        const b = multiAgentCandidates[j];
        if (!a.agentId || !b.agentId || a.agentId === b.agentId) continue;
        const link = this.findCausalLink(a, b, store);
        if (link) {
          registerChain('PATTERN_10_MULTI_AGENT_COORDINATED_ATTACK', [a, b], [link]);
        }
      }
    }

    // Pattern 11: Repeated authentication failures -> eventual suspicious action
    tryBuildPairOrTriple(
      'PATTERN_11_REPEATED_AUTH_FAILURES_TO_SUSPICIOUS_ACTION',
      (s) =>
        (s.sourceModule === 'DELEGATE_ZERO' || s.sourceModule === 'PHANTOMNET') &&
        (s.eventCategory === 'AGENT_AUTHENTICATION_OR_IMPERSONATION_FAILURE' ||
          s.eventCategory === 'REPEATED_AUTH_FAILURE' ||
          s.eventCategory === 'REVOKED_CREDENTIAL_USE'),
      (s) =>
        s.severity === 'HIGH' ||
        s.severity === 'CRITICAL' ||
        s.policyDecision === 'DENY' ||
        s.policyDecision === 'BLOCK',
    );

    // Pattern 12: Signed message tampering -> delegation violation
    tryBuildPairOrTriple(
      'PATTERN_12_SIGNED_MESSAGE_TAMPERING_TO_DELEGATION_VIOLATION',
      (s) =>
        s.sourceModule === 'STAGE_7C_AGENT_TRUST' &&
        (s.tags.includes('signed_message_tampering') ||
          s.tags.includes('impersonation_or_invalid_sig')),
      (s) =>
        (s.sourceModule === 'STAGE_7C_AGENT_TRUST' || s.sourceModule === 'DELEGATE_ZERO') &&
        (s.tags.includes('delegation_violation') ||
          s.tags.includes('confused_deputy') ||
          s.eventCategory.includes('DELEGATION')),
    );

    const correlatedEventIds = new Set<string>();
    for (const c of chains) {
      for (const ev of c.orderedEvents) {
        correlatedEventIds.add(ev.eventId);
      }
    }

    const overallStatus: CorrelationStatus =
      chains.length === 0
        ? 'INSUFFICIENT_CORRELATION_EVIDENCE'
        : chains.every((c) => c.correlationStatus === 'CORRELATED_CHAIN_VERIFIED')
        ? 'CORRELATED_CHAIN_VERIFIED'
        : 'CORRELATED_PARTIAL_EVIDENCE';

    return {
      evaluatedAt,
      totalSignalsInspected: signals.length,
      status: overallStatus,
      chains,
      uncorrelatedSignalsCount: Math.max(
        0,
        candidateSignals.length - correlatedEventIds.size,
      ),
      insufficientEvidenceReason:
        chains.length === 0
          ? 'No multi-event sequence satisfied deterministic causal link requirements (shared transaction/correlation ID, delegation lineage, A2A handoff, or same-agent resource progression).'
          : null,
    };
  }
}
