import type { TrustFabricStore } from '../../store.ts';
import type {
  ModuleHealthEntry,
  PostureDomainStatus,
  SecurityPostureDomainAssessment,
  UnifiedPlatformSecurityPosture,
  UnifiedRiskClassification,
} from '../../types.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { UnifiedAgentRiskEngine } from './unifiedAgentRiskEngine.ts';
import {
  UnifiedSecuritySignalCollector,
  type SignalCollectionOptions,
} from './unifiedSecuritySignalCollector.ts';
import { UnifiedThreatCampaignEngine } from './unifiedThreatCampaignEngine.ts';

export class UnifiedSecurityPostureEngine {
  /**
   * Computes the platform-wide security posture across all 10 security domains and 13 modules.
   * Marks domains or modules without evidence or with disabled verification as UNKNOWN or UNAVAILABLE
   * (never green/HEALTHY by default).
   */
  static computePosture(
    store: TrustFabricStore,
    options: SignalCollectionOptions = {},
  ): UnifiedPlatformSecurityPosture {
    const includeSynthetic = options.includeSynthetic ?? true;
    const allSignals = UnifiedSecuritySignalCollector.collectSignals(store, {
      includeSynthetic: true,
      windowMinutes: options.windowMinutes,
    });
    const scopedSignals = includeSynthetic
      ? allSignals
      : allSignals.filter((s) => !s.synthetic);

    const assessments = UnifiedAgentRiskEngine.assessAllAgents(store, {
      includeSynthetic,
      windowMinutes: options.windowMinutes,
      persist: false,
    });
    const campaigns = UnifiedThreatCampaignEngine.buildCampaigns(store, {
      includeSynthetic,
      windowMinutes: options.windowMinutes,
    });
    const crossIntegrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);

    const riskDistribution: Record<UnifiedRiskClassification, number> = {
      LOW: 0,
      GUARDED: 0,
      ELEVATED: 0,
      HIGH: 0,
      CRITICAL: 0,
    };
    for (const a of assessments) {
      riskDistribution[a.riskClassification]++;
    }

    const highRiskAgents = assessments
      .filter((a) => a.riskClassification === 'HIGH' || a.riskClassification === 'CRITICAL')
      .map((a) => ({
        agentId: a.agentId,
        agentName: a.agentName,
        riskScore: a.riskScore,
        riskClassification: a.riskClassification,
        topFactor: a.topContributingFactor,
        authoritativeStatus: a.authoritativeStatus,
      }));

    const buildDomain = (params: {
      domainId: string;
      domainName: string;
      available: boolean;
      evidenceRecordsCount: number;
      liveEventCount: number;
      syntheticEventCount: number;
      verifiedCount: number;
      violationCount: number;
      criticalViolationCount: number;
      findings: string[];
      limitations: string[];
    }): SecurityPostureDomainAssessment => {
      if (!params.available) {
        return {
          domainId: params.domainId,
          domainName: params.domainName,
          status: 'UNAVAILABLE',
          score: null,
          evidenceAvailable: false,
          liveEventCount: params.liveEventCount,
          syntheticEventCount: params.syntheticEventCount,
          verifiedCount: params.verifiedCount,
          findings: params.findings,
          limitations: [
            ...params.limitations,
            'Subsystem is currently unavailable or disabled; cannot assert secure status.',
          ],
        };
      }
      if (params.evidenceRecordsCount === 0) {
        return {
          domainId: params.domainId,
          domainName: params.domainName,
          status: 'UNKNOWN',
          score: null,
          evidenceAvailable: false,
          liveEventCount: 0,
          syntheticEventCount: 0,
          verifiedCount: 0,
          findings: ['No authoritative telemetry or evidence records observed for this domain yet.'],
          limitations: [
            ...params.limitations,
            'Domain has zero observed evidence records; marked UNKNOWN rather than healthy by default.',
          ],
        };
      }

      const penalty =
        params.criticalViolationCount * 22 + params.violationCount * 8;
      const score = Math.max(0, Math.min(100, 100 - penalty));
      const status: PostureDomainStatus =
        params.criticalViolationCount > 0 && score < 50
          ? 'CRITICAL'
          : score < 65
          ? 'DEGRADED'
          : score < 85
          ? 'GUARDED'
          : 'HEALTHY';

      return {
        domainId: params.domainId,
        domainName: params.domainName,
        status,
        score,
        evidenceAvailable: true,
        liveEventCount: params.liveEventCount,
        syntheticEventCount: params.syntheticEventCount,
        verifiedCount: params.verifiedCount,
        findings:
          params.findings.length > 0
            ? params.findings
            : [`Observed ${params.evidenceRecordsCount} record(s) with ${params.verifiedCount} verified.`],
        limitations: params.limitations,
      };
    };

    const filterModuleSignals = (mod: string) =>
      allSignals.filter((s) => s.sourceModule === mod);

    const dzSignals = filterModuleSignals('DELEGATE_ZERO');
    const dsSignals = filterModuleSignals('DATASHADOW');
    const s7aSignals = filterModuleSignals('STAGE_7A_AI_SECURITY');
    const s7bSignals = filterModuleSignals('STAGE_7B_TOOL_GATEWAY');
    const s7cSignals = filterModuleSignals('STAGE_7C_AGENT_TRUST');
    const s7dSignals = filterModuleSignals('STAGE_7D_MEMORY_RAG_DLP');
    const s7eSignals = filterModuleSignals('STAGE_7E_SUPPLY_CHAIN_RED_TEAM');
    const pnSignals = filterModuleSignals('PHANTOMNET');

    const domains: SecurityPostureDomainAssessment[] = [
      // 1. Identity and delegation security
      buildDomain({
        domainId: 'DOMAIN_01_IDENTITY_AND_DELEGATION',
        domainName: 'Identity & Delegation Security (DELEGATE ZERO)',
        available: store.agents.length > 0,
        evidenceRecordsCount:
          store.accessRequests.length + store.credentials.length + store.delegations.length,
        liveEventCount: dzSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: dzSignals.filter((s) => s.synthetic).length,
        verifiedCount: dzSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount: dzSignals.filter((s) => s.policyDecision === 'DENY').length,
        criticalViolationCount: dzSignals.filter((s) => s.severity === 'CRITICAL').length,
        findings: [
          `${store.agents.length} registered agent(s), ${store.credentials.filter((c) => c.is_active).length} active credential(s), ${store.delegations.filter((d) => d.is_active).length} active delegation(s).`,
        ],
        limitations: ['Credentials and delegations are stored in process-local RAM unless snapshotted.'],
      }),

      // 2. Data protection and exfiltration prevention
      buildDomain({
        domainId: 'DOMAIN_02_DATA_PROTECTION_AND_EXFILTRATION',
        domainName: 'Data Protection & Exfiltration Prevention (DATASHADOW + DLP)',
        available: store.dlpCheckAvailable,
        evidenceRecordsCount:
          store.dataEvents.length + store.ingestExports.length + store.dlpEvents.length,
        liveEventCount:
          dsSignals.filter((s) => !s.synthetic).length +
          store.dlpEvents.filter((d) => !d.is_synthetic_demo).length,
        syntheticEventCount:
          dsSignals.filter((s) => s.synthetic).length +
          store.dlpEvents.filter((d) => d.is_synthetic_demo).length,
        verifiedCount: dsSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount:
          dsSignals.filter((s) => s.policyDecision === 'DENY').length +
          store.dlpEvents.filter((d) => !d.allowed).length,
        criticalViolationCount:
          dsSignals.filter((s) => s.severity === 'CRITICAL').length +
          store.dlpEvents.filter((d) => d.risk_level === 'CRITICAL' && !d.allowed).length,
        findings: [
          `${store.dataEvents.length} DATASHADOW event(s), ${store.dlpEvents.length} Stage 7D DLP inspection(s).`,
        ],
        limitations: ['DLP pattern detection uses deterministic regex/heuristic rules.'],
      }),

      // 3. Prompt injection and instruction trust boundaries
      buildDomain({
        domainId: 'DOMAIN_03_PROMPT_INJECTION_AND_INSTRUCTION_BOUNDARIES',
        domainName: 'Prompt Injection & Instruction Trust Boundaries (Stage 7A)',
        available: true,
        evidenceRecordsCount: store.aiSecurityEvents.length,
        liveEventCount: s7aSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: s7aSignals.filter((s) => s.synthetic).length,
        verifiedCount: s7aSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount: store.aiSecurityEvents.filter((e) => e.blocked).length,
        criticalViolationCount: store.aiSecurityEvents.filter(
          (e) => e.risk_level === 'CRITICAL' && !e.blocked,
        ).length,
        findings: [
          `${store.aiSecurityEvents.length} prompt security inspection(s); ${store.aiSecurityEvents.filter((e) => e.blocked).length} blocked/quarantined.`,
        ],
        limitations: ['Rule-based prompt injection detection is non-exhaustive against novel semantic paraphrases.'],
      }),

      // 4. Tool execution security
      buildDomain({
        domainId: 'DOMAIN_04_TOOL_EXECUTION_SECURITY',
        domainName: 'Tool Execution Security Gateway (Stage 7B)',
        available: true,
        evidenceRecordsCount: store.toolGatewayExecutions.length,
        liveEventCount: s7bSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: s7bSignals.filter((s) => s.synthetic).length,
        verifiedCount: s7bSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount: store.toolGatewayExecutions.filter(
          (t) => t.status === 'DENIED' || t.status === 'BLOCKED',
        ).length,
        criticalViolationCount: store.toolGatewayExecutions.filter(
          (t) => t.status === 'OUTPUT_BLOCKED',
        ).length,
        findings: [
          `${store.toolGatewayExecutions.length} tool execution(s) processed through 15-stage gateway.`,
        ],
        limitations: ['Tool execution runs in a controlled backend synthetic sandbox, not OS container isolation.'],
      }),

      // 5. Agent-to-agent communication security
      buildDomain({
        domainId: 'DOMAIN_05_AGENT_TO_AGENT_COMMUNICATION_SECURITY',
        domainName: 'Agent-to-Agent Communication & Cryptographic Trust (Stage 7C)',
        available: store.agentReplayCheckAvailable,
        evidenceRecordsCount:
          store.agentCryptoKeys.length + store.agentMessageLog.length,
        liveEventCount: s7cSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: s7cSignals.filter((s) => s.synthetic).length,
        verifiedCount: s7cSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount: store.agentMessageLog.filter(
          (m) => m.status !== 'DELIVERED' && m.status !== 'DELIVERED_WITH_RESTRICTIONS',
        ).length,
        criticalViolationCount: store.agentMessageLog.filter(
          (m) => !m.signature_valid || !m.digest_valid,
        ).length,
        findings: [
          `${store.agentCryptoKeys.filter((k) => k.status === 'ACTIVE').length} active Ed25519 agent key(s), ${store.agentMessageLog.length} signed message(s) inspected.`,
        ],
        limitations: ['Ed25519 keys and replay nonce caches reside in process-local RAM (not hardware HSM).'],
      }),

      // 6. Memory and RAG integrity
      buildDomain({
        domainId: 'DOMAIN_06_MEMORY_AND_RAG_INTEGRITY',
        domainName: 'AI Memory & RAG Integrity Protection (Stage 7D)',
        available: store.memoryCheckAvailable && store.ragCheckAvailable,
        evidenceRecordsCount:
          store.aiMemoryRecords.length +
          store.ragDocuments.length +
          store.ragRetrievalLogs.length,
        liveEventCount: s7dSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: s7dSignals.filter((s) => s.synthetic).length,
        verifiedCount: s7dSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount:
          store.aiMemoryRecords.filter((m) => m.poisoning_detected || m.tamper_detected)
            .length +
          store.ragRetrievalLogs.filter((r) => !r.allowed || r.blocked_items.length > 0)
            .length,
        criticalViolationCount: store.aiMemoryRecords.filter(
          (m) => (m.poisoning_detected || m.tamper_detected) && m.status === 'ACTIVE',
        ).length,
        findings: [
          `${store.aiMemoryRecords.length} memory record(s), ${store.ragDocuments.length} RAG document(s), ${store.ragEmbeddings.length} embedding(s).`,
        ],
        limitations: ['Vector store operates as an in-memory SHA-256 bound embedding abstraction.'],
      }),

      // 7. Model and plugin supply chain integrity
      buildDomain({
        domainId: 'DOMAIN_07_MODEL_AND_PLUGIN_SUPPLY_CHAIN',
        domainName: 'AI Model & Plugin Supply Chain Integrity (Stage 7E)',
        available: true,
        evidenceRecordsCount:
          store.aiModelRegistry.length +
          store.aiPlugins.length +
          store.modelVerificationLogs.length +
          store.pluginReviewLogs.length,
        liveEventCount: s7eSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: s7eSignals.filter((s) => s.synthetic).length,
        verifiedCount: s7eSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount:
          store.aiModelRegistry.filter((m) => m.config_violations.length > 0).length +
          store.aiPlugins.filter((p) => p.violations.length > 0 || p.status !== 'APPROVED')
            .length,
        criticalViolationCount: store.aiModelRegistry.filter(
          (m) =>
            m.integrity_status === 'CONFIGURATION_TAMPERED' ||
            m.integrity_status === 'ARTIFACT_DIGEST_MISMATCH',
        ).length,
        findings: [
          `${store.aiModelRegistry.length} registered model(s), ${store.aiPlugins.length} plugin(s), ${store.supplyChainAlerts.length} supply chain alert(s).`,
        ],
        limitations: [
          'Hosted API model weights cannot be binary-hashed locally; configuration digests and metadata are verified.',
        ],
      }),

      // 8. Threat detection and deception defense
      buildDomain({
        domainId: 'DOMAIN_08_THREAT_DETECTION_AND_DECEPTION',
        domainName: 'Threat Detection & Deception Defense (PHANTOMNET)',
        available: store.decoys.length > 0,
        evidenceRecordsCount:
          store.phantomThreatEvents.length + store.phantomIncidents.length,
        liveEventCount: pnSignals.filter((s) => !s.synthetic).length,
        syntheticEventCount: pnSignals.filter((s) => s.synthetic).length,
        verifiedCount: pnSignals.filter((s) => s.verificationStatus === 'VERIFIED').length,
        violationCount: store.phantomIncidents.filter((i) => i.status === 'NEW' || i.status === 'INVESTIGATING').length,
        criticalViolationCount: store.phantomIncidents.filter(
          (i) => (i.status === 'NEW' || i.status === 'INVESTIGATING') && i.severity === 'CRITICAL',
        ).length,
        findings: [
          `${store.decoys.filter((d) => d.status === 'ACTIVE').length} active decoy(s), ${store.phantomThreatEvents.length} threat event(s), ${store.phantomIncidents.filter((i) => i.status === 'NEW' || i.status === 'INVESTIGATING').length} open incident(s).`,
        ],
        limitations: [],
      }),

      // 9. Enforcement verification integrity
      buildDomain({
        domainId: 'DOMAIN_09_ENFORCEMENT_VERIFICATION_INTEGRITY',
        domainName: 'Closed-Loop Enforcement Verification Integrity (Stage 7F)',
        available: store.proofLoopVerificationAvailable,
        evidenceRecordsCount:
          store.aiRiskEnforcementDecisions.length + store.responseExecutions.length,
        liveEventCount: store.aiRiskEnforcementDecisions.filter(
          (d) => !d.isSyntheticTarget,
        ).length,
        syntheticEventCount: store.aiRiskEnforcementDecisions.filter(
          (d) => d.isSyntheticTarget,
        ).length,
        verifiedCount: store.aiRiskEnforcementDecisions.filter(
          (d) => d.verificationResult?.status === 'ENFORCEMENT_VERIFIED',
        ).length,
        violationCount: store.aiRiskEnforcementDecisions.filter(
          (d) =>
            d.verificationResult &&
            d.verificationResult.status !== 'ENFORCEMENT_VERIFIED' &&
            d.verificationResult.status !== 'ENFORCEMENT_PENDING',
        ).length,
        criticalViolationCount: store.aiRiskEnforcementDecisions.filter(
          (d) => d.verificationResult?.status === 'ENFORCEMENT_FAILED',
        ).length,
        findings: [
          `${store.aiRiskEnforcementDecisions.length} Stage 7F enforcement decision(s) recorded.`,
        ],
        limitations: [],
      }),

      // 10. Evidence and audit chain integrity
      buildDomain({
        domainId: 'DOMAIN_10_EVIDENCE_AND_AUDIT_CHAIN_INTEGRITY',
        domainName: 'Evidence & Audit Chain Integrity (PROOFLOOP + ORACLE ZERO)',
        available:
          store.auditRecordingAvailable &&
          store.proofLoopVerificationAvailable &&
          store.oracleZeroRecordingAvailable,
        evidenceRecordsCount:
          store.auditRecords.length +
          store.proofLoopRecords.length +
          store.oracleEvidence.length,
        liveEventCount: store.oracleEvidence.filter((o) => !o.is_synthetic_demo).length,
        syntheticEventCount: store.oracleEvidence.filter((o) => o.is_synthetic_demo).length,
        verifiedCount: store.proofLoopRecords.filter(
          (p) => p.verification_status === 'VERIFIED',
        ).length,
        violationCount: crossIntegrity.total_issues,
        criticalViolationCount: crossIntegrity.valid ? 0 : Math.max(1, crossIntegrity.total_issues),
        findings: [
          `Cross-module integrity status: ${crossIntegrity.overall_status} (${store.auditRecords.length} audit records, ${store.proofLoopRecords.length} PROOFLOOP records, ${store.oracleEvidence.length} ORACLE ZERO evidence records).`,
        ],
        limitations: [
          'In-memory SHA-256 hash chains provide process-local tamper detection unless committed to external immutable storage.',
        ],
      }),
    ];

    const availableScores = domains
      .map((d) => d.score)
      .filter((s): s is number => s !== null);
    const hasUnavailableDomain = domains.some((d) => d.status === 'UNAVAILABLE');
    const overallPostureScore =
      availableScores.length > 0
        ? Math.round(
            availableScores.reduce((acc, s) => acc + s, 0) / availableScores.length,
          )
        : null;

    const overallPostureClassification: UnifiedPlatformSecurityPosture['overallPostureClassification'] =
      hasUnavailableDomain || !crossIntegrity.valid || overallPostureScore === null
        ? 'DEGRADED_OR_INCOMPLETE'
        : riskDistribution.CRITICAL > 0 || overallPostureScore < 50
        ? 'CRITICAL_RISK'
        : riskDistribution.HIGH > 0 || overallPostureScore < 65
        ? 'HIGH_RISK'
        : riskDistribution.ELEVATED > 0 || overallPostureScore < 80
        ? 'ELEVATED_RISK'
        : riskDistribution.GUARDED > 0 || overallPostureScore < 92
        ? 'GUARDED'
        : 'SECURE_OBSERVED';

    const executedDecisions = store.aiRiskEnforcementDecisions.filter(
      (d) => d.executionResult.executed,
    );
    const verifiedDecisions = executedDecisions.filter(
      (d) => d.verificationResult?.status === 'ENFORCEMENT_VERIFIED',
    );
    const failedDecisions = store.aiRiskEnforcementDecisions.filter(
      (d) =>
        d.executionResult.status === 'FAILED' ||
        d.verificationResult?.status === 'ENFORCEMENT_FAILED' ||
        d.verificationResult?.status === 'EVIDENCE_INCOMPLETE' ||
        d.verificationResult?.status === 'VERIFICATION_UNAVAILABLE',
    );
    const pendingDecisions = store.aiRiskEnforcementDecisions.filter(
      (d) =>
        d.executionResult.status === 'AWAITING_APPROVAL' ||
        d.executionResult.status === 'NOT_EXECUTED',
    );

    const verifiedSignals = scopedSignals.filter(
      (s) => s.verificationStatus === 'VERIFIED',
    ).length;
    const partiallyVerifiedSignals = scopedSignals.filter(
      (s) => s.verificationStatus === 'PARTIALLY_VERIFIED',
    ).length;
    const unverifiedOrMissingSignals =
      scopedSignals.length - verifiedSignals - partiallyVerifiedSignals;

    const moduleHealth: ModuleHealthEntry[] = [
      {
        moduleId: 'DELEGATE_ZERO',
        moduleName: 'DELEGATE ZERO Identity & Delegation',
        stage: 'Stage 1',
        status: store.agents.length > 0 ? 'OPERATIONAL' : 'UNKNOWN',
        evidenceAvailable: store.accessRequests.length + store.agents.length > 0,
        liveRecordCount: dzSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: dzSignals.filter((s) => s.synthetic).length,
        detail: `${store.agents.length} agents, ${store.credentials.length} credentials, ${store.delegations.length} delegations.`,
      },
      {
        moduleId: 'DATASHADOW',
        moduleName: 'DATASHADOW Data Classification & Ingest',
        stage: 'Stage 1',
        status:
          store.dataEvents.length + store.ingestExports.length > 0
            ? 'OPERATIONAL'
            : 'UNKNOWN',
        evidenceAvailable: store.dataEvents.length + store.ingestExports.length > 0,
        liveRecordCount: dsSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: dsSignals.filter((s) => s.synthetic).length,
        detail: `${store.dataEvents.length} data events, ${store.ingestExports.length} secure ingest exports.`,
      },
      {
        moduleId: 'PHANTOMNET',
        moduleName: 'PHANTOMNET Threat Detection & Deception',
        stage: 'Stage 2',
        status: store.decoys.length > 0 ? 'OPERATIONAL' : 'UNKNOWN',
        evidenceAvailable: store.phantomThreatEvents.length + store.decoys.length > 0,
        liveRecordCount: pnSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: pnSignals.filter((s) => s.synthetic).length,
        detail: `${store.decoys.length} decoys, ${store.phantomThreatEvents.length} threat events, ${store.phantomIncidents.length} incidents.`,
      },
      {
        moduleId: 'PROOFLOOP',
        moduleName: 'PROOFLOOP Cryptographic Verification',
        stage: 'Stage 2',
        status: !store.proofLoopVerificationAvailable
          ? 'UNAVAILABLE'
          : !crossIntegrity.valid
          ? 'INTEGRITY_ALERT'
          : store.proofLoopRecords.length > 0
          ? 'OPERATIONAL'
          : 'UNKNOWN',
        evidenceAvailable: store.proofLoopRecords.length > 0,
        liveRecordCount: store.proofLoopRecords.length,
        syntheticRecordCount: 0,
        detail: `${store.proofLoopRecords.length} verification records.`,
      },
      {
        moduleId: 'ORACLE_ZERO',
        moduleName: 'ORACLE ZERO Immutable Evidence Ledger',
        stage: 'Stage 3',
        status: !store.oracleZeroRecordingAvailable
          ? 'UNAVAILABLE'
          : !crossIntegrity.valid
          ? 'INTEGRITY_ALERT'
          : store.oracleEvidence.length > 0
          ? 'OPERATIONAL'
          : 'UNKNOWN',
        evidenceAvailable: store.oracleEvidence.length > 0,
        liveRecordCount: store.oracleEvidence.filter((o) => !o.is_synthetic_demo).length,
        syntheticRecordCount: store.oracleEvidence.filter((o) => o.is_synthetic_demo)
          .length,
        detail: `${store.oracleEvidence.length} evidence records, ${store.oracleLedger.length} ledger entries.`,
      },
      {
        moduleId: 'STAGE_7A_AI_SECURITY',
        moduleName: 'Stage 7A Prompt Injection & Trust-Boundary Engine',
        stage: 'Stage 7A',
        status: store.aiSecurityEvents.length > 0 ? 'OPERATIONAL' : 'UNKNOWN',
        evidenceAvailable: store.aiSecurityEvents.length > 0,
        liveRecordCount: s7aSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: s7aSignals.filter((s) => s.synthetic).length,
        detail: `${store.aiSecurityEvents.length} prompt security inspections.`,
      },
      {
        moduleId: 'STAGE_7B_TOOL_GATEWAY',
        moduleName: 'Stage 7B Secure AI Tool Execution Gateway',
        stage: 'Stage 7B',
        status: store.toolGatewayExecutions.length > 0 ? 'OPERATIONAL' : 'UNKNOWN',
        evidenceAvailable: store.toolGatewayExecutions.length > 0,
        liveRecordCount: s7bSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: s7bSignals.filter((s) => s.synthetic).length,
        detail: `${store.toolGatewayExecutions.length} tool executions inspected.`,
      },
      {
        moduleId: 'STAGE_7C_AGENT_TRUST',
        moduleName: 'Stage 7C Agent-to-Agent Cryptographic Trust',
        stage: 'Stage 7C',
        status: !store.agentReplayCheckAvailable
          ? 'UNAVAILABLE'
          : store.agentCryptoKeys.length > 0
          ? 'OPERATIONAL'
          : 'UNKNOWN',
        evidenceAvailable:
          store.agentCryptoKeys.length + store.agentMessageLog.length > 0,
        liveRecordCount: s7cSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: s7cSignals.filter((s) => s.synthetic).length,
        detail: `${store.agentCryptoKeys.length} keys, ${store.agentMessageLog.length} A2A messages.`,
      },
      {
        moduleId: 'STAGE_7D_MEMORY_RAG_DLP',
        moduleName: 'Stage 7D AI Memory, RAG & DLP Engine',
        stage: 'Stage 7D',
        status:
          !store.memoryCheckAvailable || !store.ragCheckAvailable || !store.dlpCheckAvailable
            ? 'UNAVAILABLE'
            : store.aiMemoryRecords.length + store.ragDocuments.length > 0
            ? 'OPERATIONAL'
            : 'UNKNOWN',
        evidenceAvailable:
          store.aiMemoryRecords.length +
            store.ragDocuments.length +
            store.dlpEvents.length >
          0,
        liveRecordCount: s7dSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: s7dSignals.filter((s) => s.synthetic).length,
        detail: `${store.aiMemoryRecords.length} memories, ${store.ragDocuments.length} RAG docs, ${store.dlpEvents.length} DLP events.`,
      },
      {
        moduleId: 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM',
        moduleName: 'Stage 7E Model Supply Chain, Plugins & Red-Team',
        stage: 'Stage 7E',
        status:
          store.aiModelRegistry.length + store.aiPlugins.length > 0
            ? 'OPERATIONAL'
            : 'UNKNOWN',
        evidenceAvailable:
          store.aiModelRegistry.length +
            store.aiPlugins.length +
            store.redTeamRuns.length >
          0,
        liveRecordCount: s7eSignals.filter((s) => !s.synthetic).length,
        syntheticRecordCount: s7eSignals.filter((s) => s.synthetic).length,
        detail: `${store.aiModelRegistry.length} models, ${store.aiPlugins.length} plugins, ${store.redTeamRuns.length} red-team runs.`,
      },
      {
        moduleId: 'STAGE_7F_UNIFIED_AI_RISK',
        moduleName: 'Stage 7F Unified AI Risk & Deterministic Enforcement',
        stage: 'Stage 7F',
        status:
          !store.auditRecordingAvailable ||
          !store.proofLoopVerificationAvailable ||
          !store.oracleZeroRecordingAvailable
            ? 'DEGRADED'
            : 'OPERATIONAL',
        evidenceAvailable: true,
        liveRecordCount: assessments.filter((a) => !a.syntheticIncluded).length,
        syntheticRecordCount: assessments.filter((a) => a.syntheticIncluded).length,
        detail: `${assessments.length} agent assessments, ${campaigns.length} correlated campaigns, ${store.aiRiskEnforcementDecisions.length} enforcement decisions.`,
      },
    ];

    return {
      generatedAt: new Date().toISOString(),
      overallPostureScore,
      overallPostureClassification,
      domains,
      riskDistribution,
      highRiskAgents,
      activeThreatCampaignsCount: campaigns.filter(
        (c) => c.status === 'ACTIVE' || c.status === 'INVESTIGATING',
      ).length,
      unresolvedIncidentsCount: store.phantomIncidents.filter(
        (i) => i.status === 'NEW' || i.status === 'INVESTIGATING' || i.status === 'CONTAINED',
      ).length,
      failedEnforcementActionsCount: failedDecisions.length,
      pendingDecisionsCount: pendingDecisions.length,
      verifiedEnforcementActionsCount: verifiedDecisions.length,
      evidenceCompleteness: {
        totalSignals: scopedSignals.length,
        verifiedSignals,
        partiallyVerifiedSignals,
        unverifiedOrMissingSignals,
        completenessRatePct:
          scopedSignals.length > 0
            ? Math.round(
                ((verifiedSignals + partiallyVerifiedSignals) / scopedSignals.length) *
                  100,
              )
            : null,
        crossModuleIntegrityStatus: crossIntegrity.overall_status,
      },
      verificationCoverage: {
        totalEnforcementExecutions: executedDecisions.length,
        verifiedExecutions: verifiedDecisions.length,
        failedOrIncompleteVerifications:
          executedDecisions.length - verifiedDecisions.length,
        coverageRatePct:
          executedDecisions.length > 0
            ? Math.round((verifiedDecisions.length / executedDecisions.length) * 100)
            : null,
      },
      evidenceSeparation: {
        liveBackendSignals: allSignals.filter(
          (s) => s.provenance === 'LIVE_BACKEND_EVIDENCE',
        ).length,
        syntheticDemoSignals: allSignals.filter(
          (s) => s.provenance === 'SYNTHETIC_DEMO_EVIDENCE',
        ).length,
        derivedSignals: allSignals.filter((s) => s.provenance === 'DERIVED_EVIDENCE')
          .length,
        correlatedSignals: allSignals.filter(
          (s) => s.provenance === 'CORRELATED_EVIDENCE',
        ).length,
        operatorImportedSignals: allSignals.filter(
          (s) => s.provenance === 'OPERATOR_IMPORTED_EVIDENCE',
        ).length,
        unverifiedSignals: allSignals.filter(
          (s) => s.provenance === 'UNVERIFIED_EVIDENCE',
        ).length,
      },
      moduleHealth,
      knownPlatformLimitations: [
        'Runtime security state, evidence ledgers, rate limiting, replay caches, and dual-approval state are held in process-local RAM (PROCESS_LOCAL_RAM / PROCESS_LOCAL_APPROVAL_STATE) unless committed via operator-authenticated Firestore REST snapshots.',
        'MFA enforcement is NOT_CONFIGURED in this deployment; Firebase Custom Claims provisioning is BLOCKED_BY_PLATFORM_LIMITATION (no Admin SDK service account credentials); Firebase App Check is NOT_CONFIGURED.',
        'Firestore security rules are statically verified with @firebase/eslint-plugin-security-rules and structural tests, not runtime-verified against a local Firebase Emulator in this environment.',
        'Hosted LLM binary weights are not accessible for local SHA-256 hashing; configuration digests and metadata are verified. External vulnerability feeds are VULNERABILITY_INTELLIGENCE_UNAVAILABLE at runtime.',
        'Tool execution sandbox and vector store operate as controlled in-process backend abstractions; legacy Python /backend directory is isolated and never mounted by the authoritative Node.js/Express server.',
        'AI advisory explanations are strictly non-binding and cannot authorize or override deterministic enforcement.',
      ],
      persistenceStatus: store.runtimePersistenceStatus,
    };
  }
}
