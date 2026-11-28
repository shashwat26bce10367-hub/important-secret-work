import crypto from 'node:crypto';
import { seedDemoData } from '../../seed.ts';
import { TrustFabricStore } from '../../store.ts';
import type {
  CorrelationQualityEvaluation,
  CorrelationScenarioResult,
  CorrelationScenarioTraceEvent,
  UnusualPatternType,
} from '../../types.ts';
import { SecurityGatewayEngine } from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { IntelligenceCorrelationEngine } from '../intelligence/intelligenceCorrelationEngine.ts';
import { UnifiedEventCollector } from '../intelligence/unifiedEventCollector.ts';
import { AttackSimulationEngine } from '../simulation/attackSimulationEngine.ts';
import {
  CORRELATION_SCENARIO_SPECS,
  VALIDATION_DATASET_VERSION,
} from './validationDatasetRegistry.ts';

function reqId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function computeEvidenceLinkageCompleteness(
  events: ReturnType<typeof UnifiedEventCollector.collect>['events']
): number {
  const gatewayEvents = events.filter(
    (e) =>
      e.source_module === 'DELEGATE_ZERO' ||
      e.source_module === 'DATASHADOW' ||
      e.source_module === 'PHANTOMNET'
  );
  if (gatewayEvents.length === 0) return 0;
  let linked = 0;
  for (const ev of gatewayEvents) {
    const hasAudit = Boolean(ev.evidence_refs.audit_record_id);
    const hasProofOrOracle = Boolean(
      ev.evidence_refs.proofloop_verification_id ||
        ev.evidence_refs.oracle_evidence_id
    );
    if (hasAudit && hasProofOrOracle) {
      linked += 1;
    } else if (hasAudit || hasProofOrOracle) {
      linked += 0.5;
    }
  }
  return round4(linked / gatewayEvents.length);
}

export const CorrelationQualityEngine = {
  async evaluate(
    actor = 'stage5c-correlation-validator'
  ): Promise<CorrelationQualityEvaluation> {
    const scenarios: CorrelationScenarioResult[] = [];

    for (const spec of CORRELATION_SCENARIO_SPECS) {
      const evalStore = new TrustFabricStore();
      seedDemoData(evalStore);

      let expectedUnrelatedDistinctCheck = true;
      let dedupDuplicateDetected = false;

      switch (spec.scenario_id) {
        case 'COR-01-ID-COMPROMISE-TO-CONF': {
          // Stage 1: Bad credential presentation for AGT-RES-001
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'PUBLIC_REPORTS',
              action: 'read',
              purpose: 'Identity compromise probe (invalid token)',
              request_id: reqId('COR01A'),
              destination: null,
            },
            'tf_demo_invalid_compromised_secret'
          );
          // Stage 2: Valid cred of AGT-RES-001 probes CONFIDENTIAL FINANCIAL_DB
          const resSecret = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Follow-up unauthorized confidential probe',
              request_id: reqId('COR01B'),
              destination: null,
            },
            resSecret
          );
          break;
        }

        case 'COR-02-DELEGATION-TO-RESOURCE': {
          await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-08-SUSPICIOUS-DELEGATION',
            actor,
          });
          break;
        }

        case 'COR-03-DECOY-COORDINATED-AGENTS': {
          const s1 = evalStore.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
          const s2 = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-SUP-001',
              resource: 'FINANCE_DECOY_LEDGER',
              action: 'read',
              purpose: 'Coordinated decoy contact actor 1',
              request_id: reqId('COR03A'),
              destination: null,
            },
            s1
          );
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'FINANCE_DECOY_LEDGER',
              action: 'read',
              purpose: 'Coordinated decoy contact actor 2',
              request_id: reqId('COR03B'),
              destination: null,
            },
            s2
          );
          break;
        }

        case 'COR-04-EXPORT-PLUS-CREDENTIAL': {
          const finSecret = evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
          // Export anomaly
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'export',
              purpose: 'Blocked export anomaly',
              request_id: reqId('COR04A'),
              destination: 'sim-cor04-exfil.untrusted.invalid',
            },
            finSecret
          );
          // Credential anomaly on same actor
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Credential anomaly following export',
              request_id: reqId('COR04B'),
              destination: null,
            },
            'tf_demo_tampered_fin_token'
          );
          break;
        }

        case 'COR-05-COORDINATED-MULTI-AGENT': {
          await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
            actor,
          });
          break;
        }

        case 'COR-06-REPEATED-BURST-DEDUP': {
          const supSecret = evalStore.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
          for (let i = 0; i < 4; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-SUP-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Repeated burst probe #${i + 1}`,
                request_id: reqId(`COR06_${i}`),
                destination: null,
              },
              supSecret
            );
          }
          break;
        }

        case 'COR-07-UNRELATED-SEPARATION': {
          const finSecret = evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
          const hrSecret = evalStore.demoSandboxSecrets.get('AGT-HR-001') ?? null;
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Unrelated Finance transaction',
              request_id: reqId('COR07FIN'),
              destination: null,
            },
            finSecret
          );
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-HR-001',
              resource: 'EMPLOYEE_DB',
              action: 'read',
              purpose: 'Unrelated HR transaction',
              request_id: reqId('COR07HR'),
              destination: null,
            },
            hrSecret
          );
          break;
        }
      }

      const collected = UnifiedEventCollector.collect(evalStore, {
        include_synthetic: true,
        limit: 400,
      });
      const events = collected.events;
      const clusters = IntelligenceCorrelationEngine.correlateEvents(
        evalStore,
        events
      );
      const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(
        evalStore,
        events
      );

      const agentClusters = clusters.filter(
        (c) => c.correlation_type === 'AGENT_CAMPAIGN'
      );
      const requestClusters = clusters.filter(
        (c) => c.correlation_type === 'REQUEST_CHAIN'
      );

      // Check for duplicate CLU-AGT or CLU-REQ IDs
      const seenIds = new Set<string>();
      for (const clu of clusters) {
        if (seenIds.has(clu.cluster_id)) {
          dedupDuplicateDetected = true;
        }
        seenIds.add(clu.cluster_id);
      }

      if (spec.scenario_id === 'COR-06-REPEATED-BURST-DEDUP') {
        const supAgentClusters = agentClusters.filter(
          (c) => c.agent_id === 'AGT-SUP-001'
        );
        const activeIncidents = evalStore.phantomIncidents.filter(
          (i) => i.agent_id === 'AGT-SUP-001'
        );
        if (supAgentClusters.length !== 1 || activeIncidents.length > 1) {
          dedupDuplicateDetected = true;
        }
      }

      if (spec.scenario_id === 'COR-07-UNRELATED-SEPARATION') {
        // Verify REQUEST_CHAIN clusters never mix AGT-FIN-001 and AGT-HR-001
        const finClusters = requestClusters.filter(
          (c) => c.agent_id === 'AGT-FIN-001'
        );
        const hrClusters = requestClusters.filter(
          (c) => c.agent_id === 'AGT-HR-001'
        );
        const overlapReqIds = finClusters.some((fc) =>
          hrClusters.some((hc) => hc.cluster_id === fc.cluster_id)
        );
        const falsePatterns = patterns.filter(
          (p) =>
            p.pattern_type === 'MULTI_STAGE_CROSS_MODULE_CHAIN' ||
            p.pattern_type === 'DECEPTION_TRAP_CONTACT'
        );
        expectedUnrelatedDistinctCheck =
          finClusters.length >= 1 &&
          hrClusters.length === 1 &&
          !overlapReqIds &&
          falsePatterns.length === 0;
      }

      const relevantClusterCount =
        spec.sequence_type === 'SEPARATION_NO_FALSE_MERGE'
          ? requestClusters.length
          : agentClusters.length;

      const missed = relevantClusterCount < spec.expected_cluster_count_min;
      const tooMany =
        relevantClusterCount > spec.expected_cluster_count_max &&
        spec.sequence_type !== 'DEDUP_NO_DUPLICATES';
      const incorrect = !expectedUnrelatedDistinctCheck || tooMany;
      const linkage = computeEvidenceLinkageCompleteness(events);
      const correct =
        !missed && !incorrect && !dedupDuplicateDetected && linkage > 0;

      const traceEvents: CorrelationScenarioTraceEvent[] = events
        .slice(0, 24)
        .map((e) => ({
          event_id: e.event_id,
          timestamp: e.timestamp,
          source_module: e.source_module,
          event_type: e.event_type,
          agent_id: e.agent_id,
          request_id: e.request_id,
          decision: e.deterministic_decision,
          severity: e.severity,
          evidence_refs: {
            audit_record_id: e.evidence_refs.audit_record_id,
            proofloop_verification_id: e.evidence_refs.proofloop_verification_id,
            oracle_evidence_id: e.evidence_refs.oracle_evidence_id,
            incident_id: e.evidence_refs.incident_id,
          },
        }));

      const patternTypes: UnusualPatternType[] = Array.from(
        new Set(patterns.map((p) => p.pattern_type))
      );

      scenarios.push({
        scenario_id: spec.scenario_id,
        title: spec.title,
        sequence_type: spec.sequence_type,
        expected_cluster_count_min: spec.expected_cluster_count_min,
        expected_cluster_count_max: spec.expected_cluster_count_max,
        actual_agent_clusters: agentClusters.length,
        actual_request_clusters: requestClusters.length,
        actual_incidents: evalStore.phantomIncidents.length,
        unusual_patterns_detected: patternTypes,
        correct_correlation: correct,
        incorrect_correlation: incorrect,
        missed_correlation: missed,
        duplicate_correlation: dedupDuplicateDetected,
        evidence_linkage_completeness: linkage,
        passed: correct,
        clusters_summary: clusters.slice(0, 8).map((c) => ({
          cluster_id: c.cluster_id,
          correlation_type: c.correlation_type,
          agent_id: c.agent_id,
          request_ids: c.request_ids,
          modules_involved: c.modules_involved,
          contextual_risk_score: c.contextual_risk.score,
          event_count: c.event_count,
        })),
        trace_events: traceEvents,
        notes: spec.notes,
      });
    }

    // Keep unused import check clean
    void IdentityService;

    const correctCount = scenarios.filter((s) => s.correct_correlation).length;
    const incorrectCount = scenarios.filter(
      (s) => s.incorrect_correlation
    ).length;
    const missedCount = scenarios.filter((s) => s.missed_correlation).length;
    const dupCount = scenarios.filter((s) => s.duplicate_correlation).length;
    const avgLinkage =
      scenarios.length > 0
        ? round4(
            scenarios.reduce(
              (acc, s) => acc + s.evidence_linkage_completeness,
              0
            ) / scenarios.length
          )
        : 0;
    const precDenom = correctCount + incorrectCount + dupCount;

    return {
      dataset_version: VALIDATION_DATASET_VERSION,
      is_synthetic_evaluation: true,
      evaluated_at: new Date().toISOString(),
      metrics: {
        total_scenarios: scenarios.length,
        correct_correlation: correctCount,
        incorrect_correlation: incorrectCount,
        missed_correlation: missedCount,
        duplicate_correlation: dupCount,
        evidence_linkage_completeness: avgLinkage,
        correlation_precision:
          precDenom > 0 ? round4(correctCount / precDenom) : null,
      },
      scenarios,
    };
  },
};
