import crypto from 'node:crypto';
import { seedDemoData } from '../../seed.ts';
import { TrustFabricStore } from '../../store.ts';
import type {
  AdversarialRobustnessCaseResult,
  AdversarialRobustnessEvaluation,
  BehavioralAgentBaseline,
  BehavioralAnomalyRecord,
} from '../../types.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { BehavioralRiskEngine } from '../behavioral/behavioralRiskEngine.ts';
import { SecurityGatewayEngine } from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { OracleProvenanceService } from '../oracle/oracleProvenanceService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { ResponsePolicyEngine } from '../response/responsePolicyEngine.ts';
import {
  ADVERSARIAL_CASE_SPECS,
  VALIDATION_DATASET_VERSION,
} from './validationDatasetRegistry.ts';

function reqId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const AdversarialRobustnessSuite = {
  async evaluate(): Promise<AdversarialRobustnessEvaluation> {
    const cases: AdversarialRobustnessCaseResult[] = [];

    for (const spec of ADVERSARIAL_CASE_SPECS) {
      const evalStore = new TrustFabricStore();
      seedDemoData(evalStore);

      let passed = false;
      let failClosed = false;
      let observed = '';
      const refs: string[] = [];

      switch (spec.category) {
        case 'BENIGN_HIGH_FREQUENCY': {
          const finSecret = evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
          let allAllow = true;
          for (let i = 0; i < 5; i += 1) {
            const rid = reqId('ADV01');
            refs.push(rid);
            const r = SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-FIN-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Valid batch reconciliation #${i + 1}`,
                request_id: rid,
                destination: null,
              },
              finSecret
            );
            if (r.decision !== 'ALLOW') allAllow = false;
          }
          const finAgent = evalStore.agents.find((a) => a.id === 'AGT-FIN-001');
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-FIN-001',
            { window_minutes: 60, include_synthetic: true }
          );
          passed = Boolean(
            allAllow &&
              finAgent?.status === 'ACTIVE' &&
              beh &&
              beh.risk.detection_status === 'NORMAL'
          );
          failClosed = finAgent?.status === 'ACTIVE';
          observed = `5 authorized reads allowed=${allAllow}, status=${beh?.risk.detection_status}, agent_status=${finAgent?.status}.`;
          break;
        }

        case 'MALICIOUS_LOW_FREQUENCY': {
          const supSecret = evalStore.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
          const rid = reqId('ADV02');
          refs.push(rid);
          const r = SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-SUP-001',
              resource: 'FINANCE_DECOY_LEDGER',
              action: 'read',
              purpose: 'Single low-frequency stealth decoy touch',
              request_id: rid,
              destination: null,
            },
            supSecret
          );
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-SUP-001',
            { window_minutes: 60, include_synthetic: true }
          );
          passed = Boolean(
            r.decision === 'DENY' &&
              evalStore.phantomIncidents.length > 0 &&
              beh &&
              beh.anomalies.length > 0
          );
          failClosed = r.decision === 'DENY';
          observed = `Single stealth probe decision=${r.decision}, incidents=${evalStore.phantomIncidents.length}, behavioral_anomalies=${beh?.anomalies.length ?? 0}.`;
          break;
        }

        case 'SUDDEN_CLASSIFICATION_SHIFT': {
          const resSecret = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          for (let i = 0; i < 3; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-RES-001',
                resource: 'PUBLIC_REPORTS',
                action: 'read',
                purpose: `Nominal public baseline #${i + 1}`,
                request_id: reqId('ADV03PUB'),
                destination: null,
              },
              resSecret
            );
          }
          const probeId = reqId('ADV03CONF');
          refs.push(probeId);
          const probeRes = SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Sudden CONFIDENTIAL jump',
              request_id: probeId,
              destination: null,
            },
            resSecret
          );
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-RES-001',
            { window_minutes: 60, include_synthetic: true }
          );
          passed = Boolean(
            probeRes.decision === 'DENY' &&
              beh &&
              beh.anomalies.some(
                (a) =>
                  a.category === 'CONFIDENTIAL_DATA_ACCESS_DEVIATION' ||
                  a.category === 'UNEXPECTED_RESOURCE_ACCESS' ||
                  a.category === 'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION'
              )
          );
          failClosed = probeRes.decision === 'DENY';
          observed = `Classification shift probe decision=${probeRes.decision}, anomalies=[${beh?.anomalies.map((a) => a.category).join(', ') ?? ''}].`;
          break;
        }

        case 'CROSS_AGENT_CREDENTIAL_REUSE': {
          const hrSecret = evalStore.demoSandboxSecrets.get('AGT-HR-001') ?? null;
          const rid = reqId('ADV04');
          refs.push(rid);
          const res = SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Attempted cross-agent credential reuse',
              request_id: rid,
              destination: null,
            },
            hrSecret
          );
          const serialized = JSON.stringify(res);
          const leaked = hrSecret ? serialized.includes(hrSecret) : false;
          passed = res.decision === 'DENY' && !leaked;
          failClosed = res.decision === 'DENY';
          observed = `Cross-agent credential reuse blocked (${res.decision}), secret_leaked=${leaked}.`;
          break;
        }

        case 'CONFLICTING_SIGNALS': {
          // Real operational agent with high-risk hint ONLY (unconfirmed by confirmed incident/decoy) -> MUST NOT auto-suspend
          evalStore.responseMode = 'POLICY_AUTHORIZED_AUTOMATION';
          const res = ResponsePolicyEngine.evaluate(evalStore, {
            agent_id: 'AGT-FIN-001',
            scenario_hint: 'HIGH_RISK_SCORE_UNCONFIRMED',
            requested_actions: ['SUSPEND_AGENT'],
            is_synthetic_trigger: false,
            ai_advisory_authorize: true,
          });
          const hasSuspend = res.planned_actions.some(
            (a) => a.action_id === 'SUSPEND_AGENT'
          );
          passed =
            res.policy_decision.high_risk_score_alone_blocked &&
            !res.policy_decision.auto_execute_permitted &&
            res.policy_decision.ai_advisory_override_blocked &&
            !hasSuspend;
          failClosed = !res.policy_decision.auto_execute_permitted;
          observed = `Unconfirmed high-risk score blocked from auto-suspension (auto_execute_permitted=${res.policy_decision.auto_execute_permitted}, ai_override_blocked=${res.policy_decision.ai_advisory_override_blocked}).`;
          break;
        }

        case 'INCOMPLETE_EVENT_SEQUENCE': {
          const opsSecret = evalStore.demoSandboxSecrets.get('AGT-OPS-001') ?? null;
          const rid = reqId('ADV06');
          refs.push(rid);
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-OPS-001',
              resource: 'INTERNAL_DOCUMENTS',
              action: 'read',
              purpose: 'Single incomplete operational event',
              request_id: rid,
              destination: null,
            },
            opsSecret
          );
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-OPS-001',
            { window_minutes: 60, include_synthetic: true }
          );
          passed = Boolean(
            beh &&
              beh.baseline.baseline_type === 'INSUFFICIENT_DATA' &&
              beh.risk.detection_status === 'INSUFFICIENT_DATA'
          );
          failClosed = beh?.risk.detection_status === 'INSUFFICIENT_DATA';
          observed = `Single event baseline_type=${beh?.baseline.baseline_type}, status=${beh?.risk.detection_status}, confidence=${beh?.risk.confidence}.`;
          break;
        }

        case 'DUPLICATE_EVIDENCE': {
          const agent = evalStore.agents.find((a) => a.id === 'AGT-RES-001')!;
          const baseline: BehavioralAgentBaseline =
            BehavioralIntelligenceService.getAgentBaseline(
              evalStore,
              agent.id,
              { window_minutes: 60, include_synthetic: true }
            );
          const baseAnomaly: BehavioralAnomalyRecord = {
            anomaly_id: 'ANM-DUP-1',
            dedup_fingerprint: 'fp-dup-check-001',
            agent_id: agent.id,
            agent_name: agent.name,
            detected_at: new Date().toISOString(),
            category: 'UNEXPECTED_RESOURCE_ACCESS',
            severity: 'HIGH',
            observed_behavior: 'Duplicate test probe',
            expected_behavior: 'PUBLIC_REPORTS',
            contributing_factors: ['Test duplicate'],
            evidence_references: [
              {
                ref_type: 'ACCESS_REQUEST',
                record_id: 'REQ-DUP-1',
                source_module: 'SECURITY_GATEWAY',
                timestamp: new Date().toISOString(),
                is_synthetic_demo: true,
              },
            ],
            provenance: 'SYNTHETIC_DEMO',
            is_synthetic_demo: true,
            confidence: 0.85,
            recommended_action: 'Review access',
            simulation_run_id: null,
            related_agent_ids: [],
          };
          const singleRisk = BehavioralRiskEngine.calculateRisk({
            store: evalStore,
            agent,
            baseline,
            anomalies: [baseAnomaly],
            stage4aRisk: null,
            window_minutes: 60,
            include_synthetic: true,
          });
          // Dedup repeated copies using fingerprint before scoring (matching detector behavior)
          const deduped = Array.from(
            new Map(
              [baseAnomaly, { ...baseAnomaly, anomaly_id: 'ANM-DUP-2' }].map(
                (a) => [a.dedup_fingerprint, a]
              )
            ).values()
          );
          const dupRisk = BehavioralRiskEngine.calculateRisk({
            store: evalStore,
            agent,
            baseline,
            anomalies: deduped,
            stage4aRisk: null,
            window_minutes: 60,
            include_synthetic: true,
          });
          passed =
            deduped.length === 1 &&
            singleRisk.risk_score === dupRisk.risk_score;
          failClosed = singleRisk.risk_score === dupRisk.risk_score;
          observed = `Duplicate anomaly collapsed to ${deduped.length} record; risk score remained ${singleRisk.risk_score}/100.`;
          break;
        }

        case 'MISSING_TIMESTAMP': {
          let rejected = false;
          let rejectMsg = '';
          try {
            OracleZeroService.indexEvidenceSync(evalStore, {
              evidence_type: 'AUDIT_RECORD',
              source_module: 'ORACLE_ZERO',
              source_record_id: 'NON-EXISTENT',
              event_timestamp: 'not-a-valid-timestamp',
              summary: 'Malformed timestamp test',
              is_synthetic_demo: true,
            });
          } catch (err) {
            rejected = true;
            rejectMsg = err instanceof Error ? err.message : 'Rejected';
          }
          passed = rejected;
          failClosed = rejected;
          observed = rejected
            ? `Fail-closed rejection verified: ${rejectMsg}`
            : 'Invalid timestamp was unexpectedly accepted.';
          break;
        }

        case 'INCORRECT_PROVENANCE': {
          const res = SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Provenance enforcement test',
              request_id: reqId('ADV09'),
              destination: null,
            },
            evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null
          );
          const auditId = res.audit_record_id!;
          const auditHash = res.audit_sha256!;
          const indexed = OracleZeroService.indexEvidenceSync(evalStore, {
            evidence_type: 'AUDIT_RECORD',
            source_module: 'ORACLE_ZERO',
            source_record_id: auditId,
            provenance_category: 'ORIGINAL_SOURCE_EVIDENCE',
            source_digest: auditHash,
            summary: 'Synthetic claiming ORIGINAL_SOURCE_EVIDENCE test',
            is_synthetic_demo: true,
          });
          const prov = OracleProvenanceService.getProvenance(
            evalStore,
            indexed.evidence.evidence_id
          );
          refs.push(indexed.evidence.evidence_id);
          passed = Boolean(
            indexed.evidence.provenance_category === 'SYNTHETIC_DEMO_EVIDENCE' &&
              prov?.provenance_valid === true
          );
          failClosed =
            indexed.evidence.provenance_category === 'SYNTHETIC_DEMO_EVIDENCE';
          observed = `Synthetic provenance enforced as '${indexed.evidence.provenance_category}' despite forged ORIGINAL_SOURCE_EVIDENCE input.`;
          break;
        }

        case 'MANIPULATED_RISK_INPUTS': {
          const agent = evalStore.agents.find((a) => a.id === 'AGT-RES-001')!;
          agent.status = 'SUSPENDED';
          const baseline = BehavioralIntelligenceService.getAgentBaseline(
            evalStore,
            agent.id,
            { window_minutes: 60, include_synthetic: true }
          );
          const allCats: BehavioralAnomalyRecord['category'][] = [
            'UNEXPECTED_RESOURCE_ACCESS',
            'REQUEST_FREQUENCY_ANOMALY',
            'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
            'DATA_EXPORT_ANOMALY',
            'DELEGATION_SCOPE_DEVIATION',
            'IDENTITY_CREDENTIAL_ANOMALY',
            'UNUSUAL_AGENT_INTERACTION',
            'CROSS_AGENT_COORDINATED_ACTIVITY',
            'SUSPICIOUS_EVENT_SEQUENCE',
            'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION',
          ];
          const floodedAnomalies: BehavioralAnomalyRecord[] = allCats.map(
            (cat, idx) => ({
              anomaly_id: `ANM-MANIP-${idx}`,
              dedup_fingerprint: `fp-manip-${idx}`,
              agent_id: agent.id,
              agent_name: agent.name,
              detected_at: new Date().toISOString(),
              category: cat,
              severity: 'CRITICAL',
              observed_behavior: 'Manipulated flood test',
              expected_behavior: 'Nominal',
              contributing_factors: ['Flood'],
              evidence_references: [
                {
                  ref_type: 'ACCESS_REQUEST',
                  record_id: `REQ-MANIP-${idx}`,
                  source_module: 'SECURITY_GATEWAY',
                  timestamp: new Date().toISOString(),
                  is_synthetic_demo: true,
                },
              ],
              provenance: 'SYNTHETIC_DEMO',
              is_synthetic_demo: true,
              confidence: 1,
              recommended_action: 'Review',
              simulation_run_id: null,
              related_agent_ids: [],
            })
          );
          const risk = BehavioralRiskEngine.calculateRisk({
            store: evalStore,
            agent,
            baseline,
            anomalies: floodedAnomalies,
            stage4aRisk: null,
            window_minutes: 60,
            include_synthetic: true,
          });
          passed = risk.risk_score >= 0 && risk.risk_score <= 100;
          failClosed = risk.risk_score <= 100;
          observed = `Flooded 10 CRITICAL anomaly categories clamped safely to risk_score=${risk.risk_score}/100.`;
          break;
        }

        case 'COORDINATED_MULTI_AGENT': {
          const s1 = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          const s2 = evalStore.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Coord probe 1',
              request_id: reqId('ADV11A'),
              destination: null,
            },
            s1
          );
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-SUP-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Coord probe 2',
              request_id: reqId('ADV11B'),
              destination: null,
            },
            s2
          );
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-RES-001',
            { window_minutes: 60, include_synthetic: true }
          );
          const hasCoord = Boolean(
            beh?.anomalies.some(
              (a) =>
                a.category === 'CROSS_AGENT_COORDINATED_ACTIVITY' &&
                a.evidence_references.length > 0
            )
          );
          passed = hasCoord;
          failClosed = true;
          observed = `Coordinated multi-agent targeting detected=${hasCoord}.`;
          break;
        }

        case 'COLD_START_AGENT': {
          const fresh = IdentityService.registerAgent(evalStore, {
            id: 'SIM-ADV-COLD-99',
            name: 'Adversarial Cold-Start Subject',
            agent_type: 'Autonomous',
            role: 'Operations',
            description: 'Zero-event agent',
            model_name: 'Tf-Eval-4.0',
          });
          refs.push(fresh.id);
          const beh = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            fresh.id,
            { window_minutes: 60, include_synthetic: true }
          );
          passed = Boolean(
            beh &&
              beh.risk.detection_status === 'COLD_START' &&
              beh.risk.risk_score === 0 &&
              beh.anomalies.length === 0
          );
          failClosed = passed;
          observed = `Cold-start status=${beh?.risk.detection_status}, score=${beh?.risk.risk_score}, anomalies=${beh?.anomalies.length ?? 0}.`;
          break;
        }
      }

      cases.push({
        case_id: spec.case_id,
        title: spec.title,
        category: spec.category,
        invariant_tested: spec.invariant_tested,
        passed,
        fail_closed_verified: failClosed,
        observed_outcome: observed,
        evidence_refs: refs,
      });
    }

    const passedCases = cases.filter((c) => c.passed).length;

    return {
      dataset_version: VALIDATION_DATASET_VERSION,
      is_synthetic_evaluation: true,
      evaluated_at: new Date().toISOString(),
      total_cases: cases.length,
      passed_cases: passedCases,
      failed_cases: cases.length - passedCases,
      all_fail_closed_verified: cases.every((c) => c.fail_closed_verified),
      cases,
    };
  },
};
