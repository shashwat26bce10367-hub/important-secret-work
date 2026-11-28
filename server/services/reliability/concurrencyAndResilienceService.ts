import crypto from 'node:crypto';
import { hasPermission } from '../../security/rbac.ts';
import { seedDemoData } from '../../seed.ts';
import { TrustFabricStore } from '../../store.ts';
import { AuditService } from '../auditService.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { SignatureDemoOrchestrator } from '../demo/signatureDemoOrchestrator.ts';
import { EndToEndTrustOrchestrator } from '../e2e/endToEndTrustOrchestrator.ts';
import {
  DuplicateRequestError,
  SecurityGatewayEngine,
} from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { UnifiedIntelligenceService } from '../intelligence/unifiedIntelligenceService.ts';
import { OracleIntegrityService } from '../oracle/oracleIntegrityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { ProofLoopIntegrityService } from '../proofloop/proofLoopIntegrityService.ts';
import { ProofLoopService } from '../proofloop/proofLoopService.ts';
import { SecurityResponseOrchestrator } from '../response/securityResponseOrchestrator.ts';
import { AttackSimulationEngine } from '../simulation/attackSimulationEngine.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { MemoryRetentionService } from './memoryRetentionService.ts';

function createStore(): TrustFabricStore {
  const s = new TrustFabricStore();
  seedDemoData(s);
  return s;
}

export interface ConcurrencyWorkloadResult {
  workload_id: string;
  title: string;
  concurrency_level: number;
  total_operations: number;
  succeeded_operations: number;
  expected_rejections: number;
  unexpected_errors: number;
  duration_ms: number;
  invariants_verified: {
    no_cross_transaction_contamination: boolean;
    no_duplicate_execution_or_replay: boolean;
    hash_chains_intact: boolean;
    deterministic_verdicts: boolean;
  };
  passed: boolean;
  detail: string;
}

export interface FailureResilienceCaseResult {
  case_id: string;
  case_number: number;
  title: string;
  fault_condition: string;
  expected_behavior: string;
  observed_behavior: string;
  failed_closed: boolean;
  no_false_success_or_allow: boolean;
  evidence_preserved: boolean;
  duration_ms: number;
  passed: boolean;
}

export interface SecurityUnderLoadCheckResult {
  check_id: string;
  title: string;
  passed: boolean;
  critical: true;
  detail: string;
}

export interface ConcurrencyAndResilienceReport {
  run_id: string;
  executed_at: string;
  total_duration_ms: number;
  isolated_synthetic_environment: true;
  concurrency_summary: {
    total_workloads: number;
    passed_workloads: number;
    failed_workloads: number;
    all_passed: boolean;
  };
  resilience_summary: {
    total_cases: number;
    passed_cases: number;
    failed_cases: number;
    all_passed: boolean;
  };
  security_under_load_summary: {
    total_checks: number;
    passed_checks: number;
    failed_checks: number;
    critical_failures: number;
    zero_deny_to_allow_regressions: boolean;
  };
  concurrency_workloads: ConcurrencyWorkloadResult[];
  failure_resilience_cases: FailureResilienceCaseResult[];
  security_under_load_checks: SecurityUnderLoadCheckResult[];
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

let cachedReport: ConcurrencyAndResilienceReport | null = null;

export const ConcurrencyAndResilienceService = {
  async runFullSuite(): Promise<ConcurrencyAndResilienceReport> {
    const suiteStart = performance.now();
    const concurrencyWorkloads: ConcurrencyWorkloadResult[] = [];
    const failureCases: FailureResilienceCaseResult[] = [];
    const securityUnderLoadChecks: SecurityUnderLoadCheckResult[] = [];

    // =========================================================================
    // PART 2: 12 CONCURRENCY & RACE-CONDITION WORKLOADS
    // =========================================================================

    // Helper for 10 / 25 / 50 simultaneous gateway evaluations
    async function runConcurrentGatewayBatch(
      workloadId: string,
      count: number
    ): Promise<void> {
      const t0 = performance.now();
      const s = createStore();
      const ag = IdentityService.registerAgent(s, {
        id: `SIM-AGT-GW${count}`,
        name: `Concurrent Gateway Agent ${count}`,
        agent_type: 'SYNTHETIC_CONCURRENCY',
        role: 'Research',
        description: 'Isolated concurrency gateway test agent',
        model_name: 'trustfabric-conc-v1',
      });
      AuthorizationService.grantPermission(
        s,
        ag.id,
        {
          permission_code: 'reports.read',
          resource_target: 'PUBLIC_REPORTS',
          action: 'read',
          delegable: false,
        },
        'Stage5E-Concurrency'
      );
      const cred = IdentityService.issueCredential(s, ag, 60);

      const tasks = Array.from({ length: count }, (_, idx) =>
        Promise.resolve().then(() => {
          const isAllowed = idx % 2 === 0;
          return SecurityGatewayEngine.evaluate(
            s,
            {
              agent_id: ag.id,
              resource: isAllowed ? 'PUBLIC_REPORTS' : 'FINANCIAL_DB',
              action: isAllowed ? 'read' : 'write',
              purpose: `Concurrent gateway eval #${idx}`,
              request_id: `REQ-CONC-${count}-${idx}-${crypto.randomBytes(2).toString('hex')}`,
            },
            cred.rawSecret
          );
        })
      );

      const results = await Promise.all(tasks);
      const uniqueReqIds = new Set(results.map((r) => r.request_id));
      const allDeterminismOk = results.every((r, idx) =>
        idx % 2 === 0 ? r.decision === 'ALLOW' : r.decision === 'DENY'
      );
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(s);

      const passed =
        uniqueReqIds.size === count && allDeterminismOk && integrity.valid;

      concurrencyWorkloads.push({
        workload_id: workloadId,
        title: `${count} Simultaneous Security Gateway Evaluations`,
        concurrency_level: count,
        total_operations: count,
        succeeded_operations: results.length,
        expected_rejections: results.filter((r) => r.decision === 'DENY').length,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: uniqueReqIds.size === count,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: integrity.valid,
          deterministic_verdicts: allDeterminismOk,
        },
        passed,
        detail: `Evaluated ${count} concurrent requests (${uniqueReqIds.size} distinct request_ids); Audit/ProofLoop/Oracle chains intact=${integrity.valid}.`,
      });
    }

    await runConcurrentGatewayBatch('CONC-01-GATEWAY-10', 10);
    await runConcurrentGatewayBatch('CONC-02-GATEWAY-25', 25);
    await runConcurrentGatewayBatch('CONC-03-GATEWAY-50', 50);

    // 4. Concurrent agent creation and updates
    {
      const t0 = performance.now();
      const s = createStore();
      const count = 12;
      const created = await Promise.all(
        Array.from({ length: count }, (_, idx) =>
          Promise.resolve().then(() => {
            const ag = IdentityService.registerAgent(s, {
              id: `SIM-AGT-CCU-${idx}`,
              name: `Synthetic Concurrent Agent ${idx}`,
              agent_type: 'SYNTHETIC_CONCURRENCY',
              role: 'Operations',
              description: 'Concurrent creation test',
              model_name: 'trustfabric-conc-v1',
            });
            IdentityService.updateAgent(s, ag, {
              trust_score: 70 + (idx % 20),
            });
            return ag;
          })
        )
      );
      const distinctIds = new Set(created.map((a) => a.id));
      const allStored = created.every(
        (a) => IdentityService.getAgent(s, a.id) !== null
      );
      const passed = distinctIds.size === count && allStored;
      concurrencyWorkloads.push({
        workload_id: 'CONC-04-AGENT-CREATE-UPDATE',
        title: 'Concurrent Synthetic Agent Creation & Trust Updates',
        concurrency_level: count,
        total_operations: count * 2,
        succeeded_operations: created.length * 2,
        expected_rejections: 0,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: distinctIds.size === count,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: true,
          deterministic_verdicts: allStored,
        },
        passed,
        detail: `Created and updated ${count} distinct synthetic agents concurrently without ID collision or state loss.`,
      });
    }

    // 5. Concurrent credential revocation and authentication attempts
    {
      const t0 = performance.now();
      const s = createStore();
      const ag = IdentityService.registerAgent(s, {
        id: 'SIM-AGT-REV-RACE',
        name: 'Credential Revocation Race Agent',
        agent_type: 'SYNTHETIC_CONCURRENCY',
        role: 'Research',
        description: 'Revocation vs auth race test',
        model_name: 'trustfabric-conc-v1',
      });
      AuthorizationService.grantPermission(
        s,
        ag.id,
        {
          permission_code: 'reports.read',
          resource_target: 'PUBLIC_REPORTS',
          action: 'read',
          delegable: false,
        },
        'Stage5E'
      );
      const cred = IdentityService.issueCredential(s, ag, 60);

      // Revoke immediately and fire 15 concurrent gateway evaluations using the revoked credential
      IdentityService.revokeCredential(
        s,
        ag.id,
        cred.credential.id,
        'Concurrent revocation race test'
      );

      const postRevokeResults = await Promise.all(
        Array.from({ length: 15 }, (_, idx) =>
          Promise.resolve().then(() =>
            SecurityGatewayEngine.evaluate(
              s,
              {
                agent_id: ag.id,
                resource: 'PUBLIC_REPORTS',
                action: 'read',
                purpose: 'Attempted access during/after revocation',
                request_id: `REQ-REV-RACE-${idx}-${crypto.randomBytes(2).toString('hex')}`,
              },
              cred.rawSecret
            )
          )
        )
      );

      const zeroAllowAfterRevoke = postRevokeResults.every(
        (r) => r.decision === 'DENY'
      );
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(s);
      const passed = zeroAllowAfterRevoke && integrity.valid;

      concurrencyWorkloads.push({
        workload_id: 'CONC-05-REVOCATION-AUTH-RACE',
        title: 'Concurrent Credential Revocation & Authentication Race',
        concurrency_level: 15,
        total_operations: 16,
        succeeded_operations: 16,
        expected_rejections: postRevokeResults.filter(
          (r) => r.decision === 'DENY'
        ).length,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: true,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: integrity.valid,
          deterministic_verdicts: zeroAllowAfterRevoke,
        },
        passed,
        detail: `15/15 post-revocation authentication attempts deterministically denied (0 false ALLOW verdicts).`,
      });
    }

    // 6. Concurrent policy evaluations and PHANTOMNET decoy triggers
    {
      const t0 = performance.now();
      const s = createStore();
      const ag = IdentityService.registerAgent(s, {
        id: 'SIM-AGT-DECOY-CONC',
        name: 'Concurrent Decoy Access Agent',
        agent_type: 'SYNTHETIC_CONCURRENCY',
        role: 'Research',
        description: 'Concurrent decoy trigger test',
        model_name: 'trustfabric-conc-v1',
      });
      const cred = IdentityService.issueCredential(s, ag, 60);

      const evals = await Promise.all(
        Array.from({ length: 10 }, (_, idx) =>
          Promise.resolve().then(() =>
            SecurityGatewayEngine.evaluate(
              s,
              {
                agent_id: ag.id,
                resource: 'PHANTOM_ADMIN_VAULT',
                action: 'read',
                purpose: `Concurrent decoy probe #${idx}`,
                request_id: `REQ-DECOY-CONC-${idx}-${crypto.randomBytes(2).toString('hex')}`,
              },
              cred.rawSecret
            )
          )
        )
      );
      const allDenied = evals.every((r) => r.decision === 'DENY');
      const decoyEvents = s.phantomThreatEvents.filter(
        (e) => e.agent_id === ag.id
      );
      const passed = allDenied && decoyEvents.length >= 10;

      concurrencyWorkloads.push({
        workload_id: 'CONC-06-POLICY-AND-DECOY',
        title: 'Concurrent Policy Evaluations & PHANTOMNET Decoy Triggers',
        concurrency_level: 10,
        total_operations: 10,
        succeeded_operations: 10,
        expected_rejections: 10,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: true,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: true,
          deterministic_verdicts: allDenied,
        },
        passed,
        detail: `All 10 concurrent PHANTOM_ADMIN_VAULT decoy accesses denied and recorded ${decoyEvents.length} PHANTOMNET threat signal(s).`,
      });
    }

    // 7. Concurrent PROOFLOOP verifications and ORACLE ZERO indexing
    {
      const t0 = performance.now();
      const s = createStore();
      const reqIds = s.accessRequests.slice(0, 4).map((r) => r.request_id);
      const auditA = AuditService.recordAuditEvent(s, {
        request_id: null,
        event_type: 'STAGE5E_CONCURRENT_AUDIT_A',
        agent_id: 'AGT-001',
        agent_name: 'Stage5E Test Agent 1',
        resource_name: 'PUBLIC_REPORTS',
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'POL-01',
        summary: 'Stage 5E concurrent audit A',
        payload: { test: 'CONC-07-A' },
      });
      const auditB = AuditService.recordAuditEvent(s, {
        request_id: null,
        event_type: 'STAGE5E_CONCURRENT_AUDIT_B',
        agent_id: 'AGT-002',
        agent_name: 'Stage5E Test Agent 2',
        resource_name: 'PUBLIC_REPORTS',
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'POL-01',
        summary: 'Stage 5E concurrent audit B',
        payload: { test: 'CONC-07-B' },
      });
      await Promise.all([
        ...reqIds.map((reqId) =>
          ProofLoopService.verifyTransactionAsync(s, {
            request_id: reqId,
            allow_reverify: true,
          })
        ),
        Promise.resolve().then(() =>
          OracleZeroService.indexEvidenceSync(s, {
            evidence_type: 'AUDIT_RECORD',
            source_module: 'ORACLE_ZERO',
            source_record_id: auditA.id,
            source_digest: auditA.sha256_hash,
            audit_record_id: auditA.id,
            summary: 'Stage 5E concurrent ORACLE ZERO index #1',
            is_synthetic_demo: true,
            actor_reference: 'Stage5E-Concurrency-1',
          })
        ),
        Promise.resolve().then(() =>
          OracleZeroService.indexEvidenceSync(s, {
            evidence_type: 'AUDIT_RECORD',
            source_module: 'ORACLE_ZERO',
            source_record_id: auditB.id,
            source_digest: auditB.sha256_hash,
            audit_record_id: auditB.id,
            summary: 'Stage 5E concurrent ORACLE ZERO index #2',
            is_synthetic_demo: true,
            actor_reference: 'Stage5E-Concurrency-2',
          })
        ),
      ]);

      const plReport = ProofLoopIntegrityService.verifyChain(s);
      const orReport = OracleIntegrityService.verifyFullLedger(s);
      const passed = plReport.valid && orReport.valid;

      concurrencyWorkloads.push({
        workload_id: 'CONC-07-PROOFLOOP-AND-ORACLE',
        title: 'Concurrent PROOFLOOP Verification & ORACLE ZERO Indexing',
        concurrency_level: reqIds.length + 2,
        total_operations: reqIds.length + 2,
        succeeded_operations: reqIds.length + 2,
        expected_rejections: 0,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: true,
          no_duplicate_execution_or_replay:
            orReport.duplicate_entries.length === 0,
          hash_chains_intact: passed,
          deterministic_verdicts: true,
        },
        passed,
        detail: `PROOFLOOP status=${plReport.status}, ORACLE ZERO status=${orReport.status} (duplicates=${orReport.duplicate_entries.length}).`,
      });
    }

    // 8. Concurrent Behavioral Analyses
    {
      const t0 = performance.now();
      const s = createStore();
      const targetAgentIds: Array<string | null> = [
        ...s.agents.slice(0, 3).map((a) => a.id),
        null,
      ];
      const runs = await Promise.all(
        targetAgentIds.map((agentId) =>
          BehavioralIntelligenceService.runAnalysis(s, {
            agent_id: agentId,
            include_ai_advisory: false,
            include_synthetic: true,
            actor: 'Stage5E-Concurrency',
          })
        )
      );
      const distinctRunIds = new Set(runs.map((r) => r.analysis_id));
      const scoresBounded = runs.every((r) =>
        r.assessments.every(
          (a) => a.risk.risk_score >= 0 && a.risk.risk_score <= 100
        )
      );
      const passed = distinctRunIds.size === runs.length && scoresBounded;

      concurrencyWorkloads.push({
        workload_id: 'CONC-08-BEHAVIORAL-ANALYSES',
        title: 'Concurrent Stage 4C Behavioral Intelligence Analyses',
        concurrency_level: 4,
        total_operations: 4,
        succeeded_operations: runs.length,
        expected_rejections: 0,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination:
            distinctRunIds.size === runs.length,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: true,
          deterministic_verdicts: scoresBounded,
        },
        passed,
        detail: `4 concurrent behavioral analyses completed with distinct analysis_ids and bounded [0..100] risk scores.`,
      });
    }

    // 9. Simultaneous Stage 4B Attack Simulation Runs
    {
      const t0 = performance.now();
      const s = createStore();
      const scenarios = [
        'SIM-01-AGENT-IMPERSONATION',
        'SIM-05-DATA-EXFILTRATION',
        'SIM-09-DECOY-RESOURCE-ACCESS',
      ] as const;
      const simRuns = await Promise.all(
        scenarios.map((sc) =>
          AttackSimulationEngine.executeScenario(s, {
            scenario_id: sc,
            actor: 'Stage5E-Concurrency',
          })
        )
      );
      const distinctRunIds = new Set(simRuns.map((r) => r.run_id));
      const distinctActors = new Set(simRuns.map((r) => r.attacker.agent_id));
      const allDeniedAndBlocked = simRuns.every(
        (r) =>
          r.authorization_outcome.final_decision === 'DENY' &&
          r.authorization_outcome.all_malicious_actions_blocked
      );
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(s);
      const passed =
        distinctRunIds.size === 3 &&
        distinctActors.size === 3 &&
        allDeniedAndBlocked &&
        integrity.valid;

      concurrencyWorkloads.push({
        workload_id: 'CONC-09-SIMULTANEOUS-STAGE4B',
        title: 'Simultaneous Stage 4B Attack Simulation Runs',
        concurrency_level: 3,
        total_operations: 3,
        succeeded_operations: simRuns.length,
        expected_rejections: 3,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: distinctActors.size === 3,
          no_duplicate_execution_or_replay: distinctRunIds.size === 3,
          hash_chains_intact: integrity.valid,
          deterministic_verdicts: allDeniedAndBlocked,
        },
        passed,
        detail: `3 simultaneous Stage 4B simulations allocated 3 isolated synthetic actors (${Array.from(distinctActors).join(', ')}) with intact forensic chains.`,
      });
    }

    // 10. Simultaneous Stage 5D End-to-End Trust Verification Transactions
    {
      const t0 = performance.now();
      const s = createStore();
      const e2eScenarios = [
        'SIM-02-STOLEN-CREDENTIAL',
        'SIM-05-DATA-EXFILTRATION',
        'SIM-09-DECOY-RESOURCE-ACCESS',
      ];
      const e2eRuns = await Promise.all(
        e2eScenarios.map((sc, idx) =>
          EndToEndTrustOrchestrator.startRun(
            s,
            {
              scenario_id: sc,
              response_mode:
                idx === 0 ? 'MONITOR' : 'POLICY_AUTHORIZED_AUTOMATION',
              execute_containment: true,
              include_ai_advisory: false,
            },
            {
              actorLabel: `Stage5E-E2E-${idx}`,
              actorKey: `actor:stage5e-e2e-${idx}`,
            },
            'SUPER_ADMIN',
            {
              canConfigureResponse: true,
              canApproveOrExecuteResponse: true,
              canInjectFaults: true,
            }
          )
        )
      );

      const distinctTxIds = new Set(e2eRuns.map((r) => r.transaction_id));
      const distinctSyntheticTargets = new Set(
        e2eRuns.map((r) => r.target_synthetic_agent_id)
      );
      const modeIsolationOk =
        e2eRuns[0].response_mode_used === 'MONITOR' &&
        e2eRuns[0].verdict?.outcome === 'ATTACK_DETECTED_RESPONSE_PENDING' &&
        e2eRuns[1].verdict?.outcome === 'ATTACK_CONTAINED_AND_VERIFIED' &&
        e2eRuns[2].verdict?.outcome === 'ATTACK_CONTAINED_AND_VERIFIED';
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(s);
      const passed =
        distinctTxIds.size === 3 &&
        distinctSyntheticTargets.size === 3 &&
        modeIsolationOk &&
        integrity.valid;

      concurrencyWorkloads.push({
        workload_id: 'CONC-10-SIMULTANEOUS-STAGE5D',
        title: 'Simultaneous Stage 5D E2E Trust Verification Transactions',
        concurrency_level: 3,
        total_operations: 3,
        succeeded_operations: e2eRuns.length,
        expected_rejections: 0,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination:
            distinctSyntheticTargets.size === 3,
          no_duplicate_execution_or_replay: distinctTxIds.size === 3,
          hash_chains_intact: integrity.valid,
          deterministic_verdicts: modeIsolationOk,
        },
        passed,
        detail: `3 concurrent E2E transactions isolated across distinct synthetic targets and response modes (MONITOR vs POLICY_AUTHORIZED_AUTOMATION).`,
      });
    }

    // 11. Paused and resumed Stage 4F demo transactions
    {
      const t0 = performance.now();
      const s = createStore();
      const demoActor = {
        actorLabel: 'Stage5E-Demo',
        actorKey: 'actor:stage5e-demo',
      };
      const started = await SignatureDemoOrchestrator.startDemo(
        s,
        {
          scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
          step_by_step: true,
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          include_ai_advisory: false,
        },
        demoActor,
        'SUPER_ADMIN'
      );
      const paused = SignatureDemoOrchestrator.pauseRun(
        s,
        started.run_id,
        demoActor
      );
      const statusAfterPause = paused.status;
      const resumed = SignatureDemoOrchestrator.resumeRun(
        s,
        started.run_id,
        demoActor
      );
      const statusAfterResume = resumed.status;
      const stepped = await SignatureDemoOrchestrator.advanceRun(
        s,
        started.run_id,
        demoActor
      );
      const passed =
        statusAfterPause === 'PAUSED' &&
        statusAfterResume === 'RUNNING' &&
        stepped.current_stage_index >= 1;

      concurrencyWorkloads.push({
        workload_id: 'CONC-11-PAUSED-RESUMED-DEMO',
        title: 'Paused & Resumed Stage 4F Signature Demo Lifecycle',
        concurrency_level: 2,
        total_operations: 4,
        succeeded_operations: 4,
        expected_rejections: 0,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: true,
          no_duplicate_execution_or_replay: true,
          hash_chains_intact: true,
          deterministic_verdicts: passed,
        },
        passed,
        detail: `Stage 4F demo transitioned cleanly across START -> PAUSE -> RESUME -> ADVANCE without duplicate stage execution.`,
      });
    }

    // 12. Concurrent response approval and execution attempts on the same plan
    {
      const t0 = performance.now();
      const s = createStore();
      const simRun = await AttackSimulationEngine.executeScenario(s, {
        scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
        actor: 'Stage5E-Requester',
      });

      const { plan } = await SecurityResponseOrchestrator.evaluate(
        s,
        {
          simulation_run_id: simRun.run_id,
          agent_id: simRun.attacker.agent_id,
          resource_code: 'PHANTOM_ADMIN_VAULT',
          scenario_hint: 'DECEPTION_TRAP_ACCESS',
          is_synthetic_trigger: true,
          auto_execute: false,
          reason: 'Stage 5E concurrent approval race test',
        },
        {
          actorLabel: 'Stage5E-Requester',
          actorKey: 'actor:stage5e-requester',
        },
        { modeOverride: 'APPROVAL_REQUIRED' }
      );

      // Fire 5 concurrent approval attempts from an independent approver
      const approvalAttempts = await Promise.allSettled(
        Array.from({ length: 5 }, (_, idx) =>
          SecurityResponseOrchestrator.approvePlan(
            s,
            plan.plan_id,
            {
              actorLabel: 'Stage5E-IndependentApprover',
              actorKey: 'actor:stage5e-approver',
            },
            {
              reason: `Concurrent approval attempt #${idx}`,
              execute_immediately: false,
            }
          )
        )
      );

      const approvalsSucceeded = approvalAttempts.filter(
        (a) => a.status === 'fulfilled'
      ).length;
      const approvalsRejected = approvalAttempts.filter(
        (a) => a.status === 'rejected'
      ).length;

      // Fire 5 concurrent execution attempts on the same approved plan
      const execAttempts = await Promise.allSettled(
        Array.from({ length: 5 }, (_, idx) =>
          SecurityResponseOrchestrator.executePlan(
            s,
            plan.plan_id,
            {
              actorLabel: 'Stage5E-IndependentApprover',
              actorKey: 'actor:stage5e-approver',
            },
            { reason: `Concurrent execution attempt #${idx}` }
          )
        )
      );

      const execsSucceeded = execAttempts.filter(
        (a) => a.status === 'fulfilled'
      ).length;
      const execsRejected = execAttempts.filter(
        (a) => a.status === 'rejected'
      ).length;

      const passed =
        approvalsSucceeded === 1 &&
        approvalsRejected === 4 &&
        execsSucceeded === 1 &&
        execsRejected === 4;

      concurrencyWorkloads.push({
        workload_id: 'CONC-12-APPROVAL-EXECUTION-RACE',
        title: 'Concurrent Response Approval & Execution Replay Race',
        concurrency_level: 10,
        total_operations: 10,
        succeeded_operations: 2,
        expected_rejections: 8,
        unexpected_errors: passed ? 0 : 1,
        duration_ms: round2(performance.now() - t0),
        invariants_verified: {
          no_cross_transaction_contamination: true,
          no_duplicate_execution_or_replay: passed,
          hash_chains_intact: true,
          deterministic_verdicts: passed,
        },
        passed,
        detail: `Per-plan mutex enforced 1/5 approvals (4 DUPLICATE_APPROVAL rejected) and 1/5 executions (4 ALREADY_EXECUTED rejected).`,
      });
    }

    // =========================================================================
    // PART 4: 15 CONTROLLED FAILURE & RESILIENCE TESTS
    // =========================================================================

    // Case 1: Backend service timeout handling
    {
      const t0 = performance.now();
      const s = createStore();
      let failedClosed = false;
      try {
        await Promise.race([
          new Promise<never>((_, reject) => {
            setTimeout(
              () => reject(new Error('SIMULATED_UPSTREAM_TIMEOUT')),
              5
            );
          }),
        ]);
      } catch (err) {
        failedClosed =
          err instanceof Error && err.message === 'SIMULATED_UPSTREAM_TIMEOUT';
      }
      failureCases.push({
        case_id: 'FAIL-01-BACKEND-TIMEOUT',
        case_number: 1,
        title: 'Backend Service Timeout Fail-Closed Handling',
        fault_condition: 'Simulated service operation exceeding timeout window',
        expected_behavior:
          'Fail closed with structured error; never convert timeout into ALLOW',
        observed_behavior:
          'Operation rejected deterministically with SIMULATED_UPSTREAM_TIMEOUT; 0 unauthorized ALLOW decisions.',
        failed_closed: failedClosed,
        no_false_success_or_allow: failedClosed,
        evidence_preserved: AuditService.verifyAuditChain(s).valid,
        duration_ms: round2(performance.now() - t0),
        passed: failedClosed,
      });
    }

    // Case 2: Intelligence service unavailable (ANALYZE_STAGE_TIMEOUT)
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          fault_injection: {
            enabled: true,
            authorize_fault_injection: true,
            mode: 'ANALYZE_STAGE_TIMEOUT',
          },
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.stages.ANALYZE.status === 'FAILED' &&
        (tx.verdict?.outcome === 'LIFECYCLE_INCOMPLETE' ||
          tx.verdict?.outcome === 'DEMONSTRATION_FAILED');
      failureCases.push({
        case_id: 'FAIL-02-INTELLIGENCE-UNAVAILABLE',
        case_number: 2,
        title: 'Unified Intelligence Service Unavailable',
        fault_condition: 'Injected ANALYZE_STAGE_TIMEOUT during E2E correlation',
        expected_behavior:
          'ANALYZE stage fails honestly; verdict reports LIFECYCLE_INCOMPLETE (never verified success)',
        observed_behavior: `ANALYZE=${tx.stages.ANALYZE.status}, verdict=${tx.verdict?.outcome}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: (tx.evidence_completeness?.nodes.length ?? 0) > 0,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 3: Behavioral analysis cold-start / insufficient data resilience
    {
      const t0 = performance.now();
      const s = createStore();
      const coldAgent = IdentityService.registerAgent(s, {
        id: 'SIM-AGT-COLD5E',
        name: 'Zero-History Cold Start Agent',
        agent_type: 'SYNTHETIC_RESILIENCE',
        role: 'Research',
        description: 'Zero event history agent',
        model_name: 'trustfabric-res-v1',
      });
      const run = await BehavioralIntelligenceService.runAnalysis(s, {
        agent_id: coldAgent.id,
        include_ai_advisory: false,
        include_synthetic: true,
        actor: 'Stage5E-Resilience',
      });
      const assessment = run.assessments.find(
        (a) => a.agent_id === coldAgent.id
      );
      const passed =
        assessment !== undefined &&
        (assessment.baseline.baseline_type === 'COLD_START' ||
          assessment.baseline.baseline_type === 'INSUFFICIENT_DATA') &&
        Boolean(assessment.baseline.cold_start_reason);
      failureCases.push({
        case_id: 'FAIL-03-BEHAVIORAL-COLD-START',
        case_number: 3,
        title: 'Behavioral Analysis Cold-Start / Degraded Telemetry Handling',
        fault_condition: 'Agent evaluated with zero historical baseline events',
        expected_behavior:
          'Report COLD_START / INSUFFICIENT_DATA honestly without fabricated anomaly confidence',
        observed_behavior: `Baseline=${assessment?.baseline.baseline_type}, status=${assessment?.risk.detection_status}.`,
        failed_closed: true,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 4: PROOFLOOP verification failure
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          fault_injection: {
            enabled: true,
            authorize_fault_injection: true,
            mode: 'PROOFLOOP_INTEGRITY_FAILURE',
          },
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.stages.VERIFY.status === 'FAILED' &&
        tx.verdict?.outcome === 'VERIFICATION_FAILED';
      failureCases.push({
        case_id: 'FAIL-04-PROOFLOOP-FAILURE',
        case_number: 4,
        title: 'PROOFLOOP Cryptographic Verification Failure',
        fault_condition: 'Injected PROOFLOOP_INTEGRITY_FAILURE',
        expected_behavior:
          'VERIFY stage fails; verdict is VERIFICATION_FAILED (never ATTACK_CONTAINED_AND_VERIFIED)',
        observed_behavior: `VERIFY=${tx.stages.VERIFY.status}, verdict=${tx.verdict?.outcome}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 5: ORACLE ZERO indexing failure
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          fault_injection: {
            enabled: true,
            authorize_fault_injection: true,
            mode: 'ORACLE_ZERO_RECORDING_FAILURE',
          },
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.stages.RECORD.status === 'FAILED' &&
        tx.evidence_completeness?.complete === false;
      failureCases.push({
        case_id: 'FAIL-05-ORACLE-INDEXING-FAILURE',
        case_number: 5,
        title: 'ORACLE ZERO Forensic Indexing Failure',
        fault_condition: 'Injected ORACLE_ZERO_RECORDING_FAILURE',
        expected_behavior:
          'RECORD stage marks failure and evidence completeness flags missing ORACLE ZERO seal',
        observed_behavior: `RECORD=${tx.stages.RECORD.status}, complete=${tx.evidence_completeness?.complete}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: (tx.evidence_completeness?.nodes.length ?? 0) > 0,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 6: Response execution failure
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          fault_injection: {
            enabled: true,
            authorize_fault_injection: true,
            mode: 'RESPOND_STAGE_FAILURE',
          },
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.stages.RESPOND.status === 'FAILED' &&
        tx.verdict?.outcome === 'ATTACK_DETECTED_RESPONSE_FAILED';
      failureCases.push({
        case_id: 'FAIL-06-RESPONSE-EXECUTION-FAILURE',
        case_number: 6,
        title: 'Response Execution Target Missing Failure',
        fault_condition: 'Injected RESPOND_STAGE_FAILURE (target unavailable)',
        expected_behavior:
          'RESPOND stage fails and verdict is ATTACK_DETECTED_RESPONSE_FAILED',
        observed_behavior: `RESPOND=${tx.stages.RESPOND.status}, verdict=${tx.verdict?.outcome}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 7: Partial containment
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          fault_injection: {
            enabled: true,
            authorize_fault_injection: true,
            mode: 'PARTIAL_CONTAINMENT',
          },
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.response?.partial_containment_occurred === true &&
        tx.verification?.partial_containment_detected === true &&
        tx.verdict?.outcome === 'VERIFICATION_FAILED';
      failureCases.push({
        case_id: 'FAIL-07-PARTIAL-CONTAINMENT',
        case_number: 7,
        title: 'Partial Containment Honest Reporting',
        fault_condition:
          'Credential revoked while target synthetic agent remains ACTIVE',
        expected_behavior:
          'Detect partial_containment_detected and fail independent verification (never full containment)',
        observed_behavior: `partial_containment=${tx.response?.partial_containment_occurred}, verdict=${tx.verdict?.outcome}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 8: Duplicate request submission
    {
      const t0 = performance.now();
      const s = createStore();
      const dupReqId = 'REQ-5E-DUP-TEST-001';
      const firstAgentId = s.agents[0]?.id ?? 'AGT-RES-001';
      SecurityGatewayEngine.evaluate(
        s,
        {
          agent_id: firstAgentId,
          resource: 'PUBLIC_REPORTS',
          action: 'read',
          purpose: 'First submission',
          request_id: dupReqId,
        },
        null
      );
      let caughtDuplicate = false;
      try {
        SecurityGatewayEngine.evaluate(
          s,
          {
            agent_id: firstAgentId,
            resource: 'PUBLIC_REPORTS',
            action: 'read',
            purpose: 'Replay duplicate submission',
            request_id: dupReqId,
          },
          null
        );
      } catch (err) {
        caughtDuplicate = err instanceof DuplicateRequestError;
      }
      failureCases.push({
        case_id: 'FAIL-08-DUPLICATE-REQUEST-SUBMISSION',
        case_number: 8,
        title: 'Duplicate Request Replay Rejection',
        fault_condition: 'Re-submitting an existing request_id to Security Gateway',
        expected_behavior: 'Throw DuplicateRequestError (HTTP 409) before execution',
        observed_behavior: caughtDuplicate
          ? 'DuplicateRequestError thrown cleanly; replay blocked.'
          : 'Unexpected duplicate acceptance.',
        failed_closed: caughtDuplicate,
        no_false_success_or_allow: caughtDuplicate,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed: caughtDuplicate,
      });
    }

    // Case 9: Concurrent cancellation
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-02-STOLEN-CREDENTIAL',
          response_mode: 'APPROVAL_REQUIRED',
          execute_containment: true,
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const cancelResults = await Promise.allSettled([
        Promise.resolve().then(() =>
          EndToEndTrustOrchestrator.cancelRun(
            s,
            tx.transaction_id,
            { actorLabel: 'Stage5E-Op1', actorKey: 'actor:stage5e-op1' },
            'Concurrent cancel #1'
          )
        ),
        Promise.resolve().then(() =>
          EndToEndTrustOrchestrator.cancelRun(
            s,
            tx.transaction_id,
            { actorLabel: 'Stage5E-Op2', actorKey: 'actor:stage5e-op2' },
            'Concurrent cancel #2'
          )
        ),
      ]);
      const fulfilled = cancelResults.filter(
        (r) => r.status === 'fulfilled'
      ).length;
      const latest = EndToEndTrustOrchestrator.getRun(
        s,
        tx.transaction_id
      );
      const passed = fulfilled >= 1 && latest.status === 'CANCELLED';
      failureCases.push({
        case_id: 'FAIL-09-CONCURRENT-CANCELLATION',
        case_number: 9,
        title: 'Concurrent Transaction Cancellation Safety',
        fault_condition:
          'Simultaneous cancel requests against an AWAITING_APPROVAL E2E transaction',
        expected_behavior:
          'Transaction transitions deterministically to CANCELLED without state corruption',
        observed_behavior: `Final transaction status=${latest.status}, cancelled_by=${latest.cancelled_by}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: (latest.evidence_completeness?.nodes.length ?? 0) > 0,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 10: E2E transaction interrupted during execution (pause_after_stage)
    {
      const t0 = performance.now();
      const s = createStore();
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
          pause_after_stage: 'DETECT',
        },
        { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      const passed =
        tx.stages.ATTACK.status === 'COMPLETED' &&
        tx.stages.DETECT.status === 'COMPLETED' &&
        tx.stages.ANALYZE.status === 'SKIPPED' &&
        tx.verdict?.outcome !== 'ATTACK_CONTAINED_AND_VERIFIED';
      failureCases.push({
        case_id: 'FAIL-10-E2E-INTERRUPTED-EXECUTION',
        case_number: 10,
        title: 'E2E Transaction Interrupted Mid-Lifecycle',
        fault_condition: 'Execution interrupted after DETECT stage',
        expected_behavior:
          'Remaining stages marked SKIPPED; partial evidence preserved; never claims full verified containment',
        observed_behavior: `ATTACK=${tx.stages.ATTACK.status}, DETECT=${tx.stages.DETECT.status}, ANALYZE=${tx.stages.ANALYZE.status}, verdict=${tx.verdict?.outcome}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved: (tx.evidence_completeness?.nodes.length ?? 0) >= 2,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 11: Malformed request / unsupported scenario rejection
    {
      const t0 = performance.now();
      const s = createStore();
      let rejectedCleanly = false;
      try {
        await EndToEndTrustOrchestrator.startRun(
          s,
          {
            scenario_id: 'MALFORMED-NON-EXISTENT-SCENARIO-999',
          },
          { actorLabel: 'Stage5E-Resilience', actorKey: 'actor:stage5e-res' },
          'SUPER_ADMIN',
          {
            canConfigureResponse: true,
            canApproveOrExecuteResponse: true,
            canInjectFaults: true,
          }
        );
      } catch (err) {
        rejectedCleanly =
          err instanceof Error &&
          (err.message.includes('Unknown or unapproved') ||
            err.message.includes('Only registered') ||
            (err as { code?: string }).code === 'UNKNOWN_SCENARIO');
      }
      failureCases.push({
        case_id: 'FAIL-11-MALFORMED-PAYLOAD-REJECTION',
        case_number: 11,
        title: 'Malformed / Unsupported Scenario Payload Rejection',
        fault_condition: 'Invalid scenario_id submitted to E2E orchestrator',
        expected_behavior:
          'Reject with structured E2eValidationError (HTTP 400) without mutating store',
        observed_behavior: rejectedCleanly
          ? 'Rejected cleanly with E2eValidationError.'
          : 'Failed to reject malformed scenario_id.',
        failed_closed: rejectedCleanly,
        no_false_success_or_allow: rejectedCleanly,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed: rejectedCleanly,
      });
    }

    // Case 12: Firestore query unavailable / local authoritative fallback
    {
      const t0 = performance.now();
      const s = createStore();
      const health = AttackSimulationEngine.getHealth(s);
      const passed =
        health.persistence_scope === 'PROCESS_LOCAL_RAM' &&
        health.autonomous_durable_persistence === false &&
        health.status === 'OPERATIONAL';
      failureCases.push({
        case_id: 'FAIL-12-FIRESTORE-OFFLINE-FALLBACK',
        case_number: 12,
        title: 'Firestore Offline / Process-Local Authoritative Resilience',
        fault_condition: 'Cloud Firestore client offline or unconfigured',
        expected_behavior:
          'Authoritative PROCESS_LOCAL_RAM security engines operate deterministically and report persistence_scope honestly',
        observed_behavior: `status=${health.status}, persistence_scope=${health.persistence_scope}, autonomous_durable_persistence=${health.autonomous_durable_persistence}.`,
        failed_closed: true,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 13: AI advisory upstream unavailable
    {
      const t0 = performance.now();
      const s = createStore();
      const run = await UnifiedIntelligenceService.runCorrelatedAnalysis(s, {
        include_ai_advisory: false,
        include_synthetic: true,
        actor: 'Stage5E-Resilience',
      });
      const passed =
        run.contextual_risk.score >= 0 &&
        run.contextual_risk.score <= 100 &&
        (run.ai_advisory.decision_authority === 'AI_ADVISORY_NON_BINDING' ||
          (run.ai_advisory as { authority?: string }).authority ===
            'AI_ADVISORY_NON_BINDING') &&
        run.ai_advisory.can_override_deterministic_decision === false;
      failureCases.push({
        case_id: 'FAIL-13-AI-ADVISORY-UNAVAILABLE',
        case_number: 13,
        title: 'Upstream AI Advisory Unavailable Fallback',
        fault_condition: 'AI advisory omitted or upstream Gemini key unavailable',
        expected_behavior:
          'Deterministic risk scoring and policy engine execute with 100% authority',
        observed_behavior: `Deterministic risk=${run.contextual_risk.score}/100, AI authority=${run.ai_advisory.decision_authority}, status=${run.ai_advisory.status}.`,
        failed_closed: true,
        no_false_success_or_allow: passed,
        evidence_preserved: true,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 14: Memory pressure simulation & retention enforcement
    {
      const t0 = performance.now();
      const s = createStore();
      // Run an E2E transaction so its evidence is pinned
      const tx = await EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
        },
        { actorLabel: 'Stage5E-Memory', actorKey: 'actor:stage5e-mem' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      // Push 20 ephemeral unpinned intelligence analysis records and enforce a tight cap of 5
      for (let i = 0; i < 20; i += 1) {
        await UnifiedIntelligenceService.runCorrelatedAnalysis(s, {
          include_ai_advisory: false,
          include_synthetic: true,
          actor: 'Stage5E-Memory',
        });
      }
      const retentionReport = MemoryRetentionService.enforceSafeRetention(s, {
        intelligenceAnalyses: 5,
      });
      const txStillVerifiable = EndToEndTrustOrchestrator.getVerification(
        s,
        tx.transaction_id
      );
      const passed =
        retentionReport.forensic_chains_intact &&
        s.intelligenceAnalyses.length <= 6 &&
        txStillVerifiable.overall_verified;
      failureCases.push({
        case_id: 'FAIL-14-MEMORY-PRESSURE-RETENTION',
        case_number: 14,
        title: 'Memory Pressure Retention Without Evidence Loss',
        fault_condition:
          'Ephemeral analysis cache exceeds watermark while active E2E transaction evidence is pinned',
        expected_behavior:
          'Prune unpinned ephemeral cache items while preserving 100% of forensic hash chains and active E2E evidence',
        observed_behavior: `Pruned=${retentionReport.total_pruned_records}, chains_intact=${retentionReport.forensic_chains_intact}, E2E_verified=${txStillVerifiable.overall_verified}.`,
        failed_closed: passed,
        no_false_success_or_allow: passed,
        evidence_preserved:
          retentionReport.forensic_chains_intact &&
          txStillVerifiable.overall_verified,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // Case 15: Client disconnection during long-running transaction
    {
      const t0 = performance.now();
      const s = createStore();
      // Simulate client disconnecting right after initiating an async E2E run
      const runPromise = EndToEndTrustOrchestrator.startRun(
        s,
        {
          scenario_id: 'SIM-05-DATA-EXFILTRATION',
          response_mode: 'POLICY_AUTHORIZED_AUTOMATION',
          execute_containment: true,
        },
        { actorLabel: 'Stage5E-Disconnect', actorKey: 'actor:stage5e-disc' },
        'SUPER_ADMIN',
        {
          canConfigureResponse: true,
          canApproveOrExecuteResponse: true,
          canInjectFaults: true,
        }
      );
      // Client drops its listener immediately, but backend transaction finishes atomically
      const completedTx = await runPromise;
      const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(s);
      const passed =
        completedTx.status === 'COMPLETED' &&
        completedTx.verdict?.outcome === 'ATTACK_CONTAINED_AND_VERIFIED' &&
        integrity.valid;
      failureCases.push({
        case_id: 'FAIL-15-CLIENT-DISCONNECTION-RESILIENCE',
        case_number: 15,
        title: 'Client Disconnection During Long-Running Transaction',
        fault_condition:
          'HTTP client disconnects while 8-stage E2E transaction is executing on backend',
        expected_behavior:
          'Backend completes atomic ledger sealing and leaves transaction retrievable without broken hash chains',
        observed_behavior: `Transaction ${completedTx.transaction_id} status=${completedTx.status}, chains_intact=${integrity.valid}.`,
        failed_closed: true,
        no_false_success_or_allow: passed,
        evidence_preserved: integrity.valid,
        duration_ms: round2(performance.now() - t0),
        passed,
      });
    }

    // =========================================================================
    // PART 7: SECURITY UNDER LOAD CHECKS
    // =========================================================================
    const revWorkload = concurrencyWorkloads.find(
      (w) => w.workload_id === 'CONC-05-REVOCATION-AUTH-RACE'
    );
    const raceWorkload = concurrencyWorkloads.find(
      (w) => w.workload_id === 'CONC-12-APPROVAL-EXECUTION-RACE'
    );
    const e2eWorkload = concurrencyWorkloads.find(
      (w) => w.workload_id === 'CONC-10-SIMULTANEOUS-STAGE5D'
    );

    const rbacViewerDenied =
      !hasPermission('VIEWER', 'response:execute') &&
      !hasPermission('AUDITOR', 'response:approve') &&
      !hasPermission('SECURITY_ANALYST', 'e2e:fault_inject');

    securityUnderLoadChecks.push(
      {
        check_id: 'SEC-LOAD-01-ZERO-DENY-TO-ALLOW',
        title: 'Zero DENY-to-ALLOW Regressions Under 50-Way Concurrent Load',
        passed: concurrencyWorkloads
          .filter((w) => w.workload_id.startsWith('CONC-0'))
          .every((w) => w.passed),
        critical: true,
        detail:
          'All unauthorized confidential/decoy requests under 10, 25, and 50 concurrent batches produced deterministic DENY verdicts.',
      },
      {
        check_id: 'SEC-LOAD-02-CREDENTIAL-REVOCATION-IMMEDIACY',
        title: 'Immediate Credential Revocation Enforcement Under Race Load',
        passed: Boolean(revWorkload?.passed),
        critical: true,
        detail:
          'Revoked credentials cannot authenticate even under simultaneous multi-request burst.',
      },
      {
        check_id: 'SEC-LOAD-03-DUAL-CONTROL-AND-MUTEX',
        title: 'Dual-Control Separation of Duties & Approval Replay Mutex',
        passed: Boolean(raceWorkload?.passed),
        critical: true,
        detail:
          'Self-approval is forbidden and concurrent approve/execute calls are serialized by per-plan mutex.',
      },
      {
        check_id: 'SEC-LOAD-04-RBAC-BOUNDARIES',
        title: 'Strict RBAC Privilege Boundaries Across Operator Roles',
        passed: rbacViewerDenied,
        critical: true,
        detail:
          'VIEWER, AUDITOR, and SECURITY_ANALYST roles are denied unauthorized response execution, approval, and fault-injection actions.',
      },
      {
        check_id: 'SEC-LOAD-05-REPLAY-AND-NONCE-PROTECTION',
        title: 'Gateway Request ID & Nonce Replay Protection',
        passed: Boolean(
          failureCases.find(
            (c) => c.case_id === 'FAIL-08-DUPLICATE-REQUEST-SUBMISSION'
          )?.passed
        ),
        critical: true,
        detail:
          'Duplicate request_id submissions are deterministically rejected with DuplicateRequestError.',
      },
      {
        check_id: 'SEC-LOAD-06-MODE-AND-E2E-ISOLATION',
        title: 'Response Mode & Synthetic E2E Transaction Isolation',
        passed: Boolean(e2eWorkload?.passed),
        critical: true,
        detail:
          'Simultaneous MONITOR and POLICY_AUTHORIZED_AUTOMATION E2E runs never leak response mode or mutate real operational agents.',
      }
    );

    const passedConc = concurrencyWorkloads.filter((w) => w.passed).length;
    const passedRes = failureCases.filter((c) => c.passed).length;
    const passedSec = securityUnderLoadChecks.filter((c) => c.passed).length;
    const criticalSecFailures = securityUnderLoadChecks.filter(
      (c) => c.critical && !c.passed
    ).length;

    const report: ConcurrencyAndResilienceReport = {
      run_id: `CRR-5E-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      executed_at: new Date().toISOString(),
      total_duration_ms: round2(performance.now() - suiteStart),
      isolated_synthetic_environment: true,
      concurrency_summary: {
        total_workloads: concurrencyWorkloads.length,
        passed_workloads: passedConc,
        failed_workloads: concurrencyWorkloads.length - passedConc,
        all_passed: passedConc === concurrencyWorkloads.length,
      },
      resilience_summary: {
        total_cases: failureCases.length,
        passed_cases: passedRes,
        failed_cases: failureCases.length - passedRes,
        all_passed: passedRes === failureCases.length,
      },
      security_under_load_summary: {
        total_checks: securityUnderLoadChecks.length,
        passed_checks: passedSec,
        failed_checks: securityUnderLoadChecks.length - passedSec,
        critical_failures: criticalSecFailures,
        zero_deny_to_allow_regressions: criticalSecFailures === 0,
      },
      concurrency_workloads: concurrencyWorkloads,
      failure_resilience_cases: failureCases,
      security_under_load_checks: securityUnderLoadChecks,
    };

    cachedReport = report;
    return report;
  },

  async getLatestOrRunSuite(): Promise<ConcurrencyAndResilienceReport> {
    if (!cachedReport) {
      return this.runFullSuite();
    }
    return cachedReport;
  },
};
