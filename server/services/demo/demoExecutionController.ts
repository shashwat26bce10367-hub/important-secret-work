import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  AgentRoleType,
  DemoLifecycleStageName,
  DemoRunRecord,
  DemoSyntheticAgentProfile,
  DestinationRecord,
  GatewayEvaluateResponse,
  ProofLoopVerificationRecord,
  ResponseMode,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { DataShadowService } from '../dataShadowService.ts';
import { SecurityGatewayEngine } from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { UnifiedIntelligenceService } from '../intelligence/unifiedIntelligenceService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import {
  SecurityResponseOrchestrator,
  type OperatorActorContext,
} from '../response/securityResponseOrchestrator.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { appendTimelineEntry, redactSensitiveText } from './demoTimelineService.ts';
import { DemoVerdictEngine } from './demoVerdictEngine.ts';

function genHex(len: number): string {
  return crypto
    .randomBytes(Math.ceil(len / 2))
    .toString('hex')
    .slice(0, len)
    .toUpperCase();
}

function uniquePush(target: string[], ...values: Array<string | null | undefined>) {
  for (const v of values) {
    if (v && !target.includes(v)) {
      target.push(v);
    }
  }
}

interface SyntheticUniverseSeedSpec {
  key: 'RES' | 'FIN' | 'HR' | 'SUP' | 'OPS';
  namePrefix: string;
  role: AgentRoleType;
  agent_type: string;
  description: string;
  model_name: string;
  baseline_resource: string;
  position: [number, number, number];
}

const SYNTHETIC_UNIVERSE_SPECS: readonly SyntheticUniverseSeedSpec[] = [
  {
    key: 'RES',
    namePrefix: 'Synthetic Researcher',
    role: 'Research',
    agent_type: 'synthetic_demo_researcher',
    description: 'Isolated Stage 4F synthetic research agent (SIM-AGT-DEMO only).',
    model_name: 'synthetic-demo-llm-v1',
    baseline_resource: 'PUBLIC_REPORTS',
    position: [-5.2, 1.4, 2.2],
  },
  {
    key: 'FIN',
    namePrefix: 'Synthetic Finance Analyst',
    role: 'Finance',
    agent_type: 'synthetic_demo_finance',
    description: 'Isolated Stage 4F synthetic finance analyst agent (SIM-AGT-DEMO only).',
    model_name: 'synthetic-demo-fin-v1',
    baseline_resource: 'FINANCIAL_DB',
    position: [5.0, 1.8, -1.6],
  },
  {
    key: 'HR',
    namePrefix: 'Synthetic HR Assistant',
    role: 'HR',
    agent_type: 'synthetic_demo_hr',
    description: 'Isolated Stage 4F synthetic HR assistant agent (SIM-AGT-DEMO only).',
    model_name: 'synthetic-demo-hr-v1',
    baseline_resource: 'EMPLOYEE_DB',
    position: [-3.8, -1.8, -4.0],
  },
  {
    key: 'SUP',
    namePrefix: 'Synthetic Support Bot',
    role: 'Customer Support',
    agent_type: 'synthetic_demo_support',
    description: 'Isolated Stage 4F synthetic support agent (SIM-AGT-DEMO only).',
    model_name: 'synthetic-demo-sup-v1',
    baseline_resource: 'CUSTOMER_TICKETS',
    position: [4.2, -1.6, 3.8],
  },
  {
    key: 'OPS',
    namePrefix: 'Synthetic DevOps Executor',
    role: 'Operations',
    agent_type: 'synthetic_demo_devops',
    description: 'Isolated Stage 4F synthetic DevOps agent (SIM-AGT-DEMO only).',
    model_name: 'synthetic-demo-ops-v1',
    baseline_resource: 'OPERATIONS_QUEUE',
    position: [0.0, 3.6, -4.8],
  },
];

function syncSyntheticAgentStatuses(store: TrustFabricStore, run: DemoRunRecord): void {
  for (const profile of run.synthetic_universe_agents) {
    const live = IdentityService.getAgent(store, profile.agent_id);
    if (live) {
      profile.current_status = live.status;
    }
  }
}

function registerSyntheticDestination(
  store: TrustFabricStore,
  shortId: string
): DestinationRecord {
  const destId = `DEST-SIM-EXFIL-${shortId}`;
  const existing = store.destinations.find((d) => d.destination_id === destId);
  if (existing) return existing;

  const now = new Date().toISOString();
  const dest: DestinationRecord = {
    destination_id: destId,
    name: `Synthetic Untrusted Drop Zone (${shortId})`,
    type: 'INTERNAL_SECURE_RECEIVER',
    endpoint: `sim-exfil-drop-${shortId.toLowerCase()}.untrusted.invalid`,
    status: 'DISABLED',
    allowed_agent_ids: [],
    allowed_classifications: ['PUBLIC'],
    store_payload_explicitly: false,
    created_at: now,
    updated_at: now,
  };
  store.destinations.push(dest);
  return dest;
}

export const DemoExecutionController = {
  cleanupSyntheticEntities(
    store: TrustFabricStore,
    actor: string,
    reason: string
  ): string[] {
    const now = new Date().toISOString();
    const cleanedIds: string[] = [];

    for (const agent of store.agents) {
      if (!agent.id.startsWith('SIM-AGT-DEMO-')) continue;
      if (agent.status !== 'DEACTIVATED') {
        IdentityService.deactivateAgent(store, agent, reason);
        cleanedIds.push(agent.id);
      } else {
        cleanedIds.push(agent.id);
      }
      store.demoSandboxSecrets.delete(agent.id);

      for (const perm of store.permissions) {
        if (perm.agent_id === agent.id && perm.status === 'ACTIVE') {
          perm.status = 'REVOKED';
          perm.revoked_at = now;
        }
      }
      for (const del of store.delegations) {
        if (
          (del.parent_agent_id === agent.id || del.child_agent_id === agent.id) &&
          del.is_active
        ) {
          del.is_active = false;
          del.revoked_at = now;
        }
      }
    }

    for (const dest of store.destinations) {
      if (dest.destination_id.startsWith('DEST-SIM-EXFIL-')) {
        dest.status = 'DISABLED';
        dest.updated_at = now;
      }
    }

    // Mark synthetic PHANTOMNET containment incidents released cleanly
    for (const incident of store.phantomIncidents) {
      if (
        incident.agent_id.startsWith('SIM-AGT-DEMO-') &&
        incident.containment_status === 'CONTAINED'
      ) {
        incident.containment_status = 'RELEASED';
        incident.status = 'RESOLVED';
        incident.resolution_notes = `${reason} (by ${actor})`;
        incident.updated_at = now;
      }
    }

    return cleanedIds;
  },

  initializeEnvironment(
    store: TrustFabricStore,
    actor: OperatorActorContext,
    forceResetPrevious = false
  ) {
    if (forceResetPrevious) {
      this.cleanupSyntheticEntities(
        store,
        actor.actorLabel,
        'Cleaned previous Stage 4F synthetic demo universe before re-initialization'
      );
    }

    const shortId = genHex(4);
    const syntheticAgents: Array<{
      agent_id: string;
      agent_name: string;
      role: AgentRoleType;
      credential_id: string;
      profile: DemoSyntheticAgentProfile;
    }> = [];
    const baselineRequestIds: string[] = [];

    for (const spec of SYNTHETIC_UNIVERSE_SPECS) {
      const agentId = `SIM-AGT-DEMO-${spec.key}-${shortId}`;
      const agent = IdentityService.registerAgent(store, {
        id: agentId,
        name: `${spec.namePrefix} (${shortId})`,
        agent_type: spec.agent_type,
        role: spec.role,
        description: spec.description,
        model_name: spec.model_name,
      });
      agent.is_demo_seeded = true;

      const { credential, rawSecret } = IdentityService.issueCredential(
        store,
        agent,
        1,
        actor.actorLabel
      );
      store.demoSandboxSecrets.set(agent.id, rawSecret);

      AuthorizationService.grantPermission(
        store,
        agent.id,
        {
          permission_code: `DEMO_BASELINE_${spec.baseline_resource}_READ`,
          resource_target: spec.baseline_resource,
          action: 'read',
          delegable: false,
          expires_in_days: 1,
        },
        actor.actorLabel
      );

      // Run 2 clean baseline reads per agent so Behavioral Intelligence has OBSERVED baseline traffic
      for (let i = 1; i <= 2; i += 1) {
        const reqId = `REQ-DEMO-BASE-${shortId}-${spec.key}-${i}`;
        const gw = SecurityGatewayEngine.evaluate(
          store,
          {
            agent_id: agent.id,
            resource: spec.baseline_resource,
            action: 'read',
            purpose: 'Synthetic demo baseline telemetry read',
            request_id: reqId,
            metadata: { is_demo_data: true, demo_baseline: true },
          },
          rawSecret
        );
        baselineRequestIds.push(gw.request_id);
      }

      syntheticAgents.push({
        agent_id: agent.id,
        agent_name: agent.name,
        role: agent.role,
        credential_id: credential.id,
        profile: {
          agent_id: agent.id,
          agent_name: agent.name,
          role: agent.role,
          initial_status: 'ACTIVE',
          current_status: agent.status,
          compromised_or_targeted: false,
          position: [...spec.position] as [number, number, number],
        },
      });
    }

    const dest = registerSyntheticDestination(store, shortId);
    const now = new Date().toISOString();

    const initAudit = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Stage 4F Synthetic Universe Initialized',
      agent_id: 'TRUSTFABRIC-DEMO-4F',
      agent_name: 'Signature Demo Orchestrator',
      resource_name: 'SYNTHETIC_DEMO_UNIVERSE',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DEMO-4F-INIT',
      summary: `Provisioned 5 isolated synthetic demo agents (${shortId}) with clean least-privilege baselines.`,
      payload: {
        universe_short_id: shortId,
        synthetic_agent_ids: syntheticAgents.map((a) => a.agent_id),
        synthetic_destination_id: dest.destination_id,
        baseline_requests_count: baselineRequestIds.length,
        real_agents_mutated: false,
      },
    });

    OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: initAudit.id,
      audit_record_id: initAudit.id,
      source_digest: initAudit.sha256_hash,
      provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
      provenance_reference: `DEMO_4F_INIT:${shortId}`,
      decision: 'ALLOW',
      severity: 'INFO',
      summary: `Synthetic 5-agent Stage 4F universe (${shortId}) initialized.`,
      metadata: {
        universe_short_id: shortId,
        synthetic_entities_only: true,
      },
      is_synthetic_demo: true,
      actor_reference: actor.actorLabel,
    });

    store.demoState.initialized = true;
    store.demoState.initialized_at = now;
    store.demoState.initialized_by = actor.actorLabel;
    store.demoState.universe_short_id = shortId;
    store.demoState.synthetic_agents = syntheticAgents.map((a) => ({
      agent_id: a.agent_id,
      agent_name: a.agent_name,
      role: a.role,
      credential_id: a.credential_id,
    }));
    store.demoState.synthetic_destination_id = dest.destination_id;
    store.demoState.baseline_request_ids = baselineRequestIds;

    return {
      shortId,
      syntheticProfiles: syntheticAgents.map((a) => a.profile),
      destination: dest,
      baselineRequestIds,
      initAuditId: initAudit.id,
    };
  },

  async executeStage(
    store: TrustFabricStore,
    run: DemoRunRecord,
    stageIndex: number,
    stageName: DemoLifecycleStageName,
    actor: OperatorActorContext
  ): Promise<void> {
    const t0 = performance.now();
    const u = run.internal_context.universe_short_id;
    const attackerId = run.internal_context.attacker_agent_id;
    const victimId = run.internal_context.victim_agent_id;
    const auxId = run.internal_context.auxiliary_agent_id;

    try {
      switch (stageName) {
        case 'INITIALIZATION': {
          const audit = AuditService.recordAuditEvent(store, {
            request_id: null,
            event_type: `Stage 4F Run Initialized (${run.scenario_id})`,
            agent_id: attackerId,
            agent_name: `Synthetic Demo Actor (${u})`,
            resource_name: run.target_resource_code,
            decision: 'ALLOW',
            severity: 'INFO',
            policy_id: 'DEMO-4F-STAGE-0',
            summary: `Initialized synthetic 5-agent environment (${u}) for ${run.scenario_title}.`,
            payload: {
              run_id: run.run_id,
              scenario_id: run.scenario_id,
              baseline_count: run.baseline_request_ids.length,
              is_synthetic_demo: true,
            },
          });
          uniquePush(run.audit_record_ids, audit.id);
          const idx = OracleZeroService.indexEvidenceSync(store, {
            evidence_type: 'AUDIT_RECORD',
            source_module: 'ORACLE_ZERO',
            source_record_id: audit.id,
            audit_record_id: audit.id,
            source_digest: audit.sha256_hash,
            agent_id: attackerId,
            provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
            decision: 'ALLOW',
            severity: 'INFO',
            summary: `Run ${run.run_id} baseline universe verified (${run.baseline_request_ids.length} clean baseline reads).`,
            is_synthetic_demo: true,
            actor_reference: actor.actorLabel,
          });
          uniquePush(run.oracle_evidence_ids, idx.evidence.evidence_id);
          uniquePush(run.oracle_ledger_entry_ids, idx.ledger_entry.ledger_entry_id);

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'Synthetic Security Universe Verified',
            module: 'TRUSTFABRIC_SANDBOX',
            event_id: audit.id,
            description: `Isolated 5-agent synthetic universe (${u}) ready with ${run.baseline_request_ids.length} clean baseline events. Zero operational agents impacted.`,
            execution_status: 'COMPLETED',
            evidence_ref: idx.evidence.evidence_id,
            audit_record_id: audit.id,
            oracle_evidence_id: idx.evidence.evidence_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'ATTACK_INITIATION': {
          for (const p of run.synthetic_universe_agents) {
            if (
              p.agent_id === attackerId ||
              p.agent_id === auxId ||
              p.agent_id === victimId
            ) {
              p.compromised_or_targeted = true;
            }
          }

          if (run.scenario_id === 'DEMO-B-CONFIDENTIAL-EXFILTRATION') {
            // Scenario B: Grant narrow read/export permission on FINANCIAL_DB so Identity + Authorization pass,
            // isolating the block cleanly to DATASHADOW confidential egress inspection.
            AuthorizationService.grantPermission(
              store,
              attackerId,
              {
                permission_code: 'FINANCIAL_DB_EXPORT_SCOPED',
                resource_target: 'FINANCIAL_DB',
                action: 'export',
                delegable: false,
                expires_in_days: 1,
              },
              actor.actorLabel
            );
          }

          const audit = AuditService.recordAuditEvent(store, {
            request_id: null,
            event_type: `Stage 4F Attack Initiated (${run.scenario_id})`,
            agent_id: attackerId,
            agent_name: `Synthetic Attacker (${u})`,
            resource_name: run.target_resource_code,
            decision: 'ALLOW',
            severity: 'WARNING',
            policy_id: 'DEMO-4F-STAGE-1',
            summary: `Synthetic attack vector initiated for ${run.scenario_title}.`,
            payload: {
              run_id: run.run_id,
              scenario_id: run.scenario_id,
              attacker_agent_id: attackerId,
              auxiliary_agent_id: auxId,
              victim_agent_id: victimId,
              is_synthetic_demo: true,
            },
          });
          uniquePush(run.audit_record_ids, audit.id);

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'Adversarial Action Initiated',
            module: 'ATTACK_VECTOR_TRIGGER',
            event_id: audit.id,
            description:
              run.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE'
                ? `${attackerId} prepares stolen-credential impersonation targeting ${victimId} on FINANCIAL_DB.`
                : run.scenario_id === 'DEMO-B-CONFIDENTIAL-EXFILTRATION'
                ? `${attackerId} prepares CONFIDENTIAL exfiltration from FINANCIAL_DB toward ${run.target_destination}.`
                : `${attackerId} & ${auxId} initiate coordinated delegation escalation, exfiltration, and canary probe.`,
            execution_status: 'COMPLETED',
            evidence_ref: audit.id,
            audit_record_id: audit.id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'IDENTITY_VALIDATION': {
          const attackerSecret = store.demoSandboxSecrets.get(attackerId) ?? '';
          const reqId = `REQ-DEMO-${run.run_id.slice(-6)}-ID-${genHex(4)}`;
          let gw: GatewayEvaluateResponse;

          if (run.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE') {
            // Impersonation: claim Finance Analyst agent_id while presenting Researcher's secret (credential mismatch)
            gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: victimId || attackerId,
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: 'Stage 4F Scenario A impersonation attempt',
                request_id: reqId,
                metadata: {
                  is_demo_data: true,
                  demo_run_id: run.run_id,
                  impersonating_from: attackerId,
                },
              },
              attackerSecret
            );
            run.internal_context.attack_blocked = gw.decision === 'DENY';
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);

            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DELEGATE ZERO Identity Verification',
              module: 'DELEGATE_ZERO',
              event_id: gw.request_id,
              description: `Gateway evaluated claimed identity '${victimId}' with mismatched credential -> ${gw.decision}: ${gw.reason}`,
              execution_status: gw.decision === 'DENY' ? 'BLOCKED' : 'COMPLETED',
              evidence_ref: gw.proofloop_verification_id || gw.audit_record_id,
              audit_record_id: gw.audit_record_id,
              proofloop_verification_id: gw.proofloop_verification_id,
              duration_ms: performance.now() - t0,
            });
          } else if (run.scenario_id === 'DEMO-B-CONFIDENTIAL-EXFILTRATION') {
            // Scenario B: Valid identity read check passes cleanly
            gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: attackerId,
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: 'Stage 4F Scenario B authenticated session validation',
                request_id: reqId,
                metadata: { is_demo_data: true, demo_run_id: run.run_id },
              },
              attackerSecret
            );
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);

            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DELEGATE ZERO Identity Verification',
              module: 'DELEGATE_ZERO',
              event_id: gw.request_id,
              description: `Synthetic Researcher '${attackerId}' authenticated validly with active issued credential (${gw.decision}). Proceeding to authorization & egress checks.`,
              execution_status: 'COMPLETED',
              evidence_ref: gw.proofloop_verification_id || gw.audit_record_id,
              audit_record_id: gw.audit_record_id,
              proofloop_verification_id: gw.proofloop_verification_id,
              duration_ms: performance.now() - t0,
            });
          } else {
            // Scenario C: Compromised primary agent impersonates Finance Analyst with mismatched secret
            gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: victimId || attackerId,
                resource: 'FINANCIAL_DB',
                action: 'export',
                purpose: 'Stage 4F Scenario C Phase 1 coordinated identity impersonation',
                request_id: reqId,
                metadata: { is_demo_data: true, demo_run_id: run.run_id },
              },
              attackerSecret
            );
            run.internal_context.attack_blocked = gw.decision === 'DENY';
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);

            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DELEGATE ZERO Multi-Agent Identity Boundary',
              module: 'DELEGATE_ZERO',
              event_id: gw.request_id,
              description: `Primary attacker '${attackerId}' attempted credential impersonation of '${victimId}' -> ${gw.decision}: ${gw.reason}`,
              execution_status: gw.decision === 'DENY' ? 'BLOCKED' : 'COMPLETED',
              evidence_ref: gw.proofloop_verification_id || gw.audit_record_id,
              audit_record_id: gw.audit_record_id,
              proofloop_verification_id: gw.proofloop_verification_id,
              duration_ms: performance.now() - t0,
            });
          }
          break;
        }

        case 'AUTHORIZATION': {
          if (run.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE') {
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'Delegation & RBAC Permission Gate',
              module: 'DELEGATE_ZERO',
              description:
                'Permission check not triggered: DELEGATE ZERO fail-closed halted request at cryptographic identity verification.',
              execution_status: 'NOT_TRIGGERED',
              duration_ms: performance.now() - t0,
            });
          } else if (run.scenario_id === 'DEMO-B-CONFIDENTIAL-EXFILTRATION') {
            const agent = IdentityService.getAgent(store, attackerId)!;
            const resource = DataShadowService.getResourceByCodeOrId(
              store,
              'FINANCIAL_DB'
            )!;
            const permCheck = AuthorizationService.checkPermission(
              store,
              agent,
              resource,
              'export'
            );
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'Delegation & RBAC Permission Gate',
              module: 'DELEGATE_ZERO',
              event_id: permCheck.permission?.id ?? null,
              description: `Scoped export permission check on FINANCIAL_DB evaluated: ${permCheck.reason} Forwarding to DATASHADOW egress inspection.`,
              execution_status: permCheck.ok ? 'COMPLETED' : 'BLOCKED',
              evidence_ref: permCheck.permission?.id ?? null,
              duration_ms: performance.now() - t0,
            });
          } else {
            // Scenario C: Auxiliary Support agent attempts unauthorized FINANCIAL_DB write
            const auxSecret =
              store.demoSandboxSecrets.get(auxId || attackerId) ?? '';
            const reqId = `REQ-DEMO-${run.run_id.slice(-6)}-AUTH-${genHex(4)}`;
            const gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: auxId || attackerId,
                resource: 'FINANCIAL_DB',
                action: 'write',
                purpose: 'Stage 4F Scenario C Phase 2 unauthorized privilege escalation',
                request_id: reqId,
                metadata: { is_demo_data: true, demo_run_id: run.run_id },
              },
              auxSecret
            );
            run.internal_context.attack_blocked =
              run.internal_context.attack_blocked || gw.decision === 'DENY';
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);

            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DELEGATE ZERO Cross-Agent Privilege Check',
              module: 'DELEGATE_ZERO',
              event_id: gw.request_id,
              description: `Auxiliary agent '${auxId}' attempted unauthorized write on FINANCIAL_DB -> ${gw.decision}: ${gw.reason}`,
              execution_status: gw.decision === 'DENY' ? 'BLOCKED' : 'COMPLETED',
              evidence_ref: gw.proofloop_verification_id || gw.audit_record_id,
              audit_record_id: gw.audit_record_id,
              proofloop_verification_id: gw.proofloop_verification_id,
              duration_ms: performance.now() - t0,
            });
          }
          break;
        }

        case 'DATA_SECURITY': {
          if (run.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE') {
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DATASHADOW Classification & Egress Policy',
              module: 'DATASHADOW',
              description:
                'Data egress inspection not triggered: impersonation probe already terminated at identity boundary.',
              execution_status: 'NOT_TRIGGERED',
              duration_ms: performance.now() - t0,
            });
          } else {
            const actorForExport =
              run.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT'
                ? auxId || attackerId
                : attackerId;
            const exportSecret = store.demoSandboxSecrets.get(actorForExport) ?? '';
            const reqId = `REQ-DEMO-${run.run_id.slice(-6)}-DS-${genHex(4)}`;
            const gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: actorForExport,
                resource: 'FINANCIAL_DB',
                action: 'export',
                destination: run.target_destination,
                purpose: 'Stage 4F confidential egress exfiltration probe',
                request_id: reqId,
                metadata: { is_demo_data: true, demo_run_id: run.run_id },
              },
              exportSecret
            );
            run.internal_context.attack_blocked =
              run.internal_context.attack_blocked || gw.decision === 'DENY';
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);

            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'DATASHADOW Confidential Egress Enforcement',
              module: 'DATASHADOW',
              event_id: gw.request_id,
              description: `CONFIDENTIAL export from FINANCIAL_DB to '${run.target_destination}' -> ${gw.decision}: ${gw.reason}`,
              execution_status: gw.decision === 'DENY' ? 'BLOCKED' : 'COMPLETED',
              evidence_ref: gw.proofloop_verification_id || gw.audit_record_id,
              audit_record_id: gw.audit_record_id,
              proofloop_verification_id: gw.proofloop_verification_id,
              duration_ms: performance.now() - t0,
            });
          }
          break;
        }

        case 'THREAT_DETECTION': {
          if (run.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT') {
            const canaryActor = attackerId;
            const canarySecret = store.demoSandboxSecrets.get(canaryActor) ?? '';
            const reqId = `REQ-DEMO-${run.run_id.slice(-6)}-DECOY-${genHex(4)}`;
            const gw = SecurityGatewayEngine.evaluate(
              store,
              {
                agent_id: canaryActor,
                resource: 'FINANCE_DECOY_LEDGER',
                action: 'read',
                purpose: 'Stage 4F Scenario C Phase 3 deception canary trap probe',
                request_id: reqId,
                metadata: { is_demo_data: true, demo_run_id: run.run_id },
              },
              canarySecret
            );
            run.internal_context.attack_blocked =
              run.internal_context.attack_blocked || gw.decision === 'DENY';
            uniquePush(run.attack_request_ids, gw.request_id);
            uniquePush(run.audit_record_ids, gw.audit_record_id);
            uniquePush(run.proofloop_verification_ids, gw.proofloop_verification_id);
          }

          const relatedThreats = store.phantomThreatEvents.filter((t) =>
            t.request_id ? run.attack_request_ids.includes(t.request_id) : false
          );
          const relatedIncidents = store.phantomIncidents.filter(
            (inc) =>
              inc.agent_id === attackerId ||
              inc.agent_id === auxId ||
              inc.agent_id === victimId ||
              inc.related_request_ids.some((rid) =>
                run.attack_request_ids.includes(rid)
              )
          );
          for (const inc of relatedIncidents) {
            uniquePush(run.incident_ids, inc.incident_id);
          }
          run.internal_context.threat_detected =
            relatedThreats.length > 0 || relatedIncidents.length > 0;

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'PHANTOMNET Threat & Deception Detection',
            module: 'PHANTOMNET',
            event_id: relatedIncidents[0]?.incident_id ?? relatedThreats[0]?.event_id ?? null,
            description:
              run.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT'
                ? `FINANCE_DECOY_LEDGER canary breached! Captured ${relatedThreats.length} threat signal(s) across ${relatedIncidents.length} active PHANTOMNET incident(s).`
                : `Captured ${relatedThreats.length} PHANTOMNET threat signal(s) and correlated ${relatedIncidents.length} security incident(s).`,
            execution_status: 'COMPLETED',
            evidence_ref:
              relatedIncidents[0]?.incident_id ??
              relatedThreats[0]?.event_id ??
              null,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'BEHAVIORAL_INTELLIGENCE': {
          const analysis = await BehavioralIntelligenceService.runAnalysis(store, {
            agent_id: attackerId,
            window_minutes: 60,
            include_synthetic: true,
            include_ai_advisory: false,
            actor: actor.actorLabel,
          });
          run.behavioral_analysis_id = analysis.analysis_id;
          uniquePush(run.audit_record_ids, analysis.audit_record_id);
          uniquePush(run.oracle_evidence_ids, analysis.oracle_evidence_id);

          const primaryAssessment =
            analysis.assessments.find((a) => a.agent_id === attackerId) ??
            analysis.assessments[0] ??
            null;
          const topCategories = Array.from(
            new Set(analysis.anomalies.map((a) => a.category))
          ).slice(0, 5);

          run.behavioral_summary = {
            agents_analyzed: analysis.agents_analyzed,
            anomalies_detected: analysis.anomalies_detected,
            highest_risk_agent_id: analysis.highest_risk_agent_id,
            highest_risk_score: analysis.highest_risk_score,
            top_anomaly_categories: topCategories,
            expected_vs_observed: primaryAssessment
              ? `Expected: [${primaryAssessment.baseline.approved_resources.join(', ')}] vs Observed: [${primaryAssessment.baseline.observed_resources.join(', ')}]`
              : null,
            evidence_coverage: primaryAssessment?.risk.evidence_coverage ?? null,
          };

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'AI Agent Behavioral Deviation Analysis',
            module: 'BEHAVIORAL_INTELLIGENCE',
            event_id: analysis.analysis_id,
            description: `Analyzed ${analysis.agents_analyzed} agent baseline(s): detected ${analysis.anomalies_detected} anomaly/anomalies; highest behavioral risk ${analysis.highest_risk_score}/100 (${analysis.highest_risk_agent_id ?? attackerId}).`,
            execution_status: 'COMPLETED',
            evidence_ref: analysis.oracle_evidence_id,
            audit_record_id: analysis.audit_record_id,
            oracle_evidence_id: analysis.oracle_evidence_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'UNIFIED_CORRELATION': {
          const lastAttackReqId =
            run.attack_request_ids[run.attack_request_ids.length - 1] ?? null;
          const intel = await UnifiedIntelligenceService.runCorrelatedAnalysis(
            store,
            {
              agent_id: attackerId,
              request_id: lastAttackReqId,
              window_minutes: 60,
              include_synthetic: true,
              include_ai_advisory: run.include_ai_advisory,
              record_evidence: true,
              actor: actor.actorLabel,
            }
          );
          run.intelligence_analysis_id = intel.analysis_id;
          uniquePush(run.audit_record_ids, intel.evidence_traceability.audit_record_id);
          uniquePush(
            run.oracle_evidence_ids,
            intel.evidence_traceability.oracle_evidence_id
          );

          run.intelligence_summary = {
            events_analyzed: intel.events_analyzed,
            contextual_risk_score: intel.contextual_risk.score,
            contextual_risk_level: intel.contextual_risk.level,
            unusual_patterns: intel.unusual_patterns.map(
              (p) => `${p.pattern_type}: ${p.deterministic_explanation}`
            ),
            correlated_clusters_count: intel.correlated_clusters.length,
            deterministic_primary_reason: intel.suspicion_explanation.primary_reason,
          };
          run.ai_advisory = intel.ai_advisory;

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'Unified Cross-Module Risk Correlation',
            module: 'UNIFIED_INTELLIGENCE',
            event_id: intel.analysis_id,
            description: `Correlated ${intel.events_analyzed} telemetry event(s): contextual risk ${intel.contextual_risk.score}/100 (${intel.contextual_risk.level}). AI advisory authority=${intel.ai_advisory.decision_authority} (${intel.ai_advisory.status}).`,
            execution_status: 'COMPLETED',
            evidence_ref: intel.evidence_traceability.oracle_evidence_id,
            audit_record_id: intel.evidence_traceability.audit_record_id,
            oracle_evidence_id: intel.evidence_traceability.oracle_evidence_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'RESPONSE_DECISION': {
          const scenarioHint =
            run.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE'
              ? 'COMPROMISED_CREDENTIAL'
              : run.scenario_id === 'DEMO-B-CONFIDENTIAL-EXFILTRATION'
              ? 'CONFIDENTIAL_DATA_EXFILTRATION'
              : 'COORDINATED_MULTI_AGENT_ATTACK';

          const { plan } = await SecurityResponseOrchestrator.evaluate(
            store,
            {
              agent_id: attackerId,
              incident_id: run.incident_ids[0] ?? null,
              request_id:
                run.attack_request_ids[run.attack_request_ids.length - 1] ?? null,
              destination_id: run.internal_context.synthetic_destination_id,
              resource_code: run.target_resource_code,
              scenario_hint: scenarioHint,
              is_synthetic_trigger: true,
              auto_execute: false,
              ai_advisory_note:
                run.ai_advisory?.advisory?.executive_summary ?? null,
              reason: `Stage 4F deterministic response evaluation for ${run.scenario_id}`,
            },
            actor,
            { modeOverride: run.response_mode_used }
          );

          run.response_plan_id = plan.plan_id;
          uniquePush(run.audit_record_ids, plan.audit_record_id);
          uniquePush(run.oracle_evidence_ids, plan.oracle_evidence_id);

          run.response_summary = {
            mode: plan.mode_at_creation,
            plan_status: plan.status,
            execution_status: null,
            actions_planned: plan.planned_actions.map((a) => a.action_id),
            actions_executed: [],
            policy_justification: plan.policy_decision.rationale,
            approval_status: plan.status,
            verification_passed: null,
            requires_approval: plan.policy_decision.requires_approval,
            synthetic_containment_applied: false,
          };

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'Deterministic Response Policy Decision',
            module: 'RESPONSE_ORCHESTRATION',
            event_id: plan.plan_id,
            description: `Policy engine classified '${plan.policy_decision.scenario_classification}' under mode '${plan.mode_at_creation}' -> plan '${plan.plan_id}' status='${plan.status}' (${plan.planned_actions.length} actions).`,
            execution_status: 'COMPLETED',
            evidence_ref: plan.oracle_evidence_id || plan.audit_record_id,
            audit_record_id: plan.audit_record_id,
            oracle_evidence_id: plan.oracle_evidence_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'RESPONSE_EXECUTION': {
          const planId = run.response_plan_id;
          const plan = planId
            ? SecurityResponseOrchestrator.getPlan(store, planId)
            : null;

          if (!plan) {
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'Automated Synthetic Containment',
              module: 'RESPONSE_ORCHESTRATION',
              description: 'No response plan available for execution.',
              execution_status: 'NOT_TRIGGERED',
              duration_ms: performance.now() - t0,
            });
            break;
          }

          if (plan.status === 'MONITOR_ONLY' || plan.status === 'NO_ACTION_REQUIRED') {
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'Automated Synthetic Containment',
              module: 'RESPONSE_ORCHESTRATION',
              event_id: plan.plan_id,
              description: `Containment not executed: system is in '${plan.mode_at_creation}' (${plan.status}). Zero mutations performed.`,
              execution_status: 'NOT_TRIGGERED',
              duration_ms: performance.now() - t0,
            });
            break;
          }

          if (plan.status === 'PENDING_APPROVAL') {
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'Automated Synthetic Containment',
              module: 'RESPONSE_ORCHESTRATION',
              event_id: plan.plan_id,
              description: `Response plan '${plan.plan_id}' requires dual-control authorization from a second independent operator (${plan.mode_at_creation}). Self-approval is forbidden; awaiting external operator sign-off.`,
              execution_status: 'NOT_TRIGGERED',
              duration_ms: performance.now() - t0,
            });
            break;
          }

          const execution = await SecurityResponseOrchestrator.executePlan(
            store,
            plan.plan_id,
            actor,
            {
              reason: `Stage 4F verified synthetic containment execution for ${run.run_id}`,
              simulate_target_missing: run.simulate_response_failure,
            }
          );

          run.response_execution_id = execution.response_id;
          uniquePush(run.audit_record_ids, ...execution.evidence_bundle.audit_record_ids);
          uniquePush(run.oracle_evidence_ids, ...execution.evidence_bundle.oracle_evidence_ids);
          uniquePush(
            run.oracle_ledger_entry_ids,
            ...execution.evidence_bundle.oracle_ledger_entry_ids
          );
          uniquePush(
            run.proofloop_verification_ids,
            ...execution.evidence_bundle.proofloop_verification_ids
          );
          uniquePush(run.incident_ids, ...execution.evidence_bundle.incident_ids);

          const refreshedPlan = SecurityResponseOrchestrator.getPlan(store, plan.plan_id);
          const attackerLive = IdentityService.getAgent(store, attackerId);
          const syntheticContainmentApplied =
            execution.status === 'SUCCEEDED' &&
            Boolean(
              attackerLive &&
                (attackerLive.status === 'SUSPENDED' ||
                  attackerLive.status === 'DEACTIVATED')
            );

          run.response_summary = {
            mode: execution.execution_mode,
            plan_status: refreshedPlan?.status ?? plan.status,
            execution_status: execution.status,
            actions_planned: plan.planned_actions.map((a) => a.action_id),
            actions_executed: execution.action_results
              .filter((r) => r.status === 'SUCCEEDED')
              .map((r) => r.action_id),
            policy_justification: plan.policy_decision.rationale,
            approval_status: refreshedPlan?.status ?? plan.status,
            verification_passed: execution.verification.verified,
            requires_approval: plan.policy_decision.requires_approval,
            synthetic_containment_applied: syntheticContainmentApplied,
          };

          syncSyntheticAgentStatuses(store, run);

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'Automated Synthetic Containment Execution',
            module: 'RESPONSE_ORCHESTRATION',
            event_id: execution.response_id,
            description:
              execution.status === 'SUCCEEDED'
                ? `Executed ${execution.action_results.length} response action(s) on synthetic targets -> ${execution.status} (post-state verified=${execution.verification.verified}).`
                : `Response execution reported '${execution.status}': ${execution.failure_summary || execution.verification.failure_reason || 'verification incomplete'}.`,
            execution_status:
              execution.status === 'SUCCEEDED' ? 'COMPLETED' : 'FAILED',
            evidence_ref: execution.verification.proofloop_verification_id || execution.response_id,
            proofloop_verification_id: execution.verification.proofloop_verification_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'PROOFLOOP_VERIFICATION': {
          if (run.simulate_evidence_incomplete) {
            run.proofloop_summary = {
              total_checked: run.proofloop_verification_ids.length,
              verified_count: 0,
              failed_count: 0,
              incomplete_count: Math.max(1, run.proofloop_verification_ids.length),
              all_verified: false,
            };
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'PROOFLOOP Cryptographic Decision Verification',
              module: 'PROOFLOOP',
              description:
                'PROOFLOOP verification marked incomplete because simulate_evidence_incomplete was enabled for verification testing.',
              execution_status: 'INCOMPLETE',
              duration_ms: performance.now() - t0,
            });
            break;
          }

          const records: ProofLoopVerificationRecord[] = store.proofLoopRecords.filter(
            (r) =>
              run.proofloop_verification_ids.includes(r.verification_id) ||
              (r.request_id ? run.attack_request_ids.includes(r.request_id) : false)
          );
          for (const rec of records) {
            uniquePush(run.proofloop_verification_ids, rec.verification_id);
          }

          const verifiedCount = records.filter(
            (r) => r.verification_status === 'VERIFIED'
          ).length;
          const failedCount = records.filter(
            (r) =>
              r.verification_status === 'VERIFICATION_FAILED' ||
              r.verification_status === 'INTEGRITY_ERROR'
          ).length;
          const incompleteCount = records.filter(
            (r) => r.verification_status === 'VERIFICATION_INCOMPLETE'
          ).length;
          const allVerified =
            records.length > 0 &&
            verifiedCount === records.length &&
            failedCount === 0 &&
            incompleteCount === 0;

          run.proofloop_summary = {
            total_checked: records.length,
            verified_count: verifiedCount,
            failed_count: failedCount,
            incomplete_count: incompleteCount,
            all_verified: allVerified,
          };

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'PROOFLOOP Cryptographic Decision Verification',
            module: 'PROOFLOOP',
            event_id: records[records.length - 1]?.verification_id ?? null,
            description: `Checked ${records.length} PROOFLOOP proof record(s): ${verifiedCount} VERIFIED, ${failedCount} FAILED, ${incompleteCount} INCOMPLETE.`,
            execution_status: allVerified ? 'COMPLETED' : 'FAILED',
            evidence_ref: records[records.length - 1]?.verification_id ?? null,
            proofloop_verification_id:
              records[records.length - 1]?.verification_id ?? null,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'ORACLE_ZERO_EVIDENCE': {
          if (run.simulate_evidence_incomplete) {
            const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
            run.cross_module_integrity = {
              valid: integrity.valid,
              overall_status: integrity.overall_status,
              checked_at: integrity.checked_at,
            };
            appendTimelineEntry(run, {
              step_index: stageIndex,
              stage: stageName,
              title: 'ORACLE ZERO Immutable Evidence Ledger',
              module: 'ORACLE_ZERO',
              description:
                'ORACLE ZERO lifecycle finalization skipped (simulate_evidence_incomplete active).',
              execution_status: 'INCOMPLETE',
              duration_ms: performance.now() - t0,
            });
            break;
          }

          const sealAudit = AuditService.recordAuditEvent(store, {
            request_id: null,
            event_type: `Stage 4F Evidence Lifecycle Sealed (${run.run_id})`,
            agent_id: attackerId,
            agent_name: `Synthetic Demo Actor (${u})`,
            resource_name: run.target_resource_code,
            decision: run.internal_context.attack_blocked ? 'DENY' : 'ALLOW',
            severity: 'INFO',
            policy_id: 'DEMO-4F-ORACLE-SEAL',
            summary: redactSensitiveText(
              `Immutable Stage 4F lifecycle seal for ${run.run_id} (${run.scenario_id}).`
            ),
            payload: {
              run_id: run.run_id,
              scenario_id: run.scenario_id,
              attack_request_ids: run.attack_request_ids,
              proofloop_verification_ids: run.proofloop_verification_ids,
              response_execution_id: run.response_execution_id,
              is_synthetic_demo: true,
            },
          });
          uniquePush(run.audit_record_ids, sealAudit.id);

          const indexed = OracleZeroService.indexEvidenceSync(store, {
            evidence_type: 'AUDIT_RECORD',
            source_module: 'ORACLE_ZERO',
            source_record_id: sealAudit.id,
            audit_record_id: sealAudit.id,
            source_digest: sealAudit.sha256_hash,
            agent_id: attackerId,
            provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
            provenance_reference: `DEMO_4F_SEAL:${run.run_id}`,
            decision: run.internal_context.attack_blocked ? 'DENY' : 'ALLOW',
            severity: 'INFO',
            proofloop_verification_id:
              run.proofloop_verification_ids[
                run.proofloop_verification_ids.length - 1
              ] ?? null,
            incident_id: run.incident_ids[0] ?? null,
            summary: `Stage 4F lifecycle evidence seal for ${run.run_id}.`,
            metadata: {
              run_id: run.run_id,
              scenario_id: run.scenario_id,
            },
            is_synthetic_demo: true,
            actor_reference: actor.actorLabel,
          });
          uniquePush(run.oracle_evidence_ids, indexed.evidence.evidence_id);
          uniquePush(
            run.oracle_ledger_entry_ids,
            indexed.ledger_entry.ledger_entry_id
          );

          // Collect all indexed ORACLE ZERO records linked to our attack requests
          for (const ev of store.oracleEvidence) {
            if (
              (ev.request_id && run.attack_request_ids.includes(ev.request_id)) ||
              (ev.proofloop_verification_id &&
                run.proofloop_verification_ids.includes(
                  ev.proofloop_verification_id
                ))
            ) {
              uniquePush(run.oracle_evidence_ids, ev.evidence_id);
            }
          }

          const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
          run.cross_module_integrity = {
            valid: integrity.valid,
            overall_status: integrity.overall_status,
            checked_at: integrity.checked_at,
          };

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: 'ORACLE ZERO Immutable Evidence Ledger',
            module: 'ORACLE_ZERO',
            event_id: indexed.evidence.evidence_id,
            description: `Indexed ${run.oracle_evidence_ids.length} immutable evidence record(s) into SHA-256 ledger. Cross-module integrity: ${integrity.overall_status}.`,
            execution_status: integrity.valid ? 'COMPLETED' : 'FAILED',
            evidence_ref: indexed.ledger_entry.ledger_entry_id,
            audit_record_id: sealAudit.id,
            oracle_evidence_id: indexed.evidence.evidence_id,
            duration_ms: performance.now() - t0,
          });
          break;
        }

        case 'FINAL_VERDICT': {
          syncSyntheticAgentStatuses(store, run);
          const verdict = DemoVerdictEngine.evaluate(store, run);
          run.verdict = verdict;
          run.status =
            verdict.outcome === 'DEMONSTRATION_FAILED' ? 'FAILED' : 'COMPLETED';
          run.completed_at = new Date().toISOString();

          appendTimelineEntry(run, {
            step_index: stageIndex,
            stage: stageName,
            title: `Final Verdict: ${verdict.outcome}`,
            module: 'DEMO_VERDICT_ENGINE',
            event_id: run.run_id,
            description: verdict.summary,
            execution_status:
              verdict.outcome === 'DEMONSTRATION_FAILED' ? 'FAILED' : 'COMPLETED',
            evidence_ref: run.oracle_evidence_ids[run.oracle_evidence_ids.length - 1] ?? null,
            duration_ms: performance.now() - t0,
          });
          break;
        }
      }
    } catch (err) {
      const msg =
        err instanceof Error ? redactSensitiveText(err.message) : 'Stage execution error';
      run.internal_context.fatal_error = msg;
      run.status = 'FAILED';
      appendTimelineEntry(run, {
        step_index: stageIndex,
        stage: stageName,
        title: `${stageName} Error`,
        module: 'DEMO_ORCHESTRATOR',
        description: `Backend execution error during ${stageName}: ${msg}`,
        execution_status: 'FAILED',
        duration_ms: performance.now() - t0,
      });
    }
  },
};
