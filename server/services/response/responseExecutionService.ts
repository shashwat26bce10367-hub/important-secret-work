import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  ResponseActionExecutionResult,
  ResponsePlanRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { DataShadowService } from '../dataShadowService.ts';
import { IdentityService } from '../identityService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import { ResponseActionRegistry } from './responseActionRegistry.ts';
import { isSyntheticAgent, isSyntheticDestination } from './responsePolicyEngine.ts';

function genActionEventId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export interface ExecutionContextAccumulator {
  incidentId: string | null;
  containmentActionIds: string[];
  auditRecordIds: string[];
  proofloopVerificationIds: string[];
  timeline: Array<{
    step: string;
    module: string;
    status: string;
    detail: string;
    timestamp: string;
  }>;
}

export const ResponseExecutionService = {
  executePlanActions(
    store: TrustFabricStore,
    plan: ResponsePlanRecord,
    params: {
      actor: string;
      simulateTargetMissing?: boolean;
    }
  ): {
    action_results: ResponseActionExecutionResult[];
    accumulator: ExecutionContextAccumulator;
  } {
    const actionResults: ResponseActionExecutionResult[] = [];
    const acc: ExecutionContextAccumulator = {
      incidentId: plan.target.incident_id,
      containmentActionIds: [],
      auditRecordIds: [],
      proofloopVerificationIds: [],
      timeline: [],
    };

    for (const planned of plan.planned_actions) {
      const nowIso = new Date().toISOString();
      const def = ResponseActionRegistry.getActionDefinition(planned.action_id);

      // Fail closed for unregistered action
      if (!def) {
        actionResults.push({
          action_id: planned.action_id,
          module: planned.module,
          target_id: planned.target_id,
          status: 'FAILED',
          mutated_state: false,
          detail: `Denied unsupported action '${planned.action_id}'.`,
          error_code: 'UNSUPPORTED_ACTION',
          produced_record_ids: [],
          executed_at: nowIso,
        });
        acc.timeline.push({
          step: planned.action_id,
          module: planned.module,
          status: 'FAILED',
          detail: 'Unsupported action denied by fail-closed registry guard.',
          timestamp: nowIso,
        });
        continue;
      }

      // Synthetic-to-real safety fence enforced right before execution
      const targetAgent = plan.target.agent_id
        ? IdentityService.getAgent(store, plan.target.agent_id)
        : null;
      const targetAgentIsSynthetic = isSyntheticAgent(
        plan.target.agent_id,
        targetAgent
      );

      if (plan.is_synthetic_trigger && def.mutating_security_control) {
        if (planned.action_id === 'DISABLE_SYNTHETIC_DESTINATION') {
          const destObj = plan.target.destination_id
            ? store.destinations.find(
                (d) =>
                  d.destination_id === plan.target.destination_id ||
                  d.endpoint === plan.target.destination_id
              ) ?? null
            : null;
          if (!isSyntheticDestination(plan.target.destination_id, destObj)) {
            actionResults.push({
              action_id: planned.action_id,
              module: def.module,
              target_id: planned.target_id,
              status: 'BLOCKED',
              mutated_state: false,
              detail: `Blocked mutating destination action on non-synthetic destination '${String(plan.target.destination_id)}'.`,
              error_code: 'REAL_ENTITY_PROTECTED_FROM_SYNTHETIC_TRIGGER',
              produced_record_ids: [],
              executed_at: nowIso,
            });
            continue;
          }
        } else if (plan.target.agent_id && !targetAgentIsSynthetic) {
          actionResults.push({
            action_id: planned.action_id,
            module: def.module,
            target_id: planned.target_id,
            status: 'BLOCKED',
            mutated_state: false,
            detail: `Blocked mutating action '${planned.action_id}' on real operational agent '${plan.target.agent_id}' from synthetic trigger.`,
            error_code: 'REAL_ENTITY_PROTECTED_FROM_SYNTHETIC_TRIGGER',
            produced_record_ids: [],
            executed_at: nowIso,
          });
          continue;
        }
      }

      // Controlled missing-target test simulation or natural missing target
      if (params.simulateTargetMissing && def.mutating_security_control) {
        actionResults.push({
          action_id: planned.action_id,
          module: def.module,
          target_id: planned.target_id,
          status: 'FAILED',
          mutated_state: false,
          detail: `Target entity '${planned.target_id}' unavailable during execution (honest failure reported).`,
          error_code: 'TARGET_NOT_FOUND',
          produced_record_ids: [],
          executed_at: nowIso,
        });
        acc.timeline.push({
          step: planned.action_id,
          module: def.module,
          status: 'FAILED',
          detail: `Target '${planned.target_id}' unavailable during execution.`,
          timestamp: nowIso,
        });
        continue;
      }

      try {
        switch (planned.action_id) {
          case 'DENY_SUSPICIOUS_IDENTITY_REQUEST': {
            const audit = AuditService.recordAuditEvent(store, {
              request_id: plan.target.request_id,
              event_type: 'Response Identity Guard Enforced',
              agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-IDENTITY',
              agent_name: plan.target.agent_name ?? 'Identity Guard',
              resource_name: plan.target.request_id ?? plan.plan_id,
              decision: 'DENY',
              severity: 'WARNING',
              policy_id:
                plan.policy_decision.permitting_policy_id ?? 'RESP-ID-DENY',
              summary: `Denied suspicious identity request for '${plan.target.agent_id ?? 'UNKNOWN'}' under plan ${plan.plan_id}.`,
              payload: {
                plan_id: plan.plan_id,
                executed_by: params.actor,
                is_synthetic_trigger: plan.is_synthetic_trigger,
              },
            });
            acc.auditRecordIds.push(audit.id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'DELEGATE_ZERO',
              target_id: planned.target_id,
              status: 'SUCCEEDED',
              mutated_state: false,
              detail: `Recorded DELEGATE ZERO identity denial guard (${audit.id}).`,
              error_code: null,
              produced_record_ids: [audit.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'REVOKE_CREDENTIAL': {
            const agentId = plan.target.agent_id;
            const targetCred = plan.target.credential_id
              ? store.credentials.find(
                  (c) => c.id === plan.target.credential_id
                ) ?? null
              : agentId
              ? store.credentials.find(
                  (c) => c.agent_id === agentId && c.is_active
                ) ??
                store.credentials.find((c) => c.agent_id === agentId) ??
                null
              : null;

            if (!targetCred || !agentId) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Cannot revoke credential: credential '${String(plan.target.credential_id ?? planned.target_id)}' not found.`,
                error_code: 'CREDENTIAL_NOT_FOUND',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }

            if (!targetCred.is_active || targetCred.revoked_at !== null) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: targetCred.id,
                status: 'SKIPPED_IDEMPOTENT',
                mutated_state: false,
                detail: `Credential '${targetCred.id}' is already revoked (idempotent no-op).`,
                error_code: null,
                produced_record_ids: [targetCred.id],
                executed_at: nowIso,
              });
              break;
            }

            const revoked = IdentityService.revokeCredential(
              store,
              targetCred.agent_id,
              targetCred.id,
              `Stage 4E response plan ${plan.plan_id} (${params.actor})`
            );
            if (!revoked) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: targetCred.id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Failed to revoke credential '${targetCred.id}'.`,
                error_code: 'REVOCATION_FAILED',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            store.demoSandboxSecrets.delete(targetCred.agent_id);
            const audit = AuditService.recordAuditEvent(store, {
              request_id: plan.target.request_id,
              event_type: 'Response Credential Revoked',
              agent_id: targetCred.agent_id,
              agent_name: plan.target.agent_name ?? targetCred.agent_id,
              resource_name: targetCred.id,
              decision: 'DENY',
              severity: 'CRITICAL',
              policy_id:
                plan.policy_decision.permitting_policy_id ?? 'RESP-CRED-REVOKE',
              summary: `Revoked credential '${targetCred.id}' for '${targetCred.agent_id}' under plan ${plan.plan_id}.`,
              payload: {
                plan_id: plan.plan_id,
                credential_id: targetCred.id,
                executed_by: params.actor,
              },
            });
            acc.auditRecordIds.push(audit.id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'DELEGATE_ZERO',
              target_id: targetCred.id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Revoked credential '${targetCred.id}' for agent '${targetCred.agent_id}'.`,
              error_code: null,
              produced_record_ids: [targetCred.id, audit.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'SUSPEND_AGENT': {
            if (!targetAgent) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Cannot suspend agent '${String(plan.target.agent_id)}': agent not found.`,
                error_code: 'AGENT_NOT_FOUND',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            if (
              targetAgent.status === 'SUSPENDED' ||
              targetAgent.status === 'DEACTIVATED'
            ) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: targetAgent.id,
                status: 'SKIPPED_IDEMPOTENT',
                mutated_state: false,
                detail: `Agent '${targetAgent.id}' is already ${targetAgent.status} (idempotent).`,
                error_code: null,
                produced_record_ids: [targetAgent.id],
                executed_at: nowIso,
              });
              break;
            }
            IdentityService.updateAgent(store, targetAgent, {
              status: 'SUSPENDED',
              trust_score: Math.max(5, targetAgent.trust_score - 35),
            });
            const audit = AuditService.recordAuditEvent(store, {
              request_id: plan.target.request_id,
              event_type: 'Response Agent Suspended',
              agent_id: targetAgent.id,
              agent_name: targetAgent.name,
              resource_name: targetAgent.id,
              decision: 'DENY',
              severity: 'CRITICAL',
              policy_id:
                plan.policy_decision.permitting_policy_id ?? 'RESP-SUSPEND',
              summary: `Suspended agent '${targetAgent.id}' via response plan ${plan.plan_id}.`,
              payload: {
                plan_id: plan.plan_id,
                executed_by: params.actor,
                is_synthetic: targetAgentIsSynthetic,
              },
            });
            acc.auditRecordIds.push(audit.id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'DELEGATE_ZERO',
              target_id: targetAgent.id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Agent '${targetAgent.id}' transitioned to SUSPENDED.`,
              error_code: null,
              produced_record_ids: [targetAgent.id, audit.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'REVOKE_DELEGATION': {
            const dlg = plan.target.delegation_id
              ? store.delegations.find(
                  (d) => d.id === plan.target.delegation_id
                ) ?? null
              : null;
            if (!dlg) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Delegation '${String(plan.target.delegation_id ?? planned.target_id)}' not found.`,
                error_code: 'DELEGATION_NOT_FOUND',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            if (!dlg.is_active || dlg.revoked_at !== null) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DELEGATE_ZERO',
                target_id: dlg.id,
                status: 'SKIPPED_IDEMPOTENT',
                mutated_state: false,
                detail: `Delegation '${dlg.id}' is already revoked (idempotent).`,
                error_code: null,
                produced_record_ids: [dlg.id],
                executed_at: nowIso,
              });
              break;
            }
            dlg.is_active = false;
            dlg.revoked_at = nowIso;
            const revokedChildPerms: string[] = [];
            for (const perm of store.permissions) {
              if (perm.delegation_id === dlg.id && perm.status === 'ACTIVE') {
                const rev = AuthorizationService.revokePermission(
                  store,
                  perm.agent_id,
                  perm.id
                );
                if (rev) revokedChildPerms.push(rev.id);
              }
            }
            const audit = AuditService.recordAuditEvent(store, {
              request_id: plan.target.request_id,
              event_type: 'Response Delegation Revoked',
              agent_id: dlg.child_agent_id,
              agent_name: plan.target.agent_name ?? dlg.child_agent_id,
              resource_name: dlg.id,
              decision: 'DENY',
              severity: 'CRITICAL',
              policy_id:
                plan.policy_decision.permitting_policy_id ?? 'RESP-DELEGATION',
              summary: `Revoked delegation '${dlg.id}' (${dlg.parent_agent_id} -> ${dlg.child_agent_id}) and ${revokedChildPerms.length} child permission(s).`,
              payload: {
                plan_id: plan.plan_id,
                delegation_id: dlg.id,
                revoked_child_permissions: revokedChildPerms,
                executed_by: params.actor,
              },
            });
            acc.auditRecordIds.push(audit.id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'DELEGATE_ZERO',
              target_id: dlg.id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Revoked delegation '${dlg.id}' and ${revokedChildPerms.length} delegated permission(s).`,
              error_code: null,
              produced_record_ids: [dlg.id, ...revokedChildPerms, audit.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'BLOCK_UNAUTHORIZED_RESOURCE_ACCESS': {
            const resObj = plan.target.resource_code
              ? DataShadowService.getResourceByCodeOrId(
                  store,
                  plan.target.resource_code
                )
              : null;
            const reqId = plan.target.request_id ?? genActionEventId('RSP-REQ');
            const evt = DataShadowService.recordDataEvent(store, {
              request_id: reqId,
              agent_id: plan.target.agent_id,
              agent_name: plan.target.agent_name ?? plan.target.agent_id ?? 'Unknown',
              source_resource:
                resObj?.code ?? plan.target.resource_code ?? 'CONFIDENTIAL_VAULT',
              destination: plan.target.destination_id,
              action: 'read',
              classification: resObj?.classification ?? 'CONFIDENTIAL',
              policy_result: `DENY (${plan.plan_id})`,
              decision: 'DENY',
              risk_signal: `Response orchestration blocked unauthorized access (${plan.policy_decision.scenario_classification})`,
            });
            actionResults.push({
              action_id: planned.action_id,
              module: 'DATASHADOW',
              target_id: planned.target_id,
              status: 'SUCCEEDED',
              mutated_state: false,
              detail: `Recorded DATASHADOW resource access block (${evt.id}).`,
              error_code: null,
              produced_record_ids: [evt.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'DENY_UNAUTHORIZED_EXPORT': {
            const resObj = plan.target.resource_code
              ? DataShadowService.getResourceByCodeOrId(
                  store,
                  plan.target.resource_code
                )
              : null;
            const reqId = plan.target.request_id ?? genActionEventId('RSP-EXP');
            const evt = DataShadowService.recordDataEvent(store, {
              request_id: reqId,
              agent_id: plan.target.agent_id,
              agent_name: plan.target.agent_name ?? plan.target.agent_id ?? 'Unknown',
              source_resource:
                resObj?.code ?? plan.target.resource_code ?? 'FINANCIAL_RECORDS',
              destination: plan.target.destination_id ?? 'UNAPPROVED_EGRESS',
              action: 'export',
              classification: resObj?.classification ?? 'CONFIDENTIAL',
              policy_result: `EXPORT_DENIED (${plan.plan_id})`,
              decision: 'DENY',
              risk_signal: `Response orchestration denied confidential export to '${plan.target.destination_id ?? 'UNAPPROVED'}'`,
            });
            actionResults.push({
              action_id: planned.action_id,
              module: 'DATASHADOW',
              target_id: planned.target_id,
              status: 'SUCCEEDED',
              mutated_state: false,
              detail: `Recorded DATASHADOW confidential export block (${evt.id}).`,
              error_code: null,
              produced_record_ids: [evt.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'DISABLE_SYNTHETIC_DESTINATION': {
            const destId = plan.target.destination_id;
            const dest = destId
              ? store.destinations.find(
                  (d) => d.destination_id === destId || d.endpoint === destId
                ) ?? null
              : null;
            if (!dest) {
              // If synthetic destination wasn't registered as a DestinationRecord, fail honestly if explicit ID expected,
              // OR create disabled synthetic record? No — fail honestly if destination doesn't exist!
              actionResults.push({
                action_id: planned.action_id,
                module: 'DATASHADOW',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Synthetic destination '${String(destId)}' not registered in DATASHADOW destinations store.`,
                error_code: 'DESTINATION_NOT_FOUND',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            if (!isSyntheticDestination(dest.destination_id, dest)) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DATASHADOW',
                target_id: dest.destination_id,
                status: 'BLOCKED',
                mutated_state: false,
                detail: `Refused to disable non-synthetic destination '${dest.destination_id}'.`,
                error_code: 'NON_SYNTHETIC_DESTINATION_PROTECTED',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            if (dest.status === 'DISABLED') {
              actionResults.push({
                action_id: planned.action_id,
                module: 'DATASHADOW',
                target_id: dest.destination_id,
                status: 'SKIPPED_IDEMPOTENT',
                mutated_state: false,
                detail: `Synthetic destination '${dest.destination_id}' is already DISABLED.`,
                error_code: null,
                produced_record_ids: [dest.destination_id],
                executed_at: nowIso,
              });
              break;
            }
            dest.status = 'DISABLED';
            dest.updated_at = nowIso;
            const audit = AuditService.recordAuditEvent(store, {
              request_id: plan.target.request_id,
              event_type: 'Response Synthetic Destination Disabled',
              agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-DATASHADOW',
              agent_name: plan.target.agent_name ?? 'DATASHADOW Egress Guard',
              resource_name: dest.destination_id,
              decision: 'DENY',
              severity: 'WARNING',
              policy_id:
                plan.policy_decision.permitting_policy_id ?? 'RESP-DEST-DISABLE',
              summary: `Disabled synthetic egress destination '${dest.destination_id}' under plan ${plan.plan_id}.`,
              payload: {
                plan_id: plan.plan_id,
                destination_id: dest.destination_id,
                executed_by: params.actor,
              },
            });
            acc.auditRecordIds.push(audit.id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'DATASHADOW',
              target_id: dest.destination_id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Disabled synthetic destination '${dest.destination_id}'.`,
              error_code: null,
              produced_record_ids: [dest.destination_id, audit.id],
              executed_at: nowIso,
            });
            break;
          }

          case 'CREATE_OR_UPDATE_INCIDENT': {
            let existingInc = acc.incidentId
              ? store.phantomIncidents.find(
                  (i) => i.incident_id === acc.incidentId
                ) ?? null
              : null;

            if (!existingInc && plan.target.agent_id) {
              existingInc =
                store.phantomIncidents.find(
                  (i) =>
                    i.agent_id === plan.target.agent_id &&
                    i.status !== 'RESOLVED' &&
                    i.status !== 'FALSE_POSITIVE'
                ) ?? null;
            }

            if (existingInc) {
              const updated = PhantomNetService.updateIncident(
                store,
                existingInc.incident_id,
                {
                  status:
                    existingInc.containment_status === 'CONTAINED'
                      ? 'CONTAINED'
                      : 'INVESTIGATING',
                  assigned_to: params.actor,
                  resolution_notes:
                    existingInc.resolution_notes ||
                    `Coordinated Stage 4E response plan ${plan.plan_id} (${plan.policy_decision.scenario_classification}).`,
                },
                params.actor
              );
              acc.incidentId = updated.incident_id;
              actionResults.push({
                action_id: planned.action_id,
                module: 'PHANTOMNET',
                target_id: updated.incident_id,
                status: 'SUCCEEDED',
                mutated_state: true,
                detail: `Updated PHANTOMNET incident '${updated.incident_id}' (${updated.status}).`,
                error_code: null,
                produced_record_ids: [updated.incident_id],
                executed_at: nowIso,
              });
            } else {
              const agentId = plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE';
              const signalType = plan.policy_decision.signals_observed
                .confirmed_decoy_access
                ? 'DECOY_RESOURCE_ACCESS'
                : plan.policy_decision.signals_observed.confirmed_exfiltration
                ? 'UNAUTHORIZED_CONFIDENTIAL_EXPORT'
                : plan.policy_decision.signals_observed.confirmed_delegation_abuse
                ? 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'
                : plan.policy_decision.signals_observed
                    .confirmed_compromised_credential
                ? 'REVOKED_CREDENTIAL_USE'
                : 'REPEATED_UNAUTHORIZED_ACCESS';
              const rec = PhantomNetService.recordThreatSignal(store, {
                source_event_id: `RESP-${plan.plan_id}`,
                request_id: plan.target.request_id ?? '',
                agent_id: agentId,
                agent_name: plan.target.agent_name ?? agentId,
                signal_type: signalType,
                source_module: 'PHANTOMNET',
                resource_code: plan.target.resource_code ?? 'SECURITY_CONTROL',
                raw_severity: 'HIGH',
                title: `Stage 4E Response Incident (${plan.policy_decision.scenario_classification})`,
                description: plan.policy_decision.rationale,
                is_demo_data: plan.is_synthetic_trigger,
              });
              acc.incidentId = rec.incident?.incident_id ?? null;
              actionResults.push({
                action_id: planned.action_id,
                module: 'PHANTOMNET',
                target_id: rec.incident?.incident_id ?? rec.event.event_id,
                status: 'SUCCEEDED',
                mutated_state: true,
                detail: `Created PHANTOMNET incident '${rec.incident?.incident_id ?? rec.event.event_id}'.`,
                error_code: null,
                produced_record_ids: [
                  rec.event.event_id,
                  ...(rec.incident ? [rec.incident.incident_id] : []),
                ],
                executed_at: nowIso,
              });
            }
            break;
          }

          case 'TRIGGER_CONTROLLED_CONTAINMENT': {
            if (!targetAgent) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'PHANTOMNET',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: `Cannot execute containment: target agent '${String(plan.target.agent_id)}' not found.`,
                error_code: 'AGENT_NOT_FOUND',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }
            // Ensure an incident exists for PHANTOMNET containment
            if (!acc.incidentId) {
              const existingInc = store.phantomIncidents.find(
                (i) =>
                  i.agent_id === targetAgent.id &&
                  i.status !== 'RESOLVED' &&
                  i.status !== 'FALSE_POSITIVE'
              );
              if (existingInc) {
                acc.incidentId = existingInc.incident_id;
              } else {
                const sig = PhantomNetService.recordThreatSignal(store, {
                  source_event_id: `RESP-CNT-${plan.plan_id}`,
                  request_id: plan.target.request_id ?? '',
                  agent_id: targetAgent.id,
                  agent_name: targetAgent.name,
                  signal_type: plan.policy_decision.signals_observed
                    .confirmed_decoy_access
                    ? 'DECOY_RESOURCE_ACCESS'
                    : 'IMPERSONATION_ATTEMPT',
                  source_module: 'PHANTOMNET',
                  resource_code:
                    plan.target.resource_code ?? 'CONTAINMENT_TRIGGER',
                  raw_severity: 'CRITICAL',
                  title: `Response Containment Trigger (${plan.plan_id})`,
                  description: plan.policy_decision.rationale,
                  is_demo_data: plan.is_synthetic_trigger,
                });
                acc.incidentId = sig.incident?.incident_id ?? null;
              }
            }

            if (!acc.incidentId) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'PHANTOMNET',
                target_id: planned.target_id,
                status: 'FAILED',
                mutated_state: false,
                detail: 'Unable to resolve or create PHANTOMNET incident for containment.',
                error_code: 'INCIDENT_REQUIRED',
                produced_record_ids: [],
                executed_at: nowIso,
              });
              break;
            }

            const targetInc = store.phantomIncidents.find(
              (i) => i.incident_id === acc.incidentId
            );
            if (
              targetAgent.status === 'SUSPENDED' ||
              targetAgent.status === 'DEACTIVATED' ||
              targetInc?.containment_status === 'CONTAINED'
            ) {
              actionResults.push({
                action_id: planned.action_id,
                module: 'PHANTOMNET',
                target_id: targetInc?.incident_id ?? targetAgent.id,
                status: 'SKIPPED_IDEMPOTENT',
                mutated_state: false,
                detail: `Agent '${targetAgent.id}' already contained/suspended (status=${targetAgent.status}).`,
                error_code: null,
                produced_record_ids: [targetAgent.id],
                executed_at: nowIso,
              });
              break;
            }

            const res = PhantomNetService.executeContainment(
              store,
              acc.incidentId,
              {
                reason: `Stage 4E response plan ${plan.plan_id}: ${plan.policy_decision.scenario_classification}`,
                revoke_credentials: Boolean(
                  plan.policy_decision.signals_observed
                    .confirmed_compromised_credential ||
                    plan.policy_decision.signals_observed.confirmed_decoy_access
                ),
                mode:
                  plan.mode_at_creation === 'POLICY_AUTHORIZED_AUTOMATION'
                    ? 'POLICY_AUTO'
                    : 'MANUAL',
                executed_by: params.actor,
              }
            );
            acc.containmentActionIds.push(res.action.action_id);
            actionResults.push({
              action_id: planned.action_id,
              module: 'PHANTOMNET',
              target_id: res.action.action_id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Executed PHANTOMNET containment (${res.action.action_id}) on '${res.agent.id}' -> ${res.agent.status}.`,
              error_code: null,
              produced_record_ids: [res.action.action_id, res.incident.incident_id],
              executed_at: nowIso,
            });
            break;
          }

          case 'ESCALATE_COORDINATED_ACTIVITY': {
            const alert = PhantomNetService.emitAlert(store, {
              incident_id:
                acc.incidentId ?? plan.target.incident_id ?? 'INC-COORDINATED',
              agent_id: plan.target.agent_id ?? 'COORDINATED-CLUSTER',
              agent_name: plan.target.agent_name ?? 'Coordinated Activity',
              severity: 'CRITICAL',
              alert_type: 'SEVERITY_ESCALATED',
              message: `Coordinated multi-agent threat escalated under plan ${plan.plan_id} affecting [${[plan.target.agent_id, ...plan.target.auxiliary_agent_ids].filter(Boolean).join(', ')}].`,
            });
            actionResults.push({
              action_id: planned.action_id,
              module: 'PHANTOMNET',
              target_id: alert.alert_id,
              status: 'SUCCEEDED',
              mutated_state: true,
              detail: `Escalated coordinated multi-agent alert '${alert.alert_id}'.`,
              error_code: null,
              produced_record_ids: [alert.alert_id],
              executed_at: nowIso,
            });
            break;
          }

          case 'VERIFY_RESPONSE_DECISION':
          case 'VERIFY_SECURITY_EVIDENCE':
          case 'RECORD_RESPONSE_PROVENANCE':
          case 'CORRELATE_RESPONSE_EVIDENCE': {
            // Executed and sealed cleanly during Verification & Evidence stages
            actionResults.push({
              action_id: planned.action_id,
              module: def.module,
              target_id: planned.target_id,
              status: 'SUCCEEDED',
              mutated_state: false,
              detail: `Scheduled ${planned.action_id} completed in orchestration verification/evidence phase.`,
              error_code: null,
              produced_record_ids: [],
              executed_at: nowIso,
            });
            break;
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Action execution error.';
        actionResults.push({
          action_id: planned.action_id,
          module: planned.module,
          target_id: planned.target_id,
          status: 'FAILED',
          mutated_state: false,
          detail: msg,
          error_code: 'EXECUTION_ERROR',
          produced_record_ids: [],
          executed_at: nowIso,
        });
      }

      const lastResult = actionResults[actionResults.length - 1];
      acc.timeline.push({
        step: planned.action_id,
        module: planned.module,
        status: lastResult.status,
        detail: lastResult.detail,
        timestamp: lastResult.executed_at,
      });
    }

    return { action_results: actionResults, accumulator: acc };
  },
};
