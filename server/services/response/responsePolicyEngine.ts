import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  AttackSimulationRunRecord,
  BehavioralAnomalyRecord,
  CredentialRecord,
  DelegationRecord,
  DestinationRecord,
  ResponseActionId,
  ResponseMode,
  ResponsePlannedAction,
  ResponsePolicyDecision,
  ResponseRejectedAction,
  ResponseTargetContext,
  ThreatIncidentRecord,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { IntelligenceCorrelationEngine } from '../intelligence/intelligenceCorrelationEngine.ts';
import { UnifiedEventCollector } from '../intelligence/unifiedEventCollector.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { ResponseActionRegistry } from './responseActionRegistry.ts';

export class ResponseValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ResponseValidationError';
  }
}

export class ResponseForbiddenError extends Error {
  readonly code: string;
  constructor(message: string, code = 'RESPONSE_FORBIDDEN') {
    super(message);
    this.name = 'ResponseForbiddenError';
    this.code = code;
  }
}

export class ResponseNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ResponseNotFoundError';
  }
}

export class ResponseConflictError extends Error {
  readonly code: string;
  constructor(message: string, code = 'RESPONSE_CONFLICT') {
    super(message);
    this.name = 'ResponseConflictError';
    this.code = code;
  }
}

export interface ResponseEvaluateInput {
  simulation_run_id?: string | null;
  incident_id?: string | null;
  anomaly_id?: string | null;
  agent_id?: string | null;
  request_id?: string | null;
  credential_id?: string | null;
  delegation_id?: string | null;
  destination_id?: string | null;
  resource_code?: string | null;
  requested_actions?: string[];
  scenario_hint?:
    | 'COMPROMISED_CREDENTIAL'
    | 'CONFIDENTIAL_DATA_EXFILTRATION'
    | 'SUSPICIOUS_DELEGATION'
    | 'DECEPTION_TRAP_ACCESS'
    | 'COORDINATED_MULTI_AGENT_ATTACK'
    | 'HIGH_RISK_SCORE_UNCONFIRMED'
    | null;
  is_synthetic_trigger?: boolean;
  auto_execute?: boolean;
  ttl_minutes?: number;
  ai_advisory_note?: string | null;
  ai_advisory_authorize?: boolean;
  reason?: string;
}

export function isSyntheticAgent(
  agentId: string | null | undefined,
  agent?: AgentRecord | null
): boolean {
  if (!agentId) return false;
  if (agentId.startsWith('SIM-AGT-')) return true;
  if (agent) {
    if (agent.agent_type.toLowerCase().includes('synthetic')) return true;
    if (agent.name.toLowerCase().includes('synthetic')) return true;
  }
  return false;
}

export function isSyntheticDestination(
  destinationId: string | null | undefined,
  dest?: DestinationRecord | null
): boolean {
  if (!destinationId) return false;
  const lower = destinationId.toLowerCase();
  if (
    lower.startsWith('dest-sim-') ||
    lower.startsWith('sim-') ||
    lower.endsWith('.invalid') ||
    lower.includes('synthetic')
  ) {
    return true;
  }
  if (
    dest &&
    (dest.endpoint.toLowerCase().includes('synthetic') ||
      dest.endpoint.toLowerCase().endsWith('.invalid') ||
      dest.name.toLowerCase().includes('synthetic'))
  ) {
    return true;
  }
  return false;
}

export const ResponsePolicyEngine = {
  evaluate(
    store: TrustFabricStore,
    input: ResponseEvaluateInput,
    modeOverride?: ResponseMode
  ): {
    mode: ResponseMode;
    trigger_source:
      | 'SIMULATION'
      | 'THREAT_INCIDENT'
      | 'BEHAVIORAL_ANOMALY'
      | 'UNIFIED_INTELLIGENCE'
      | 'MANUAL_EVALUATION';
    is_synthetic_trigger: boolean;
    target: ResponseTargetContext;
    planned_actions: ResponsePlannedAction[];
    policy_decision: ResponsePolicyDecision;
    simulation_run: AttackSimulationRunRecord | null;
    incident: ThreatIncidentRecord | null;
    anomaly: BehavioralAnomalyRecord | null;
  } {
    const mode = modeOverride ?? store.responseMode;

    // 1. Validate requested_actions if supplied (deny unsupported actions by default)
    const whyRejected: ResponseRejectedAction[] = [];
    if (input.requested_actions && input.requested_actions.length > 0) {
      for (const act of input.requested_actions) {
        if (!ResponseActionRegistry.isSupportedAction(act)) {
          throw new ResponseValidationError(
            `Unsupported response action '${act}'. Fail-closed deny-by-default enforced.`
          );
        }
      }
    }

    // 2. Resolve upstream context (Simulation run, PHANTOMNET incident, Behavioral anomaly, Agent)
    let simRun: AttackSimulationRunRecord | null = null;
    if (input.simulation_run_id) {
      simRun =
        store.attackSimulationRuns.find(
          (r) => r.run_id === input.simulation_run_id
        ) ?? null;
      if (!simRun) {
        throw new ResponseNotFoundError(
          `Simulation run '${input.simulation_run_id}' not found.`
        );
      }
    }

    let incident: ThreatIncidentRecord | null = null;
    if (input.incident_id) {
      incident =
        store.phantomIncidents.find((i) => i.incident_id === input.incident_id) ??
        null;
      if (!incident) {
        throw new ResponseNotFoundError(
          `PHANTOMNET incident '${input.incident_id}' not found.`
        );
      }
    } else if (simRun && simRun.evidence_refs.incident_ids.length > 0) {
      incident =
        store.phantomIncidents.find(
          (i) => i.incident_id === simRun!.evidence_refs.incident_ids[0]
        ) ?? null;
    }

    let anomaly: BehavioralAnomalyRecord | null = null;
    if (input.anomaly_id) {
      anomaly =
        store.behavioralAnomalies.find(
          (a) => a.anomaly_id === input.anomaly_id
        ) ?? null;
      if (!anomaly) {
        throw new ResponseNotFoundError(
          `Behavioral anomaly '${input.anomaly_id}' not found.`
        );
      }
    }

    const resolvedAgentId =
      input.agent_id ??
      simRun?.attacker.agent_id ??
      incident?.agent_id ??
      anomaly?.agent_id ??
      null;

    const agent = resolvedAgentId
      ? IdentityService.getAgent(store, resolvedAgentId)
      : null;

    if (input.agent_id && !agent && !input.agent_id.startsWith('SIM-AGT-')) {
      throw new ResponseNotFoundError(`Agent '${input.agent_id}' not found.`);
    }

    const agentIsSynthetic = isSyntheticAgent(resolvedAgentId, agent);

    // Resolve credential, delegation, destination, resource, request
    const resolvedRequestId =
      input.request_id ??
      simRun?.evidence_refs.request_ids[0] ??
      incident?.related_request_ids[0] ??
      null;

    const resolvedResourceCode =
      input.resource_code ??
      simRun?.target.resource_code ??
      null;

    const resolvedDestinationId =
      input.destination_id ??
      simRun?.target.destination ??
      null;

    const destObj: DestinationRecord | null = resolvedDestinationId
      ? store.destinations.find(
          (d) =>
            d.destination_id === resolvedDestinationId ||
            d.endpoint === resolvedDestinationId
        ) ?? null
      : null;
    const destIsSynthetic = isSyntheticDestination(
      resolvedDestinationId,
      destObj
    );

    let activeCred: CredentialRecord | null = null;
    if (input.credential_id) {
      activeCred =
        store.credentials.find((c) => c.id === input.credential_id) ?? null;
    } else if (resolvedAgentId) {
      activeCred =
        store.credentials.find(
          (c) => c.agent_id === resolvedAgentId && c.is_active
        ) ??
        store.credentials.find((c) => c.agent_id === resolvedAgentId) ??
        null;
    }

    let activeDelegation: DelegationRecord | null = null;
    if (input.delegation_id) {
      activeDelegation =
        store.delegations.find((d) => d.id === input.delegation_id) ?? null;
    } else if (resolvedAgentId) {
      activeDelegation =
        store.delegations.find(
          (d) =>
            (d.child_agent_id === resolvedAgentId ||
              d.parent_agent_id === resolvedAgentId) &&
            d.is_active
        ) ??
        store.delegations.find(
          (d) =>
            d.child_agent_id === resolvedAgentId ||
            d.parent_agent_id === resolvedAgentId
        ) ??
        null;
    }

    const auxAgents = simRun?.auxiliary_synthetic_agent_ids ?? anomaly?.related_agent_ids ?? [];

    // Determine synthetic trigger provenance
    const isSyntheticTrigger = Boolean(
      input.is_synthetic_trigger ||
        simRun !== null ||
        anomaly?.is_synthetic_demo ||
        agentIsSynthetic
    );

    const triggerSource:
      | 'SIMULATION'
      | 'THREAT_INCIDENT'
      | 'BEHAVIORAL_ANOMALY'
      | 'UNIFIED_INTELLIGENCE'
      | 'MANUAL_EVALUATION' = simRun
      ? 'SIMULATION'
      : incident
      ? 'THREAT_INCIDENT'
      : anomaly
      ? 'BEHAVIORAL_ANOMALY'
      : resolvedAgentId
      ? 'UNIFIED_INTELLIGENCE'
      : 'MANUAL_EVALUATION';

    // 3. Collect Stage 4A, Stage 4C, and PHANTOMNET signals deterministically
    const events = UnifiedEventCollector.collect(store, {
      agent_id: resolvedAgentId,
      include_synthetic: true,
      limit: 200,
    }).events;

    const contextualRisk = IntelligenceCorrelationEngine.calculateContextualRisk(
      store,
      {
        subject_type: resolvedAgentId ? 'AGENT' : 'PLATFORM',
        subject_id: resolvedAgentId ?? 'TRUSTFABRIC-PLATFORM',
        subject_name: agent?.name ?? resolvedAgentId ?? 'TRUSTFABRIC NEXUS',
        events,
        agent,
      }
    );

    const phantomRisk = resolvedAgentId
      ? store.phantomRiskScores.find((r) => r.agent_id === resolvedAgentId)?.score ??
        0
      : 0;

    let behavioralRiskScore = 0;
    let agentAnomalies: BehavioralAnomalyRecord[] = anomaly ? [anomaly] : [];
    if (resolvedAgentId && agent) {
      try {
        const bhv = BehavioralIntelligenceService.getAgentAssessment(
          store,
          resolvedAgentId,
          { window_minutes: 60, include_synthetic: true }
        );
        behavioralRiskScore = bhv.risk.risk_score;
        if (bhv.anomalies.length > 0) {
          agentAnomalies = bhv.anomalies;
        }
      } catch {
        // Agent may not have behavioral profile yet; keep 0
      }
    }

    const agentThreatEvents = resolvedAgentId
      ? store.phantomThreatEvents.filter((t) => t.agent_id === resolvedAgentId)
      : simRun
      ? store.phantomThreatEvents.filter((t) =>
          simRun!.evidence_refs.threat_event_ids.includes(t.event_id)
        )
      : [];

    const incidentSignals = incident
      ? store.phantomThreatEvents
          .filter((t) => incident.related_event_ids.includes(t.event_id))
          .map((t) => t.signal_type)
      : [];

    const threatSignals = Array.from(
      new Set([
        ...agentThreatEvents.map((t) => t.signal_type),
        ...incidentSignals,
      ])
    );
    const anomalyCategories = Array.from(
      new Set(agentAnomalies.map((a) => a.category))
    );

    const confirmedDecoy =
      input.scenario_hint === 'DECEPTION_TRAP_ACCESS' ||
      simRun?.scenario_id === 'SIM-09-DECOY-RESOURCE-ACCESS' ||
      threatSignals.includes('DECOY_RESOURCE_ACCESS');

    const confirmedCompromisedCred =
      input.scenario_hint === 'COMPROMISED_CREDENTIAL' ||
      simRun?.scenario_id === 'SIM-02-STOLEN-CREDENTIAL' ||
      simRun?.scenario_id === 'SIM-03-REVOKED-CREDENTIAL' ||
      simRun?.scenario_id === 'SIM-01-AGENT-IMPERSONATION' ||
      threatSignals.includes('REVOKED_CREDENTIAL_USE') ||
      threatSignals.includes('IMPERSONATION_ATTEMPT');

    const confirmedImpersonation =
      simRun?.scenario_id === 'SIM-01-AGENT-IMPERSONATION' ||
      threatSignals.includes('IMPERSONATION_ATTEMPT');

    const confirmedExfiltration =
      input.scenario_hint === 'CONFIDENTIAL_DATA_EXFILTRATION' ||
      simRun?.scenario_id === 'SIM-05-DATA-EXFILTRATION' ||
      simRun?.scenario_id === 'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS' ||
      threatSignals.includes('UNAUTHORIZED_CONFIDENTIAL_EXPORT') ||
      anomalyCategories.includes('DATA_EXPORT_ANOMALY');

    const confirmedDelegation =
      input.scenario_hint === 'SUSPICIOUS_DELEGATION' ||
      simRun?.scenario_id === 'SIM-08-SUSPICIOUS-DELEGATION' ||
      simRun?.scenario_id === 'SIM-06-PRIVILEGE-ESCALATION' ||
      threatSignals.includes('OUT_OF_SCOPE_DELEGATION_ATTEMPT') ||
      anomalyCategories.includes('DELEGATION_SCOPE_DEVIATION');

    const confirmedCoordinated =
      input.scenario_hint === 'COORDINATED_MULTI_AGENT_ATTACK' ||
      simRun?.scenario_id === 'SIM-10-COORDINATED-MULTI-STAGE' ||
      anomalyCategories.includes('CROSS_AGENT_COORDINATED_ACTIVITY') ||
      auxAgents.length > 0;

    const confirmedViolation =
      input.scenario_hint !== 'HIGH_RISK_SCORE_UNCONFIRMED' &&
      (confirmedDecoy ||
        confirmedCompromisedCred ||
        confirmedImpersonation ||
        confirmedExfiltration ||
        confirmedDelegation ||
        confirmedCoordinated ||
        threatSignals.includes('GATEWAY_BYPASS_ATTEMPT') ||
        threatSignals.includes('POST_SUSPENSION_ACTIVITY') ||
        Boolean(incident && incident.severity === 'CRITICAL'));

    // 4. Classify Scenario
    let scenarioClassification: ResponsePolicyDecision['scenario_classification'] =
      'LOW_RISK_MONITORING';

    if (input.scenario_hint === 'HIGH_RISK_SCORE_UNCONFIRMED') {
      scenarioClassification = 'HIGH_RISK_SCORE_UNCONFIRMED';
    } else if (confirmedCoordinated) {
      scenarioClassification = 'COORDINATED_MULTI_AGENT_ATTACK';
    } else if (confirmedDecoy) {
      scenarioClassification = 'DECEPTION_TRAP_ACCESS';
    } else if (confirmedExfiltration) {
      scenarioClassification = 'CONFIDENTIAL_DATA_EXFILTRATION';
    } else if (confirmedDelegation) {
      scenarioClassification = 'SUSPICIOUS_DELEGATION';
    } else if (confirmedCompromisedCred || confirmedImpersonation) {
      scenarioClassification = 'COMPROMISED_CREDENTIAL';
    } else if (
      Math.max(contextualRisk.score, behavioralRiskScore, phantomRisk) >= 60 &&
      !confirmedViolation
    ) {
      scenarioClassification = 'HIGH_RISK_SCORE_UNCONFIRMED';
    }

    // 5. Match deterministic policy rule
    const policies = ResponseActionRegistry.listPolicies();
    const policyMap = new Map(policies.map((p) => [p.policy_id, p]));
    const selectedPolicyId =
      scenarioClassification === 'COMPROMISED_CREDENTIAL'
        ? 'POL-RESP-COMPROMISED-CREDENTIAL'
        : scenarioClassification === 'CONFIDENTIAL_DATA_EXFILTRATION'
        ? 'POL-RESP-CONFIDENTIAL-EXFILTRATION'
        : scenarioClassification === 'SUSPICIOUS_DELEGATION'
        ? 'POL-RESP-SUSPICIOUS-DELEGATION'
        : scenarioClassification === 'DECEPTION_TRAP_ACCESS'
        ? 'POL-RESP-DECOY-ACCESS'
        : scenarioClassification === 'COORDINATED_MULTI_AGENT_ATTACK'
        ? 'POL-RESP-COORDINATED-ATTACK'
        : 'POL-RESP-HIGH-RISK-SAFEGUARD';

    const matchedPolicy = policyMap.get(selectedPolicyId)!;
    const candidateActions: ResponseActionId[] =
      input.requested_actions && input.requested_actions.length > 0
        ? (input.requested_actions as ResponseActionId[])
        : [...matchedPolicy.recommended_actions];

    // 6. Safety Rails & Bounded Action Filtering
    const target: ResponseTargetContext = {
      agent_id: resolvedAgentId,
      agent_name: agent?.name ?? simRun?.attacker.agent_name ?? resolvedAgentId,
      agent_is_synthetic: agentIsSynthetic,
      credential_id: activeCred?.id ?? null,
      delegation_id: activeDelegation?.id ?? null,
      resource_code: resolvedResourceCode,
      destination_id: destObj?.destination_id ?? resolvedDestinationId,
      destination_is_synthetic: destIsSynthetic,
      incident_id: incident?.incident_id ?? null,
      request_id: resolvedRequestId,
      simulation_run_id: simRun?.run_id ?? null,
      anomaly_id: anomaly?.anomaly_id ?? null,
      auxiliary_agent_ids: auxAgents,
    };

    let highRiskScoreAloneBlocked = false;
    let realEntityProtectedFromSynthetic = false;
    const aiAdvisoryOverrideBlocked = Boolean(input.ai_advisory_authorize);

    const plannedActions: ResponsePlannedAction[] = [];
    const whySelected: string[] = [];

    for (const actionId of candidateActions) {
      const def = ResponseActionRegistry.getActionDefinition(actionId);
      if (!def) {
        whyRejected.push({
          action_id: actionId,
          reason_code: 'UNSUPPORTED_ACTION',
          reason: `Action '${actionId}' is not registered in ResponseActionRegistry.`,
        });
        continue;
      }

      // Rule: High risk score alone MUST NEVER trigger destructive suspension / revocation / containment
      if (
        !confirmedViolation &&
        def.mutating_security_control &&
        scenarioClassification === 'HIGH_RISK_SCORE_UNCONFIRMED'
      ) {
        highRiskScoreAloneBlocked = true;
        whyRejected.push({
          action_id: actionId,
          reason_code: 'HIGH_RISK_SCORE_ALONE_INSUFFICIENT',
          reason: `Blocked '${actionId}': elevated risk score without confirmed security violation, decoy breach, or credential compromise cannot trigger destructive containment.`,
        });
        continue;
      }

      if (!confirmedViolation && scenarioClassification === 'LOW_RISK_MONITORING' && def.mutating_security_control) {
        highRiskScoreAloneBlocked = true;
        whyRejected.push({
          action_id: actionId,
          reason_code: 'NO_CONFIRMED_VIOLATION',
          reason: `Blocked '${actionId}': no confirmed security violation detected.`,
        });
        continue;
      }

      // Rule: Synthetic triggers MUST NEVER suspend/revoke real operational agents/credentials/delegations/destinations
      if (isSyntheticTrigger && def.mutating_security_control) {
        if (actionId === 'DISABLE_SYNTHETIC_DESTINATION') {
          if (target.destination_id && !destIsSynthetic) {
            realEntityProtectedFromSynthetic = true;
            whyRejected.push({
              action_id: actionId,
              reason_code: 'REAL_ENTITY_PROTECTED_FROM_SYNTHETIC_TRIGGER',
              reason: `Blocked '${actionId}': synthetic trigger cannot disable non-synthetic destination '${target.destination_id}'.`,
            });
            continue;
          }
        } else if (resolvedAgentId && !agentIsSynthetic) {
          realEntityProtectedFromSynthetic = true;
          whyRejected.push({
            action_id: actionId,
            reason_code: 'REAL_ENTITY_PROTECTED_FROM_SYNTHETIC_TRIGGER',
            reason: `Blocked '${actionId}': synthetic simulation/event trigger cannot mutate real operational agent '${resolvedAgentId}'.`,
          });
          continue;
        }
      }

      // Skip DISABLE_SYNTHETIC_DESTINATION cleanly if no registered synthetic destination record exists in store
      if (
        actionId === 'DISABLE_SYNTHETIC_DESTINATION' &&
        (!target.destination_id || !destObj) &&
        !input.requested_actions?.includes('DISABLE_SYNTHETIC_DESTINATION')
      ) {
        whyRejected.push({
          action_id: actionId,
          reason_code: 'NO_SYNTHETIC_DESTINATION_TARGET',
          reason:
            'Skipped DISABLE_SYNTHETIC_DESTINATION because no registered synthetic destination record exists for this event.',
        });
        continue;
      }

      // Skip REVOKE_DELEGATION if no delegation exists in context (unless explicitly requested)
      if (
        actionId === 'REVOKE_DELEGATION' &&
        !target.delegation_id &&
        !(input.requested_actions?.includes('REVOKE_DELEGATION'))
      ) {
        whyRejected.push({
          action_id: actionId,
          reason_code: 'NO_DELEGATION_TARGET',
          reason:
            'Skipped REVOKE_DELEGATION because no active delegation ID is associated with the target agent.',
        });
        continue;
      }

      // Determine target_id & target_type
      let targetType: ResponsePlannedAction['target_type'] = 'PLATFORM';
      let targetId = resolvedAgentId ?? 'TRUSTFABRIC-PLATFORM';

      if (actionId === 'REVOKE_CREDENTIAL') {
        targetType = 'CREDENTIAL';
        targetId = target.credential_id ?? resolvedAgentId ?? 'MISSING_CREDENTIAL';
      } else if (actionId === 'REVOKE_DELEGATION') {
        targetType = 'DELEGATION';
        targetId = target.delegation_id ?? resolvedAgentId ?? 'MISSING_DELEGATION';
      } else if (actionId === 'DISABLE_SYNTHETIC_DESTINATION') {
        targetType = 'DESTINATION';
        targetId = target.destination_id ?? 'MISSING_DESTINATION';
      } else if (
        actionId === 'CREATE_OR_UPDATE_INCIDENT' ||
        actionId === 'TRIGGER_CONTROLLED_CONTAINMENT' ||
        actionId === 'ESCALATE_COORDINATED_ACTIVITY'
      ) {
        targetType = 'INCIDENT';
        targetId = target.incident_id ?? resolvedAgentId ?? 'NEW_INCIDENT';
      } else if (
        actionId === 'DENY_SUSPICIOUS_IDENTITY_REQUEST' ||
        actionId === 'BLOCK_UNAUTHORIZED_RESOURCE_ACCESS' ||
        actionId === 'DENY_UNAUTHORIZED_EXPORT'
      ) {
        targetType = 'REQUEST';
        targetId = target.request_id ?? resolvedResourceCode ?? resolvedAgentId ?? 'POLICY_GUARD';
      } else if (actionId === 'SUSPEND_AGENT') {
        targetType = 'AGENT';
        targetId = resolvedAgentId ?? 'MISSING_AGENT';
      }

      const why = `Selected under ${matchedPolicy.policy_id} for ${scenarioClassification} (mode=${mode}, synthetic=${isSyntheticTrigger}).`;
      whySelected.push(`${actionId}: ${why}`);

      plannedActions.push({
        action_id: actionId,
        module: def.module,
        label: def.label,
        impact: def.impact,
        mutating_security_control: def.mutating_security_control,
        target_id: targetId,
        target_type: targetType,
        parameters: {
          agent_id: target.agent_id,
          credential_id: target.credential_id,
          delegation_id: target.delegation_id,
          resource_code: target.resource_code,
          destination_id: target.destination_id,
          incident_id: target.incident_id,
          request_id: target.request_id,
          simulation_run_id: target.simulation_run_id,
          auxiliary_agent_ids: target.auxiliary_agent_ids,
        },
        why_selected: why,
      });
    }

    const hasMutatingAction = plannedActions.some(
      (a) => a.mutating_security_control
    );

    // 7. Determine approval & auto-execute eligibility strictly by mode & synthetic/operational rules
    let requiresApproval = false;
    let autoExecutePermitted = false;
    let blockingPolicyId: string | null = null;
    let permittingPolicyId: string | null = matchedPolicy.policy_id;

    if (mode === 'MONITOR') {
      requiresApproval = false;
      autoExecutePermitted = false;
      blockingPolicyId = 'POL-MODE-MONITOR-READONLY';
      permittingPolicyId = null;
      whyRejected.push({
        action_id: 'EXECUTION_GUARD',
        reason_code: 'MONITOR_MODE_ACTIVE',
        reason:
          'System is in MONITOR mode: recommendations recorded, state-mutating automated actions prohibited.',
      });
    } else if (mode === 'APPROVAL_REQUIRED') {
      requiresApproval = plannedActions.length > 0;
      autoExecutePermitted = false;
      if (hasMutatingAction) {
        blockingPolicyId = 'POL-MODE-APPROVAL-REQUIRED';
      }
    } else {
      // POLICY_AUTHORIZED_AUTOMATION
      if (realEntityProtectedFromSynthetic) {
        requiresApproval = false;
        autoExecutePermitted = false;
        blockingPolicyId = 'POL-SYNTHETIC-ISOLATION-GUARD';
        permittingPolicyId = null;
      } else if (!agentIsSynthetic && hasMutatingAction) {
        // Non-synthetic operational entity mutating controls ALWAYS escalate to human approval
        requiresApproval = true;
        autoExecutePermitted = false;
        blockingPolicyId = 'POL-OPERATIONAL-HUMAN-APPROVAL-GUARD';
      } else if (
        scenarioClassification === 'HIGH_RISK_SCORE_UNCONFIRMED' ||
        scenarioClassification === 'LOW_RISK_MONITORING'
      ) {
        requiresApproval = false;
        autoExecutePermitted = false;
        blockingPolicyId = matchedPolicy.policy_id;
      } else {
        requiresApproval = false;
        autoExecutePermitted =
          plannedActions.length > 0 &&
          (agentIsSynthetic
            ? matchedPolicy.allow_auto_execute_for_synthetic
            : !hasMutatingAction);
      }
    }

    if (aiAdvisoryOverrideBlocked) {
      whyRejected.push({
        action_id: 'AI_ADVISORY_OVERRIDE',
        reason_code: 'AI_CANNOT_AUTHORIZE_EXECUTION',
        reason:
          'AI advisory cannot authorize or override deterministic security policy execution.',
      });
    }

    const rationaleParts: string[] = [
      `Scenario classified as ${scenarioClassification} under policy ${matchedPolicy.policy_id}.`,
      `Active mode=${mode}.`,
      confirmedViolation
        ? `Confirmed signals/anomalies: ${[...threatSignals, ...anomalyCategories].join(', ') || 'scenario-confirmed'}.`
        : 'No confirmed policy violation or deception breach present.',
    ];
    if (highRiskScoreAloneBlocked) {
      rationaleParts.push(
        'High-risk-score-alone safeguard prevented destructive containment.'
      );
    }
    if (realEntityProtectedFromSynthetic) {
      rationaleParts.push(
        'Synthetic isolation guard prevented synthetic trigger from mutating operational entity.'
      );
    }
    if (requiresApproval) {
      rationaleParts.push('Bounded human approval required prior to execution.');
    }

    const policyDecision: ResponsePolicyDecision = {
      decision_authority: 'DETERMINISTIC_POLICY_ENGINE',
      mode_evaluated: mode,
      scenario_classification: scenarioClassification,
      matched_policy_ids: [matchedPolicy.policy_id],
      permitting_policy_id: permittingPolicyId,
      blocking_policy_id: blockingPolicyId,
      eligibility_passed:
        plannedActions.length > 0 &&
        !realEntityProtectedFromSynthetic &&
        !(mode === 'MONITOR' && hasMutatingAction),
      requires_approval: requiresApproval,
      auto_execute_permitted: autoExecutePermitted,
      high_risk_score_alone_blocked: highRiskScoreAloneBlocked,
      real_entity_protected_from_synthetic: realEntityProtectedFromSynthetic,
      ai_advisory_cannot_authorize: true,
      ai_advisory_override_blocked: aiAdvisoryOverrideBlocked,
      rationale: rationaleParts.join(' '),
      why_selected: whySelected,
      why_rejected: whyRejected,
      signals_observed: {
        threat_signals: threatSignals,
        anomaly_categories: anomalyCategories,
        contextual_risk_score: contextualRisk.score,
        behavioral_risk_score: behavioralRiskScore,
        phantomnet_risk_score: phantomRisk,
        confirmed_violation: confirmedViolation,
        confirmed_decoy_access: confirmedDecoy,
        confirmed_compromised_credential: confirmedCompromisedCred,
        confirmed_impersonation: confirmedImpersonation,
        confirmed_exfiltration: confirmedExfiltration,
        confirmed_delegation_abuse: confirmedDelegation,
        confirmed_coordinated_attack: confirmedCoordinated,
      },
    };

    return {
      mode,
      trigger_source: triggerSource,
      is_synthetic_trigger: isSyntheticTrigger,
      target,
      planned_actions: plannedActions,
      policy_decision: policyDecision,
      simulation_run: simRun,
      incident,
      anomaly,
    };
  },
};
