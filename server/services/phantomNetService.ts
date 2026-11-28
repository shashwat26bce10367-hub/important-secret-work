import crypto from 'node:crypto';
import type { TrustFabricStore } from '../store.ts';
import type {
  AgentRecord,
  AgentRiskScoreRecord,
  AllowedAction,
  ClassificationLevel,
  ContainmentActionRecord,
  ContainmentPolicyConfig,
  DecoyResourceRecord,
  DecoyStatusType,
  DecoyType,
  IncidentStatusType,
  PhantomNetAnalyticsSummary,
  RiskLevelType,
  ThreatAlertRecord,
  ThreatAlertType,
  ThreatEventRecord,
  ThreatIncidentRecord,
  ThreatScoreSignalContribution,
  ThreatScoringConfig,
  ThreatSignalType,
  ThreatSourceModule,
} from '../types.ts';
import { AgentRealtimeEventBus } from './agentRuntime/agentRealtimeEventBus.ts';
import { AuditService } from './auditService.ts';
import { IdentityService } from './identityService.ts';

function genId(prefix: string, hexLen = 8): string {
  return `${prefix}-${crypto
    .randomBytes(Math.ceil(hexLen / 2))
    .toString('hex')
    .slice(0, hexLen)
    .toUpperCase()}`;
}

const SEVERITY_RANK: Record<RiskLevelType, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function mapScoreToSeverity(score: number): RiskLevelType {
  if (score >= 70) return 'CRITICAL';
  if (score >= 40) return 'HIGH';
  if (score >= 20) return 'MEDIUM';
  return 'LOW';
}

export class PhantomNetConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PhantomNetConflictError';
  }
}

export class PhantomNetNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PhantomNetNotFoundError';
  }
}

export class PhantomNetValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PhantomNetValidationError';
  }
}

export interface PaginatedResult<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

function paginate<T>(items: T[], limit = 50, offset = 0): PaginatedResult<T> {
  const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
  const safeOffset = Math.max(0, Math.floor(offset));
  return {
    items: items.slice(safeOffset, safeOffset + safeLimit),
    total: items.length,
    limit: safeLimit,
    offset: safeOffset,
  };
}

export const PhantomNetService = {
  // --- Module A: Deception Resource Management ---

  listDecoys(store: TrustFabricStore): DecoyResourceRecord[] {
    return [...store.decoys];
  },

  createDecoy(
    store: TrustFabricStore,
    input: {
      decoy_name: string;
      decoy_type: DecoyType;
      resource_code: string;
      classification: ClassificationLevel;
      description: string;
      visibility_scope: string;
      detection_rule_id?: string;
      status?: DecoyStatusType;
    },
    actor: string
  ): DecoyResourceRecord {
    const code = input.resource_code.trim().toUpperCase();
    const conflictResource = store.resources.some((r) => r.code === code);
    const conflictDecoy = store.decoys.some((d) => d.resource_code === code);
    if (conflictResource || conflictDecoy) {
      throw new PhantomNetConflictError(
        `Resource code '${code}' already exists in protected or deception registry.`
      );
    }

    const now = new Date().toISOString();
    const decoy: DecoyResourceRecord = {
      decoy_id: genId('DCY', 8),
      decoy_name: input.decoy_name.trim(),
      decoy_type: input.decoy_type,
      resource_code: code,
      classification: input.classification,
      description: input.description.trim(),
      status: input.status ?? 'ACTIVE',
      visibility_scope: input.visibility_scope.trim(),
      detection_rule_id:
        input.detection_rule_id?.trim() || `PN-RULE-${genId('DCY', 4)}`,
      hit_count: 0,
      created_at: now,
      updated_at: now,
      created_by: actor,
    };

    store.decoys.push(decoy);

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Decoy Created',
      agent_id: 'PHANTOMNET-SYSTEM',
      agent_name: 'PHANTOMNET Deception Engine',
      resource_name: decoy.resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: decoy.detection_rule_id,
      summary: `Deployed synthetic deception resource '${decoy.decoy_name}' (${decoy.resource_code}).`,
      payload: {
        decoy_id: decoy.decoy_id,
        decoy_type: decoy.decoy_type,
        classification: decoy.classification,
        created_by: actor,
        synthetic_only: true,
      },
    });

    return decoy;
  },

  updateDecoy(
    store: TrustFabricStore,
    decoyId: string,
    patch: {
      decoy_name?: string;
      decoy_type?: DecoyType;
      classification?: ClassificationLevel;
      description?: string;
      status?: DecoyStatusType;
      visibility_scope?: string;
      detection_rule_id?: string;
    },
    actor: string
  ): DecoyResourceRecord {
    const decoy = store.decoys.find((d) => d.decoy_id === decoyId);
    if (!decoy) {
      throw new PhantomNetNotFoundError(`Decoy '${decoyId}' not found.`);
    }

    if (patch.decoy_name !== undefined) decoy.decoy_name = patch.decoy_name.trim();
    if (patch.decoy_type !== undefined) decoy.decoy_type = patch.decoy_type;
    if (patch.classification !== undefined) decoy.classification = patch.classification;
    if (patch.description !== undefined) decoy.description = patch.description.trim();
    if (patch.status !== undefined) decoy.status = patch.status;
    if (patch.visibility_scope !== undefined)
      decoy.visibility_scope = patch.visibility_scope.trim();
    if (patch.detection_rule_id !== undefined)
      decoy.detection_rule_id = patch.detection_rule_id.trim();
    decoy.updated_at = new Date().toISOString();

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Decoy Updated',
      agent_id: 'PHANTOMNET-SYSTEM',
      agent_name: 'PHANTOMNET Deception Engine',
      resource_name: decoy.resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: decoy.detection_rule_id,
      summary: `Updated decoy '${decoy.resource_code}' status=${decoy.status}.`,
      payload: { decoy_id: decoy.decoy_id, status: decoy.status, updated_by: actor },
    });

    return decoy;
  },

  // --- Module C: Deterministic Threat Scoring Engine ---

  getScoringConfig(store: TrustFabricStore): ThreatScoringConfig {
    return store.phantomScoringConfig;
  },

  updateScoringConfig(
    store: TrustFabricStore,
    patch: {
      window_minutes?: number;
      decay_half_life_minutes?: number;
      frequency_threshold_per_minute?: number;
      weights?: Partial<Record<ThreatSignalType, number>>;
      per_signal_caps?: Partial<Record<ThreatSignalType, number>>;
    },
    actor: string
  ): ThreatScoringConfig {
    const cfg = store.phantomScoringConfig;
    if (patch.window_minutes !== undefined) cfg.window_minutes = patch.window_minutes;
    if (patch.decay_half_life_minutes !== undefined)
      cfg.decay_half_life_minutes = patch.decay_half_life_minutes;
    if (patch.frequency_threshold_per_minute !== undefined)
      cfg.frequency_threshold_per_minute = patch.frequency_threshold_per_minute;
    if (patch.weights) {
      cfg.weights = { ...cfg.weights, ...patch.weights };
    }
    if (patch.per_signal_caps) {
      cfg.per_signal_caps = { ...cfg.per_signal_caps, ...patch.per_signal_caps };
    }
    cfg.updated_at = new Date().toISOString();
    cfg.updated_by = actor;

    // Recompute existing agent scores under updated parameters
    const seenAgents = new Set(store.phantomThreatEvents.map((e) => e.agent_id));
    for (const agentId of seenAgents) {
      this.calculateAgentRisk(store, agentId);
    }

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Scoring Config Updated',
      agent_id: 'PHANTOMNET-SYSTEM',
      agent_name: 'PHANTOMNET Risk Engine',
      resource_name: 'PHANTOMNET_SCORING_CONFIG',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'PN-SCORING-CFG',
      summary: `Updated PHANTOMNET scoring window (${cfg.window_minutes}m) and decay half-life (${cfg.decay_half_life_minutes}m).`,
      payload: { updated_by: actor, window_minutes: cfg.window_minutes },
    });

    return cfg;
  },

  getContainmentPolicy(store: TrustFabricStore): ContainmentPolicyConfig {
    return store.phantomContainmentPolicy;
  },

  updateContainmentPolicy(
    store: TrustFabricStore,
    patch: {
      auto_contain_on_decoy?: boolean;
      auto_contain_critical_threshold?: number | null;
      auto_contain_on_bypass?: boolean;
      default_containment_duration_minutes?: number | null;
    },
    actor: string
  ): ContainmentPolicyConfig {
    const pol = store.phantomContainmentPolicy;
    if (patch.auto_contain_on_decoy !== undefined)
      pol.auto_contain_on_decoy = patch.auto_contain_on_decoy;
    if (patch.auto_contain_critical_threshold !== undefined)
      pol.auto_contain_critical_threshold = patch.auto_contain_critical_threshold;
    if (patch.auto_contain_on_bypass !== undefined)
      pol.auto_contain_on_bypass = patch.auto_contain_on_bypass;
    if (patch.default_containment_duration_minutes !== undefined)
      pol.default_containment_duration_minutes =
        patch.default_containment_duration_minutes;
    pol.updated_at = new Date().toISOString();
    pol.updated_by = actor;

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Containment Policy Updated',
      agent_id: 'PHANTOMNET-SYSTEM',
      agent_name: 'PHANTOMNET Containment Controller',
      resource_name: 'PHANTOMNET_CONTAINMENT_POLICY',
      decision: 'ALLOW',
      severity: 'WARNING',
      policy_id: 'PN-CONTAIN-POLICY',
      summary: `Updated automated containment policy (auto_decoy=${pol.auto_contain_on_decoy}, auto_threshold=${pol.auto_contain_critical_threshold ?? 'disabled'}).`,
      payload: { ...pol, updated_by: actor },
    });

    return pol;
  },

  calculateAgentRisk(
    store: TrustFabricStore,
    agentId: string,
    nowMs = Date.now()
  ): AgentRiskScoreRecord {
    const cfg = store.phantomScoringConfig;
    const windowMs = cfg.window_minutes * 60_000;
    const cutoffMs = nowMs - windowMs;

    const events = store.phantomThreatEvents
      .filter((e) => {
        if (e.agent_id !== agentId) return false;
        const ts = Date.parse(e.created_at);
        return Number.isFinite(ts) && ts >= cutoffMs && ts <= nowMs + 60_000;
      })
      .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));

    const usedPerSignal: Record<string, number> = {};
    const contributions: ThreatScoreSignalContribution[] = [];
    let rawSum = 0;

    for (const evt of events) {
      const ts = Date.parse(evt.created_at);
      const ageMinutes = Math.max(0, (nowMs - ts) / 60_000);
      const decayFactor = Math.pow(0.5, ageMinutes / cfg.decay_half_life_minutes);
      const baseWeight = cfg.weights[evt.signal_type] ?? evt.base_weight;
      const decayedWeight = Math.round(baseWeight * decayFactor * 100) / 100;
      const cap = cfg.per_signal_caps[evt.signal_type] ?? 100;
      const used = usedPerSignal[evt.signal_type] ?? 0;
      const remainingCap = Math.max(0, cap - used);
      const appliedWeight = Math.round(Math.min(decayedWeight, remainingCap) * 100) / 100;
      usedPerSignal[evt.signal_type] = used + appliedWeight;
      rawSum += appliedWeight;

      contributions.push({
        event_id: evt.event_id,
        signal_type: evt.signal_type,
        base_weight: baseWeight,
        decayed_weight: decayedWeight,
        applied_weight: appliedWeight,
        capped: appliedWeight < decayedWeight,
        created_at: evt.created_at,
        description: evt.title,
      });
    }

    const score = Math.max(0, Math.min(100, Math.round(rawSum)));
    let severity = mapScoreToSeverity(score);

    // Critical-severity preservation rule: decoy breaches and open critical incidents retain CRITICAL severity
    const openIncidentsForAgent = store.phantomIncidents.filter(
      (inc) =>
        inc.agent_id === agentId &&
        inc.status !== 'RESOLVED' &&
        inc.status !== 'FALSE_POSITIVE'
    );
    const hasCriticalBreachInWindow = events.some(
      (e) =>
        e.signal_type === 'DECOY_RESOURCE_ACCESS' ||
        e.signal_type === 'GATEWAY_BYPASS_ATTEMPT' ||
        e.signal_type === 'IMPERSONATION_ATTEMPT'
    );
    const hasOpenCriticalIncident = openIncidentsForAgent.some(
      (inc) =>
        inc.severity === 'CRITICAL' ||
        inc.related_event_ids.some((eid) => {
          const ev = store.phantomThreatEvents.find((x) => x.event_id === eid);
          return (
            ev?.signal_type === 'DECOY_RESOURCE_ACCESS' ||
            ev?.signal_type === 'GATEWAY_BYPASS_ATTEMPT' ||
            ev?.signal_type === 'IMPERSONATION_ATTEMPT'
          );
        })
    );

    const criticalFloorLocked =
      hasCriticalBreachInWindow || hasOpenCriticalIncident;
    if (criticalFloorLocked) {
      severity = 'CRITICAL';
    }

    const agent = IdentityService.getAgent(store, agentId);
    const agentName = agent?.name || events[0]?.agent_name || agentId;

    const signalSummary =
      contributions.length === 0
        ? 'No active threat signals within scoring window.'
        : contributions
            .map(
              (c) =>
                `${c.signal_type} (+${c.applied_weight}${c.capped ? ' capped' : ''})`
            )
            .join('; ');

    const explanation =
      contributions.length === 0
        ? `Score 0/100 (${severity}) across ${cfg.window_minutes}m window.`
        : `Score ${score}/100 (${severity}${criticalFloorLocked ? ' [critical-floor locked]' : ''}) over ${cfg.window_minutes}m window: ${signalSummary}.`;

    const nowIso = new Date(nowMs).toISOString();
    const existingScore = store.phantomRiskScores.find(
      (r) => r.agent_id === agentId
    );
    const record: AgentRiskScoreRecord = {
      agent_id: agentId,
      agent_name: agentName,
      score,
      severity,
      raw_sum: Math.round(rawSum * 100) / 100,
      critical_floor_locked: criticalFloorLocked,
      explanation,
      contributing_signals: contributions,
      window_minutes: cfg.window_minutes,
      calculated_at: nowIso,
      created_at: existingScore?.created_at ?? nowIso,
      updated_at: nowIso,
    };

    if (existingScore) {
      Object.assign(existingScore, record);
    } else {
      store.phantomRiskScores.push(record);
    }

    return record;
  },

  // --- Module B, D, E, F: Core Threat Recording, Correlation, Alerts & Policy Evaluation ---

  recordThreatSignal(
    store: TrustFabricStore,
    params: {
      source_event_id: string;
      request_id: string;
      agent_id: string;
      agent_name: string;
      signal_type: ThreatSignalType;
      source_module: ThreatSourceModule;
      resource_code: string;
      raw_severity: RiskLevelType;
      title: string;
      description: string;
      metadata?: Record<string, unknown>;
      is_demo_data?: boolean;
      created_at?: string;
    }
  ): {
    event: ThreatEventRecord;
    deduplicated: boolean;
    incident: ThreatIncidentRecord;
    riskScore: AgentRiskScoreRecord;
  } {
    // Strict deduplication by source_event_id + signal_type so repeated processing cannot inflate scores
    const existingEvt = store.phantomThreatEvents.find(
      (e) =>
        e.source_event_id === params.source_event_id &&
        e.signal_type === params.signal_type
    );
    if (existingEvt) {
      const riskScore = this.calculateAgentRisk(store, existingEvt.agent_id);
      const incident =
        store.phantomIncidents.find((i) =>
          i.related_event_ids.includes(existingEvt.event_id)
        ) ??
        this.correlateIntoIncident(store, existingEvt, riskScore);
      return {
        event: existingEvt,
        deduplicated: true,
        incident,
        riskScore,
      };
    }

    const cfg = store.phantomScoringConfig;
    const baseWeight = cfg.weights[params.signal_type] ?? 10;
    const nowIso = params.created_at ?? new Date().toISOString();

    const event: ThreatEventRecord = {
      event_id: genId('PNT', 8),
      source_event_id: params.source_event_id,
      request_id: params.request_id,
      agent_id: params.agent_id,
      agent_name: params.agent_name,
      signal_type: params.signal_type,
      source_module: params.source_module,
      resource_code: params.resource_code,
      raw_severity: params.raw_severity,
      base_weight: baseWeight,
      title: params.title,
      description: params.description,
      metadata: params.metadata ?? {},
      is_demo_data: params.is_demo_data ?? false,
      created_at: nowIso,
    };

    store.phantomThreatEvents.push(event);

    const riskScore = this.calculateAgentRisk(
      store,
      params.agent_id,
      Date.parse(nowIso) || Date.now()
    );
    const incident = this.correlateIntoIncident(store, event, riskScore);

    // Re-evaluate risk after correlation so critical_floor_locked reflects open incident state
    const updatedRisk = this.calculateAgentRisk(
      store,
      params.agent_id,
      Date.parse(nowIso) || Date.now()
    );
    incident.threat_score = Math.max(incident.threat_score, updatedRisk.score);
    if (
      SEVERITY_RANK[updatedRisk.severity] > SEVERITY_RANK[incident.severity]
    ) {
      incident.severity = updatedRisk.severity;
    }
    incident.score_explanation = updatedRisk.explanation;

    // Check low-risk combination escalation (>=3 distinct low/medium signals in open incident)
    this.checkLowRiskCombinationEscalation(store, incident, event.is_demo_data);

    // Update containment recommendations & evaluate explicit opt-in automated containment policy
    this.evaluateContainmentRecommendationAndPolicy(store, incident, event);

    // Record SHA-256 Audit event in ORACLE ZERO-compatible ledger
    AuditService.recordAuditEvent(store, {
      request_id: params.request_id || null,
      event_type: `PHANTOMNET Signal: ${params.signal_type}`,
      agent_id: params.agent_id,
      agent_name: params.agent_name,
      resource_name: params.resource_code || 'PHANTOMNET',
      decision: 'DENY',
      severity:
        updatedRisk.severity === 'CRITICAL' || updatedRisk.severity === 'HIGH'
          ? 'CRITICAL'
          : 'WARNING',
      policy_id: incident.incident_id,
      summary: `${params.title} (score=${updatedRisk.score}/100, severity=${updatedRisk.severity}).`,
      payload: {
        event_id: event.event_id,
        incident_id: incident.incident_id,
        signal_type: event.signal_type,
        source_module: event.source_module,
        threat_score: updatedRisk.score,
        severity: updatedRisk.severity,
      },
    });

    // Live WebSocket security defense broadcasts (taskId=null; never mutates agent.trust_score)
    if (params.signal_type === 'REPLAY_ATTACK_ATTEMPT' && params.source_module !== 'GATEWAY') {
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        agentId: params.agent_id,
        taskId: null,
        ownerActorKey: 'system:security-defense',
        payload: {
          category: 'REPLAY_ATTACK_BLOCKED',
          pillar: 'REPLAY_PREVENTION',
          eventId: event.event_id,
          incidentId: incident.incident_id,
          signalType: params.signal_type,
          severity: updatedRisk.severity,
          riskScore: updatedRisk.score,
          summary: params.title,
          detail: params.description,
        },
      });
    }

    if (
      updatedRisk.score >= 35 ||
      updatedRisk.severity === 'HIGH' ||
      updatedRisk.severity === 'CRITICAL'
    ) {
      const detectionState =
        updatedRisk.score >= 70 || updatedRisk.severity === 'CRITICAL'
          ? 'CRITICAL'
          : 'SUSPICIOUS';
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        agentId: params.agent_id,
        taskId: null,
        ownerActorKey: 'system:security-defense',
        payload: {
          category: 'SUSPICIOUS_AGENT_DETECTED',
          pillar: 'SUSPICIOUS_AGENT_DETECTION',
          agentId: params.agent_id,
          agentName: params.agent_name,
          detectionState,
          riskScore: updatedRisk.score,
          severity: updatedRisk.severity,
          signalType: params.signal_type,
          incidentId: incident.incident_id,
          summary: `Suspicious agent '${params.agent_id}' detected (${detectionState}, risk ${updatedRisk.score}/100)`,
          detail: `${params.title} · ${updatedRisk.explanation}`,
        },
      });
    }

    return {
      event,
      deduplicated: false,
      incident,
      riskScore: updatedRisk,
    };
  },

  correlateIntoIncident(
    store: TrustFabricStore,
    event: ThreatEventRecord,
    riskScore: AgentRiskScoreRecord
  ): ThreatIncidentRecord {
    const nowIso = event.created_at;
    const openIncident = store.phantomIncidents.find(
      (inc) =>
        inc.agent_id === event.agent_id &&
        (inc.status === 'NEW' ||
          inc.status === 'INVESTIGATING' ||
          inc.status === 'CONTAINED')
    );

    if (openIncident) {
      const prevSeverity = openIncident.severity;
      if (!openIncident.related_event_ids.includes(event.event_id)) {
        if (openIncident.related_event_ids.length >= 50) {
          openIncident.related_event_ids.shift();
        }
        openIncident.related_event_ids.push(event.event_id);
      }
      if (
        event.request_id &&
        !openIncident.related_request_ids.includes(event.request_id)
      ) {
        if (openIncident.related_request_ids.length >= 50) {
          openIncident.related_request_ids.shift();
        }
        openIncident.related_request_ids.push(event.request_id);
      }

      const candidateSeverity =
        SEVERITY_RANK[event.raw_severity] > SEVERITY_RANK[riskScore.severity]
          ? event.raw_severity
          : riskScore.severity;
      if (
        SEVERITY_RANK[candidateSeverity] > SEVERITY_RANK[openIncident.severity]
      ) {
        openIncident.severity = candidateSeverity;
      }

      openIncident.threat_score = Math.max(
        openIncident.threat_score,
        riskScore.score
      );
      openIncident.score_explanation = riskScore.explanation;
      openIncident.description = `${openIncident.description} | Correlated: ${event.title}`.slice(
        0,
        595
      );
      openIncident.updated_at = nowIso;

      if (SEVERITY_RANK[openIncident.severity] > SEVERITY_RANK[prevSeverity]) {
        this.emitAlert(store, {
          incident_id: openIncident.incident_id,
          agent_id: openIncident.agent_id,
          agent_name: openIncident.agent_name,
          severity: openIncident.severity,
          alert_type: 'SEVERITY_ESCALATED',
          message: `Incident ${openIncident.incident_id} escalated from ${prevSeverity} to ${openIncident.severity} (${event.signal_type}).`,
        });
      }

      if (event.signal_type === 'DECOY_RESOURCE_ACCESS') {
        this.emitAlert(store, {
          incident_id: openIncident.incident_id,
          agent_id: openIncident.agent_id,
          agent_name: openIncident.agent_name,
          severity: 'CRITICAL',
          alert_type: 'DECOY_ACCESS',
          message: `Deception resource '${event.resource_code}' accessed by ${event.agent_name} (${event.agent_id}).`,
        });
      } else if (
        event.signal_type === 'REVOKED_CREDENTIAL_USE' ||
        event.signal_type === 'EXPIRED_CREDENTIAL_USE' ||
        event.signal_type === 'IMPERSONATION_ATTEMPT'
      ) {
        this.emitAlert(store, {
          incident_id: openIncident.incident_id,
          agent_id: openIncident.agent_id,
          agent_name: openIncident.agent_name,
          severity: openIncident.severity,
          alert_type: 'CREDENTIAL_MISUSE',
          message: `Credential anomaly (${event.signal_type}) correlated into ${openIncident.incident_id} for ${event.agent_name}.`,
        });
      }

      return openIncident;
    }

    const initialSeverity =
      SEVERITY_RANK[event.raw_severity] > SEVERITY_RANK[riskScore.severity]
        ? event.raw_severity
        : riskScore.severity;

    const incident: ThreatIncidentRecord = {
      incident_id: genId('INC', 8),
      agent_id: event.agent_id,
      agent_name: event.agent_name,
      incident_type: event.signal_type,
      title: event.title,
      description: event.description,
      severity: initialSeverity,
      threat_score: riskScore.score,
      related_event_ids: [event.event_id],
      related_request_ids: event.request_id ? [event.request_id] : [],
      status: 'NEW',
      containment_status:
        initialSeverity === 'HIGH' || initialSeverity === 'CRITICAL'
          ? 'RECOMMENDED'
          : 'NONE',
      assigned_to: '',
      resolution_notes: '',
      score_explanation: riskScore.explanation,
      is_demo_data: event.is_demo_data,
      created_at: nowIso,
      updated_at: nowIso,
    };

    store.phantomIncidents.push(incident);

    const primaryAlertType: ThreatAlertType =
      event.signal_type === 'DECOY_RESOURCE_ACCESS'
        ? 'DECOY_ACCESS'
        : event.signal_type === 'REVOKED_CREDENTIAL_USE' ||
          event.signal_type === 'EXPIRED_CREDENTIAL_USE' ||
          event.signal_type === 'IMPERSONATION_ATTEMPT'
        ? 'CREDENTIAL_MISUSE'
        : 'NEW_INCIDENT';

    this.emitAlert(store, {
      incident_id: incident.incident_id,
      agent_id: incident.agent_id,
      agent_name: incident.agent_name,
      severity: incident.severity,
      alert_type: primaryAlertType,
      message: `${incident.title} — Agent ${incident.agent_name} (${incident.agent_id}) triggered ${incident.incident_id}.`,
    });

    return incident;
  },

  checkLowRiskCombinationEscalation(
    store: TrustFabricStore,
    incident: ThreatIncidentRecord,
    isDemoData: boolean
  ): void {
    const relatedEvents = store.phantomThreatEvents.filter((e) =>
      incident.related_event_ids.includes(e.event_id)
    );
    const alreadyEscalated = relatedEvents.some(
      (e) => e.signal_type === 'LOW_RISK_COMBINATION_ESCALATION'
    );
    if (alreadyEscalated) return;

    const distinctLowMediumSignals = new Set(
      relatedEvents
        .filter((e) => e.base_weight <= 25)
        .map((e) => e.signal_type)
    );
    if (distinctLowMediumSignals.size >= 3) {
      this.recordThreatSignal(store, {
        source_event_id: `COMBO-${incident.incident_id}`,
        request_id: incident.related_request_ids[0] || '',
        agent_id: incident.agent_id,
        agent_name: incident.agent_name,
        signal_type: 'LOW_RISK_COMBINATION_ESCALATION',
        source_module: 'PHANTOMNET',
        resource_code: 'CORRELATION_MESH',
        raw_severity: 'HIGH',
        title: 'Correlated Low-Risk Signal Escalation',
        description: `Agent accumulated ${distinctLowMediumSignals.size} distinct suspicious signals (${Array.from(distinctLowMediumSignals).join(', ')}) inside correlation window.`,
        is_demo_data: isDemoData,
      });
    }
  },

  evaluateContainmentRecommendationAndPolicy(
    store: TrustFabricStore,
    incident: ThreatIncidentRecord,
    event: ThreatEventRecord
  ): void {
    const policy = store.phantomContainmentPolicy;
    const isHighOrCritical =
      incident.severity === 'HIGH' || incident.severity === 'CRITICAL';

    if (
      isHighOrCritical &&
      incident.containment_status === 'NONE'
    ) {
      incident.containment_status = 'RECOMMENDED';
      this.emitAlert(store, {
        incident_id: incident.incident_id,
        agent_id: incident.agent_id,
        agent_name: incident.agent_name,
        severity: incident.severity,
        alert_type: 'CONTAINMENT_RECOMMENDED',
        message: `Containment recommended for ${incident.agent_name} (${incident.agent_id}) under incident ${incident.incident_id}.`,
      });
    }

    // Controlled containment: NEVER auto-suspend solely on high score; ONLY when explicit admin policy authorizes it
    const shouldAutoContain =
      (policy.auto_contain_on_decoy &&
        event.signal_type === 'DECOY_RESOURCE_ACCESS') ||
      (policy.auto_contain_on_bypass &&
        event.signal_type === 'GATEWAY_BYPASS_ATTEMPT') ||
      (policy.auto_contain_critical_threshold !== null &&
        incident.threat_score >= policy.auto_contain_critical_threshold);

    if (shouldAutoContain && incident.containment_status !== 'CONTAINED') {
      const agent = IdentityService.getAgent(store, incident.agent_id);
      if (agent && agent.status === 'ACTIVE') {
        this.executeContainment(store, incident.incident_id, {
          reason: `Automated policy containment triggered by ${event.signal_type}.`,
          revoke_credentials: true,
          mode: 'POLICY_AUTO',
          executed_by: 'PHANTOMNET-POLICY-ENGINE',
        });
      }
    }
  },

  emitAlert(
    store: TrustFabricStore,
    params: {
      incident_id: string;
      agent_id: string;
      agent_name: string;
      severity: RiskLevelType;
      alert_type: ThreatAlertType;
      message: string;
    }
  ): ThreatAlertRecord {
    const now = new Date().toISOString();
    const alert: ThreatAlertRecord = {
      alert_id: genId('ALT', 8),
      incident_id: params.incident_id,
      agent_id: params.agent_id,
      agent_name: params.agent_name,
      severity: params.severity,
      alert_type: params.alert_type,
      message: params.message,
      acknowledged: false,
      acknowledged_by: '',
      acknowledged_at: null,
      created_at: now,
      updated_at: now,
    };
    store.phantomAlerts.push(alert);
    return alert;
  },

  // --- Platform Boundary Observation Hooks ---

  observeGatewayEvaluation(
    store: TrustFabricStore,
    ctx: {
      request_id: string;
      claimed_agent_id: string;
      authenticated_agent: AgentRecord | null;
      resource_code: string;
      resource_classification: string;
      is_decoy: boolean;
      action: AllowedAction;
      decision: 'ALLOW' | 'DENY';
      identity_ok: boolean;
      auth_reason: string;
      permission_ok: boolean;
      policy_reason: string;
      risk_signal: string | null;
      is_demo_data?: boolean;
    }
  ): void {
    const targetAgentId = ctx.authenticated_agent?.id || ctx.claimed_agent_id;
    const targetAgentName =
      ctx.authenticated_agent?.name || ctx.claimed_agent_id;
    const isDemo = ctx.is_demo_data ?? false;

    // 1. Check unusual request frequency across recent access requests (including ALLOW/DENY)
    const nowMs = Date.now();
    const oneMinuteAgo = nowMs - 60_000;
    const recentAgentReqs = store.accessRequests.filter(
      (r) =>
        (r.authenticated_agent_id === targetAgentId ||
          r.claimed_agent_id === targetAgentId) &&
        Date.parse(r.created_at) >= oneMinuteAgo
    ).length;

    const freqThreshold = store.phantomScoringConfig.frequency_threshold_per_minute;
    if (recentAgentReqs >= freqThreshold) {
      const minuteBucket = Math.floor(nowMs / 60_000);
      this.recordThreatSignal(store, {
        source_event_id: `FREQ-${targetAgentId}-${minuteBucket}`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'UNUSUAL_REQUEST_FREQUENCY',
        source_module: 'GATEWAY',
        resource_code: ctx.resource_code,
        raw_severity: 'MEDIUM',
        title: `Unusual Request Frequency (${recentAgentReqs} req/min)`,
        description: `Agent '${targetAgentId}' exceeded ${freqThreshold} requests/minute threshold.`,
        is_demo_data: isDemo,
      });
    }

    // Valid ALLOW requests produce NO false-positive threat incidents!
    if (ctx.decision === 'ALLOW') {
      return;
    }

    // 2. Deception resource interaction
    if (ctx.is_decoy) {
      const decoy = store.decoys.find(
        (d) =>
          d.resource_code === ctx.resource_code.toUpperCase() ||
          d.decoy_id === ctx.resource_code
      );
      if (decoy) {
        decoy.hit_count += 1;
        decoy.updated_at = new Date().toISOString();
      }
      this.recordThreatSignal(store, {
        source_event_id: `GW-${ctx.request_id}-DECOY`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'DECOY_RESOURCE_ACCESS',
        source_module: 'PHANTOMNET',
        resource_code: ctx.resource_code,
        raw_severity: 'CRITICAL',
        title: `Deception Trap Triggered: ${ctx.resource_code}`,
        description: `Agent '${targetAgentName}' attempted '${ctx.action}' against synthetic decoy '${ctx.resource_code}'.`,
        metadata: { decoy_id: decoy?.decoy_id ?? null },
        is_demo_data: isDemo,
      });
      return;
    }

    // 3. Identity & credential failures
    if (!ctx.identity_ok) {
      const lower = ctx.auth_reason.toLowerCase();
      if (lower.includes('impersonate')) {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-IMPERSONATION`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'IMPERSONATION_ATTEMPT',
          source_module: 'DELEGATE_ZERO',
          resource_code: ctx.resource_code,
          raw_severity: 'CRITICAL',
          title: `Agent Impersonation Attempt (${targetAgentId} -> ${ctx.claimed_agent_id})`,
          description: ctx.auth_reason,
          metadata: { claimed_agent_id: ctx.claimed_agent_id },
          is_demo_data: isDemo,
        });
        return;
      }
      if (lower.includes('revoked') || lower.includes('deactivated')) {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-REVOKED`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'REVOKED_CREDENTIAL_USE',
          source_module: 'DELEGATE_ZERO',
          resource_code: ctx.resource_code,
          raw_severity: 'HIGH',
          title: 'Revoked Agent Credential Usage',
          description: ctx.auth_reason,
          is_demo_data: isDemo,
        });
        return;
      }
      if (lower.includes('expired')) {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-EXPIRED`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'EXPIRED_CREDENTIAL_USE',
          source_module: 'DELEGATE_ZERO',
          resource_code: ctx.resource_code,
          raw_severity: 'MEDIUM',
          title: 'Expired Agent Credential Usage',
          description: ctx.auth_reason,
          is_demo_data: isDemo,
        });
        return;
      }
      if (
        lower.includes('not active') &&
        ctx.authenticated_agent &&
        (ctx.authenticated_agent.status === 'SUSPENDED' ||
          ctx.authenticated_agent.status === 'DEACTIVATED')
      ) {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-POSTSUSP`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'POST_SUSPENSION_ACTIVITY',
          source_module: 'DELEGATE_ZERO',
          resource_code: ctx.resource_code,
          raw_severity: 'HIGH',
          title: `Post-${ctx.authenticated_agent.status} Activity Attempt`,
          description: `Agent '${targetAgentId}' attempted '${ctx.action}' on '${ctx.resource_code}' while ${ctx.authenticated_agent.status}.`,
          is_demo_data: isDemo,
        });
        return;
      }
      this.recordThreatSignal(store, {
        source_event_id: `GW-${ctx.request_id}-AUTHFAIL`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'REPEATED_AUTH_FAILURE',
        source_module: 'DELEGATE_ZERO',
        resource_code: ctx.resource_code,
        raw_severity: 'LOW',
        title: 'Gateway Authentication Failure',
        description: ctx.auth_reason,
        is_demo_data: isDemo,
      });
      return;
    }

    // 4. Unauthorized confidential export
    if (
      ctx.action === 'export' &&
      ctx.resource_classification.toUpperCase() === 'CONFIDENTIAL'
    ) {
      this.recordThreatSignal(store, {
        source_event_id: `GW-${ctx.request_id}-CONFEXPORT`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'UNAUTHORIZED_CONFIDENTIAL_EXPORT',
        source_module: 'DATASHADOW',
        resource_code: ctx.resource_code,
        raw_severity: 'HIGH',
        title: `Unauthorized Confidential Export Blocked (${ctx.resource_code})`,
        description: ctx.policy_reason,
        is_demo_data: isDemo,
      });
      return;
    }

    // 5. Out-of-scope delegation attempt (delegated agent or expired/revoked delegation probing beyond bounds)
    const agent = ctx.authenticated_agent;
    const hasDelegationContext =
      agent !== null &&
      (agent.delegation_depth > 1 ||
        store.delegations.some((d) => d.child_agent_id === agent.id));
    if (!ctx.permission_ok && hasDelegationContext) {
      this.recordThreatSignal(store, {
        source_event_id: `GW-${ctx.request_id}-DELEGATION`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'OUT_OF_SCOPE_DELEGATION_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        resource_code: ctx.resource_code,
        raw_severity: 'HIGH',
        title: `Out-of-Scope Delegated Access Probe (${ctx.resource_code})`,
        description: `Delegated agent '${targetAgentName}' attempted unauthorized '${ctx.action}' on '${ctx.resource_code}'.`,
        is_demo_data: isDemo,
      });
      return;
    }

    // 6. Restricted CONFIDENTIAL tier unauthorized access vs repeated unauthorized access
    if (ctx.resource_classification.toUpperCase() === 'CONFIDENTIAL') {
      const priorDenials = store.phantomThreatEvents.filter(
        (e) =>
          e.agent_id === targetAgentId &&
          (e.signal_type === 'RESTRICTED_TIER_ACCESS_ATTEMPT' ||
            e.signal_type === 'REPEATED_UNAUTHORIZED_ACCESS')
      ).length;

      if (priorDenials === 0) {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-RESTRICTED`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'RESTRICTED_TIER_ACCESS_ATTEMPT',
          source_module: 'DATASHADOW',
          resource_code: ctx.resource_code,
          raw_severity: 'MEDIUM',
          title: `Unauthorized Confidential Tier Access (${ctx.resource_code})`,
          description: ctx.policy_reason,
          is_demo_data: isDemo,
        });
      } else {
        this.recordThreatSignal(store, {
          source_event_id: `GW-${ctx.request_id}-REPEATED`,
          request_id: ctx.request_id,
          agent_id: targetAgentId,
          agent_name: targetAgentName,
          signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
          source_module: 'GATEWAY',
          resource_code: ctx.resource_code,
          raw_severity: 'MEDIUM',
          title: `Repeated Unauthorized Access Probe (${ctx.resource_code})`,
          description: ctx.policy_reason,
          is_demo_data: isDemo,
        });
      }
      return;
    }

    // 7. Standard denied access -> repeated unauthorized access signal
    this.recordThreatSignal(store, {
      source_event_id: `GW-${ctx.request_id}-DENY`,
      request_id: ctx.request_id,
      agent_id: targetAgentId,
      agent_name: targetAgentName,
      signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
      source_module: 'GATEWAY',
      resource_code: ctx.resource_code,
      raw_severity: 'LOW',
      title: `Unauthorized Access Attempt (${ctx.resource_code})`,
      description: ctx.policy_reason,
      is_demo_data: isDemo,
    });
  },

  observeSecureIngest(
    store: TrustFabricStore,
    ctx: {
      request_id: string;
      event_id: string;
      claimed_agent_id: string;
      authenticated_agent: AgentRecord | null;
      destination_id: string;
      resource_code: string;
      data_classification: ClassificationLevel;
      decision: 'ALLOW' | 'DENY';
      error_code: string;
      reason: string;
    }
  ): void {
    if (ctx.decision === 'ALLOW') return;

    const targetAgentId = ctx.authenticated_agent?.id || ctx.claimed_agent_id;
    const targetAgentName =
      ctx.authenticated_agent?.name || ctx.claimed_agent_id;

    if (ctx.error_code === 'DECOY_RESOURCE_DENIED') {
      const decoy = store.decoys.find(
        (d) =>
          d.resource_code === ctx.resource_code.toUpperCase() ||
          d.decoy_id === ctx.resource_code
      );
      if (decoy) {
        decoy.hit_count += 1;
        decoy.updated_at = new Date().toISOString();
      }
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-DECOY`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'DECOY_RESOURCE_ACCESS',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.resource_code,
        raw_severity: 'CRITICAL',
        title: `Secure Ingest Decoy Probe: ${ctx.resource_code}`,
        description: ctx.reason,
      });
      return;
    }

    if (ctx.error_code === 'AGENT_IMPERSONATION_DENIED') {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-IMPERSONATION`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'IMPERSONATION_ATTEMPT',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'CRITICAL',
        title: 'Secure Ingest Agent Impersonation Attempt',
        description: ctx.reason,
      });
      return;
    }

    if (ctx.error_code === 'CREDENTIAL_REVOKED') {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-REVOKED`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'REVOKED_CREDENTIAL_USE',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'HIGH',
        title: 'Secure Ingest with Revoked Credential',
        description: ctx.reason,
      });
      return;
    }

    if (ctx.error_code === 'CREDENTIAL_EXPIRED') {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-EXPIRED`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'EXPIRED_CREDENTIAL_USE',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'MEDIUM',
        title: 'Secure Ingest with Expired Credential',
        description: ctx.reason,
      });
      return;
    }

    if (ctx.error_code === 'AGENT_INACTIVE') {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-INACTIVE`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'POST_SUSPENSION_ACTIVITY',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'HIGH',
        title: 'Secure Ingest Attempt by Suspended/Inactive Agent',
        description: ctx.reason,
      });
      return;
    }

    if (
      ctx.error_code === 'DUPLICATE_REQUEST_ID' ||
      ctx.error_code === 'REPLAYED_NONCE' ||
      ctx.error_code === 'EXPIRED_TIMESTAMP'
    ) {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-REPLAY`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'REPLAY_ATTACK_ATTEMPT',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'HIGH',
        title: `Secure Ingest Replay Attempt (${ctx.error_code})`,
        description: ctx.reason,
      });
      return;
    }

    if (ctx.error_code === 'AGENT_AUTH_FAILED') {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-AUTHFAIL`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'REPEATED_AUTH_FAILURE',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.destination_id,
        raw_severity: 'LOW',
        title: 'Secure Ingest Authentication Failure',
        description: ctx.reason,
      });
      return;
    }

    if (
      ctx.data_classification === 'CONFIDENTIAL' ||
      ctx.error_code === 'UNAPPROVED_DESTINATION' ||
      ctx.error_code === 'DISABLED_DESTINATION' ||
      ctx.error_code === 'DESTINATION_AGENT_DENIED' ||
      ctx.error_code === 'DESTINATION_CLASSIFICATION_DENIED' ||
      ctx.error_code === 'CONFIDENTIAL_EXPORT_UNAUTHORIZED' ||
      ctx.error_code === 'CLASSIFICATION_MISMATCH'
    ) {
      this.recordThreatSignal(store, {
        source_event_id: `ING-${ctx.event_id}-EXPORTDENY`,
        request_id: ctx.request_id,
        agent_id: targetAgentId,
        agent_name: targetAgentName,
        signal_type: 'UNAUTHORIZED_CONFIDENTIAL_EXPORT',
        source_module: 'SECURE_INGEST',
        resource_code: ctx.resource_code,
        raw_severity: 'HIGH',
        title: `Unauthorized Secure Ingest Export (${ctx.error_code})`,
        description: ctx.reason,
      });
      return;
    }

    this.recordThreatSignal(store, {
      source_event_id: `ING-${ctx.event_id}-DENY`,
      request_id: ctx.request_id,
      agent_id: targetAgentId,
      agent_name: targetAgentName,
      signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
      source_module: 'SECURE_INGEST',
      resource_code: ctx.resource_code,
      raw_severity: 'MEDIUM',
      title: `Secure Ingest Denied (${ctx.error_code})`,
      description: ctx.reason,
    });
  },

  observeLifecycleEvent(
    store: TrustFabricStore,
    ctx: {
      source_event_id: string;
      agent_id: string;
      agent_name: string;
      signal_type: ThreatSignalType;
      resource_code: string;
      raw_severity: RiskLevelType;
      title: string;
      description: string;
    }
  ): void {
    this.recordThreatSignal(store, {
      source_event_id: ctx.source_event_id,
      request_id: '',
      agent_id: ctx.agent_id,
      agent_name: ctx.agent_name,
      signal_type: ctx.signal_type,
      source_module: 'DELEGATE_ZERO',
      resource_code: ctx.resource_code,
      raw_severity: ctx.raw_severity,
      title: ctx.title,
      description: ctx.description,
    });
  },

  observeBypassAttempt(
    store: TrustFabricStore,
    ctx: {
      source_event_id?: string;
      request_id?: string;
      agent_id: string;
      resource_code: string;
      detail: string;
      is_demo_data?: boolean;
    }
  ) {
    const agent = IdentityService.getAgent(store, ctx.agent_id);
    return this.recordThreatSignal(store, {
      source_event_id:
        ctx.source_event_id || `BYPASS-${genId('REQ', 6)}`,
      request_id: ctx.request_id || '',
      agent_id: ctx.agent_id,
      agent_name: agent?.name || ctx.agent_id,
      signal_type: 'GATEWAY_BYPASS_ATTEMPT',
      source_module: 'PHANTOMNET',
      resource_code: ctx.resource_code,
      raw_severity: 'CRITICAL',
      title: `Gateway Bypass Attempt (${ctx.resource_code})`,
      description: ctx.detail,
      is_demo_data: ctx.is_demo_data ?? false,
    });
  },

  // --- Module D: Incident Management ---

  listIncidents(
    store: TrustFabricStore,
    filters?: {
      status?: IncidentStatusType;
      severity?: RiskLevelType;
      agent_id?: string;
      limit?: number;
      offset?: number;
    }
  ): PaginatedResult<ThreatIncidentRecord> {
    let list = [...store.phantomIncidents].reverse();
    if (filters?.status) {
      list = list.filter((i) => i.status === filters.status);
    }
    if (filters?.severity) {
      list = list.filter((i) => i.severity === filters.severity);
    }
    if (filters?.agent_id) {
      list = list.filter((i) => i.agent_id === filters.agent_id);
    }
    return paginate(list, filters?.limit, filters?.offset);
  },

  getIncidentDetail(
    store: TrustFabricStore,
    incidentId: string
  ): {
    incident: ThreatIncidentRecord;
    events: ThreatEventRecord[];
    alerts: ThreatAlertRecord[];
    containment_actions: ContainmentActionRecord[];
    risk_score: AgentRiskScoreRecord;
  } {
    const incident = store.phantomIncidents.find(
      (i) => i.incident_id === incidentId
    );
    if (!incident) {
      throw new PhantomNetNotFoundError(`Incident '${incidentId}' not found.`);
    }
    const events = store.phantomThreatEvents
      .filter((e) => incident.related_event_ids.includes(e.event_id))
      .reverse();
    const alerts = store.phantomAlerts
      .filter((a) => a.incident_id === incidentId)
      .reverse();
    const containment_actions = store.phantomContainmentActions
      .filter((c) => c.incident_id === incidentId)
      .reverse();
    const risk_score = this.calculateAgentRisk(store, incident.agent_id);
    return {
      incident,
      events,
      alerts,
      containment_actions,
      risk_score,
    };
  },

  updateIncident(
    store: TrustFabricStore,
    incidentId: string,
    patch: {
      status?: IncidentStatusType;
      assigned_to?: string;
      resolution_notes?: string;
    },
    actor: string
  ): ThreatIncidentRecord {
    const incident = store.phantomIncidents.find(
      (i) => i.incident_id === incidentId
    );
    if (!incident) {
      throw new PhantomNetNotFoundError(`Incident '${incidentId}' not found.`);
    }

    if (
      patch.status === 'FALSE_POSITIVE' &&
      !(patch.resolution_notes && patch.resolution_notes.trim().length >= 3) &&
      !incident.resolution_notes.trim()
    ) {
      throw new PhantomNetValidationError(
        'Marking an incident as FALSE_POSITIVE requires a clear resolution_notes explanation.'
      );
    }

    if (patch.status !== undefined) incident.status = patch.status;
    if (patch.assigned_to !== undefined)
      incident.assigned_to = patch.assigned_to.trim();
    if (patch.resolution_notes !== undefined)
      incident.resolution_notes = patch.resolution_notes.trim();
    incident.updated_at = new Date().toISOString();

    if (
      patch.status === 'RESOLVED' ||
      patch.status === 'FALSE_POSITIVE'
    ) {
      this.calculateAgentRisk(store, incident.agent_id);
      this.emitAlert(store, {
        incident_id: incident.incident_id,
        agent_id: incident.agent_id,
        agent_name: incident.agent_name,
        severity: incident.severity,
        alert_type: 'INCIDENT_RESOLVED',
        message: `Incident ${incident.incident_id} marked ${incident.status} by ${actor}.`,
      });
    }

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Incident Updated',
      agent_id: incident.agent_id,
      agent_name: incident.agent_name,
      resource_name: incident.incident_id,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: incident.incident_id,
      summary: `Updated incident ${incident.incident_id}: status=${incident.status}, assigned_to=${incident.assigned_to || 'unassigned'}.`,
      payload: {
        incident_id: incident.incident_id,
        status: incident.status,
        assigned_to: incident.assigned_to,
        resolution_notes: incident.resolution_notes,
        updated_by: actor,
      },
    });

    return incident;
  },

  // --- Module E: Controlled Agent Containment & Recovery ---

  executeContainment(
    store: TrustFabricStore,
    incidentId: string,
    params: {
      reason: string;
      revoke_credentials?: boolean;
      duration_minutes?: number | null;
      mode?: 'MANUAL' | 'POLICY_AUTO';
      executed_by: string;
    }
  ): {
    incident: ThreatIncidentRecord;
    agent: AgentRecord;
    action: ContainmentActionRecord;
  } {
    const incident = store.phantomIncidents.find(
      (i) => i.incident_id === incidentId
    );
    if (!incident) {
      throw new PhantomNetNotFoundError(`Incident '${incidentId}' not found.`);
    }

    const agent = IdentityService.getAgent(store, incident.agent_id);
    if (!agent) {
      throw new PhantomNetNotFoundError(
        `Target agent '${incident.agent_id}' not found.`
      );
    }

    if (
      incident.containment_status === 'CONTAINED' ||
      agent.status === 'SUSPENDED' ||
      agent.status === 'DEACTIVATED'
    ) {
      throw new PhantomNetConflictError(
        `Agent '${agent.id}' is already contained/suspended (status=${agent.status}).`
      );
    }

    IdentityService.updateAgent(store, agent, {
      status: 'SUSPENDED',
      trust_score: Math.max(5, agent.trust_score - 35),
    });

    const revokeCreds = params.revoke_credentials ?? false;
    if (revokeCreds) {
      const now = new Date().toISOString();
      for (const cred of store.credentials) {
        if (cred.agent_id === agent.id && cred.is_active) {
          IdentityService.revokeCredential(
            store,
            agent.id,
            cred.id,
            `PHANTOMNET containment (${incident.incident_id}): ${params.reason}`
          );
          cred.revoked_at = now;
        }
      }
      store.demoSandboxSecrets.delete(agent.id);
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const durationMins =
      params.duration_minutes ??
      store.phantomContainmentPolicy.default_containment_duration_minutes;
    const expiresAt = durationMins
      ? new Date(nowMs + durationMins * 60_000).toISOString()
      : null;

    incident.containment_status = 'CONTAINED';
    incident.status = 'CONTAINED';
    incident.updated_at = nowIso;

    const action: ContainmentActionRecord = {
      action_id: genId('CNT', 8),
      incident_id: incident.incident_id,
      agent_id: agent.id,
      action_type: params.mode === 'POLICY_AUTO' ? 'AUTO_CONTAIN' : 'CONTAIN',
      mode: params.mode ?? 'MANUAL',
      reason: params.reason.trim(),
      revoke_credentials: revokeCreds,
      resulting_agent_status: agent.status,
      expires_at: expiresAt,
      executed_by: params.executed_by,
      created_at: nowIso,
    };
    store.phantomContainmentActions.push(action);

    this.emitAlert(store, {
      incident_id: incident.incident_id,
      agent_id: agent.id,
      agent_name: agent.name,
      severity: 'CRITICAL',
      alert_type: 'CONTAINMENT_EXECUTED',
      message: `Agent ${agent.name} (${agent.id}) suspended under ${incident.incident_id}${revokeCreds ? ' with credentials revoked' : ''}.`,
    });

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Agent Contained',
      agent_id: agent.id,
      agent_name: agent.name,
      resource_name: incident.incident_id,
      decision: 'DENY',
      severity: 'CRITICAL',
      policy_id: action.action_id,
      summary: `Contained agent ${agent.name} (${agent.id}) for incident ${incident.incident_id}: ${params.reason}`,
      payload: {
        action_id: action.action_id,
        mode: action.mode,
        revoke_credentials: revokeCreds,
        executed_by: params.executed_by,
      },
    });

    return { incident, agent, action };
  },

  releaseContainment(
    store: TrustFabricStore,
    incidentId: string,
    params: {
      reason: string;
      resolve_incident?: boolean;
      executed_by: string;
    }
  ): {
    incident: ThreatIncidentRecord;
    agent: AgentRecord;
    action: ContainmentActionRecord;
  } {
    const incident = store.phantomIncidents.find(
      (i) => i.incident_id === incidentId
    );
    if (!incident) {
      throw new PhantomNetNotFoundError(`Incident '${incidentId}' not found.`);
    }

    const agent = IdentityService.getAgent(store, incident.agent_id);
    if (!agent) {
      throw new PhantomNetNotFoundError(
        `Target agent '${incident.agent_id}' not found.`
      );
    }

    if (agent.status === 'DEACTIVATED') {
      throw new PhantomNetConflictError(
        `Agent '${agent.id}' is permanently DEACTIVATED and cannot be released via containment recovery.`
      );
    }

    if (
      incident.containment_status !== 'CONTAINED' &&
      agent.status !== 'SUSPENDED'
    ) {
      throw new PhantomNetConflictError(
        `Agent '${agent.id}' is not currently contained or suspended.`
      );
    }

    IdentityService.updateAgent(store, agent, {
      status: 'ACTIVE',
    });

    const nowIso = new Date().toISOString();
    incident.containment_status = 'RELEASED';
    incident.status = params.resolve_incident ? 'RESOLVED' : 'INVESTIGATING';
    if (params.reason) {
      incident.resolution_notes = params.reason.trim();
    }
    incident.updated_at = nowIso;

    const action: ContainmentActionRecord = {
      action_id: genId('CNT', 8),
      incident_id: incident.incident_id,
      agent_id: agent.id,
      action_type: 'RELEASE',
      mode: 'MANUAL',
      reason: params.reason.trim(),
      revoke_credentials: false,
      resulting_agent_status: agent.status,
      expires_at: null,
      executed_by: params.executed_by,
      created_at: nowIso,
    };
    store.phantomContainmentActions.push(action);

    this.calculateAgentRisk(store, agent.id);

    if (incident.status === 'RESOLVED') {
      this.emitAlert(store, {
        incident_id: incident.incident_id,
        agent_id: agent.id,
        agent_name: agent.name,
        severity: incident.severity,
        alert_type: 'INCIDENT_RESOLVED',
        message: `Agent ${agent.name} released from containment and incident ${incident.incident_id} resolved by ${params.executed_by}.`,
      });
    }

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Containment Released',
      agent_id: agent.id,
      agent_name: agent.name,
      resource_name: incident.incident_id,
      decision: 'ALLOW',
      severity: 'WARNING',
      policy_id: action.action_id,
      summary: `Released containment for agent ${agent.name} (${agent.id}): ${params.reason}`,
      payload: {
        action_id: action.action_id,
        resulting_status: agent.status,
        incident_status: incident.status,
        executed_by: params.executed_by,
      },
    });

    return { incident, agent, action };
  },

  // --- Module F: Alerts & Feeds ---

  listThreatEvents(
    store: TrustFabricStore,
    filters?: {
      agent_id?: string;
      severity?: RiskLevelType;
      signal_type?: string;
      limit?: number;
      offset?: number;
    }
  ): PaginatedResult<ThreatEventRecord> {
    let list = [...store.phantomThreatEvents].reverse();
    if (filters?.agent_id) list = list.filter((e) => e.agent_id === filters.agent_id);
    if (filters?.severity) list = list.filter((e) => e.raw_severity === filters.severity);
    if (filters?.signal_type)
      list = list.filter((e) => e.signal_type === filters.signal_type);
    return paginate(list, filters?.limit, filters?.offset);
  },

  listAlerts(
    store: TrustFabricStore,
    filters?: {
      acknowledged?: boolean;
      severity?: RiskLevelType;
      limit?: number;
      offset?: number;
    }
  ): PaginatedResult<ThreatAlertRecord> {
    let list = [...store.phantomAlerts].reverse();
    if (filters?.acknowledged !== undefined) {
      list = list.filter((a) => a.acknowledged === filters.acknowledged);
    }
    if (filters?.severity) {
      list = list.filter((a) => a.severity === filters.severity);
    }
    return paginate(list, filters?.limit, filters?.offset);
  },

  acknowledgeAlert(
    store: TrustFabricStore,
    alertId: string,
    actor: string
  ): ThreatAlertRecord {
    const alert = store.phantomAlerts.find((a) => a.alert_id === alertId);
    if (!alert) {
      throw new PhantomNetNotFoundError(`Alert '${alertId}' not found.`);
    }
    if (alert.acknowledged) {
      throw new PhantomNetConflictError(
        `Alert '${alertId}' has already been acknowledged.`
      );
    }
    const now = new Date().toISOString();
    alert.acknowledged = true;
    alert.acknowledged_by = actor;
    alert.acknowledged_at = now;
    alert.updated_at = now;

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'PHANTOMNET Alert Acknowledged',
      agent_id: alert.agent_id,
      agent_name: alert.agent_name,
      resource_name: alert.incident_id || alert.alert_id,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: alert.alert_id,
      summary: `Alert ${alert.alert_id} acknowledged by ${actor}.`,
      payload: { alert_id: alert.alert_id, acknowledged_by: actor },
    });

    return alert;
  },

  // --- Analytics Aggregation ---

  getAnalytics(store: TrustFabricStore): PhantomNetAnalyticsSummary {
    const severityDistribution: Record<RiskLevelType, number> = {
      LOW: 0,
      MEDIUM: 0,
      HIGH: 0,
      CRITICAL: 0,
    };
    const statusDistribution: Record<IncidentStatusType, number> = {
      NEW: 0,
      INVESTIGATING: 0,
      CONTAINED: 0,
      RESOLVED: 0,
      FALSE_POSITIVE: 0,
    };

    for (const inc of store.phantomIncidents) {
      severityDistribution[inc.severity] =
        (severityDistribution[inc.severity] ?? 0) + 1;
      statusDistribution[inc.status] =
        (statusDistribution[inc.status] ?? 0) + 1;
    }

    const signalCounts: Record<string, number> = {};
    const timelineMap = new Map<string, { events: number; critical: number }>();

    for (const evt of store.phantomThreatEvents) {
      signalCounts[evt.signal_type] = (signalCounts[evt.signal_type] ?? 0) + 1;
      const bucket = evt.created_at.slice(0, 16); // YYYY-MM-DDTHH:MM
      const cur = timelineMap.get(bucket) ?? { events: 0, critical: 0 };
      cur.events += 1;
      if (evt.raw_severity === 'CRITICAL') cur.critical += 1;
      timelineMap.set(bucket, cur);
    }

    const topSignals = Object.entries(signalCounts)
      .map(([signal_type, count]) => ({ signal_type, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);

    const topTargetedAgents = store.agents
      .map((a) => {
        const risk =
          store.phantomRiskScores.find((r) => r.agent_id === a.id) ??
          this.calculateAgentRisk(store, a.id);
        const eventCount = store.phantomThreatEvents.filter(
          (e) => e.agent_id === a.id
        ).length;
        return {
          agent_id: a.id,
          agent_name: a.name,
          score: risk.score,
          severity: risk.severity,
          event_count: eventCount,
        };
      })
      .sort((a, b) => b.score - a.score || b.event_count - a.event_count);

    return {
      total_threat_events: store.phantomThreatEvents.length,
      total_incidents: store.phantomIncidents.length,
      open_incidents: store.phantomIncidents.filter(
        (i) => i.status !== 'RESOLVED' && i.status !== 'FALSE_POSITIVE'
      ).length,
      contained_agents: store.agents.filter((a) => a.status === 'SUSPENDED').length,
      unacknowledged_alerts: store.phantomAlerts.filter((a) => !a.acknowledged)
        .length,
      active_decoys: store.decoys.filter((d) => d.status === 'ACTIVE').length,
      total_decoy_hits: store.decoys.reduce((acc, d) => acc + d.hit_count, 0),
      severity_distribution: severityDistribution,
      incident_status_distribution: statusDistribution,
      top_targeted_agents: topTargetedAgents,
      top_signals: topSignals,
      timeline: Array.from(timelineMap.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .slice(-12)
        .map(([bucket, vals]) => ({ bucket, ...vals })),
    };
  },
};
