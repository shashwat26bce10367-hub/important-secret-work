import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  BehavioralAgentBaseline,
  BehavioralBaselineType,
  BehavioralEvidenceCoverage,
  UnifiedSecurityEvent,
} from '../../types.ts';
import { UnifiedEventCollector } from '../intelligence/unifiedEventCollector.ts';

export const CORE_BEHAVIORAL_AGENT_IDS = [
  'AGT-RES-001',
  'AGT-FIN-001',
  'AGT-HR-001',
  'AGT-SUP-001',
  'AGT-OPS-001',
] as const;

const CORE_AGENT_ID_SET = new Set<string>(CORE_BEHAVIORAL_AGENT_IDS);

function uniqueStrings(values: Array<string | null | undefined>): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const v of values) {
    if (v && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

function getClassificationForResource(
  store: TrustFabricStore,
  resourceCode: string
): string | null {
  const res = store.resources.find(
    (r) => r.code === resourceCode || r.id === resourceCode
  );
  if (res) return res.classification.toUpperCase();
  const decoy = store.decoys.find(
    (d) => d.resource_code === resourceCode || d.decoy_id === resourceCode
  );
  if (decoy) return 'CONFIDENTIAL';
  return null;
}

function determineBaselineTypeAndConfidence(
  observedEvents: number,
  syntheticEvents: number,
  distinctModules: number,
  isSyntheticActor: boolean
): {
  baseline_type: BehavioralBaselineType;
  baseline_confidence: number;
  evidence_coverage: BehavioralEvidenceCoverage;
  cold_start_reason: string | null;
} {
  // Pure synthetic actor (SIM-AGT-*) can NEVER produce OBSERVED_BASELINE
  if (isSyntheticActor) {
    if (syntheticEvents === 0) {
      return {
        baseline_type: 'COLD_START',
        baseline_confidence: 0,
        evidence_coverage: 'NONE',
        cold_start_reason:
          'Synthetic simulation actor has no recorded events in the analysis window.',
      };
    }
    const conf = Number(
      Math.min(0.82, 0.35 + syntheticEvents * 0.08 + distinctModules * 0.05).toFixed(2)
    );
    return {
      baseline_type: 'SYNTHETIC_DEMO_BASELINE',
      baseline_confidence: conf,
      evidence_coverage:
        syntheticEvents >= 5 ? 'MODERATE' : 'LIMITED',
      cold_start_reason: null,
    };
  }

  // Real/core agent: distinguish strictly between observed history and synthetic history
  if (observedEvents === 0 && syntheticEvents === 0) {
    return {
      baseline_type: 'COLD_START',
      baseline_confidence: 0,
      evidence_coverage: 'NONE',
      cold_start_reason:
        'No live or historical activity observed for this agent in the current runtime. Profile reflects authorized configuration only — no learned behavioral history exists yet.',
    };
  }

  if (observedEvents === 0 && syntheticEvents > 0) {
    const conf = Number(
      Math.min(0.75, 0.3 + syntheticEvents * 0.07 + distinctModules * 0.04).toFixed(2)
    );
    return {
      baseline_type: 'SYNTHETIC_DEMO_BASELINE',
      baseline_confidence: conf,
      evidence_coverage: syntheticEvents >= 4 ? 'MODERATE' : 'LIMITED',
      cold_start_reason:
        'Only synthetic demonstration events exist for this agent; no non-synthetic production history has been observed.',
    };
  }

  if (observedEvents > 0 && observedEvents < 3) {
    const conf = Number(
      Math.min(0.45, 0.18 + observedEvents * 0.1 + distinctModules * 0.03).toFixed(2)
    );
    return {
      baseline_type: 'INSUFFICIENT_DATA',
      baseline_confidence: conf,
      evidence_coverage: 'LIMITED',
      cold_start_reason: `Only ${observedEvents} observed runtime event(s) recorded (minimum 3 required for an OBSERVED_BASELINE).`,
    };
  }

  // observedEvents >= 3 -> genuine OBSERVED_BASELINE
  const conf = Number(
    Math.min(
      0.96,
      0.52 + Math.min(0.28, observedEvents * 0.035) + Math.min(0.16, distinctModules * 0.03)
    ).toFixed(2)
  );
  const coverage: BehavioralEvidenceCoverage =
    observedEvents >= 8 && distinctModules >= 3
      ? 'COMPREHENSIVE'
      : observedEvents >= 4
      ? 'MODERATE'
      : 'LIMITED';

  return {
    baseline_type: 'OBSERVED_BASELINE',
    baseline_confidence: conf,
    evidence_coverage: coverage,
    cold_start_reason: null,
  };
}

export const BehavioralBaselineService = {
  isCoreAgentId(agentId: string): boolean {
    return CORE_AGENT_ID_SET.has(agentId);
  },

  /**
   * Computes an honest behavioral baseline for a single agent strictly from
   * authorized configuration (permissions, policies, credentials, delegations)
   * and genuinely recorded runtime events. Never fabricates history.
   */
  computeBaselineForAgent(
    store: TrustFabricStore,
    agent: AgentRecord,
    options: {
      window_minutes?: number;
      include_synthetic?: boolean;
      recalculated_by?: string;
      precollected_events?: UnifiedSecurityEvent[];
    } = {}
  ): BehavioralAgentBaseline {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const sinceIso = new Date(Date.now() - windowMinutes * 60_000).toISOString();
    const isSyntheticActor = agent.id.startsWith('SIM-AGT-');

    const allEvents =
      options.precollected_events ??
      UnifiedEventCollector.collect(store, {
        agent_id: agent.id,
        since_iso: sinceIso,
        include_synthetic: includeSynthetic,
        limit: 500,
      }).events;

    // Identify seeded demo request IDs (e.g., REQ-INIT-001 from seed.ts) so seeded demo records
    // are never misclassified as observed production traffic.
    const seededDemoRequestIds = new Set<string>(['REQ-INIT-001']);
    for (const audit of store.auditRecords) {
      if (audit.request_id && (audit.payload as Record<string, unknown> | undefined)?.seeded === true) {
        seededDemoRequestIds.add(audit.request_id);
      }
    }

    const isEventSynthetic = (e: UnifiedSecurityEvent): boolean =>
      Boolean(
        e.is_synthetic_demo ||
          (e.request_id && seededDemoRequestIds.has(e.request_id))
      );

    const rawAgentEvents = allEvents.filter((e) => e.agent_id === agent.id);
    const agentEvents = includeSynthetic
      ? rawAgentEvents
      : rawAgentEvents.filter((e) => !isEventSynthetic(e));
    const observedEvents = agentEvents.filter((e) => !isEventSynthetic(e));
    const syntheticEvents = agentEvents.filter((e) => isEventSynthetic(e));

    // Deduplicate logical requests (one gateway request can generate events across Gateway, DataShadow, ProofLoop, Oracle)
    const observedLogicalCount = uniqueStrings(
      observedEvents.map((e) => e.request_id ?? e.source_record_id)
    ).length;
    const syntheticLogicalCount = uniqueStrings(
      syntheticEvents.map((e) => e.request_id ?? e.source_record_id)
    ).length;

    const distinctModules = new Set(agentEvents.map((e) => e.source_module)).size;

    const {
      baseline_type,
      baseline_confidence,
      evidence_coverage,
      cold_start_reason,
    } = determineBaselineTypeAndConfidence(
      observedLogicalCount,
      syntheticLogicalCount,
      distinctModules,
      isSyntheticActor
    );

    // 1. Authorized resources from active permissions + ALLOW policies
    const activePerms = store.permissions.filter(
      (p) => p.agent_id === agent.id && p.status === 'ACTIVE'
    );
    const permResourceCodes = activePerms
      .map((p) => {
        const res = store.resources.find(
          (r) => r.id === p.resource_target || r.code === p.resource_target
        );
        return res?.code ?? p.resource_target;
      })
      .filter((code) => Boolean(code) && code !== '*');

    const approvedResources = uniqueStrings(permResourceCodes);

    const syntheticRequestIds = new Set(
      agentEvents.filter((e) => e.is_synthetic_demo && e.request_id).map((e) => e.request_id!)
    );

    // 2. Observed resources from accessRequests + dataEvents + unified events
    const agentRequests = store.accessRequests.filter((r) => {
      const reqAgentId = r.authenticated_agent_id ?? r.claimed_agent_id;
      if (reqAgentId !== agent.id && r.claimed_agent_id !== agent.id) return false;
      if (Date.parse(r.created_at) < Date.parse(sinceIso)) return false;
      const isSyn = Boolean(
        syntheticRequestIds.has(r.request_id) ||
          reqAgentId.startsWith('SIM-AGT-') ||
          r.claimed_agent_id.startsWith('SIM-AGT-')
      );
      return includeSynthetic || !isSyn;
    });

    const observedResources = uniqueStrings([
      ...agentRequests.map((r) => r.resource_code),
      ...agentEvents.map((e) => e.resource_code),
    ]).filter((c) => !c.startsWith('SIM-'));

    // 3. Expected vs observed classifications
    const expectedClassifications = uniqueStrings(
      approvedResources.map((code) => getClassificationForResource(store, code))
    );
    const observedClassifications = uniqueStrings(
      observedResources.map((code) => getClassificationForResource(store, code))
    );

    // 4. Approved vs observed export destinations
    const approvedDestinations = uniqueStrings(
      store.destinations
        .filter((d) => d.status === 'ACTIVE')
        .flatMap((d) => [d.destination_id, d.name, d.endpoint])
    );
    const observedDestinations = uniqueStrings([
      ...agentRequests.map((r) => r.destination),
      ...agentEvents.map((e) => e.destination),
    ]);

    // 5. Typical request frequency (configured baseline ceiling when cold-start, or observed normal rate)
    const allowRequests = agentRequests.filter((r) => r.decision === 'ALLOW');
    const denyRequests = agentRequests.filter((r) => r.decision === 'DENY');
    const observedRequestsPerWindow = agentRequests.length;
    // Honest expected baseline: based on approved ALLOW requests if observed baseline exists, else role-derived nominal expectation (capped cleanly)
    const typicalRequestsPerWindow =
      baseline_type === 'OBSERVED_BASELINE' && allowRequests.length > 0
        ? Math.max(2, Math.round(allowRequests.length * 1.25))
        : baseline_type === 'SYNTHETIC_DEMO_BASELINE'
        ? Math.max(2, Math.min(6, Math.max(1, allowRequests.length)))
        : 4; // Nominal cold-start ceiling prior to observed history

    // 6. Delegation profile
    const activeOutgoing = store.delegations.filter(
      (d) => d.parent_agent_id === agent.id && d.is_active
    );
    const activeIncoming = store.delegations.filter(
      (d) => d.child_agent_id === agent.id && d.is_active
    );
    const delegablePermissionCodes = uniqueStrings(
      activePerms.filter((p) => p.delegable).map((p) => p.permission_code)
    );
    const expectedDelegationPeers = uniqueStrings([
      ...activeOutgoing.map((d) => d.child_agent_id),
      ...activeIncoming.map((d) => d.parent_agent_id),
    ]);

    // 7. Identity & credential posture
    const nowMs = Date.now();
    const agentCreds = store.credentials.filter((c) => c.agent_id === agent.id);
    const activeCreds = agentCreds.filter(
      (c) => c.is_active && Date.parse(c.expires_at) > nowMs
    );
    const revokedCreds = agentCreds.filter((c) => !c.is_active && c.revoked_at !== null);
    const expiredCreds = agentCreds.filter(
      (c) => c.is_active && Date.parse(c.expires_at) <= nowMs
    );

    // 8. Authorization history
    const totalAuth = allowRequests.length + denyRequests.length;
    const allowRate =
      totalAuth > 0 ? Number((allowRequests.length / totalAuth).toFixed(3)) : 1;

    // 9. Peer interactions (delegations + impersonations from threat events / simulation runs)
    const peerMap = new Map<
      string,
      {
        peer_agent_id: string;
        interaction_type: 'DELEGATION' | 'IMPERSONATION' | 'SHARED_TARGET' | 'CAMPAIGN';
        count: number;
        is_expected: boolean;
      }
    >();

    for (const d of store.delegations) {
      if (d.parent_agent_id === agent.id || d.child_agent_id === agent.id) {
        const peer =
          d.parent_agent_id === agent.id ? d.child_agent_id : d.parent_agent_id;
        const key = `${peer}:DELEGATION`;
        const prev = peerMap.get(key);
        peerMap.set(key, {
          peer_agent_id: peer,
          interaction_type: 'DELEGATION',
          count: (prev?.count ?? 0) + 1,
          is_expected: d.is_active,
        });
      }
    }

    for (const te of store.phantomThreatEvents) {
      if (
        te.signal_type === 'IMPERSONATION_ATTEMPT' &&
        (te.agent_id === agent.id || te.metadata?.credential_owner_id === agent.id)
      ) {
        const peer =
          te.agent_id === agent.id
            ? String(te.metadata?.credential_owner_id ?? '')
            : te.agent_id;
        if (peer && peer !== agent.id) {
          const key = `${peer}:IMPERSONATION`;
          const prev = peerMap.get(key);
          peerMap.set(key, {
            peer_agent_id: peer,
            interaction_type: 'IMPERSONATION',
            count: (prev?.count ?? 0) + 1,
            is_expected: false,
          });
        }
      }
    }

    const baseline: BehavioralAgentBaseline = {
      agent_id: agent.id,
      agent_name: agent.name,
      agent_role: agent.role,
      agent_status: agent.status,
      is_core_profile: CORE_AGENT_ID_SET.has(agent.id),
      is_synthetic_actor: isSyntheticActor,
      baseline_type,
      baseline_confidence,
      evidence_coverage,
      cold_start_reason,
      observed_event_count: observedLogicalCount,
      synthetic_event_count: syntheticLogicalCount,
      total_event_count: observedLogicalCount + syntheticLogicalCount,
      window_minutes: windowMinutes,
      approved_resources: approvedResources,
      observed_resources: observedResources,
      expected_classifications: expectedClassifications,
      observed_classifications: observedClassifications,
      approved_destinations: approvedDestinations,
      observed_destinations: observedDestinations,
      typical_requests_per_window: typicalRequestsPerWindow,
      observed_requests_per_window: observedRequestsPerWindow,
      delegation_profile: {
        delegation_depth: agent.delegation_depth,
        active_outgoing_delegations: activeOutgoing.length,
        active_incoming_delegations: activeIncoming.length,
        delegable_permission_codes: delegablePermissionCodes,
        expected_delegation_peers: expectedDelegationPeers,
      },
      identity_posture: {
        status: agent.status,
        trust_score: agent.trust_score,
        active_credentials: activeCreds.length,
        revoked_credentials: revokedCreds.length,
        has_expired_credentials: expiredCreds.length > 0,
      },
      authorization_history: {
        allow_count: allowRequests.length,
        deny_count: denyRequests.length,
        allow_rate: allowRate,
      },
      peer_interactions: Array.from(peerMap.values()),
      calculated_at: new Date().toISOString(),
      recalculated_by: options.recalculated_by ?? 'system',
      contains_synthetic_demo_data: syntheticLogicalCount > 0 || isSyntheticActor,
    };

    store.behavioralBaselines.set(agent.id, baseline);
    return baseline;
  },

  /**
   * Computes baselines for all 5 core enterprise agents plus any active
   * non-deactivated synthetic agents (or all agents matching scope).
   */
  recalculateAllBaselines(
    store: TrustFabricStore,
    options: {
      agent_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      recalculated_by?: string;
    } = {}
  ): BehavioralAgentBaseline[] {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const sinceIso = new Date(Date.now() - windowMinutes * 60_000).toISOString();

    const collected = UnifiedEventCollector.collect(store, {
      since_iso: sinceIso,
      include_synthetic: includeSynthetic,
      limit: 500,
    }).events;

    let targets = store.agents;
    if (options.agent_id) {
      targets = store.agents.filter((a) => a.id === options.agent_id);
    } else if (!includeSynthetic) {
      targets = store.agents.filter((a) => !a.id.startsWith('SIM-AGT-'));
    }

    return targets.map((agent) =>
      this.computeBaselineForAgent(store, agent, {
        window_minutes: windowMinutes,
        include_synthetic: includeSynthetic,
        recalculated_by: options.recalculated_by,
        precollected_events: collected,
      })
    );
  },
};
