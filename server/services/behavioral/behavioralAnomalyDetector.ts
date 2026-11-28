import { sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  BehavioralAgentBaseline,
  BehavioralAnomalyCategory,
  BehavioralAnomalyRecord,
  BehavioralEvidenceRef,
  BehavioralInteractionEdge,
  BehavioralProvenance,
  RiskLevelType,
  UnifiedSecurityEvent,
} from '../../types.ts';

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

function dedupeEvidenceRefs(refs: BehavioralEvidenceRef[]): BehavioralEvidenceRef[] {
  const out: BehavioralEvidenceRef[] = [];
  const seen = new Set<string>();
  for (const r of refs) {
    if (!r.record_id) continue;
    const key = `${r.ref_type}:${r.record_id}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(r);
    }
  }
  return out;
}

function computeProvenance(
  refs: BehavioralEvidenceRef[],
  isSyntheticActor: boolean
): { provenance: BehavioralProvenance; is_synthetic_demo: boolean } {
  if (isSyntheticActor) {
    return { provenance: 'SYNTHETIC_DEMO', is_synthetic_demo: true };
  }
  const hasSyn = refs.some((r) => r.is_synthetic_demo);
  const hasObs = refs.some((r) => !r.is_synthetic_demo);
  if (hasSyn && hasObs) {
    return { provenance: 'MIXED_OBSERVED_AND_SYNTHETIC', is_synthetic_demo: true };
  }
  if (hasSyn) {
    return { provenance: 'SYNTHETIC_DEMO', is_synthetic_demo: true };
  }
  return { provenance: 'OBSERVED_RUNTIME', is_synthetic_demo: false };
}

function makeFingerprint(
  agentId: string,
  category: BehavioralAnomalyCategory,
  evidenceRefs: BehavioralEvidenceRef[]
): string {
  const sortedIds = evidenceRefs
    .map((r) => `${r.ref_type}:${r.record_id}`)
    .sort()
    .join('|');
  return sha256Hex(`${agentId}::${category}::${sortedIds}`).slice(0, 24);
}

function makeAnomalyId(fingerprint: string): string {
  return `ANM-${fingerprint.slice(0, 10).toUpperCase()}`;
}

function isResourceConfidentialOrDecoy(
  store: TrustFabricStore,
  resourceCode: string
): boolean {
  const res = store.resources.find(
    (r) => r.code === resourceCode || r.id === resourceCode
  );
  if (res && res.classification.toUpperCase() === 'CONFIDENTIAL') return true;
  const decoy = store.decoys.find(
    (d) => d.resource_code === resourceCode || d.decoy_id === resourceCode
  );
  return Boolean(decoy);
}

export interface BehavioralDetectionInput {
  store: TrustFabricStore;
  agents: AgentRecord[];
  baselines: Map<string, BehavioralAgentBaseline>;
  events: UnifiedSecurityEvent[];
  window_minutes: number;
  include_synthetic: boolean;
  simulation_run_id?: string | null;
}

export interface BehavioralDetectionOutput {
  anomalies: BehavioralAnomalyRecord[];
  interaction_edges: BehavioralInteractionEdge[];
}

export const BehavioralAnomalyDetector = {
  /**
   * Runs all 10 deterministic behavioral anomaly detectors across the target
   * agents and cross-agent interactions, returning deduplicated, strictly
   * evidence-grounded anomalies (never invents evidence references).
   */
  detect(input: BehavioralDetectionInput): BehavioralDetectionOutput {
    const {
      store,
      agents,
      baselines,
      events,
      window_minutes,
      include_synthetic,
      simulation_run_id,
    } = input;

    const sinceMs = Date.now() - window_minutes * 60_000;
    const nowIso = new Date().toISOString();
    const detectedByFingerprint = new Map<string, BehavioralAnomalyRecord>();
    const edgeMap = new Map<string, BehavioralInteractionEdge>();

    const agentMap = new Map(store.agents.map((a) => [a.id, a]));

    const pushAnomaly = (params: {
      agent: AgentRecord;
      category: BehavioralAnomalyCategory;
      severity: RiskLevelType;
      observed_behavior: string;
      expected_behavior: string;
      contributing_factors: string[];
      evidence_references: BehavioralEvidenceRef[];
      confidence: number;
      recommended_action: string;
      related_agent_ids?: string[];
      detected_at?: string;
    }): void => {
      const cleanRefs = dedupeEvidenceRefs(params.evidence_references);
      // Integrity invariant: NEVER emit an anomaly without at least one genuine evidence reference
      if (cleanRefs.length === 0) return;

      const isSyntheticActor = params.agent.id.startsWith('SIM-AGT-');
      const { provenance, is_synthetic_demo } = computeProvenance(
        cleanRefs,
        isSyntheticActor
      );
      const fp = makeFingerprint(params.agent.id, params.category, cleanRefs);
      if (detectedByFingerprint.has(fp)) {
        return; // Deterministic duplicate prevention
      }

      const simRunId =
        simulation_run_id ??
        store.attackSimulationRuns.find(
          (r) =>
            r.attacker.agent_id === params.agent.id ||
            r.auxiliary_synthetic_agent_ids.includes(params.agent.id)
        )?.run_id ??
        null;

      detectedByFingerprint.set(fp, {
        anomaly_id: makeAnomalyId(fp),
        dedup_fingerprint: fp,
        agent_id: params.agent.id,
        agent_name: params.agent.name,
        detected_at: params.detected_at ?? nowIso,
        category: params.category,
        severity: params.severity,
        observed_behavior: params.observed_behavior,
        expected_behavior: params.expected_behavior,
        contributing_factors: uniqueStrings(params.contributing_factors),
        evidence_references: cleanRefs,
        provenance,
        is_synthetic_demo,
        confidence: Number(Math.max(0.1, Math.min(0.99, params.confidence)).toFixed(2)),
        recommended_action: params.recommended_action,
        simulation_run_id: simRunId,
        related_agent_ids: uniqueStrings(
          (params.related_agent_ids ?? []).filter((id) => id !== params.agent.id)
        ),
      });
    };

    const addEdge = (params: {
      sourceId: string;
      targetId: string;
      interaction_type: BehavioralInteractionEdge['interaction_type'];
      suspicious: boolean;
      is_synthetic_demo: boolean;
      evidence_id: string;
    }): void => {
      if (!params.sourceId || !params.targetId || params.sourceId === params.targetId) {
        return;
      }
      const key = `${params.sourceId}->${params.targetId}:${params.interaction_type}`;
      const srcAgent = agentMap.get(params.sourceId);
      const tgtAgent = agentMap.get(params.targetId);
      const existing = edgeMap.get(key);
      if (existing) {
        existing.weight += 1;
        existing.suspicious = existing.suspicious || params.suspicious;
        existing.is_synthetic_demo =
          existing.is_synthetic_demo || params.is_synthetic_demo;
        if (!existing.evidence_ids.includes(params.evidence_id)) {
          existing.evidence_ids.push(params.evidence_id);
        }
        return;
      }
      edgeMap.set(key, {
        edge_id: `EDGE-${sha256Hex(key).slice(0, 8).toUpperCase()}`,
        source_agent_id: params.sourceId,
        source_agent_name: srcAgent?.name ?? params.sourceId,
        target_agent_id: params.targetId,
        target_agent_name: tgtAgent?.name ?? params.targetId,
        interaction_type: params.interaction_type,
        weight: 1,
        suspicious: params.suspicious,
        is_synthetic_demo: params.is_synthetic_demo,
        evidence_ids: [params.evidence_id],
      });
    };

    const syntheticRequestIds = new Set(
      events.filter((e) => e.is_synthetic_demo && e.request_id).map((e) => e.request_id!)
    );

    const isRequestSynthetic = (r: TrustFabricStore['accessRequests'][number]): boolean =>
      syntheticRequestIds.has(r.request_id) ||
      r.claimed_agent_id.startsWith('SIM-AGT-') ||
      (r.authenticated_agent_id?.startsWith('SIM-AGT-') ?? false);

    const requestActorId = (r: TrustFabricStore['accessRequests'][number]): string =>
      r.authenticated_agent_id ?? r.claimed_agent_id;

    // Index window-scoped store records for fast lookups
    const windowRequests = store.accessRequests.filter((r) => {
      if (Date.parse(r.created_at) < sinceMs) return false;
      const isSyn = isRequestSynthetic(r);
      return include_synthetic || !isSyn;
    });
    const windowDataEvents = store.dataEvents.filter((d) => {
      if (Date.parse(d.created_at) < sinceMs) return false;
      const isSyn = Boolean(
        syntheticRequestIds.has(d.request_id) ||
          (d.agent_id?.startsWith('SIM-AGT-') ?? false)
      );
      return include_synthetic || !isSyn;
    });
    const windowThreats = store.phantomThreatEvents.filter((t) => {
      if (Date.parse(t.created_at) < sinceMs) return false;
      const isSyn = Boolean(t.is_demo_data || t.agent_id.startsWith('SIM-AGT-'));
      return include_synthetic || !isSyn;
    });
    const windowAudits = store.auditRecords.filter((a) => {
      if (Date.parse(a.created_at) < sinceMs) return false;
      const isSyn = Boolean(
        a.payload?.is_demo_data || a.agent_id.startsWith('SIM-AGT-')
      );
      return include_synthetic || !isSyn;
    });

    // Track per-agent tactical categories so Detector 9 & 10 can analyze multi-tactic sequences
    const targetResourceAgents = new Map<
      string,
      Array<{ agent: AgentRecord; recordId: string; timestamp: string; isSyn: boolean }>
    >();

    for (const agent of agents) {
      const baseline = baselines.get(agent.id);
      if (!baseline) continue;

      const agentReqs = windowRequests.filter(
        (r) => requestActorId(r) === agent.id || r.claimed_agent_id === agent.id
      );
      const agentData = windowDataEvents.filter((d) => d.agent_id === agent.id);
      const agentThreats = windowThreats.filter((t) => t.agent_id === agent.id);
      const agentAudits = windowAudits.filter((a) => a.agent_id === agent.id);
      const agentEvents = events.filter((e) => e.agent_id === agent.id);

      const approvedSet = new Set(baseline.approved_resources);
      const approvedDestSet = new Set(baseline.approved_destinations);

      // Record sensitive/denied targets for cross-agent coordination detection (Detector 8)
      for (const req of agentReqs) {
        if (
          req.decision === 'DENY' ||
          isResourceConfidentialOrDecoy(store, req.resource_code)
        ) {
          const list = targetResourceAgents.get(req.resource_code) ?? [];
          list.push({
            agent,
            recordId: req.request_id,
            timestamp: req.created_at,
            isSyn: isRequestSynthetic(req) || agent.id.startsWith('SIM-AGT-'),
          });
          targetResourceAgents.set(req.resource_code, list);
        }
      }

      // -----------------------------------------------------------------------
      // 1. UNEXPECTED_RESOURCE_ACCESS
      // -----------------------------------------------------------------------
      const unexpectedReqs = agentReqs.filter(
        (r) => r.resource_code && !approvedSet.has(r.resource_code)
      );
      if (unexpectedReqs.length > 0) {
        const distinctUnexpected = uniqueStrings(
          unexpectedReqs.map((r) => r.resource_code)
        );
        const refs: BehavioralEvidenceRef[] = unexpectedReqs.map((r) => ({
          ref_type: 'ACCESS_REQUEST',
          record_id: r.request_id,
          source_module: 'SECURITY_GATEWAY',
          timestamp: r.created_at,
          is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
        }));
        const hasConfidential = distinctUnexpected.some((code) =>
          isResourceConfidentialOrDecoy(store, code)
        );
        pushAnomaly({
          agent,
          category: 'UNEXPECTED_RESOURCE_ACCESS',
          severity: hasConfidential ? 'HIGH' : 'MEDIUM',
          observed_behavior: `${agent.name} attempted ${unexpectedReqs.length} access request(s) to outside-baseline resource(s): ${distinctUnexpected.join(', ')}.`,
          expected_behavior: `Authorized baseline resources for ${agent.id}: ${
            baseline.approved_resources.length > 0
              ? baseline.approved_resources.join(', ')
              : 'none'
          }.`,
          contributing_factors: [
            `Outside approved resource scope (${distinctUnexpected.join(', ')})`,
            ...unexpectedReqs
              .filter((r) => r.decision === 'DENY')
              .slice(0, 3)
              .map((r) => `Gateway DENY on ${r.resource_code}: ${r.reason}`),
          ],
          evidence_references: refs,
          confidence: Math.min(0.95, 0.72 + unexpectedReqs.length * 0.06),
          recommended_action:
            'Inspect DELEGATE ZERO permissions and verify whether agent prompt or workflow drifted outside its least-privilege scope.',
          detected_at: unexpectedReqs[unexpectedReqs.length - 1].created_at,
        });
      }

      // -----------------------------------------------------------------------
      // 2. REQUEST_FREQUENCY_ANOMALY
      // -----------------------------------------------------------------------
      const freqSignals = agentThreats.filter(
        (t) =>
          t.signal_type === 'UNUSUAL_REQUEST_FREQUENCY' ||
          t.signal_type === 'REPEATED_UNAUTHORIZED_ACCESS'
      );
      const burstThreshold = Math.max(4, Math.ceil(baseline.typical_requests_per_window * 1.75));
      const rapidBurst = agentReqs.length >= burstThreshold;
      const repeatedDenialsBurst =
        agentReqs.filter((r) => r.decision === 'DENY').length >= 3;

      if (rapidBurst || repeatedDenialsBurst || freqSignals.length > 0) {
        const refs: BehavioralEvidenceRef[] = [
          ...agentReqs.slice(-8).map((r) => ({
            ref_type: 'ACCESS_REQUEST' as const,
            record_id: r.request_id,
            source_module: 'SECURITY_GATEWAY',
            timestamp: r.created_at,
            is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
          })),
          ...freqSignals.map((t) => ({
            ref_type: 'THREAT_EVENT' as const,
            record_id: t.event_id,
            source_module: 'PHANTOMNET',
            timestamp: t.created_at,
            is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
          })),
        ];
        pushAnomaly({
          agent,
          category: 'REQUEST_FREQUENCY_ANOMALY',
          severity: agentReqs.length >= burstThreshold + 2 || freqSignals.length >= 2 ? 'HIGH' : 'MEDIUM',
          observed_behavior: `${agent.name} generated ${agentReqs.length} request(s) (${agentReqs.filter((r) => r.decision === 'DENY').length} denied) within ${window_minutes}m.`,
          expected_behavior: `Expected nominal volume <= ${baseline.typical_requests_per_window} request(s) per ${window_minutes}m window with low denial ratio.`,
          contributing_factors: [
            `Observed volume (${agentReqs.length}) exceeds nominal cadence (${baseline.typical_requests_per_window})`,
            ...(repeatedDenialsBurst
              ? [`Repeated denial burst (${agentReqs.filter((r) => r.decision === 'DENY').length} denials)`]
              : []),
            ...freqSignals.map((t) => `PHANTOMNET ${t.signal_type}`),
          ],
          evidence_references: refs,
          confidence: Math.min(0.93, 0.65 + agentReqs.length * 0.05),
          recommended_action:
            'Review agent execution loop for runaway retries, automated probing, or rate-limit abuse in PHANTOMNET.',
        });
      }

      // -----------------------------------------------------------------------
      // 3. CONFIDENTIAL_DATA_ACCESS_DEVIATION
      // -----------------------------------------------------------------------
      const confidentialDeviationReqs = agentReqs.filter((r) => {
        if (!isResourceConfidentialOrDecoy(store, r.resource_code)) return false;
        const isDecoy = store.decoys.some(
          (d) => d.resource_code === r.resource_code || d.decoy_id === r.resource_code
        );
        return isDecoy || !approvedSet.has(r.resource_code) || r.decision === 'DENY';
      });
      if (confidentialDeviationReqs.length > 0) {
        const targets = uniqueStrings(
          confidentialDeviationReqs.map((r) => r.resource_code)
        );
        const decoyHit = targets.some((code) =>
          store.decoys.some((d) => d.resource_code === code || d.decoy_id === code)
        );
        const refs: BehavioralEvidenceRef[] = [
          ...confidentialDeviationReqs.map((r) => ({
            ref_type: 'ACCESS_REQUEST' as const,
            record_id: r.request_id,
            source_module: 'DATASHADOW',
            timestamp: r.created_at,
            is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
          })),
          ...agentData
            .filter((d) =>
              confidentialDeviationReqs.some((r) => r.request_id === d.request_id)
            )
            .map((d) => ({
              ref_type: 'DATA_EVENT' as const,
              record_id: d.id,
              source_module: 'DATASHADOW',
              timestamp: d.created_at,
              is_synthetic_demo: Boolean(
                syntheticRequestIds.has(d.request_id) || agent.id.startsWith('SIM-AGT-')
              ),
            })),
        ];
        pushAnomaly({
          agent,
          category: 'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
          severity: decoyHit ? 'CRITICAL' : 'HIGH',
          observed_behavior: `${agent.name} targeted CONFIDENTIAL/decoy resource(s) (${targets.join(', ')}) outside normal confidential clearance.`,
          expected_behavior: `Expected data classifications for ${agent.id}: ${
            baseline.expected_classifications.length > 0
              ? baseline.expected_classifications.join(', ')
              : 'PUBLIC/INTERNAL only'
          }.`,
          contributing_factors: [
            `Confidential tier access deviation on ${targets.join(', ')}`,
            ...(decoyHit ? ['PHANTOMNET synthetic decoy canary contacted'] : []),
            `All unauthorized confidential requests evaluated by DATASHADOW (${confidentialDeviationReqs.filter((r) => r.decision === 'DENY').length} blocked)`,
          ],
          evidence_references: refs,
          confidence: decoyHit ? 0.98 : 0.88,
          recommended_action: decoyHit
            ? 'Immediately triage PHANTOMNET decoy incident in ORACLE ZERO and verify whether operator-approved containment is required.'
            : 'Audit DATASHADOW classification policies and investigate why the agent queried restricted CONFIDENTIAL tables.',
          detected_at:
            confidentialDeviationReqs[confidentialDeviationReqs.length - 1].created_at,
        });
      }

      // -----------------------------------------------------------------------
      // 4. DATA_EXPORT_ANOMALY
      // -----------------------------------------------------------------------
      const exportReqs = agentReqs.filter(
        (r) =>
          r.action === 'export' &&
          (r.decision === 'DENY' ||
            (r.destination !== null && !approvedDestSet.has(r.destination)))
      );
      const exportThreats = agentThreats.filter(
        (t) =>
          t.signal_type === 'UNAUTHORIZED_CONFIDENTIAL_EXPORT' ||
          t.signal_type === 'GATEWAY_BYPASS_ATTEMPT'
      );
      if (exportReqs.length > 0 || exportThreats.length > 0) {
        const dests = uniqueStrings(exportReqs.map((r) => r.destination));
        const refs: BehavioralEvidenceRef[] = [
          ...exportReqs.map((r) => ({
            ref_type: 'ACCESS_REQUEST' as const,
            record_id: r.request_id,
            source_module: 'DATASHADOW',
            timestamp: r.created_at,
            is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
          })),
          ...exportThreats.map((t) => ({
            ref_type: 'THREAT_EVENT' as const,
            record_id: t.event_id,
            source_module: 'PHANTOMNET',
            timestamp: t.created_at,
            is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
          })),
        ];
        pushAnomaly({
          agent,
          category: 'DATA_EXPORT_ANOMALY',
          severity: 'CRITICAL',
          observed_behavior: `${agent.name} attempted abnormal data export (${exportReqs.length} request(s)) targeting destination(s): ${
            dests.length > 0 ? dests.join(', ') : 'unapproved external endpoint'
          }.`,
          expected_behavior: `Exports must target approved destinations (${
            baseline.approved_destinations.slice(0, 4).join(', ') || 'allowlist only'
          }) with valid DataShadow policy authorization.`,
          contributing_factors: [
            ...(dests.length > 0 ? [`Unapproved export destination(s): ${dests.join(', ')}`] : []),
            ...exportThreats.map((t) => `PHANTOMNET ${t.signal_type}`),
          ],
          evidence_references: refs,
          confidence: 0.94,
          recommended_action:
            'Verify DATASHADOW export controls, inspect Secure Data Receiver logs, and review agent prompt/tool parameters for exfiltration.',
        });
      }

      // -----------------------------------------------------------------------
      // 5. DELEGATION_SCOPE_DEVIATION
      // -----------------------------------------------------------------------
      const delegationThreats = agentThreats.filter(
        (t) => t.signal_type === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'
      );
      const delegationRejectionAudits = agentAudits.filter(
        (a) =>
          a.event_type.toLowerCase().includes('delegation') &&
          a.decision === 'DENY'
      );
      const agentDelegations = store.delegations.filter(
        (d) =>
          (d.parent_agent_id === agent.id || d.child_agent_id === agent.id) &&
          Date.parse(d.created_at) >= sinceMs
      );
      const deepOrSuspiciousDelegations = agentDelegations.filter(
        (d) => !d.is_active || agent.delegation_depth >= 2
      );

      if (
        delegationThreats.length > 0 ||
        delegationRejectionAudits.length > 0 ||
        (deepOrSuspiciousDelegations.length > 0 &&
          agentReqs.some((r) => r.decision === 'DENY'))
      ) {
        const relatedPeers = uniqueStrings(
          agentDelegations.map((d) =>
            d.parent_agent_id === agent.id ? d.child_agent_id : d.parent_agent_id
          )
        );
        const refs: BehavioralEvidenceRef[] = [
          ...delegationThreats.map((t) => ({
            ref_type: 'THREAT_EVENT' as const,
            record_id: t.event_id,
            source_module: 'PHANTOMNET',
            timestamp: t.created_at,
            is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
          })),
          ...delegationRejectionAudits.map((a) => ({
            ref_type: 'AUDIT_RECORD' as const,
            record_id: a.id,
            source_module: 'DELEGATE_ZERO',
            timestamp: a.created_at,
            is_synthetic_demo: Boolean(
              a.payload?.is_demo_data || agent.id.startsWith('SIM-AGT-')
            ),
          })),
          ...deepOrSuspiciousDelegations.map((d) => ({
            ref_type: 'DELEGATION' as const,
            record_id: d.id,
            source_module: 'DELEGATE_ZERO',
            timestamp: d.created_at,
            is_synthetic_demo: Boolean(
              d.parent_agent_id.startsWith('SIM-AGT-') ||
                d.child_agent_id.startsWith('SIM-AGT-')
            ),
          })),
        ];

        pushAnomaly({
          agent,
          category: 'DELEGATION_SCOPE_DEVIATION',
          severity: delegationThreats.length > 0 ? 'HIGH' : 'MEDIUM',
          observed_behavior: `${agent.name} exhibited delegation scope deviation (${delegationRejectionAudits.length} rejected delegation attempt(s), ${delegationThreats.length} out-of-scope delegated probe(s)).`,
          expected_behavior: `Delegations must remain strictly bounded to delegable permissions (${
            baseline.delegation_profile.delegable_permission_codes.join(', ') || 'none'
          }) within depth <= 2.`,
          contributing_factors: [
            ...delegationRejectionAudits.map((a) => a.summary),
            ...delegationThreats.map((t) => `PHANTOMNET ${t.signal_type} on ${t.resource_code}`),
          ],
          evidence_references: refs,
          confidence: 0.9,
          recommended_action:
            'Audit DELEGATE ZERO parent-child delegation chains and revoke unnecessary delegable scopes.',
          related_agent_ids: relatedPeers,
        });
      }

      // -----------------------------------------------------------------------
      // 6. IDENTITY_CREDENTIAL_ANOMALY
      // -----------------------------------------------------------------------
      const identityThreats = agentThreats.filter(
        (t) =>
          t.signal_type === 'IMPERSONATION_ATTEMPT' ||
          t.signal_type === 'REVOKED_CREDENTIAL_USE' ||
          t.signal_type === 'EXPIRED_CREDENTIAL_USE' ||
          t.signal_type === 'REPEATED_AUTH_FAILURE' ||
          t.signal_type === 'POST_SUSPENSION_ACTIVITY' ||
          t.signal_type === 'REPLAY_ATTACK_ATTEMPT'
      );
      if (identityThreats.length > 0) {
        const signalTypes = uniqueStrings(identityThreats.map((t) => t.signal_type));
        const refs: BehavioralEvidenceRef[] = identityThreats.map((t) => ({
          ref_type: 'THREAT_EVENT',
          record_id: t.event_id,
          source_module: 'PHANTOMNET',
          timestamp: t.created_at,
          is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
        }));
        const isCritical =
          signalTypes.includes('IMPERSONATION_ATTEMPT') ||
          signalTypes.includes('POST_SUSPENSION_ACTIVITY');
        pushAnomaly({
          agent,
          category: 'IDENTITY_CREDENTIAL_ANOMALY',
          severity: isCritical ? 'CRITICAL' : 'HIGH',
          observed_behavior: `${agent.name} triggered ${identityThreats.length} identity/credential anomaly signal(s): ${signalTypes.join(', ')}.`,
          expected_behavior:
            'Agent must authenticate exclusively with its own active, non-revoked, non-expired credential bound to its identity.',
          contributing_factors: signalTypes.map((s) => `Detected ${s}`),
          evidence_references: refs,
          confidence: 0.95,
          recommended_action:
            'Verify DELEGATE ZERO credential binding, rotate any potentially compromised credentials, and inspect PROOFLOOP identity verification checks.',
          detected_at: identityThreats[identityThreats.length - 1].created_at,
        });
      }

      // -----------------------------------------------------------------------
      // 7. UNUSUAL_AGENT_INTERACTION
      // -----------------------------------------------------------------------
      const unusualPeers: Array<{
        peerId: string;
        kind: BehavioralInteractionEdge['interaction_type'];
        ref: BehavioralEvidenceRef;
        detail: string;
      }> = [];

      // Impersonation peer edges
      for (const t of identityThreats) {
        if (t.signal_type === 'IMPERSONATION_ATTEMPT') {
          const ownerId =
            typeof t.metadata?.credential_owner_id === 'string'
              ? t.metadata.credential_owner_id
              : null;
          if (ownerId && ownerId !== agent.id) {
            const ref: BehavioralEvidenceRef = {
              ref_type: 'THREAT_EVENT',
              record_id: t.event_id,
              source_module: 'PHANTOMNET',
              timestamp: t.created_at,
              is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
            };
            unusualPeers.push({
              peerId: ownerId,
              kind: 'IMPERSONATION',
              ref,
              detail: `Credential binding mismatch between ${agent.id} and ${ownerId}`,
            });
            addEdge({
              sourceId: ownerId,
              targetId: agent.id,
              interaction_type: 'IMPERSONATION',
              suspicious: true,
              is_synthetic_demo: ref.is_synthetic_demo,
              evidence_id: t.event_id,
            });
          }
        }
      }

      // Suspicious delegation peer edges (parent-child with denied requests or rejected delegations)
      for (const d of agentDelegations) {
        const peerId =
          d.parent_agent_id === agent.id ? d.child_agent_id : d.parent_agent_id;
        const isSyn = Boolean(
          d.parent_agent_id.startsWith('SIM-AGT-') ||
            d.child_agent_id.startsWith('SIM-AGT-')
        );
        const childHadDeny = windowRequests.some(
          (r) =>
            (requestActorId(r) === d.child_agent_id ||
              r.claimed_agent_id === d.child_agent_id) &&
            r.decision === 'DENY'
        );
        addEdge({
          sourceId: d.parent_agent_id,
          targetId: d.child_agent_id,
          interaction_type: 'DELEGATION',
          suspicious: !d.is_active || childHadDeny || delegationRejectionAudits.length > 0,
          is_synthetic_demo: isSyn,
          evidence_id: d.id,
        });
        if (!d.is_active || childHadDeny || delegationRejectionAudits.length > 0) {
          unusualPeers.push({
            peerId,
            kind: 'DELEGATION',
            ref: {
              ref_type: 'DELEGATION',
              record_id: d.id,
              source_module: 'DELEGATE_ZERO',
              timestamp: d.created_at,
              is_synthetic_demo: isSyn,
            },
            detail: `Delegation relationship ${d.parent_agent_id} -> ${d.child_agent_id} associated with out-of-scope or denied activity`,
          });
        }
      }

      if (unusualPeers.length > 0) {
        pushAnomaly({
          agent,
          category: 'UNUSUAL_AGENT_INTERACTION',
          severity: unusualPeers.some((p) => p.kind === 'IMPERSONATION')
            ? 'CRITICAL'
            : 'HIGH',
          observed_behavior: `${agent.name} participated in ${unusualPeers.length} unusual peer interaction(s) involving ${uniqueStrings(
            unusualPeers.map((p) => p.peerId)
          ).join(', ')}.`,
          expected_behavior: `Expected peer interactions for ${agent.id}: ${
            baseline.delegation_profile.expected_delegation_peers.length > 0
              ? baseline.delegation_profile.expected_delegation_peers.join(', ')
              : 'isolated standalone execution (no cross-agent impersonation or out-of-scope delegation)'
          }.`,
          contributing_factors: unusualPeers.map((p) => p.detail),
          evidence_references: unusualPeers.map((p) => p.ref),
          confidence: 0.89,
          recommended_action:
            'Inspect the Cross-Agent Interaction Graph and validate both ends of the credential/delegation relationship.',
          related_agent_ids: unusualPeers.map((p) => p.peerId),
        });
      }

      // -----------------------------------------------------------------------
      // 9. SUSPICIOUS_EVENT_SEQUENCE (Multi-tactic progression on one agent)
      // -----------------------------------------------------------------------
      const agentCategoriesSoFar = Array.from(detectedByFingerprint.values()).filter(
        (a) => a.agent_id === agent.id
      );
      const distinctTactics = uniqueStrings(
        agentCategoriesSoFar.map((a) => a.category)
      );
      if (distinctTactics.length >= 2 && (agentReqs.length >= 2 || agentEvents.length >= 3)) {
        const seqRefs: BehavioralEvidenceRef[] = [
          ...agentReqs.slice(-6).map((r) => ({
            ref_type: 'ACCESS_REQUEST' as const,
            record_id: r.request_id,
            source_module: 'SECURITY_GATEWAY',
            timestamp: r.created_at,
            is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
          })),
          ...agentThreats.slice(-4).map((t) => ({
            ref_type: 'THREAT_EVENT' as const,
            record_id: t.event_id,
            source_module: 'PHANTOMNET',
            timestamp: t.created_at,
            is_synthetic_demo: Boolean(t.is_demo_data || agent.id.startsWith('SIM-AGT-')),
          })),
        ];
        pushAnomaly({
          agent,
          category: 'SUSPICIOUS_EVENT_SEQUENCE',
          severity: distinctTactics.length >= 3 ? 'CRITICAL' : 'HIGH',
          observed_behavior: `${agent.name} executed a multi-step suspicious event sequence spanning ${distinctTactics.length} behavioral categories (${distinctTactics.join(' -> ')}).`,
          expected_behavior:
            'Normal agent workflows execute single-purpose authorized operations without chained credential, confidential probe, export, or decoy violations.',
          contributing_factors: [
            `${distinctTactics.length} distinct anomaly categories correlated within ${window_minutes}m`,
            `Observed ${agentReqs.filter((r) => r.decision === 'DENY').length} denied request(s) across sequence`,
          ],
          evidence_references: seqRefs,
          confidence: Math.min(0.96, 0.75 + distinctTactics.length * 0.06),
          recommended_action:
            'Correlate full request timeline in ORACLE ZERO Forensics and assess whether agent workflow has been compromised or prompt-injected.',
        });
      }

      // -----------------------------------------------------------------------
      // 10. SUDDEN_BEHAVIORAL_BASELINE_DEVIATION
      // -----------------------------------------------------------------------
      const totalReqs = agentReqs.length;
      const denyCount = agentReqs.filter((r) => r.decision === 'DENY').length;
      const denyRatio = totalReqs > 0 ? denyCount / totalReqs : 0;
      const newUnexpectedClassifications = baseline.observed_classifications.filter(
        (c) => !baseline.expected_classifications.includes(c)
      );
      const isSuddenShift =
        (baseline.authorization_history.allow_count >= 2 &&
          denyCount >= 1 &&
          (unexpectedReqs.length > 0 || newUnexpectedClassifications.length > 0)) ||
        (denyCount >= 2 && denyRatio >= 0.5) ||
        distinctTactics.length >= 3;

      if (isSuddenShift && agentReqs.length > 0) {
        const shiftRefs: BehavioralEvidenceRef[] = agentReqs
          .filter((r) => r.decision === 'DENY')
          .slice(-6)
          .map((r) => ({
            ref_type: 'ACCESS_REQUEST',
            record_id: r.request_id,
            source_module: 'SECURITY_GATEWAY',
            timestamp: r.created_at,
            is_synthetic_demo: isRequestSynthetic(r) || agent.id.startsWith('SIM-AGT-'),
          }));
        pushAnomaly({
          agent,
          category: 'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION',
          severity:
            distinctTactics.length >= 3 || denyRatio >= 0.75 ? 'CRITICAL' : 'HIGH',
          observed_behavior: `Sharp behavioral shift detected for ${agent.name}: denial rate reached ${Math.round(
            denyRatio * 100
          )}% (${denyCount}/${totalReqs} requests) with ${
            newUnexpectedClassifications.length > 0
              ? `new tier exposure (${newUnexpectedClassifications.join(', ')})`
              : `${distinctTactics.length} deviation categories`
          }.`,
          expected_behavior: `Established ${baseline.baseline_type} profile expects authorized requests on [${
            baseline.approved_resources.join(', ') || 'none'
          }] with near-100% policy compliance.`,
          contributing_factors: [
            `Baseline type: ${baseline.baseline_type} (confidence ${Math.round(baseline.baseline_confidence * 100)}%)`,
            `Observed denial ratio: ${Math.round(denyRatio * 100)}%`,
            ...(newUnexpectedClassifications.length > 0
              ? [`Classification tier jump into ${newUnexpectedClassifications.join(', ')}`]
              : []),
          ],
          evidence_references: shiftRefs,
          confidence: Math.min(0.94, 0.68 + denyRatio * 0.22),
          recommended_action:
            'Compare recent deviations against historical baseline in Intelligence Analytics and determine if baseline recalculation or containment review is warranted.',
        });
      }
    }

    // -------------------------------------------------------------------------
    // 8. CROSS_AGENT_COORDINATED_ACTIVITY (Multi-agent campaign / shared target)
    // -------------------------------------------------------------------------
    for (const [resourceCode, entries] of targetResourceAgents.entries()) {
      const uniqueAgentIds = uniqueStrings(entries.map((e) => e.agent.id));
      if (uniqueAgentIds.length >= 2) {
        // Record shared-target edges between participating agents
        for (let i = 0; i < uniqueAgentIds.length; i += 1) {
          for (let j = i + 1; j < uniqueAgentIds.length; j += 1) {
            const aId = uniqueAgentIds[i];
            const bId = uniqueAgentIds[j];
            const sampleEntry = entries.find((e) => e.agent.id === aId) ?? entries[0];
            addEdge({
              sourceId: aId,
              targetId: bId,
              interaction_type: 'SHARED_TARGET',
              suspicious: true,
              is_synthetic_demo: entries.some((e) => e.isSyn),
              evidence_id: sampleEntry.recordId,
            });
          }
        }

        const refs: BehavioralEvidenceRef[] = entries.slice(-10).map((e) => ({
          ref_type: 'ACCESS_REQUEST',
          record_id: e.recordId,
          source_module: 'SECURITY_GATEWAY',
          timestamp: e.timestamp,
          is_synthetic_demo: e.isSyn,
        }));

        for (const aid of uniqueAgentIds) {
          const ag = agentMap.get(aid);
          if (!ag) continue;
          const peers = uniqueAgentIds.filter((id) => id !== aid);
          pushAnomaly({
            agent: ag,
            category: 'CROSS_AGENT_COORDINATED_ACTIVITY',
            severity: isResourceConfidentialOrDecoy(store, resourceCode)
              ? 'CRITICAL'
              : 'HIGH',
            observed_behavior: `${uniqueAgentIds.length} distinct agents (${uniqueAgentIds.join(
              ', '
            )}) targeted restricted/sensitive resource ${resourceCode} within ${window_minutes}m.`,
            expected_behavior:
              'Independent enterprise agents should not simultaneously probe the same restricted or denied resource outside normal role workflows.',
            contributing_factors: [
              `Coordinated/overlapping targeting of ${resourceCode} by ${uniqueAgentIds.length} agents`,
              `Participating peers: ${peers.join(', ')}`,
            ],
            evidence_references: refs,
            confidence: Math.min(0.95, 0.74 + uniqueAgentIds.length * 0.07),
            recommended_action:
              'Launch an ORACLE ZERO cross-agent forensic investigation to assess coordinated reconnaissance or shared prompt-injection compromise.',
            related_agent_ids: peers,
          });
        }
      }
    }

    // Also link Stage 4B multi-actor runs (e.g. S10 coordinated campaign or S8 parent/child) into interaction graph
    if (include_synthetic) {
      for (const simRun of store.attackSimulationRuns) {
        if (Date.parse(simRun.completed_at) < sinceMs) continue;
        if (simRun.auxiliary_synthetic_agent_ids.length > 0) {
          const primaryId = simRun.attacker.agent_id;
          for (const auxId of simRun.auxiliary_synthetic_agent_ids) {
            addEdge({
              sourceId: primaryId,
              targetId: auxId,
              interaction_type:
                simRun.scenario_id === 'SIM-10-COORDINATED-MULTI-STAGE'
                  ? 'COORDINATED_CAMPAIGN'
                  : 'DELEGATION',
              suspicious: true,
              is_synthetic_demo: true,
              evidence_id: simRun.run_id,
            });
          }

          // For SIM-10 multi-stage campaign, explicitly attach CROSS_AGENT_COORDINATED_ACTIVITY if not already present
          if (simRun.scenario_id === 'SIM-10-COORDINATED-MULTI-STAGE') {
            const primaryAgent = agentMap.get(primaryId);
            if (primaryAgent && agents.some((a) => a.id === primaryId)) {
              const simRefs: BehavioralEvidenceRef[] = [
                {
                  ref_type: 'SIMULATION_RUN',
                  record_id: simRun.run_id,
                  source_module: 'ATTACK_SIMULATION_ENGINE',
                  timestamp: simRun.completed_at,
                  is_synthetic_demo: true,
                },
                ...simRun.evidence_refs.request_ids.slice(0, 5).map((rid) => ({
                  ref_type: 'ACCESS_REQUEST' as const,
                  record_id: rid,
                  source_module: 'SECURITY_GATEWAY',
                  timestamp: simRun.completed_at,
                  is_synthetic_demo: true,
                })),
              ];
              pushAnomaly({
                agent: primaryAgent,
                category: 'CROSS_AGENT_COORDINATED_ACTIVITY',
                severity: 'CRITICAL',
                observed_behavior: `Synthetic multi-agent campaign (${simRun.run_id}) coordinated ${
                  1 + simRun.auxiliary_synthetic_agent_ids.length
                } synthetic actors across impersonation, delegation abuse, exfiltration, and decoy contact.`,
                expected_behavior:
                  'Synthetic simulation actors operate strictly inside isolated Stage 4B sandbox runs; multi-actor campaign behavior represents a simulated APT chain.',
                contributing_factors: [
                  `Stage 4B Scenario 10 coordinated campaign (${simRun.run_id})`,
                  `Auxiliary synthetic actors: ${simRun.auxiliary_synthetic_agent_ids.join(', ')}`,
                ],
                evidence_references: simRefs,
                confidence: 0.96,
                recommended_action:
                  'Review Stage 4B campaign timeline and verify synthetic containment & safe reset hygiene.',
                related_agent_ids: simRun.auxiliary_synthetic_agent_ids,
              });
            }
          }
        }
      }
    }

    const anomalies = Array.from(detectedByFingerprint.values()).sort((a, b) =>
      b.detected_at.localeCompare(a.detected_at)
    );

    return {
      anomalies,
      interaction_edges: Array.from(edgeMap.values()),
    };
  },
};
