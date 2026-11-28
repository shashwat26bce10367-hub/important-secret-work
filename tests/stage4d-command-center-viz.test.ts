import { describe, expect, it } from 'vitest';
import {
  buildAttackPathModel,
  buildEvidenceCorrelationGraph,
  buildObservatoryEvents,
  buildRiskHeatmapRows,
  buildUniverseConnections,
  computeDataFreshness,
  deriveAgentVisualState,
} from '../src/services/commandCenterData';
import { detectWebGLSupport } from '../src/components/three/NexusCoreScene';
import type { AutonomousAgent, EnterpriseResource } from '../src/types/nexus';
import type {
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAnomalyOut,
  BehavioralOverviewOut,
  IntelligenceOverviewOut,
  OracleEvidenceRecordOut,
  ProofLoopVerificationRecordOut,
  ThreatEventOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../src/types/api';

const sampleAgent: AutonomousAgent = {
  id: 'AGT-RES-001',
  name: 'Atlas Research Agent',
  role: 'Research',
  model: 'gemini-2.5-flash',
  did: 'did:trustfabric:agt-res-001',
  publicKeyFingerprint: 'fp-res-001',
  delegator: 'Human Identity (Lead)',
  delegationDepth: 1,
  trustScore: 94,
  status: 'trusted',
  riskLevel: 'low',
  position: [0, 0, 0],
  permissions: ['READ:RES-PUB-01'],
  connectedResources: ['RES-PUB-01', 'RES-DECOY-01'],
  actionsPerMin: 12,
  dataVolumeMb: 4.5,
  anomalyDrift: 0.04,
  lastVerified: '2026-11-23T12:00:00.000Z',
  activities: [],
};

const sampleSecondAgent: AutonomousAgent = {
  ...sampleAgent,
  id: 'AGT-FIN-001',
  name: 'Ledger Finance Agent',
  role: 'Finance',
  status: 'suspicious',
  riskLevel: 'high',
  trustScore: 68,
  did: 'did:trustfabric:agt-fin-001',
  connectedResources: ['RES-CONF-01'],
  position: [3, 0, -2],
  anomalyDrift: 0.42,
};

const sampleResources: EnterpriseResource[] = [
  {
    id: 'RES-PUB-01',
    name: 'Public Knowledge Base',
    kind: 'database',
    classification: 'public',
    isDecoy: false,
    position: [-2, 1, 2],
    recordsCount: '1,200 docs',
    encryption: 'AES-256',
    ownerTeam: 'Platform',
    activeConnections: 1,
  },
  {
    id: 'RES-DECOY-01',
    name: 'Shadow Payroll Vault (Decoy)',
    kind: 'decoy',
    classification: 'confidential',
    isDecoy: true,
    position: [4, -1, 2],
    recordsCount: '0 real',
    encryption: 'HoneyToken',
    ownerTeam: 'PhantomNet',
    activeConnections: 0,
  },
  {
    id: 'RES-CONF-01',
    name: 'Treasury Wire Ledger',
    kind: 'vault',
    classification: 'confidential',
    isDecoy: false,
    position: [2, 2, -3],
    recordsCount: '54,000 rows',
    encryption: 'KMS-Envelope',
    ownerTeam: 'Finance',
    activeConnections: 1,
  },
];

describe('Stage 4D Command Center & 3D Security Visualization Data Builders', () => {
  it('computes honest FRESH, STALE, and UNAVAILABLE freshness states', () => {
    const now = Date.parse('2026-11-23T12:00:00.000Z');
    const fresh = computeDataFreshness('connected', '2026-11-23T11:59:50.000Z', now, 45_000);
    expect(fresh.state).toBe('FRESH');
    expect(fresh.ageSeconds).toBe(10);

    const stale = computeDataFreshness('connected', '2026-11-23T11:58:00.000Z', now, 45_000);
    expect(stale.state).toBe('STALE');
    expect(stale.ageSeconds).toBe(120);

    expect(computeDataFreshness('offline', '2026-11-23T11:59:59.000Z', now).state).toBe(
      'UNAVAILABLE'
    );
    expect(computeDataFreshness('connected', null, now).state).toBe('UNAVAILABLE');
    expect(computeDataFreshness('connected', 'not-a-date', now).state).toBe('UNAVAILABLE');
  });

  it('derives honest agent visual states without mislabeling unconfirmed high risk as compromise', () => {
    const highRisk = deriveAgentVisualState({
      agent: sampleAgent,
      behavioralStatus: 'HIGH_RISK',
    });
    expect(highRisk.state).toBe('HIGH_RISK_BEHAVIOR');
    expect(highRisk.label).toContain('Unconfirmed');

    const quarantined = deriveAgentVisualState({
      agent: { ...sampleAgent, status: 'quarantined' },
      behavioralStatus: 'NORMAL',
    });
    expect(quarantined.state).toBe('SUSPENDED_OR_CONTAINED');

    const synthetic = deriveAgentVisualState({
      agent: { ...sampleAgent, id: 'SIM-AGT-001' },
    });
    expect(synthetic.state).toBe('SYNTHETIC_DEMO_ACTIVITY');

    const violation = deriveAgentVisualState({
      agent: sampleAgent,
      behavioralStatus: 'CONFIRMED_VIOLATION',
    });
    expect(violation.state).toBe('CONFIRMED_POLICY_VIOLATION');
  });

  it('builds real universe connections and active threat beacons without fabricating edges', () => {
    const behavioralOverview = {
      generated_at: '2026-11-23T12:00:00.000Z',
      window_minutes: 60,
      include_synthetic: true,
      decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE',
      summary: {
        core_agents_monitored: 2,
        total_agents_assessed: 2,
        observed_baselines: 2,
        synthetic_demo_baselines: 0,
        cold_start_agents: 0,
        insufficient_data_agents: 0,
        total_anomalies: 1,
        critical_or_high_anomalies: 1,
        highest_risk_agent_id: 'AGT-FIN-001',
        highest_risk_score: 76,
        contains_synthetic_demo_data: false,
      },
      agent_assessments: [],
      recent_anomalies: [],
      interaction_graph: {
        nodes: [],
        edges: [
          {
            edge_id: 'EDGE-1',
            source_agent_id: 'AGT-RES-001',
            source_agent_name: 'Atlas Research Agent',
            target_agent_id: 'AGT-FIN-001',
            target_agent_name: 'Ledger Finance Agent',
            interaction_type: 'DELEGATION',
            weight: 2,
            suspicious: true,
            is_synthetic_demo: false,
            evidence_ids: ['DEL-1'],
          },
          {
            edge_id: 'EDGE-ORPHAN',
            source_agent_id: 'AGT-UNKNOWN',
            source_agent_name: 'Unknown',
            target_agent_id: 'AGT-FIN-001',
            target_agent_name: 'Ledger Finance Agent',
            interaction_type: 'SHARED_TARGET',
            weight: 1,
            suspicious: false,
            is_synthetic_demo: false,
            evidence_ids: [],
          },
        ],
      },
      deviation_timeline: [],
      ai_advisory_status: {
        configured: false,
        model: 'gemini-2.5-flash',
        authority: 'AI_ADVISORY_NON_BINDING',
        can_override_deterministic_decision: false,
      },
    } as unknown as BehavioralOverviewOut;

    const incidents: ThreatIncidentOut[] = [
      {
        incident_id: 'INC-100',
        agent_id: 'AGT-FIN-001',
        agent_name: 'Ledger Finance Agent',
        incident_type: 'UNAUTHORIZED_ACCESS',
        title: 'Repeated Confidential Probe',
        description: 'Probed treasury resource',
        severity: 'HIGH',
        threat_score: 78,
        related_event_ids: ['EVT-1'],
        related_request_ids: ['REQ-1'],
        status: 'INVESTIGATING',
        containment_status: 'RECOMMENDED',
        assigned_to: 'secops',
        resolution_notes: '',
        score_explanation: 'Deterministic sum',
        is_demo_data: false,
        created_at: '2026-11-23T11:55:00.000Z',
        updated_at: '2026-11-23T11:59:00.000Z',
      },
      {
        incident_id: 'INC-RESOLVED',
        agent_id: 'AGT-RES-001',
        agent_name: 'Atlas Research Agent',
        incident_type: 'DECOY_TOUCH',
        title: 'Resolved historical decoy',
        description: 'Closed',
        severity: 'LOW',
        threat_score: 10,
        related_event_ids: [],
        related_request_ids: [],
        status: 'RESOLVED',
        containment_status: 'RELEASED',
        assigned_to: 'secops',
        resolution_notes: 'Cleared',
        score_explanation: 'Closed',
        is_demo_data: false,
        created_at: '2026-11-23T10:00:00.000Z',
        updated_at: '2026-11-23T10:05:00.000Z',
      },
    ];

    const unifiedEvents: UnifiedSecurityEventOut[] = [
      {
        event_id: 'UE-1',
        source_module: 'PHANTOMNET',
        source_collection: 'threat_events',
        source_record_id: 'EVT-1',
        event_type: 'ACCESS_DENIED',
        timestamp: '2026-11-23T11:58:00.000Z',
        request_id: 'REQ-1',
        agent_id: 'AGT-FIN-001',
        agent_name: 'Ledger Finance Agent',
        resource_code: 'RES-CONF-01',
        action: 'export',
        destination: 'DEST-EXT',
        deterministic_decision: 'DENY',
        severity: 'HIGH',
        signal_tags: ['EXFIL'],
        summary: 'Denied export from treasury ledger',
        evidence_refs: {
          request_id: 'REQ-1',
          audit_record_id: null,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: null,
          oracle_evidence_id: null,
          incident_id: 'INC-100',
        },
        is_synthetic_demo: false,
      },
    ];

    const { connections, threatBeacons } = buildUniverseConnections({
      agents: [sampleAgent, sampleSecondAgent],
      resources: sampleResources,
      behavioralOverview,
      incidents,
      unifiedEvents,
    });

    expect(threatBeacons).toHaveLength(1);
    expect(threatBeacons[0].incidentId).toBe('INC-100');
    expect(threatBeacons[0].riskScore).toBe(78);
    expect(connections.some((c) => c.kind === 'DELEGATION' && c.id === 'beh:EDGE-1')).toBe(true);
    // Orphan edge referencing unloaded agent must be omitted
    expect(connections.some((c) => c.id === 'beh:EDGE-ORPHAN')).toBe(false);
    // Decoy resource mapped as THREAT_VECTOR
    expect(connections.some((c) => c.targetId === 'RES-DECOY-01' && c.kind === 'THREAT_VECTOR')).toBe(
      true
    );
    // Incident linked to RES-CONF-01 emits SECURITY_EVENT vector
    expect(connections.some((c) => c.id === 'inc:INC-100:RES-CONF-01')).toBe(true);
  });

  it('builds chronological Attack Path & Replay while keeping NOT_TRIGGERED modules inactive', () => {
    const run = {
      run_id: 'SIMRUN-01',
      scenario_id: 'SIM-01-AGENT-IMPERSONATION',
      scenario_title: 'Agent Identity Impersonation',
      scenario_order: 1,
      category: 'IDENTITY_SPOOFING',
      severity: 'HIGH',
      status: 'COMPLETED',
      is_synthetic_demo: true,
      synthetic_provenance_label: 'SYNTHETIC_ATTACK_SIMULATION',
      executed_by: 'admin',
      started_at: '2026-11-23T12:00:00.000Z',
      completed_at: '2026-11-23T12:00:02.000Z',
      duration_ms: 2000,
      reset_at: null,
      reset_by: null,
      attacker: {
        agent_id: 'SIM-AGT-01',
        agent_name: 'Synthetic Spoofer',
        role: 'Research',
        initial_status: 'ACTIVE',
        final_status: 'ACTIVE',
        is_synthetic_actor: true,
      },
      auxiliary_synthetic_agent_ids: [],
      target: {
        resource_code: 'RES-CONF-01',
        resource_name: 'Treasury Wire Ledger',
        classification: 'CONFIDENTIAL',
        action: 'read',
        destination: null,
        impersonated_agent_id: 'AGT-FIN-001',
      },
      authorization_outcome: {
        final_decision: 'DENY',
        all_malicious_actions_blocked: true,
        policy_triggered: 'POL-IMPERSONATION',
        reason: 'Identity mismatch',
      },
      risk_assessment: {
        contextual_risk_score: 84,
        contextual_risk_level: 'HIGH',
        phantomnet_risk_score: 70,
        unusual_patterns_detected: ['IMPERSONATION'],
        suspicion_summary: 'Spoof attempt blocked',
        recommended_responses: [],
      },
      containment_outcome: {
        status: 'NOT_TRIGGERED',
        synthetic_agent_contained: false,
        real_agents_affected: 0,
        containment_action_id: null,
        reason: 'Threshold not crossed',
      },
      prompt_inspection: null,
      module_activations: [
        {
          module: 'SECURITY_GATEWAY',
          status: 'EXECUTED',
          outcome: 'DENY',
          detail: 'Blocked',
          record_ids: ['REQ-SIM-1'],
        },
        {
          module: 'DELEGATE_ZERO',
          status: 'EXECUTED',
          outcome: 'DENY',
          detail: 'Identity mismatch',
          record_ids: [],
        },
        {
          module: 'DATASHADOW',
          status: 'NOT_TRIGGERED',
          outcome: 'NOT_TRIGGERED',
          detail: 'Short-circuited before data access',
          record_ids: [],
        },
        {
          module: 'PHANTOMNET',
          status: 'EXECUTED',
          outcome: 'DETECTED',
          detail: 'Signal recorded',
          record_ids: ['TH-1'],
        },
        {
          module: 'PROOFLOOP',
          status: 'NOT_APPLICABLE',
          outcome: 'NOT_APPLICABLE',
          detail: 'Skipped',
          record_ids: [],
        },
        {
          module: 'ORACLE_ZERO',
          status: 'EXECUTED',
          outcome: 'RECORDED',
          detail: 'Evidence indexed',
          record_ids: ['OR-1'],
        },
      ],
      stages: [
        {
          stage_index: 2,
          stage_code: 'PN',
          label: 'PhantomNet Signal',
          module: 'PHANTOMNET',
          status: 'DETECTED',
          decision: 'DENY',
          passed_security_control: true,
          duration_ms: 5,
          detail: 'Signal ingested',
          request_id: 'REQ-SIM-1',
          evidence_id: null,
          timestamp: '2026-11-23T12:00:01.500Z',
        },
        {
          stage_index: 1,
          stage_code: 'GW',
          label: 'Gateway Intercept',
          module: 'SECURITY_GATEWAY',
          status: 'BLOCKED',
          decision: 'DENY',
          passed_security_control: true,
          duration_ms: 4,
          detail: 'Denied at gateway',
          request_id: 'REQ-SIM-1',
          evidence_id: 'OR-1',
          timestamp: '2026-11-23T12:00:00.500Z',
        },
      ],
      live_events: [],
      evidence_refs: {
        request_ids: ['REQ-SIM-1'],
        audit_record_ids: ['AUD-1'],
        audit_digests: ['abc'],
        data_event_ids: [],
        threat_event_ids: ['TH-1'],
        incident_ids: [],
        alert_ids: [],
        containment_action_ids: [],
        proofloop_verification_ids: [],
        oracle_evidence_ids: ['OR-1'],
        oracle_ledger_entry_ids: [],
        intelligence_analysis_id: null,
      },
      integrity_verification: {
        audit_chain_valid: true,
        proofloop_chain_valid: true,
        oracle_ledger_valid: true,
        unified_integrity_status: 'INTACT',
        checked_at: '2026-11-23T12:00:02.000Z',
      },
      safety_assertions: {
        synthetic_entities_only: true,
        real_agents_mutated: false,
        secrets_exposed: false,
        external_commands_executed: false,
        permanent_evidence_preserved: true,
      },
      run_digest: 'digest-1',
      persistence_scope: 'PROCESS_LOCAL_RAM',
    } as unknown as AttackSimulationRunOut;

    const model = buildAttackPathModel(run);
    expect(model.provenance).toBe('SYNTHETIC_DEMO_EVIDENCE');
    // Chronologically sorted despite stages input out of order
    expect(model.replaySteps[0].module).toBe('SECURITY_GATEWAY');
    expect(model.replaySteps[1].module).toBe('PHANTOMNET');

    const dsNode = model.nodes.find((n) => n.kind === 'TARGET_RESOURCE');
    const containmentNode = model.nodes.find((n) => n.kind === 'CONTAINMENT_ACTION');
    const plNode = model.nodes.find((n) => n.kind === 'VERIFICATION');
    expect(dsNode?.activationStatus).toBe('NOT_TRIGGERED');
    expect(dsNode?.active).toBe(false);
    expect(containmentNode?.activationStatus).toBe('NOT_TRIGGERED');
    expect(containmentNode?.active).toBe(false);
    expect(plNode?.activationStatus).toBe('NOT_APPLICABLE');
    expect(plNode?.active).toBe(false);
  });

  it('preserves deterministic backend scores in Risk Heatmap and merges Observatory feeds cleanly', () => {
    const phantomEvent: ThreatEventOut = {
      event_id: 'PE-1',
      source_event_id: 'SE-1',
      request_id: 'REQ-1',
      agent_id: 'AGT-FIN-001',
      agent_name: 'Ledger Finance Agent',
      signal_type: 'EXFIL_ATTEMPT',
      source_module: 'PHANTOMNET',
      resource_code: 'RES-CONF-01',
      raw_severity: 'CRITICAL',
      base_weight: 40,
      title: 'Blocked Exfil',
      description: 'Blocked unauthorized wire ledger export',
      metadata: { destination: 'EXT-UNKNOWN', incident_id: 'INC-100' },
      is_demo_data: false,
      created_at: '2026-11-23T12:01:00.000Z',
    };

    const obs = buildObservatoryEvents({
      unifiedEvents: [],
      phantomThreatEvents: [phantomEvent],
      attackRuns: [],
      behavioralAnomalies: [],
      auditRecords: [
        {
          id: 'AUD-1',
          request_id: 'REQ-1',
          event_type: 'GATEWAY_DECISION',
          agent_id: 'AGT-FIN-001',
          agent_name: 'Ledger Finance Agent',
          resource_name: 'RES-CONF-01',
          decision: 'DENY',
          severity: 'CRITICAL',
          policy_id: 'POL-1',
          summary: 'Denied export',
          payload: {},
          sha256_hash: 'deadbeef1234',
          prev_hash: '0000',
          created_at: '2026-11-23T11:59:00.000Z',
        },
      ],
    });
    expect(obs).toHaveLength(2);
    expect(obs[0].id).toBe('pn:PE-1');
    expect(obs[0].provenance).toBe('LIVE_BACKEND_EVIDENCE');
    expect(obs[0].incidentId).toBe('INC-100');

    const intelOverview = {
      generated_at: '2026-11-23T12:00:00.000Z',
      window_minutes: 60,
      include_synthetic: true,
      decision_authority: 'DETERMINISTIC_ENGINE',
      summary: {
        total_events: 1,
        correlated_clusters: 0,
        unusual_patterns_count: 0,
        high_or_critical_agents: 1,
        contained_agents: 0,
        platform_risk_score: 77,
        platform_risk_level: 'HIGH',
        cross_module_integrity_valid: true,
        cross_module_integrity_status: 'INTACT',
        contains_synthetic_demo_data: false,
      },
      platform_risk: {
        subject_type: 'PLATFORM',
        subject_id: 'PLATFORM',
        subject_name: 'Platform',
        score: 77,
        level: 'HIGH',
        confidence: 0.9,
        confidence_basis: 'Multi-module',
        decision_authority: 'DETERMINISTIC_ENGINE',
        authoritative_agent_status: null,
        containment_active: false,
        phantomnet_base_score: 70,
        modules_observed: ['PHANTOMNET'],
        factors: [],
        calculated_at: '2026-11-23T12:00:00.000Z',
      },
      suspicion_explanation: {
        is_suspicious: true,
        suspicion_level: 'HIGH',
        primary_reason: 'Exfil probe',
        contributing_evidence: [],
        policy_violations: [],
        modules_corroborating: ['PHANTOMNET'],
        source_origin: 'DETERMINISTIC_RULE_ENGINE',
        decision_authority: 'DETERMINISTIC_ENGINE',
      },
      agent_risk_profiles: [
        {
          subject_type: 'AGENT',
          subject_id: 'AGT-FIN-001',
          subject_name: 'Ledger Finance Agent',
          score: 83,
          level: 'HIGH',
          confidence: 0.88,
          confidence_basis: 'Corroborated across 3 modules',
          decision_authority: 'DETERMINISTIC_ENGINE',
          authoritative_agent_status: 'ACTIVE',
          containment_active: false,
          phantomnet_base_score: 78,
          modules_observed: ['DELEGATE_ZERO', 'DATASHADOW', 'PHANTOMNET'],
          factors: [],
          calculated_at: '2026-11-23T12:00:00.000Z',
        },
      ],
      unusual_patterns: [],
      correlated_clusters: [],
      recommended_responses: [],
      recent_events: [
        {
          event_id: 'UE-10',
          source_module: 'PHANTOMNET',
          source_collection: 'threat_events',
          source_record_id: 'EVT-1',
          event_type: 'PROBE',
          timestamp: '2026-11-23T12:00:00.000Z',
          request_id: 'REQ-1',
          agent_id: 'AGT-FIN-001',
          agent_name: 'Ledger Finance Agent',
          resource_code: 'RES-CONF-01',
          action: 'export',
          destination: null,
          deterministic_decision: 'DENY',
          severity: 'HIGH',
          signal_tags: [],
          summary: 'Probe',
          evidence_refs: {
            request_id: 'REQ-1',
            audit_record_id: null,
            audit_sha256: null,
            proofloop_verification_id: null,
            proofloop_status: null,
            proofloop_digest: null,
            oracle_evidence_id: null,
            incident_id: 'INC-100',
          },
          is_synthetic_demo: false,
        },
      ],
    } as unknown as IntelligenceOverviewOut;

    const heatmap = buildRiskHeatmapRows({
      behavioralOverview: null,
      intelligenceOverview: intelOverview,
      incidents: [
        {
          incident_id: 'INC-100',
          agent_id: 'AGT-FIN-001',
          agent_name: 'Ledger Finance Agent',
          incident_type: 'EXFILTRATION',
          title: 'Treasury Probe',
          description: 'Denied export',
          severity: 'HIGH',
          threat_score: 78,
          related_event_ids: ['EVT-1'],
          related_request_ids: ['REQ-1'],
          status: 'INVESTIGATING',
          containment_status: 'NONE',
          assigned_to: 'secops',
          resolution_notes: '',
          score_explanation: 'Sum',
          is_demo_data: false,
          created_at: '2026-11-23T12:00:00.000Z',
          updated_at: '2026-11-23T12:00:00.000Z',
        },
      ],
      attackRuns: [],
      resources: sampleResources,
    });

    const agentRow = heatmap.find((r) => r.entityType === 'AGENT' && r.entityId === 'AGT-FIN-001');
    const resRow = heatmap.find((r) => r.entityType === 'RESOURCE' && r.entityId === 'RES-CONF-01');
    const incRow = heatmap.find((r) => r.entityType === 'INCIDENT' && r.entityId === 'INC-100');
    expect(agentRow?.riskScore).toBe(83);
    expect(resRow?.riskScore).toBe(78);
    expect(incRow?.riskScore).toBe(78);
  });

  it('builds 8-entity Evidence Correlation Graph and explicitly flags missing references', () => {
    const unifiedEvent: UnifiedSecurityEventOut = {
      event_id: 'UE-1',
      source_module: 'PHANTOMNET',
      source_collection: 'events',
      source_record_id: 'SRC-1',
      event_type: 'DENIED_EXPORT',
      timestamp: '2026-11-23T12:00:00.000Z',
      request_id: 'REQ-1',
      agent_id: 'AGT-RES-001',
      agent_name: 'Atlas Research Agent',
      resource_code: 'RES-CONF-01',
      action: 'export',
      destination: null,
      deterministic_decision: 'DENY',
      severity: 'HIGH',
      signal_tags: [],
      summary: 'Denied export',
      evidence_refs: {
        request_id: 'REQ-1',
        audit_record_id: 'AUD-MISSING',
        audit_sha256: null,
        proofloop_verification_id: 'PL-1',
        proofloop_status: 'VERIFIED',
        proofloop_digest: 'digest-pl-1',
        oracle_evidence_id: 'OR-1',
        incident_id: 'INC-1',
      },
      is_synthetic_demo: false,
    };

    const incident: ThreatIncidentOut = {
      incident_id: 'INC-1',
      agent_id: 'AGT-RES-001',
      agent_name: 'Atlas Research Agent',
      incident_type: 'EXFIL',
      title: 'Export Blocked',
      description: 'Blocked',
      severity: 'HIGH',
      threat_score: 72,
      related_event_ids: ['SRC-1'],
      related_request_ids: ['REQ-1'],
      status: 'INVESTIGATING',
      containment_status: 'NONE',
      assigned_to: 'secops',
      resolution_notes: '',
      score_explanation: 'Sum',
      is_demo_data: false,
      created_at: '2026-11-23T12:00:00.000Z',
      updated_at: '2026-11-23T12:00:00.000Z',
    };

    const proofLoopRecord = {
      verification_id: 'PL-1',
      request_id: 'REQ-1',
      agent_id: 'AGT-RES-001',
      resource_id: 'RES-CONF-01',
      action: 'export',
      original_gateway_decision: 'DENY',
      verification_status: 'VERIFIED',
      verification_timestamp: '2026-11-23T12:00:01.000Z',
      evidence_digest: 'abcdef0123456789abcdef',
      previous_evidence_digest: '0000',
      is_demo_data: false,
    } as unknown as ProofLoopVerificationRecordOut;

    const oracleRecord = {
      evidence_id: 'OR-1',
      evidence_type: 'ACCESS_DECISION',
      source_module: 'PROOFLOOP',
      source_record_id: 'PL-1',
      request_id: 'REQ-1',
      agent_id: 'AGT-RES-001',
      resource_id: 'RES-CONF-01',
      event_timestamp: '2026-11-23T12:00:01.000Z',
      recorded_timestamp: '2026-11-23T12:00:01.000Z',
      evidence_status: 'VERIFIED',
      provenance_category: 'LIVE_BACKEND_EVIDENCE',
      provenance_reference: 'PL-1',
      source_digest: 'abc',
      evidence_digest: 'def',
      previous_evidence_digest: '000',
      integrity_status: 'INTACT',
      persistence_scope: 'PROCESS_LOCAL_RAM',
      retention_classification: 'REGULATED_SECURITY',
      decision: 'DENY',
      severity: 'HIGH',
      proofloop_verification_id: 'PL-1',
      proofloop_status: 'VERIFIED',
      audit_record_id: 'AUD-1',
      incident_id: 'INC-1',
      summary: 'Sealed evidence',
      metadata: {},
      is_synthetic_demo: false,
      exported_count: 0,
      last_verified_at: null,
    } as OracleEvidenceRecordOut;

    const auditRecord: AuditRecordOut = {
      id: 'AUD-1',
      request_id: 'REQ-1',
      event_type: 'GATEWAY_DECISION',
      agent_id: 'AGT-RES-001',
      agent_name: 'Atlas Research Agent',
      resource_name: 'RES-CONF-01',
      decision: 'DENY',
      severity: 'WARNING',
      policy_id: 'POL-1',
      summary: 'Denied',
      payload: {},
      sha256_hash: '1234567890abcdef',
      prev_hash: '0000',
      created_at: '2026-11-23T12:00:00.000Z',
    };

    const anomaly: BehavioralAnomalyOut = {
      anomaly_id: 'ANM-1',
      dedup_fingerprint: 'fp-1',
      agent_id: 'AGT-RES-001',
      agent_name: 'Atlas Research Agent',
      detected_at: '2026-11-23T12:00:02.000Z',
      category: 'DATA_EXPORT_ANOMALY',
      severity: 'HIGH',
      observed_behavior: 'Attempted export',
      expected_behavior: 'Read only',
      contributing_factors: ['Denied export'],
      evidence_references: [
        {
          ref_type: 'ORACLE_EVIDENCE',
          record_id: 'OR-1',
          source_module: 'ORACLE_ZERO',
          timestamp: '2026-11-23T12:00:01.000Z',
          is_synthetic_demo: false,
        },
      ],
      provenance: 'OBSERVED_RUNTIME',
      is_synthetic_demo: false,
      confidence: 0.91,
      recommended_action: 'Review role scope',
      simulation_run_id: null,
      related_agent_ids: [],
    };

    const intelligenceOverview = {
      summary: { cross_module_integrity_valid: true },
      correlated_clusters: [
        {
          cluster_id: 'CLU-1',
          agent_id: 'AGT-RES-001',
          highest_severity: 'HIGH',
          is_synthetic_demo: false,
          last_event_at: '2026-11-23T12:00:02.000Z',
          modules_involved: ['PHANTOMNET', 'PROOFLOOP', 'ORACLE_ZERO'],
          event_count: 3,
          cross_module_chain_complete: true,
          contextual_risk: { score: 74 },
          evidence_refs: { incident_ids: ['INC-1'] },
        },
      ],
    } as unknown as IntelligenceOverviewOut;

    const graph = buildEvidenceCorrelationGraph({
      agents: [sampleAgent],
      unifiedEvents: [unifiedEvent],
      incidents: [incident],
      proofLoopRecords: [proofLoopRecord],
      oracleEvidence: [oracleRecord],
      auditRecords: [auditRecord],
      intelligenceOverview,
      behavioralAnomalies: [anomaly],
    });

    const entityTypes = new Set(graph.nodes.map((n) => n.nodeType));
    expect(entityTypes).toEqual(
      new Set([
        'AGENT',
        'SECURITY_EVENT',
        'PHANTOMNET_INCIDENT',
        'PROOFLOOP_VERIFICATION',
        'ORACLE_EVIDENCE',
        'AUDIT_RECORD',
        'UNIFIED_INTELLIGENCE',
        'BEHAVIORAL_ANOMALY',
      ])
    );

    expect(graph.verifiedIntegrityAvailable).toBe(true);
    expect(graph.edges.some((e) => e.relation === 'SEALED_IN_ORACLE')).toBe(true);
    // Missing audit reference must be honestly reported instead of silently hidden or fabricated
    expect(
      graph.missingReferences.some(
        (m) => m.expectedType === 'AUDIT_RECORD' && m.expectedRecordId === 'AUD-MISSING'
      )
    ).toBe(true);
  });

  it('detects missing WebGL support and software rendering safely', () => {
    expect(detectWebGLSupport(() => null)).toEqual({
      supported: false,
      isSoftwareGl: true,
    });

    const noContext = detectWebGLSupport(() => ({ getContext: () => null }));
    expect(noContext).toEqual({ supported: false, isSoftwareGl: true });

    const swiftShader = detectWebGLSupport(() => ({
      getContext: (id: string) =>
        id === 'webgl2'
          ? {
              RENDERER: 0x1f01,
              getExtension: () => null,
              getParameter: () => 'Google SwiftShader WebGL2',
            }
          : null,
    }));
    expect(swiftShader).toEqual({ supported: true, isSoftwareGl: true });
  });
});
