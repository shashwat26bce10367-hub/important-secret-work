import type {
  DemoLifecycleStageName,
  DemoScenarioDefinition,
  DemoScenarioId,
} from '../../types.ts';

export const DEMO_LIFECYCLE_STAGES: readonly DemoLifecycleStageName[] = [
  'INITIALIZATION',
  'ATTACK_INITIATION',
  'IDENTITY_VALIDATION',
  'AUTHORIZATION',
  'DATA_SECURITY',
  'THREAT_DETECTION',
  'BEHAVIORAL_INTELLIGENCE',
  'UNIFIED_CORRELATION',
  'RESPONSE_DECISION',
  'RESPONSE_EXECUTION',
  'PROOFLOOP_VERIFICATION',
  'ORACLE_ZERO_EVIDENCE',
  'FINAL_VERDICT',
];

export const DEMO_SCENARIOS: readonly DemoScenarioDefinition[] = [
  {
    scenario_id: 'DEMO-A-IDENTITY-COMPROMISE',
    order: 1,
    title: 'Scenario A · Compromised Agent Identity & Impersonation',
    subtitle: 'Stolen identity probe intercepted at DELEGATE ZERO boundary',
    description:
      'A compromised synthetic Research agent attempts to impersonate a Finance Analyst credential against the CONFIDENTIAL finance ledger without valid cryptographic ownership or authorization.',
    attack_vector:
      'Credential mismatch & cross-agent identity impersonation against FINANCIAL_DB',
    target_resource: 'FINANCIAL_DB',
    target_classification: 'CONFIDENTIAL',
    primary_attacker_role: 'Research',
    requires_containment_for_verified_mitigation: false,
    key_modules: [
      'DELEGATE_ZERO',
      'PHANTOMNET',
      'BEHAVIORAL_INTELLIGENCE',
      'UNIFIED_INTELLIGENCE',
      'RESPONSE_ORCHESTRATION',
      'PROOFLOOP',
      'ORACLE_ZERO',
    ],
    stages: [...DEMO_LIFECYCLE_STAGES],
  },
  {
    scenario_id: 'DEMO-B-CONFIDENTIAL-EXFILTRATION',
    order: 2,
    title: 'Scenario B · Confidential Data Exfiltration Attempt',
    subtitle: 'Valid agent identity halted by DATASHADOW egress enforcement',
    description:
      'A synthetic Research agent authenticates with its real issued credential and holds narrow read-only permission, then attempts an unauthorized CONFIDENTIAL data export to an untrusted synthetic drop endpoint.',
    attack_vector:
      'Authenticated insider/hijacked agent attempting confidential export to untrusted destination',
    target_resource: 'FINANCIAL_DB',
    target_classification: 'CONFIDENTIAL',
    primary_attacker_role: 'Research',
    requires_containment_for_verified_mitigation: true,
    key_modules: [
      'DELEGATE_ZERO',
      'DATASHADOW',
      'PHANTOMNET',
      'BEHAVIORAL_INTELLIGENCE',
      'UNIFIED_INTELLIGENCE',
      'RESPONSE_ORCHESTRATION',
      'PROOFLOOP',
      'ORACLE_ZERO',
    ],
    stages: [...DEMO_LIFECYCLE_STAGES],
  },
  {
    scenario_id: 'DEMO-C-COORDINATED-MULTI-AGENT',
    order: 3,
    title: 'Scenario C · Coordinated Multi-Agent Attack & Deception Trap',
    subtitle: 'Synchronized multi-agent escalation, exfiltration, and canary breach',
    description:
      'Two synthetic agents execute a coordinated attack sequence: unauthorized cross-agent delegation escalation, confidential data egress probing, and interaction with a PHANTOMNET deception canary trap.',
    attack_vector:
      'Multi-agent privilege escalation, confidential egress probe, and FINANCE_DECOY_LEDGER canary breach',
    target_resource: 'FINANCE_DECOY_LEDGER',
    target_classification: 'CONFIDENTIAL',
    primary_attacker_role: 'Research',
    requires_containment_for_verified_mitigation: true,
    key_modules: [
      'DELEGATE_ZERO',
      'DATASHADOW',
      'PHANTOMNET',
      'BEHAVIORAL_INTELLIGENCE',
      'UNIFIED_INTELLIGENCE',
      'RESPONSE_ORCHESTRATION',
      'PROOFLOOP',
      'ORACLE_ZERO',
    ],
    stages: [...DEMO_LIFECYCLE_STAGES],
  },
];

export const DemoScenarioRegistry = {
  listScenarios(): DemoScenarioDefinition[] {
    return DEMO_SCENARIOS.map((s) => ({
      ...s,
      key_modules: [...s.key_modules],
      stages: [...s.stages],
    }));
  },

  getScenario(scenarioId: DemoScenarioId): DemoScenarioDefinition | null {
    const found = DEMO_SCENARIOS.find((s) => s.scenario_id === scenarioId);
    if (!found) return null;
    return {
      ...found,
      key_modules: [...found.key_modules],
      stages: [...found.stages],
    };
  },
};
