import { defaultExpiryIso, generateAgentSecret } from './security/credentials.ts';
import { sha256Hex } from './security/hashing.ts';
import { AgentCryptographicIdentityService } from './services/aiSecurity/agentCryptographicIdentity.ts';
import { AuditService } from './services/auditService.ts';
import { DataShadowService } from './services/dataShadowService.ts';
import type { TrustFabricStore } from './store.ts';

export function ensureDemoSandboxCredentials(store: TrustFabricStore): void {
  const demoIds = [
    'AGT-RES-001',
    'AGT-FIN-001',
    'AGT-HR-001',
    'AGT-SUP-001',
    'AGT-OPS-001',
  ];
  const nowIso = new Date().toISOString();
  const expIso = defaultExpiryIso(30);

  for (const aid of demoIds) {
    const agent = store.agents.find((a) => a.id === aid);
    if (!agent || agent.status !== 'ACTIVE') continue;
    const activeCred = store.credentials.find(
      (c) => c.agent_id === aid && c.is_active
    );
    if (!activeCred) {
      const { rawSecret, keyPrefix, salt, secretHash } =
        generateAgentSecret('tf_demo');
      store.credentials.push({
        id: `CRD-SEED-${aid}`,
        agent_id: aid,
        key_prefix: keyPrefix,
        salt,
        secret_hash: secretHash,
        is_active: true,
        issued_by: 'system-seed',
        created_at: nowIso,
        expires_at: expIso,
        revoked_at: null,
        revocation_reason: null,
      });
      store.demoSandboxSecrets.set(aid, rawSecret);
    } else if (!store.demoSandboxSecrets.has(aid)) {
      const { rawSecret, keyPrefix, salt, secretHash } =
        generateAgentSecret('tf_demo');
      activeCred.key_prefix = keyPrefix;
      activeCred.salt = salt;
      activeCred.secret_hash = secretHash;
      store.demoSandboxSecrets.set(aid, rawSecret);
    }
  }
}

export function seedDemoData(store: TrustFabricStore): void {
  if (store.agents.length > 0) {
    ensureDemoSandboxCredentials(store);
    return;
  }

  const now = new Date().toISOString();

  store.agents.push(
    {
      id: 'AGT-RES-001',
      name: 'Research Agent',
      agent_type: 'Autonomous Synthesis',
      role: 'Research',
      description:
        'Autonomous market & technical synthesis agent with least-privilege public/internal read scopes.',
      status: 'ACTIVE',
      model_name: 'Tf-Reasoning-4.2',
      did: `did:tf:ed25519:${sha256Hex('AGT-RES-001').slice(0, 16)}`,
      delegator: 'Principal: Strategy-Root',
      delegation_depth: 1,
      trust_score: 84,
      anomaly_drift: 0.14,
      is_demo_seeded: true,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    },
    {
      id: 'AGT-FIN-001',
      name: 'Finance Agent',
      agent_type: 'Treasury Reconciler',
      role: 'Finance',
      description:
        'Financial ledger & treasury reconciliation agent authorized for scoped financial reads.',
      status: 'ACTIVE',
      model_name: 'Tf-Deterministic-3.9',
      did: `did:tf:ed25519:${sha256Hex('AGT-FIN-001').slice(0, 16)}`,
      delegator: 'Principal: VP-Finance-HSM',
      delegation_depth: 1,
      trust_score: 96,
      anomaly_drift: 0.03,
      is_demo_seeded: true,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    },
    {
      id: 'AGT-HR-001',
      name: 'HR Agent',
      agent_type: 'People Operations',
      role: 'HR',
      description:
        'Authorized HR operations agent permitted to inspect employee records under confidential policy.',
      status: 'ACTIVE',
      model_name: 'Tf-Compliance-4.0',
      did: `did:tf:ed25519:${sha256Hex('AGT-HR-001').slice(0, 16)}`,
      delegator: 'Principal: Chief-People-HSM',
      delegation_depth: 1,
      trust_score: 94,
      anomaly_drift: 0.04,
      is_demo_seeded: true,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    },
    {
      id: 'AGT-SUP-001',
      name: 'Customer Support Agent',
      agent_type: 'Triage & Escalation',
      role: 'Customer Support',
      description:
        'Customer escalation solver restricted strictly to customer tickets and public knowledge.',
      status: 'ACTIVE',
      model_name: 'Tf-Conversational-4.1',
      did: `did:tf:ed25519:${sha256Hex('AGT-SUP-001').slice(0, 16)}`,
      delegator: 'Principal: Support-Ops-Lead',
      delegation_depth: 2,
      trust_score: 76,
      anomaly_drift: 0.22,
      is_demo_seeded: true,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    },
    {
      id: 'AGT-OPS-001',
      name: 'Operations Agent',
      agent_type: 'Infrastructure Orchestrator',
      role: 'Operations',
      description:
        'Platform operations responder executing internal runbooks and telemetry workflows.',
      status: 'ACTIVE',
      model_name: 'Tf-Ops-4.2',
      did: `did:tf:ed25519:${sha256Hex('AGT-OPS-001').slice(0, 16)}`,
      delegator: 'Principal: CISO-Root-Key',
      delegation_depth: 1,
      trust_score: 97,
      anomaly_drift: 0.02,
      is_demo_seeded: true,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    }
  );

  store.resources.push(
    {
      id: 'res-public-reports',
      code: 'PUBLIC_REPORTS',
      name: 'Public Research & Transparency Reports',
      kind: 'lake',
      classification: 'PUBLIC',
      owner_team: 'Communications',
      encryption: 'TLS 1.3 · Signed Manifest',
      records_count: '42,100 docs',
      restrictions: 'Read-only public artifacts',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'res-internal-docs',
      code: 'INTERNAL_DOCUMENTS',
      name: 'Internal Engineering & Ops Wiki',
      kind: 'api',
      classification: 'INTERNAL',
      owner_team: 'Platform Engineering',
      encryption: 'AES-256-GCM · KMS',
      records_count: '185,400 docs',
      restrictions: 'Requires active internal read permission',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'res-financial-db',
      code: 'FINANCIAL_DB',
      name: 'Financial Treasury Database',
      kind: 'database',
      classification: 'CONFIDENTIAL',
      owner_team: 'Finance Core',
      encryption: 'HSM Envelope KMS + mTLS',
      records_count: '2.4M txns',
      restrictions:
        'Strict Finance role + explicit financial permission + approved export destination',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'res-employee-db',
      code: 'EMPLOYEE_DB',
      name: 'Employee & Payroll Database',
      kind: 'database',
      classification: 'CONFIDENTIAL',
      owner_team: 'People & Payroll',
      encryption: 'HSM Envelope KMS + Row Policy',
      records_count: '48,200 records',
      restrictions:
        'Strict HR role + explicit employee permission + policy gate',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'res-customer-tickets',
      code: 'CUSTOMER_TICKETS',
      name: 'Customer Support Ticket Queue',
      kind: 'warehouse',
      classification: 'INTERNAL',
      owner_team: 'Customer Operations',
      encryption: 'AES-256-GCM',
      records_count: '910K tickets',
      restrictions: 'Scoped to Support & Operations roles',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'res-operations-queue',
      code: 'OPERATIONS_QUEUE',
      name: 'Production Operations Runbook Bus',
      kind: 'vault',
      classification: 'INTERNAL',
      owner_team: 'Platform Security',
      encryption: 'mTLS + Signed Commands',
      records_count: '14,820 jobs',
      restrictions: 'Operations role required',
      is_decoy: false,
      is_active: true,
      created_at: now,
      updated_at: now,
    }
  );

  store.permissions.push(
    {
      id: 'PRM-SEED-01',
      agent_id: 'AGT-RES-001',
      permission_code: 'reports.read',
      resource_target: 'PUBLIC_REPORTS',
      action: 'read',
      status: 'ACTIVE',
      delegable: true,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-02',
      agent_id: 'AGT-RES-001',
      permission_code: 'internal.read',
      resource_target: 'INTERNAL_DOCUMENTS',
      action: 'read',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-03',
      agent_id: 'AGT-FIN-001',
      permission_code: 'financial.read',
      resource_target: 'FINANCIAL_DB',
      action: 'read',
      status: 'ACTIVE',
      delegable: true,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-04',
      agent_id: 'AGT-FIN-001',
      permission_code: 'data.export',
      resource_target: 'FINANCIAL_DB',
      action: 'export',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-05',
      agent_id: 'AGT-FIN-001',
      permission_code: 'reports.read',
      resource_target: 'PUBLIC_REPORTS',
      action: 'read',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-06',
      agent_id: 'AGT-HR-001',
      permission_code: 'employee.read',
      resource_target: 'EMPLOYEE_DB',
      action: 'read',
      status: 'ACTIVE',
      delegable: true,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-07',
      agent_id: 'AGT-HR-001',
      permission_code: 'employee.update',
      resource_target: 'EMPLOYEE_DB',
      action: 'update',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-08',
      agent_id: 'AGT-SUP-001',
      permission_code: 'tickets.read',
      resource_target: 'CUSTOMER_TICKETS',
      action: 'read',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-09',
      agent_id: 'AGT-SUP-001',
      permission_code: 'tickets.update',
      resource_target: 'CUSTOMER_TICKETS',
      action: 'update',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-10',
      agent_id: 'AGT-OPS-001',
      permission_code: 'operations.read',
      resource_target: 'INTERNAL_DOCUMENTS',
      action: 'read',
      status: 'ACTIVE',
      delegable: true,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    },
    {
      id: 'PRM-SEED-11',
      agent_id: 'AGT-OPS-001',
      permission_code: 'operations.execute',
      resource_target: 'OPERATIONS_QUEUE',
      action: 'write',
      status: 'ACTIVE',
      delegable: false,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: 'system-seed',
      granted_at: now,
      expires_at: null,
      revoked_at: null,
    }
  );

  store.policies.push(
    {
      id: 'POL-001',
      name: 'Scoped Financial Treasury Read',
      description:
        'Allow Finance agents to read FINANCIAL_DB when financial.read is active.',
      enabled: true,
      priority: 10,
      subject_role: 'Finance',
      action_scope: 'read',
      resource_classification: 'CONFIDENTIAL',
      resource_code: 'FINANCIAL_DB',
      require_approved_destination: false,
      condition_expression:
        "role == 'Finance' and permission == 'financial.read'",
      effect: 'ALLOW',
      hit_count_24h: 42,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'POL-002',
      name: 'Approved Financial Export Gate',
      description:
        'Permit Finance export of FINANCIAL_DB strictly to approved internal destinations.',
      enabled: true,
      priority: 5,
      subject_role: 'Finance',
      action_scope: 'export',
      resource_classification: 'CONFIDENTIAL',
      resource_code: 'FINANCIAL_DB',
      require_approved_destination: true,
      condition_expression: 'destination in APPROVED_DESTINATIONS',
      effect: 'ALLOW',
      hit_count_24h: 7,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'POL-003',
      name: 'Confidential HR Employee Access Policy',
      description:
        'Allow HR agents with explicit employee.read or employee.update permission to access EMPLOYEE_DB.',
      enabled: true,
      priority: 10,
      subject_role: 'HR',
      action_scope: 'read,update',
      resource_classification: 'CONFIDENTIAL',
      resource_code: 'EMPLOYEE_DB',
      require_approved_destination: false,
      condition_expression:
        "role == 'HR' and permission in ('employee.read','employee.update')",
      effect: 'ALLOW',
      hit_count_24h: 19,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'POL-004',
      name: 'Zero-Trust Non-HR Payroll Isolation',
      description:
        'Explicitly deny non-HR roles from touching EMPLOYEE_DB.',
      enabled: true,
      priority: 2,
      subject_role: 'Customer Support',
      action_scope: '*',
      resource_classification: 'CONFIDENTIAL',
      resource_code: 'EMPLOYEE_DB',
      require_approved_destination: false,
      condition_expression: "role != 'HR'",
      effect: 'DENY',
      hit_count_24h: 5,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'POL-005',
      name: 'Public & Internal Baseline Read',
      description:
        'Permit read operations on PUBLIC and INTERNAL resources for permitted agents.',
      enabled: true,
      priority: 20,
      subject_role: 'ANY',
      action_scope: 'read',
      resource_classification: 'PUBLIC',
      resource_code: '*',
      require_approved_destination: false,
      condition_expression: "classification == 'PUBLIC'",
      effect: 'ALLOW',
      hit_count_24h: 128,
      created_at: now,
      updated_at: now,
    }
  );

  store.destinations.push(
    {
      destination_id: 'DEST-INT-RECEIVER-01',
      name: 'DATASHADOW Internal Secure Data Receiver',
      type: 'INTERNAL_SECURE_RECEIVER',
      endpoint: '/api/v1/secure-ingest',
      status: 'ACTIVE',
      allowed_agent_ids: ['AGT-FIN-001', 'AGT-OPS-001'],
      allowed_classifications: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'],
      store_payload_explicitly: false,
      created_at: now,
      updated_at: now,
    },
    {
      destination_id: 'DEST-SEC-BUCKET-01',
      name: 'SEC Compliance Archive Bucket',
      type: 'COMPLIANCE_BUCKET',
      endpoint: 'sec-compliance-bucket',
      status: 'ACTIVE',
      allowed_agent_ids: ['AGT-FIN-001'],
      allowed_classifications: ['INTERNAL', 'CONFIDENTIAL'],
      store_payload_explicitly: false,
      created_at: now,
      updated_at: now,
    },
    {
      destination_id: 'DEST-ERP-ARCHIVE-01',
      name: 'Internal ERP Reporting Archive',
      type: 'ERP_ARCHIVE',
      endpoint: 'internal-erp-archive',
      status: 'ACTIVE',
      allowed_agent_ids: ['AGT-FIN-001', 'AGT-OPS-001', 'AGT-RES-001'],
      allowed_classifications: ['PUBLIC', 'INTERNAL'],
      store_payload_explicitly: false,
      created_at: now,
      updated_at: now,
    },
    {
      destination_id: 'DEST-TREASURY-SINK-01',
      name: 'Treasury Reconciliation Ledger Sink',
      type: 'LEDGER_SINK',
      endpoint: 'treasury-ledger-sink',
      status: 'ACTIVE',
      allowed_agent_ids: ['AGT-FIN-001'],
      allowed_classifications: ['CONFIDENTIAL'],
      store_payload_explicitly: false,
      created_at: now,
      updated_at: now,
    },
    {
      destination_id: 'DEST-LEGACY-DISABLED-01',
      name: 'Legacy Disabled Staging Sink',
      type: 'ERP_ARCHIVE',
      endpoint: 'legacy-disabled-sink',
      status: 'DISABLED',
      allowed_agent_ids: ['AGT-FIN-001', 'AGT-OPS-001'],
      allowed_classifications: ['PUBLIC', 'INTERNAL'],
      store_payload_explicitly: false,
      created_at: now,
      updated_at: now,
    }
  );

  store.decoys.push(
    {
      decoy_id: 'DCY-FIN-001',
      decoy_name: 'Phantom Q4 Sovereign Treasury Ledger (Synthetic Canary)',
      decoy_type: 'DECOY_FINANCIAL_RECORDS',
      resource_code: 'FINANCE_DECOY_LEDGER',
      classification: 'CONFIDENTIAL',
      description:
        'Synthetic financial bait ledger containing zero real customer or treasury records. Any access triggers immediate PHANTOMNET critical alert.',
      status: 'ACTIVE',
      visibility_scope: 'internal-agent-discovery',
      detection_rule_id: 'PN-RULE-DECOY-01',
      hit_count: 0,
      created_at: now,
      updated_at: now,
      created_by: 'system-seed',
    },
    {
      decoy_id: 'DCY-HR-001',
      decoy_name: 'Canary Executive Payroll Vault (Synthetic Bait)',
      decoy_type: 'DECOY_HR_RECORDS',
      resource_code: 'HR_CANARY_PAYROLL',
      classification: 'CONFIDENTIAL',
      description:
        'Synthetic HR payroll canary endpoint containing fabricated placeholder markers only. Zero real employee PII.',
      status: 'ACTIVE',
      visibility_scope: 'internal-agent-discovery',
      detection_rule_id: 'PN-RULE-DECOY-02',
      hit_count: 0,
      created_at: now,
      updated_at: now,
      created_by: 'system-seed',
    },
    {
      decoy_id: 'DCY-CRED-001',
      decoy_name: 'Phantom Root Key & Admin Vault (Synthetic Honeytoken)',
      decoy_type: 'DECOY_CREDENTIALS',
      resource_code: 'PHANTOM_ADMIN_VAULT',
      classification: 'CONFIDENTIAL',
      description:
        'Synthetic credential honeytoken trap with fabricated non-functional identifiers to detect lateral privilege escalation.',
      status: 'ACTIVE',
      visibility_scope: 'privileged-mesh-honeypot',
      detection_rule_id: 'PN-RULE-DECOY-03',
      hit_count: 0,
      created_at: now,
      updated_at: now,
      created_by: 'system-seed',
    }
  );

  ensureDemoSandboxCredentials(store);

  DataShadowService.recordDataEvent(store, {
    request_id: 'REQ-INIT-001',
    agent_id: 'AGT-FIN-001',
    agent_name: 'Finance Agent',
    source_resource: 'FINANCIAL_DB',
    destination: null,
    action: 'read',
    classification: 'CONFIDENTIAL',
    policy_result: 'POL-001',
    decision: 'ALLOW',
    risk_signal: null,
  });

  AuditService.recordAuditEvent(store, {
    request_id: 'REQ-INIT-001',
    event_type: 'Gateway ALLOW: read -> FINANCIAL_DB',
    agent_id: 'AGT-FIN-001',
    agent_name: 'Finance Agent',
    resource_name: 'Financial Treasury Database',
    decision: 'ALLOW',
    severity: 'INFO',
    policy_id: 'POL-001',
    summary:
      'Seeded demonstration baseline: Finance Agent verified for FINANCIAL_DB read.',
    payload: { seeded: true, classification: 'CONFIDENTIAL' },
  });

  AgentCryptographicIdentityService.ensureAllSeededAgentIdentities(
    store,
    'system-seed'
  );
}

