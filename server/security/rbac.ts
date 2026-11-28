export type EnterpriseRole =
  | 'SUPER_ADMIN'
  | 'SECURITY_ADMIN'
  | 'SECURITY_ANALYST'
  | 'AUDITOR'
  | 'VIEWER';

export const ENTERPRISE_ROLES: readonly EnterpriseRole[] = [
  'SUPER_ADMIN',
  'SECURITY_ADMIN',
  'SECURITY_ANALYST',
  'AUDITOR',
  'VIEWER',
] as const;

export type Permission =
  | 'system:admin'
  | 'system:config:write'
  | 'system:rehydrate'
  | 'system:snapshot:create'
  | 'system:snapshot:read'
  | 'system:integrity:verify'
  | 'users:read'
  | 'users:manage_roles'
  | 'agents:read'
  | 'agents:write'
  | 'credentials:read'
  | 'credentials:manage'
  | 'permissions:manage'
  | 'delegations:manage'
  | 'policies:read'
  | 'policies:write'
  | 'resources:write'
  | 'datashadow:read'
  | 'datashadow:write'
  | 'gateway:simulate'
  | 'phantomnet:read'
  | 'phantomnet:decoys:write'
  | 'phantomnet:incidents:triage'
  | 'phantomnet:containment:execute'
  | 'phantomnet:config:write'
  | 'proofloop:read'
  | 'proofloop:verify'
  | 'audit:read'
  | 'audit:verify'
  | 'oracle:read'
  | 'oracle:index'
  | 'oracle:verify'
  | 'oracle:investigate'
  | 'oracle:export'
  | 'oracle:reports:generate'
  | 'intelligence:read'
  | 'intelligence:analyze'
  | 'simulation:read'
  | 'simulation:execute'
  | 'behavioral:read'
  | 'behavioral:analyze'
  | 'response:read'
  | 'response:evaluate'
  | 'response:approve'
  | 'response:execute'
  | 'response:configure'
  | 'demo:read'
  | 'demo:control'
  | 'demo:report'
  | 'validation:read'
  | 'validation:run'
  | 'e2e:read'
  | 'e2e:run'
  | 'e2e:fault_inject'
  | 'e2e:report'
  | 'ai_security:read'
  | 'ai_security:detect'
  | 'ai_security:simulate'
  | 'ai_security:policy:write'
  | 'ai_security:tools:read'
  | 'ai_security:tools:execute'
  | 'ai_security:tools:approve'
  | 'ai_security:tools:admin'
  | 'ai_security:agent_trust:read'
  | 'ai_security:agent_trust:communicate'
  | 'ai_security:agent_trust:delegate'
  | 'ai_security:agent_trust:keys'
  | 'ai_security:agent_trust:admin'
  | 'ai_security:data_protection:read'
  | 'ai_security:data_protection:verify'
  | 'ai_security:data_protection:inspect'
  | 'ai_security:data_protection:simulate'
  | 'ai_security:data_protection:write'
  | 'ai_security:supply_chain:read'
  | 'ai_security:supply_chain:verify'
  | 'ai_security:supply_chain:write'
  | 'ai_security:red_team:read'
  | 'ai_security:red_team:execute'
  | 'ai_security:red_team:admin'
  | 'ai-risk:read'
  | 'ai-risk:assess'
  | 'ai-risk:investigate'
  | 'ai-risk:enforce'
  | 'ai-risk:approve'
  | 'ai-risk:report'
  | 'agent_runtime:read'
  | 'agent_runtime:execute'
  | 'agent_runtime:cancel'
  | 'agent_runtime:admin';

const ALL_PERMISSIONS: readonly Permission[] = [
  'system:admin',
  'system:config:write',
  'system:rehydrate',
  'system:snapshot:create',
  'system:snapshot:read',
  'system:integrity:verify',
  'users:read',
  'users:manage_roles',
  'agents:read',
  'agents:write',
  'credentials:read',
  'credentials:manage',
  'permissions:manage',
  'delegations:manage',
  'policies:read',
  'policies:write',
  'resources:write',
  'datashadow:read',
  'datashadow:write',
  'gateway:simulate',
  'phantomnet:read',
  'phantomnet:decoys:write',
  'phantomnet:incidents:triage',
  'phantomnet:containment:execute',
  'phantomnet:config:write',
  'proofloop:read',
  'proofloop:verify',
  'audit:read',
  'audit:verify',
  'oracle:read',
  'oracle:index',
  'oracle:verify',
  'oracle:investigate',
  'oracle:export',
  'oracle:reports:generate',
  'intelligence:read',
  'intelligence:analyze',
  'simulation:read',
  'simulation:execute',
  'behavioral:read',
  'behavioral:analyze',
  'response:read',
  'response:evaluate',
  'response:approve',
  'response:execute',
  'response:configure',
  'demo:read',
  'demo:control',
  'demo:report',
  'validation:read',
  'validation:run',
  'e2e:read',
  'e2e:run',
  'e2e:fault_inject',
  'e2e:report',
  'ai_security:read',
  'ai_security:detect',
  'ai_security:simulate',
  'ai_security:policy:write',
  'ai_security:tools:read',
  'ai_security:tools:execute',
  'ai_security:tools:approve',
  'ai_security:tools:admin',
  'ai_security:agent_trust:read',
  'ai_security:agent_trust:communicate',
  'ai_security:agent_trust:delegate',
  'ai_security:agent_trust:keys',
  'ai_security:agent_trust:admin',
  'ai_security:data_protection:read',
  'ai_security:data_protection:verify',
  'ai_security:data_protection:inspect',
  'ai_security:data_protection:simulate',
  'ai_security:data_protection:write',
  'ai_security:supply_chain:read',
  'ai_security:supply_chain:verify',
  'ai_security:supply_chain:write',
  'ai_security:red_team:read',
  'ai_security:red_team:execute',
  'ai_security:red_team:admin',
  'ai-risk:read',
  'ai-risk:assess',
  'ai-risk:investigate',
  'ai-risk:enforce',
  'ai-risk:approve',
  'ai-risk:report',
  'agent_runtime:read',
  'agent_runtime:execute',
  'agent_runtime:cancel',
  'agent_runtime:admin',
];

export const ROLE_PERMISSIONS: Record<EnterpriseRole, ReadonlySet<Permission>> = {
  SUPER_ADMIN: new Set<Permission>(ALL_PERMISSIONS),

  SECURITY_ADMIN: new Set<Permission>([
    'system:admin',
    'system:config:write',
    'system:snapshot:read',
    'system:integrity:verify',
    'users:read',
    'agents:read',
    'agents:write',
    'credentials:read',
    'credentials:manage',
    'permissions:manage',
    'delegations:manage',
    'policies:read',
    'policies:write',
    'resources:write',
    'datashadow:read',
    'datashadow:write',
    'gateway:simulate',
    'phantomnet:read',
    'phantomnet:decoys:write',
    'phantomnet:incidents:triage',
    'phantomnet:containment:execute',
    'phantomnet:config:write',
    'proofloop:read',
    'proofloop:verify',
    'audit:read',
    'audit:verify',
    'oracle:read',
    'oracle:index',
    'oracle:verify',
    'oracle:investigate',
    'oracle:export',
    'oracle:reports:generate',
    'intelligence:read',
    'intelligence:analyze',
    'simulation:read',
    'simulation:execute',
    'behavioral:read',
    'behavioral:analyze',
    'response:read',
    'response:evaluate',
    'response:approve',
    'response:execute',
    'response:configure',
    'demo:read',
    'demo:control',
    'demo:report',
    'validation:read',
    'validation:run',
    'e2e:read',
    'e2e:run',
    'e2e:fault_inject',
    'e2e:report',
    'ai_security:read',
    'ai_security:detect',
    'ai_security:simulate',
    'ai_security:policy:write',
    'ai_security:tools:read',
    'ai_security:tools:execute',
    'ai_security:tools:approve',
    'ai_security:tools:admin',
    'ai_security:agent_trust:read',
    'ai_security:agent_trust:communicate',
    'ai_security:agent_trust:delegate',
    'ai_security:agent_trust:keys',
    'ai_security:agent_trust:admin',
    'ai_security:data_protection:read',
    'ai_security:data_protection:verify',
    'ai_security:data_protection:inspect',
    'ai_security:data_protection:simulate',
    'ai_security:data_protection:write',
    'ai_security:supply_chain:read',
    'ai_security:supply_chain:verify',
    'ai_security:supply_chain:write',
    'ai_security:red_team:read',
    'ai_security:red_team:execute',
    'ai_security:red_team:admin',
    'ai-risk:read',
    'ai-risk:assess',
    'ai-risk:investigate',
    'ai-risk:enforce',
    'ai-risk:approve',
    'ai-risk:report',
    'agent_runtime:read',
    'agent_runtime:execute',
    'agent_runtime:cancel',
    'agent_runtime:admin',
  ]),

  // Analyst can inspect threats/audit/evidence and triage incidents/investigations,
  // and run synthetic demo scenarios, but cannot configure response modes, execute containment, or alter policies.
  SECURITY_ANALYST: new Set<Permission>([
    'system:integrity:verify',
    'agents:read',
    'policies:read',
    'datashadow:read',
    'phantomnet:read',
    'phantomnet:incidents:triage',
    'proofloop:read',
    'proofloop:verify',
    'audit:read',
    'audit:verify',
    'oracle:read',
    'oracle:verify',
    'oracle:investigate',
    'intelligence:read',
    'intelligence:analyze',
    'simulation:read',
    'simulation:execute',
    'behavioral:read',
    'behavioral:analyze',
    'response:read',
    'response:evaluate',
    'demo:read',
    'demo:control',
    'demo:report',
    'validation:read',
    'validation:run',
    'e2e:read',
    'e2e:run',
    'e2e:report',
    'ai_security:read',
    'ai_security:detect',
    'ai_security:simulate',
    'ai_security:tools:read',
    'ai_security:tools:execute',
    'ai_security:agent_trust:read',
    'ai_security:agent_trust:communicate',
    'ai_security:data_protection:read',
    'ai_security:data_protection:verify',
    'ai_security:data_protection:inspect',
    'ai_security:data_protection:simulate',
    'ai_security:supply_chain:read',
    'ai_security:supply_chain:verify',
    'ai_security:red_team:read',
    'ai_security:red_team:execute',
    'ai-risk:read',
    'ai-risk:assess',
    'ai-risk:investigate',
    'ai-risk:report',
    'agent_runtime:read',
    'agent_runtime:execute',
    'agent_runtime:cancel',
  ]),

  // Auditor is strictly read-only across audit, evidence, verification, and compliance summaries.
  // Cannot mutate evidence, policies, agents, incidents, containment, roles, or initiate/reset demos.
  AUDITOR: new Set<Permission>([
    'system:snapshot:read',
    'system:integrity:verify',
    'policies:read',
    'datashadow:read',
    'phantomnet:read',
    'proofloop:read',
    'audit:read',
    'audit:verify',
    'oracle:read',
    'oracle:verify',
    'oracle:reports:generate',
    'intelligence:read',
    'simulation:read',
    'behavioral:read',
    'response:read',
    'demo:read',
    'demo:report',
    'validation:read',
    'e2e:read',
    'e2e:report',
    'ai_security:read',
    'ai_security:tools:read',
    'ai_security:agent_trust:read',
    'ai_security:data_protection:read',
    'ai_security:data_protection:verify',
    'ai_security:supply_chain:read',
    'ai_security:supply_chain:verify',
    'ai_security:red_team:read',
    'ai-risk:read',
    'agent_runtime:read',
  ]),

  // Viewer has no privileged administrative or forensic permissions (only public/sanitized views & own profile).
  VIEWER: new Set<Permission>([]),
};

export function isEnterpriseRole(value: unknown): value is EnterpriseRole {
  return (
    typeof value === 'string' &&
    (ENTERPRISE_ROLES as readonly string[]).includes(value)
  );
}

/**
 * Normalizes legacy Firestore/claim role strings ('admin', 'user') and canonical enterprise roles.
 * Fail-closed: unknown values always resolve to 'VIEWER' (never elevated).
 * Stage 3.5 Security Fix: Legacy 'admin'/'administrator' resolves to 'SECURITY_ADMIN'
 * (preserving operational admin compatibility WITHOUT silently elevating to 'SUPER_ADMIN').
 */
export function normalizeEnterpriseRole(raw: unknown): EnterpriseRole {
  if (typeof raw !== 'string') return 'VIEWER';
  const trimmed = raw.trim();
  const upper = trimmed.toUpperCase();
  if (isEnterpriseRole(upper)) {
    return upper;
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'admin' || lower === 'administrator') {
    return 'SECURITY_ADMIN';
  }
  if (lower === 'user' || lower === 'operator' || lower === 'viewer') {
    return 'VIEWER';
  }
  return 'VIEWER';
}

/**
 * Backward-compatible API response summary ('admin' | 'user') for /auth/me consumers.
 * CRITICAL: NEVER pass this legacy summary to Firestore profile creation or authorization rules.
 * Firestore user profiles MUST use canonical EnterpriseRole values.
 */
export function legacyRoleFromEnterpriseRole(
  role: EnterpriseRole
): 'admin' | 'user' {
  return role === 'SUPER_ADMIN' || role === 'SECURITY_ADMIN' ? 'admin' : 'user';
}

/**
 * Returns true strictly for SUPER_ADMIN (never SECURITY_ADMIN or legacy 'admin').
 */
export function isSuperAdminRole(role: EnterpriseRole): boolean {
  return role === 'SUPER_ADMIN';
}

export function hasPermission(
  role: EnterpriseRole,
  permission: Permission
): boolean {
  return ROLE_PERMISSIONS[role]?.has(permission) ?? false;
}

export function getPermissionsForRole(role: EnterpriseRole): Permission[] {
  return Array.from(ROLE_PERMISSIONS[role] ?? []);
}

export function isReadOnlyRole(role: EnterpriseRole): boolean {
  return role === 'AUDITOR' || role === 'VIEWER';
}

export function canAccessUserRecord(
  actor: { uid?: string; rbacRole: EnterpriseRole },
  targetUid: string
): boolean {
  if (!targetUid || typeof targetUid !== 'string') return false;
  if (actor.uid && actor.uid === targetUid) {
    return true;
  }
  return hasPermission(actor.rbacRole, 'users:read');
}

export function getRbacMatrixSummary(): Record<EnterpriseRole, Permission[]> {
  return {
    SUPER_ADMIN: getPermissionsForRole('SUPER_ADMIN'),
    SECURITY_ADMIN: getPermissionsForRole('SECURITY_ADMIN'),
    SECURITY_ANALYST: getPermissionsForRole('SECURITY_ANALYST'),
    AUDITOR: getPermissionsForRole('AUDITOR'),
    VIEWER: getPermissionsForRole('VIEWER'),
  };
}
