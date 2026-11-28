import crypto from 'node:crypto';
import type { TrustFabricStore } from '../store.ts';
import type {
  AgentRecord,
  AllowedAction,
  DelegationRecord,
  PermissionRecord,
  ResourceRecord,
} from '../types.ts';

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto.randomBytes(Math.ceil(hexLen / 2)).toString('hex').slice(0, hexLen).toUpperCase()}`;
}

export const AuthorizationService = {
  listPermissions(store: TrustFabricStore, agentId: string): PermissionRecord[] {
    return store.permissions
      .filter((p) => p.agent_id === agentId)
      .reverse();
  },

  grantPermission(
    store: TrustFabricStore,
    agentId: string,
    payload: {
      permission_code: string;
      resource_target: string;
      action: AllowedAction;
      delegable: boolean;
      expires_in_days?: number | null;
    },
    grantedBy = 'administrator'
  ): PermissionRecord {
    const nowMs = Date.now();
    const expiresAt = payload.expires_in_days
      ? new Date(nowMs + payload.expires_in_days * 24 * 60 * 60 * 1000).toISOString()
      : null;

    const perm: PermissionRecord = {
      id: genId('PRM', 8),
      agent_id: agentId,
      permission_code: payload.permission_code.trim(),
      resource_target: payload.resource_target.trim().toUpperCase(),
      action: payload.action.trim().toLowerCase() as AllowedAction,
      status: 'ACTIVE',
      delegable: payload.delegable,
      delegation_id: null,
      parent_permission_id: null,
      granted_by: grantedBy,
      granted_at: new Date(nowMs).toISOString(),
      expires_at: expiresAt,
      revoked_at: null,
    };
    store.permissions.push(perm);
    return perm;
  },

  revokePermission(
    store: TrustFabricStore,
    agentId: string,
    permissionId: string
  ): PermissionRecord | null {
    const perm = store.permissions.find(
      (p) => p.id === permissionId && p.agent_id === agentId
    );
    if (!perm) return null;

    const now = new Date().toISOString();
    perm.status = 'REVOKED';
    perm.revoked_at = now;

    // Cascade-revoke any child delegated permissions referencing this parent permission
    for (const child of store.permissions) {
      if (child.parent_permission_id === perm.id && child.status === 'ACTIVE') {
        child.status = 'REVOKED';
        child.revoked_at = now;
      }
    }
    return perm;
  },

  delegatePermissions(
    store: TrustFabricStore,
    parentAgent: AgentRecord,
    childAgent: AgentRecord,
    payload: {
      child_agent_id: string;
      permission_ids: string[];
      scope: string;
      expires_in_hours: number;
    },
    grantedBy = 'administrator'
  ): { delegation: DelegationRecord; childPermissions: PermissionRecord[] } {
    if (parentAgent.status !== 'ACTIVE') {
      throw new Error('Inactive parent agent cannot delegate permissions.');
    }
    if (childAgent.status !== 'ACTIVE') {
      throw new Error('Cannot delegate permissions to an inactive child agent.');
    }
    if (parentAgent.id === childAgent.id) {
      throw new Error('An agent cannot delegate permissions to itself.');
    }

    const nowMs = Date.now();
    let expiresAtMs = nowMs + payload.expires_in_hours * 60 * 60 * 1000;

    const parentPerms: PermissionRecord[] = [];
    for (const pid of payload.permission_ids) {
      const perm = store.permissions.find(
        (p) => p.id === pid && p.agent_id === parentAgent.id
      );
      if (!perm) {
        throw new Error(
          `Delegation denied: parent agent '${parentAgent.id}' does not hold permission '${pid}'.`
        );
      }
      if (perm.status !== 'ACTIVE' || perm.revoked_at !== null) {
        throw new Error(
          `Delegation denied: parent permission '${pid}' is not active.`
        );
      }
      if (perm.expires_at !== null && Date.parse(perm.expires_at) <= nowMs) {
        throw new Error(
          `Delegation denied: parent permission '${pid}' has expired.`
        );
      }
      if (!perm.delegable) {
        throw new Error(
          `Delegation denied: permission '${perm.permission_code}' is not marked delegable.`
        );
      }
      if (perm.expires_at !== null) {
        const parentExpMs = Date.parse(perm.expires_at);
        if (parentExpMs < expiresAtMs) {
          expiresAtMs = parentExpMs;
        }
      }
      parentPerms.push(perm);
    }

    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(expiresAtMs).toISOString();

    const delegation: DelegationRecord = {
      id: genId('DLG', 8),
      parent_agent_id: parentAgent.id,
      child_agent_id: childAgent.id,
      scope: payload.scope,
      is_active: true,
      granted_by: grantedBy,
      created_at: nowIso,
      expires_at: expiresAtIso,
      revoked_at: null,
    };
    store.delegations.push(delegation);

    const childPermissions: PermissionRecord[] = [];
    for (const pPerm of parentPerms) {
      const childPerm: PermissionRecord = {
        id: genId('PRM', 8),
        agent_id: childAgent.id,
        permission_code: pPerm.permission_code,
        resource_target: pPerm.resource_target,
        action: pPerm.action,
        status: 'ACTIVE',
        delegable: false, // Prevent transitive unbounded privilege amplification
        delegation_id: delegation.id,
        parent_permission_id: pPerm.id,
        granted_by: `delegation:${parentAgent.id}`,
        granted_at: nowIso,
        expires_at: expiresAtIso,
        revoked_at: null,
      };
      store.permissions.push(childPerm);
      childPermissions.push(childPerm);
    }

    childAgent.delegator = `Delegate: ${parentAgent.name} (${parentAgent.id})`;
    childAgent.delegation_depth = parentAgent.delegation_depth + 1;
    childAgent.updated_at = nowIso;

    return { delegation, childPermissions };
  },

  listDelegations(store: TrustFabricStore, agentId: string): DelegationRecord[] {
    return store.delegations
      .filter(
        (d) => d.parent_agent_id === agentId || d.child_agent_id === agentId
      )
      .reverse();
  },

  checkPermission(
    store: TrustFabricStore,
    agent: AgentRecord,
    resource: ResourceRecord,
    action: string
  ): { ok: boolean; permission: PermissionRecord | null; reason: string } {
    const nowMs = Date.now();
    const actionNorm = action.trim().toLowerCase();
    const resCode = resource.code.trim().toUpperCase();
    const resClass = resource.classification.trim().toUpperCase();

    const perms = store.permissions.filter(
      (p) => p.agent_id === agent.id && p.status === 'ACTIVE'
    );

    for (const perm of perms) {
      if (perm.revoked_at !== null) continue;
      if (perm.expires_at !== null && Date.parse(perm.expires_at) <= nowMs) {
        continue;
      }

      const targetMatch =
        perm.resource_target === resCode ||
        perm.resource_target === `CLASS:${resClass}` ||
        perm.resource_target === '*';
      const actionMatch =
        (perm.action as string) === actionNorm ||
        (perm.action as string) === '*';

      if (!(targetMatch && actionMatch)) continue;

      if (perm.delegation_id || perm.parent_permission_id) {
        if (perm.delegation_id) {
          const dlg = store.delegations.find((d) => d.id === perm.delegation_id);
          if (
            !dlg ||
            !dlg.is_active ||
            dlg.revoked_at !== null ||
            Date.parse(dlg.expires_at) <= nowMs
          ) {
            continue;
          }
        }
        if (perm.parent_permission_id) {
          const parentPerm = store.permissions.find(
            (p) => p.id === perm.parent_permission_id
          );
          if (
            !parentPerm ||
            parentPerm.status !== 'ACTIVE' ||
            parentPerm.revoked_at !== null ||
            (parentPerm.expires_at !== null &&
              Date.parse(parentPerm.expires_at) <= nowMs)
          ) {
            continue;
          }
        }
      }

      return {
        ok: true,
        permission: perm,
        reason: `Permission '${perm.permission_code}' verified.`,
      };
    }

    return {
      ok: false,
      permission: null,
      reason: `Missing permission: ${this.expectedPermissionHint(resource.code, actionNorm)}`,
    };
  },

  expectedPermissionHint(resourceCode: string, action: string): string {
    const code = resourceCode.toUpperCase();
    if (code.includes('FINANCIAL')) return `financial.${action}`;
    if (code.includes('EMPLOYEE') || code.includes('HR')) return `employee.${action}`;
    if (code.includes('TICKET')) return `tickets.${action}`;
    if (code.includes('PUBLIC') || code.includes('REPORT')) return `reports.${action}`;
    if (code.includes('OPERATIONS')) return `operations.${action}`;
    return `${code.toLowerCase()}.${action}`;
  },
};
