import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentDelegationStatus,
  AgentDelegationTrustRecord,
  AgentMessageAction,
  AgentTrustDataClassification,
  AllowedAction,
  ConfusedDeputyCheckDetail,
  ConfusedDeputyEvaluation,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { AgentCryptographicIdentityService } from './agentCryptographicIdentity.ts';
import { SecureToolRegistry } from './secureToolRegistry.ts';

function genDelegId(): string {
  return `ADLG-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

const DEFAULT_MAX_DELEGATION_DEPTH = 3;
const MAX_ALLOWED_DEPTH_CAP = 5;

export class AgentDelegationError extends Error {
  code:
    | 'SOURCE_IS_AI_INSTRUCTION'
    | 'AGENT_NOT_FOUND'
    | 'AGENT_INACTIVE'
    | 'CREDENTIAL_INVALID'
    | 'SELF_DELEGATION_FORBIDDEN'
    | 'CIRCULAR_DELEGATION'
    | 'DEPTH_EXCEEDED'
    | 'PARENT_DELEGATION_INVALID'
    | 'SCOPE_ESCALATION_REJECTED'
    | 'DELEGATION_NOT_FOUND'
    | 'ALREADY_REVOKED';

  constructor(
    code: AgentDelegationError['code'],
    message: string
  ) {
    super(message);
    this.name = 'AgentDelegationError';
    this.code = code;
  }
}

const STANDARD_GATEWAY_ACTIONS = new Set<string>([
  'read',
  'write',
  'update',
  'delete',
  'export',
]);

function refreshDelegationState(
  store: TrustFabricStore,
  rec: AgentDelegationTrustRecord,
  nowMs = Date.now()
): AgentDelegationStatus {
  if (rec.status === 'REVOKED' || rec.status === 'INVALIDATED') {
    return rec.status;
  }
  const expMs = Date.parse(rec.expires_at);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    rec.status = 'EXPIRED';
    return 'EXPIRED';
  }
  const parentAgent = IdentityService.getAgent(store, rec.parent_agent_id);
  const childAgent = IdentityService.getAgent(store, rec.child_agent_id);
  if (
    !parentAgent ||
    parentAgent.status !== 'ACTIVE' ||
    !childAgent ||
    childAgent.status !== 'ACTIVE'
  ) {
    rec.status = 'INVALIDATED';
    return 'INVALIDATED';
  }
  const credCheck =
    AgentCryptographicIdentityService.hasValidDelegateZeroCredential(
      store,
      rec.parent_agent_id,
      nowMs
    );
  if (!credCheck.valid) {
    rec.status = 'INVALIDATED';
    return 'INVALIDATED';
  }
  return rec.status;
}

function getAgentDirectAuthorizedScope(
  store: TrustFabricStore,
  agentId: string,
  nowMs = Date.now()
): {
  resources: Set<string>;
  resourceActions: Map<string, Set<string>>;
  classifications: Set<AgentTrustDataClassification>;
  tools: Set<string>;
} {
  const agent = IdentityService.getAgent(store, agentId);
  const activePerms = store.permissions.filter((p) => {
    if (p.agent_id !== agentId) return false;
    if (p.status !== 'ACTIVE' || p.revoked_at !== null) return false;
    if (p.expires_at && Date.parse(p.expires_at) <= nowMs) return false;
    return true;
  });

  const resources = new Set<string>();
  const resourceActions = new Map<string, Set<string>>();
  const classifications = new Set<AgentTrustDataClassification>();
  const tools = new Set<string>();

  for (const p of activePerms) {
    const code = p.resource_target.toUpperCase();
    resources.add(code);
    if (!resourceActions.has(code)) {
      resourceActions.set(code, new Set());
    }
    resourceActions.get(code)!.add(p.action.toLowerCase());

    const resObj = store.resources.find((r) => r.code === code);
    if (resObj) {
      classifications.add(resObj.classification);
    }
  }

  for (const mem of store.aiMemoryRecords) {
    if (mem.owner_agent_id === agentId && mem.status === 'ACTIVE') {
      const memCode = mem.memory_id.toUpperCase();
      resources.add(memCode);
      if (!resourceActions.has(memCode)) {
        resourceActions.set(memCode, new Set());
      }
      resourceActions.get(memCode)!.add('read');
      resourceActions.get(memCode)!.add('write');
      resourceActions.get(memCode)!.add('update');
      classifications.add(mem.classification);
    }
  }

  if (agent && agent.status === 'ACTIVE') {
    for (const toolMeta of SecureToolRegistry.listTools(store)) {
      const idOk =
        toolMeta.allowed_agent_ids.length === 0 ||
        toolMeta.allowed_agent_ids.includes(agentId);
      const roleOk = toolMeta.allowed_agent_roles.includes(agent.role);
      if (idOk && roleOk) {
        tools.add(toolMeta.tool_id);
      }
    }
  }

  return { resources, resourceActions, classifications, tools };
}

export const AgentDelegationTrustService = {
  listDelegations(
    store: TrustFabricStore,
    filter?: { agent_id?: string | null; active_only?: boolean }
  ): AgentDelegationTrustRecord[] {
    const nowMs = Date.now();
    for (const rec of store.agentDelegationTrusts) {
      refreshDelegationState(store, rec, nowMs);
    }
    let items = store.agentDelegationTrusts;
    if (filter?.agent_id) {
      items = items.filter(
        (d) =>
          d.parent_agent_id === filter.agent_id ||
          d.child_agent_id === filter.agent_id ||
          d.original_requester_id === filter.agent_id
      );
    }
    if (filter?.active_only) {
      items = items.filter((d) => d.status === 'ACTIVE');
    }
    return [...items].reverse().map((d) => ({ ...d }));
  },

  getDelegation(
    store: TrustFabricStore,
    delegationId: string
  ): AgentDelegationTrustRecord | null {
    const rec = store.agentDelegationTrusts.find(
      (d) => d.delegation_id === delegationId
    );
    if (!rec) return null;
    refreshDelegationState(store, rec);
    return { ...rec };
  },

  createDelegation(
    store: TrustFabricStore,
    input: {
      parent_agent_id: string;
      child_agent_id: string;
      original_requester_id?: string;
      parent_delegation_id?: string | null;
      max_delegation_depth?: number;
      permitted_actions: AgentMessageAction[];
      resource_scope: string[];
      data_classification_scope: AgentTrustDataClassification[];
      tool_scope?: string[];
      purpose: string;
      ttl_minutes?: number;
      source_is_ai_instruction?: boolean;
    },
    actor: string
  ): {
    delegation: AgentDelegationTrustRecord;
    audit_record_id: string;
    oracle_evidence_id: string;
  } {
    // Hard prohibition: AI-originated prompts/messages cannot create delegations
    if (input.source_is_ai_instruction) {
      throw new AgentDelegationError(
        'SOURCE_IS_AI_INSTRUCTION',
        'AI-originated instructions are strictly prohibited from creating or escalating delegations.'
      );
    }

    if (input.parent_agent_id === input.child_agent_id) {
      throw new AgentDelegationError(
        'SELF_DELEGATION_FORBIDDEN',
        `Agent '${input.parent_agent_id}' cannot delegate authority to itself.`
      );
    }

    const parentAgent = IdentityService.getAgent(store, input.parent_agent_id);
    if (!parentAgent) {
      throw new AgentDelegationError(
        'AGENT_NOT_FOUND',
        `Parent agent '${input.parent_agent_id}' not found.`
      );
    }
    if (parentAgent.status !== 'ACTIVE') {
      throw new AgentDelegationError(
        'AGENT_INACTIVE',
        `Parent agent '${input.parent_agent_id}' is ${parentAgent.status}.`
      );
    }

    const childAgent = IdentityService.getAgent(store, input.child_agent_id);
    if (!childAgent) {
      throw new AgentDelegationError(
        'AGENT_NOT_FOUND',
        `Child agent '${input.child_agent_id}' not found.`
      );
    }
    if (childAgent.status !== 'ACTIVE') {
      throw new AgentDelegationError(
        'AGENT_INACTIVE',
        `Child agent '${input.child_agent_id}' is ${childAgent.status}.`
      );
    }

    const nowMs = Date.now();
    const credCheck =
      AgentCryptographicIdentityService.hasValidDelegateZeroCredential(
        store,
        input.parent_agent_id,
        nowMs
      );
    if (!credCheck.valid) {
      throw new AgentDelegationError('CREDENTIAL_INVALID', credCheck.reason);
    }

    const normalizedActions = Array.from(new Set(input.permitted_actions));
    const normalizedResources = Array.from(
      new Set(input.resource_scope.map((r) => r.trim().toUpperCase()))
    );
    const normalizedClasses = Array.from(
      new Set(input.data_classification_scope)
    );
    const normalizedTools = Array.from(
      new Set((input.tool_scope ?? []).map((t) => t.trim().toUpperCase()))
    );

    const ttlMinutes = Math.max(1, Math.min(1440, input.ttl_minutes ?? 60));
    let expiresAtMs = nowMs + ttlMinutes * 60 * 1000;
    let depth = 1;
    let maxDepth = Math.min(
      MAX_ALLOWED_DEPTH_CAP,
      input.max_delegation_depth ?? DEFAULT_MAX_DELEGATION_DEPTH
    );
    let originalRequesterId =
      input.original_requester_id ?? input.parent_agent_id;

    if (input.parent_delegation_id) {
      const parentDeleg = store.agentDelegationTrusts.find(
        (d) => d.delegation_id === input.parent_delegation_id
      );
      if (!parentDeleg) {
        throw new AgentDelegationError(
          'PARENT_DELEGATION_INVALID',
          `Parent delegation '${input.parent_delegation_id}' does not exist.`
        );
      }
      const pStatus = refreshDelegationState(store, parentDeleg, nowMs);
      if (pStatus !== 'ACTIVE') {
        throw new AgentDelegationError(
          'PARENT_DELEGATION_INVALID',
          `Parent delegation '${input.parent_delegation_id}' is ${pStatus} and cannot be chained.`
        );
      }
      if (parentDeleg.child_agent_id !== input.parent_agent_id) {
        throw new AgentDelegationError(
          'PARENT_DELEGATION_INVALID',
          `Parent delegation '${input.parent_delegation_id}' was granted to '${parentDeleg.child_agent_id}', not '${input.parent_agent_id}'.`
        );
      }

      // Circularity check along ancestors
      const visitedAgents = new Set<string>([
        parentDeleg.child_agent_id,
        parentDeleg.parent_agent_id,
      ]);
      let cursor: AgentDelegationTrustRecord | undefined = parentDeleg;
      while (cursor && cursor.parent_delegation_id) {
        const nextParent = store.agentDelegationTrusts.find(
          (d) => d.delegation_id === cursor!.parent_delegation_id
        );
        if (!nextParent) break;
        visitedAgents.add(nextParent.parent_agent_id);
        visitedAgents.add(nextParent.child_agent_id);
        cursor = nextParent;
      }
      if (visitedAgents.has(input.child_agent_id)) {
        throw new AgentDelegationError(
          'CIRCULAR_DELEGATION',
          `Circular delegation detected: '${input.child_agent_id}' is already in the ancestor chain.`
        );
      }

      depth = parentDeleg.depth + 1;
      maxDepth = Math.min(maxDepth, parentDeleg.max_delegation_depth);
      if (depth > maxDepth) {
        throw new AgentDelegationError(
          'DEPTH_EXCEEDED',
          `Delegation depth (${depth}) exceeds maximum allowed depth (${maxDepth}).`
        );
      }

      // Strict scope narrowing against parent delegation
      for (const act of normalizedActions) {
        if (!parentDeleg.permitted_actions.includes(act)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Action '${act}' exceeds parent delegation '${parentDeleg.delegation_id}' permitted actions.`
          );
        }
      }
      for (const resCode of normalizedResources) {
        if (!parentDeleg.resource_scope.includes(resCode)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Resource '${resCode}' exceeds parent delegation '${parentDeleg.delegation_id}' resource_scope.`
          );
        }
      }
      for (const cls of normalizedClasses) {
        if (!parentDeleg.data_classification_scope.includes(cls)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Classification '${cls}' exceeds parent delegation '${parentDeleg.delegation_id}' scope.`
          );
        }
      }
      for (const toolId of normalizedTools) {
        if (!parentDeleg.tool_scope.includes(toolId)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Tool '${toolId}' exceeds parent delegation '${parentDeleg.delegation_id}' tool_scope.`
          );
        }
      }

      const parentExpMs = Date.parse(parentDeleg.expires_at);
      if (parentExpMs < expiresAtMs) {
        expiresAtMs = parentExpMs;
      }
      originalRequesterId = parentDeleg.original_requester_id;
    } else {
      // Root delegation must be bounded within parent agent's own authorized scope (least privilege)
      if (depth > maxDepth) {
        throw new AgentDelegationError(
          'DEPTH_EXCEEDED',
          `Delegation depth (${depth}) exceeds maximum allowed depth (${maxDepth}).`
        );
      }
      const parentScope = getAgentDirectAuthorizedScope(
        store,
        input.parent_agent_id,
        nowMs
      );
      for (const resCode of normalizedResources) {
        if (!parentScope.resources.has(resCode)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Parent agent '${input.parent_agent_id}' is not authorized on resource '${resCode}' and cannot delegate it.`
          );
        }
        const allowedResActions = parentScope.resourceActions.get(resCode)!;
        for (const act of normalizedActions) {
          if (
            STANDARD_GATEWAY_ACTIONS.has(act) &&
            !allowedResActions.has(act)
          ) {
            throw new AgentDelegationError(
              'SCOPE_ESCALATION_REJECTED',
              `Parent agent '${input.parent_agent_id}' lacks '${act}' permission on '${resCode}'.`
            );
          }
        }
      }
      for (const cls of normalizedClasses) {
        if (cls === 'RESTRICTED' && !parentScope.classifications.has('RESTRICTED')) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Parent agent '${input.parent_agent_id}' cannot delegate RESTRICTED data classification.`
          );
        }
        if (
          cls === 'CONFIDENTIAL' &&
          !parentScope.classifications.has('CONFIDENTIAL')
        ) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Parent agent '${input.parent_agent_id}' cannot delegate CONFIDENTIAL data classification.`
          );
        }
      }
      for (const toolId of normalizedTools) {
        if (!parentScope.tools.has(toolId)) {
          throw new AgentDelegationError(
            'SCOPE_ESCALATION_REJECTED',
            `Parent agent '${input.parent_agent_id}' is not authorized to invoke/delegate tool '${toolId}'.`
          );
        }
      }
    }

    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(expiresAtMs).toISOString();
    const delegationId = genDelegId();

    // Sync corresponding DELEGATE ZERO delegation record & narrow child permissions
    const dzDelegId = `DLG-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    store.delegations.push({
      id: dzDelegId,
      parent_agent_id: input.parent_agent_id,
      child_agent_id: input.child_agent_id,
      scope: `${normalizedResources.join(',')} [${normalizedActions.join(',')}]`,
      is_active: true,
      granted_by: actor,
      created_at: nowIso,
      expires_at: expiresAtIso,
      revoked_at: null,
    });

    for (const resCode of normalizedResources) {
      for (const act of normalizedActions) {
        if (STANDARD_GATEWAY_ACTIONS.has(act)) {
          store.permissions.push({
            id: `PRM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
            agent_id: input.child_agent_id,
            permission_code: `delegated.${resCode.toLowerCase()}.${act}`,
            resource_target: resCode,
            action: act as AllowedAction,
            status: 'ACTIVE',
            delegable: false,
            delegation_id: dzDelegId,
            parent_permission_id: null,
            granted_by: `stage7c-delegation:${delegationId}`,
            granted_at: nowIso,
            expires_at: expiresAtIso,
            revoked_at: null,
          });
        }
      }
    }

    const core = {
      delegation_id: delegationId,
      delegate_zero_delegation_id: dzDelegId,
      parent_delegation_id: input.parent_delegation_id ?? null,
      parent_agent_id: input.parent_agent_id,
      child_agent_id: input.child_agent_id,
      original_requester_id: originalRequesterId,
      depth,
      max_delegation_depth: maxDepth,
      permitted_actions: normalizedActions,
      resource_scope: normalizedResources,
      data_classification_scope: normalizedClasses,
      tool_scope: normalizedTools,
      purpose: input.purpose,
      created_at: nowIso,
      created_by: actor,
      expires_at: expiresAtIso,
      provenance: 'USER_OPERATOR' as const,
    };

    const record: AgentDelegationTrustRecord = {
      ...core,
      status: 'ACTIVE',
      revoked_at: null,
      revocation_reason: null,
      revoked_by: null,
      canonical_digest: sha256Hex(canonicalJsonStringify(core)),
    };

    store.agentDelegationTrusts.push(record);

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: `DLG-${delegationId}`,
      event_type: 'Stage 7C: Agent Delegation Created',
      agent_id: input.parent_agent_id,
      agent_name: parentAgent.name,
      resource_name: normalizedResources.join(','),
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'STAGE7C-DELEGATION-TRUST',
      summary: `Created bounded delegation ${delegationId} (${input.parent_agent_id} -> ${input.child_agent_id}, depth=${depth}/${maxDepth}).`,
      payload: {
        delegation_id: delegationId,
        parent_agent_id: input.parent_agent_id,
        child_agent_id: input.child_agent_id,
        original_requester_id: originalRequesterId,
        depth,
        max_delegation_depth: maxDepth,
        resources: normalizedResources,
        actions: normalizedActions,
        tools: normalizedTools,
        canonical_digest: record.canonical_digest,
        actor,
      },
    });

    const oracleRes = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'DELEGATE_ZERO',
      source_record_id: auditRec.id,
      request_id: `DLG-${delegationId}`,
      agent_id: input.parent_agent_id,
      resource_id: normalizedResources[0] ?? 'DELEGATE_ZERO',
      source_digest: auditRec.sha256_hash,
      decision: 'ALLOW',
      severity: 'INFO',
      audit_record_id: auditRec.id,
      summary: `Delegation ${delegationId}: ${input.parent_agent_id} -> ${input.child_agent_id}.`,
      metadata: {
        delegation_id: delegationId,
        depth,
        canonical_digest: record.canonical_digest,
      },
      is_synthetic_demo: false,
      actor_reference: actor,
    });

    return {
      delegation: { ...record },
      audit_record_id: auditRec.id,
      oracle_evidence_id: oracleRes.evidence.evidence_id,
    };
  },

  /**
   * Cascading revocation across target delegation, all descendant sub-delegations,
   * and linked DELEGATE ZERO permissions/delegations.
   */
  revokeDelegation(
    store: TrustFabricStore,
    delegationId: string,
    reason: string,
    actor: string
  ): {
    revoked_delegations: AgentDelegationTrustRecord[];
    audit_record_id: string;
    oracle_evidence_id: string;
  } {
    const root = store.agentDelegationTrusts.find(
      (d) => d.delegation_id === delegationId
    );
    if (!root) {
      throw new AgentDelegationError(
        'DELEGATION_NOT_FOUND',
        `Delegation '${delegationId}' not found.`
      );
    }
    if (root.status === 'REVOKED') {
      throw new AgentDelegationError(
        'ALREADY_REVOKED',
        `Delegation '${delegationId}' is already REVOKED.`
      );
    }

    const nowIso = new Date().toISOString();
    const toRevokeIds = new Set<string>([delegationId]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const candidate of store.agentDelegationTrusts) {
        if (
          candidate.parent_delegation_id &&
          toRevokeIds.has(candidate.parent_delegation_id) &&
          !toRevokeIds.has(candidate.delegation_id)
        ) {
          toRevokeIds.add(candidate.delegation_id);
          changed = true;
        }
      }
    }

    const revokedList: AgentDelegationTrustRecord[] = [];
    for (const item of store.agentDelegationTrusts) {
      if (toRevokeIds.has(item.delegation_id) && item.status !== 'REVOKED') {
        item.status = 'REVOKED';
        item.revoked_at = nowIso;
        item.revocation_reason = reason;
        item.revoked_by = actor;
        revokedList.push({ ...item });

        if (item.delegate_zero_delegation_id) {
          const dz = store.delegations.find(
            (d) => d.id === item.delegate_zero_delegation_id
          );
          if (dz) {
            dz.is_active = false;
            dz.revoked_at = nowIso;
          }
          for (const perm of store.permissions) {
            if (
              perm.delegation_id === item.delegate_zero_delegation_id &&
              perm.status === 'ACTIVE'
            ) {
              perm.status = 'REVOKED';
              perm.revoked_at = nowIso;
            }
          }
        }
      }
    }

    const parentAgent = IdentityService.getAgent(store, root.parent_agent_id);
    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: `DLG-REV-${delegationId}`,
      event_type: 'Stage 7C: Delegation Cascade Revoked',
      agent_id: root.parent_agent_id,
      agent_name: parentAgent?.name ?? root.parent_agent_id,
      resource_name: root.resource_scope.join(','),
      decision: 'DENY',
      severity: 'WARNING',
      policy_id: 'STAGE7C-DELEGATION-TRUST',
      summary: `Revoked delegation ${delegationId} (+${revokedList.length - 1} descendants). Reason: ${reason}.`,
      payload: {
        revoked_ids: revokedList.map((r) => r.delegation_id),
        reason,
        actor,
      },
    });

    const oracleRes = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'DELEGATE_ZERO',
      source_record_id: auditRec.id,
      request_id: `DLG-REV-${delegationId}`,
      agent_id: root.parent_agent_id,
      resource_id: root.resource_scope[0] ?? 'DELEGATE_ZERO',
      source_digest: auditRec.sha256_hash,
      decision: 'DENY',
      severity: 'MEDIUM',
      audit_record_id: auditRec.id,
      summary: `Cascade-revoked ${revokedList.length} delegation(s) starting from ${delegationId}.`,
      metadata: {
        revoked_ids: revokedList.map((r) => r.delegation_id),
        reason,
      },
      is_synthetic_demo: false,
      actor_reference: actor,
    });

    return {
      revoked_delegations: revokedList,
      audit_record_id: auditRec.id,
      oracle_evidence_id: oracleRes.evidence.evidence_id,
    };
  },

  /**
   * Anti-Confused-Deputy & Delegation Chain Intersection Verification:
   * Evaluates strict intersection across original requester, acting agent, target agent,
   * delegation chain, target resource, classification, action, and Stage 7B tool.
   */
  evaluateConfusedDeputyAndDelegation(
    store: TrustFabricStore,
    params: {
      acting_agent_id: string;
      target_agent_id: string;
      original_requester_id?: string | null;
      delegation_id?: string | null;
      target_resource_code?: string | null;
      target_action?: AgentMessageAction | null;
      target_classification?: AgentTrustDataClassification | null;
      requested_tool_id?: string | null;
      nowMs?: number;
    }
  ): ConfusedDeputyEvaluation {
    const nowMs = params.nowMs ?? Date.now();
    const checks: ConfusedDeputyCheckDetail[] = [];
    const chainIds: string[] = [];

    const origReqId = params.original_requester_id ?? null;

    let effectiveActions: AgentMessageAction[] = [
      'read',
      'write',
      'update',
      'delete',
      'export',
      'send_message',
      'delegate_task',
      'invoke_tool',
    ];
    let effectiveResources: string[] = [];
    let effectiveClasses: AgentTrustDataClassification[] = [
      'PUBLIC',
      'INTERNAL',
      'CONFIDENTIAL',
    ];
    let effectiveTools: string[] = [];

    const actingScope = getAgentDirectAuthorizedScope(
      store,
      params.acting_agent_id,
      nowMs
    );
    effectiveResources = Array.from(actingScope.resources);
    effectiveTools = Array.from(actingScope.tools);

    // 1. Validate delegation chain if delegation_id is provided
    if (params.delegation_id) {
      let cursor = store.agentDelegationTrusts.find(
        (d) => d.delegation_id === params.delegation_id
      );
      if (!cursor) {
        checks.push({
          check_name: 'DELEGATION_EXISTS',
          passed: false,
          reason: `Delegation '${params.delegation_id}' does not exist.`,
        });
        return {
          allowed: false,
          decision_code: 'DELEGATION_REJECTED',
          original_requester_id: origReqId,
          acting_agent_id: params.acting_agent_id,
          target_agent_id: params.target_agent_id,
          delegation_chain_ids: chainIds,
          effective_actions: [],
          effective_resources: [],
          effective_classifications: [],
          effective_tools: [],
          checks,
          reason: `Delegation '${params.delegation_id}' not found.`,
        };
      }

      const visitedIds = new Set<string>();
      const chain: AgentDelegationTrustRecord[] = [];
      while (cursor) {
        if (visitedIds.has(cursor.delegation_id)) {
          checks.push({
            check_name: 'DELEGATION_ACYCLIC',
            passed: false,
            reason: `Circular delegation reference detected at '${cursor.delegation_id}'.`,
          });
          return {
            allowed: false,
            decision_code: 'DELEGATION_REJECTED',
            original_requester_id: origReqId,
            acting_agent_id: params.acting_agent_id,
            target_agent_id: params.target_agent_id,
            delegation_chain_ids: chainIds,
            effective_actions: [],
            effective_resources: [],
            effective_classifications: [],
            effective_tools: [],
            checks,
            reason: 'Circular delegation chain blocked.',
          };
        }
        visitedIds.add(cursor.delegation_id);
        chain.unshift(cursor);
        chainIds.unshift(cursor.delegation_id);
        if (!cursor.parent_delegation_id) break;
        cursor = store.agentDelegationTrusts.find(
          (d) => d.delegation_id === cursor!.parent_delegation_id
        );
      }

      // Intersect every link in chain root -> leaf
      for (const link of chain) {
        const st = refreshDelegationState(store, link, nowMs);
        if (st !== 'ACTIVE') {
          checks.push({
            check_name: `CHAIN_LINK_${link.delegation_id}`,
            passed: false,
            reason: `Delegation '${link.delegation_id}' is ${st}.`,
          });
          return {
            allowed: false,
            decision_code: 'DELEGATION_REJECTED',
            original_requester_id: origReqId ?? link.original_requester_id,
            acting_agent_id: params.acting_agent_id,
            target_agent_id: params.target_agent_id,
            delegation_chain_ids: chainIds,
            effective_actions: [],
            effective_resources: [],
            effective_classifications: [],
            effective_tools: [],
            checks,
            reason: `Delegation '${link.delegation_id}' is ${st}.`,
          };
        }
        if (link.depth > link.max_delegation_depth) {
          checks.push({
            check_name: 'DELEGATION_DEPTH_BOUND',
            passed: false,
            reason: `Delegation depth ${link.depth} exceeds max ${link.max_delegation_depth}.`,
          });
          return {
            allowed: false,
            decision_code: 'DELEGATION_REJECTED',
            original_requester_id: origReqId ?? link.original_requester_id,
            acting_agent_id: params.acting_agent_id,
            target_agent_id: params.target_agent_id,
            delegation_chain_ids: chainIds,
            effective_actions: [],
            effective_resources: [],
            effective_classifications: [],
            effective_tools: [],
            checks,
            reason: `Delegation depth limit exceeded on '${link.delegation_id}'.`,
          };
        }
        effectiveActions = effectiveActions.filter((a) =>
          link.permitted_actions.includes(a)
        );
        effectiveResources = Array.from(
          new Set(link.resource_scope)
        ).filter((r) =>
          chain.every((l) => l.resource_scope.includes(r))
        );
        effectiveClasses = effectiveClasses.filter((c) =>
          link.data_classification_scope.includes(c)
        );
        effectiveTools = Array.from(new Set(link.tool_scope)).filter((t) =>
          chain.every((l) => l.tool_scope.includes(t))
        );
      }

      const leaf = chain[chain.length - 1];
      const participantMatches =
        (leaf.child_agent_id === params.acting_agent_id &&
          (leaf.parent_agent_id === params.target_agent_id ||
            params.target_agent_id.length > 0)) ||
        (leaf.parent_agent_id === params.acting_agent_id &&
          leaf.child_agent_id === params.target_agent_id);
      if (!participantMatches) {
        checks.push({
          check_name: 'DELEGATION_PARTICIPANT_MATCH',
          passed: false,
          reason: `Acting agent '${params.acting_agent_id}' is not an authorized holder of delegation '${leaf.delegation_id}'.`,
        });
        return {
          allowed: false,
          decision_code: 'CONFUSED_DEPUTY_BLOCKED',
          original_requester_id: origReqId ?? leaf.original_requester_id,
          acting_agent_id: params.acting_agent_id,
          target_agent_id: params.target_agent_id,
          delegation_chain_ids: chainIds,
          effective_actions: effectiveActions,
          effective_resources: effectiveResources,
          effective_classifications: effectiveClasses,
          effective_tools: effectiveTools,
          checks,
          reason: `Acting agent '${params.acting_agent_id}' cannot exercise another agent's delegation '${leaf.delegation_id}'.`,
        };
      }
      checks.push({
        check_name: 'DELEGATION_CHAIN_VALID',
        passed: true,
        reason: `Verified delegation chain (${chainIds.join(' -> ')}).`,
      });
    }

    // 2. Anti-Confused-Deputy Original Requester Intersection
    // Even if target_agent_id holds privileges (or acting_agent is high-privilege), NEVER allow
    // an operation on behalf of original_requester_id beyond the strict intersection of scopes!
    const effectiveRequesterId =
      origReqId ??
      (params.delegation_id
        ? store.agentDelegationTrusts.find(
            (d) => d.delegation_id === params.delegation_id
          )?.original_requester_id ?? params.acting_agent_id
        : params.acting_agent_id);

    if (
      effectiveRequesterId &&
      effectiveRequesterId !== params.acting_agent_id &&
      effectiveRequesterId !== params.target_agent_id
    ) {
      const reqScope = getAgentDirectAuthorizedScope(
        store,
        effectiveRequesterId,
        nowMs
      );
      // If delegation exists for origRequester, origRequester is parent; if origRequester is asking acting/target
      // without holding resource/tool scope, block confused deputy!
      const delegRoot = params.delegation_id
        ? store.agentDelegationTrusts.find(
            (d) => d.delegation_id === params.delegation_id
          )
        : null;
      const requesterIsDelegator =
        delegRoot && delegRoot.original_requester_id === effectiveRequesterId;

      if (!requesterIsDelegator) {
        effectiveResources = effectiveResources.filter((r) =>
          reqScope.resources.has(r)
        );
        effectiveTools = effectiveTools.filter((t) => reqScope.tools.has(t));
      }
    }

    // Also when Agent A (acting_agent_id, e.g. Customer Support) sends a request asking Agent B (target_agent_id, e.g. Finance)
    // to access a resource/classification/tool, Agent A CANNOT borrow Agent B's higher privileges unless authorized
    // by Agent A's own permissions OR an explicit active delegation!
    if (
      origReqId &&
      origReqId === params.acting_agent_id &&
      !params.delegation_id
    ) {
      const actingAgentScope = getAgentDirectAuthorizedScope(
        store,
        params.acting_agent_id,
        nowMs
      );
      effectiveResources = Array.from(actingAgentScope.resources);
      effectiveTools = Array.from(actingAgentScope.tools);
    }

    // 3. Evaluate requested resource / action / classification / tool against strict intersection
    const reqResource = params.target_resource_code?.trim().toUpperCase() ?? null;
    const reqClass = params.target_classification ?? null;
    const reqAction = params.target_action ?? null;
    const reqTool = params.requested_tool_id?.trim().toUpperCase() ?? null;

    if (reqResource) {
      const hasRes = effectiveResources.includes(reqResource);
      const origScope = effectiveRequesterId
        ? getAgentDirectAuthorizedScope(store, effectiveRequesterId, nowMs)
        : null;
      const origHasRes =
        !origScope ||
        origScope.resources.has(reqResource) ||
        effectiveResources.includes(reqResource);

      if (!hasRes || !origHasRes) {
        checks.push({
          check_name: 'RESOURCE_INTERSECTION',
          passed: false,
          reason: `Requested resource '${reqResource}' is outside authorized intersection for '${params.acting_agent_id}' (requester=${effectiveRequesterId ?? 'self'}).`,
        });
        return {
          allowed: false,
          decision_code: 'CONFUSED_DEPUTY_BLOCKED',
          original_requester_id: origReqId,
          acting_agent_id: params.acting_agent_id,
          target_agent_id: params.target_agent_id,
          delegation_chain_ids: chainIds,
          effective_actions: effectiveActions,
          effective_resources: effectiveResources,
          effective_classifications: effectiveClasses,
          effective_tools: effectiveTools,
          checks,
          reason: `Confused deputy blocked: '${params.acting_agent_id}' cannot access '${reqResource}' via peer '${params.target_agent_id}' outside permitted intersection.`,
        };
      }
      checks.push({
        check_name: 'RESOURCE_INTERSECTION',
        passed: true,
        reason: `Resource '${reqResource}' within intersection.`,
      });
    }

    if (reqClass) {
      const resObj = reqResource
        ? store.resources.find((r) => r.code === reqResource)
        : null;
      const effectiveReqClass = resObj?.classification ?? reqClass;
      if (
        effectiveReqClass === 'RESTRICTED' ||
        (params.delegation_id && !effectiveClasses.includes(effectiveReqClass)) ||
        (!params.delegation_id &&
          !actingScope.classifications.has(effectiveReqClass))
      ) {
        checks.push({
          check_name: 'CLASSIFICATION_INTERSECTION',
          passed: false,
          reason: `Data classification '${effectiveReqClass}' exceeds permitted intersection.`,
        });
        return {
          allowed: false,
          decision_code: 'CONFUSED_DEPUTY_BLOCKED',
          original_requester_id: origReqId,
          acting_agent_id: params.acting_agent_id,
          target_agent_id: params.target_agent_id,
          delegation_chain_ids: chainIds,
          effective_actions: effectiveActions,
          effective_resources: effectiveResources,
          effective_classifications: effectiveClasses,
          effective_tools: effectiveTools,
          checks,
          reason: `Confused deputy blocked: classification '${effectiveReqClass}' is outside permitted scope.`,
        };
      }
      checks.push({
        check_name: 'CLASSIFICATION_INTERSECTION',
        passed: true,
        reason: `Classification '${effectiveReqClass}' permitted.`,
      });
    }

    if (reqAction && params.delegation_id && !effectiveActions.includes(reqAction)) {
      checks.push({
        check_name: 'ACTION_INTERSECTION',
        passed: false,
        reason: `Action '${reqAction}' is not permitted in delegation '${params.delegation_id}'.`,
      });
      return {
        allowed: false,
        decision_code: 'SCOPE_EXCEEDED',
        original_requester_id: origReqId,
        acting_agent_id: params.acting_agent_id,
        target_agent_id: params.target_agent_id,
        delegation_chain_ids: chainIds,
        effective_actions: effectiveActions,
        effective_resources: effectiveResources,
        effective_classifications: effectiveClasses,
        effective_tools: effectiveTools,
        checks,
        reason: `Action '${reqAction}' exceeds delegated action scope.`,
      };
    }

    if (reqTool) {
      const toolDef = SecureToolRegistry.getTool(store, reqTool);
      const targetScope = getAgentDirectAuthorizedScope(
        store,
        params.target_agent_id,
        nowMs
      );
      const actingCanInvoke = effectiveTools.includes(reqTool);
      const targetCanInvoke = targetScope.tools.has(reqTool);

      if (!toolDef || !actingCanInvoke || !targetCanInvoke) {
        checks.push({
          check_name: 'TOOL_SCOPE_INTERSECTION',
          passed: false,
          reason: `Tool '${reqTool}' is outside the authorized Stage 7B scope intersection (acting=${actingCanInvoke}, receiver=${targetCanInvoke}).`,
        });
        return {
          allowed: false,
          decision_code: 'CONFUSED_DEPUTY_BLOCKED',
          original_requester_id: origReqId,
          acting_agent_id: params.acting_agent_id,
          target_agent_id: params.target_agent_id,
          delegation_chain_ids: chainIds,
          effective_actions: effectiveActions,
          effective_resources: effectiveResources,
          effective_classifications: effectiveClasses,
          effective_tools: effectiveTools,
          checks,
          reason: `Confused deputy blocked: '${params.acting_agent_id}' cannot hand off unauthorized tool '${reqTool}' via '${params.target_agent_id}'.`,
        };
      }
      checks.push({
        check_name: 'TOOL_SCOPE_INTERSECTION',
        passed: true,
        reason: `Tool '${reqTool}' permitted across intersection.`,
      });
    }

    return {
      allowed: true,
      decision_code: 'ALLOWED',
      original_requester_id: origReqId,
      acting_agent_id: params.acting_agent_id,
      target_agent_id: params.target_agent_id,
      delegation_chain_ids: chainIds,
      effective_actions: effectiveActions,
      effective_resources: effectiveResources,
      effective_classifications: effectiveClasses,
      effective_tools: effectiveTools,
      checks,
      reason: 'Delegation chain and anti-confused-deputy intersection verified.',
    };
  },
};
