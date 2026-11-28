import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  isRequestAdmin,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { requirePrivilegedMfa } from '../security/mfaEnforcement.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { AuditService } from '../services/auditService.ts';
import { AgentCryptographicIdentityService } from '../services/aiSecurity/agentCryptographicIdentity.ts';
import { AuthorizationService } from '../services/authorizationService.ts';
import { IdentityService } from '../services/identityService.ts';
import { PhantomNetService } from '../services/phantomNetService.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import type { TrustFabricStore } from '../store.ts';
import type { AgentRecord } from '../types.ts';
import {
  AgentCreateSchema,
  AgentUpdateSchema,
  CredentialIssueRequestSchema,
  CredentialRevokeRequestSchema,
  DelegationCreateRequestSchema,
  PermissionCreateSchema,
  parseBody,
} from '../validation.ts';

function serializeAgent(
  store: TrustFabricStore,
  agent: AgentRecord,
  includePrivilegedDetails = true
) {
  if (!includePrivilegedDetails) {
    return {
      ...agent,
      permissions: [],
      active_credentials_count: 0,
    };
  }
  const perms = AuthorizationService.listPermissions(store, agent.id);
  const activeCreds = store.credentials.filter(
    (c) => c.agent_id === agent.id && c.is_active
  ).length;
  return {
    ...agent,
    permissions: perms,
    active_credentials_count: activeCreds,
  };
}

export function createAgentsRouter(store: TrustFabricStore): Router {
  const router = Router();
  const publicReadLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'agents-read',
    envMaxVar: 'TRUSTFABRIC_PUBLIC_READ_RATE_LIMIT',
  });

  const credentialOpLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 30,
    keyPrefix: 'agents-credential-op',
    envMaxVar: 'TRUSTFABRIC_CREDENTIAL_RATE_LIMIT',
    keyResolver: (req) => {
      const opUid = (req as AuthenticatedRequest).operator?.uid || 'anon';
      const targetAgent = String(req.params.agentId || 'none').slice(0, 64);
      return `${targetAgent}:${opUid}`;
    },
  });

  router.get(
    '/',
    publicReadLimiter,
    asyncHandler(async (req, res) => {
      const isAdmin = await isRequestAdmin(req);
      const version = safeCache.getVersion('agents');
      const cacheKey = `agents:list:${isAdmin ? 'admin' : 'public'}:v${version}`;
      const cached = safeCache.get<unknown[]>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const serialized = await requestDeduplicator.executeScoped(
        isAdmin ? 'admin' : 'public',
        cacheKey,
        async () => {
          const agents = IdentityService.listAgents(store);
          return agents.map((a) => serializeAgent(store, a, isAdmin));
        }
      );
      safeCache.setIfVersionMatches(cacheKey, serialized, 'agents', version, 5000, [
        'agents',
      ]);
      res.json(serialized);
    })
  );

  router.post(
    '/',
    requirePermission('agents:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AgentCreateSchema, req, res);
      if (!payload) return;

      const admin = req.operator?.actorLabel || 'administrator';
      try {
        const agent = IdentityService.registerAgent(store, payload);
        AgentCryptographicIdentityService.ensureAgentIdentity(
          store,
          agent.id,
          admin
        );
        safeCache.invalidateAgents();
        AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Agent Registered',
          agent_id: agent.id,
          agent_name: agent.name,
          resource_name: 'DELEGATE_ZERO',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'DELEGATE-ZERO-REG',
          summary: `Registered agent '${agent.name}' (${agent.id}) with role ${agent.role}.`,
          payload: { admin, role: agent.role },
        });
        res.status(201).json(serializeAgent(store, agent));
      } catch (err) {
        res.status(409).json({
          detail: err instanceof Error ? err.message : 'Agent ID conflict.',
        });
      }
    }
  );

  router.get(
    '/:agentId',
    publicReadLimiter,
    asyncHandler(async (req, res) => {
      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }
      const isAdmin = await isRequestAdmin(req);
      res.json(serializeAgent(store, agent, isAdmin));
    })
  );

  router.patch(
    '/:agentId',
    requirePermission('agents:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AgentUpdateSchema, req, res);
      if (!payload) return;

      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }

      const admin = req.operator?.actorLabel || 'administrator';
      const updated = IdentityService.updateAgent(store, agent, payload);
      if (updated.status !== 'ACTIVE') {
        AgentCryptographicIdentityService.revokeAllKeysForAgent(
          store,
          updated.id,
          `Agent status changed to ${updated.status}`,
          admin
        );
      }
      safeCache.invalidateAgents();
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Agent Updated',
        agent_id: updated.id,
        agent_name: updated.name,
        resource_name: 'DELEGATE_ZERO',
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DELEGATE-ZERO-UPD',
        summary: `Updated agent '${updated.name}' status=${updated.status} role=${updated.role}.`,
        payload: { admin, status: updated.status, role: updated.role },
      });
      res.json(serializeAgent(store, updated));
    }
  );

  router.delete(
    '/:agentId',
    requirePermission('agents:write'),
    (req: AuthenticatedRequest, res) => {
      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }

      const admin = req.operator?.actorLabel || 'administrator';
      const deactivated = IdentityService.deactivateAgent(store, agent);
      AgentCryptographicIdentityService.revokeAllKeysForAgent(
        store,
        deactivated.id,
        'Agent deactivated via DELEGATE ZERO',
        admin
      );
      safeCache.invalidateAgents();
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Agent Deactivated (Soft Delete)',
        agent_id: deactivated.id,
        agent_name: deactivated.name,
        resource_name: 'DELEGATE_ZERO',
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: 'DELEGATE-ZERO-DEL',
        summary: `Deactivated agent '${deactivated.name}' and revoked all active credentials.`,
        payload: { admin },
      });
      res.json(serializeAgent(store, deactivated));
    }
  );

  router.post(
    '/:agentId/credentials',
    requirePermission('credentials:manage'),
    requirePrivilegedMfa('CREDENTIAL_OPERATION', { requireStepUpFreshness: true }),
    credentialOpLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(CredentialIssueRequestSchema, req, res);
      if (!payload) return;

      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }

      const admin = req.operator?.actorLabel || 'administrator';
      try {
        const { credential, rawSecret } = IdentityService.issueCredential(
          store,
          agent,
          payload.expires_in_days,
          admin
        );
        AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Credential Issued',
          agent_id: agent.id,
          agent_name: agent.name,
          resource_name: 'DELEGATE_ZERO',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'DELEGATE-ZERO-CRED',
          summary: `Issued credential ${credential.id} (prefix ${credential.key_prefix}) for ${agent.name}.`,
          payload: { credential_id: credential.id, issued_by: admin },
        });
        safeCache.invalidateCredentials();
        safeCache.invalidateAgents();
        res.status(201).json({
          credential: IdentityService.toCredentialPublicOut(credential),
          raw_secret: rawSecret,
          warning: 'Store this credential securely. It will never be shown again.',
        });
      } catch (err) {
        res.status(400).json({
          detail: err instanceof Error ? err.message : 'Credential error.',
        });
      }
    }
  );

  router.get('/:agentId/credentials', requirePermission('credentials:read'), (req, res) => {
    const agent = IdentityService.getAgent(store, String(req.params.agentId));
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    const creds = IdentityService.listCredentialsMetadata(store, agent.id);
    res.json(creds.map((c) => IdentityService.toCredentialPublicOut(c)));
  });

  router.post(
    '/:agentId/credentials/:credId/revoke',
    requirePermission('credentials:manage'),
    requirePrivilegedMfa('CREDENTIAL_OPERATION', { requireStepUpFreshness: true }),
    credentialOpLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(CredentialRevokeRequestSchema, req, res);
      if (!payload) return;

      const agentId = String(req.params.agentId);
      const credId = String(req.params.credId);
      const agent = IdentityService.getAgent(store, agentId);
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }
      const cred = IdentityService.revokeCredential(
        store,
        agentId,
        credId,
        payload.reason
      );
      if (!cred) {
        res.status(404).json({ detail: 'Credential not found.' });
        return;
      }
      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Credential Revoked',
        agent_id: agent.id,
        agent_name: agent.name,
        resource_name: 'DELEGATE_ZERO',
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: 'DELEGATE-ZERO-REVOKE',
        summary: `Revoked credential ${cred.id} for ${agent.name}: ${payload.reason}`,
        payload: { credential_id: cred.id, admin },
      });
      safeCache.invalidateCredentials();
      safeCache.invalidateAgents();
      res.json(IdentityService.toCredentialPublicOut(cred));
    }
  );

  router.post(
    '/:agentId/credentials/rotate',
    requirePermission('credentials:manage'),
    requirePrivilegedMfa('CREDENTIAL_OPERATION', { requireStepUpFreshness: true }),
    credentialOpLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(CredentialIssueRequestSchema, req, res);
      if (!payload) return;

      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }
      const admin = req.operator?.actorLabel || 'administrator';
      try {
        const { credential, rawSecret } = IdentityService.rotateCredentials(
          store,
          agent,
          payload.expires_in_days,
          admin
        );
        AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Credential Rotated',
          agent_id: agent.id,
          agent_name: agent.name,
          resource_name: 'DELEGATE_ZERO',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'DELEGATE-ZERO-ROTATE',
          summary: `Rotated credentials for ${agent.name}; new prefix ${credential.key_prefix}.`,
          payload: { credential_id: credential.id, admin },
        });
        safeCache.invalidateCredentials();
        safeCache.invalidateAgents();
        res.json({
          credential: IdentityService.toCredentialPublicOut(credential),
          raw_secret: rawSecret,
          warning: 'Store this credential securely. It will never be shown again.',
        });
      } catch (err) {
        res.status(400).json({
          detail: err instanceof Error ? err.message : 'Rotation failed.',
        });
      }
    }
  );

  router.post(
    '/:agentId/permissions',
    requirePermission('permissions:manage'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(PermissionCreateSchema, req, res);
      if (!payload) return;

      const agent = IdentityService.getAgent(store, String(req.params.agentId));
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }

      const admin = req.operator?.actorLabel || 'administrator';
      const perm = AuthorizationService.grantPermission(
        store,
        agent.id,
        payload,
        admin
      );
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Permission Granted',
        agent_id: agent.id,
        agent_name: agent.name,
        resource_name: perm.resource_target,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DELEGATE-ZERO-PERM',
        summary: `Granted ${perm.permission_code} (${perm.action} on ${perm.resource_target}) to ${agent.name}.`,
        payload: { permission_id: perm.id, granted_by: admin },
      });
      safeCache.invalidateAgents();
      res.status(201).json(perm);
    }
  );

  router.get('/:agentId/permissions', requirePermission('agents:read'), (req, res) => {
    const agent = IdentityService.getAgent(store, String(req.params.agentId));
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    res.json(AuthorizationService.listPermissions(store, agent.id));
  });

  router.delete(
    '/:agentId/permissions/:permissionId',
    requirePermission('permissions:manage'),
    (req: AuthenticatedRequest, res) => {
      const agentId = String(req.params.agentId);
      const permissionId = String(req.params.permissionId);
      const agent = IdentityService.getAgent(store, agentId);
      if (!agent) {
        res.status(404).json({ detail: 'Agent not found.' });
        return;
      }
      const perm = AuthorizationService.revokePermission(
        store,
        agentId,
        permissionId
      );
      if (!perm) {
        res.status(404).json({ detail: 'Permission not found.' });
        return;
      }
      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Permission Revoked',
        agent_id: agent.id,
        agent_name: agent.name,
        resource_name: perm.resource_target,
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: 'DELEGATE-ZERO-PERM-REV',
        summary: `Revoked ${perm.permission_code} (${perm.action} on ${perm.resource_target}) from ${agent.name}.`,
        payload: { permission_id: perm.id, revoked_by: admin },
      });
      safeCache.invalidateAgents();
      res.json(perm);
    }
  );

  router.post(
    '/:agentId/delegate',
    requirePermission('delegations:manage'),
    requirePrivilegedMfa('DELEGATION_ADMIN', { requireStepUpFreshness: true }),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(DelegationCreateRequestSchema, req, res);
      if (!payload) return;

      const parent = IdentityService.getAgent(store, String(req.params.agentId));
      const child = IdentityService.getAgent(store, payload.child_agent_id);
      if (!parent || !child) {
        res.status(404).json({ detail: 'Parent or child agent not found.' });
        return;
      }
      const admin = req.operator?.actorLabel || 'administrator';
      try {
        const { delegation, childPermissions } =
          AuthorizationService.delegatePermissions(
            store,
            parent,
            child,
            payload,
            admin
          );
        AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Bounded Delegation Created',
          agent_id: child.id,
          agent_name: child.name,
          resource_name: 'DELEGATE_ZERO',
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'DELEGATE-ZERO-DELEGATION',
          summary: `Delegated ${childPermissions.length} bounded permissions from ${parent.name} to ${child.name}.`,
          payload: {
            delegation_id: delegation.id,
            parent_id: parent.id,
            scope: delegation.scope,
          },
        });
        safeCache.invalidateAgents();
        res.status(201).json(delegation);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Delegation denied.';
        PhantomNetService.observeLifecycleEvent(store, {
          source_event_id: `DLG-DENY-${parent.id}-${child.id}-${Date.now()}`,
          agent_id: parent.id,
          agent_name: parent.name,
          signal_type: 'OUT_OF_SCOPE_DELEGATION_ATTEMPT',
          resource_code: `DELEGATION:${child.id}`,
          raw_severity: 'HIGH',
          title: `Out-of-Scope Delegation Blocked (${parent.id} -> ${child.id})`,
          description: msg,
        });
        res.status(403).json({
          detail: msg,
        });
      }
    }
  );

  router.get('/:agentId/delegations', requirePermission('agents:read'), (req, res) => {
    const agent = IdentityService.getAgent(store, String(req.params.agentId));
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    res.json(AuthorizationService.listDelegations(store, agent.id));
  });

  router.get('/:agentId/activity', requirePermission('agents:read'), (req, res) => {
    const agent = IdentityService.getAgent(store, String(req.params.agentId));
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    const reqs = AuditService.listAccessRequests(store, 50, agent.id);
    res.json(
      reqs.map((r) => ({
        request_id: r.request_id,
        resource: r.resource_code,
        action: r.action,
        purpose: r.purpose,
        destination: r.destination,
        decision: r.decision,
        reason: r.reason,
        risk_level: r.risk_level,
        created_at: r.created_at,
      }))
    );
  });

  return router;
}
