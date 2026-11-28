import { Router } from 'express';
import { getConfig } from '../config.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  isRequestAdmin,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { AuditService } from '../services/auditService.ts';
import { AuthorizationService } from '../services/authorizationService.ts';
import { DataShadowService } from '../services/dataShadowService.ts';
import { IdentityService } from '../services/identityService.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  ClassifyResourceRequestSchema,
  DataShadowEvaluateRequestSchema,
  DataShadowExportCheckRequestSchema,
  DestinationCreateSchema,
  DestinationUpdateSchema,
  parseBody,
} from '../validation.ts';

export function createDataShadowRouter(store: TrustFabricStore): Router {
  const router = Router();
  const publicResourcesLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'datashadow-resources',
    envMaxVar: 'TRUSTFABRIC_PUBLIC_READ_RATE_LIMIT',
  });

  router.post(
    '/classify',
    requirePermission('datashadow:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ClassifyResourceRequestSchema, req, res);
      if (!payload) return;

      const decoy = DataShadowService.findDecoyByCodeOrId(
        store,
        payload.resource_code
      );
      const resource = DataShadowService.getMutableResourceByCodeOrId(
        store,
        payload.resource_code
      );
      if (decoy || !resource) {
        if (decoy) {
          const admin = req.operator?.actorLabel || 'administrator';
          AuditService.recordAuditEvent(store, {
            request_id: null,
            event_type: 'DataShadow Decoy Mutation Blocked',
            agent_id: 'ADMINISTRATOR',
            agent_name: admin,
            resource_name: decoy.code,
            decision: 'DENY',
            severity: 'WARNING',
            policy_id: 'DATASHADOW-DECOY-IMMUTABLE',
            summary: `Blocked attempt to mutate deception asset ${decoy.code} (${decoy.id}) via DataShadow classification.`,
            payload: { decoy_id: decoy.id, attempted_classification: payload.classification },
          });
          res.status(409).json({
            detail: `PHANTOMNET deception asset '${decoy.code}' cannot be classified or mutated via DataShadow resource endpoints; manage decoys through /api/v1/phantomnet/decoys.`,
            code: 'DECOY_IMMUTABLE_ASSET',
          });
          return;
        }
        res.status(404).json({ detail: 'Resource not found.' });
        return;
      }

      resource.classification = payload.classification;
      if (payload.restrictions !== undefined && payload.restrictions !== null) {
        resource.restrictions = payload.restrictions;
      }
      resource.updated_at = new Date().toISOString();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'DataShadow Classification Assigned',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: resource.code,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DATASHADOW-CLASSIFY',
        summary: `Classified ${resource.code} as ${resource.classification}.`,
        payload: { classification: resource.classification },
      });

      res.json(resource);
    }
  );

  router.post('/evaluate', requirePermission('datashadow:read'), (req, res) => {
    const payload = parseBody(DataShadowEvaluateRequestSchema, req, res);
    if (!payload) return;

    const agent = IdentityService.getAgent(store, payload.agent_id);
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    if (agent.status !== 'ACTIVE') {
      res.json({
        allowed: false,
        classification: 'UNKNOWN',
        reason: `Agent '${agent.id}' is not active (${agent.status}).`,
        policy_id: null,
        risk_signal: 'Inactive agent access attempt',
        destination_approved: null,
      });
      return;
    }

    const resource = DataShadowService.getResourceByCodeOrId(
      store,
      payload.resource
    );
    if (!resource) {
      res.status(404).json({ detail: 'Resource not found.' });
      return;
    }

    const permCheck = AuthorizationService.checkPermission(
      store,
      agent,
      resource,
      payload.action
    );
    const ds = DataShadowService.evaluateDataPolicy(store, {
      agent,
      resource,
      action: payload.action,
      destination: payload.destination ?? null,
      permissionGranted: permCheck.ok,
    });

    const finalAllowed = permCheck.ok && ds.allowed;
    const reason = permCheck.ok
      ? ds.reason
      : `${permCheck.reason}. ${ds.reason}`;

    res.json({
      allowed: finalAllowed,
      classification: resource.classification,
      reason,
      policy_id: ds.policyId,
      risk_signal: ds.riskSignal,
      destination_approved:
        payload.action === 'export'
          ? DataShadowService.isDestinationApproved(payload.destination, store)
          : null,
    });
  });

  router.post('/export-check', requirePermission('datashadow:read'), (req, res) => {
    const payload = parseBody(DataShadowExportCheckRequestSchema, req, res);
    if (!payload) return;

    const agent = IdentityService.getAgent(store, payload.agent_id);
    if (!agent) {
      res.status(404).json({ detail: 'Agent not found.' });
      return;
    }
    const resource = DataShadowService.getResourceByCodeOrId(
      store,
      payload.resource
    );
    if (!resource) {
      res.status(404).json({ detail: 'Resource not found.' });
      return;
    }

    const permCheck = AuthorizationService.checkPermission(
      store,
      agent,
      resource,
      'export'
    );
    const destOk = DataShadowService.isDestinationApproved(
      payload.destination,
      store
    );
    const ds = DataShadowService.evaluateDataPolicy(store, {
      agent,
      resource,
      action: 'export',
      destination: payload.destination,
      permissionGranted: permCheck.ok,
    });

    const finalAllowed =
      permCheck.ok && ds.allowed && destOk && agent.status === 'ACTIVE';

    res.json({
      allowed: finalAllowed,
      classification: resource.classification,
      reason: permCheck.ok ? ds.reason : permCheck.reason,
      policy_id: ds.policyId,
      risk_signal: ds.riskSignal,
      destination_approved: destOk,
    });
  });

  router.get('/events', requirePermission('datashadow:read'), (_req, res) => {
    res.json(DataShadowService.listEvents(store, 100));
  });

  router.get(
    '/resources',
    publicResourcesLimiter,
    asyncHandler(async (req, res) => {
      const cfg = getConfig();
      const isAdmin = await isRequestAdmin(req);
      const allResources = DataShadowService.listResources(store);
      res.json({
        resources: isAdmin ? allResources : allResources.filter((r) => !r.is_decoy),
        distribution: DataShadowService.classificationDistribution(store),
        approved_destinations: isAdmin ? cfg.approvedDestinations : [],
        destinations: isAdmin ? DataShadowService.listDestinations(store) : [],
      });
    })
  );

  router.get('/destinations', requirePermission('datashadow:read'), (_req, res) => {
    res.json(DataShadowService.listDestinations(store));
  });

  router.post(
    '/destinations',
    requirePermission('datashadow:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(DestinationCreateSchema, req, res);
      if (!payload) return;

      if (
        store.destinations.some(
          (d) => d.destination_id === payload.destination_id
        )
      ) {
        res.status(409).json({
          detail: `Destination '${payload.destination_id}' already exists.`,
        });
        return;
      }

      const endpointLower = payload.endpoint.trim().toLowerCase();
      if (
        /^https?:\/\//.test(endpointLower) ||
        endpointLower.includes('.run.app') ||
        endpointLower.includes('localhost')
      ) {
        res.status(422).json({
          detail:
            'External URLs and TRUSTFABRIC application domains cannot be registered automatically.',
        });
        return;
      }

      const now = new Date().toISOString();
      const dest = {
        destination_id: payload.destination_id,
        name: payload.name,
        type: payload.type,
        endpoint: payload.endpoint,
        status: payload.status,
        allowed_agent_ids: payload.allowed_agent_ids,
        allowed_classifications: payload.allowed_classifications,
        store_payload_explicitly: payload.store_payload_explicitly,
        created_at: now,
        updated_at: now,
      };
      store.destinations.push(dest);

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Destination Registered',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: dest.destination_id,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DATASHADOW-DEST-REG',
        summary: `Registered destination ${dest.destination_id} (${dest.status}).`,
        payload: { destination_id: dest.destination_id, type: dest.type },
      });

      res.status(201).json(dest);
    }
  );

  router.patch(
    '/destinations/:destinationId',
    requirePermission('datashadow:write'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(DestinationUpdateSchema, req, res);
      if (!payload) return;

      const dest = store.destinations.find(
        (d) => d.destination_id === req.params.destinationId
      );
      if (!dest) {
        res.status(404).json({ detail: 'Destination not found.' });
        return;
      }

      if (payload.name !== undefined) dest.name = payload.name;
      if (payload.status !== undefined) dest.status = payload.status;
      if (payload.allowed_agent_ids !== undefined) {
        dest.allowed_agent_ids = payload.allowed_agent_ids;
      }
      if (payload.allowed_classifications !== undefined) {
        dest.allowed_classifications = payload.allowed_classifications;
      }
      if (payload.store_payload_explicitly !== undefined) {
        dest.store_payload_explicitly = payload.store_payload_explicitly;
      }
      dest.updated_at = new Date().toISOString();

      const admin = req.operator?.actorLabel || 'administrator';
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Destination Updated',
        agent_id: 'ADMINISTRATOR',
        agent_name: admin,
        resource_name: dest.destination_id,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'DATASHADOW-DEST-UPD',
        summary: `Updated destination ${dest.destination_id} status=${dest.status}.`,
        payload: { destination_id: dest.destination_id, status: dest.status },
      });

      res.json(dest);
    }
  );

  router.get('/ingest-events', requirePermission('datashadow:read'), (_req, res) => {
    res.json([...store.ingestExports].reverse().slice(0, 100));
  });

  return router;
}
