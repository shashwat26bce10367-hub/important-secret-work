import { Router } from 'express';
import { requirePermission } from '../security/auth.ts';
import { AuditService } from '../services/auditService.ts';
import type { TrustFabricStore } from '../store.ts';

export function createAuditRouter(store: TrustFabricStore): Router {
  const router = Router();

  router.get('/records', requirePermission('audit:read'), (req, res) => {
    const rawLimit = Number(req.query.limit || 50);
    const limit = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(200, rawLimit))
      : 50;
    const agentId =
      typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
        ? req.query.agent_id.trim()
        : null;

    res.json(AuditService.listAuditRecords(store, limit, agentId));
  });

  router.get('/verify', requirePermission('audit:verify'), (_req, res) => {
    const result = AuditService.verifyAuditChain(store);
    const verifiedAt = new Date().toISOString();
    res.json({
      ...result,
      status: result.valid ? 'INTACT' : 'BROKEN',
      verified_at: verifiedAt,
      failure_reason: result.valid
        ? null
        : `SHA-256 hash chain discontinuity or payload tampering detected at record '${result.brokenAtId ?? 'UNKNOWN'}'.`,
    });
  });

  return router;
}
