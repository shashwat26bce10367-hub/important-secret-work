import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  DuplicateOracleLedgerEntryError,
} from '../services/oracle/oracleAuditLedger.ts';
import {
  DuplicateOracleEvidenceError,
} from '../services/oracle/oracleEvidenceRepository.ts';
import { OracleZeroService } from '../services/oracle/oracleZeroService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { UnifiedCommandCenterService } from '../services/phaseD/unifiedCommandCenterService.ts';
import type { EnterpriseRole } from '../security/rbac.ts';
import {
  extractFirebaseOperatorToken,
  isDurablePersistenceRequired,
  persistPhantomNetMutation,
  restorePhantomNetState,
  snapshotPhantomNetState,
} from '../services/phantomNetPersistence.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  DecisionType,
  OracleEvidenceType,
  OracleIntegrityStatus,
  OracleProvenanceCategory,
  OracleSourceModule,
} from '../types.ts';
import {
  OracleComplianceReportRequestSchema,
  OracleEvidenceTypeSchema,
  OracleExportRequestSchema,
  OracleForensicInvestigateSchema,
  OracleIndexEvidenceRequestSchema,
  OracleProvenanceCategorySchema,
  OracleSeveritySchema,
  OracleSourceModuleSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

function parseBoundedInt(
  raw: unknown,
  fallback: number,
  min: number,
  max: number
): number {
  if (typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min) return fallback;
  return Math.min(n, max);
}

function getActorLabel(req: {
  admin?: { email?: string; sub?: string };
  operator?: { email?: string; uid?: string };
} | object): string {
  const r = req as {
    admin?: { email?: string; sub?: string };
    operator?: { email?: string; uid?: string };
  };
  return (
    r.operator?.email ||
    r.operator?.uid ||
    r.admin?.email ||
    r.admin?.sub ||
    'trustfabric-admin'
  );
}

export function createOracleRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'oracle-read',
    envMaxVar: 'TRUSTFABRIC_ORACLE_READ_RATE_LIMIT',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'oracle-write',
    envMaxVar: 'TRUSTFABRIC_ORACLE_WRITE_RATE_LIMIT',
  });

  const exportLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 30,
    keyPrefix: 'oracle-export',
    envMaxVar: 'TRUSTFABRIC_ORACLE_EXPORT_RATE_LIMIT',
    keyResolver: (req) =>
      (req as AuthenticatedRequest).operator?.uid || 'anon',
  });

  // Strict centralized RBAC boundary across EVERY ORACLE ZERO endpoint

  // 1. GET /api/v1/oracle/health
  router.get('/health', requirePermission('oracle:read'), readLimiter, (_req, res) => {
    res.json(OracleZeroService.getHealth(store));
  });

  // 2. POST /api/v1/oracle/evidence/index
  router.post(
    '/evidence/index',
    requirePermission('oracle:index'),
    writeLimiter,
    asyncHandler(async (req, res) => {
    const payload = parseBody(OracleIndexEvidenceRequestSchema, req, res);
    if (!payload) return;

    const beforeSnap = snapshotPhantomNetState(store);
    const requireDurable = isDurablePersistenceRequired(req);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);

    if (requireDurable && !firebaseOperatorToken) {
      res.status(503).json({
        detail:
          'Durable Firestore persistence required, but no verified Firebase administrator token was provided.',
        persisted_to_firestore: false,
        persistence_mode: 'IN_MEMORY_ONLY',
      });
      return;
    }

    try {
      const result = await OracleZeroService.indexEvidenceAsync(store, {
        ...payload,
        actor_reference: getActorLabel(req),
      });

      try {
        const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
          firebaseIdToken: firebaseOperatorToken,
          requireDurable,
        });
        safeCache.invalidateEvidence();
        res.status(201).json({
          ...result,
          persisted_to_firestore: pnRes.persisted_to_firestore,
          persistence_mode: pnRes.persistence_mode,
        });
      } catch {
        restorePhantomNetState(store, beforeSnap);
        res.status(503).json({
          detail: 'ORACLE ZERO evidence persistence failed closed.',
          persisted_to_firestore: false,
          persistence_mode: 'IN_MEMORY_ONLY',
        });
      }
    } catch (err) {
      restorePhantomNetState(store, beforeSnap);
      if (
        err instanceof DuplicateOracleEvidenceError ||
        err instanceof DuplicateOracleLedgerEntryError
      ) {
        res.status(409).json({ detail: err.message });
        return;
      }
      res.status(500).json({ detail: 'ORACLE ZERO evidence indexing error.' });
    }
  })
  );

  // 3. GET /api/v1/oracle/evidence/search (MUST be registered before /:evidenceId)
  router.get('/evidence/search', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : null;
    const rawMod = typeof req.query.source_module === 'string' ? req.query.source_module.trim() : '';
    let sourceModule: OracleSourceModule | null = null;
    if (rawMod) {
      const parsed = OracleSourceModuleSchema.safeParse(rawMod);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid source_module '${rawMod}'.` });
        return;
      }
      sourceModule = parsed.data;
    }

    const rawType = typeof req.query.evidence_type === 'string' ? req.query.evidence_type.trim() : '';
    let evidenceType: OracleEvidenceType | null = null;
    if (rawType) {
      const parsed = OracleEvidenceTypeSchema.safeParse(rawType);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid evidence_type '${rawType}'.` });
        return;
      }
      evidenceType = parsed.data;
    }

    const rawProv =
      typeof req.query.provenance_category === 'string'
        ? req.query.provenance_category.trim()
        : '';
    let provenanceCategory: OracleProvenanceCategory | null = null;
    if (rawProv) {
      const parsed = OracleProvenanceCategorySchema.safeParse(rawProv);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid provenance_category '${rawProv}'.` });
        return;
      }
      provenanceCategory = parsed.data;
    }

    const rawSev = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
    let severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null = null;
    if (rawSev) {
      const parsed = OracleSeveritySchema.safeParse(rawSev);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid severity '${rawSev}'.` });
        return;
      }
      severity = parsed.data;
    }

    const rawDecision = typeof req.query.decision === 'string' ? req.query.decision.trim() : '';
    let decision: DecisionType | null = null;
    if (rawDecision) {
      if (rawDecision !== 'ALLOW' && rawDecision !== 'DENY') {
        res.status(422).json({ detail: `Invalid decision '${rawDecision}'.` });
        return;
      }
      decision = rawDecision;
    }

    const validateSafeId = (val: unknown, name: string): string | null | undefined => {
      if (typeof val !== 'string' || !val.trim()) return null;
      const trimmed = val.trim();
      if (!SAFE_ID_PATTERN.test(trimmed)) {
        res.status(422).json({ detail: `Invalid ${name} parameter.` });
        return undefined;
      }
      return trimmed;
    };

    const agentId = validateSafeId(req.query.agent_id, 'agent_id');
    if (agentId === undefined) return;
    const taskId = validateSafeId(req.query.task_id, 'task_id');
    if (taskId === undefined) return;
    const requestId = validateSafeId(req.query.request_id, 'request_id');
    if (requestId === undefined) return;
    const resourceId = validateSafeId(req.query.resource_id, 'resource_id');
    if (resourceId === undefined) return;
    const incidentId = validateSafeId(req.query.incident_id, 'incident_id');
    if (incidentId === undefined) return;
    const verificationId = validateSafeId(req.query.verification_id, 'verification_id');
    if (verificationId === undefined) return;

    const includeSynthetic =
      req.query.include_synthetic === 'false' ? false : true;
    const limit = parseBoundedInt(req.query.limit, 100, 1, 500);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 10000);

    const { items, total_matching } = OracleZeroService.repository.listEvidence(store, {
      q,
      source_module: sourceModule,
      evidence_type: evidenceType,
      agent_id: agentId,
      task_id: taskId,
      request_id: requestId,
      resource_id: resourceId,
      incident_id: incidentId,
      verification_id: verificationId,
      decision,
      severity,
      provenance_category: provenanceCategory,
      include_synthetic: includeSynthetic,
      from_timestamp:
        typeof req.query.from_timestamp === 'string' ? req.query.from_timestamp : null,
      to_timestamp:
        typeof req.query.to_timestamp === 'string' ? req.query.to_timestamp : null,
      limit,
      offset,
    });

    res.json({
      items,
      total: items.length,
      total_matching,
      limit,
      offset,
    });
  });

  // 4. POST /api/v1/oracle/evidence/export (MUST be registered before /:evidenceId)
  router.post(
    '/evidence/export',
    requirePermission('oracle:export'),
    exportLimiter,
    asyncHandler(async (req, res) => {
    const payload = parseBody(OracleExportRequestSchema, req, res);
    if (!payload) return;

    const beforeSnap = snapshotPhantomNetState(store);
    const requireDurable = isDurablePersistenceRequired(req);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);

    if (requireDurable && !firebaseOperatorToken) {
      res.status(503).json({
        detail:
          'Durable Firestore persistence required, but no verified Firebase administrator token was provided.',
        persisted_to_firestore: false,
        persistence_mode: 'IN_MEMORY_ONLY',
      });
      return;
    }

    try {
      const result = OracleZeroService.exporter.exportEvidence(store, {
        ...payload,
        actor: getActorLabel(req),
      });

      try {
        const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
          firebaseIdToken: firebaseOperatorToken,
          requireDurable,
        });
        safeCache.invalidateEvidence();
        res.status(201).json({
          ...result,
          persisted_to_firestore: pnRes.persisted_to_firestore,
          persistence_mode: pnRes.persistence_mode,
        });
      } catch {
        restorePhantomNetState(store, beforeSnap);
        res.status(503).json({
          detail: 'ORACLE ZERO export audit persistence failed closed.',
          persisted_to_firestore: false,
          persistence_mode: 'IN_MEMORY_ONLY',
        });
      }
    } catch {
      restorePhantomNetState(store, beforeSnap);
      res.status(500).json({ detail: 'ORACLE ZERO evidence export failed.' });
    }
  })
  );

  // 5. GET /api/v1/oracle/evidence
  router.get('/evidence', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const rawMod = typeof req.query.source_module === 'string' ? req.query.source_module.trim() : '';
    let sourceModule: OracleSourceModule | null = null;
    if (rawMod) {
      const parsed = OracleSourceModuleSchema.safeParse(rawMod);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid source_module '${rawMod}'.` });
        return;
      }
      sourceModule = parsed.data;
    }

    const rawIntegrity =
      typeof req.query.integrity_status === 'string'
        ? req.query.integrity_status.trim()
        : '';
    const validIntegrityStatuses: OracleIntegrityStatus[] = [
      'INTACT',
      'TAMPERED',
      'BROKEN_CHAIN',
      'MISSING_EVIDENCE',
      'INCOMPLETE',
      'NOT_VERIFIED',
    ];
    let integrityStatus: OracleIntegrityStatus | null = null;
    if (rawIntegrity) {
      if (!validIntegrityStatuses.includes(rawIntegrity as OracleIntegrityStatus)) {
        res.status(422).json({ detail: `Invalid integrity_status '${rawIntegrity}'.` });
        return;
      }
      integrityStatus = rawIntegrity as OracleIntegrityStatus;
    }

    const taskId =
      typeof req.query.task_id === 'string' && req.query.task_id.trim()
        ? req.query.task_id.trim()
        : null;
    if (taskId && !SAFE_ID_PATTERN.test(taskId)) {
      res.status(422).json({ detail: 'Invalid task_id parameter.' });
      return;
    }

    const limit = parseBoundedInt(req.query.limit, 100, 1, 500);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 10000);
    const includeSynthetic = req.query.include_synthetic === 'false' ? false : true;

    const { items, total_matching } = OracleZeroService.repository.listEvidence(store, {
      source_module: sourceModule,
      integrity_status: integrityStatus,
      task_id: taskId,
      include_synthetic: includeSynthetic,
      limit,
      offset,
    });

    res.json({
      items,
      total: items.length,
      total_matching,
      total_in_store: store.oracleEvidence.length,
      limit,
      offset,
    });
  });

  // 6. GET /api/v1/oracle/evidence/:evidenceId
  router.get('/evidence/:evidenceId', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const evidenceId = String(req.params.evidenceId || '').trim();
    if (!evidenceId || !SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(422).json({ detail: 'Invalid evidenceId parameter.' });
      return;
    }

    const record = OracleZeroService.repository.getById(store, evidenceId);
    if (!record) {
      res.status(404).json({
        detail: `ORACLE ZERO evidence '${evidenceId}' not found.`,
      });
      return;
    }

    const verification = OracleZeroService.integrity.verifySingleEvidence(
      store,
      evidenceId
    );
    const provenance = OracleZeroService.provenance.getProvenance(store, evidenceId);

    res.json({
      evidence: record,
      digest_verification: verification,
      provenance,
    });
  });

  // 7. GET /api/v1/oracle/ledger
  router.get('/ledger', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const rawMod = typeof req.query.source_module === 'string' ? req.query.source_module.trim() : '';
    let sourceModule: OracleSourceModule | null = null;
    if (rawMod) {
      const parsed = OracleSourceModuleSchema.safeParse(rawMod);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid source_module '${rawMod}'.` });
        return;
      }
      sourceModule = parsed.data;
    }

    const limit = parseBoundedInt(req.query.limit, 100, 1, 500);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 10000);
    const order = req.query.order === 'asc' ? 'asc' : 'desc';

    const { entries, total_matching } = OracleZeroService.ledger.listEntries(store, {
      source_module: sourceModule,
      limit,
      offset,
      order,
    });

    res.json({
      entries,
      total: entries.length,
      total_matching,
      ledger_tip_hash: OracleZeroService.ledger.latestLedgerHash(store),
      ledger_status: store.oracleLastIntegrityReport?.status ?? 'NOT_VERIFIED',
      limit,
      offset,
    });
  });

  // 8. POST /api/v1/oracle/ledger/verify
  router.post(
    '/ledger/verify',
    requirePermission('oracle:verify'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
    const beforeSnap = snapshotPhantomNetState(store);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);
    const isReadOnlyAuditor = req.operator?.rbacRole === 'AUDITOR';
    const report = OracleZeroService.integrity.verifyFullLedger(store, {
      recordIncidents: !isReadOnlyAuditor,
    });

    try {
      const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
        firebaseIdToken: firebaseOperatorToken,
        requireDurable: false,
      });
      safeCache.invalidateEvidence();
      res.json({
        ...report,
        persisted_to_firestore: pnRes.persisted_to_firestore,
        persistence_mode: pnRes.persistence_mode,
      });
    } catch {
      safeCache.invalidateEvidence();
      res.json({
        ...report,
        persisted_to_firestore: false,
        persistence_mode: 'IN_MEMORY_ONLY',
      });
    }
  })
  );

  // 9. GET /api/v1/oracle/ledger/integrity
  router.get('/ledger/integrity', requirePermission('oracle:read'), readLimiter, (_req, res) => {
    const latest =
      store.oracleLastIntegrityReport ??
      OracleZeroService.integrity.verifyFullLedger(store, {
        recordIncidents: false,
      });
    res.json({
      report: latest,
      incidents: [...store.oracleIntegrityIncidents].reverse().slice(0, 100),
      total_incidents: store.oracleIntegrityIncidents.length,
    });
  });

  // 10. GET /api/v1/oracle/provenance/:evidenceId
  router.get('/provenance/:evidenceId', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const evidenceId = String(req.params.evidenceId || '').trim();
    if (!evidenceId || !SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(422).json({ detail: 'Invalid evidenceId parameter.' });
      return;
    }

    const provenance = OracleZeroService.provenance.getProvenance(store, evidenceId);
    if (!provenance) {
      res.status(404).json({
        detail: `ORACLE ZERO evidence '${evidenceId}' not found for provenance lookup.`,
      });
      return;
    }

    res.json(provenance);
  });

  // 11. GET /api/v1/oracle/graph
  router.get(
    '/graph',
    requirePermission('oracle:read'),
    readLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const validateOptId = (val: unknown, name: string): string | null | undefined => {
        if (typeof val !== 'string' || !val.trim()) return null;
        const trimmed = val.trim();
        if (!SAFE_ID_PATTERN.test(trimmed)) {
          res.status(422).json({ detail: `Invalid ${name} parameter.` });
          return undefined;
        }
        return trimmed;
      };

      const agentId = validateOptId(req.query.agent_id, 'agent_id');
      if (agentId === undefined) return;
      const requestId = validateOptId(req.query.request_id, 'request_id');
      if (requestId === undefined) return;
      const resourceId = validateOptId(req.query.resource_id, 'resource_id');
      if (resourceId === undefined) return;
      const incidentId = validateOptId(req.query.incident_id, 'incident_id');
      if (incidentId === undefined) return;
      const evidenceId = validateOptId(req.query.evidence_id, 'evidence_id');
      if (evidenceId === undefined) return;

      const maxEvidence = parseBoundedInt(req.query.max_evidence, 50, 1, 150);
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const version = safeCache.getVersion('oracle');
      const sig = `${store.oracleEvidence.length}:${store.oracleLedger.length}`;
      const cacheKey = `oracle:graph:${roleScope}:${agentId || '-'}:${requestId || '-'}:${resourceId || '-'}:${incidentId || '-'}:${evidenceId || '-'}:${maxEvidence}:v${version}:${sig}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }

      const graph = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () =>
          OracleZeroService.correlation.buildCorrelationGraph(store, undefined, {
            agent_id: agentId,
            request_id: requestId,
            resource_id: resourceId,
            incident_id: incidentId,
            evidence_id: evidenceId,
            max_evidence: maxEvidence,
          })
      );
      safeCache.setIfVersionMatches(cacheKey, graph, 'oracle', version, 5000, [
        'oracle',
        'evidence',
      ]);
      res.json(graph);
    })
  );

  // 12. POST /api/v1/oracle/forensics/investigate
  router.post(
    '/forensics/investigate',
    requirePermission('oracle:investigate'),
    writeLimiter,
    asyncHandler(async (req, res) => {
    const payload = parseBody(OracleForensicInvestigateSchema, req, res);
    if (!payload) return;

    const beforeSnap = snapshotPhantomNetState(store);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);
    const investigation = OracleZeroService.forensics.investigate(
      store,
      payload,
      getActorLabel(req)
    );

    try {
      const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
        firebaseIdToken: firebaseOperatorToken,
        requireDurable: false,
      });
      safeCache.invalidateEvidence();
      res.status(201).json({
        ...investigation,
        persisted_to_firestore: pnRes.persisted_to_firestore,
        persistence_mode: pnRes.persistence_mode,
      });
    } catch {
      safeCache.invalidateEvidence();
      res.status(201).json({
        ...investigation,
        persisted_to_firestore: false,
        persistence_mode: 'IN_MEMORY_ONLY',
      });
    }
  })
  );

  // 12b. GET /api/v1/oracle/forensics/correlated (Phase D runtime forensic correlation; MUST precede :investigationId)
  router.get('/forensics/correlated', requirePermission('oracle:read'), readLimiter, (req: AuthenticatedRequest, res) => {
    const validateOptId = (val: unknown, name: string): string | null | undefined => {
      if (typeof val !== 'string' || !val.trim()) return null;
      const trimmed = val.trim();
      if (!SAFE_ID_PATTERN.test(trimmed)) {
        res.status(422).json({ detail: `Invalid ${name} parameter.` });
        return undefined;
      }
      return trimmed;
    };

    const taskId = validateOptId(req.query.task_id, 'task_id');
    if (taskId === undefined) return;
    const agentId = validateOptId(req.query.agent_id, 'agent_id');
    if (agentId === undefined) return;

    const rawType = typeof req.query.evidence_type === 'string' ? req.query.evidence_type.trim() : '';
    let evidenceType: OracleEvidenceType | null = null;
    if (rawType) {
      const parsed = OracleEvidenceTypeSchema.safeParse(rawType);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid evidence_type '${rawType}'.` });
        return;
      }
      evidenceType = parsed.data;
    }

    const rawSev = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
    let severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null = null;
    if (rawSev) {
      const parsed = OracleSeveritySchema.safeParse(rawSev);
      if (!parsed.success) {
        res.status(422).json({ detail: `Invalid severity '${rawSev}'.` });
        return;
      }
      severity = parsed.data;
    }

    const fromTimestamp =
      typeof req.query.from_timestamp === 'string' && req.query.from_timestamp.trim()
        ? req.query.from_timestamp.trim()
        : null;
    const toTimestamp =
      typeof req.query.to_timestamp === 'string' && req.query.to_timestamp.trim()
        ? req.query.to_timestamp.trim()
        : null;
    const limit = parseBoundedInt(req.query.limit, 100, 1, 300);

    const op = req.operator;
    const viewer = {
      actorKey: op?.uid || op?.email || op?.actorLabel || 'oracle-analyst',
      rbacRole: (op?.rbacRole ?? 'VIEWER') as EnterpriseRole,
    };

    const result = UnifiedCommandCenterService.getConsolidatedTaskForensics(
      store,
      {
        task_id: taskId,
        agent_id: agentId,
        from_timestamp: fromTimestamp,
        to_timestamp: toTimestamp,
        evidence_type: evidenceType,
        severity,
        limit,
      },
      viewer
    );

    if (!result.ok) {
      const errRes = result as { ok: false; statusCode: 403 | 404; error: string };
      res.status(errRes.statusCode).json({ detail: errRes.error });
      return;
    }
    res.json(result.record);
  });

  // 13. GET /api/v1/oracle/forensics/:investigationId
  router.get('/forensics/:investigationId', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const investigationId = String(req.params.investigationId || '').trim();
    if (!investigationId || !SAFE_ID_PATTERN.test(investigationId)) {
      res.status(422).json({ detail: 'Invalid investigationId parameter.' });
      return;
    }

    const inv = OracleZeroService.forensics.getInvestigationById(
      store,
      investigationId
    );
    if (!inv) {
      res.status(404).json({
        detail: `Forensic investigation '${investigationId}' not found.`,
      });
      return;
    }

    res.json(inv);
  });

  // 14. GET /api/v1/oracle/statistics
  router.get(
    '/statistics',
    requirePermission('oracle:read'),
    readLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const version = safeCache.getVersion('oracle');
      const sig = `${store.oracleEvidence.length}:${store.oracleLedger.length}:${store.oracleIntegrityIncidents.length}`;
      const cacheKey = `oracle:stats:${roleScope}:v${version}:${sig}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const stats = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () => OracleZeroService.getStatistics(store)
      );
      safeCache.setIfVersionMatches(cacheKey, stats, 'oracle', version, 5000, [
        'oracle',
        'evidence',
      ]);
      res.json(stats);
    })
  );

  // 15. POST /api/v1/oracle/reports/generate
  router.post('/reports/generate', requirePermission('oracle:reports:generate'), exportLimiter, (req, res) => {
    const payload = parseBody(OracleComplianceReportRequestSchema, req, res);
    if (!payload) return;

    const report = OracleZeroService.compliance.generateSummaryReport(store, {
      from_timestamp: payload.from_timestamp ?? null,
      to_timestamp: payload.to_timestamp ?? null,
      include_synthetic_demo: payload.include_synthetic_demo ?? true,
      domains: payload.domains,
      actor: getActorLabel(req),
    });

    safeCache.invalidateEvidence();
    res.status(201).json(report);
  });

  // 16. GET /api/v1/oracle/exports
  router.get('/exports', requirePermission('oracle:read'), readLimiter, (req, res) => {
    const limit = parseBoundedInt(req.query.limit, 50, 1, 200);
    const exports = OracleZeroService.exporter.listExports(store, limit);
    res.json({
      exports,
      total: exports.length,
    });
  });

  return router;
}
