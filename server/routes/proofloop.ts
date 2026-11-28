import { Router } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  extractFirebaseOperatorToken,
  isDurablePersistenceRequired,
  persistPhantomNetMutation,
  restorePhantomNetState,
  snapshotPhantomNetState,
} from '../services/phantomNetPersistence.ts';
import {
  DuplicateVerificationIdError,
  ReplaySubmissionError,
} from '../services/proofloop/proofLoopRepository.ts';
import { ProofLoopService } from '../services/proofloop/proofLoopService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import type { TrustFabricStore } from '../store.ts';
import type { ProofLoopVerificationStatus } from '../types.ts';
import {
  ProofLoopVerificationStatusSchema,
  ProofLoopVerifyRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

function parsePositiveLimit(raw: unknown, fallback = 100, max = 500): number {
  if (typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) return fallback;
  return Math.min(n, max);
}

export function createProofLoopRouter(store: TrustFabricStore): Router {
  const router = Router();

  const verifyLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'proofloop-verify',
    envMaxVar: 'TRUSTFABRIC_PROOFLOOP_RATE_LIMIT',
  });

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'proofloop-read',
    envMaxVar: 'TRUSTFABRIC_PROOFLOOP_READ_RATE_LIMIT',
  });

  // All 8 PROOFLOOP API endpoints enforce centralized least-privilege RBAC permissions.

  // 1. GET /api/v1/proofloop/health
  router.get('/health', requirePermission('proofloop:read'), readLimiter, (_req, res) => {
    res.json(ProofLoopService.getHealth(store));
  });

  // 2. POST /api/v1/proofloop/verify
  router.post('/verify', requirePermission('proofloop:verify'), verifyLimiter, asyncHandler(async (req, res) => {
    const payload = parseBody(ProofLoopVerifyRequestSchema, req, res);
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
      const record = await ProofLoopService.verifyTransactionAsync(store, {
        request_id: payload.request_id,
        verification_id: payload.verification_id,
        submission_nonce: payload.submission_nonce,
        allow_reverify: payload.allow_reverify,
        override: payload.evidence_override ?? null,
      });

      try {
        const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
          firebaseIdToken: firebaseOperatorToken,
          requireDurable,
        });
        safeCache.invalidateEvidence();
        res.status(201).json({
          ...record,
          persisted_to_firestore: pnRes.persisted_to_firestore,
          persistence_mode: pnRes.persistence_mode,
        });
      } catch {
        restorePhantomNetState(store, beforeSnap);
        res.status(503).json({
          detail: 'PROOFLOOP verification persistence failed closed.',
          persisted_to_firestore: false,
          persistence_mode: 'IN_MEMORY_ONLY',
        });
      }
    } catch (err) {
      restorePhantomNetState(store, beforeSnap);
      if (
        err instanceof DuplicateVerificationIdError ||
        err instanceof ReplaySubmissionError
      ) {
        res.status(409).json({ detail: err.message });
        return;
      }
      res.status(500).json({ detail: 'PROOFLOOP verification engine error.' });
    }
  }));

  // 3. GET /api/v1/proofloop/records
  router.get('/records', requirePermission('proofloop:read'), readLimiter, (req, res) => {
    const rawStatus =
      typeof req.query.status === 'string' && req.query.status.trim()
        ? req.query.status.trim()
        : null;

    let statusFilter: ProofLoopVerificationStatus | null = null;
    if (rawStatus) {
      const parsedStatus = ProofLoopVerificationStatusSchema.safeParse(rawStatus);
      if (!parsedStatus.success) {
        res.status(422).json({
          detail: `Invalid verification status filter '${rawStatus}'.`,
        });
        return;
      }
      statusFilter = parsedStatus.data;
    }

    const agentId =
      typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
        ? req.query.agent_id.trim()
        : null;
    if (agentId && !SAFE_ID_PATTERN.test(agentId)) {
      res.status(422).json({ detail: 'Invalid agent_id query parameter.' });
      return;
    }

    const requestId =
      typeof req.query.request_id === 'string' && req.query.request_id.trim()
        ? req.query.request_id.trim()
        : null;
    if (requestId && !SAFE_ID_PATTERN.test(requestId)) {
      res.status(422).json({ detail: 'Invalid request_id query parameter.' });
      return;
    }

    const limit = parsePositiveLimit(req.query.limit, 100, 500);
    const records = ProofLoopService.listRecords(store, {
      status: statusFilter,
      agent_id: agentId,
      request_id: requestId,
      limit,
    });

    res.json({
      records,
      total: records.length,
      total_in_store: store.proofLoopRecords.length,
    });
  });

  // 4. GET /api/v1/proofloop/records/:verificationId
  router.get('/records/:verificationId', requirePermission('proofloop:read'), readLimiter, (req, res) => {
    const verificationId = String(req.params.verificationId || '').trim();
    if (!verificationId || !SAFE_ID_PATTERN.test(verificationId)) {
      res.status(422).json({ detail: 'Invalid verificationId parameter.' });
      return;
    }

    const record = ProofLoopService.getRecordById(store, verificationId);
    if (!record) {
      res.status(404).json({
        detail: `PROOFLOOP verification record '${verificationId}' not found.`,
      });
      return;
    }

    res.json(record);
  });

  // 5. POST /api/v1/proofloop/verify-integrity
  router.post('/verify-integrity', requirePermission('proofloop:verify'), verifyLimiter, asyncHandler(async (req, res) => {
    const beforeSnap = snapshotPhantomNetState(store);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);
    const report = ProofLoopService.verifyIntegrity(store);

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
  }));

  // 6. GET /api/v1/proofloop/statistics
  router.get(
    '/statistics',
    requirePermission('proofloop:read'),
    readLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const version = safeCache.getVersion('proofloop');
      const sig = `${store.proofLoopRecords.length}:${store.proofLoopIntegrityIncidents.length}`;
      const cacheKey = `proofloop:stats:${roleScope}:v${version}:${sig}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const stats = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () => ProofLoopService.getStatistics(store)
      );
      safeCache.setIfVersionMatches(cacheKey, stats, 'proofloop', version, 5000, [
        'proofloop',
        'evidence',
      ]);
      res.json(stats);
    })
  );

  // 7. GET /api/v1/proofloop/failed-checks
  router.get('/failed-checks', requirePermission('proofloop:read'), readLimiter, (req, res) => {
    const limit = parsePositiveLimit(req.query.limit, 100, 500);
    const items = ProofLoopService.listFailedChecks(store, limit);
    res.json({
      failed_checks: items,
      total: items.length,
    });
  });

  // 8. GET /api/v1/proofloop/integrity-incidents
  router.get('/integrity-incidents', requirePermission('proofloop:read'), readLimiter, (req, res) => {
    const limit = parsePositiveLimit(req.query.limit, 100, 500);
    const incidents = ProofLoopService.listIntegrityIncidents(store, limit);
    res.json({
      incidents,
      total: incidents.length,
    });
  });

  return router;
}
