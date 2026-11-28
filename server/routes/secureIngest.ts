import { Router } from 'express';
import { getConfig } from '../config.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  SecureIngestService,
  type IngestPersistenceAdapter,
} from '../services/secureIngestService.ts';
import type { TrustFabricStore } from '../store.ts';
import { SAFE_ID_PATTERN, SecureIngestRequestSchema } from '../validation.ts';

function extractAgentCredential(
  xAgentCred: string | undefined,
  authorization: string | undefined
): string | null {
  if (xAgentCred && xAgentCred.trim()) {
    return xAgentCred.trim();
  }
  if (authorization && authorization.toLowerCase().startsWith('bearer ')) {
    const token = authorization.slice(7).trim();
    if (token) return token;
  }
  return null;
}

function extractSafeRequestId(body: unknown): string {
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    const raw = (body as Record<string, unknown>).request_id;
    if (
      typeof raw === 'string' &&
      raw.length >= 3 &&
      raw.length <= 80 &&
      SAFE_ID_PATTERN.test(raw)
    ) {
      return raw;
    }
  }
  return 'UNKNOWN';
}

export function createSecureIngestRouter(
  store: TrustFabricStore,
  persistenceAdapter?: IngestPersistenceAdapter
): Router {
  const router = Router();
  const secureIngestLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'secure-ingest',
    envMaxVar: 'TRUSTFABRIC_SECURE_INGEST_RATE_LIMIT',
  });

  router.post(
    '/',
    secureIngestLimiter,
    asyncHandler(async (req, res) => {
    const cfg = getConfig();
    const fallbackReqId = extractSafeRequestId(req.body);
    const rawRequestBytes =
      typeof res.locals.rawRequestBytes === 'number'
        ? res.locals.rawRequestBytes
        : Buffer.byteLength(JSON.stringify(req.body ?? {}), 'utf8');

    // Enforce dynamic TRUSTFABRIC_MAX_REQUEST_BYTES check before further processing
    if (rawRequestBytes > cfg.maxRequestBytes) {
      res.status(413).json({
        decision: 'DENY',
        request_id: fallbackReqId,
        error_code: 'PAYLOAD_TOO_LARGE',
        message:
          'Export denied: request exceeds TRUSTFABRIC_MAX_REQUEST_BYTES limit.',
      });
      return;
    }

    const parsed = SecureIngestRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const fieldPath = firstIssue?.path?.length
        ? firstIssue.path.join('.')
        : 'body';
      res.status(422).json({
        decision: 'DENY',
        request_id: fallbackReqId,
        error_code: 'MALFORMED_PAYLOAD',
        message: `Export denied: invalid request field '${fieldPath}' (${firstIssue?.message || 'malformed payload'}).`,
      });
      return;
    }

    const presentedCredential = extractAgentCredential(
      req.header('x-agent-credential') || req.header('X-Agent-Credential'),
      req.header('authorization') || req.header('Authorization')
    );

    const firebaseOperatorToken =
      req.header('x-firebase-id-token') ||
      req.header('X-Firebase-Id-Token') ||
      null;

    const result = await SecureIngestService.processIngest(store, parsed.data, {
      presentedCredential,
      rawRequestBytes,
      firebaseOperatorToken,
      persistenceAdapter,
    });

    res.status(result.httpStatus).json(result.body);
  })
  );

  return router;
}
