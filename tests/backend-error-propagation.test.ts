import express, { type NextFunction, type Request, type Response } from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { asyncHandler } from '../server/security/asyncHandler.ts';
import {
  authenticateOperator,
  requirePermission,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import { DistributedRateLimiter } from '../server/security/distributedRateLimit.ts';
import {
  recordFailedAuthenticationAttempt,
  requirePrivilegedMfa,
} from '../server/security/mfaEnforcement.ts';
import { SecurityTelemetryService } from '../server/security/securityTelemetryService.ts';
import {
  createRateLimiter,
  resetRateLimitersForTests,
} from '../server/security/rateLimit.ts';

describe('Backend Middleware & Async Route Error Propagation', () => {
  beforeEach(() => {
    resetRateLimitersForTests();
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'valid-super-admin-token') {
        return {
          uid: 'uid-err-test-admin',
          email: 'err-admin@trustfabric.test',
          email_verified: true,
        };
      }
      throw new Error('Invalid Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) =>
      uid === 'uid-err-test-admin' ? 'SUPER_ADMIN' : 'VIEWER'
    );
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
  });

  function buildHarnessApp() {
    const app = express();
    app.use(express.json());

    app.get(
      '/probe/auth-downstream-sync-throw',
      authenticateOperator,
      (_req: Request, _res: Response) => {
        throw new Error('downstream_sync_boom');
      }
    );

    app.get(
      '/probe/rbac-downstream-sync-throw',
      requirePermission('agents:read'),
      (_req: Request, _res: Response) => {
        throw new Error('rbac_downstream_sync_boom');
      }
    );

    const limiter = createRateLimiter({
      windowMs: 60_000,
      max: 20,
      keyPrefix: 'err-prop-local',
    });

    app.get(
      '/probe/ratelimit-downstream-throw',
      limiter,
      DistributedRateLimiter.middleware('ai_requests', { maxRequests: 20 }, 'err-prop-dist'),
      (_req: Request, _res: Response) => {
        throw new Error('ratelimit_downstream_boom');
      }
    );

    app.post(
      '/probe/mfa-downstream-throw',
      requirePermission('system:rehydrate'),
      requirePrivilegedMfa('SYSTEM_CONFIG_CHANGE', { requireStepUpFreshness: false }),
      (_req: Request, _res: Response) => {
        throw new Error('mfa_downstream_boom');
      }
    );

    app.get(
      '/probe/async-rejection',
      asyncHandler(async (_req: Request, _res: Response) => {
        await Promise.resolve();
        throw new Error('async_handler_rejected_boom');
      })
    );

    app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
      if (res.headersSent) {
        next(err);
        return;
      }
      res.status(500).json({
        detail: err instanceof Error ? err.message : 'unknown_error',
      });
    });

    return app;
  }

  it('forwards downstream sync throws past authenticateOperator and requirePermission as 500 instead of 401', async () => {
    const app = buildHarnessApp();

    const authRes = await request(app)
      .get('/probe/auth-downstream-sync-throw')
      .set('Authorization', 'Bearer valid-super-admin-token');
    expect(authRes.status).toBe(500);
    expect(authRes.body.detail).toBe('downstream_sync_boom');

    const rbacRes = await request(app)
      .get('/probe/rbac-downstream-sync-throw')
      .set('Authorization', 'Bearer valid-super-admin-token');
    expect(rbacRes.status).toBe(500);
    expect(rbacRes.body.detail).toBe('rbac_downstream_sync_boom');
  });

  it('forwards downstream sync throws past rate limiters and MFA middleware without swallowing errors', async () => {
    const app = buildHarnessApp();

    const rlRes = await request(app).get('/probe/ratelimit-downstream-throw');
    expect(rlRes.status).toBe(500);
    expect(rlRes.body.detail).toBe('ratelimit_downstream_boom');

    const mfaRes = await request(app)
      .post('/probe/mfa-downstream-throw')
      .set('Authorization', 'Bearer valid-super-admin-token');
    expect(mfaRes.status).toBe(500);
    expect(mfaRes.body.detail).toBe('mfa_downstream_boom');
  });

  it('forwards asyncHandler promise rejections cleanly without triggering unhandledRejection', async () => {
    const app = buildHarnessApp();
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);

    try {
      const res = await request(app).get('/probe/async-rejection');
      await new Promise((resolve) => setTimeout(resolve, 25));
      expect(res.status).toBe(500);
      expect(res.body.detail).toBe('async_handler_rejected_boom');
      expect(unhandled).toHaveLength(0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('coalesces parallel AUTH_MONITOR failed auth bursts across distinct endpoints while preserving CRITICAL detection', () => {
    const principalKey = 'burst-test-client-alpha@trustfabric.test';
    const paths = [
      '/api/v1/data-events',
      '/api/v1/policies',
      '/api/v1/audit-records',
      '/api/v1/phantomnet/decoys',
      '/api/v1/phantomnet/threats',
      '/api/v1/phantomnet/incidents',
      '/api/v1/phantomnet/alerts',
      '/api/v1/phantomnet/analytics',
      '/api/v1/response/health',
      '/api/v1/validation/summary',
    ];

    for (let i = 0; i < paths.length; i++) {
      const res = recordFailedAuthenticationAttempt({
        principalKey,
        clientIp: '198.51.100.42',
        reason: 'Invalid or expired bearer token',
        path: paths[i],
      });
      if (i >= 4) {
        expect(res.suspicious).toBe(true);
      }
    }

    const actorEvents = SecurityTelemetryService.listEvents({ limit: 50 }).filter(
      (e) => e.source_module === 'AUTH_MONITOR' && e.actor === principalKey
    );
    expect(actorEvents.filter((e) => e.severity === 'MEDIUM')).toHaveLength(1);
    expect(actorEvents.filter((e) => e.severity === 'CRITICAL')).toHaveLength(1);
    const totalOccurrences = actorEvents.reduce(
      (sum, e) => sum + e.occurrence_count,
      0
    );
    expect(totalOccurrences).toBe(paths.length);
  });
});
