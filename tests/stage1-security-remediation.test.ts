import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  assertProductionBuildArtifacts,
  DEV_FALLBACK_ADMIN_KEY,
  DEV_FALLBACK_SESSION_SECRET,
  getConfig,
  parseTrustProxySetting,
  resolveRuntimeEnvironment,
  validateConfigSecurity,
} from '../server/config.ts';
import {
  clearRevokedSessionsForTests,
  issueAdminSessionToken,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
  verifyAdminSessionToken,
} from '../server/security/auth.ts';
import {
  redactSensitiveData,
  securityLog,
  setSecurityLogSinkForTests,
} from '../server/security/logger.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import { TrustFabricStore } from '../server/store.ts';

const BOOTSTRAP_ADMIN_EMAIL = 'superadmin@trustfabric.test';
const STRONG_PROD_ADMIN_KEY = 'prod_stage1_admin_key_9f8e7d6c5b4a3210_verified';
const STRONG_PROD_SESSION_SECRET =
  'prod_stage1_session_secret_0123456789abcdef_verified_entropy';

const ENV_KEYS = [
  'NODE_ENV',
  'TRUSTFABRIC_ENV',
  'TRUSTFABRIC_ADMIN_KEY',
  'TRUSTFABRIC_SESSION_SECRET',
  'TRUSTFABRIC_TRUST_PROXY',
  'TRUSTFABRIC_CORS_ORIGINS',
  'TRUSTFABRIC_MAX_REQUEST_BYTES',
  'TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT',
  'TRUSTFABRIC_REQUEST_TIMEOUT_MS',
  'TRUSTFABRIC_DIST_DIR',
] as const;

const ORIGINAL_ENV: Record<string, string | undefined> = {};
for (const key of ENV_KEYS) {
  ORIGINAL_ENV[key] = process.env[key];
}

function restoreEnv(): void {
  for (const key of ENV_KEYS) {
    const val = ORIGINAL_ENV[key];
    if (val === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = val;
    }
  }
}

function sendRawChunkedRequest(
  server: http.Server,
  opts: {
    method: string;
    path: string;
    headers: Record<string, string>;
    chunks: string[];
  }
): Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const addr = server.address() as AddressInfo;
    const req = http.request(
      {
        host: '127.0.0.1',
        port: addr.port,
        method: opts.method,
        path: opts.path,
        headers: {
          'Transfer-Encoding': 'chunked',
          ...opts.headers,
        },
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (d) => {
          body += d;
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body,
            headers: res.headers,
          });
        });
      }
    );
    req.on('error', (err) => {
      // If server destroys/closes socket after writing 413 response, ignore EPIPE/ECONNRESET on client write
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EPIPE' || code === 'ECONNRESET') {
        return;
      }
      reject(err);
    });
    for (const chunk of opts.chunks) {
      req.write(chunk);
    }
    req.end();
  });
}

describe('TRUSTFABRIC Stage 1 — Backend Security Remediation Verification', () => {
  beforeEach(() => {
    restoreEnv();
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED = 'true';
    process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL = BOOTSTRAP_ADMIN_EMAIL;
    resetRateLimitersForTests();
    clearRevokedSessionsForTests();
    setSecurityLogSinkForTests(null);
    setFirebaseTokenVerifierForTests(async (token: string) => {
      if (token === 'fb-bootstrap-admin') {
        return {
          uid: 'uid-bootstrap',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: true,
        };
      }
      if (token === 'fb-custom-claim-admin') {
        return {
          uid: 'uid-claim-admin',
          email: 'security-officer@trustfabric.internal',
          email_verified: true,
          admin: true,
        };
      }
      if (token === 'fb-firestore-admin') {
        return {
          uid: 'uid-fs-admin',
          email: 'promoted-admin@trustfabric.internal',
          email_verified: true,
        };
      }
      if (token === 'fb-ordinary-user') {
        return {
          uid: 'uid-ordinary',
          email: 'analyst@trustfabric.internal',
          email_verified: true,
        };
      }
      if (token === 'fb-unverified-admin') {
        return {
          uid: 'uid-unverified',
          email: BOOTSTRAP_ADMIN_EMAIL,
          email_verified: false,
          admin: true,
        };
      }
      throw new Error('Invalid or expired Firebase token');
    });
    setUserRoleLookupForTests(async (uid: string) => {
      if (uid === 'uid-fs-admin') return 'admin';
      if (uid === 'uid-ordinary') return 'user';
      return null;
    });
  });

  afterEach(() => {
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED;
    delete process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL;
    restoreEnv();
    resetRateLimitersForTests();
    clearRevokedSessionsForTests();
    setSecurityLogSinkForTests(null);
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
  });

  // =========================================================================
  // PRIORITY 1 — Python Backend Isolation Verification
  // =========================================================================
  describe('Priority 1 — Legacy Python FastAPI Backend Isolation', () => {
    it('preserves backend/ source code while enforcing production/non-loopback isolation guards and documentation', () => {
      const root = process.cwd();
      const mainPy = fs.readFileSync(
        path.join(root, 'backend/app/main.py'),
        'utf8'
      );
      const configPy = fs.readFileSync(
        path.join(root, 'backend/app/config.py'),
        'utf8'
      );
      const readme = fs.readFileSync(
        path.join(root, 'backend/README.md'),
        'utf8'
      );

      expect(mainPy).toContain('def assert_legacy_python_isolation');
      expect(mainPy).toContain('legacy-isolated-non-authoritative');
      expect(mainPy).toContain('LOOPBACK_HOSTS');
      expect(mainPy).toContain('host="127.0.0.1"');
      expect(configPy).toContain('trustfabric_legacy_python_opt_in: bool = False');
      expect(configPy).toContain('trustfabric_legacy_bind_host: str = "127.0.0.1"');
      expect(readme).toContain('ISOLATED / NON-AUTHORITATIVE');
      expect(readme).toContain('server.ts');
    });
  });

  // =========================================================================
  // PRIORITY 2 — Express Rate-Limit IP Spoofing Remediation
  // =========================================================================
  describe('Priority 2 — Express Rate-Limit IP Spoofing Remediation', () => {
    it('enforces rate limits on normal direct requests (trust proxy = false)', async () => {
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '3';
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
        trustProxy: false,
      });

      for (let i = 0; i < 3; i += 1) {
        const res = await request(app)
          .post('/api/v1/auth/admin/session')
          .send({ admin_key: 'bad-key' });
        expect(res.status).toBe(401);
      }

      const blocked = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: 'bad-key' });
      expect(blocked.status).toBe(429);
      expect(blocked.headers['retry-after']).toBeDefined();
    });

    it('blocks rate-limit bypass via rotating spoofed X-Forwarded-For headers when trust proxy is disabled', async () => {
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '3';
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
        trustProxy: false,
      });

      const spoofedIps = ['203.0.113.10', '203.0.113.11', '203.0.113.12'];
      for (const fakeIp of spoofedIps) {
        const res = await request(app)
          .post('/api/v1/auth/admin/session')
          .set('X-Forwarded-For', fakeIp)
          .send({ admin_key: 'bad-key' });
        expect(res.status).toBe(401);
      }

      // 4th attempt with yet another spoofed X-Forwarded-For MUST still be rate-limited!
      const bypassAttempt = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '203.0.113.99')
        .send({ admin_key: 'bad-key' });
      expect(bypassAttempt.status).toBe(429);
    });

    it('ignores multi-IP spoofed X-Forwarded-For chains under single-hop trusted proxy (trustProxy = 1)', async () => {
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '2';
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
        trustProxy: 1,
      });

      // Attacker prepends different forged IPs on the left, while Cloud Run / single proxy appends real client IP on the right
      const r1 = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.1, 203.0.113.55')
        .send({ admin_key: 'bad-key' });
      expect(r1.status).toBe(401);

      const r2 = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.2, 198.51.100.3, 203.0.113.55')
        .send({ admin_key: 'bad-key' });
      expect(r2.status).toBe(401);

      // Same rightmost proxy-appended IP 203.0.113.55 MUST be blocked even with forged leftmost IP!
      const blocked = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.99, 203.0.113.55')
        .send({ admin_key: 'bad-key' });
      expect(blocked.status).toBe(429);

      // Distinct legitimate client IP appended by trusted proxy gets its own bucket
      const otherClient = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '203.0.113.77')
        .send({ admin_key: 'bad-key' });
      expect(otherClient.status).toBe(401);
    });

    it('ignores X-Forwarded-For when arriving from an untrusted proxy subnet', async () => {
      process.env.TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT = '2';
      // Only trust proxies in 10.200.0.0/16 — local test peer 127.0.0.1 is NOT in that range
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
        trustProxy: '10.200.0.0/16',
      });

      await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.10')
        .send({ admin_key: 'bad-key' });
      await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.20')
        .send({ admin_key: 'bad-key' });

      const blocked = await request(app)
        .post('/api/v1/auth/admin/session')
        .set('X-Forwarded-For', '198.51.100.30')
        .send({ admin_key: 'bad-key' });
      expect(blocked.status).toBe(429);
    });

    it('rejects unbounded TRUSTFABRIC_TRUST_PROXY=true in production and rejects invalid proxy syntax', () => {
      expect(() => parseTrustProxySetting('invalid_proxy_value!')).toThrow(
        /Invalid TRUSTFABRIC_TRUST_PROXY/
      );
      expect(() => parseTrustProxySetting('99')).toThrow(
        /Invalid TRUSTFABRIC_TRUST_PROXY/
      );

      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = STRONG_PROD_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_PROD_SESSION_SECRET;
      process.env.TRUSTFABRIC_TRUST_PROXY = 'true';

      expect(() => validateConfigSecurity(getConfig())).toThrow(
        /unbounded proxy trust/i
      );

      // Explicit single-hop proxy is permitted in production
      process.env.TRUSTFABRIC_TRUST_PROXY = '1';
      expect(() => validateConfigSecurity(getConfig())).not.toThrow();
    });
  });

  // =========================================================================
  // PRIORITY 3 — Unified Production Environment Detection (8 Scenarios)
  // =========================================================================
  describe('Priority 3 — Unified Production Environment Detection', () => {
    it('1. resolves production when NODE_ENV=production and TRUSTFABRIC_ENV is unset', () => {
      process.env.NODE_ENV = 'production';
      delete process.env.TRUSTFABRIC_ENV;
      const info = resolveRuntimeEnvironment();
      expect(info.env).toBe('production');
      expect(info.isProduction).toBe(true);
      expect(info.source).toBe('NODE_ENV');
    });

    it('2. resolves production when TRUSTFABRIC_ENV=production and NODE_ENV is unset', () => {
      delete process.env.NODE_ENV;
      process.env.TRUSTFABRIC_ENV = 'production';
      const info = resolveRuntimeEnvironment();
      expect(info.env).toBe('production');
      expect(info.isProduction).toBe(true);
      expect(info.source).toBe('TRUSTFABRIC_ENV');
    });

    it('3. resolves production when both NODE_ENV=production and TRUSTFABRIC_ENV=production', () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      const info = resolveRuntimeEnvironment();
      expect(info.env).toBe('production');
      expect(info.isProduction).toBe(true);
      expect(info.source).toBe('TRUSTFABRIC_ENV+NODE_ENV');
    });

    it('4. fails closed when NODE_ENV and TRUSTFABRIC_ENV contradict each other', () => {
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'development';
      expect(() => resolveRuntimeEnvironment()).toThrow(
        /Conflicting runtime environment configuration/
      );

      process.env.NODE_ENV = 'development';
      process.env.TRUSTFABRIC_ENV = 'production';
      expect(() => resolveRuntimeEnvironment()).toThrow(
        /Conflicting runtime environment configuration/
      );
    });

    it('5. defaults safely to development when both NODE_ENV and TRUSTFABRIC_ENV are missing', () => {
      delete process.env.NODE_ENV;
      delete process.env.TRUSTFABRIC_ENV;
      const info = resolveRuntimeEnvironment();
      expect(info.env).toBe('development');
      expect(info.isProduction).toBe(false);
      expect(info.source).toBe('default');
    });

    it('6. aborts production startup when dist/index.html is missing and NEVER falls back to Vite dev middleware', () => {
      const nonexistentDir = path.join(
        process.cwd(),
        '.nonexistent-dist-stage1-test'
      );
      expect(() => assertProductionBuildArtifacts(nonexistentDir)).toThrow(
        /Production startup aborted.*Vite dev middleware is strictly forbidden/i
      );

      // Process-level server.ts verification with TRUSTFABRIC_ENV=production and missing dist dir
      const envBase = { ...process.env };
      delete envBase.VITEST;
      delete envBase.NODE_ENV;

      const bootRes = spawnSync('npx', ['tsx', 'server.ts'], {
        cwd: process.cwd(),
        env: {
          ...envBase,
          TRUSTFABRIC_ENV: 'production',
          TRUSTFABRIC_ADMIN_KEY: STRONG_PROD_ADMIN_KEY,
          TRUSTFABRIC_SESSION_SECRET: STRONG_PROD_SESSION_SECRET,
          TRUSTFABRIC_DIST_DIR: '.nonexistent-dist-stage1-test',
          PORT: '0',
        },
        encoding: 'utf8',
        timeout: 15_000,
      });

      expect(bootRes.status).not.toBe(0);
      expect(`${bootRes.stderr}\n${bootRes.stdout}`).toMatch(
        /Production startup aborted|Vite dev middleware is strictly forbidden/i
      );
    });

    it('7 & 8. rejects missing/weak/fallback production secrets and contradictory env in real server.ts startup', () => {
      const envBase = { ...process.env };
      delete envBase.VITEST;

      const conflictRes = spawnSync('npx', ['tsx', 'server.ts'], {
        cwd: process.cwd(),
        env: {
          ...envBase,
          NODE_ENV: 'development',
          TRUSTFABRIC_ENV: 'production',
          TRUSTFABRIC_ADMIN_KEY: STRONG_PROD_ADMIN_KEY,
          TRUSTFABRIC_SESSION_SECRET: STRONG_PROD_SESSION_SECRET,
          PORT: '0',
        },
        encoding: 'utf8',
        timeout: 15_000,
      });
      expect(conflictRes.status).not.toBe(0);
      expect(`${conflictRes.stderr}\n${conflictRes.stdout}`).toMatch(
        /Conflicting runtime environment configuration/
      );

      delete process.env.NODE_ENV;
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = DEV_FALLBACK_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = DEV_FALLBACK_SESSION_SECRET;
      expect(() => validateConfigSecurity(getConfig())).toThrow(
        /Production security configuration invalid/
      );
    });
  });

  // =========================================================================
  // PRIORITY 4 — Admin Authentication Hardening & Session Revocation
  // =========================================================================
  describe('Priority 4 — Admin Authentication Hardening & Session Revocation', () => {
    it('enforces Firebase-only administrator authentication in production (refuses X-Admin-Key and local HMAC sessions)', async () => {
      // Issue a local HMAC token while still in test mode, then switch to production
      const devHmacToken = issueAdminSessionToken('legacy-op', 3600);
      expect(verifyAdminSessionToken(devHmacToken)).toBe('legacy-op');

      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = STRONG_PROD_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_PROD_SESSION_SECRET;

      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
      });

      // Local HMAC session issuance blocked in production
      const issueRes = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: STRONG_PROD_ADMIN_KEY });
      expect(issueRes.status).toBe(403);

      // Previously issued HMAC token rejected in production
      expect(verifyAdminSessionToken(devHmacToken)).toBeNull();
      const hmacAuditRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${devHmacToken}`);
      expect(hmacAuditRes.status).toBe(401);

      // X-Admin-Key rejected in production even with strong key
      const keyAuditRes = await request(app)
        .get('/api/v1/audit/records')
        .set('X-Admin-Key', STRONG_PROD_ADMIN_KEY);
      expect(keyAuditRes.status).toBe(401);

      // Unverified email rejected (403) even with admin claim
      const unverifiedRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer fb-unverified-admin');
      expect(unverifiedRes.status).toBe(403);

      // Ordinary user rejected (403)
      const userRes = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', 'Bearer fb-ordinary-user');
      expect(userRes.status).toBe(403);

      // Verified Firebase admins succeed (bootstrap email, Firestore role, and Custom Claim)
      for (const adminToken of [
        'fb-bootstrap-admin',
        'fb-firestore-admin',
        'fb-custom-claim-admin',
      ]) {
        const okRes = await request(app)
          .get('/api/v1/audit/records')
          .set('Authorization', `Bearer ${adminToken}`);
        expect(okRes.status, `Expected 200 for ${adminToken}`).toBe(200);
      }
    });

    it('supports immediate HMAC session revocation via POST /api/v1/auth/admin/logout in non-production', async () => {
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
      });

      const sessionRes = await request(app)
        .post('/api/v1/auth/admin/session')
        .send({ admin_key: DEV_FALLBACK_ADMIN_KEY });
      expect(sessionRes.status).toBe(200);
      const token = sessionRes.body.token as string;

      // Works before revocation
      const before = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${token}`);
      expect(before.status).toBe(200);

      // Revoke session
      const logoutRes = await request(app)
        .post('/api/v1/auth/admin/logout')
        .set('Authorization', `Bearer ${token}`);
      expect(logoutRes.status).toBe(200);
      expect(logoutRes.body.revoked).toBe(true);

      // Immediately rejected after revocation
      const after = await request(app)
        .get('/api/v1/audit/records')
        .set('Authorization', `Bearer ${token}`);
      expect(after.status).toBe(401);
    });
  });

  // =========================================================================
  // PRIORITY 5 — Dynamic Request Size Limits, Chunked Guard, Headers & CORS
  // =========================================================================
  describe('Priority 5 — Request Size, Chunked Streams, Security Headers & CORS', () => {
    it('strictly enforces TRUSTFABRIC_MAX_REQUEST_BYTES below 1 MiB for chunked JSON and untyped bodies without Content-Length', async () => {
      process.env.TRUSTFABRIC_MAX_REQUEST_BYTES = '512';
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
      });

      const server = http.createServer(app);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

      try {
        // Chunked JSON body (1200 bytes > 512 bytes, NO Content-Length header)
        // Previously bypassed because express.json used Math.max(cfg.maxRequestBytes, 1_048_576)!
        const largeJson = JSON.stringify({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'A'.repeat(1100),
        });
        const chunkedJsonRes = await sendRawChunkedRequest(server, {
          method: 'POST',
          path: '/api/v1/gateway/evaluate',
          headers: { 'Content-Type': 'application/json' },
          chunks: [largeJson.slice(0, 400), largeJson.slice(400)],
        });
        expect(chunkedJsonRes.status).toBe(413);

        // Chunked Secure Data Receiver payload (> 512 bytes, NO Content-Length) preserves DENY envelope
        const chunkedIngestRes = await sendRawChunkedRequest(server, {
          method: 'POST',
          path: '/api/v1/secure-ingest',
          headers: { 'Content-Type': 'application/json' },
          chunks: [
            JSON.stringify({ payload: 'B'.repeat(900) }),
          ],
        });
        expect(chunkedIngestRes.status).toBe(413);
        const parsedIngest = JSON.parse(chunkedIngestRes.body);
        expect(parsedIngest.decision).toBe('DENY');
        expect(parsedIngest.error_code).toBe('PAYLOAD_TOO_LARGE');

        // Chunked untyped stream without Content-Type (> 512 bytes)
        const chunkedRawRes = await sendRawChunkedRequest(server, {
          method: 'POST',
          path: '/api/v1/gateway/evaluate',
          headers: {},
          chunks: ['X'.repeat(300), 'Y'.repeat(400)],
        });
        expect(chunkedRawRes.status).toBe(413);

        // Small valid JSON chunked request within 512 bytes still succeeds
        const validSmall = JSON.stringify({ admin_key: DEV_FALLBACK_ADMIN_KEY });
        const smallChunkedRes = await sendRawChunkedRequest(server, {
          method: 'POST',
          path: '/api/v1/auth/admin/session',
          headers: { 'Content-Type': 'application/json' },
          chunks: [validSmall],
        });
        expect(smallChunkedRes.status).toBe(200);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });

    it('emits baseline security headers, correlation ID, and strict CORS allowlist (rejects wildcard in production)', async () => {
      const { app } = createSecurityApiApp({
        store: new TrustFabricStore(),
        seed: true,
      });

      const res = await request(app)
        .get('/api/v1/health')
        .set('Origin', 'http://localhost:3000')
        .set('X-Request-Id', 'corr-stage1-test-01');

      expect(res.status).toBe(200);
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
      expect(res.headers['permissions-policy']).toContain('camera=()');
      expect(res.headers['content-security-policy']).toContain("default-src 'self'");
      expect(res.headers['x-request-id']).toBe('corr-stage1-test-01');
      expect(res.headers['x-powered-by']).toBeUndefined();
      expect(res.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(res.headers['vary']).toContain('Origin');

      // Disallowed cross-origin receives no ACAO and 403 on API preflight
      const badOriginGet = await request(app)
        .get('/api/v1/health')
        .set('Origin', 'https://evil.attacker.example');
      expect(badOriginGet.headers['access-control-allow-origin']).toBeUndefined();

      const badPreflight = await request(app)
        .options('/api/v1/audit/records')
        .set('Origin', 'https://evil.attacker.example');
      expect(badPreflight.status).toBe(403);
      expect(badPreflight.headers['access-control-allow-origin']).toBeUndefined();

      // Wildcard CORS "*" rejected in production config validation
      process.env.NODE_ENV = 'production';
      process.env.TRUSTFABRIC_ENV = 'production';
      process.env.TRUSTFABRIC_ADMIN_KEY = STRONG_PROD_ADMIN_KEY;
      process.env.TRUSTFABRIC_SESSION_SECRET = STRONG_PROD_SESSION_SECRET;
      process.env.TRUSTFABRIC_CORS_ORIGINS = '*';
      expect(() => validateConfigSecurity(getConfig())).toThrow(/wildcard/i);
    });
  });

  // =========================================================================
  // PRIORITY 6 — Structured Security Logging Redaction
  // =========================================================================
  describe('Priority 6 — Structured Security Logging & Secret Redaction', () => {
    it('redacts sensitive headers, secrets, JWTs, credentials, and raw payloads while preserving correlation IDs', () => {
      const captured: string[] = [];
      setSecurityLogSinkForTests((_entry, rawJson) => {
        captured.push(rawJson);
      });

      const fakeJwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1aWQtMSJ9.signaturepart12345';
      const redacted = redactSensitiveData({
        correlationId: 'corr-log-01',
        headers: {
          authorization: `Bearer ${fakeJwt}`,
          'x-admin-key': DEV_FALLBACK_ADMIN_KEY,
          'x-agent-credential': 'tf_live_super_secret_agent_token_123',
          'x-firebase-id-token': fakeJwt,
          cookie: 'session=secret_cookie_val',
        },
        payload: { ssn: '123-45-6789', confidential: true },
        note: `Attempted Bearer ${fakeJwt} with ${DEV_FALLBACK_ADMIN_KEY}`,
      }) as Record<string, unknown>;

      const json = JSON.stringify(redacted);
      expect(json).toContain('corr-log-01');
      expect(json).not.toContain(fakeJwt);
      expect(json).not.toContain(DEV_FALLBACK_ADMIN_KEY);
      expect(json).not.toContain('tf_live_super_secret_agent_token_123');
      expect(json).not.toContain('123-45-6789');
      expect(json).not.toContain('secret_cookie_val');

      securityLog('warn', 'test_redaction_event', {
        correlationId: 'corr-log-02',
        admin_key: STRONG_PROD_ADMIN_KEY,
        error: new Error(`Failed with Bearer ${fakeJwt}`),
      });

      expect(captured.length).toBe(1);
      expect(captured[0]).toContain('corr-log-02');
      expect(captured[0]).not.toContain(STRONG_PROD_ADMIN_KEY);
      expect(captured[0]).not.toContain(fakeJwt);
    });
  });

  // =========================================================================
  // PRIORITY 7 — Expanded API Authorization Regression Coverage
  // =========================================================================
  describe('Priority 7 — Privileged API Authorization Regression Matrix', () => {
    it('enforces 401 unauth, 401 invalid token, 403 ordinary user, and 200 authorized admin across privileged routes across all modules', async () => {
      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      const privilegedGets = [
        '/api/v1/audit/records',
        '/api/v1/audit/verify',
        '/api/v1/policies',
        '/api/v1/agents/AGT-FIN-001/credentials',
        '/api/v1/agents/AGT-FIN-001/permissions',
        '/api/v1/agents/AGT-FIN-001/delegations',
        '/api/v1/agents/AGT-FIN-001/activity',
        '/api/v1/datashadow/events',
        '/api/v1/datashadow/destinations',
        '/api/v1/datashadow/ingest-events',
        '/api/v1/phantomnet/threats',
        '/api/v1/phantomnet/decoys',
        '/api/v1/phantomnet/incidents',
        '/api/v1/phantomnet/alerts',
        '/api/v1/phantomnet/agents/AGT-FIN-001/risk',
        '/api/v1/phantomnet/analytics',
        '/api/v1/phantomnet/scoring-config',
        '/api/v1/phantomnet/containment-policy',
        '/api/v1/proofloop/records',
        '/api/v1/proofloop/statistics',
        '/api/v1/proofloop/failed-checks',
        '/api/v1/proofloop/integrity-incidents',
        '/api/v1/oracle/evidence',
        '/api/v1/oracle/evidence/search',
        '/api/v1/oracle/ledger',
        '/api/v1/oracle/ledger/integrity',
        '/api/v1/oracle/graph',
        '/api/v1/oracle/statistics',
        '/api/v1/oracle/exports',
      ];

      for (const route of privilegedGets) {
        const unauth = await request(app).get(route);
        expect(unauth.status, `Unauth on ${route}`).toBe(401);

        const invalidToken = await request(app)
          .get(route)
          .set('Authorization', 'Bearer invalid-forged-jwt');
        expect(invalidToken.status, `Invalid token on ${route}`).toBe(401);

        const ordinaryUser = await request(app)
          .get(route)
          .set('Authorization', 'Bearer fb-ordinary-user');
        expect(ordinaryUser.status, `Ordinary user on ${route}`).toBe(403);

        const adminUser = await request(app)
          .get(route)
          .set('Authorization', 'Bearer fb-bootstrap-admin');
        expect(adminUser.status, `Admin user on ${route}`).toBe(200);
      }
    });

    it('denies expired agent credentials fail-closed and preserves sanitized public routes', async () => {
      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      // Expire AGT-FIN-001 credential and verify gateway fails closed (DENY)
      for (const cred of store.credentials) {
        if (cred.agent_id === 'AGT-FIN-001') {
          cred.expires_at = new Date(Date.now() - 60_000).toISOString();
        }
      }
      const expiredSecret = store.demoSandboxSecrets.get('AGT-FIN-001')!;
      const evalRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .set('X-Agent-Credential', expiredSecret)
        .send({
          agent_id: 'AGT-FIN-001',
          resource: 'FINANCIAL_DB',
          action: 'read',
          purpose: 'Attempt with expired credential',
          request_id: 'REQ-STAGE1-EXPIRED-01',
        });
      expect(evalRes.status).toBe(200);
      expect(evalRes.body.decision).toBe('DENY');

      // Sanitized public routes stay accessible without leaking secrets or decoys
      const health = await request(app).get('/api/v1/health');
      expect(health.status).toBe(200);
      expect(health.body.autonomous_durable_persistence).toBe(false);

      const agents = await request(app).get('/api/v1/agents');
      expect(agents.status).toBe(200);
      for (const a of agents.body) {
        expect(a.permissions).toEqual([]);
        expect(a.active_credentials_count).toBe(0);
      }

      const phantomHealth = await request(app).get('/api/v1/phantomnet/health');
      expect(phantomHealth.status).toBe(200);
      expect(phantomHealth.body.firestore_durable_autonomous_enabled).toBe(false);
    });
  });
});
