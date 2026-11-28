import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  getConfig,
  validateConfigSecurity,
  type TrustProxyPolicy,
} from './config.ts';
import { createAgentsRouter } from './routes/agents.ts';
import { createAuditRouter } from './routes/audit.ts';
import { createBehavioralIntelligenceRouter } from './routes/behavioralIntelligence.ts';
import { createDataShadowRouter } from './routes/datashadow.ts';
import { createDemoRouter } from './routes/demo.ts';
import { createGatewayRouter } from './routes/gateway.ts';
import { createHealthRouter } from './routes/health.ts';
import { createIntelligenceRouter } from './routes/intelligence.ts';
import { createOracleRouter } from './routes/oracle.ts';
import { createPhantomNetRouter } from './routes/phantomnet.ts';
import { createPoliciesRouter } from './routes/policies.ts';
import { createProofLoopRouter } from './routes/proofloop.ts';
import { createResourcesRouter } from './routes/resources.ts';
import { createResponseRouter } from './routes/response.ts';
import { createSecureIngestRouter } from './routes/secureIngest.ts';
import { createSimulationRouter } from './routes/simulation.ts';
import { createValidationRouter } from './routes/validation.ts';
import { createE2eRouter } from './routes/e2e.ts';
import { createReliabilityRouter } from './routes/reliability.ts';
import { createAiSecurityRouter } from './routes/aiSecurity.ts';
import { createAiSecurityAgentTrustRouter } from './routes/aiSecurityAgentTrust.ts';
import { createAiSecurityDataProtectionRouter } from './routes/aiSecurityDataProtection.ts';
import { createAiSecuritySupplyChainRedTeamRouter } from './routes/aiSecuritySupplyChainRedTeam.ts';
import { createAiSecurityToolsRouter } from './routes/aiSecurityTools.ts';
import { createAiRiskIntelligenceRouter } from './routes/aiRiskIntelligence.ts';
import { createAgentRuntimeRouter } from './routes/agentRuntime.ts';
import { PerformanceProfilerService } from './services/reliability/performanceProfilerService.ts';
import {
  attachCorrelationId,
  getRequestCorrelationId,
  securityLog,
} from './security/logger.ts';
import { createSafeCompressionMiddleware } from './security/safeCompression.ts';
import { DistributedRateLimiter } from './security/distributedRateLimit.ts';
import { redactSecrets } from './security/secretsSanitizer.ts';
import { seedDemoData } from './seed.ts';
import type { IngestPersistenceAdapter } from './services/secureIngestService.ts';
import { TrustFabricStore } from './store.ts';

export interface CreateServerOptions {
  store?: TrustFabricStore;
  seed?: boolean;
  ingestPersistence?: IngestPersistenceAdapter;
  trustProxy?: TrustProxyPolicy;
}

function sendPayloadTooLarge(req: Request, res: Response): void {
  const isIngestPath = (req.originalUrl || req.path).startsWith(
    '/api/v1/secure-ingest'
  );
  securityLog('warn', 'request_payload_too_large', {
    correlationId: getRequestCorrelationId(req),
    method: req.method,
    path: req.originalUrl || req.path,
  });
  if (isIngestPath) {
    res.status(413).json({
      decision: 'DENY',
      request_id: 'UNKNOWN',
      error_code: 'PAYLOAD_TOO_LARGE',
      message:
        'Export denied: request exceeds TRUSTFABRIC_MAX_REQUEST_BYTES limit.',
    });
    return;
  }
  res.status(413).json({
    detail: 'Request payload exceeds maximum allowed size.',
  });
}

function sendMalformedPayload(req: Request, res: Response, detail: string): void {
  const isIngestPath = (req.originalUrl || req.path).startsWith(
    '/api/v1/secure-ingest'
  );
  if (isIngestPath) {
    res.status(400).json({
      decision: 'DENY',
      request_id: 'UNKNOWN',
      error_code: 'MALFORMED_PAYLOAD',
      message: `Export denied: ${detail}`,
    });
    return;
  }
  res.status(400).json({ detail });
}

function buildContentSecurityPolicy(isProduction: boolean): string {
  const connectSources = [
    "'self'",
    'ws:',
    'wss:',
    'https://identitytoolkit.googleapis.com',
    'https://securetoken.googleapis.com',
    'https://firestore.googleapis.com',
    'https://*.googleapis.com',
    'https://*.firebaseio.com',
    'https://*.firebaseapp.com',
  ];

  const scriptSrc = isProduction
    ? "script-src 'self' https://apis.google.com https://www.gstatic.com"
    : "script-src 'self' 'unsafe-inline' https://apis.google.com https://www.gstatic.com";

  return [
    "default-src 'self'",
    scriptSrc,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob: https://*.googleusercontent.com https://www.gstatic.com",
    `connect-src ${connectSources.join(' ')}`,
    "worker-src 'self' blob:",
    "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com https://*.google.com",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'self' https://aistudio.google.com https://*.google.com https://*.run.app",
  ].join('; ');
}

export function createSecurityApiApp(options: CreateServerOptions = {}) {
  const cfg = getConfig();
  validateConfigSecurity(cfg);
  const store = options.store ?? new TrustFabricStore();
  if (options.seed ?? cfg.seedDemoData) {
    seedDemoData(store);
  }

  const app = express();
  const localRateLimitNamespace = crypto.randomBytes(6).toString('hex');
  app.disable('x-powered-by');
  app.set('trust proxy', options.trustProxy ?? cfg.trustProxy);

  // Request correlation ID propagation
  app.use(attachCorrelationId);

  // Stage 5E live runtime request latency & status telemetry
  app.use('/api', (req, res, next) => {
    const startMs = performance.now();
    res.on('finish', () => {
      const durationMs = performance.now() - startMs;
      const routePath = (req.baseUrl || '') + (req.path || '');
      PerformanceProfilerService.recordRuntimeRequestMetric({
        method: req.method,
        routePath: routePath || req.originalUrl.split('?')[0],
        statusCode: res.statusCode,
        durationMs,
      });
    });
    next();
  });

  // Baseline security headers compatible with React, Tailwind, Three.js WebGL, Firebase Auth, and AI Studio iframe
  app.use((req, res, next) => {
    const runtimeCfg = getConfig();
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    );
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader(
      'Content-Security-Policy',
      buildContentSecurityPolicy(runtimeCfg.isProduction)
    );
    if (runtimeCfg.isProduction && (req.secure || req.protocol === 'https')) {
      res.setHeader(
        'Strict-Transport-Security',
        'max-age=31536000; includeSubDomains'
      );
    }
    next();
  });

  // Explicit CORS allowlist (never emit wildcard "*" for authenticated APIs)
  app.use((req, res, next) => {
    const runtimeCfg = getConfig();
    const origin = req.header('origin');
    res.vary('Origin');

    const allowedOrigins = runtimeCfg.corsOrigins.filter((o) => o !== '*');
    const isAllowed = Boolean(origin && allowedOrigins.includes(origin));

    if (origin && isAllowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader(
        'Access-Control-Allow-Methods',
        'GET, POST, PATCH, DELETE, OPTIONS'
      );
      const allowedHeaders = [
        'Authorization',
        'Content-Type',
        ...(!runtimeCfg.isProduction ? ['X-Admin-Key'] : []),
        'X-Agent-Credential',
        'X-Firebase-Id-Token',
        'X-Request-Id',
        'X-Require-Durable-Persistence',
      ];
      res.setHeader('Access-Control-Allow-Headers', allowedHeaders.join(', '));
      res.setHeader(
        'Access-Control-Expose-Headers',
        'X-Request-Id, X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After'
      );
    }

    if (req.method === 'OPTIONS') {
      if (origin && !isAllowed && req.path.startsWith('/api')) {
        securityLog('warn', 'cors_preflight_rejected', {
          correlationId: getRequestCorrelationId(req),
          origin,
          path: req.path,
        });
        res.status(403).json({ detail: 'Origin not allowed by CORS policy.' });
        return;
      }
      res.status(204).end();
      return;
    }
    next();
  });

  // BREACH-hardened asynchronous response compression (strictly bypasses auth/cookie/eval/no-store routes)
  app.use(createSafeCompressionMiddleware());

  // Per-request timeout guardrail on API routes
  app.use('/api', (req, res, next) => {
    const timeoutMs = getConfig().requestTimeoutMs;
    res.setTimeout(timeoutMs, () => {
      if (!res.headersSent) {
        securityLog('warn', 'api_request_timeout', {
          correlationId: getRequestCorrelationId(req),
          method: req.method,
          path: req.originalUrl || req.path,
          timeoutMs,
        });
        res.status(408).json({ detail: 'Request timed out.' });
      }
    });
    next();
  });

  // Request size guardrail matching TRUSTFABRIC_MAX_REQUEST_BYTES dynamically (Content-Length check)
  app.use((req, res, next) => {
    const currentMax = getConfig().maxRequestBytes;
    const rawLen = req.header('content-length');
    if (rawLen !== undefined) {
      const parsedLen = Number(rawLen);
      if (!Number.isFinite(parsedLen) || parsedLen < 0) {
        sendMalformedPayload(req, res, 'invalid Content-Length header.');
        return;
      }
      if (parsedLen > currentMax) {
        sendPayloadTooLarge(req, res);
        return;
      }
    }
    next();
  });

  // Dynamic JSON & URL-encoded parsers strictly honoring TRUSTFABRIC_MAX_REQUEST_BYTES (including chunked streams without Content-Length)
  app.use((req, res, next) => {
    const currentMax = getConfig().maxRequestBytes;
    express.json({
      limit: currentMax,
      verify: (_req, verifyRes, buf) => {
        (verifyRes as Response).locals.rawRequestBytes = buf.length;
      },
    })(req, res, next);
  });

  app.use((req, res, next) => {
    const currentMax = getConfig().maxRequestBytes;
    express.urlencoded({
      extended: false,
      limit: currentMax,
    })(req, res, next);
  });

  // Guard non-JSON / non-urlencoded streaming API payloads (e.g. chunked text/plain or missing Content-Type)
  app.use('/api', (req, res, next) => {
    const hasBodyFlag = Boolean((req as Request & { _body?: boolean })._body);
    if (
      hasBodyFlag ||
      req.method === 'GET' ||
      req.method === 'HEAD' ||
      req.method === 'OPTIONS' ||
      req.readableEnded
    ) {
      next();
      return;
    }

    const currentMax = getConfig().maxRequestBytes;
    const contentType = req.header('content-type');
    if (contentType) {
      express.raw({ limit: currentMax, type: '*/*' })(req, res, next);
      return;
    }

    // Untyped streaming/chunked body guard
    if (req.header('transfer-encoding') || req.header('content-length')) {
      let received = 0;
      let aborted = false;
      req.on('data', (chunk: Buffer) => {
        if (aborted) return;
        received += chunk.length;
        if (received > currentMax) {
          aborted = true;
          req.pause();
          if (!res.headersSent) {
            sendPayloadTooLarge(req, res);
          }
        }
      });
      req.on('end', () => {
        if (!aborted) {
          res.locals.rawRequestBytes = received;
          next();
        }
      });
      req.on('error', (err) => {
        if (!aborted) next(err);
      });
      return;
    }

    next();
  });

  // Handle malformed JSON and oversized body parser errors
  app.use(
    (err: unknown, req: Request, res: Response, next: NextFunction): void => {
      if (res.headersSent) {
        next(err);
        return;
      }
      if (err && typeof err === 'object') {
        const status = (err as { status?: number; type?: string }).status;
        const type = (err as { type?: string }).type;
        if (type === 'entity.too.large' || status === 413) {
          sendPayloadTooLarge(req, res);
          return;
        }
        if (status === 400) {
          sendMalformedPayload(req, res, 'invalid JSON request payload.');
          return;
        }
      }
      next(err);
    }
  );

  const api = express.Router();
  const noStoreSensitiveHeaders = (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  };
  api.use(['/auth', '/users', '/security', '/credentials'], noStoreSensitiveHeaders);
  api.use('/', createHealthRouter(store));
  api.use('/gateway', createGatewayRouter(store));
  api.use('/agents', createAgentsRouter(store));
  api.use('/resources', createResourcesRouter(store));
  api.use('/policies', createPoliciesRouter(store));
  api.use('/datashadow', createDataShadowRouter(store));
  api.use('/audit', createAuditRouter(store));
  api.use('/phantomnet', createPhantomNetRouter(store));
  api.use('/proofloop', createProofLoopRouter(store));
  api.use('/oracle', createOracleRouter(store));
  api.use('/intelligence', createIntelligenceRouter(store));
  api.use('/simulation', createSimulationRouter(store));
  api.use('/behavioral', createBehavioralIntelligenceRouter(store));
  api.use('/response', createResponseRouter(store));
  api.use('/demo', createDemoRouter(store));
  api.use('/validation', createValidationRouter(store));
  api.use('/e2e', createE2eRouter(store));
  api.use('/reliability', createReliabilityRouter(store));
  api.use('/ai-security/agent-trust', createAiSecurityAgentTrustRouter(store));
  api.use(
    '/ai-security/tools',
    DistributedRateLimiter.middleware('tool_execution', undefined, localRateLimitNamespace),
    createAiSecurityToolsRouter(store)
  );
  api.use('/ai-security', createAiSecuritySupplyChainRedTeamRouter(store));
  api.use('/ai-security', createAiSecurityDataProtectionRouter(store));
  api.use('/ai-security', createAiSecurityRouter(store));
  api.use(
    '/ai-risk',
    DistributedRateLimiter.middleware('ai_inference', undefined, localRateLimitNamespace),
    createAiRiskIntelligenceRouter(store)
  );
  api.use(
    '/agent-runtime',
    DistributedRateLimiter.middleware('ai_requests', undefined, localRateLimitNamespace),
    createAgentRuntimeRouter(store)
  );
  api.use(
    '/secure-ingest',
    createSecureIngestRouter(store, options.ingestPersistence)
  );

  app.use('/api/v1', api);

  // Never let SPA fallback catch unknown API endpoints
  app.use('/api', (_req, res) => {
    res.status(404).json({ detail: 'API endpoint not found.' });
  });

  app.use(
    (err: unknown, req: Request, res: Response, next: NextFunction): void => {
      const sanitizedErr = err instanceof Error ? redactSecrets(err.message) : 'unknown_error';
      securityLog('error', 'unhandled_security_gateway_error', {
        correlationId: getRequestCorrelationId(req),
        method: req.method,
        path: req.originalUrl || req.path,
        error: sanitizedErr,
      });
      if (res.headersSent) {
        next(err);
        return;
      }
      if (req.originalUrl.startsWith('/api/v1/secure-ingest')) {
        res.status(500).json({
          decision: 'DENY',
          request_id: 'UNKNOWN',
          error_code: 'POLICY_DENIED',
          message: 'Export denied: receiver failed closed due to an internal error.',
        });
        return;
      }
      res.status(500).json({ detail: 'Internal security gateway error.' });
    }
  );

  return { app, store };
}
