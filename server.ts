import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import express from 'express';
import { createSecurityApiApp } from './server/app.ts';
import {
  assertProductionBuildArtifacts,
  getConfig,
  parseBackupProviderSetting,
  parseKmsProviderSetting,
  parseMfaEnforcementMode,
  parseSandboxMode,
  resolveRuntimeEnvironment,
  validateConfigSecurity,
} from './server/config.ts';
import { securityLog } from './server/security/logger.ts';
import { closeSharedRedisAdapter } from './server/security/redisClient.ts';
import { attachAgentRealtimeWebSocketServer } from './server/services/agentRuntime/agentRealtimeWebSocketServer.ts';
import { resolveAgentRuntimeProvider } from './server/services/agentRuntime/agentExecutionEngine.ts';
import { AgentRuntimeService } from './server/services/agentRuntime/agentRuntimeService.ts';
import { AutonomousAgentScheduler } from './server/services/agentRuntime/autonomousAgentScheduler.ts';
import { getDurableQueueProvider } from './server/services/agentRuntime/durableQueueAdapter.ts';
import { backendComputationPool } from './server/services/workers/backendComputationPool.ts';

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    normalized === '127.0.0.1' ||
    normalized === 'localhost' ||
    normalized === '::1'
  );
}

function isLoopbackTcpPortReachable(
  host: string,
  port: number,
  timeoutMs = 250
): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (reachable: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(reachable);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

/**
 * Exclusively within Google AI Studio's interactive dev-preview container
 * (`K_SERVICE=ais-dev-*` with platform-injected `NODE_ENV=development`),
 * reconcile legacy or conflicting preview env vars to honest non-production
 * DEGRADED/UNCONFIGURED values so the preview server can boot while logging
 * explicit warnings. Production, shared/pre-prod (`ais-pre-*`), self-hosted,
 * and test runtimes NEVER execute this branch and remain strictly fail-closed.
 */
async function reconcileAiStudioDevPreviewEnv(): Promise<void> {
  const kService = (process.env.K_SERVICE || '').trim();
  const nodeEnv = (process.env.NODE_ENV || '').trim().toLowerCase();
  const lifecycleEvent = (process.env.npm_lifecycle_event || '').trim().toLowerCase();
  if (
    process.env.VITEST === 'true' ||
    !kService.startsWith('ais-dev-') ||
    nodeEnv !== 'development' ||
    lifecycleEvent !== 'dev' ||
    process.env.TRUSTFABRIC_DISABLE_PREVIEW_ENV_RECONCILE === 'true'
  ) {
    return;
  }

  const warnings: string[] = [];

  if ((process.env.TRUSTFABRIC_ENV || '').trim().toLowerCase() === 'production') {
    warnings.push(
      'TRUSTFABRIC_ENV="production" conflicted with AI Studio dev preview NODE_ENV="development"; reconciled to "development" for dev preview only.'
    );
    process.env.TRUSTFABRIC_ENV = 'development';
  }

  const rawRedisUrl = (process.env.TRUSTFABRIC_REDIS_URL || '').trim();
  if (rawRedisUrl) {
    try {
      const parsed = new URL(rawRedisUrl);
      const port = parsed.port ? Number(parsed.port) : 6379;
      if (
        (parsed.protocol === 'redis:' || parsed.protocol === 'rediss:') &&
        isLoopbackHost(parsed.hostname) &&
        Number.isInteger(port) &&
        port > 0 &&
        port <= 65535
      ) {
        const cleanHost = parsed.hostname.replace(/^\[|\]$/g, '');
        const reachable = await isLoopbackTcpPortReachable(cleanHost, port, 250);
        if (!reachable) {
          warnings.push(
            `Loopback TRUSTFABRIC_REDIS_URL="${rawRedisUrl}" has no running Redis daemon in AI Studio dev preview container; cleared for dev preview so local development adapters (DEGRADED) are active.`
          );
          delete process.env.TRUSTFABRIC_REDIS_URL;
        }
      }
    } catch {
      // Leave invalid non-URL values untouched so normal validation handles them
    }
  }

  try {
    parseKmsProviderSetting(process.env.TRUSTFABRIC_KMS_PROVIDER);
  } catch {
    warnings.push(
      `Invalid TRUSTFABRIC_KMS_PROVIDER="${process.env.TRUSTFABRIC_KMS_PROVIDER ?? ''}" reconciled to "local_dev" for dev preview only.`
    );
    process.env.TRUSTFABRIC_KMS_PROVIDER = 'local_dev';
  }

  try {
    parseMfaEnforcementMode(process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE);
  } catch {
    warnings.push(
      `Invalid TRUSTFABRIC_MFA_ENFORCEMENT_MODE="${process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE ?? ''}" reconciled to "advisory" for dev preview only.`
    );
    process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE = 'advisory';
  }

  try {
    parseSandboxMode(process.env.TRUSTFABRIC_SANDBOX_MODE);
  } catch {
    warnings.push(
      `Invalid TRUSTFABRIC_SANDBOX_MODE="${process.env.TRUSTFABRIC_SANDBOX_MODE ?? ''}" reconciled to "subprocess" for dev preview only.`
    );
    process.env.TRUSTFABRIC_SANDBOX_MODE = 'subprocess';
  }

  try {
    parseBackupProviderSetting(process.env.TRUSTFABRIC_BACKUP_PROVIDER);
  } catch {
    warnings.push(
      `Invalid TRUSTFABRIC_BACKUP_PROVIDER="${process.env.TRUSTFABRIC_BACKUP_PROVIDER ?? ''}" reconciled to "unconfigured" for dev preview only.`
    );
    process.env.TRUSTFABRIC_BACKUP_PROVIDER = 'unconfigured';
  }

  if (warnings.length > 0) {
    securityLog('warn', 'aistudio_dev_preview_env_reconciled', {
      kService,
      warningCount: warnings.length,
      warnings,
    });
  }
}

async function startServer() {
  await reconcileAiStudioDevPreviewEnv();
  const runtimeEnv = resolveRuntimeEnvironment();
  const cfg = getConfig();
  validateConfigSecurity(cfg);

  const distDir = path.resolve(
    process.cwd(),
    process.env.TRUSTFABRIC_DIST_DIR || 'dist'
  );
  let indexHtml: string | null = null;
  if (runtimeEnv.isProduction) {
    // Production MUST serve built static artifacts only and fail closed if missing
    indexHtml = assertProductionBuildArtifacts(distDir);
  }

  const { app, store } = createSecurityApiApp();
  const server = http.createServer(app);
  const agentRealtimeWs = attachAgentRealtimeWebSocketServer(server, store);

  // Defensive HTTP server timeouts
  server.requestTimeout = cfg.requestTimeoutMs;
  server.headersTimeout = Math.min(15_000, cfg.requestTimeoutMs);
  server.keepAliveTimeout = 65_000;

  if (runtimeEnv.isProduction && indexHtml) {
    app.use(
      '/assets',
      express.static(path.join(distDir, 'assets'), {
        immutable: true,
        maxAge: '1y',
        etag: true,
        lastModified: true,
      })
    );
    app.use(
      express.static(distDir, {
        index: false,
        etag: true,
        maxAge: '1h',
        setHeaders(res, filePath) {
          if (filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
          }
        },
      })
    );
    app.get('*', (_req, res) => {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.sendFile(indexHtml);
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: hmrDisabled ? false : { server },
        ws: hmrDisabled ? false : undefined,
        watch: hmrDisabled ? null : {},
      },
      appType: 'spa',
    });
    if (hmrDisabled) {
      app.get('/@vite/client', (_req, res) => {
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.send(`
const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    document.head.removeChild(style);
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  const noop = () => {};
  return {
    data: {},
    accept: noop,
    acceptExports: noop,
    dispose: noop,
    prune: noop,
    invalidate: noop,
    on: noop,
    off: noop,
    send: noop,
  };
}
export function injectQuery(url) {
  return url;
}
export class ErrorOverlay {}
`);
      });
    }
    app.use(vite.middlewares);
  }

  server.listen(cfg.port, '0.0.0.0', () => {
    void getDurableQueueProvider()
      .recoverStalledJobs()
      .then((recovered) => {
        if (recovered.length > 0) {
          securityLog('warn', 'durable_queue_stalled_jobs_recovered', {
            recoveredCount: recovered.length,
          });
        }
      })
      .catch(() => {
        // Non-fatal startup check; durable queue health surfaces errors truthfully.
      });

    const geminiProvider = resolveAgentRuntimeProvider();
    let autonomousStarted = false;
    if (
      geminiProvider.executionMode === 'LIVE_GEMINI' &&
      process.env.TRUSTFABRIC_DISABLE_AUTONOMOUS_AGENTS !== 'true'
    ) {
      AutonomousAgentScheduler.start(store);
      autonomousStarted = true;
    }

    securityLog('info', 'server_started', {
      env: runtimeEnv.env,
      isProduction: runtimeEnv.isProduction,
      envSource: runtimeEnv.source,
      port: cfg.port,
      trustProxy: cfg.trustProxy,
      maxRequestBytes: cfg.maxRequestBytes,
      requestTimeoutMs: cfg.requestTimeoutMs,
      servingMode: runtimeEnv.isProduction ? 'static-dist' : 'vite-dev-middleware',
      hmrDisabled: process.env.DISABLE_HMR === 'true',
      agentRealtimeWsPath: agentRealtimeWs.path,
      autonomousGeminiAgentsStarted: autonomousStarted,
      geminiProviderReadiness: geminiProvider.readiness,
    });
  });

  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      securityLog('error', 'server_port_in_use', {
        port: cfg.port,
        code: err.code,
      });
      process.exit(1);
    } else {
      securityLog('error', 'server_runtime_error', { error: err });
    }
  });

  const shutdown = () => {
    AgentRuntimeService.shutdownRuntime(store, 'Server shutting down gracefully.');
    void Promise.allSettled([
      agentRealtimeWs.shutdown('Server shutting down'),
      backendComputationPool.shutdown(),
      closeSharedRedisAdapter(),
    ]).finally(() => {
      server.close(() => {
        process.exit(0);
      });
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

if (process.env.VITEST !== 'true') {
  startServer().catch((err) => {
    securityLog('error', 'server_fatal_startup_error', { error: err });
    process.exit(1);
  });
}
