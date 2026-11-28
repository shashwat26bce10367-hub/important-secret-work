import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { redactSecrets } from './secretsSanitizer.ts';

export type SecurityLogLevel = 'info' | 'warn' | 'error';

export type SecurityLogSink = (entry: Record<string, unknown>, rawJson: string) => void;

const SENSITIVE_KEY_PATTERN =
  /^(authorization|proxy-authorization|x-admin-key|x-agent-credential|x-firebase-id-token|cookie|set-cookie|admin_key|adminkey|session_secret|sessionsecret|secret|password|passwd|token|id_token|access_token|refresh_token|credential|raw_secret|rawsecret|api_key|apikey|private_key|privatekey|payload)$/i;

const SENSITIVE_SUBSTRING_PATTERN =
  /(secret|password|token|credential|admin_key|api_key|private_key|authorization)/i;

const REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{4,128}$/;

let customLogSink: SecurityLogSink | null = null;

export function setSecurityLogSinkForTests(sink: SecurityLogSink | null): void {
  customLogSink = sink;
}

export function sanitizeStringSecrets(input: string): string {
  const normalized = input
    .replace(/\b(tf_admin_[A-Za-z0-9_-]+|tf_session_[A-Za-z0-9_-]+|tf_live_[A-Za-z0-9._-]+|tf_agt_[A-Za-z0-9._-]+|tf_demo_[A-Za-z0-9._-]+)\b/g, '[REDACTED]');
  return redactSecrets(normalized)
    .replace(/(Bearer\s+)\[REDACTED_TOKEN\]/gi, '$1[REDACTED]');
}

export function redactSensitiveData(
  value: unknown,
  options: { includeStack?: boolean; depth?: number; seen?: WeakSet<object> } = {}
): unknown {
  const depth = options.depth ?? 0;
  const includeStack = options.includeStack ?? false;
  const seen = options.seen ?? new WeakSet<object>();

  if (value === null || value === undefined) {
    return value;
  }

  if (typeof value === 'string') {
    return sanitizeStringSecrets(value);
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }

  if (depth >= 6) {
    return '[TRUNCATED]';
  }

  if (typeof value === 'object') {
    if (seen.has(value as object)) {
      return '[CIRCULAR_REF]';
    }
    seen.add(value as object);
  }

  if (value instanceof Error) {
    const base: Record<string, unknown> = {
      name: value.name,
      message: sanitizeStringSecrets(value.message || 'Error'),
    };
    const code = (value as NodeJS.ErrnoException).code;
    if (typeof code === 'string') {
      base.code = code;
    }
    if (includeStack && value.stack) {
      base.stack = sanitizeStringSecrets(value.stack);
    }
    return base;
  }

  if (Array.isArray(value)) {
    return value.map((item) =>
      redactSensitiveData(item, { includeStack, depth: depth + 1, seen })
    );
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key) || SENSITIVE_SUBSTRING_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactSensitiveData(val, { includeStack, depth: depth + 1, seen });
      }
    }
    return out;
  }

  return String(value);
}

export function securityLog(
  level: SecurityLogLevel,
  event: string,
  meta: Record<string, unknown> = {}
): void {
  const isProd =
    (process.env.TRUSTFABRIC_ENV || '').trim().toLowerCase() === 'production' ||
    (process.env.NODE_ENV || '').trim().toLowerCase() === 'production';

  const redactedMeta = redactSensitiveData(meta, {
    includeStack: !isProd && level === 'error',
  }) as Record<string, unknown>;

  const entry: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    service: 'trustfabric-nexus',
    event,
    ...redactedMeta,
  };

  const serialized = JSON.stringify(entry);
  if (customLogSink) {
    customLogSink(entry, serialized);
    return;
  }

  // Keep test runs quiet unless explicitly captured
  if (process.env.VITEST === 'true' && process.env.TRUSTFABRIC_LOG_IN_TESTS !== 'true') {
    return;
  }

  if (level === 'error') {
    console.error(serialized);
  } else if (level === 'warn') {
    console.warn(serialized);
  } else {
    console.log(serialized);
  }
}

export interface CorrelatedRequest extends Request {
  correlationId?: string;
}

export function getRequestCorrelationId(req: Request): string {
  const existing = (req as CorrelatedRequest).correlationId;
  if (existing) return existing;
  const headerId = req.header('x-request-id');
  if (headerId && REQUEST_ID_PATTERN.test(headerId.trim())) {
    return headerId.trim();
  }
  return `tf-${crypto.randomUUID()}`;
}

export function attachCorrelationId(
  req: CorrelatedRequest,
  res: Response,
  next: NextFunction
): void {
  const correlationId = getRequestCorrelationId(req);
  req.correlationId = correlationId;
  res.locals.correlationId = correlationId;
  res.setHeader('X-Request-Id', correlationId);
  next();
}
