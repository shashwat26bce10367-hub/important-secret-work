/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { getConfig } from '../config.ts';

const SENSITIVE_KEY_PATTERNS = [
  /admin[_-]?key/i,
  /session[_-]?secret/i,
  /secret/i,
  /password|passwd|pwd/i,
  /token/i,
  /private[_-]?key/i,
  /authorization/i,
  /credential/i,
  /api[_-]?key/i,
  /cookie/i,
  /access[_-]?key/i,
];

// High-entropy and known credential pattern regexes
const PATTERN_BEARER = /Bearer\s+([A-Za-z0-9\-._~+/]+=*)/gi;
const PATTERN_JWT = /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g;
const PATTERN_AWS_KEY = /AKIA[0-9A-Z]{16}/g;
const PATTERN_GCP_KEY = /AIza[0-9A-Za-z-_]{35}/g;
const PATTERN_PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const PATTERN_DB_URI = /(postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/]+/gi;
const PATTERN_KV_SECRET = /(admin_key|adminKey|secret|token|password|passwd|pwd|api_key|apiKey|access_key)=([^\s&,;"]+)/gi;
const PATTERN_SESSION_COOKIE = /(session|connect\.sid|tf_session)=([A-Za-z0-9\-._~+/]+=*)/gi;
const PATTERN_AUTH_HEADER = /(authorization:\s*)([^\r\n]+)/gi;

/**
 * Recursively redacts known secrets and high-entropy credential patterns from
 * diagnostic logs, error payloads, audit exports, and AI prompt diagnostics.
 * Handles circular references safely and enforces strict recursion boundaries.
 */
export function redactSecrets<T>(
  data: T,
  depth = 0,
  seen: WeakSet<object> = new WeakSet()
): T {
  if (depth > 8 || data === null || data === undefined) {
    return data;
  }

  if (typeof data === 'string') {
    let sanitized: string = data;
    try {
      const cfg = getConfig();
      const adminKey = cfg.adminKey || process.env.TRUSTFABRIC_ADMIN_KEY || '';
      if (adminKey && adminKey.length >= 6) {
        sanitized = sanitized.split(adminKey).join('[REDACTED_ADMIN_KEY]');
      }
      const sessionSecret = cfg.sessionSecret || process.env.TRUSTFABRIC_SESSION_SECRET || '';
      if (sessionSecret && sessionSecret.length >= 6) {
        sanitized = sanitized.split(sessionSecret).join('[REDACTED_SESSION_SECRET]');
      }
    } catch {
      // Ignore config errors during early bootstrap
    }

    // High-entropy and credential regex scrubs
    sanitized = sanitized.replace(PATTERN_PRIVATE_KEY, '[REDACTED_PRIVATE_KEY]');
    sanitized = sanitized.replace(PATTERN_JWT, '[REDACTED_JWT]');
    sanitized = sanitized.replace(PATTERN_BEARER, 'Bearer [REDACTED_TOKEN]');
    sanitized = sanitized.replace(PATTERN_AWS_KEY, '[REDACTED_AWS_KEY]');
    sanitized = sanitized.replace(PATTERN_GCP_KEY, '[REDACTED_GCP_KEY]');
    sanitized = sanitized.replace(PATTERN_DB_URI, '$1://[REDACTED_CREDS]@[REDACTED_HOST]');
    sanitized = sanitized.replace(PATTERN_KV_SECRET, '$1=[REDACTED_SECRET]');
    sanitized = sanitized.replace(PATTERN_SESSION_COOKIE, '$1=[REDACTED_COOKIE]');
    sanitized = sanitized.replace(PATTERN_AUTH_HEADER, '$1[REDACTED_AUTH]');

    return sanitized as unknown as T;
  }

  if (typeof data !== 'object') {
    return data;
  }

  // Handle circular references
  if (seen.has(data as object)) {
    return '[CIRCULAR_REF]' as unknown as T;
  }
  seen.add(data as object);

  // Handle Error instances specially to preserve diagnostic info while scrubbing message & stack
  if (data instanceof Error) {
    const sanitizedError: Record<string, unknown> = {
      name: data.name,
      message: redactSecrets(data.message, depth + 1, seen),
    };
    if (data.stack) {
      sanitizedError.stack = redactSecrets(data.stack, depth + 1, seen);
    }
    return sanitizedError as unknown as T;
  }

  if (Array.isArray(data)) {
    return data.map((item) => redactSecrets(item, depth + 1, seen)) as unknown as T;
  }

  const result: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(data as Record<string, unknown>)) {
    const isSensitiveKey = SENSITIVE_KEY_PATTERNS.some((pat) => pat.test(key));
    if (isSensitiveKey && typeof val === 'string' && val.length > 0) {
      result[key] = '[REDACTED_SECRET]';
    } else {
      result[key] = redactSecrets(val, depth + 1, seen);
    }
  }
  return result as unknown as T;
}
