import { z } from 'zod';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import { SAFE_ID_PATTERN } from '../../validation.ts';
import type { DataProtectionClassification } from '../../types.ts';
import type { AgentMemoryCategory, AgentMemorySensitivity } from './memoryTypes.ts';

export const MAX_MEMORY_CONTENT_CHARS = 8000;
export const MAX_MEMORY_TITLE_CHARS = 160;
export const MAX_MEMORY_SUMMARY_CHARS = 320;
export const MAX_MEMORIES_PER_AGENT_USER = 60;
export const MAX_PROMPT_MEMORY_CHARS = 2000;

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

export const AgentMemoryCategorySchema = z.enum([
  'WORKING',
  'EPISODIC',
  'SEMANTIC',
  'PROCEDURAL',
]);

export const AgentMemorySensitivitySchema = z.enum([
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

export const AgentMemoryCreateBodySchema = z
  .object({
    agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    category: AgentMemoryCategorySchema.default('EPISODIC'),
    scope: z
      .enum([
        'AGENT_PRIVATE',
        'DELEGATED_SHARED',
        'SESSION_EPHEMERAL',
        'SHARED_PUBLIC',
      ])
      .default('AGENT_PRIVATE'),
    source_type: z
      .enum([
        'USER_INPUT',
        'AGENT_OBSERVATION',
        'RAG_DERIVED',
        'SYSTEM_POLICY',
        'EXTERNAL_TOOL',
        'SYNTHETIC_DEMO',
      ])
      .optional(),
    sourceType: z
      .enum([
        'USER_INPUT',
        'AGENT_OBSERVATION',
        'RAG_DERIVED',
        'SYSTEM_POLICY',
        'EXTERNAL_TOOL',
        'SYNTHETIC_DEMO',
      ])
      .optional(),
    source_ref: z.string().trim().min(2).max(200).optional(),
    source_provenance: z.string().trim().min(2).max(200).optional(),
    classification: z
      .enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'])
      .default('INTERNAL'),
    sensitivity: AgentMemorySensitivitySchema.optional(),
    namespace: z.string().trim().min(2).max(80).default('agent.runtime'),
    title: z.string().trim().min(2).max(MAX_MEMORY_TITLE_CHARS),
    content: z.string().trim().min(2).max(MAX_MEMORY_CONTENT_CHARS),
    summary: z.string().trim().min(2).max(MAX_MEMORY_SUMMARY_CHARS).optional(),
    task_id: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    taskId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    correlation_id: z.string().trim().min(2).max(96).nullable().optional(),
    correlationId: z.string().trim().min(2).max(96).nullable().optional(),
    ttl_minutes: z.number().int().min(1).max(525_600).nullable().optional(),
    ttlMinutes: z.number().int().min(1).max(525_600).nullable().optional(),
    retention_days: z.number().int().min(1).max(365).nullable().optional(),
    retentionDays: z.number().int().min(1).max(365).nullable().optional(),
    write_nonce: z.string().trim().min(4).max(120).optional(),
    delegation_id_required: z.boolean().optional(),
    persist_to_firestore: z.boolean().optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Boolean(v.agent_id || v.agentId), {
    message: 'agent_id (or agentId) is required.',
    path: ['agent_id'],
  });

export const AgentMemorySearchBodySchema = z
  .object({
    agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    query: z.string().trim().max(500).optional(),
    category: AgentMemoryCategorySchema.optional(),
    include_expired: z.boolean().optional(),
    include_revoked: z.boolean().optional(),
    limit: z.number().int().min(1).max(50).default(12),
    max_summary_chars: z.number().int().min(200).max(4000).optional(),
  })
  .strict();

export const AgentMemoryUpdateBodySchema = z
  .object({
    content: z.string().trim().min(2).max(MAX_MEMORY_CONTENT_CHARS),
    reason: z.string().trim().min(3).max(240),
    title: z.string().trim().min(2).max(MAX_MEMORY_TITLE_CHARS).optional(),
    summary: z.string().trim().min(2).max(MAX_MEMORY_SUMMARY_CHARS).optional(),
    sensitivity: AgentMemorySensitivitySchema.optional(),
    ttl_minutes: z.number().int().min(1).max(525_600).nullable().optional(),
    persist_to_firestore: z.boolean().optional(),
  })
  .strict();

export function assertSafeMemoryStrings(fields: Array<string | undefined | null>): string | null {
  for (const val of fields) {
    if (typeof val !== 'string') continue;
    if (CONTROL_CHAR_RE.test(val)) {
      return 'Memory payload contains disallowed ASCII control characters.';
    }
  }
  return null;
}

export function findPrototypeKey(value: unknown, depth = 0): string | null {
  if (depth > 5 || !value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const k = findPrototypeKey(item, depth + 1);
      if (k) return k;
    }
    return null;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return key;
    const nested = findPrototypeKey((value as Record<string, unknown>)[key], depth + 1);
    if (nested) return nested;
  }
  return null;
}

const EXTRA_MEMORY_SECRET_RE: ReadonlyArray<{ re: RegExp; repl: string }> = [
  {
    re: /-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----/gi,
    repl: '[REDACTED_PRIVATE_KEY]',
  },
  {
    re: /\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{12,}|AKIA[0-9A-Z]{16}|ya29\.[0-9A-Za-z_-]{12,})\b/g,
    repl: '[REDACTED_API_CREDENTIAL]',
  },
  {
    re: /\btf_(?:demo|live|agent|admin|agt|session)_[A-Za-z0-9_-]{6,}\b/gi,
    repl: '[REDACTED_TF_SECRET]',
  },
  {
    re: /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{3,}\b/g,
    repl: '[REDACTED_JWT]',
  },
  {
    re: /\b\d{3}-\d{2}-\d{4}\b/g,
    repl: '[REDACTED_TAX_ID]',
  },
  {
    re: /\b(?:\d[ -]*?){13,19}\b/g,
    repl: '[REDACTED_CARD_OR_ACCOUNT]',
  },
];

export function redactMemorySecretsAndPii(raw: string): {
  cleaned: string;
  redacted: boolean;
} {
  let out = redactSecrets(raw);
  for (const { re, repl } of EXTRA_MEMORY_SECRET_RE) {
    out = out.replace(re, repl);
  }
  return { cleaned: out, redacted: out !== raw };
}

export function summarizeMemoryConcise(
  content: string,
  maxChars = MAX_MEMORY_SUMMARY_CHARS
): string {
  const { cleaned } = redactMemorySecretsAndPii(content);
  const compact = cleaned.replace(/\s+/g, ' ').trim();
  if (compact.length <= maxChars) return compact;
  return `${compact.slice(0, Math.max(40, maxChars - 3))}...`;
}

export function inferSensitivity(
  classification: DataProtectionClassification,
  explicit?: AgentMemorySensitivity
): AgentMemorySensitivity {
  if (explicit) return explicit;
  if (classification === 'RESTRICTED') return 'CRITICAL';
  if (classification === 'CONFIDENTIAL') return 'HIGH';
  if (classification === 'INTERNAL') return 'MEDIUM';
  return 'LOW';
}

export function resolveDefaultTtlMinutes(category: AgentMemoryCategory): number {
  switch (category) {
    case 'WORKING':
      return 24 * 60; // 24 hours
    case 'EPISODIC':
      return 30 * 24 * 60; // 30 days
    case 'SEMANTIC':
      return 90 * 24 * 60; // 90 days
    case 'PROCEDURAL':
      return 180 * 24 * 60; // 180 days
  }
}

export function sanitizeTenantId(raw?: string | null): string {
  const trimmed = (raw || '').trim();
  if (!trimmed) return 'default-tenant';
  if (!/^[a-zA-Z0-9._-]{2,64}$/.test(trimmed)) {
    throw new Error('Invalid tenantId format.');
  }
  return trimmed;
}
