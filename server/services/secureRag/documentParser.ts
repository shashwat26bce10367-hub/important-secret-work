import type { RagDocumentFormat } from './ragTypes.ts';

export const MAX_RAG_DOCUMENT_BYTES = 131_072; // 128 KB bounded document limit
const SAFE_RAG_CONTROL_RE = /^[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*$/;
const PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface ParsedRagDocument {
  format: RagDocumentFormat;
  normalizedTitle: string;
  normalizedText: string;
  byteLength: number;
}

function findPrototypePollutionKey(value: unknown, depth = 0): string | null {
  if (depth > 8 || value === null || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const k = findPrototypePollutionKey(item, depth + 1);
      if (k) return k;
    }
    return null;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTO_KEYS.has(key)) return key;
    const nested = findPrototypePollutionKey(
      (value as Record<string, unknown>)[key],
      depth + 1
    );
    if (nested) return nested;
  }
  return null;
}

function flattenJsonForKnowledge(
  value: unknown,
  prefix = '',
  lines: string[] = [],
  depth = 0
): string[] {
  if (depth > 6 || lines.length >= 400) return lines;
  if (value === null || value === undefined) return lines;
  if (
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'boolean'
  ) {
    lines.push(prefix ? `${prefix}: ${String(value)}` : String(value));
    return lines;
  }
  if (Array.isArray(value)) {
    value.slice(0, 100).forEach((item, idx) => {
      flattenJsonForKnowledge(item, `${prefix}[${idx}]`, lines, depth + 1);
    });
    return lines;
  }
  if (typeof value === 'object') {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (PROTO_KEYS.has(key)) continue;
      const nextPrefix = prefix ? `${prefix}.${key}` : key;
      flattenJsonForKnowledge(
        (value as Record<string, unknown>)[key],
        nextPrefix,
        lines,
        depth + 1
      );
    }
  }
  return lines;
}

export function parseRagDocumentInput(input: {
  title: string;
  content: string;
  format?: RagDocumentFormat;
}): { ok: true; parsed: ParsedRagDocument } | { ok: false; reason: string } {
  const title = (input.title ?? '').trim();
  const rawContent = input.content ?? '';
  const format: RagDocumentFormat = input.format ?? 'TEXT';

  if (title.length < 3 || title.length > 160) {
    return { ok: false, reason: 'Document title must be 3 to 160 characters.' };
  }
  if (!SAFE_RAG_CONTROL_RE.test(title)) {
    return {
      ok: false,
      reason: 'Document title contains disallowed ASCII control characters.',
    };
  }
  if (typeof rawContent !== 'string' || rawContent.trim().length < 10) {
    return {
      ok: false,
      reason: 'Document content must be at least 10 non-whitespace characters.',
    };
  }

  const byteLength = Buffer.byteLength(rawContent, 'utf8');
  if (byteLength > MAX_RAG_DOCUMENT_BYTES) {
    return {
      ok: false,
      reason: `Document size (${byteLength} bytes) exceeds maximum allowed limit (${MAX_RAG_DOCUMENT_BYTES} bytes).`,
    };
  }

  if (!SAFE_RAG_CONTROL_RE.test(rawContent)) {
    return {
      ok: false,
      reason:
        'Document contains binary or disallowed ASCII control characters.',
    };
  }

  let normalizedText = '';
  if (format === 'JSON') {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawContent);
    } catch {
      return { ok: false, reason: 'Invalid JSON document content.' };
    }
    const protoKey = findPrototypePollutionKey(parsedJson);
    if (protoKey) {
      return {
        ok: false,
        reason: `Forbidden prototype key '${protoKey}' rejected in JSON document.`,
      };
    }
    const flattened = flattenJsonForKnowledge(parsedJson);
    normalizedText = flattened.join('\n').trim();
    if (!normalizedText) {
      return { ok: false, reason: 'JSON document contains no extractable text.' };
    }
  } else if (format === 'MARKDOWN') {
    normalizedText = rawContent
      .replace(/\r\n/g, '\n')
      .replace(/```([\s\S]*?)```/g, (_m, inner) => `\n${String(inner).trim()}\n`)
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  } else {
    normalizedText = rawContent
      .replace(/\r\n/g, '\n')
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }

  return {
    ok: true,
    parsed: {
      format,
      normalizedTitle: title.replace(/\s+/g, ' '),
      normalizedText,
      byteLength,
    },
  };
}
