import crypto from 'node:crypto';
import { getConfig } from '../config.ts';
import { SecurityTelemetryService } from '../security/securityTelemetryService.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AgentRecord,
  DataEventRecord,
  DecisionType,
  DestinationRecord,
  PolicyRecord,
  ResourceRecord,
} from '../types.ts';

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto.randomBytes(Math.ceil(hexLen / 2)).toString('hex').slice(0, hexLen).toUpperCase()}`;
}

export const DataShadowService = {
  listResources(store: TrustFabricStore): ResourceRecord[] {
    return [...store.resources];
  },

  getMutableResourceByCodeOrId(
    store: TrustFabricStore,
    identifier: string
  ): ResourceRecord | null {
    const norm = identifier.trim();
    const upper = norm.toUpperCase();
    return (
      store.resources.find(
        (r) => !r.is_decoy && (r.code === upper || r.id === norm)
      ) ?? null
    );
  },

  findDecoyByCodeOrId(
    store: TrustFabricStore,
    identifier: string
  ): { id: string; code: string; name: string } | null {
    const norm = identifier.trim();
    const upper = norm.toUpperCase();
    const decoy = store.decoys.find(
      (d) => d.resource_code === upper || d.decoy_id === norm
    );
    if (decoy) {
      return {
        id: decoy.decoy_id,
        code: decoy.resource_code,
        name: decoy.decoy_name,
      };
    }
    const resDecoy = store.resources.find(
      (r) => r.is_decoy && (r.code === upper || r.id === norm)
    );
    if (resDecoy) {
      return {
        id: resDecoy.id,
        code: resDecoy.code,
        name: resDecoy.name,
      };
    }
    return null;
  },

  getResourceByCodeOrId(
    store: TrustFabricStore,
    identifier: string
  ): ResourceRecord | null {
    const norm = identifier.trim();
    const upper = norm.toUpperCase();
    const real = store.resources.find(
      (r) => r.code === upper || r.id === norm
    );
    if (real) return real;

    const decoy = store.decoys.find(
      (d) => d.resource_code === upper || d.decoy_id === norm
    );
    if (!decoy) return null;

    return {
      id: decoy.decoy_id,
      code: decoy.resource_code,
      name: decoy.decoy_name,
      kind: decoy.decoy_type.toLowerCase(),
      classification: decoy.classification,
      owner_team: 'PHANTOMNET Deception Mesh',
      encryption: 'Synthetic Canary Trap · Zero Production Data',
      records_count: 'Synthetic Bait (0 Real Records)',
      restrictions: `PHANTOMNET Deception Resource (${decoy.detection_rule_id})`,
      is_decoy: true,
      is_active: decoy.status === 'ACTIVE',
      created_at: decoy.created_at,
      updated_at: decoy.updated_at,
    };
  },

  classificationDistribution(store: TrustFabricStore): Record<string, number> {
    const dist: Record<string, number> = {
      PUBLIC: 0,
      INTERNAL: 0,
      CONFIDENTIAL: 0,
    };
    for (const r of store.resources) {
      if (!r.is_active) continue;
      const cls = r.classification.toUpperCase();
      dist[cls] = (dist[cls] || 0) + 1;
    }
    return dist;
  },

  listDestinations(store: TrustFabricStore): DestinationRecord[] {
    return [...store.destinations];
  },

  resolveDestinationById(
    store: TrustFabricStore,
    destinationId: string
  ): DestinationRecord | null {
    const raw = destinationId.trim();
    if (
      !raw ||
      /^https?:\/\//i.test(raw) ||
      raw.includes('://') ||
      raw.includes('.run.app') ||
      raw.toLowerCase().includes('localhost')
    ) {
      return null;
    }
    return store.destinations.find((d) => d.destination_id === raw) ?? null;
  },

  isDestinationApproved(
    destination: string | null | undefined,
    store?: TrustFabricStore
  ): boolean {
    if (!destination) return false;
    const raw = destination.trim();
    // Never auto-approve URLs or the TRUSTFABRIC application domain
    if (
      /^https?:\/\//i.test(raw) ||
      raw.includes('://') ||
      raw.includes('.run.app') ||
      raw.toLowerCase().includes('localhost')
    ) {
      return false;
    }
    if (store && store.destinations.length > 0) {
      const byId = store.destinations.find((d) => d.destination_id === raw);
      if (byId) {
        return byId.status === 'ACTIVE';
      }
      const byEndpoint = store.destinations.find(
        (d) =>
          d.type !== 'INTERNAL_SECURE_RECEIVER' &&
          d.endpoint.toLowerCase() === raw.toLowerCase()
      );
      if (byEndpoint) {
        return byEndpoint.status === 'ACTIVE';
      }
    }
    const cfg = getConfig();
    return cfg.approvedDestinations.includes(raw.toLowerCase());
  },

  policyMatches(
    policy: PolicyRecord,
    agent: AgentRecord,
    resource: ResourceRecord,
    action: string
  ): boolean {
    if (!policy.enabled) return false;

    const roleUpper = policy.subject_role.toUpperCase();
    const roleOk =
      roleUpper === 'ANY' ||
      roleUpper === '*' ||
      policy.subject_role.toLowerCase() === agent.role.toLowerCase();
    if (!roleOk) return false;

    const resCodeOk =
      policy.resource_code === '*' ||
      policy.resource_code === 'ANY' ||
      policy.resource_code.toUpperCase() === resource.code.toUpperCase();
    if (!resCodeOk) return false;

    const polCls = policy.resource_classification.toUpperCase();
    const classOk =
      polCls === 'ANY' ||
      polCls === '*' ||
      polCls === resource.classification.toUpperCase();
    if (!classOk) return false;

    const actions = policy.action_scope
      .split(',')
      .map((a) => a.trim().toLowerCase())
      .filter(Boolean);
    return actions.includes('*') || actions.includes(action.toLowerCase());
  },

  evaluateDataPolicy(
    store: TrustFabricStore,
    params: {
      agent: AgentRecord;
      resource: ResourceRecord;
      action: string;
      destination?: string | null;
      permissionGranted?: boolean;
    }
  ): {
    allowed: boolean;
    policyId: string | null;
    reason: string;
    riskSignal: string | null;
  } {
    const {
      agent,
      resource,
      action,
      destination = null,
      permissionGranted = true,
    } = params;
    const classification = resource.classification.toUpperCase();
    const actionNorm = action.toLowerCase();

    const recentDenials = store.dataEvents.filter(
      (e) =>
        e.agent_id === agent.id &&
        e.source_resource === resource.code &&
        e.decision === 'DENY'
    ).length;

    const repeatedProbeSignal =
      recentDenials >= 1
        ? `Repeated denied access attempts (${recentDenials + 1}) against ${resource.code}`
        : null;

    if (resource.is_decoy) {
      return {
        allowed: false,
        policyId: 'POL-DECOY',
        reason: `Access to deception resource '${resource.code}' is prohibited.`,
        riskSignal: 'Deception resource interaction detected',
      };
    }

    if (actionNorm === 'export') {
      if (!destination) {
        return {
          allowed: false,
          policyId: 'POL-EXPORT-DEST',
          reason:
            'Export denied: destination must be explicitly specified and approved.',
          riskSignal: 'Export attempted without approved destination',
        };
      }
      if (!this.isDestinationApproved(destination, store)) {
        return {
          allowed: false,
          policyId: 'POL-EXPORT-DEST',
          reason: `Export blocked by DataShadow: destination '${destination}' is not on the approved destination list.`,
          riskSignal: `Unapproved export destination '${destination}' for ${classification} resource`,
        };
      }
    }

    const activePolicies = store.policies
      .filter((p) => p.enabled)
      .sort((a, b) => a.priority - b.priority);

    let matchedAllow: PolicyRecord | null = null;
    for (const pol of activePolicies) {
      if (!this.policyMatches(pol, agent, resource, actionNorm)) continue;

      if (
        pol.require_approved_destination &&
        !this.isDestinationApproved(destination, store)
      ) {
        pol.hit_count_24h += 1;
        return {
          allowed: false,
          policyId: pol.id,
          reason: `Blocked by policy ${pol.id} (${pol.name}): destination '${destination}' is not approved.`,
          riskSignal: `Unapproved destination '${destination}' blocked by ${pol.id}`,
        };
      }

      const eff = pol.effect.toUpperCase();
      if (eff === 'DENY' || eff === 'QUARANTINE') {
        pol.hit_count_24h += 1;
        return {
          allowed: false,
          policyId: pol.id,
          reason: `Denied by DataShadow policy ${pol.id}: ${pol.name}.`,
          riskSignal:
            repeatedProbeSignal ||
            `Policy ${pol.id} violation on ${classification} data`,
        };
      }

      if (eff === 'ALLOW' && matchedAllow === null) {
        matchedAllow = pol;
      }
    }

    if (!permissionGranted) {
      const sig =
        classification === 'CONFIDENTIAL'
          ? `Unauthorized ${classification} data access attempt`
          : repeatedProbeSignal;
      return {
        allowed: false,
        policyId: null,
        reason:
          'Explicit agent permission required before data policy allowance.',
        riskSignal: sig,
      };
    }

    if (classification === 'CONFIDENTIAL') {
      if (!matchedAllow) {
        return {
          allowed: false,
          policyId: null,
          reason: `CONFIDENTIAL resource '${resource.code}' requires an explicit ALLOW policy for role '${agent.role}' and action '${actionNorm}'.`,
          riskSignal:
            repeatedProbeSignal ||
            `No confidential access policy for ${agent.role}`,
        };
      }
      matchedAllow.hit_count_24h += 1;
      return {
        allowed: true,
        policyId: matchedAllow.id,
        reason: `Allowed under ${classification} policy ${matchedAllow.id} (${matchedAllow.name}).`,
        riskSignal: null,
      };
    }

    if (matchedAllow) {
      matchedAllow.hit_count_24h += 1;
      return {
        allowed: true,
        policyId: matchedAllow.id,
        reason: `Allowed under ${classification} policy ${matchedAllow.id} (${matchedAllow.name}).`,
        riskSignal: null,
      };
    }

    return {
      allowed: true,
      policyId: 'DATASHADOW-BASELINE',
      reason: `Permitted ${actionNorm} on ${classification} resource '${resource.code}'.`,
      riskSignal: null,
    };
  },

  recordDataEvent(
    store: TrustFabricStore,
    params: {
      request_id: string;
      agent_id: string | null;
      agent_name: string;
      source_resource: string;
      destination: string | null;
      action: string;
      classification: string;
      policy_result: string;
      decision: DecisionType;
      risk_signal: string | null;
    }
  ): DataEventRecord {
    const evt: DataEventRecord = {
      id: genId('DEV', 10),
      request_id: params.request_id,
      agent_id: params.agent_id,
      agent_name: params.agent_name,
      source_resource: params.source_resource,
      destination: params.destination,
      action: params.action,
      classification: params.classification,
      policy_result: params.policy_result,
      decision: params.decision,
      risk_signal: params.risk_signal,
      interrupted: params.decision !== 'ALLOW',
      created_at: new Date().toISOString(),
    };
    store.dataEvents.push(evt);
    return evt;
  },

  listEvents(store: TrustFabricStore, limit = 100): DataEventRecord[] {
    return [...store.dataEvents].reverse().slice(0, limit);
  },

  /**
   * Classifies and redacts sensitive PII/secrets in text payloads before
   * logging, exporting, or forwarding to external integrations.
   */
  inspectSensitiveContent(text: string): {
    classification: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
    findings: string[];
    redacted_text: string;
  } {
    const findings: string[] = [];
    let redacted = text;

    const rules: Array<{
      label: string;
      severity: 'CONFIDENTIAL' | 'RESTRICTED';
      pattern: RegExp;
      replacement: string;
    }> = [
      {
        label: 'PRIVATE_KEY_MATERIAL',
        severity: 'RESTRICTED',
        pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
        replacement: '[REDACTED_PRIVATE_KEY]',
      },
      {
        label: 'AWS_ACCESS_KEY',
        severity: 'RESTRICTED',
        pattern: /\bAKIA[0-9A-Z]{16}\b/g,
        replacement: '[REDACTED_AWS_KEY]',
      },
      {
        label: 'API_KEY_OR_BEARER',
        severity: 'RESTRICTED',
        pattern: /(?:AIza[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})/gi,
        replacement: '[REDACTED_SECRET_TOKEN]',
      },
      {
        label: 'SSN_PII',
        severity: 'CONFIDENTIAL',
        pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
        replacement: '[REDACTED_SSN]',
      },
      {
        label: 'PAYMENT_CARD_PAN',
        severity: 'CONFIDENTIAL',
        pattern: /\b(?:\d{4}[ -]?){3}\d{4}\b/g,
        replacement: '[REDACTED_PAN]',
      },
      {
        label: 'EMAIL_ADDRESS',
        severity: 'CONFIDENTIAL',
        pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
        replacement: '[REDACTED_EMAIL]',
      },
    ];

    let classification: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED' = 'PUBLIC';
    for (const rule of rules) {
      if (rule.pattern.test(redacted)) {
        findings.push(rule.label);
        if (rule.severity === 'RESTRICTED') {
          classification = 'RESTRICTED';
        } else if (classification !== 'RESTRICTED') {
          classification = 'CONFIDENTIAL';
        }
        redacted = redacted.replace(rule.pattern, rule.replacement);
      }
    }

    if (findings.length > 0) {
      SecurityTelemetryService.record({
        category: 'DATA_LEAKAGE_ATTEMPT',
        severity: classification === 'RESTRICTED' ? 'HIGH' : 'MEDIUM',
        source_module: 'DATASHADOW_DLP',
        decision: 'ALERT',
        summary: `DataShadow DLP detected and redacted ${findings.length} sensitive pattern(s): ${findings.join(', ')}.`,
        metadata: { classification, findings },
      });
    }

    return {
      classification,
      findings,
      redacted_text: redacted,
    };
  },

  /**
   * Validates uploaded file metadata and magic bytes to prevent path traversal,
   * executable uploads, MIME spoofing, oversized payloads, and cross-tenant writes.
   */
  validateSecureFileUpload(input: {
    filename: string;
    mimeType: string;
    sizeBytes: number;
    magicBytes?: Uint8Array | Buffer;
    tenantId?: string;
    maxSizeBytes?: number;
  }): {
    allowed: boolean;
    sanitized_filename: string;
    reasons: string[];
  } {
    const reasons: string[] = [];
    const maxBytes = input.maxSizeBytes ?? 10 * 1024 * 1024; // 10 MiB default
    const rawName = (input.filename || '').trim();

    if (!input.tenantId || !/^[A-Za-z0-9._-]{1,64}$/.test(input.tenantId)) {
      reasons.push('Missing or invalid tenant scope for upload isolation.');
    }

    if (!rawName || rawName.length > 180) {
      reasons.push('Filename is empty or exceeds maximum length (180 chars).');
    }
    if (
      rawName.includes('..') ||
      rawName.includes('/') ||
      rawName.includes('\\') ||
      rawName.includes('\0')
    ) {
      reasons.push('Filename contains path traversal or null-byte characters.');
    }

    const ext = rawName.includes('.')
      ? rawName.slice(rawName.lastIndexOf('.')).toLowerCase()
      : '';
    const ALLOWED_EXTENSIONS = new Set([
      '.txt',
      '.json',
      '.csv',
      '.md',
      '.pdf',
      '.png',
      '.jpg',
      '.jpeg',
    ]);
    const BLOCKED_EXTENSIONS = new Set([
      '.exe',
      '.sh',
      '.bat',
      '.cmd',
      '.ps1',
      '.js',
      '.mjs',
      '.cjs',
      '.php',
      '.py',
      '.rb',
      '.dll',
      '.so',
      '.html',
      '.htm',
      '.svg',
    ]);
    if (BLOCKED_EXTENSIONS.has(ext) || !ALLOWED_EXTENSIONS.has(ext)) {
      reasons.push(`File extension '${ext || '(none)'}' is not in the secure allowlist.`);
    }

    const ALLOWED_MIMES = new Set([
      'text/plain',
      'application/json',
      'text/csv',
      'text/markdown',
      'application/pdf',
      'image/png',
      'image/jpeg',
    ]);
    const normalizedMime = (input.mimeType || '').split(';')[0].trim().toLowerCase();
    if (!ALLOWED_MIMES.has(normalizedMime)) {
      reasons.push(`MIME type '${normalizedMime || '(empty)'}' is not allowed.`);
    }

    if (!Number.isFinite(input.sizeBytes) || input.sizeBytes <= 0 || input.sizeBytes > maxBytes) {
      reasons.push(`File size (${input.sizeBytes} bytes) is outside allowed range (1..${maxBytes}).`);
    }

    // Magic-byte verification for binary types and executable detection (ELF/PE/Shebang)
    if (input.magicBytes && input.magicBytes.length >= 4) {
      const b = input.magicBytes;
      const isElf = b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46;
      const isPe = b[0] === 0x4d && b[1] === 0x5a;
      const isShebang = b[0] === 0x23 && b[1] === 0x21;
      if (isElf || isPe || isShebang) {
        reasons.push('Executable binary or script magic header detected.');
      }
      if (normalizedMime === 'application/pdf') {
        const isPdf = b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46;
        if (!isPdf) reasons.push('MIME spoofing detected: expected %PDF magic bytes.');
      } else if (normalizedMime === 'image/png') {
        const isPng = b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
        if (!isPng) reasons.push('MIME spoofing detected: expected PNG magic bytes.');
      } else if (normalizedMime === 'image/jpeg') {
        const isJpeg = b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
        if (!isJpeg) reasons.push('MIME spoofing detected: expected JPEG magic bytes.');
      }
    }

    const safeBase = rawName.replace(/[^A-Za-z0-9._-]/g, '_').replace(/\.+/g, '.');
    const allowed = reasons.length === 0;
    if (!allowed) {
      SecurityTelemetryService.record({
        category: 'DATA_LEAKAGE_ATTEMPT',
        severity: 'HIGH',
        source_module: 'DATASHADOW_UPLOAD_GUARD',
        tenant_id: input.tenantId ?? 'default',
        decision: 'DENY',
        summary: `Blocked unsafe file upload '${safeBase}': ${reasons[0]}`,
        metadata: { mimeType: normalizedMime, sizeBytes: input.sizeBytes, reasons },
      });
    }

    return {
      allowed,
      sanitized_filename: safeBase,
      reasons,
    };
  },
};
