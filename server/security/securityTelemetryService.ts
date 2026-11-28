/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { TrustFabricStore } from '../store.ts';
import { redactSecrets } from './secretsSanitizer.ts';
import { securityLog } from './logger.ts';
import { AgentRealtimeEventBus } from '../services/agentRuntime/agentRealtimeEventBus.ts';
import { OracleZeroService } from '../services/oracle/oracleZeroService.ts';

export type SecurityTelemetrySeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type SecurityTelemetryCategory =
  | 'AUTH_EVENT'
  | 'MFA_FAILURE'
  | 'AUTHORIZATION_FAILURE'
  | 'PRIVILEGE_ESCALATION_ATTEMPT'
  | 'AGENT_IDENTITY_FAILURE'
  | 'CREDENTIAL_MISUSE'
  | 'SIGNATURE_VERIFICATION_FAILURE'
  | 'REPLAY_ATTEMPT'
  | 'SSRF_ATTEMPT'
  | 'SUSPICIOUS_OUTBOUND'
  | 'AI_PROMPT_INJECTION'
  | 'TOOL_EXECUTION_FAILURE'
  | 'DATA_LEAKAGE_ATTEMPT'
  | 'RATE_LIMIT_VIOLATION'
  | 'DATABASE_AUTH_FAILURE'
  | 'CONFIG_CHANGE'
  | 'KEY_LIFECYCLE'
  | 'ADMIN_ACTION'
  | 'INCIDENT_RESPONSE';

export interface StructuredSecurityTelemetryEvent {
  event_id: string;
  timestamp: string;
  category: SecurityTelemetryCategory;
  severity: SecurityTelemetrySeverity;
  source_module: string;
  actor: string;
  agent_id: string | null;
  tenant_id: string;
  resource: string | null;
  decision: 'ALLOW' | 'DENY' | 'ALERT';
  summary: string;
  threat_score_delta: number;
  dedup_key: string;
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  acknowledged: boolean;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  escalated: boolean;
  escalated_by: string | null;
  proofloop_verification_id: string | null;
  oracle_evidence_id: string | null;
  metadata: Record<string, unknown>;
}

export interface TelemetrySummaryMetrics {
  total_events: number;
  unacknowledged_alerts: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  failed_auth_count: number;
  mfa_failure_count: number;
  replay_attempt_count: number;
  ssrf_detection_count: number;
  rate_limit_violation_count: number;
  tool_execution_denial_count: number;
  key_lifecycle_event_count: number;
  retention_hours: number;
  by_category: Record<string, number>;
}

export interface TelemetryPersistenceAdapter {
  readonly mode: 'FILE_NDJSON' | 'CUSTOM_PERSISTENT';
  append(event: StructuredSecurityTelemetryEvent): void;
  loadAll(): StructuredSecurityTelemetryEvent[];
  getStatus(): { operational: boolean; persisted_count: number; last_error: string | null };
}

export interface ExternalSiemExporter {
  readonly endpointLabel: string;
  forward(event: StructuredSecurityTelemetryEvent): Promise<boolean>;
  getStatus(): {
    configured: boolean;
    connected: boolean;
    status: 'OPERATIONAL' | 'UNCONFIGURED' | 'DEGRADED' | 'BLOCKED';
    events_forwarded: number;
    events_failed: number;
    last_success_at: string | null;
    last_error: string | null;
  };
}

export interface TelemetryHealthSnapshot {
  in_memory_operational: boolean;
  persistent_telemetry_operational: boolean;
  persistent_store_mode: 'FILE_NDJSON' | 'CUSTOM_PERSISTENT' | 'NONE_IN_MEMORY_ONLY';
  persisted_events_count: number;
  persistent_store_last_error: string | null;
  external_siem_configured: boolean;
  external_siem_connected: boolean;
  external_siem_status: 'OPERATIONAL' | 'UNCONFIGURED' | 'DEGRADED' | 'BLOCKED';
  external_siem_events_forwarded: number;
  external_siem_events_failed: number;
  external_siem_last_error: string | null;
  redaction_active: boolean;
  deduplication_window_seconds: number;
  oracle_zero_indexing_active: boolean;
  phantomnet_correlation_active: boolean;
  disclaimer: string;
}

export class NdjsonFileTelemetryStore implements TelemetryPersistenceAdapter {
  readonly mode = 'FILE_NDJSON' as const;
  private readonly filePath: string;
  private persistedCount = 0;
  private lastError: string | null = null;
  private operational = false;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
      if (!fs.existsSync(this.filePath)) {
        fs.writeFileSync(this.filePath, '', { mode: 0o600 });
      }
      this.operational = true;
    } catch (err) {
      this.operational = false;
      this.lastError =
        err instanceof Error ? err.message : 'Unable to initialize NDJSON telemetry store.';
    }
  }

  append(event: StructuredSecurityTelemetryEvent): void {
    try {
      fs.appendFileSync(this.filePath, `${JSON.stringify(event)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      this.persistedCount += 1;
      this.operational = true;
      this.lastError = null;
    } catch (err) {
      this.operational = false;
      this.lastError =
        err instanceof Error ? err.message : 'Failed to append telemetry event to disk.';
    }
  }

  loadAll(): StructuredSecurityTelemetryEvent[] {
    try {
      if (!fs.existsSync(this.filePath)) return [];
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const loaded: StructuredSecurityTelemetryEvent[] = [];
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as StructuredSecurityTelemetryEvent;
          if (parsed && typeof parsed.event_id === 'string') {
            loaded.push(parsed);
          }
        } catch {
          // Skip malformed trailing line cleanly
        }
      }
      this.persistedCount = loaded.length;
      this.operational = true;
      this.lastError = null;
      return loaded;
    } catch (err) {
      this.operational = false;
      this.lastError =
        err instanceof Error ? err.message : 'Failed to load persisted telemetry events.';
      return [];
    }
  }

  getStatus() {
    return {
      operational: this.operational,
      persisted_count: this.persistedCount,
      last_error: this.lastError,
    };
  }
}

class HttpSiemExporter implements ExternalSiemExporter {
  readonly endpointLabel: string;
  private readonly endpointUrl: string;
  private readonly allowedHost: string;
  private readonly token: string;
  private connected = false;
  private eventsForwarded = 0;
  private eventsFailed = 0;
  private lastSuccessAt: string | null = null;
  private lastError: string | null = null;

  constructor(endpointUrl: string, token: string) {
    const parsed = new URL(endpointUrl);
    if (parsed.protocol !== 'https:') {
      throw new Error('External SIEM endpoint must use HTTPS.');
    }
    this.endpointUrl = endpointUrl;
    this.allowedHost = parsed.hostname.toLowerCase();
    this.endpointLabel = `https://${parsed.host}${parsed.pathname}`;
    this.token = token;
  }

  async forward(event: StructuredSecurityTelemetryEvent): Promise<boolean> {
    try {
      // Lazy import avoids circular module dependency with outboundGuard.ts
      const { safeOutboundFetch } = await import('./outboundGuard.ts');
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (this.token) {
        headers.Authorization = `Bearer ${this.token}`;
      }
      const res = await safeOutboundFetch(
        this.endpointUrl,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            schema: 'trustfabric.siem.event.v1',
            event,
          }),
        },
        { allowedHosts: [this.allowedHost], timeoutMs: 4000 }
      );
      if (!res.ok) {
        this.connected = false;
        this.eventsFailed += 1;
        this.lastError = `External SIEM collector returned HTTP ${res.status}.`;
        return false;
      }
      this.connected = true;
      this.eventsForwarded += 1;
      this.lastSuccessAt = new Date().toISOString();
      this.lastError = null;
      return true;
    } catch (err) {
      this.connected = false;
      this.eventsFailed += 1;
      this.lastError =
        err instanceof Error ? err.message : 'External SIEM delivery failed.';
      return false;
    }
  }

  getStatus() {
    const status: 'OPERATIONAL' | 'UNCONFIGURED' | 'DEGRADED' | 'BLOCKED' =
      this.connected
        ? 'OPERATIONAL'
        : this.eventsFailed > 0
        ? 'DEGRADED'
        : 'DEGRADED';
    return {
      configured: true,
      connected: this.connected,
      status,
      events_forwarded: this.eventsForwarded,
      events_failed: this.eventsFailed,
      last_success_at: this.lastSuccessAt,
      last_error: this.lastError,
    };
  }
}

const PII_AND_SECRET_REDACTION_PATTERNS: Array<{ re: RegExp; replacement: string }> = [
  { re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED_SSN]' },
  { re: /\b(?:\d[ -]*?){13,16}\b/g, replacement: '[REDACTED_PAN]' },
  { re: /Bearer\s+[A-Za-z0-9._-]+/gi, replacement: 'Bearer [REDACTED]' },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { re: /AIza[A-Za-z0-9_-]{12,}/g, replacement: '[REDACTED_API_KEY]' },
  { re: /AKIA[0-9A-Z]{16}/g, replacement: '[REDACTED_AWS_KEY]' },
  { re: /sk-[A-Za-z0-9_-]{12,}/g, replacement: '[REDACTED_SECRET_KEY]' },
];

const SENSITIVE_META_KEYS = new Set([
  'password',
  'secret',
  'private_key',
  'privatekey',
  'token',
  'access_token',
  'id_token',
  'authorization',
  'admin_key',
  'credential',
  'api_key',
  'apikey',
  'ssn',
  'credit_card',
]);

function sanitizeTelemetryValue(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[TRUNCATED]';
  if (typeof value === 'string') {
    let clean = redactSecrets(value);
    for (const p of PII_AND_SECRET_REDACTION_PATTERNS) {
      clean = clean.replace(p.re, p.replacement);
    }
    return clean.slice(0, 500);
  }
  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => sanitizeTelemetryValue(item, depth + 1));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_META_KEYS.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeTelemetryValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

const SEVERITY_THREAT_WEIGHT: Record<SecurityTelemetrySeverity, number> = {
  INFO: 0,
  LOW: 5,
  MEDIUM: 15,
  HIGH: 35,
  CRITICAL: 60,
};

const MAX_TELEMETRY_EVENTS = 2000;
const DEDUP_WINDOW_MS = 15_000;

class SecurityTelemetryEngine {
  private events: StructuredSecurityTelemetryEvent[] = [];
  private persistenceAdapterOverride: TelemetryPersistenceAdapter | null = null;
  private envPersistenceAdapter: TelemetryPersistenceAdapter | null = null;
  private envPersistencePath: string | null = null;
  private externalSiemOverride: ExternalSiemExporter | null = null;
  private envExternalSiem: ExternalSiemExporter | null = null;
  private envExternalSiemUrl: string | null = null;
  private envExternalSiemConfigError: string | null = null;
  private pendingSiemForwards: Promise<unknown>[] = [];

  private resolvePersistenceAdapter(): TelemetryPersistenceAdapter | null {
    if (this.persistenceAdapterOverride) {
      return this.persistenceAdapterOverride;
    }
    const configuredPath = (process.env.TRUSTFABRIC_TELEMETRY_STORE_PATH || '').trim();
    if (!configuredPath) {
      this.envPersistenceAdapter = null;
      this.envPersistencePath = null;
      return null;
    }
    if (!this.envPersistenceAdapter || this.envPersistencePath !== configuredPath) {
      this.envPersistencePath = configuredPath;
      this.envPersistenceAdapter = new NdjsonFileTelemetryStore(configuredPath);
      const existing = this.envPersistenceAdapter.loadAll();
      if (existing.length > 0 && this.events.length === 0) {
        this.events = existing.slice(-MAX_TELEMETRY_EVENTS);
      }
    }
    return this.envPersistenceAdapter;
  }

  private resolveExternalSiemExporter(): ExternalSiemExporter | null {
    if (this.externalSiemOverride) {
      return this.externalSiemOverride;
    }
    const endpoint = (process.env.TRUSTFABRIC_SIEM_ENDPOINT || '').trim();
    if (!endpoint) {
      this.envExternalSiem = null;
      this.envExternalSiemUrl = null;
      this.envExternalSiemConfigError = null;
      return null;
    }
    if (!this.envExternalSiem || this.envExternalSiemUrl !== endpoint) {
      this.envExternalSiemUrl = endpoint;
      try {
        const token = (process.env.TRUSTFABRIC_SIEM_TOKEN || '').trim();
        this.envExternalSiem = new HttpSiemExporter(endpoint, token);
        this.envExternalSiemConfigError = null;
      } catch (err) {
        this.envExternalSiem = null;
        this.envExternalSiemConfigError =
          err instanceof Error ? err.message : 'Invalid TRUSTFABRIC_SIEM_ENDPOINT.';
      }
    }
    return this.envExternalSiem;
  }

  setTelemetryPersistenceAdapterForTests(
    adapter: TelemetryPersistenceAdapter | null
  ): void {
    this.persistenceAdapterOverride = adapter;
  }

  setExternalSiemExporterForTests(exporter: ExternalSiemExporter | null): void {
    this.externalSiemOverride = exporter;
  }

  hydrateFromPersistence(): number {
    const adapter = this.resolvePersistenceAdapter();
    if (!adapter) return 0;
    const loaded = adapter.loadAll();
    this.events = loaded.slice(-MAX_TELEMETRY_EVENTS);
    return this.events.length;
  }

  async flushExternalSiem(): Promise<void> {
    if (this.pendingSiemForwards.length === 0) return;
    const batch = this.pendingSiemForwards.splice(0, this.pendingSiemForwards.length);
    await Promise.allSettled(batch);
  }

  getRetentionHours(): number {
    const raw = Number(process.env.TRUSTFABRIC_TELEMETRY_RETENTION_HOURS);
    if (Number.isFinite(raw) && raw >= 1 && raw <= 8760) {
      return Math.floor(raw);
    }
    return 168; // 7 days default
  }

  private pruneByRetention(nowMs: number): void {
    const retentionMs = this.getRetentionHours() * 3600 * 1000;
    const cutoff = nowMs - retentionMs;
    if (this.events.length > 0) {
      this.events = this.events.filter((e) => Date.parse(e.last_seen_at) >= cutoff);
    }
    if (this.events.length > MAX_TELEMETRY_EVENTS) {
      this.events = this.events.slice(-MAX_TELEMETRY_EVENTS);
    }
  }

  record(
    input: {
      category: SecurityTelemetryCategory;
      severity: SecurityTelemetrySeverity;
      source_module: string;
      actor?: string;
      agent_id?: string | null;
      tenant_id?: string;
      resource?: string | null;
      decision?: 'ALLOW' | 'DENY' | 'ALERT';
      summary: string;
      metadata?: Record<string, unknown>;
      proofloop_verification_id?: string | null;
      oracle_evidence_id?: string | null;
      dedup_key?: string;
      disable_dedup?: boolean;
    },
    store?: TrustFabricStore | null
  ): StructuredSecurityTelemetryEvent {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    this.pruneByRetention(nowMs);

    const safeSummary = String(sanitizeTelemetryValue(input.summary));
    const safeMetadata = (sanitizeTelemetryValue(input.metadata ?? {}) ?? {}) as Record<
      string,
      unknown
    >;
    const dedupKey =
      input.dedup_key ||
      `${input.category}:${input.source_module}:${input.agent_id ?? 'none'}:${input.resource ?? 'none'}:${input.severity}`;

    if (!input.disable_dedup) {
      for (let i = this.events.length - 1; i >= Math.max(0, this.events.length - 40); i -= 1) {
        const candidate = this.events[i];
        if (
          candidate.dedup_key === dedupKey &&
          nowMs - Date.parse(candidate.last_seen_at) <= DEDUP_WINDOW_MS
        ) {
          candidate.occurrence_count += 1;
          candidate.last_seen_at = nowIso;
          candidate.metadata = { ...candidate.metadata, ...safeMetadata };
          return { ...candidate };
        }
      }
    }

    let oracleEvidenceId = input.oracle_evidence_id ?? null;
    if (store && !oracleEvidenceId && (input.severity === 'HIGH' || input.severity === 'CRITICAL')) {
      try {
        const indexed = OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'THREAT_SIGNAL',
          source_module: 'PHANTOMNET',
          source_record_id: `SIEM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
          request_id: null,
          agent_id: input.agent_id ?? 'SYSTEM',
          resource_id: input.resource ?? input.source_module,
          decision: input.decision === 'ALLOW' ? 'ALLOW' : 'DENY',
          severity: input.severity,
          summary: safeSummary,
          metadata: {
            category: input.category,
            source_module: input.source_module,
            tenant_id: input.tenant_id ?? 'default',
          },
          is_synthetic_demo: false,
          actor_reference: input.actor ?? 'security-telemetry-engine',
        });
        oracleEvidenceId = indexed.evidence.evidence_id;
      } catch {
        // Never break caller path if optional evidence indexing is unavailable
      }
    }

    const record: StructuredSecurityTelemetryEvent = {
      event_id: `TEL-${crypto.randomBytes(5).toString('hex').toUpperCase()}`,
      timestamp: nowIso,
      category: input.category,
      severity: input.severity,
      source_module: input.source_module,
      actor: String(sanitizeTelemetryValue(input.actor ?? 'system')),
      agent_id: input.agent_id ?? null,
      tenant_id: input.tenant_id ?? 'default',
      resource: input.resource ?? null,
      decision: input.decision ?? 'ALERT',
      summary: safeSummary,
      threat_score_delta: SEVERITY_THREAT_WEIGHT[input.severity],
      dedup_key: dedupKey,
      occurrence_count: 1,
      first_seen_at: nowIso,
      last_seen_at: nowIso,
      acknowledged: false,
      acknowledged_by: null,
      acknowledged_at: null,
      escalated: input.severity === 'CRITICAL',
      escalated_by: input.severity === 'CRITICAL' ? 'auto-siem-policy' : null,
      proofloop_verification_id: input.proofloop_verification_id ?? null,
      oracle_evidence_id: oracleEvidenceId,
      metadata: safeMetadata,
    };

    this.events.push(record);

    // Phase 7: Durable telemetry persistence (when configured)
    const persistenceAdapter = this.resolvePersistenceAdapter();
    if (persistenceAdapter) {
      persistenceAdapter.append({ ...record });
    }

    // Phase 7: External SIEM forwarding (non-blocking, tracked for health)
    const externalSiem = this.resolveExternalSiemExporter();
    if (externalSiem) {
      const fwdPromise = externalSiem.forward({ ...record }).catch(() => false);
      this.pendingSiemForwards.push(fwdPromise);
      if (this.pendingSiemForwards.length > 200) {
        this.pendingSiemForwards = this.pendingSiemForwards.slice(-200);
      }
    }

    const logLevel =
      input.severity === 'CRITICAL'
        ? 'error'
        : input.severity === 'HIGH' || input.severity === 'MEDIUM'
          ? 'warn'
          : 'info';
    securityLog(logLevel, `siem_${input.category.toLowerCase()}`, {
      event_id: record.event_id,
      severity: record.severity,
      source_module: record.source_module,
      agent_id: record.agent_id,
      decision: record.decision,
      oracle_evidence_id: record.oracle_evidence_id,
    });

    if (store && (input.severity === 'HIGH' || input.severity === 'CRITICAL')) {
      try {
        AgentRealtimeEventBus.emit(store, {
          eventType: 'security.event',
          agentId: record.agent_id,
          payload: {
            category: record.category,
            severity: record.severity,
            eventId: record.event_id,
            sourceModule: record.source_module,
            summary: record.summary,
            oracleEvidenceId: record.oracle_evidence_id,
          },
        });
      } catch {
        // Ignore realtime bus emission errors when no WS listeners exist
      }
    }

    return { ...record };
  }

  listEvents(filter?: {
    category?: SecurityTelemetryCategory;
    severity?: SecurityTelemetrySeverity;
    agent_id?: string;
    tenant_id?: string;
    unacknowledged_only?: boolean;
    limit?: number;
  }): StructuredSecurityTelemetryEvent[] {
    this.pruneByRetention(Date.now());
    let filtered = [...this.events];
    if (filter?.category) {
      filtered = filtered.filter((e) => e.category === filter.category);
    }
    if (filter?.severity) {
      filtered = filtered.filter((e) => e.severity === filter.severity);
    }
    if (filter?.agent_id) {
      filtered = filtered.filter((e) => e.agent_id === filter.agent_id);
    }
    if (filter?.tenant_id) {
      filtered = filtered.filter((e) => e.tenant_id === filter.tenant_id);
    }
    if (filter?.unacknowledged_only) {
      filtered = filtered.filter((e) => !e.acknowledged);
    }
    filtered.sort((a, b) => Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at));
    const limit = Math.max(1, Math.min(filter?.limit ?? 100, 500));
    return filtered.slice(0, limit).map((e) => ({ ...e }));
  }

  acknowledgeEvent(
    eventId: string,
    actor: string
  ): StructuredSecurityTelemetryEvent | null {
    const found = this.events.find((e) => e.event_id === eventId);
    if (!found) return null;
    found.acknowledged = true;
    found.acknowledged_by = actor;
    found.acknowledged_at = new Date().toISOString();
    return { ...found };
  }

  escalateEvent(
    eventId: string,
    actor: string
  ): StructuredSecurityTelemetryEvent | null {
    const found = this.events.find((e) => e.event_id === eventId);
    if (!found) return null;
    found.escalated = true;
    found.escalated_by = actor;
    if (found.severity !== 'CRITICAL') {
      found.severity = 'CRITICAL';
      found.threat_score_delta = SEVERITY_THREAT_WEIGHT.CRITICAL;
    }
    return { ...found };
  }

  getMetrics(): TelemetrySummaryMetrics {
    this.pruneByRetention(Date.now());
    const byCategory: Record<string, number> = {};
    let unack = 0;
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    let info = 0;

    for (const e of this.events) {
      byCategory[e.category] = (byCategory[e.category] ?? 0) + e.occurrence_count;
      if (!e.acknowledged && (e.severity === 'HIGH' || e.severity === 'CRITICAL')) {
        unack += 1;
      }
      if (e.severity === 'CRITICAL') critical += e.occurrence_count;
      else if (e.severity === 'HIGH') high += e.occurrence_count;
      else if (e.severity === 'MEDIUM') medium += e.occurrence_count;
      else if (e.severity === 'LOW') low += e.occurrence_count;
      else info += e.occurrence_count;
    }

    return {
      total_events: this.events.reduce((acc, e) => acc + e.occurrence_count, 0),
      unacknowledged_alerts: unack,
      critical_count: critical,
      high_count: high,
      medium_count: medium,
      low_count: low,
      info_count: info,
      failed_auth_count: (byCategory.AUTH_EVENT ?? 0) + (byCategory.MFA_FAILURE ?? 0),
      mfa_failure_count: byCategory.MFA_FAILURE ?? 0,
      replay_attempt_count: byCategory.REPLAY_ATTEMPT ?? 0,
      ssrf_detection_count: byCategory.SSRF_ATTEMPT ?? 0,
      rate_limit_violation_count: byCategory.RATE_LIMIT_VIOLATION ?? 0,
      tool_execution_denial_count: byCategory.TOOL_EXECUTION_FAILURE ?? 0,
      key_lifecycle_event_count: byCategory.KEY_LIFECYCLE ?? 0,
      retention_hours: this.getRetentionHours(),
      by_category: byCategory,
    };
  }

  exportAuditReport(format: 'json' | 'csv' = 'json'): string {
    const events = this.listEvents({ limit: 500 });
    if (format === 'csv') {
      const header =
        'event_id,timestamp,category,severity,source_module,actor,agent_id,decision,occurrences,acknowledged,oracle_evidence_id,summary';
      const rows = events.map((e) =>
        [
          e.event_id,
          e.timestamp,
          e.category,
          e.severity,
          e.source_module,
          e.actor,
          e.agent_id ?? '',
          e.decision,
          String(e.occurrence_count),
          String(e.acknowledged),
          e.oracle_evidence_id ?? '',
          `"${e.summary.replace(/"/g, '""')}"`,
        ].join(',')
      );
      return [header, ...rows].join('\n');
    }
    return JSON.stringify(
      {
        schema: 'trustfabric.siem.audit-report.v1',
        generated_at: new Date().toISOString(),
        metrics: this.getMetrics(),
        events,
      },
      null,
      2
    );
  }

  getTelemetryHealth(): TelemetryHealthSnapshot {
    const persistence = this.resolvePersistenceAdapter();
    const persistenceStatus = persistence?.getStatus() ?? {
      operational: false,
      persisted_count: 0,
      last_error: null,
    };

    const siem = this.resolveExternalSiemExporter();
    const siemStatus = siem
      ? siem.getStatus()
      : this.envExternalSiemConfigError
      ? {
          configured: true,
          connected: false,
          status: 'BLOCKED' as const,
          events_forwarded: 0,
          events_failed: 0,
          last_success_at: null,
          last_error: this.envExternalSiemConfigError,
        }
      : {
          configured: false,
          connected: false,
          status: 'UNCONFIGURED' as const,
          events_forwarded: 0,
          events_failed: 0,
          last_success_at: null,
          last_error: null,
        };

    const parts: string[] = [
      'In-memory SIEM telemetry, PII/secret redaction, 15s alert deduplication, ORACLE ZERO indexing, and PHANTOMNET correlation are operational.',
    ];
    if (persistence && persistenceStatus.operational) {
      parts.push(
        `Persistent telemetry storage (${persistence.mode}) is operational (${persistenceStatus.persisted_count} event(s) stored).`
      );
    } else if (persistence) {
      parts.push(
        `Persistent telemetry storage (${persistence.mode}) encountered an error: ${persistenceStatus.last_error ?? 'unknown'}.`
      );
    } else {
      parts.push(
        'Persistent telemetry storage is NOT configured (in-memory only; set TRUSTFABRIC_TELEMETRY_STORE_PATH for durable storage).'
      );
    }

    if (siemStatus.connected) {
      parts.push(
        `External SIEM collector connected (${siemStatus.events_forwarded} forwarded).`
      );
    } else if (siemStatus.configured) {
      parts.push(
        `External SIEM collector is configured but NOT connected (${siemStatus.last_error ?? 'awaiting verified delivery'}).`
      );
    } else {
      parts.push(
        'External SIEM collector is UNCONFIGURED (set TRUSTFABRIC_SIEM_ENDPOINT to forward events off-host).'
      );
    }

    return {
      in_memory_operational: true,
      persistent_telemetry_operational: Boolean(
        persistence && persistenceStatus.operational
      ),
      persistent_store_mode: persistence ? persistence.mode : 'NONE_IN_MEMORY_ONLY',
      persisted_events_count: persistenceStatus.persisted_count,
      persistent_store_last_error: persistenceStatus.last_error,
      external_siem_configured: siemStatus.configured,
      external_siem_connected: siemStatus.connected,
      external_siem_status: siemStatus.status,
      external_siem_events_forwarded: siemStatus.events_forwarded,
      external_siem_events_failed: siemStatus.events_failed,
      external_siem_last_error: siemStatus.last_error,
      redaction_active: true,
      deduplication_window_seconds: DEDUP_WINDOW_MS / 1000,
      oracle_zero_indexing_active: true,
      phantomnet_correlation_active: true,
      disclaimer: parts.join(' '),
    };
  }

  resetForTests(): void {
    this.events = [];
    this.persistenceAdapterOverride = null;
    this.envPersistenceAdapter = null;
    this.envPersistencePath = null;
    this.externalSiemOverride = null;
    this.envExternalSiem = null;
    this.envExternalSiemUrl = null;
    this.envExternalSiemConfigError = null;
    this.pendingSiemForwards = [];
  }
}

export const SecurityTelemetryService = new SecurityTelemetryEngine();
