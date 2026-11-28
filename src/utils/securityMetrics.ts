import type {
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralOverviewOut,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
} from '../types/api';
import type { AutonomousAgent } from '../types/nexus';

export interface TemporalTelemetryBucket {
  label: string;
  startMs: number;
  endMs: number;
  authorized: number;
  blocked: number;
  anomaly: number;
  liveCount: number;
  syntheticCount: number;
}

export interface TemporalTelemetrySeries {
  hasEvents: boolean;
  buckets: TemporalTelemetryBucket[];
  totalEvents: number;
  totalLive: number;
  totalSynthetic: number;
  totalAuthorized: number;
  totalBlocked: number;
  totalAnomalies: number;
}

interface NormalizedPoint {
  id: string;
  tsMs: number;
  authorized: boolean;
  blocked: boolean;
  anomaly: boolean;
  isSynthetic: boolean;
}

function formatBucketLabel(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

/**
 * Builds chronological telemetry buckets strictly from observed backend events,
 * preserving live vs. synthetic demo provenance and avoiding any hardcoded series.
 */
export function buildTemporalTelemetrySeries(params: {
  unifiedEvents?: UnifiedSecurityEventOut[];
  auditRecords?: AuditRecordOut[];
  incidents?: ThreatIncidentOut[];
  attackRuns?: AttackSimulationRunOut[];
  bucketCount?: number;
}): TemporalTelemetrySeries {
  const bucketCount = Math.max(4, Math.min(12, params.bucketCount ?? 8));
  const points: NormalizedPoint[] = [];
  const seenIds = new Set<string>();

  for (const evt of params.unifiedEvents ?? []) {
    const tsMs = Date.parse(evt.timestamp);
    if (!Number.isFinite(tsMs)) continue;
    const key = `ue:${evt.event_id}`;
    if (seenIds.has(key)) continue;
    seenIds.add(key);

    const outcomeUpper = String(evt.deterministic_decision || '').toUpperCase();
    const sevUpper = String(evt.severity || '').toUpperCase();
    const blocked =
      outcomeUpper === 'DENY' ||
      outcomeUpper === 'CONTAINED' ||
      outcomeUpper === 'FLAGGED';
    const authorized = outcomeUpper === 'ALLOW' || outcomeUpper === 'VERIFIED';
    const anomaly =
      blocked ||
      sevUpper === 'CRITICAL' ||
      sevUpper === 'HIGH' ||
      sevUpper === 'MEDIUM';

    points.push({
      id: key,
      tsMs,
      authorized,
      blocked,
      anomaly,
      isSynthetic: Boolean(evt.is_synthetic_demo),
    });
  }

  // Fallback enrichment if unifiedEvents has not yet hydrated, avoiding duplicate IDs
  if (points.length === 0) {
    for (const rec of params.auditRecords ?? []) {
      const tsMs = Date.parse(rec.created_at);
      if (!Number.isFinite(tsMs)) continue;
      const key = `aud:${rec.id}`;
      if (seenIds.has(key)) continue;
      seenIds.add(key);
      const decUpper = String(rec.decision || '').toUpperCase();
      const sevUpper = String(rec.severity || '').toUpperCase();
      const blocked = decUpper === 'DENY';
      const authorized = decUpper === 'ALLOW';
      const isSynthetic =
        rec.agent_id.startsWith('SIM-AGT-') ||
        (typeof rec.summary === 'string' && /synthetic|sim-|stage 4f/i.test(rec.summary));
      points.push({
        id: key,
        tsMs,
        authorized,
        blocked,
        anomaly: blocked || sevUpper === 'CRITICAL' || sevUpper === 'HIGH' || sevUpper === 'WARNING',
        isSynthetic,
      });
    }

    for (const inc of params.incidents ?? []) {
      const tsMs = Date.parse(inc.created_at);
      if (!Number.isFinite(tsMs)) continue;
      const key = `inc:${inc.incident_id}`;
      if (seenIds.has(key)) continue;
      seenIds.add(key);
      points.push({
        id: key,
        tsMs,
        authorized: false,
        blocked: true,
        anomaly: true,
        isSynthetic: Boolean(inc.is_demo_data) || inc.agent_id.startsWith('SIM-AGT-'),
      });
    }

    for (const run of params.attackRuns ?? []) {
      const tsMs = Date.parse(run.started_at);
      if (!Number.isFinite(tsMs)) continue;
      const key = `run:${run.run_id}`;
      if (seenIds.has(key)) continue;
      seenIds.add(key);
      const blocked = run.authorization_outcome.final_decision !== 'ALLOW';
      points.push({
        id: key,
        tsMs,
        authorized: !blocked,
        blocked,
        anomaly: true,
        isSynthetic: true,
      });
    }
  }

  if (points.length === 0) {
    return {
      hasEvents: false,
      buckets: [],
      totalEvents: 0,
      totalLive: 0,
      totalSynthetic: 0,
      totalAuthorized: 0,
      totalBlocked: 0,
      totalAnomalies: 0,
    };
  }

  points.sort((a, b) => a.tsMs - b.tsMs);
  const minMs = points[0].tsMs;
  const rawMaxMs = points[points.length - 1].tsMs;
  const maxMs = rawMaxMs > minMs ? rawMaxMs : minMs + bucketCount * 60_000;
  const span = maxMs - minMs;
  const step = span / bucketCount;

  const buckets: TemporalTelemetryBucket[] = Array.from(
    { length: bucketCount },
    (_, idx) => {
      const startMs = minMs + idx * step;
      const endMs = idx === bucketCount - 1 ? maxMs : minMs + (idx + 1) * step;
      return {
        label: idx === bucketCount - 1 ? 'Latest' : formatBucketLabel(startMs),
        startMs,
        endMs,
        authorized: 0,
        blocked: 0,
        anomaly: 0,
        liveCount: 0,
        syntheticCount: 0,
      };
    }
  );

  let totalLive = 0;
  let totalSynthetic = 0;
  let totalAuthorized = 0;
  let totalBlocked = 0;
  let totalAnomalies = 0;

  for (const pt of points) {
    const ratio = (pt.tsMs - minMs) / span;
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor(ratio * bucketCount)));
    const b = buckets[idx];
    if (pt.authorized) {
      b.authorized += 1;
      totalAuthorized += 1;
    }
    if (pt.blocked) {
      b.blocked += 1;
      totalBlocked += 1;
    }
    if (pt.anomaly) {
      b.anomaly += 1;
      totalAnomalies += 1;
    }
    if (pt.isSynthetic) {
      b.syntheticCount += 1;
      totalSynthetic += 1;
    } else {
      b.liveCount += 1;
      totalLive += 1;
    }
  }

  return {
    hasEvents: true,
    buckets,
    totalEvents: points.length,
    totalLive,
    totalSynthetic,
    totalAuthorized,
    totalBlocked,
    totalAnomalies,
  };
}

export interface HonestPostureResult {
  score: number | null;
  displayValue: string;
  available: boolean;
  statusLabel: string;
  factors: Array<{ label: string; impact: string }>;
}

/**
 * Computes global security posture directly from verified backend inputs without
 * artificial floors. Returns `score: null` ("N/A") when the gateway is offline
 * or zero agents are available.
 */
export function computeHonestPosture(params: {
  backendConnected: boolean;
  agents: AutonomousAgent[];
  incidents?: ThreatIncidentOut[];
  behavioralOverview?: BehavioralOverviewOut | null;
}): HonestPostureResult {
  if (!params.backendConnected) {
    return {
      score: null,
      displayValue: 'N/A',
      available: false,
      statusLabel: 'Gateway Offline',
      factors: [{ label: 'Telemetry', impact: 'Unavailable (offline)' }],
    };
  }

  if (params.agents.length === 0) {
    return {
      score: null,
      displayValue: 'N/A',
      available: false,
      statusLabel: 'No Entities',
      factors: [{ label: 'Monitored Entities', impact: '0 agents' }],
    };
  }

  const avgTrust = Math.round(
    params.agents.reduce((acc, a) => acc + a.trustScore, 0) / params.agents.length
  );

  const flaggedAgents = params.agents.filter(
    (a) => a.status === 'suspicious' || a.status === 'quarantined'
  ).length;
  const openSevereIncidents = (params.incidents ?? []).filter(
    (i) =>
      i.status !== 'RESOLVED' &&
      i.status !== 'FALSE_POSITIVE' &&
      (i.severity === 'CRITICAL' || i.severity === 'HIGH')
  ).length;
  const confirmedViolations = params.behavioralOverview
    ? params.behavioralOverview.agent_assessments.filter(
        (a) => a.risk.detection_status === 'CONFIRMED_VIOLATION'
      ).length
    : 0;

  const flaggedPenalty = Math.min(24, flaggedAgents * 6);
  const incidentPenalty = Math.min(24, openSevereIncidents * 8);
  const violationPenalty = Math.min(16, confirmedViolations * 8);

  const rawScore = avgTrust - flaggedPenalty - incidentPenalty - violationPenalty;
  const score = Math.max(0, Math.min(100, rawScore));

  const factors: Array<{ label: string; impact: string }> = [
    { label: 'Avg Trust', impact: `${avgTrust}%` },
  ];
  if (flaggedPenalty > 0) {
    factors.push({
      label: `Flagged Agents (${flaggedAgents})`,
      impact: `-${flaggedPenalty}`,
    });
  }
  if (incidentPenalty > 0) {
    factors.push({
      label: `Open High/Crit Incidents (${openSevereIncidents})`,
      impact: `-${incidentPenalty}`,
    });
  }
  if (violationPenalty > 0) {
    factors.push({
      label: `Confirmed Violations (${confirmedViolations})`,
      impact: `-${violationPenalty}`,
    });
  }

  const statusLabel =
    score >= 85
      ? 'Resilient'
      : score >= 65
      ? 'Guarded'
      : score >= 40
      ? 'Elevated Risk'
      : 'Critical Exposure';

  return {
    score,
    displayValue: String(score),
    available: true,
    statusLabel,
    factors,
  };
}
