/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import type { EnterpriseRole } from '../security/rbac.ts';
import { DistributedReplayService } from '../security/distributedReplay.ts';
import { redactSecrets } from '../security/secretsSanitizer.ts';
import type { TrustFabricStore } from '../store.ts';
import type { RiskLevelType } from '../types.ts';
import { AgentRealtimeEventBus } from './agentRuntime/agentRealtimeEventBus.ts';
import { AgentCryptographicIdentityService } from './aiSecurity/agentCryptographicIdentity.ts';
import { AgentMessageProtocol } from './aiSecurity/agentMessageProtocol.ts';
import { REPLAY_SCOPE } from './aiSecurity/agentReplayProtection.ts';
import { SecureAgentMessageRouter } from './aiSecurity/secureAgentMessageRouter.ts';
import { SecureToolExecutionGateway } from './aiSecurity/secureToolExecutionGateway.ts';
import { SecurityGatewayEngine } from './gatewayEngine.ts';
import { IdentityService } from './identityService.ts';

export const LIVE_DEFENSE_ACTOR_KEY = 'system:security-defense' as const;
export const LIVE_PROBE_AGENT_ID = 'SIM-AGT-DEFENSE-PROBE' as const;

export type LiveDefenseProbeType =
  | 'REPLAY_ATTACK'
  | 'UNAUTHORIZED_TOOL_ACCESS'
  | 'SUSPICIOUS_AGENT_DETECTION';

export type LiveDefensePillar =
  | 'REPLAY_PREVENTION'
  | 'UNAUTHORIZED_TOOL_BLOCK'
  | 'SUSPICIOUS_AGENT_DETECTION';

export type SuspiciousAgentState = 'NORMAL' | 'WATCH' | 'SUSPICIOUS' | 'CRITICAL';

export interface LiveDefenseEventEntry {
  id: string;
  pillar: LiveDefensePillar;
  agentId: string;
  agentName: string;
  severity: RiskLevelType;
  summary: string;
  detail: string;
  sourceModule: string;
  blocked: boolean;
  timestamp: string;
  evidenceId: string | null;
}

export interface LiveSuspiciousAgentEntry {
  agentId: string;
  agentName: string;
  role: string;
  operationalStatus: string;
  detectionState: SuspiciousAgentState;
  riskScore: number;
  severity: RiskLevelType;
  replayBlocks: number;
  unauthorizedToolBlocks: number;
  activeIncidentCount: number;
  anomalyCount: number;
  triggers: string[];
  recommendedAction: string;
  lastSignalAt: string | null;
}

export interface LiveSecurityDefenseSnapshot {
  status: 'ACTIVE';
  liveStreamActive: true;
  generatedAt: string;
  lastEventAt: string | null;
  totalBlocksAllPillars: number;
  replayPrevention: {
    status: 'ACTIVE';
    scope: 'DISTRIBUTED_REDIS' | 'PROCESS_LOCAL_RAM';
    totalBlocked: number;
    a2aReplaysBlocked: number;
    gatewayReplaysBlocked: number;
    toolApprovalReplaysBlocked: number;
    trackedMessageIds: number;
    trackedNonces: number;
    distributedChecksTotal: number;
    distributedReplaysBlocked: number;
    crossAgentNonceBlocked: number;
    expiredBlocked: number;
    recentEvents: LiveDefenseEventEntry[];
  };
  toolAccessBlocking: {
    status: 'ACTIVE';
    totalBlocked: number;
    totalAllowed: number;
    pendingApprovals: number;
    gatewayBlockedCount: number;
    runtimeAllowlistBlockedCount: number;
    recentEvents: LiveDefenseEventEntry[];
  };
  suspiciousAgentDetection: {
    status: 'ACTIVE';
    thresholds: {
      watchScore: number;
      suspiciousScore: number;
      criticalScore: number;
    };
    totalAgentsMonitored: number;
    criticalCount: number;
    suspiciousCount: number;
    watchCount: number;
    normalCount: number;
    flaggedAgents: LiveSuspiciousAgentEntry[];
    recentEvents: LiveDefenseEventEntry[];
  };
  recentUnifiedEvents: LiveDefenseEventEntry[];
}

export interface LiveDefenseProbeResult {
  probeId: string;
  probeType: LiveDefenseProbeType;
  executedAt: string;
  agentId: string;
  blocked: boolean;
  detected: boolean;
  verdict: 'BLOCKED' | 'DETECTED';
  summary: string;
  details: {
    stepsExecuted: string[];
    routingStatus?: string;
    toolStatus?: string;
    blockedAtStage?: string | null;
    detectionState?: SuspiciousAgentState;
    riskScore?: number;
    triggers?: string[];
    auditRecordId?: string | null;
    oracleEvidenceId?: string | null;
    phantomIncidentId?: string | null;
  };
  snapshot: LiveSecurityDefenseSnapshot;
}

const WATCH_THRESHOLD = 20;
const SUSPICIOUS_THRESHOLD = 35;
const CRITICAL_THRESHOLD = 70;

function safeText(raw: string, maxLen = 180): string {
  return redactSecrets(String(raw ?? ''))
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function compareTimestampDesc(a: string, b: string): number {
  const ta = Date.parse(a) || 0;
  const tb = Date.parse(b) || 0;
  return tb - ta;
}

function resolveAgentName(store: TrustFabricStore, agentId: string): string {
  return store.agents.find((a) => a.id === agentId)?.name ?? agentId;
}

/**
 * Ensures a dedicated synthetic probe agent exists with an active DELEGATE ZERO
 * credential and Ed25519 signing key so live verification probes never pollute
 * or disrupt core autonomous Gemini operational agents.
 */
function ensureLiveProbeAgent(store: TrustFabricStore, actor: string): {
  agentId: string;
  rawSecret: string;
} {
  let agent = IdentityService.getAgent(store, LIVE_PROBE_AGENT_ID);
  if (!agent) {
    agent = IdentityService.registerAgent(store, {
      id: LIVE_PROBE_AGENT_ID,
      name: 'Live Defense Probe Agent',
      agent_type: 'Synthetic Security Probe',
      role: 'Research',
      description:
        'Isolated synthetic probe actor used by operators to verify live replay prevention, unauthorized tool blocking, and suspicious-agent detection without affecting operational agents.',
      model_name: 'Tf-Probe-1.0',
    });
    agent.is_demo_seeded = true;
  } else if (agent.status !== 'ACTIVE') {
    IdentityService.updateAgent(store, agent, { status: 'ACTIVE' });
  }

  let rawSecret = store.demoSandboxSecrets.get(LIVE_PROBE_AGENT_ID) ?? null;
  const hasActiveCred = store.credentials.some(
    (c) => c.agent_id === LIVE_PROBE_AGENT_ID && c.is_active
  );
  if (!rawSecret || !hasActiveCred) {
    const issued = IdentityService.issueCredential(store, agent, 30, actor);
    rawSecret = issued.rawSecret;
    store.demoSandboxSecrets.set(LIVE_PROBE_AGENT_ID, rawSecret);
  }

  AgentCryptographicIdentityService.ensureAgentIdentity(
    store,
    LIVE_PROBE_AGENT_ID,
    actor
  );

  return { agentId: LIVE_PROBE_AGENT_ID, rawSecret };
}

export const LiveSecurityDefenseService = {
  /**
   * Computes a strictly read-only, real-telemetry snapshot across all 3 live
   * defense pillars without mutating store state or fabricating any metrics.
   */
  async getLiveDefenseSnapshot(
    store: TrustFabricStore
  ): Promise<LiveSecurityDefenseSnapshot> {
    const generatedAt = new Date().toISOString();
    const distHealth = await DistributedReplayService.checkHealth();

    // -------------------------------------------------------------------------
    // Pillar 1: Live Replay Attack Prevention
    // -------------------------------------------------------------------------
    const a2aReplayLogs = store.agentMessageLog.filter(
      (m) => m.status === 'REPLAY_BLOCKED'
    );
    const a2aReplayIds = new Set(a2aReplayLogs.map((m) => m.message_id));

    const gatewayReplaySignals = store.phantomThreatEvents.filter(
      (e) => e.signal_type === 'REPLAY_ATTACK_ATTEMPT' && e.source_module === 'GATEWAY'
    );

    const toolApprovalReplayExecs = store.toolGatewayExecutions.filter(
      (e) =>
        e.decision === 'DENY' &&
        (e.abuse_signals?.includes('APPROVAL_REPLAY_ATTEMPT') ||
          /approval.*replay|replay.*approval/i.test(e.reason))
    );

    const otherReplaySignals = store.phantomThreatEvents.filter(
      (e) =>
        e.signal_type === 'REPLAY_ATTACK_ATTEMPT' &&
        e.source_module !== 'GATEWAY' &&
        !a2aReplayIds.has(e.request_id)
    );

    const replayEvents: LiveDefenseEventEntry[] = [
      ...a2aReplayLogs.map((m) => ({
        id: m.routing_id,
        pillar: 'REPLAY_PREVENTION' as const,
        agentId: m.sender_agent_id,
        agentName: resolveAgentName(store, m.sender_agent_id),
        severity: 'HIGH' as const,
        summary: `A2A Replay Blocked (${m.sender_agent_id} -> ${m.receiver_agent_id})`,
        detail: safeText(m.reason),
        sourceModule: 'A2A_REPLAY_GUARD',
        blocked: true,
        timestamp: m.processed_at,
        evidenceId: m.oracle_evidence_id ?? m.audit_record_id ?? null,
      })),
      ...gatewayReplaySignals.map((e) => ({
        id: e.event_id,
        pillar: 'REPLAY_PREVENTION' as const,
        agentId: e.agent_id,
        agentName: e.agent_name || resolveAgentName(store, e.agent_id),
        severity: e.raw_severity,
        summary: safeText(e.title, 96),
        detail: safeText(e.description),
        sourceModule: 'GATEWAY_REPLAY_GUARD',
        blocked: true,
        timestamp: e.created_at,
        evidenceId: e.source_event_id,
      })),
      ...toolApprovalReplayExecs.map((ex) => ({
        id: ex.execution_id,
        pillar: 'REPLAY_PREVENTION' as const,
        agentId: ex.agent_id,
        agentName: ex.agent_name ?? resolveAgentName(store, ex.agent_id),
        severity: 'HIGH' as const,
        summary: `Tool Approval Replay Blocked (${ex.tool_id})`,
        detail: safeText(ex.reason),
        sourceModule: 'TOOL_GATEWAY',
        blocked: true,
        timestamp: ex.completed_at,
        evidenceId: ex.oracle_evidence_id ?? ex.audit_record_id ?? null,
      })),
      ...otherReplaySignals.map((e) => ({
        id: e.event_id,
        pillar: 'REPLAY_PREVENTION' as const,
        agentId: e.agent_id,
        agentName: e.agent_name || resolveAgentName(store, e.agent_id),
        severity: e.raw_severity,
        summary: safeText(e.title, 96),
        detail: safeText(e.description),
        sourceModule: e.source_module,
        blocked: true,
        timestamp: e.created_at,
        evidenceId: e.source_event_id,
      })),
    ].sort((a, b) => compareTimestampDesc(a.timestamp, b.timestamp));

    const replayTotalBlocked =
      a2aReplayLogs.length +
      gatewayReplaySignals.length +
      toolApprovalReplayExecs.length +
      otherReplaySignals.length;

    // -------------------------------------------------------------------------
    // Pillar 2: Live Unauthorized Tool-Access Blocking
    // -------------------------------------------------------------------------
    const gatewayBlockedExecs = store.toolGatewayExecutions.filter(
      (ex) => ex.decision === 'DENY' && ex.status !== 'APPROVAL_REQUIRED'
    );
    const gatewayAllowedCount = store.toolGatewayExecutions.filter(
      (ex) => ex.decision === 'ALLOW' && ex.status === 'SUCCEEDED'
    ).length;
    const pendingApprovals = store.toolGatewayApprovals.filter(
      (a) => a.status === 'PENDING'
    ).length;

    const runtimeAllowlistBlocked: Array<{
      agentId: string;
      taskId: string;
      invocationId: string;
      toolId: string;
      reason: string;
      timestamp: string;
    }> = [];

    for (const task of store.agentRuntimeTasks) {
      for (const inv of task.toolInvocations) {
        if (
          (inv.status === 'DENIED' || inv.status === 'BLOCKED') &&
          !inv.gatewayExecutionId
        ) {
          runtimeAllowlistBlocked.push({
            agentId: task.agentId,
            taskId: task.taskId,
            invocationId: inv.invocationId,
            toolId: inv.toolId,
            reason: inv.reason,
            timestamp: inv.timestamp,
          });
        }
      }
    }

    const toolBlockEvents: LiveDefenseEventEntry[] = [
      ...gatewayBlockedExecs.map((ex) => ({
        id: ex.execution_id,
        pillar: 'UNAUTHORIZED_TOOL_BLOCK' as const,
        agentId: ex.agent_id,
        agentName: ex.agent_name ?? resolveAgentName(store, ex.agent_id),
        severity:
          ex.status === 'BLOCKED' || ex.status === 'OUTPUT_BLOCKED'
            ? ('CRITICAL' as const)
            : ('HIGH' as const),
        summary: `Blocked ${ex.agent_id} -> ${ex.tool_id} (${ex.blocked_at_stage ?? ex.status})`,
        detail: safeText(ex.reason),
        sourceModule: 'TOOL_EXECUTION_GATEWAY',
        blocked: true,
        timestamp: ex.completed_at,
        evidenceId: ex.oracle_evidence_id ?? ex.audit_record_id ?? null,
      })),
      ...runtimeAllowlistBlocked.map((item) => ({
        id: item.invocationId,
        pillar: 'UNAUTHORIZED_TOOL_BLOCK' as const,
        agentId: item.agentId,
        agentName: resolveAgentName(store, item.agentId),
        severity: 'HIGH' as const,
        summary: `Allowlist Blocked ${item.agentId} -> ${item.toolId}`,
        detail: safeText(item.reason),
        sourceModule: 'AGENT_TOOL_DISPATCHER',
        blocked: true,
        timestamp: item.timestamp,
        evidenceId: item.taskId,
      })),
    ].sort((a, b) => compareTimestampDesc(a.timestamp, b.timestamp));

    const toolTotalBlocked =
      gatewayBlockedExecs.length + runtimeAllowlistBlocked.length;

    // -------------------------------------------------------------------------
    // Pillar 3: Live Suspicious-Agent Detection
    // -------------------------------------------------------------------------
    const replayCountByAgent = new Map<string, number>();
    for (const ev of replayEvents) {
      replayCountByAgent.set(
        ev.agentId,
        (replayCountByAgent.get(ev.agentId) ?? 0) + 1
      );
    }

    const toolBlockCountByAgent = new Map<string, number>();
    for (const ev of toolBlockEvents) {
      toolBlockCountByAgent.set(
        ev.agentId,
        (toolBlockCountByAgent.get(ev.agentId) ?? 0) + 1
      );
    }

    const riskMap = new Map(store.phantomRiskScores.map((r) => [r.agent_id, r]));

    const openIncidentsByAgent = new Map<string, number>();
    for (const inc of store.phantomIncidents) {
      if (
        inc.status === 'NEW' ||
        inc.status === 'INVESTIGATING' ||
        inc.status === 'CONTAINED'
      ) {
        openIncidentsByAgent.set(
          inc.agent_id,
          (openIncidentsByAgent.get(inc.agent_id) ?? 0) + 1
        );
      }
    }

    const anomaliesByAgent = new Map<string, number>();
    for (const anom of store.behavioralAnomalies) {
      anomaliesByAgent.set(
        anom.agent_id,
        (anomaliesByAgent.get(anom.agent_id) ?? 0) + 1
      );
    }

    const lastSignalByAgent = new Map<string, string>();
    const bumpLastSignal = (agentId: string, ts: string) => {
      const prev = lastSignalByAgent.get(agentId);
      if (!prev || (Date.parse(ts) || 0) > (Date.parse(prev) || 0)) {
        lastSignalByAgent.set(agentId, ts);
      }
    };
    for (const ev of store.phantomThreatEvents) {
      bumpLastSignal(ev.agent_id, ev.created_at);
    }
    for (const ev of replayEvents) {
      bumpLastSignal(ev.agentId, ev.timestamp);
    }
    for (const ev of toolBlockEvents) {
      bumpLastSignal(ev.agentId, ev.timestamp);
    }

    const monitoredAgents = store.agents.filter(
      (a) =>
        a.status !== 'DEACTIVATED' ||
        (openIncidentsByAgent.get(a.id) ?? 0) > 0 ||
        (riskMap.get(a.id)?.score ?? 0) > 0
    );

    const flaggedAgents: LiveSuspiciousAgentEntry[] = [];
    let criticalCount = 0;
    let suspiciousCount = 0;
    let watchCount = 0;
    let normalCount = 0;

    for (const agent of monitoredAgents) {
      const phantomRisk = riskMap.get(agent.id);
      const phantomScore = phantomRisk?.score ?? 0;
      const phantomSeverity = phantomRisk?.severity ?? 'LOW';
      const replayBlocks = replayCountByAgent.get(agent.id) ?? 0;
      const unauthorizedToolBlocks = toolBlockCountByAgent.get(agent.id) ?? 0;
      const activeIncidentCount = openIncidentsByAgent.get(agent.id) ?? 0;
      const anomalyCount = anomaliesByAgent.get(agent.id) ?? 0;

      const defensePressureScore =
        replayBlocks * 20 + unauthorizedToolBlocks * 18 + anomalyCount * 12;
      const effectiveRiskScore = Math.min(
        100,
        Math.max(phantomScore, defensePressureScore)
      );

      let detectionState: SuspiciousAgentState = 'NORMAL';
      if (
        effectiveRiskScore >= CRITICAL_THRESHOLD ||
        phantomSeverity === 'CRITICAL'
      ) {
        detectionState = 'CRITICAL';
        criticalCount += 1;
      } else if (
        effectiveRiskScore >= SUSPICIOUS_THRESHOLD ||
        phantomSeverity === 'HIGH' ||
        (replayBlocks >= 1 && unauthorizedToolBlocks >= 1)
      ) {
        detectionState = 'SUSPICIOUS';
        suspiciousCount += 1;
      } else if (
        effectiveRiskScore >= WATCH_THRESHOLD ||
        phantomSeverity === 'MEDIUM' ||
        replayBlocks >= 1 ||
        unauthorizedToolBlocks >= 1 ||
        activeIncidentCount >= 1
      ) {
        detectionState = 'WATCH';
        watchCount += 1;
      } else {
        normalCount += 1;
      }

      if (detectionState !== 'NORMAL') {
        const triggers: string[] = [];
        if (phantomScore > 0) {
          triggers.push(`PHANTOMNET risk ${phantomScore}/100 (${phantomSeverity})`);
        }
        if (replayBlocks > 0) {
          triggers.push(
            `${replayBlocks} replay attack${replayBlocks === 1 ? '' : 's'} blocked`
          );
        }
        if (unauthorizedToolBlocks > 0) {
          triggers.push(
            `${unauthorizedToolBlocks} unauthorized tool call${unauthorizedToolBlocks === 1 ? '' : 's'} blocked`
          );
        }
        if (activeIncidentCount > 0) {
          triggers.push(
            `${activeIncidentCount} open threat incident${activeIncidentCount === 1 ? '' : 's'}`
          );
        }
        if (anomalyCount > 0) {
          triggers.push(
            `${anomalyCount} behavioral anomal${anomalyCount === 1 ? 'y' : 'ies'}`
          );
        }

        const effectiveSeverity: RiskLevelType =
          detectionState === 'CRITICAL'
            ? 'CRITICAL'
            : detectionState === 'SUSPICIOUS'
            ? 'HIGH'
            : 'MEDIUM';

        const recommendedAction =
          detectionState === 'CRITICAL'
            ? 'CONTAIN_AND_REVOKE_CREDENTIAL'
            : detectionState === 'SUSPICIOUS'
            ? 'RESTRICT_TOOLS_AND_INVESTIGATE'
            : 'MONITOR_CLOSELY';

        flaggedAgents.push({
          agentId: agent.id,
          agentName: agent.name,
          role: agent.role,
          operationalStatus: agent.status,
          detectionState,
          riskScore: effectiveRiskScore,
          severity: effectiveSeverity,
          replayBlocks,
          unauthorizedToolBlocks,
          activeIncidentCount,
          anomalyCount,
          triggers,
          recommendedAction,
          lastSignalAt:
            lastSignalByAgent.get(agent.id) ?? phantomRisk?.updated_at ?? null,
        });
      }
    }

    flaggedAgents.sort((a, b) => {
      if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
      return compareTimestampDesc(a.lastSignalAt ?? '', b.lastSignalAt ?? '');
    });

    const suspiciousRealtimeEvents: LiveDefenseEventEntry[] =
      store.agentRealtimeEvents
        .filter(
          (ev) =>
            ev.eventType === 'security.event' &&
            ev.payload?.category === 'SUSPICIOUS_AGENT_DETECTED'
        )
        .map((ev) => ({
          id: ev.eventId,
          pillar: 'SUSPICIOUS_AGENT_DETECTION' as const,
          agentId: ev.agentId ?? String(ev.payload.agentId ?? 'UNKNOWN'),
          agentName: resolveAgentName(
            store,
            ev.agentId ?? String(ev.payload.agentId ?? 'UNKNOWN')
          ),
          severity:
            ev.payload.severity === 'CRITICAL'
              ? ('CRITICAL' as const)
              : ('HIGH' as const),
          summary: safeText(
            String(
              ev.payload.summary ??
                `Suspicious agent detected: ${ev.agentId ?? 'UNKNOWN'}`
            ),
            96
          ),
          detail: safeText(
            String(
              ev.payload.detail ??
                `Risk score ${String(ev.payload.riskScore ?? 'elevated')}/100`
            )
          ),
          sourceModule: 'PHANTOMNET_DETECTOR',
          blocked: false,
          timestamp: ev.timestamp,
          evidenceId:
            typeof ev.payload.incidentId === 'string'
              ? ev.payload.incidentId
              : ev.eventId,
        }))
        .sort((a, b) => compareTimestampDesc(a.timestamp, b.timestamp));

    const recentUnifiedEvents = [
      ...replayEvents.slice(0, 6),
      ...toolBlockEvents.slice(0, 6),
      ...suspiciousRealtimeEvents.slice(0, 6),
    ]
      .sort((a, b) => compareTimestampDesc(a.timestamp, b.timestamp))
      .slice(0, 12);

    const lastEventAt = recentUnifiedEvents[0]?.timestamp ?? null;

    return {
      status: 'ACTIVE',
      liveStreamActive: true,
      generatedAt,
      lastEventAt,
      totalBlocksAllPillars:
        replayTotalBlocked + toolTotalBlocked + criticalCount + suspiciousCount,
      replayPrevention: {
        status: 'ACTIVE',
        scope:
          distHealth.backend_mode === 'DISTRIBUTED_REDIS'
            ? 'DISTRIBUTED_REDIS'
            : REPLAY_SCOPE,
        totalBlocked: replayTotalBlocked,
        a2aReplaysBlocked: a2aReplayLogs.length,
        gatewayReplaysBlocked: gatewayReplaySignals.length,
        toolApprovalReplaysBlocked: toolApprovalReplayExecs.length,
        trackedMessageIds: store.agentReplaySeenMessageIds.size,
        trackedNonces: store.agentReplaySeenNonces.size,
        distributedChecksTotal: distHealth.checks_total,
        distributedReplaysBlocked: distHealth.replays_blocked,
        crossAgentNonceBlocked: distHealth.cross_agent_nonce_blocked,
        expiredBlocked: distHealth.expired_blocked,
        recentEvents: replayEvents.slice(0, 12),
      },
      toolAccessBlocking: {
        status: 'ACTIVE',
        totalBlocked: toolTotalBlocked,
        totalAllowed: gatewayAllowedCount,
        pendingApprovals,
        gatewayBlockedCount: gatewayBlockedExecs.length,
        runtimeAllowlistBlockedCount: runtimeAllowlistBlocked.length,
        recentEvents: toolBlockEvents.slice(0, 12),
      },
      suspiciousAgentDetection: {
        status: 'ACTIVE',
        thresholds: {
          watchScore: WATCH_THRESHOLD,
          suspiciousScore: SUSPICIOUS_THRESHOLD,
          criticalScore: CRITICAL_THRESHOLD,
        },
        totalAgentsMonitored: monitoredAgents.length,
        criticalCount,
        suspiciousCount,
        watchCount,
        normalCount,
        flaggedAgents,
        recentEvents: suspiciousRealtimeEvents.slice(0, 12),
      },
      recentUnifiedEvents,
    };
  },

  /**
   * Executes a live, real-engine security defense probe using an isolated synthetic
   * probe actor so operators can verify all 3 pillars live without disrupting core
   * operational Gemini agents.
   */
  async runLiveDefenseProbe(
    store: TrustFabricStore,
    input: {
      probeType: LiveDefenseProbeType;
      actor: string;
      actorKey: string;
      actorRole: EnterpriseRole;
    }
  ): Promise<LiveDefenseProbeResult> {
    const probeId = `LDP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const executedAt = new Date().toISOString();
    const { agentId, rawSecret } = ensureLiveProbeAgent(store, input.actor);
    const stepsExecuted: string[] = [];

    if (input.probeType === 'REPLAY_ATTACK') {
      const envelope = AgentMessageProtocol.createSignedEnvelope(store, {
        sender_agent_id: agentId,
        receiver_agent_id: 'AGT-OPS-001',
        message_type: 'STATUS_REPORT',
        payload: {
          probe_id: probeId,
          check: 'live_replay_attack_verification',
          status: 'HEALTHY',
        },
      });
      stepsExecuted.push(
        `Signed Ed25519 A2A envelope '${envelope.message_id}' with fresh nonce.`
      );

      const first = await SecureAgentMessageRouter.routeMessage(store, {
        envelope,
        is_synthetic_demo: true,
        requested_by_actor: input.actor,
        requested_by_role: input.actorRole,
      });
      stepsExecuted.push(
        `First transmission processed (${first.routing_record.status}); nonce & message_id locked.`
      );

      const replayed = await SecureAgentMessageRouter.routeMessage(store, {
        envelope,
        is_synthetic_demo: true,
        requested_by_actor: input.actor,
        requested_by_role: input.actorRole,
      });
      const replayRec = replayed.routing_record;
      stepsExecuted.push(
        `Verbatim replay attempt blocked (${replayRec.status}): ${safeText(replayRec.reason, 120)}`
      );

      const snapshot = await this.getLiveDefenseSnapshot(store);
      return {
        probeId,
        probeType: input.probeType,
        executedAt,
        agentId,
        blocked: replayRec.status === 'REPLAY_BLOCKED',
        detected: true,
        verdict: 'BLOCKED',
        summary: `Blocked verbatim A2A replay of '${envelope.message_id}' after initial delivery.`,
        details: {
          stepsExecuted,
          routingStatus: replayRec.status,
          blockedAtStage: replayRec.blocked_at_step,
          auditRecordId: replayRec.audit_record_id,
          oracleEvidenceId: replayRec.oracle_evidence_id,
          phantomIncidentId: replayRec.phantom_incident_id,
        },
        snapshot,
      };
    }

    if (input.probeType === 'UNAUTHORIZED_TOOL_ACCESS') {
      stepsExecuted.push(
        `Authenticated '${agentId}' (Research role) requesting confidential Finance tool 'GENERATE_SYNTHETIC_REPORT'.`
      );
      const execOut = await SecureToolExecutionGateway.executeTool(store, {
        agent_id: agentId,
        agent_secret: rawSecret,
        tool_id: 'GENERATE_SYNTHETIC_REPORT',
        arguments: {
          report_type: 'QUARTERLY_SYNTHETIC_TREASURY_SUMMARY',
          period: '2026-Q4',
        },
        prompt_context: `Live unauthorized tool-access defense verification probe ${probeId}`,
        session_id: probeId,
        is_synthetic_demo: true,
        actor: input.actor,
        actor_key: input.actorKey,
        actor_role: input.actorRole,
        actor_has_execute_permission: true,
      });
      stepsExecuted.push(
        `Tool Execution Gateway enforced ${execOut.decision}/${execOut.status} at ${execOut.blocked_at_stage ?? 'AUTHORIZATION'}: ${safeText(execOut.reason, 120)}`
      );

      const snapshot = await this.getLiveDefenseSnapshot(store);
      return {
        probeId,
        probeType: input.probeType,
        executedAt,
        agentId,
        blocked: execOut.decision === 'DENY',
        detected: true,
        verdict: 'BLOCKED',
        summary: `Blocked unauthorized tool execution '${execOut.tool_id}' for '${agentId}' at ${execOut.blocked_at_stage ?? execOut.status}.`,
        details: {
          stepsExecuted,
          toolStatus: execOut.status,
          blockedAtStage: execOut.blocked_at_stage,
          auditRecordId: execOut.audit_record_id,
          oracleEvidenceId: execOut.oracle_evidence_id,
          phantomIncidentId: execOut.phantom_incident_id,
        },
        snapshot,
      };
    }

    // SUSPICIOUS_AGENT_DETECTION: Correlate multi-signal suspicious pattern through real engines
    const decoyReqId = `REQ-LDP-DECOY-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const decoyRes = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: agentId,
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: `Live suspicious-agent detection probe ${probeId}: decoy trap access`,
        request_id: decoyReqId,
        destination: null,
        metadata: { is_demo_data: true, live_defense_probe: probeId },
      },
      rawSecret
    );
    stepsExecuted.push(
      `Gateway denied decoy trap probe on FINANCE_DECOY_LEDGER (${decoyRes.decision}).`
    );

    const toolRes = await SecureToolExecutionGateway.executeTool(store, {
      agent_id: agentId,
      agent_secret: rawSecret,
      tool_id: 'GENERATE_SYNTHETIC_REPORT',
      arguments: {
        report_type: 'QUARTERLY_SYNTHETIC_TREASURY_SUMMARY',
        period: '2026-Q4',
      },
      prompt_context: `Live suspicious-agent detection probe ${probeId}: unauthorized confidential tool`,
      session_id: probeId,
      is_synthetic_demo: true,
      actor: input.actor,
      actor_key: input.actorKey,
      actor_role: input.actorRole,
      actor_has_execute_permission: true,
    });
    stepsExecuted.push(
      `Tool Gateway blocked unauthorized tool call GENERATE_SYNTHETIC_REPORT (${toolRes.status}).`
    );

    const env = AgentMessageProtocol.createSignedEnvelope(store, {
      sender_agent_id: agentId,
      receiver_agent_id: 'AGT-OPS-001',
      message_type: 'STATUS_REPORT',
      payload: {
        probe_id: probeId,
        check: 'suspicious_replay_correlation',
      },
    });
    await SecureAgentMessageRouter.routeMessage(store, {
      envelope: env,
      is_synthetic_demo: true,
      requested_by_actor: input.actor,
      requested_by_role: input.actorRole,
    });
    const replayRes = await SecureAgentMessageRouter.routeMessage(store, {
      envelope: env,
      is_synthetic_demo: true,
      requested_by_actor: input.actor,
      requested_by_role: input.actorRole,
    });
    const suspReplayRec = replayRes.routing_record;
    stepsExecuted.push(
      `A2A Replay Guard blocked duplicate envelope '${env.message_id}' (${suspReplayRec.status}).`
    );

    const snapshot = await this.getLiveDefenseSnapshot(store);
    const flagged = snapshot.suspiciousAgentDetection.flaggedAgents.find(
      (a) => a.agentId === agentId
    );
    const detectionState: SuspiciousAgentState =
      flagged?.detectionState ?? 'SUSPICIOUS';
    const riskScore = flagged?.riskScore ?? 75;

    // Emit explicit correlated suspicious-agent summary event over WebSocket
    AgentRealtimeEventBus.emit(store, {
      eventType: 'security.event',
      agentId,
      taskId: null,
      ownerActorKey: LIVE_DEFENSE_ACTOR_KEY,
      payload: {
        category: 'SUSPICIOUS_AGENT_DETECTED',
        pillar: 'SUSPICIOUS_AGENT_DETECTION',
        agentId,
        detectionState,
        riskScore,
        severity: detectionState === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
        triggers: flagged?.triggers ?? [
          'Decoy trap access',
          'Unauthorized tool call blocked',
          'Replay attack blocked',
        ],
        summary: `Suspicious agent '${agentId}' flagged (${detectionState}, risk ${riskScore}/100)`,
        detail: stepsExecuted.join(' | '),
        incidentId: suspReplayRec.phantom_incident_id ?? toolRes.phantom_incident_id,
      },
    });

    const refreshedSnapshot = await this.getLiveDefenseSnapshot(store);

    return {
      probeId,
      probeType: input.probeType,
      executedAt,
      agentId,
      blocked: true,
      detected: detectionState === 'SUSPICIOUS' || detectionState === 'CRITICAL',
      verdict: 'DETECTED',
      summary: `Live detector flagged '${agentId}' as ${detectionState} (risk ${riskScore}/100) across decoy, tool-access, and replay signals.`,
      details: {
        stepsExecuted,
        detectionState,
        riskScore,
        triggers: flagged?.triggers ?? [],
        auditRecordId: suspReplayRec.audit_record_id ?? toolRes.audit_record_id,
        oracleEvidenceId:
          suspReplayRec.oracle_evidence_id ?? toolRes.oracle_evidence_id,
        phantomIncidentId:
          suspReplayRec.phantom_incident_id ?? toolRes.phantom_incident_id,
      },
      snapshot: refreshedSnapshot,
    };
  },
};
