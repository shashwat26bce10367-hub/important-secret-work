/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type {
  AggregateEventsPayload,
  AggregateEventsResult,
  BaseWorkerRequest,
  BaseWorkerResponse,
  CorrelationGraphPayload,
  CorrelationGraphResult,
  EvidenceIntegrityPayload,
  EvidenceIntegrityResult,
  RiskAnalysisPayload,
  RiskAnalysisResult,
} from './workerTypes';

function executeAggregateEvents(payload: AggregateEventsPayload): AggregateEventsResult {
  const bySeverity: Record<string, number> = {};
  const byAgent: Record<string, number> = {};
  const byResource: Record<string, number> = {};
  const bucketMap = new Map<string, number>();

  for (const ev of payload.events) {
    const sev = (ev.severity || 'UNKNOWN').toUpperCase();
    bySeverity[sev] = (bySeverity[sev] || 0) + 1;

    if (ev.agent_id) {
      byAgent[ev.agent_id] = (byAgent[ev.agent_id] || 0) + 1;
    }
    if (ev.resource_id) {
      byResource[ev.resource_id] = (byResource[ev.resource_id] || 0) + 1;
    }

    const d = new Date(ev.timestamp);
    const timeKey = Number.isNaN(d.getTime())
      ? 'undated'
      : d.toISOString().slice(0, 13) + ':00';
    bucketMap.set(timeKey, (bucketMap.get(timeKey) || 0) + 1);
  }

  const timeBuckets = Array.from(bucketMap.entries())
    .map(([bucket, count]) => ({ bucket, count }))
    .sort((a, b) => a.bucket.localeCompare(b.bucket));

  return {
    totalCount: payload.events.length,
    bySeverity,
    byAgent,
    byResource,
    timeBuckets,
  };
}

function executeCorrelationGraph(payload: CorrelationGraphPayload): CorrelationGraphResult {
  const adjacency = new Map<string, Set<string>>();
  for (const n of payload.nodes) {
    adjacency.set(n.id, new Set());
  }

  for (const link of payload.links) {
    if (!adjacency.has(link.source)) adjacency.set(link.source, new Set());
    if (!adjacency.has(link.target)) adjacency.set(link.target, new Set());
    adjacency.get(link.source)!.add(link.target);
    adjacency.get(link.target)!.add(link.source);
  }

  const visited = new Set<string>();
  const nodeClusters: Record<string, string[]> = {};
  let clusterIndex = 1;

  for (const n of payload.nodes) {
    if (visited.has(n.id)) continue;
    const cluster: string[] = [];
    const queue = [n.id];
    let head = 0;
    visited.add(n.id);

    while (head < queue.length) {
      const curr = queue[head++];
      cluster.push(curr);
      const neighbors = adjacency.get(curr);
      if (neighbors) {
        for (const neighbor of neighbors) {
          if (!visited.has(neighbor)) {
            visited.add(neighbor);
            queue.push(neighbor);
          }
        }
      }
    }

    nodeClusters[`cluster_${clusterIndex}`] = cluster;
    clusterIndex++;
  }

  const isolatedNodeIds = payload.nodes
    .filter((n) => (adjacency.get(n.id)?.size || 0) === 0)
    .map((n) => n.id);

  const n = payload.nodes.length;
  const maxPossibleEdges = n > 1 ? (n * (n - 1)) / 2 : 1;
  const densityScore = Math.min(1, Number((payload.links.length / maxPossibleEdges).toFixed(3)));

  return {
    nodeClusters,
    densityScore,
    isolatedNodeIds,
  };
}

function executeRiskAnalysis(payload: RiskAnalysisPayload): RiskAnalysisResult {
  const actorRiskScores: Record<
    string,
    { riskScore: number; riskTier: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' }
  > = {};
  let totalRisk = 0;

  for (const actor of payload.actors) {
    const violationPenalty = actor.violationCount * 22;
    const confidentialPenalty = actor.confidentialAccessCount * 8;
    const trustDeficit = Math.max(0, 100 - actor.priorTrustScore);
    const score = Math.min(100, Math.round(violationPenalty + confidentialPenalty + trustDeficit * 0.4));

    const riskTier =
      score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 35 ? 'MEDIUM' : 'LOW';

    actorRiskScores[actor.id] = { riskScore: score, riskTier };
    totalRisk += score;
  }

  const averageRisk = payload.actors.length > 0
    ? Number((totalRisk / payload.actors.length).toFixed(1))
    : 0;

  return {
    actorRiskScores,
    averageRisk,
  };
}

import { verifyEvidenceChain } from './canonicalVerification';

function executeEvidenceIntegrity(payload: EvidenceIntegrityPayload): EvidenceIntegrityResult {
  const result = verifyEvidenceChain(payload);
  return {
    ...result,
    authoritative: false,
  };
}

// In worker context, listen to message events
if (typeof self !== 'undefined' && typeof postMessage === 'function') {
  self.onmessage = (event: MessageEvent<BaseWorkerRequest>) => {
    const { id, type, payload } = event.data;
    const start = performance.now();

    try {
      let result: unknown;
      switch (type) {
        case 'AGGREGATE_EVENTS':
          result = executeAggregateEvents(payload as AggregateEventsPayload);
          break;
        case 'CORRELATION_GRAPH':
          result = executeCorrelationGraph(payload as CorrelationGraphPayload);
          break;
        case 'RISK_ANALYSIS':
          result = executeRiskAnalysis(payload as RiskAnalysisPayload);
          break;
        case 'EVIDENCE_INTEGRITY_CHECK':
          result = executeEvidenceIntegrity(payload as EvidenceIntegrityPayload);
          break;
        default:
          throw new Error(`Unsupported worker task type: ${type}`);
      }

      const response: BaseWorkerResponse = {
        id,
        type,
        success: true,
        result,
        durationMs: Number((performance.now() - start).toFixed(2)),
      };
      postMessage(response);
    } catch (err) {
      const response: BaseWorkerResponse = {
        id,
        type,
        success: false,
        error: err instanceof Error ? err.message : String(err),
        durationMs: Number((performance.now() - start).toFixed(2)),
      };
      postMessage(response);
    }
  };
}

// Export synchronous execution functions for deterministic main-thread fallback
export {
  executeAggregateEvents,
  executeCorrelationGraph,
  executeRiskAnalysis,
  executeEvidenceIntegrity,
};
