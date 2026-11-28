import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type {
  E2eCausalEvidenceNode,
  E2eEvidenceAnomaly,
  E2eEvidenceCompletenessReport,
  E2eLifecycleStageName,
} from '../../types.ts';
import {
  E2E_LIFECYCLE_STAGES,
  type E2eTransactionContext,
} from './trustTransactionRegistry.ts';

function stageOrderIndex(stage: E2eLifecycleStageName): number {
  return E2E_LIFECYCLE_STAGES.indexOf(stage);
}

function generateEvidenceNodeId(stage: E2eLifecycleStageName, seq: number): string {
  const suffix = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `EVD-5D-${stage.slice(0, 3)}-${String(seq).padStart(2, '0')}-${suffix}`;
}

export const TrustEvidenceCollector = {
  appendEvidenceNode(
    ctx: E2eTransactionContext,
    input: {
      evidence_id?: string;
      transaction_id?: string;
      stage: E2eLifecycleStageName;
      source_module: string;
      event_type: string;
      timestamp?: string;
      provenance?: E2eCausalEvidenceNode['provenance'];
      parent_evidence_id?: string | null;
      integrity_digest?: string | null;
      source_record_id?: string | null;
      request_id?: string | null;
      summary: string;
    }
  ): E2eCausalEvidenceNode {
    const seq = ctx.evidenceNodes.length + 1;
    const timestamp = input.timestamp ?? new Date().toISOString();
    const evidenceId =
      input.evidence_id ?? generateEvidenceNodeId(input.stage, seq);
    const parentId =
      input.parent_evidence_id !== undefined
        ? input.parent_evidence_id
        : ctx.lastEvidenceNodeId;

    const digest =
      input.integrity_digest !== undefined
        ? input.integrity_digest
        : sha256Hex(
            canonicalJsonStringify({
              evidence_id: evidenceId,
              transaction_id:
                input.transaction_id ?? ctx.record.transaction_id,
              stage: input.stage,
              source_module: input.source_module,
              event_type: input.event_type,
              source_record_id: input.source_record_id ?? null,
              request_id: input.request_id ?? null,
              timestamp,
            })
          );

    const node: E2eCausalEvidenceNode = {
      evidence_id: evidenceId,
      transaction_id: input.transaction_id ?? ctx.record.transaction_id,
      stage: input.stage,
      source_module: input.source_module,
      event_type: input.event_type,
      timestamp,
      provenance: input.provenance ?? 'SYNTHETIC_E2E',
      parent_evidence_id: parentId,
      integrity_digest: digest,
      source_record_id: input.source_record_id ?? null,
      request_id: input.request_id ?? null,
      summary: input.summary,
    };

    ctx.evidenceNodes.push(node);
    ctx.lastEvidenceNodeId = node.evidence_id;
    if (!ctx.record.stages[input.stage].evidence_ids.includes(node.evidence_id)) {
      ctx.record.stages[input.stage].evidence_ids.push(node.evidence_id);
    }
    return node;
  },

  appendTimelineEvent(
    ctx: E2eTransactionContext,
    input: {
      stage: E2eLifecycleStageName;
      module: string;
      title: string;
      detail: string;
      status: 'SUCCESS' | 'BLOCKED' | 'FAILED' | 'PENDING' | 'SKIPPED' | 'UNAVAILABLE';
      duration_ms: number;
      evidence_id?: string | null;
      source_record_id?: string | null;
      timestamp?: string;
    }
  ): void {
    const seq = ctx.record.timeline.length + 1;
    const ts = input.timestamp ?? new Date().toISOString();
    ctx.record.timeline.push({
      event_id: `TL-5D-${String(seq).padStart(2, '0')}-${crypto
        .randomBytes(2)
        .toString('hex')
        .toUpperCase()}`,
      transaction_id: ctx.record.transaction_id,
      sequence: seq,
      stage: input.stage,
      module: input.module,
      title: input.title,
      detail: input.detail,
      status: input.status,
      timestamp: ts,
      duration_ms: Math.max(0, Math.round(input.duration_ms)),
      evidence_id: input.evidence_id ?? null,
      source_record_id: input.source_record_id ?? null,
      provenance: 'SYNTHETIC_E2E',
    });
  },

  /**
   * Evaluates transaction correlation and causal evidence graph completeness.
   * Never silently repairs invalid or missing links.
   */
  evaluateCompleteness(
    ctx: E2eTransactionContext
  ): E2eEvidenceCompletenessReport {
    const evaluatedAt = new Date().toISOString();
    const txnId = ctx.record.transaction_id;
    const nodes = ctx.evidenceNodes;
    const anomalies: E2eEvidenceAnomaly[] = [];

    const nodeById = new Map<string, E2eCausalEvidenceNode>();
    const seenIds = new Set<string>();
    const seenSourceKeys = new Set<string>();

    // 1. Check node-level invariants: duplicate IDs, duplicate source artifacts, transaction IDs, provenance
    for (const node of nodes) {
      if (seenIds.has(node.evidence_id)) {
        anomalies.push({
          anomaly_type: 'DUPLICATE_EVIDENCE',
          severity: 'HIGH',
          stage: node.stage,
          evidence_id: node.evidence_id,
          detail: `Duplicate evidence_id '${node.evidence_id}' detected in causal evidence graph.`,
        });
      } else {
        seenIds.add(node.evidence_id);
        nodeById.set(node.evidence_id, node);
      }

      if (node.source_record_id) {
        const compositeKey = `${node.stage}::${node.source_module}::${node.event_type}::${node.source_record_id}`;
        if (seenSourceKeys.has(compositeKey)) {
          anomalies.push({
            anomaly_type: 'DUPLICATE_EVIDENCE',
            severity: 'HIGH',
            stage: node.stage,
            evidence_id: node.evidence_id,
            detail: `Duplicate evidence artifact '${node.source_record_id}' (${node.source_module}/${node.event_type}) attached more than once in stage '${node.stage}'.`,
          });
        } else {
          seenSourceKeys.add(compositeKey);
        }
      }

      if (node.transaction_id !== txnId) {
        anomalies.push({
          anomaly_type: 'INCORRECT_TRANSACTION_ID',
          severity: 'CRITICAL',
          stage: node.stage,
          evidence_id: node.evidence_id,
          detail: `Evidence node '${node.evidence_id}' carries transaction_id '${node.transaction_id}' instead of active transaction '${txnId}'.`,
        });
      }

      if (
        node.provenance === 'INVALID_PROVENANCE' ||
        (ctx.record.is_synthetic && node.provenance === 'OBSERVED_RUNTIME')
      ) {
        anomalies.push({
          anomaly_type: 'INVALID_PROVENANCE',
          severity: 'CRITICAL',
          stage: node.stage,
          evidence_id: node.evidence_id,
          detail: `Evidence node '${node.evidence_id}' has invalid provenance '${node.provenance}' inside synthetic E2E transaction '${txnId}'.`,
        });
      }

      if (
        node.request_id &&
        ctx.record.attack_request_ids.length > 0 &&
        !ctx.record.attack_request_ids.includes(node.request_id)
      ) {
        anomalies.push({
          anomaly_type: 'CROSS_TRANSACTION_EVIDENCE',
          severity: 'CRITICAL',
          stage: node.stage,
          evidence_id: node.evidence_id,
          detail: `Evidence node '${node.evidence_id}' references request_id '${node.request_id}' which does not belong to transaction '${txnId}'.`,
        });
      }
    }

    // 2. Check causal links & chronological/stage ordering
    let validCausalEdges = 0;
    for (let i = 0; i < nodes.length; i += 1) {
      const node = nodes[i];
      if (i > 0 && !node.parent_evidence_id) {
        anomalies.push({
          anomaly_type: 'BROKEN_CAUSAL_LINK',
          severity: 'HIGH',
          stage: node.stage,
          evidence_id: node.evidence_id,
          detail: `Non-root evidence node '${node.evidence_id}' at stage '${node.stage}' is missing parent_evidence_id.`,
        });
        continue;
      }

      if (node.parent_evidence_id) {
        if (node.parent_evidence_id === node.evidence_id) {
          anomalies.push({
            anomaly_type: 'BROKEN_CAUSAL_LINK',
            severity: 'CRITICAL',
            stage: node.stage,
            evidence_id: node.evidence_id,
            detail: `Evidence node '${node.evidence_id}' references itself as parent_evidence_id.`,
          });
          continue;
        }
        const parent = nodeById.get(node.parent_evidence_id);
        if (!parent) {
          anomalies.push({
            anomaly_type: 'BROKEN_CAUSAL_LINK',
            severity: 'CRITICAL',
            stage: node.stage,
            evidence_id: node.evidence_id,
            detail: `Evidence node '${node.evidence_id}' references missing parent_evidence_id '${node.parent_evidence_id}'.`,
          });
          continue;
        }

        const parentOrder = stageOrderIndex(parent.stage);
        const childOrder = stageOrderIndex(node.stage);
        const parentMs = Date.parse(parent.timestamp);
        const childMs = Date.parse(node.timestamp);

        if (
          childOrder < parentOrder ||
          (Number.isFinite(parentMs) &&
            Number.isFinite(childMs) &&
            childMs < parentMs)
        ) {
          anomalies.push({
            anomaly_type: 'OUT_OF_ORDER_EVENT',
            severity: 'HIGH',
            stage: node.stage,
            evidence_id: node.evidence_id,
            detail: `Out-of-order causal event: child '${node.evidence_id}' (${node.stage} @ ${node.timestamp}) precedes parent '${parent.evidence_id}' (${parent.stage} @ ${parent.timestamp}).`,
          });
          continue;
        }

        validCausalEdges += 1;
      }
    }

    // 3. Check contradictory lifecycle stage statuses
    const stages = ctx.record.stages;
    if (
      stages.RESPOND.status === 'COMPLETED' &&
      (stages.DECIDE.status === 'FAILED' ||
        stages.DECIDE.status === 'BLOCKED' ||
        stages.DECIDE.status === 'SKIPPED')
    ) {
      anomalies.push({
        anomaly_type: 'CONTRADICTORY_LIFECYCLE_STATUS',
        severity: 'CRITICAL',
        stage: 'RESPOND',
        evidence_id: null,
        detail: `Contradictory lifecycle state: RESPOND is marked COMPLETED while DECIDE status is '${stages.DECIDE.status}'.`,
      });
    }
    if (
      stages.VERIFY.status === 'COMPLETED' &&
      ctx.record.verification &&
      !ctx.record.verification.overall_verified
    ) {
      anomalies.push({
        anomaly_type: 'CONTRADICTORY_LIFECYCLE_STATUS',
        severity: 'CRITICAL',
        stage: 'VERIFY',
        evidence_id: null,
        detail:
          'Contradictory lifecycle state: VERIFY stage is marked COMPLETED while independent verification report overall_verified is false.',
      });
    }

    // 4. Required artifacts check across the lifecycle
    const requiredArtifacts: Array<{
      key: string;
      stage: E2eLifecycleStageName;
      present: boolean;
    }> = [
      {
        key: 'ATTACK_SYNTHETIC_INVOCATION',
        stage: 'ATTACK',
        present: nodes.some((n) => n.stage === 'ATTACK'),
      },
      {
        key: 'DETECT_GATEWAY_AND_MODULE_DECISION',
        stage: 'DETECT',
        present:
          nodes.some((n) => n.stage === 'DETECT') &&
          ctx.auditRecordIds.length > 0,
      },
      {
        key: 'ANALYZE_UNIFIED_AND_BEHAVIORAL_CORRELATION',
        stage: 'ANALYZE',
        present:
          nodes.some((n) => n.stage === 'ANALYZE') &&
          Boolean(ctx.record.analysis?.unified_analysis_id),
      },
      {
        key: 'DECIDE_DETERMINISTIC_POLICY_PLAN',
        stage: 'DECIDE',
        present:
          nodes.some((n) => n.stage === 'DECIDE') &&
          Boolean(ctx.record.decision?.plan_id),
      },
      {
        key: 'VERIFY_INDEPENDENT_STATE_AND_PROOFLOOP',
        stage: 'VERIFY',
        present:
          nodes.some((n) => n.stage === 'VERIFY') &&
          ctx.proofLoopVerificationIds.length > 0 &&
          !ctx.record.verification?.missing_proofloop_detected,
      },
      {
        key: 'RECORD_ORACLE_ZERO_IMMUTABLE_LEDGER',
        stage: 'RECORD',
        present:
          nodes.some((n) => n.stage === 'RECORD') &&
          Boolean(ctx.record.oracle_recording?.recorded) &&
          ctx.oracleEvidenceIds.length > 0,
      },
    ];

    const presentKeys: string[] = [];
    const missingKeys: string[] = [];
    for (const req of requiredArtifacts) {
      if (req.present) {
        presentKeys.push(req.key);
      } else {
        missingKeys.push(req.key);
        anomalies.push({
          anomaly_type: 'MISSING_EVIDENCE',
          severity: 'CRITICAL',
          stage: req.stage,
          evidence_id: null,
          detail: `Required lifecycle evidence artifact '${req.key}' for stage '${req.stage}' is missing.`,
        });
      }
    }

    const rawScore =
      requiredArtifacts.length > 0
        ? presentKeys.length / requiredArtifacts.length
        : 0;
    const penalty = Math.min(rawScore, anomalies.length * 0.15);
    const completenessScore =
      anomalies.length === 0 && missingKeys.length === 0
        ? 1
        : Math.max(0, Math.round((rawScore - penalty) * 10000) / 10000);

    const report: E2eEvidenceCompletenessReport = {
      evaluated_at: evaluatedAt,
      transaction_id: txnId,
      complete: missingKeys.length === 0 && anomalies.length === 0,
      completeness_score: completenessScore,
      total_nodes: nodes.length,
      valid_causal_edges: validCausalEdges,
      required_artifacts_present: presentKeys,
      missing_required_artifacts: missingKeys,
      anomalies,
      nodes: [...nodes],
    };

    ctx.record.evidence_completeness = report;
    return report;
  },
};
