import type { TrustFabricStore } from '../../store.ts';
import type { BehavioralAnomalyRecord } from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';

export const BehavioralEvidenceService = {
  /**
   * Records an immutable AuditService entry and indexes it into ORACLE ZERO
   * for a behavioral analysis execution. Uses `evidence_type: 'AUDIT_RECORD'`
   * with `source_module: 'ORACLE_ZERO'` and exact `auditRec.sha256_hash` so
   * UnifiedIntegrityService cross-module verification remains 100% INTACT.
   */
  recordBehavioralAnalysis(
    store: TrustFabricStore,
    params: {
      analysis_id: string;
      actor: string;
      scope_agent_id: string | null;
      simulation_run_id: string | null;
      agents_analyzed: number;
      anomalies: BehavioralAnomalyRecord[];
      highest_risk_score: number;
      contains_synthetic_demo_data: boolean;
    }
  ): { audit_record_id: string; oracle_evidence_id: string } {
    const severity =
      params.highest_risk_score >= 75
        ? 'CRITICAL'
        : params.highest_risk_score >= 50
        ? 'WARNING'
        : 'INFO';

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Behavioral Intelligence Analysis Executed',
      agent_id: params.scope_agent_id ?? 'TRUSTFABRIC-BEHAVIORAL',
      agent_name: params.scope_agent_id ?? 'Behavioral Intelligence Engine',
      resource_name: params.simulation_run_id ?? 'BEHAVIORAL_BASELINE_SCOPE',
      decision: 'ALLOW',
      severity,
      policy_id: params.analysis_id,
      summary: `Behavioral analysis ${params.analysis_id} assessed ${params.agents_analyzed} agent(s), detected ${params.anomalies.length} anomaly(ies), peak risk=${params.highest_risk_score}/100.`,
      payload: {
        analysis_id: params.analysis_id,
        analyzed_by: params.actor,
        scope_agent_id: params.scope_agent_id,
        simulation_run_id: params.simulation_run_id,
        agents_analyzed: params.agents_analyzed,
        anomalies_detected: params.anomalies.length,
        anomaly_ids: params.anomalies.slice(0, 20).map((a) => a.anomaly_id),
        highest_risk_score: params.highest_risk_score,
        is_demo_data: params.contains_synthetic_demo_data,
      },
    });

    const oracleIndexed = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: null,
      agent_id: params.scope_agent_id,
      resource_id: params.simulation_run_id ?? 'BEHAVIORAL_INTELLIGENCE',
      event_timestamp: auditRec.created_at,
      provenance_category: params.contains_synthetic_demo_data
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      provenance_reference: `BEHAVIORAL_INTELLIGENCE:analysis:${params.analysis_id}`,
      source_digest: auditRec.sha256_hash,
      decision: 'ALLOW',
      severity: severity === 'WARNING' ? 'HIGH' : severity,
      audit_record_id: auditRec.id,
      summary: `Behavioral analysis ${params.analysis_id}: ${params.anomalies.length} anomaly(ies), peak risk ${params.highest_risk_score}/100`,
      metadata: {
        analysis_id: params.analysis_id,
        agents_analyzed: params.agents_analyzed,
        anomalies_detected: params.anomalies.length,
        simulation_run_id: params.simulation_run_id,
        contains_synthetic_demo_data: params.contains_synthetic_demo_data,
      },
      is_synthetic_demo: params.contains_synthetic_demo_data,
      actor_reference: params.actor,
    });

    return {
      audit_record_id: auditRec.id,
      oracle_evidence_id: oracleIndexed.evidence.evidence_id,
    };
  },

  /**
   * Records an immutable AuditService + ORACLE ZERO entry when an authorized
   * operator explicitly recalculates behavioral baselines.
   */
  recordBaselineRecalculation(
    store: TrustFabricStore,
    params: {
      actor: string;
      agent_id: string | null;
      recalculated_count: number;
      contains_synthetic_demo_data: boolean;
      reason: string;
    }
  ): { audit_record_id: string; oracle_evidence_id: string } {
    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Behavioral Baselines Recalculated',
      agent_id: params.agent_id ?? 'TRUSTFABRIC-BEHAVIORAL',
      agent_name: params.agent_id ?? 'Behavioral Baseline Engine',
      resource_name: 'BEHAVIORAL_BASELINES',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'STAGE4C-BASELINE',
      summary: `Recalculated ${params.recalculated_count} agent behavioral baseline(s) by ${params.actor}: ${params.reason}`,
      payload: {
        recalculated_by: params.actor,
        scope_agent_id: params.agent_id,
        recalculated_count: params.recalculated_count,
        reason: params.reason,
        is_demo_data: params.contains_synthetic_demo_data,
      },
    });

    const oracleIndexed = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: null,
      agent_id: params.agent_id,
      resource_id: 'BEHAVIORAL_BASELINES',
      event_timestamp: auditRec.created_at,
      provenance_category: params.contains_synthetic_demo_data
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      provenance_reference: `BEHAVIORAL_INTELLIGENCE:recalculate:${auditRec.id}`,
      source_digest: auditRec.sha256_hash,
      decision: 'ALLOW',
      severity: 'INFO',
      audit_record_id: auditRec.id,
      summary: `Recalculated ${params.recalculated_count} behavioral baseline(s)`,
      metadata: {
        recalculated_by: params.actor,
        recalculated_count: params.recalculated_count,
        reason: params.reason,
      },
      is_synthetic_demo: params.contains_synthetic_demo_data,
      actor_reference: params.actor,
    });

    return {
      audit_record_id: auditRec.id,
      oracle_evidence_id: oracleIndexed.evidence.evidence_id,
    };
  },
};
