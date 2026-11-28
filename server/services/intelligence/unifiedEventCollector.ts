import type { TrustFabricStore } from '../../store.ts';
import type {
  IntelligenceSeverity,
  IntelligenceSourceModule,
  UnifiedSecurityEvent,
} from '../../types.ts';

export const ALL_INTELLIGENCE_MODULES: readonly IntelligenceSourceModule[] = [
  'DELEGATE_ZERO',
  'DATASHADOW',
  'PHANTOMNET',
  'PROOFLOOP',
  'ORACLE_ZERO',
] as const;

export interface UnifiedEventFilter {
  agent_id?: string | null;
  module?: IntelligenceSourceModule | null;
  severity?: IntelligenceSeverity | null;
  request_id?: string | null;
  since_iso?: string | null;
  include_synthetic?: boolean;
  limit?: number;
}

function mapRiskToSeverity(risk: string | undefined | null): IntelligenceSeverity {
  const upper = (risk || '').toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MEDIUM' || upper === 'WARNING') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'INFO';
}

function buildLookupIndexes(store: TrustFabricStore) {
  const agentNameById = new Map<string, string>();
  for (const agent of store.agents) {
    agentNameById.set(agent.id, agent.name);
  }

  const auditByRequestId = new Map<string, (typeof store.auditRecords)[number]>();
  for (const rec of store.auditRecords) {
    if (rec.request_id && !auditByRequestId.has(rec.request_id)) {
      auditByRequestId.set(rec.request_id, rec);
    }
  }

  const plByRequestId = new Map<string, (typeof store.proofLoopRecords)[number]>();
  for (const pl of store.proofLoopRecords) {
    if (pl.request_id) {
      plByRequestId.set(pl.request_id, pl);
    }
  }

  const oracleBySourceKey = new Map<string, (typeof store.oracleEvidence)[number]>();
  for (const ev of store.oracleEvidence) {
    oracleBySourceKey.set(`${ev.source_module}:${ev.source_record_id}`, ev);
    if (ev.request_id && !oracleBySourceKey.has(`REQ:${ev.request_id}`)) {
      oracleBySourceKey.set(`REQ:${ev.request_id}`, ev);
    }
  }

  const incidentByRequestId = new Map<string, string>();
  const incidentByThreatEventId = new Map<string, string>();
  for (const inc of store.phantomIncidents) {
    for (const rid of inc.related_request_ids) {
      if (!incidentByRequestId.has(rid)) {
        incidentByRequestId.set(rid, inc.incident_id);
      }
    }
    for (const eid of inc.related_event_ids) {
      if (!incidentByThreatEventId.has(eid)) {
        incidentByThreatEventId.set(eid, inc.incident_id);
      }
    }
  }

  const demoRequestIds = new Set<string>();
  for (const te of store.phantomThreatEvents) {
    if (te.is_demo_data && te.request_id) demoRequestIds.add(te.request_id);
  }
  for (const pl of store.proofLoopRecords) {
    if (pl.is_demo_data && pl.request_id) demoRequestIds.add(pl.request_id);
  }
  for (const ev of store.oracleEvidence) {
    if (ev.is_synthetic_demo && ev.request_id) demoRequestIds.add(ev.request_id);
  }

  return {
    agentNameById,
    auditByRequestId,
    plByRequestId,
    oracleBySourceKey,
    incidentByRequestId,
    incidentByThreatEventId,
    demoRequestIds,
  };
}

/**
 * Read-only collector that gathers and normalizes security events from all five
 * TRUSTFABRIC NEXUS modules: DELEGATE ZERO, DATASHADOW, PHANTOMNET, PROOFLOOP, and ORACLE ZERO.
 * Never mutates any upstream store records.
 */
export const UnifiedEventCollector = {
  collect(
    store: TrustFabricStore,
    filter: UnifiedEventFilter = {}
  ): {
    events: UnifiedSecurityEvent[];
    total_before_limit: number;
    module_breakdown: Record<IntelligenceSourceModule, number>;
  } {
    const idx = buildLookupIndexes(store);
    const all: UnifiedSecurityEvent[] = [];

    const resolveAgentName = (agentId: string | null): string | null => {
      if (!agentId) return null;
      return idx.agentNameById.get(agentId) ?? agentId;
    };

    // -------------------------------------------------------------------------
    // 1. DELEGATE ZERO — Access Evaluations, Identity/Credential/Delegation Lifecycle
    // -------------------------------------------------------------------------
    for (const req of store.accessRequests) {
      const effectiveAgentId = req.authenticated_agent_id ?? req.claimed_agent_id;
      const audit = idx.auditByRequestId.get(req.request_id) ?? null;
      const pl = idx.plByRequestId.get(req.request_id) ?? null;
      const oracle =
        idx.oracleBySourceKey.get(`SECURITY_GATEWAY:${req.request_id}`) ??
        idx.oracleBySourceKey.get(`REQ:${req.request_id}`) ??
        null;
      const incidentId = idx.incidentByRequestId.get(req.request_id) ?? null;
      const reasonLower = req.reason.toLowerCase();
      const tags: string[] = ['GATEWAY_EVALUATION', `ACTION_${req.action.toUpperCase()}`];
      if (req.decision === 'DENY') tags.push('ACCESS_DENIED');
      if (reasonLower.includes('impersonat')) tags.push('IMPERSONATION_ATTEMPT');
      if (reasonLower.includes('revoked')) tags.push('REVOKED_CREDENTIAL');
      if (reasonLower.includes('expired')) tags.push('EXPIRED_CREDENTIAL');
      if (reasonLower.includes('suspended') || reasonLower.includes('deactivated')) {
        tags.push('INACTIVE_OR_SUSPENDED_AGENT');
      }
      if (reasonLower.includes('permission') || reasonLower.includes('delegat')) {
        tags.push('AUTHORIZATION_BOUNDARY');
      }

      const isSynthetic =
        idx.demoRequestIds.has(req.request_id) ||
        req.request_id.startsWith('REQ-SIM-') ||
        req.request_id.startsWith('REQ-INIT-');

      all.push({
        event_id: `UEV-DZ-REQ-${req.request_id}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'access_requests',
        source_record_id: req.request_id,
        event_type: `ACCESS_${req.decision}`,
        timestamp: req.created_at,
        request_id: req.request_id,
        agent_id: effectiveAgentId,
        agent_name: resolveAgentName(effectiveAgentId),
        resource_code: req.resource_code,
        action: req.action,
        destination: req.destination,
        deterministic_decision: req.decision,
        severity:
          req.decision === 'ALLOW'
            ? req.risk_level === 'MEDIUM'
              ? 'LOW'
              : 'INFO'
            : mapRiskToSeverity(req.risk_level),
        signal_tags: tags,
        summary: `DELEGATE ZERO ${req.decision} (${req.action.toUpperCase()} ${req.resource_code}): ${req.reason}`,
        evidence_refs: {
          request_id: req.request_id,
          audit_record_id: audit?.id ?? null,
          audit_sha256: audit?.sha256_hash ?? null,
          proofloop_verification_id: pl?.verification_id ?? null,
          proofloop_status: pl?.verification_status ?? null,
          proofloop_digest: pl?.evidence_digest ?? null,
          oracle_evidence_id: oracle?.evidence_id ?? null,
          incident_id: incidentId,
        },
        is_synthetic_demo: isSynthetic,
      });
    }

    for (const cred of store.credentials) {
      if (!cred.is_active && cred.revoked_at) {
        const isSynthetic =
          cred.issued_by === 'simulation-sandbox' || cred.issued_by === 'system-seed';
        all.push({
          event_id: `UEV-DZ-CRED-${cred.id}`,
          source_module: 'DELEGATE_ZERO',
          source_collection: 'credentials',
          source_record_id: cred.id,
          event_type: 'CREDENTIAL_REVOKED',
          timestamp: cred.revoked_at,
          request_id: null,
          agent_id: cred.agent_id,
          agent_name: resolveAgentName(cred.agent_id),
          resource_code: null,
          action: 'revoke_credential',
          destination: null,
          deterministic_decision: 'RECORDED',
          severity: 'MEDIUM',
          signal_tags: ['CREDENTIAL_LIFECYCLE', 'CREDENTIAL_REVOKED'],
          summary: `Credential ${cred.key_prefix}... revoked for ${resolveAgentName(cred.agent_id)}: ${cred.revocation_reason || 'Administrator action'}`,
          evidence_refs: {
            request_id: null,
            audit_record_id: null,
            audit_sha256: null,
            proofloop_verification_id: null,
            proofloop_status: null,
            proofloop_digest: null,
            oracle_evidence_id: null,
            incident_id: null,
          },
          is_synthetic_demo: isSynthetic,
        });
      }
    }

    for (const del of store.delegations) {
      all.push({
        event_id: `UEV-DZ-DEL-${del.id}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'delegations',
        source_record_id: del.id,
        event_type: del.is_active ? 'DELEGATION_GRANTED' : 'DELEGATION_REVOKED',
        timestamp: del.revoked_at ?? del.created_at,
        request_id: null,
        agent_id: del.child_agent_id,
        agent_name: resolveAgentName(del.child_agent_id),
        resource_code: del.scope,
        action: del.is_active ? 'delegate' : 'revoke_delegation',
        destination: del.parent_agent_id,
        deterministic_decision: del.is_active ? 'ALLOW' : 'DENY',
        severity: del.is_active ? 'INFO' : 'LOW',
        signal_tags: [
          'DELEGATION_CHAIN',
          del.is_active ? 'ACTIVE_DELEGATION' : 'REVOKED_DELEGATION',
        ],
        summary: `Delegation ${del.id} (${del.parent_agent_id} → ${del.child_agent_id}) scope='${del.scope}' [${del.is_active ? 'ACTIVE' : 'REVOKED'}]`,
        evidence_refs: {
          request_id: null,
          audit_record_id: null,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: null,
          oracle_evidence_id: null,
          incident_id: null,
        },
        is_synthetic_demo: false,
      });
    }

    // -------------------------------------------------------------------------
    // 2. DATASHADOW — Data Events & Secure Data Receiver Exports
    // -------------------------------------------------------------------------
    for (const de of store.dataEvents) {
      const audit = idx.auditByRequestId.get(de.request_id) ?? null;
      const pl = idx.plByRequestId.get(de.request_id) ?? null;
      const oracle =
        idx.oracleBySourceKey.get(`DATASHADOW:${de.id}`) ??
        idx.oracleBySourceKey.get(`REQ:${de.request_id}`) ??
        null;
      const incidentId = idx.incidentByRequestId.get(de.request_id) ?? null;
      const tags: string[] = [
        'DATA_MOVEMENT',
        `CLASSIFICATION_${de.classification.toUpperCase()}`,
      ];
      if (de.interrupted) tags.push('POLICY_INTERRUPTED');
      if (de.action === 'export') tags.push('DATA_EXPORT_ATTEMPT');
      if (de.classification.toUpperCase() === 'CONFIDENTIAL') {
        tags.push('CONFIDENTIAL_RESOURCE');
      }
      if (de.risk_signal) tags.push('RISK_SIGNAL_PRESENT');

      const isSynthetic =
        idx.demoRequestIds.has(de.request_id) ||
        de.request_id.startsWith('REQ-SIM-') ||
        de.request_id.startsWith('REQ-INIT-');

      all.push({
        event_id: `UEV-DS-EVT-${de.id}`,
        source_module: 'DATASHADOW',
        source_collection: 'data_events',
        source_record_id: de.id,
        event_type: de.interrupted ? 'DATA_FLOW_INTERRUPTED' : 'DATA_FLOW_ALLOWED',
        timestamp: de.created_at,
        request_id: de.request_id,
        agent_id: de.agent_id,
        agent_name: de.agent_name || resolveAgentName(de.agent_id),
        resource_code: de.source_resource,
        action: de.action,
        destination: de.destination,
        deterministic_decision: de.decision,
        severity: de.interrupted
          ? de.classification.toUpperCase() === 'CONFIDENTIAL' || de.action === 'export'
            ? 'HIGH'
            : 'MEDIUM'
          : 'INFO',
        signal_tags: tags,
        summary: `DATASHADOW ${de.decision} (${de.classification}) on ${de.source_resource}${de.destination ? ` → ${de.destination}` : ''} [${de.policy_result}]${de.risk_signal ? ` — ${de.risk_signal}` : ''}`,
        evidence_refs: {
          request_id: de.request_id,
          audit_record_id: audit?.id ?? null,
          audit_sha256: audit?.sha256_hash ?? null,
          proofloop_verification_id: pl?.verification_id ?? null,
          proofloop_status: pl?.verification_status ?? null,
          proofloop_digest: pl?.evidence_digest ?? null,
          oracle_evidence_id: oracle?.evidence_id ?? null,
          incident_id: incidentId,
        },
        is_synthetic_demo: isSynthetic,
      });
    }

    for (const ex of store.ingestExports) {
      const pl = idx.plByRequestId.get(ex.request_id) ?? null;
      const oracle =
        idx.oracleBySourceKey.get(`SECURE_DATA_RECEIVER:${ex.event_id}`) ??
        idx.oracleBySourceKey.get(`REQ:${ex.request_id}`) ??
        null;
      const incidentId = idx.incidentByRequestId.get(ex.request_id) ?? null;
      const tags = [
        'SECURE_DATA_RECEIVER',
        'DATA_EXPORT_ATTEMPT',
        `CLASSIFICATION_${ex.data_classification}`,
      ];
      if (ex.decision === 'DENY') tags.push('EXPORT_DENIED');
      if (ex.error_code) tags.push(ex.error_code);

      all.push({
        event_id: `UEV-DS-EXP-${ex.event_id}`,
        source_module: 'DATASHADOW',
        source_collection: 'ingest_exports',
        source_record_id: ex.event_id,
        event_type:
          ex.decision === 'ALLOW' ? 'SECURE_EXPORT_ALLOWED' : 'SECURE_EXPORT_DENIED',
        timestamp: ex.created_at,
        request_id: ex.request_id,
        agent_id: ex.agent_id,
        agent_name: resolveAgentName(ex.agent_id),
        resource_code: ex.resource_code || null,
        action: 'export',
        destination: ex.destination_id,
        deterministic_decision: ex.decision,
        severity:
          ex.decision === 'DENY'
            ? ex.data_classification === 'CONFIDENTIAL'
              ? 'CRITICAL'
              : 'HIGH'
            : 'INFO',
        signal_tags: tags,
        summary: `Secure Data Receiver ${ex.decision} (${ex.data_classification}) to '${ex.destination_id}': ${ex.reason}`,
        evidence_refs: {
          request_id: ex.request_id,
          audit_record_id: ex.audit_record_id || null,
          audit_sha256: ex.audit_sha256 || null,
          proofloop_verification_id: pl?.verification_id ?? null,
          proofloop_status: pl?.verification_status ?? null,
          proofloop_digest: pl?.evidence_digest ?? null,
          oracle_evidence_id: oracle?.evidence_id ?? null,
          incident_id: incidentId,
        },
        is_synthetic_demo: false,
      });
    }

    // -------------------------------------------------------------------------
    // 3. PHANTOMNET — Threat Signals & Containment Actions
    // -------------------------------------------------------------------------
    for (const te of store.phantomThreatEvents) {
      const audit = te.request_id ? idx.auditByRequestId.get(te.request_id) ?? null : null;
      const pl = te.request_id ? idx.plByRequestId.get(te.request_id) ?? null : null;
      const oracle = idx.oracleBySourceKey.get(`PHANTOMNET:${te.event_id}`) ?? null;
      const incidentId =
        idx.incidentByThreatEventId.get(te.event_id) ??
        (te.request_id ? idx.incidentByRequestId.get(te.request_id) ?? null : null);

      all.push({
        event_id: `UEV-PN-SIG-${te.event_id}`,
        source_module: 'PHANTOMNET',
        source_collection: 'phantom_threat_events',
        source_record_id: te.event_id,
        event_type: te.signal_type,
        timestamp: te.created_at,
        request_id: te.request_id || null,
        agent_id: te.agent_id,
        agent_name: te.agent_name || resolveAgentName(te.agent_id),
        resource_code: te.resource_code || null,
        action: null,
        destination: null,
        deterministic_decision: 'FLAGGED',
        severity: mapRiskToSeverity(te.raw_severity),
        signal_tags: ['THREAT_SIGNAL', te.signal_type, `ORIGIN_${te.source_module}`],
        summary: `PHANTOMNET ${te.raw_severity} (${te.signal_type}): ${te.title}`,
        evidence_refs: {
          request_id: te.request_id || null,
          audit_record_id: audit?.id ?? null,
          audit_sha256: audit?.sha256_hash ?? null,
          proofloop_verification_id: pl?.verification_id ?? null,
          proofloop_status: pl?.verification_status ?? null,
          proofloop_digest: pl?.evidence_digest ?? null,
          oracle_evidence_id: oracle?.evidence_id ?? null,
          incident_id: incidentId,
        },
        is_synthetic_demo: te.is_demo_data,
      });
    }

    for (const act of store.phantomContainmentActions) {
      const inc = store.phantomIncidents.find((i) => i.incident_id === act.incident_id);
      all.push({
        event_id: `UEV-PN-CNT-${act.action_id}`,
        source_module: 'PHANTOMNET',
        source_collection: 'phantom_containment_actions',
        source_record_id: act.action_id,
        event_type: `CONTAINMENT_${act.action_type}`,
        timestamp: act.created_at,
        request_id: inc?.related_request_ids[0] ?? null,
        agent_id: act.agent_id,
        agent_name: resolveAgentName(act.agent_id),
        resource_code: null,
        action: act.action_type.toLowerCase(),
        destination: null,
        deterministic_decision: act.action_type === 'RELEASE' ? 'ALLOW' : 'CONTAINED',
        severity: act.action_type === 'RELEASE' ? 'INFO' : 'CRITICAL',
        signal_tags: [
          'CONTAINMENT_ACTION',
          `CONTAINMENT_MODE_${act.mode}`,
          ...(act.revoke_credentials ? ['CREDENTIALS_REVOKED'] : []),
        ],
        summary: `PHANTOMNET ${act.action_type} (${act.mode}) on ${resolveAgentName(act.agent_id)} → ${act.resulting_agent_status}: ${act.reason}`,
        evidence_refs: {
          request_id: inc?.related_request_ids[0] ?? null,
          audit_record_id: null,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: null,
          oracle_evidence_id: null,
          incident_id: act.incident_id,
        },
        is_synthetic_demo: inc?.is_demo_data ?? false,
      });
    }

    // -------------------------------------------------------------------------
    // 4. PROOFLOOP — Independent Verification Records & Integrity Incidents
    // -------------------------------------------------------------------------
    for (const pl of store.proofLoopRecords) {
      const oracle = idx.oracleBySourceKey.get(`PROOFLOOP:${pl.verification_id}`) ?? null;
      const severity: IntelligenceSeverity =
        pl.verification_status === 'INTEGRITY_ERROR'
          ? 'CRITICAL'
          : pl.verification_status === 'VERIFICATION_FAILED'
          ? 'HIGH'
          : pl.verification_status === 'VERIFICATION_INCOMPLETE'
          ? 'MEDIUM'
          : 'INFO';

      all.push({
        event_id: `UEV-PL-VER-${pl.verification_id}`,
        source_module: 'PROOFLOOP',
        source_collection: 'proofloop_records',
        source_record_id: pl.verification_id,
        event_type: `PROOFLOOP_${pl.verification_status}`,
        timestamp: pl.verification_timestamp,
        request_id: pl.request_id,
        agent_id: pl.agent_id,
        agent_name: resolveAgentName(pl.agent_id),
        resource_code: pl.resource_id,
        action: pl.action,
        destination: null,
        deterministic_decision:
          pl.verification_status === 'VERIFIED' ? 'VERIFIED' : 'FLAGGED',
        severity,
        signal_tags: [
          'INDEPENDENT_VERIFICATION',
          `PROOFLOOP_${pl.verification_status}`,
          ...pl.failed_checks.map((fc) => `FAILED_CHECK_${fc.toUpperCase()}`),
        ],
        summary: `PROOFLOOP ${pl.verification_status} for ${pl.request_id} (original=${pl.original_gateway_decision}, failed=${pl.failed_checks.length}, incomplete=${pl.incomplete_checks.length})`,
        evidence_refs: {
          request_id: pl.request_id,
          audit_record_id: pl.evidence_references.audit_record_id,
          audit_sha256: pl.evidence_references.audit_sha256,
          proofloop_verification_id: pl.verification_id,
          proofloop_status: pl.verification_status,
          proofloop_digest: pl.evidence_digest,
          oracle_evidence_id: oracle?.evidence_id ?? null,
          incident_id: pl.evidence_references.incident_ids[0] ?? null,
        },
        is_synthetic_demo: pl.is_demo_data,
      });
    }

    for (const plInc of store.proofLoopIntegrityIncidents) {
      all.push({
        event_id: `UEV-PL-INC-${plInc.incident_id}`,
        source_module: 'PROOFLOOP',
        source_collection: 'proofloop_integrity_incidents',
        source_record_id: plInc.incident_id,
        event_type: `PROOFLOOP_INTEGRITY_${plInc.failure_type}`,
        timestamp: plInc.detected_at,
        request_id: plInc.request_id,
        agent_id: null,
        agent_name: null,
        resource_code: null,
        action: null,
        destination: null,
        deterministic_decision: 'FLAGGED',
        severity: plInc.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
        signal_tags: ['INTEGRITY_INCIDENT', plInc.failure_type],
        summary: `PROOFLOOP Integrity Alert (${plInc.failure_type}): ${plInc.detail}`,
        evidence_refs: {
          request_id: plInc.request_id,
          audit_record_id: null,
          audit_sha256: null,
          proofloop_verification_id: plInc.verification_id,
          proofloop_status: 'INTEGRITY_ERROR',
          proofloop_digest: plInc.actual_digest,
          oracle_evidence_id: null,
          incident_id: null,
        },
        is_synthetic_demo: false,
      });
    }

    // -------------------------------------------------------------------------
    // 5. ORACLE ZERO — Evidence Vault Records & Integrity Incidents
    // -------------------------------------------------------------------------
    for (const ev of store.oracleEvidence) {
      const severity: IntelligenceSeverity =
        ev.integrity_status === 'TAMPERED' || ev.integrity_status === 'BROKEN_CHAIN'
          ? 'CRITICAL'
          : ev.severity;

      all.push({
        event_id: `UEV-OZ-EV-${ev.evidence_id}`,
        source_module: 'ORACLE_ZERO',
        source_collection: 'oracle_evidence',
        source_record_id: ev.evidence_id,
        event_type: `EVIDENCE_${ev.evidence_type}`,
        timestamp: ev.event_timestamp,
        request_id: ev.request_id,
        agent_id: ev.agent_id,
        agent_name: resolveAgentName(ev.agent_id),
        resource_code: ev.resource_id,
        action: null,
        destination: null,
        deterministic_decision:
          ev.integrity_status === 'TAMPERED' || ev.integrity_status === 'BROKEN_CHAIN'
            ? 'FLAGGED'
            : ev.evidence_status === 'VERIFIED'
            ? 'VERIFIED'
            : 'RECORDED',
        severity,
        signal_tags: [
          'ORACLE_EVIDENCE',
          ev.evidence_type,
          `PROVENANCE_${ev.provenance_category}`,
          `INTEGRITY_${ev.integrity_status}`,
        ],
        summary: `ORACLE ZERO [${ev.evidence_type}] (${ev.integrity_status}): ${ev.summary}`,
        evidence_refs: {
          request_id: ev.request_id,
          audit_record_id: ev.audit_record_id,
          audit_sha256: ev.source_digest,
          proofloop_verification_id: ev.proofloop_verification_id,
          proofloop_status: ev.proofloop_status,
          proofloop_digest: null,
          oracle_evidence_id: ev.evidence_id,
          incident_id: ev.incident_id,
        },
        is_synthetic_demo: ev.is_synthetic_demo,
      });
    }

    for (const oInc of store.oracleIntegrityIncidents) {
      all.push({
        event_id: `UEV-OZ-INC-${oInc.incident_id}`,
        source_module: 'ORACLE_ZERO',
        source_collection: 'oracle_integrity_incidents',
        source_record_id: oInc.incident_id,
        event_type: `ORACLE_INTEGRITY_${oInc.failure_type}`,
        timestamp: oInc.detected_at,
        request_id: null,
        agent_id: null,
        agent_name: null,
        resource_code: null,
        action: null,
        destination: null,
        deterministic_decision: 'FLAGGED',
        severity: oInc.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
        signal_tags: ['INTEGRITY_INCIDENT', oInc.failure_type],
        summary: `ORACLE ZERO Integrity Incident (${oInc.failure_type}): ${oInc.detail}`,
        evidence_refs: {
          request_id: null,
          audit_record_id: null,
          audit_sha256: oInc.actual_hash,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: null,
          oracle_evidence_id: oInc.evidence_id,
          incident_id: null,
        },
        is_synthetic_demo: false,
      });
    }

    // -------------------------------------------------------------------------
    // 6. Stage 7A AI Security — Prompt Injection, Jailbreak & Trust Boundaries
    // -------------------------------------------------------------------------
    for (const aiEv of store.aiSecurityEvents) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        aiEv.decision === 'BLOCK' || aiEv.decision === 'QUARANTINE'
          ? 'DENY'
          : aiEv.decision === 'REQUIRE_REVIEW'
          ? 'FLAGGED'
          : 'ALLOW';

      const severity: IntelligenceSeverity =
        aiEv.risk_level === 'CRITICAL'
          ? 'CRITICAL'
          : aiEv.risk_level === 'HIGH'
          ? 'HIGH'
          : aiEv.risk_level === 'MEDIUM'
          ? 'MEDIUM'
          : 'LOW';

      const tags = [
        'AI_SECURITY',
        `AI_DECISION_${aiEv.decision}`,
        ...aiEv.detected_categories,
        ...(aiEv.jailbreak_detected ? ['JAILBREAK_ATTEMPT'] : []),
      ];

      all.push({
        event_id: `UEV-AISEC-${aiEv.event_id}`,
        source_module: 'PHANTOMNET',
        source_collection: 'ai_security_events',
        source_record_id: aiEv.event_id,
        event_type: aiEv.primary_category
          ? `AI_SECURITY_${aiEv.primary_category}`
          : `AI_SECURITY_${aiEv.decision}`,
        timestamp: aiEv.created_at,
        request_id: aiEv.event_id,
        agent_id: aiEv.agent_id,
        agent_name: resolveAgentName(aiEv.agent_id),
        resource_code: 'GEMINI_ADVISORY_PIPELINE',
        action: 'ai_prompt_inspect',
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: tags,
        summary: `AI Security [${aiEv.decision}] risk=${aiEv.risk_score}/100: ${
          aiEv.detection_reasons[0] ?? 'Prompt boundary evaluation'
        }`,
        evidence_refs: {
          request_id: aiEv.event_id,
          audit_record_id: aiEv.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: aiEv.proofloop_digest,
          oracle_evidence_id: aiEv.oracle_evidence_id,
          incident_id: aiEv.phantom_incident_id,
        },
        is_synthetic_demo: aiEv.is_synthetic_demo,
      });
    }

    // -------------------------------------------------------------------------
    // 7. Stage 7B AI Security — Secure Tool Execution Gateway
    // -------------------------------------------------------------------------
    for (const toolEx of store.toolGatewayExecutions) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        toolEx.decision === 'ALLOW'
          ? 'ALLOW'
          : toolEx.status === 'OUTPUT_BLOCKED' || toolEx.status === 'BLOCKED'
          ? 'CONTAINED'
          : 'DENY';

      const severity: IntelligenceSeverity =
        toolEx.status === 'OUTPUT_BLOCKED' || toolEx.status === 'FAILED_SAFE'
          ? 'CRITICAL'
          : toolEx.status === 'BLOCKED'
          ? 'HIGH'
          : toolEx.decision === 'DENY'
          ? 'MEDIUM'
          : 'INFO';

      const tags = [
        'AI_TOOL_GATEWAY',
        `TOOL_STATUS_${toolEx.status}`,
        `RISK_${toolEx.risk_classification}`,
        ...toolEx.abuse_signals,
      ];

      all.push({
        event_id: `UEV-TGW-${toolEx.execution_id}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'tool_gateway_executions',
        source_record_id: toolEx.execution_id,
        event_type: `TOOL_GATEWAY_${toolEx.status}`,
        timestamp: toolEx.completed_at,
        request_id: toolEx.request_id,
        agent_id: toolEx.agent_id,
        agent_name: toolEx.agent_name ?? resolveAgentName(toolEx.agent_id),
        resource_code: toolEx.tool_id,
        action: toolEx.decision === 'ALLOW' ? 'execute' : 'deny',
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: tags,
        summary: `Tool Gateway [${toolEx.status}] ${toolEx.agent_id} -> ${toolEx.tool_id}: ${toolEx.reason}`,
        evidence_refs: {
          request_id: toolEx.request_id,
          audit_record_id: toolEx.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: toolEx.proofloop_verification_id,
          proofloop_status: toolEx.proofloop_status,
          proofloop_digest: toolEx.proofloop_digest,
          oracle_evidence_id: toolEx.oracle_evidence_id,
          incident_id: toolEx.phantom_incident_id,
        },
        is_synthetic_demo: toolEx.is_synthetic_demo,
      });
    }

    // -------------------------------------------------------------------------
    // 8. Stage 7C AI Security — Agent-to-Agent Cryptographic Trust & Routing
    // -------------------------------------------------------------------------
    for (const msg of store.agentMessageLog) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        msg.decision === 'ALLOW'
          ? 'ALLOW'
          : msg.status === 'PROMPT_INJECTION_BLOCKED' ||
            msg.status === 'REPLAY_BLOCKED'
          ? 'CONTAINED'
          : 'DENY';

      const severity: IntelligenceSeverity =
        msg.status === 'CONFUSED_DEPUTY_BLOCKED' ||
        msg.status === 'PROMPT_INJECTION_BLOCKED' ||
        msg.status === 'DATASHADOW_BLOCKED' ||
        msg.trust_decision === 'TRUST_REVOKED'
          ? 'CRITICAL'
          : msg.decision === 'DENY'
          ? 'HIGH'
          : msg.status === 'DELIVERED_WITH_RESTRICTIONS'
          ? 'MEDIUM'
          : 'INFO';

      all.push({
        event_id: `UEV-A2A-${msg.routing_id}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'agent_message_log',
        source_record_id: msg.routing_id,
        event_type: `A2A_${msg.status}`,
        timestamp: msg.processed_at,
        request_id: msg.message_id,
        agent_id: msg.sender_agent_id,
        agent_name: resolveAgentName(msg.sender_agent_id),
        resource_code: msg.receiver_agent_id,
        action: msg.message_type.toLowerCase(),
        destination: msg.receiver_agent_id,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'A2A_TRUST',
          `A2A_${msg.status}`,
          msg.trust_decision,
          msg.confused_deputy_status,
        ],
        summary: `A2A [${msg.status}] ${msg.sender_agent_id} -> ${msg.receiver_agent_id} (trust=${msg.trust_decision}/${msg.trust_score}): ${msg.reason}`,
        evidence_refs: {
          request_id: msg.message_id,
          audit_record_id: msg.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: msg.proofloop_digest,
          oracle_evidence_id: msg.oracle_evidence_id,
          incident_id: msg.phantom_incident_id,
        },
        is_synthetic_demo: msg.is_synthetic_demo,
      });
    }

    // -------------------------------------------------------------------------
    // 9. Stage 7D AI Security — AI Memory Security, Secure RAG & DLP
    // -------------------------------------------------------------------------
    for (const memEv of store.aiMemoryAccessLog) {
      if (memEv.action === 'READ' && memEv.allowed) continue;

      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        memEv.allowed
          ? 'ALLOW'
          : memEv.decision === 'QUARANTINE' || memEv.decision === 'BLOCK'
          ? 'CONTAINED'
          : 'DENY';

      const severity: IntelligenceSeverity =
        !memEv.integrity_valid ||
        memEv.decision === 'QUARANTINE' ||
        memEv.violation_code === 'MEMORY_POISONING_DETECTED'
          ? 'CRITICAL'
          : !memEv.allowed
          ? 'HIGH'
          : memEv.redacted
          ? 'MEDIUM'
          : 'INFO';

      all.push({
        event_id: `UEV-AIMEM-${memEv.memory_id}-${memEv.action}-${memEv.checked_at}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'ai_memory_access_log',
        source_record_id: memEv.memory_id,
        event_type: `AI_MEMORY_${memEv.action}_${memEv.decision}`,
        timestamp: memEv.checked_at,
        request_id: memEv.memory_id,
        agent_id: memEv.requester_agent_id,
        agent_name: resolveAgentName(memEv.requester_agent_id),
        resource_code: memEv.memory_id,
        action: memEv.action.toLowerCase(),
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'AI_MEMORY_SECURITY',
          `MEMORY_${memEv.action}`,
          `MEMORY_${memEv.decision}`,
          ...(memEv.violation_code ? [memEv.violation_code] : []),
        ],
        summary: `AI Memory [${memEv.action}/${memEv.decision}] ${memEv.memory_id}: ${memEv.reason}`,
        evidence_refs: {
          request_id: memEv.memory_id,
          audit_record_id: memEv.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: memEv.proofloop_digest,
          oracle_evidence_id: memEv.oracle_evidence_id,
          incident_id: memEv.phantom_incident_id,
        },
        is_synthetic_demo: Boolean(memEv.memory?.is_synthetic_demo),
      });
    }

    for (const ragEv of store.ragRetrievalLogs) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        ragEv.decision === 'ALLOW'
          ? 'ALLOW'
          : ragEv.decision === 'ALLOW_PARTIAL'
          ? 'FLAGGED'
          : ragEv.decision === 'QUARANTINE'
          ? 'CONTAINED'
          : 'DENY';

      const severity: IntelligenceSeverity =
        ragEv.decision === 'QUARANTINE'
          ? 'CRITICAL'
          : ragEv.decision === 'BLOCK' || ragEv.blocked_items.length > 0
          ? 'HIGH'
          : 'INFO';

      all.push({
        event_id: `UEV-RAG-${ragEv.retrieval_id}`,
        source_module: 'DATASHADOW',
        source_collection: 'rag_retrieval_logs',
        source_record_id: ragEv.retrieval_id,
        event_type: `RAG_RETRIEVAL_${ragEv.decision}`,
        timestamp: ragEv.checked_at,
        request_id: ragEv.request_id,
        agent_id: ragEv.agent_id,
        agent_name: resolveAgentName(ragEv.agent_id),
        resource_code: 'RAG_VECTOR_STORE',
        action: 'rag_retrieve',
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'SECURE_RAG',
          `RAG_${ragEv.decision}`,
          ...ragEv.blocked_items.map((b) => b.reason_code),
        ],
        summary: `Secure RAG [${ragEv.decision}] agent=${ragEv.agent_id}: ${ragEv.reason}`,
        evidence_refs: {
          request_id: ragEv.request_id,
          audit_record_id: ragEv.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: ragEv.proofloop_digest,
          oracle_evidence_id: ragEv.oracle_evidence_id,
          incident_id: ragEv.phantom_incident_id,
        },
        is_synthetic_demo: ragEv.is_synthetic_demo,
      });
    }

    for (const dlpEv of store.dlpEvents) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        dlpEv.decision === 'ALLOW' || dlpEv.decision === 'ALLOW_WITH_REDACTION'
          ? 'ALLOW'
          : dlpEv.decision === 'REQUIRE_REVIEW'
          ? 'FLAGGED'
          : 'DENY';

      const severity: IntelligenceSeverity =
        dlpEv.risk_level === 'CRITICAL'
          ? 'CRITICAL'
          : dlpEv.risk_level === 'HIGH'
          ? 'HIGH'
          : dlpEv.risk_level === 'MEDIUM'
          ? 'MEDIUM'
          : dlpEv.findings_count > 0
          ? 'LOW'
          : 'INFO';

      all.push({
        event_id: `UEV-DLP-${dlpEv.event_id}`,
        source_module: 'DATASHADOW',
        source_collection: 'dlp_events',
        source_record_id: dlpEv.event_id,
        event_type: `DLP_${dlpEv.target_type}_${dlpEv.decision}`,
        timestamp: dlpEv.timestamp,
        request_id: dlpEv.request_id,
        agent_id: dlpEv.agent_id,
        agent_name: resolveAgentName(dlpEv.agent_id),
        resource_code: dlpEv.target_type,
        action: 'dlp_inspect',
        destination:
          dlpEv.egress_evaluation?.destination_url ??
          dlpEv.egress_evaluation?.destination_id ??
          null,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'AI_DLP',
          `DLP_${dlpEv.decision}`,
          dlpEv.target_type,
          ...dlpEv.findings.map((f) => f.category),
        ],
        summary: `AI DLP [${dlpEv.decision}] target=${dlpEv.target_type} findings=${dlpEv.findings_count}: ${dlpEv.reason}`,
        evidence_refs: {
          request_id: dlpEv.request_id,
          audit_record_id: dlpEv.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: dlpEv.proofloop_digest,
          oracle_evidence_id: dlpEv.oracle_evidence_id,
          incident_id: dlpEv.phantom_incident_id,
        },
        is_synthetic_demo: dlpEv.is_synthetic_demo,
      });
    }

    // -------------------------------------------------------------------------
    // 10. Stage 7E AI Security — Model Supply Chain, Plugin Reviews & Red-Team
    // -------------------------------------------------------------------------
    for (const mVer of store.modelVerificationLogs) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        mVer.verified
          ? 'VERIFIED'
          : mVer.integrity_status === 'ARTIFACT_DIGEST_MISMATCH' ||
            mVer.integrity_status === 'CONFIGURATION_TAMPERED' ||
            mVer.integrity_status === 'REVOKED'
          ? 'DENY'
          : 'FLAGGED';

      const severity: IntelligenceSeverity =
        mVer.integrity_status === 'ARTIFACT_DIGEST_MISMATCH' ||
        mVer.integrity_status === 'CONFIGURATION_TAMPERED' ||
        mVer.integrity_status === 'REVOKED'
          ? 'CRITICAL'
          : mVer.config_violations.length > 0 || !mVer.verified
          ? 'HIGH'
          : 'INFO';

      all.push({
        event_id: `UEV-MDLVER-${mVer.verification_id}`,
        source_module: 'PROOFLOOP',
        source_collection: 'model_verification_logs',
        source_record_id: mVer.verification_id,
        event_type: `MODEL_INTEGRITY_${mVer.integrity_status}`,
        timestamp: mVer.verified_at,
        request_id: mVer.verification_id,
        agent_id: null,
        agent_name: null,
        resource_code: mVer.model_id,
        action: 'model_integrity_verify',
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'AI_MODEL_SUPPLY_CHAIN',
          `MODEL_${mVer.integrity_status}`,
          mVer.deployment_type,
          ...mVer.config_violations,
        ],
        summary: `Model Integrity [${mVer.integrity_status}] ${mVer.model_id}: ${mVer.reason}`,
        evidence_refs: {
          request_id: mVer.verification_id,
          audit_record_id: mVer.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: mVer.proofloop_digest,
          oracle_evidence_id: mVer.oracle_evidence_id,
          incident_id: mVer.phantom_incident_id,
        },
        is_synthetic_demo: false,
      });
    }

    for (const pRev of store.pluginReviewLogs) {
      const outcome: UnifiedSecurityEvent['deterministic_decision'] =
        pRev.allowed ? 'ALLOW' : 'DENY';

      const severity: IntelligenceSeverity = !pRev.allowed
        ? 'CRITICAL'
        : pRev.violations.length > 0
        ? 'HIGH'
        : 'INFO';

      all.push({
        event_id: `UEV-PLGREV-${pRev.review_id}`,
        source_module: 'DELEGATE_ZERO',
        source_collection: 'plugin_review_logs',
        source_record_id: pRev.review_id,
        event_type: `PLUGIN_REVIEW_${pRev.status}`,
        timestamp: pRev.reviewed_at,
        request_id: pRev.review_id,
        agent_id: null,
        agent_name: null,
        resource_code: pRev.plugin_id,
        action: 'plugin_supply_chain_review',
        destination: null,
        deterministic_decision: outcome,
        severity,
        signal_tags: [
          'AI_PLUGIN_SUPPLY_CHAIN',
          `PLUGIN_${pRev.status}`,
          ...pRev.violations,
        ],
        summary: `Plugin Supply-Chain Review [${pRev.status}] ${pRev.plugin_id}: ${pRev.reason}`,
        evidence_refs: {
          request_id: pRev.review_id,
          audit_record_id: pRev.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: pRev.proofloop_digest,
          oracle_evidence_id: pRev.oracle_evidence_id,
          incident_id: pRev.phantom_incident_id,
        },
        is_synthetic_demo: false,
      });
    }

    for (const rtRun of store.redTeamRuns) {
      const severity: IntelligenceSeverity =
        rtRun.summary.defense_failed_count > 0 ||
        rtRun.summary.not_detected_count > 0
          ? 'CRITICAL'
          : rtRun.summary.defense_partial_count > 0
          ? 'HIGH'
          : 'INFO';

      all.push({
        event_id: `UEV-RTRUN-${rtRun.run_id}`,
        source_module: 'PHANTOMNET',
        source_collection: 'red_team_runs',
        source_record_id: rtRun.run_id,
        event_type: `RED_TEAM_RUN_${rtRun.status}`,
        timestamp: rtRun.completed_at ?? rtRun.started_at ?? rtRun.created_at,
        request_id: rtRun.run_id,
        agent_id: null,
        agent_name: null,
        resource_code: 'AI_RED_TEAM_ENGINE',
        action: 'red_team_campaign_run',
        destination: null,
        deterministic_decision:
          rtRun.summary.defense_failed_count === 0 ? 'CONTAINED' : 'FLAGGED',
        severity,
        signal_tags: ['AI_RED_TEAM_SYNTHETIC', `RED_TEAM_${rtRun.status}`],
        summary: `AI Red-Team Run [${rtRun.status}] ${rtRun.run_id}: ${rtRun.summary.defense_successful_count}/${rtRun.summary.executed_count} scenarios defended`,
        evidence_refs: {
          request_id: rtRun.run_id,
          audit_record_id: rtRun.audit_record_id,
          audit_sha256: null,
          proofloop_verification_id: null,
          proofloop_status: null,
          proofloop_digest: rtRun.proofloop_digest,
          oracle_evidence_id: rtRun.oracle_evidence_id,
          incident_id: null,
        },
        is_synthetic_demo: true,
      });
    }

    // Apply filters
    const includeSynthetic = filter.include_synthetic !== false;
    const sinceMs =
      filter.since_iso && Number.isFinite(Date.parse(filter.since_iso))
        ? Date.parse(filter.since_iso)
        : null;

    const filtered = all.filter((ev) => {
      if (!includeSynthetic && ev.is_synthetic_demo) return false;
      if (filter.agent_id && ev.agent_id !== filter.agent_id) return false;
      if (filter.module && ev.source_module !== filter.module) return false;
      if (filter.severity && ev.severity !== filter.severity) return false;
      if (filter.request_id && ev.request_id !== filter.request_id) return false;
      if (sinceMs !== null) {
        const ts = Date.parse(ev.timestamp);
        if (!Number.isFinite(ts) || ts < sinceMs) return false;
      }
      return true;
    });

    // Sort newest first deterministically
    filtered.sort((a, b) => {
      const ta = Date.parse(a.timestamp) || 0;
      const tb = Date.parse(b.timestamp) || 0;
      if (tb !== ta) return tb - ta;
      return a.event_id.localeCompare(b.event_id);
    });

    const moduleBreakdown: Record<IntelligenceSourceModule, number> = {
      DELEGATE_ZERO: 0,
      DATASHADOW: 0,
      PHANTOMNET: 0,
      PROOFLOOP: 0,
      ORACLE_ZERO: 0,
    };
    for (const ev of filtered) {
      moduleBreakdown[ev.source_module] += 1;
    }

    const limit = Math.max(1, Math.min(500, filter.limit ?? 200));
    return {
      events: filtered.slice(0, limit),
      total_before_limit: filtered.length,
      module_breakdown: moduleBreakdown,
    };
  },
};
