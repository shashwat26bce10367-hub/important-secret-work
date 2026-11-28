import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleComplianceDomainSummary,
  OracleComplianceReport,
  OraclePersistenceScope,
} from '../../types.ts';
import { OracleEvidenceRepository } from './oracleEvidenceRepository.ts';
import { OracleIntegrityService } from './oracleIntegrityService.ts';

function genComplianceReportId(): string {
  return `OCMP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const ORACLE_CERTIFICATION_DISCLAIMER =
  'INTERNAL SECURITY AND AUDIT EVIDENCE SUMMARY ONLY. This report summarizes operational telemetry and evidence indexed in TRUSTFABRIC NEXUS ORACLE ZERO. It does NOT represent formal ISO 27001, SOC 2, GDPR, HIPAA, or PCI-DSS certification or legal compliance attestation.';

export const OracleComplianceService = {
  generateSummaryReport(
    store: TrustFabricStore,
    options: {
      from_timestamp?: string | null;
      to_timestamp?: string | null;
      include_synthetic_demo?: boolean;
      domains?: string[];
      actor: string;
    }
  ): OracleComplianceReport {
    const generatedAt = new Date().toISOString();
    const { items: evidence } = OracleEvidenceRepository.listEvidence(store, {
      from_timestamp: options.from_timestamp ?? null,
      to_timestamp: options.to_timestamp ?? null,
      include_synthetic: options.include_synthetic_demo ?? true,
      limit: 500,
    });

    const integrity = OracleIntegrityService.verifyFullLedger(store, {
      recordIncidents: false,
    });

    const allowedDomains = options.domains && options.domains.length > 0
      ? new Set(options.domains)
      : null;

    const allDomains: OracleComplianceDomainSummary[] = [];

    // 1. Identity & Access Governance
    if (!allowedDomains || allowedDomains.has('IDENTITY_ACCESS_GOVERNANCE')) {
      const idItems = evidence.filter(
        (e) =>
          e.evidence_type === 'IDENTITY_EVIDENCE' ||
          e.evidence_type === 'CREDENTIAL_EVIDENCE' ||
          e.evidence_type === 'ACCESS_DECISION'
      );
      const activeAgents = store.agents.filter((a) => a.status === 'ACTIVE').length;
      const suspendedOrRevoked = store.agents.filter((a) => a.status !== 'ACTIVE').length;
      const revokedCreds = store.credentials.filter((c) => !c.is_active).length;
      const flagged = idItems.filter((e) => e.decision === 'DENY' || e.evidence_status === 'FLAGGED').length;

      allDomains.push({
        domain_id: 'IDENTITY_ACCESS_GOVERNANCE',
        title: 'Identity & Access Governance',
        status:
          idItems.length === 0
            ? 'INSUFFICIENT_EVIDENCE'
            : flagged > 0
            ? 'ATTENTION_REQUIRED'
            : 'SUFFICIENT_EVIDENCE',
        evidence_count: idItems.length,
        verified_count: idItems.filter((e) => e.proofloop_status === 'VERIFIED').length,
        failed_or_flagged_count: flagged,
        key_metrics: {
          registered_agents: store.agents.length,
          active_agents: activeAgents,
          suspended_or_revoked_agents: suspendedOrRevoked,
          revoked_credentials: revokedCreds,
          access_decisions_indexed: idItems.length,
        },
        summary: `Tracked ${store.agents.length} registered agent identities (${activeAgents} active, ${suspendedOrRevoked} suspended/revoked) with ${idItems.length} indexed identity/access evidence records.`,
      });
    }

    // 2. Least-Privilege Enforcement
    if (!allowedDomains || allowedDomains.has('LEAST_PRIVILEGE_ENFORCEMENT')) {
      const authzItems = evidence.filter(
        (e) =>
          e.evidence_type === 'AUTHORIZATION_EVIDENCE' ||
          e.evidence_type === 'ACCESS_DECISION'
      );
      const deniedCount = authzItems.filter((e) => e.decision === 'DENY').length;
      const activePerms = store.permissions.filter((p) => p.status === 'ACTIVE').length;
      const activeDelegations = store.delegations.filter((d) => d.is_active).length;

      allDomains.push({
        domain_id: 'LEAST_PRIVILEGE_ENFORCEMENT',
        title: 'Least-Privilege Enforcement (DELEGATE ZERO)',
        status:
          authzItems.length === 0 ? 'INSUFFICIENT_EVIDENCE' : 'SUFFICIENT_EVIDENCE',
        evidence_count: authzItems.length,
        verified_count: authzItems.filter((e) => e.proofloop_status === 'VERIFIED').length,
        failed_or_flagged_count: deniedCount,
        key_metrics: {
          active_permissions: activePerms,
          active_delegations: activeDelegations,
          gateway_allow_decisions: authzItems.filter((e) => e.decision === 'ALLOW').length,
          gateway_deny_decisions: deniedCount,
        },
        summary: `DELEGATE ZERO enforces ${activePerms} active scoped permissions and ${activeDelegations} bounded delegations; ${deniedCount} unauthorized request(s) blocked fail-closed.`,
      });
    }

    // 3. Data Access & Export Monitoring
    if (!allowedDomains || allowedDomains.has('DATA_ACCESS_EXPORT_MONITORING')) {
      const dataItems = evidence.filter(
        (e) =>
          e.evidence_type === 'DATA_MOVEMENT_EVIDENCE' ||
          e.evidence_type === 'EXPORT_EVIDENCE'
      );
      const blockedExports = store.ingestExports.filter((x) => x.decision === 'DENY').length;
      const allowedExports = store.ingestExports.filter((x) => x.decision === 'ALLOW').length;

      allDomains.push({
        domain_id: 'DATA_ACCESS_EXPORT_MONITORING',
        title: 'Data Access & Export Monitoring (DATASHADOW / Secure Receiver)',
        status:
          dataItems.length === 0
            ? 'INSUFFICIENT_EVIDENCE'
            : blockedExports > 0
            ? 'ATTENTION_REQUIRED'
            : 'SUFFICIENT_EVIDENCE',
        evidence_count: dataItems.length,
        verified_count: dataItems.filter((e) => e.integrity_status === 'INTACT').length,
        failed_or_flagged_count: blockedExports,
        key_metrics: {
          data_events_recorded: store.dataEvents.length,
          approved_destinations: store.destinations.filter((d) => d.status === 'ACTIVE').length,
          secure_exports_allowed: allowedExports,
          secure_exports_denied: blockedExports,
          confidential_raw_payloads_stored: 0,
        },
        summary: `Indexed ${dataItems.length} data movement/export evidence item(s) across ${store.destinations.length} configured destination(s); ${blockedExports} unapproved or policy-violating export(s) blocked.`,
      });
    }

    // 4. Security Incident Response
    if (!allowedDomains || allowedDomains.has('SECURITY_INCIDENT_RESPONSE')) {
      const incItems = evidence.filter(
        (e) =>
          e.evidence_type === 'SECURITY_INCIDENT' ||
          e.evidence_type === 'CONTAINMENT_ACTION'
      );
      const openIncidents = store.phantomIncidents.filter(
        (i) => i.status === 'NEW' || i.status === 'INVESTIGATING'
      ).length;

      allDomains.push({
        domain_id: 'SECURITY_INCIDENT_RESPONSE',
        title: 'Security Incident Response & Containment',
        status:
          openIncidents > 0
            ? 'ATTENTION_REQUIRED'
            : incItems.length === 0
            ? 'INSUFFICIENT_EVIDENCE'
            : 'SUFFICIENT_EVIDENCE',
        evidence_count: incItems.length,
        verified_count: incItems.filter((e) => e.integrity_status === 'INTACT').length,
        failed_or_flagged_count: openIncidents,
        key_metrics: {
          total_incidents: store.phantomIncidents.length,
          open_or_investigating_incidents: openIncidents,
          containment_actions_executed: store.phantomContainmentActions.length,
          forensic_investigations_recorded: store.oracleInvestigations.length,
        },
        summary: `${store.phantomIncidents.length} threat incident(s) tracked (${openIncidents} open/investigating), ${store.phantomContainmentActions.length} containment action(s), and ${store.oracleInvestigations.length} forensic investigation(s).`,
      });
    }

    // 5. Threat Detection (PHANTOMNET)
    if (!allowedDomains || allowedDomains.has('THREAT_DETECTION')) {
      const threatItems = evidence.filter(
        (e) =>
          e.evidence_type === 'THREAT_SIGNAL' || e.source_module === 'PHANTOMNET'
      );
      const criticalSignals = store.phantomThreatEvents.filter(
        (t) => t.raw_severity === 'CRITICAL'
      ).length;

      allDomains.push({
        domain_id: 'THREAT_DETECTION',
        title: 'Threat Detection & Deception Telemetry (PHANTOMNET)',
        status:
          criticalSignals > 0
            ? 'ATTENTION_REQUIRED'
            : threatItems.length === 0
            ? 'INSUFFICIENT_EVIDENCE'
            : 'SUFFICIENT_EVIDENCE',
        evidence_count: threatItems.length,
        verified_count: threatItems.filter((e) => e.integrity_status === 'INTACT').length,
        failed_or_flagged_count: criticalSignals,
        key_metrics: {
          active_decoys: store.decoys.filter((d) => d.status === 'ACTIVE').length,
          threat_signals_total: store.phantomThreatEvents.length,
          critical_threat_signals: criticalSignals,
          alerts_total: store.phantomAlerts.length,
        },
        summary: `PHANTOMNET detected ${store.phantomThreatEvents.length} behavioral/deception threat signal(s) (${criticalSignals} critical) across ${store.decoys.length} configured decoy resource(s).`,
      });
    }

    // 6. Verification Coverage (PROOFLOOP)
    if (!allowedDomains || allowedDomains.has('VERIFICATION_COVERAGE')) {
      const plRecords = store.proofLoopRecords;
      const verifiedPl = plRecords.filter((r) => r.verification_status === 'VERIFIED').length;
      const failedPl = plRecords.filter(
        (r) =>
          r.verification_status === 'VERIFICATION_FAILED' ||
          r.verification_status === 'INTEGRITY_ERROR'
      ).length;
      const incompletePl = plRecords.filter(
        (r) => r.verification_status === 'VERIFICATION_INCOMPLETE'
      ).length;
      const rate =
        plRecords.length > 0
          ? Number(((verifiedPl / plRecords.length) * 100).toFixed(1))
          : 0;

      allDomains.push({
        domain_id: 'VERIFICATION_COVERAGE',
        title: 'Independent Security Verification Coverage (PROOFLOOP)',
        status:
          plRecords.length === 0
            ? 'INSUFFICIENT_EVIDENCE'
            : failedPl > 0 || incompletePl > 0
            ? 'ATTENTION_REQUIRED'
            : 'SUFFICIENT_EVIDENCE',
        evidence_count: plRecords.length,
        verified_count: verifiedPl,
        failed_or_flagged_count: failedPl + incompletePl,
        key_metrics: {
          proofloop_total_verifications: plRecords.length,
          proofloop_verified: verifiedPl,
          proofloop_failed_or_error: failedPl,
          proofloop_incomplete: incompletePl,
          verification_pass_rate_pct: rate,
        },
        summary: `PROOFLOOP independently verified ${verifiedPl}/${plRecords.length} transaction(s) (${rate}% pass rate; ${failedPl} failed/error, ${incompletePl} incomplete).`,
      });
    }

    // 7. Audit Integrity (ORACLE ZERO + AuditService)
    if (!allowedDomains || allowedDomains.has('AUDIT_INTEGRITY')) {
      const incidentCount =
        store.oracleIntegrityIncidents.length +
        store.proofLoopIntegrityIncidents.length;
      allDomains.push({
        domain_id: 'AUDIT_INTEGRITY',
        title: 'Audit & Cryptographic Ledger Integrity (ORACLE ZERO)',
        status:
          integrity.status === 'INTACT' && incidentCount === 0
            ? 'SUFFICIENT_EVIDENCE'
            : integrity.status === 'NOT_VERIFIED'
            ? 'INSUFFICIENT_EVIDENCE'
            : 'ATTENTION_REQUIRED',
        evidence_count: store.oracleLedger.length,
        verified_count:
          integrity.status === 'INTACT' ? store.oracleLedger.length : 0,
        failed_or_flagged_count:
          integrity.tampered_evidence.length +
          integrity.broken_links.length +
          integrity.missing_sequences.length +
          integrity.duplicate_entries.length,
        key_metrics: {
          oracle_ledger_status: integrity.status,
          oracle_ledger_entries: store.oracleLedger.length,
          audit_chain_valid: integrity.audit_chain_valid,
          proofloop_chain_valid: integrity.proofloop_chain_valid,
          integrity_incidents_total: incidentCount,
          controlled_exports_recorded: store.oracleExports.length,
        },
        summary: `ORACLE ZERO ledger status is '${integrity.status}' across ${store.oracleLedger.length} sequential entry/entries (AuditService chain valid=${integrity.audit_chain_valid}, PROOFLOOP chain valid=${integrity.proofloop_chain_valid}).`,
      });
    }

    const containsSynthetic = evidence.some((e) => e.is_synthetic_demo);
    const persistenceScope: OraclePersistenceScope =
      evidence.some((e) => e.persistence_scope === 'OPERATOR_FIRESTORE_REST')
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';

    const knownLimitations = [
      'Autonomous server-side durable persistence is unavailable on the current AI Studio Starter Tier.',
      'Operator-authenticated Firestore REST persistence and recovery are supported, while unpersisted autonomous records remain PROCESS_LOCAL_RAM.',
      'Firestore security rules have not been deployed or evaluated in a live Firestore Emulator.',
      'This summary is an internal operational evidence overview and NOT an external compliance certification.',
    ];
    if (containsSynthetic) {
      knownLimitations.push(
        'Includes synthetic demo/simulation evidence explicitly flagged as is_synthetic_demo=true.'
      );
    }

    return {
      report_id: genComplianceReportId(),
      report_type: 'INTERNAL_SECURITY_EVIDENCE_SUMMARY',
      generated_at: generatedAt,
      generated_by: options.actor,
      time_window: {
        from_timestamp: options.from_timestamp ?? null,
        to_timestamp: options.to_timestamp ?? null,
      },
      overall_integrity_status: integrity.status,
      total_evidence_evaluated: evidence.length,
      contains_synthetic_demo_data: containsSynthetic,
      persistence_scope: persistenceScope,
      certification_disclaimer: ORACLE_CERTIFICATION_DISCLAIMER,
      known_limitations: knownLimitations,
      domains: allDomains,
    };
  },
};
