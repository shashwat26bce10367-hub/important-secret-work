import type { TrustFabricStore } from '../../store.ts';
import type {
  AttackSimulationResetResult,
  AttackSimulationRunRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';

const MAX_STORED_RUNS = 200;

export class SimulationNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SimulationNotFoundError';
  }
}

export class SimulationSafetyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SimulationSafetyError';
  }
}

const SECRET_TOKEN_REGEX = /\btf_(?:live|demo|sim)_[A-Za-z0-9_-]{8,}\b/g;

function sanitizeSecretsInValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return value.replace(SECRET_TOKEN_REGEX, '[REDACTED_SYNTHETIC_SECRET]');
  }
  if (Array.isArray(value)) {
    return value.map(sanitizeSecretsInValue);
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeSecretsInValue(v);
    }
    return out;
  }
  return value;
}

export const AttackResultService = {
  /**
   * Stores a sanitized simulation run record (guaranteeing zero secret leakage).
   */
  recordRun(
    store: TrustFabricStore,
    run: AttackSimulationRunRecord
  ): AttackSimulationRunRecord {
    const sanitized = sanitizeSecretsInValue(run) as AttackSimulationRunRecord;
    store.attackSimulationRuns.push(sanitized);
    if (store.attackSimulationRuns.length > MAX_STORED_RUNS) {
      store.attackSimulationRuns.shift();
    }
    return sanitized;
  },

  listRuns(
    store: TrustFabricStore,
    options: { scenario_id?: string | null; limit?: number } = {}
  ): AttackSimulationRunRecord[] {
    const limit = Math.max(1, Math.min(200, Math.floor(options.limit ?? 50)));
    let runs = [...store.attackSimulationRuns];
    if (options.scenario_id) {
      runs = runs.filter((r) => r.scenario_id === options.scenario_id);
    }
    return runs.reverse().slice(0, limit);
  },

  getRunById(
    store: TrustFabricStore,
    runId: string
  ): AttackSimulationRunRecord | null {
    return store.attackSimulationRuns.find((r) => r.run_id === runId) ?? null;
  },

  /**
   * Safe reset of a simulation run:
   * - Cleans ONLY isolated synthetic SIM-AGT-* actors, temporary synthetic credentials/permissions,
   *   and temporary synthetic containment created by this run.
   * - NEVER deletes AuditService records, ORACLE ZERO evidence/ledger, PROOFLOOP records,
   *   accessRequests, dataEvents, or PHANTOMNET incidents/events.
   * - Records an immutable AuditService + ORACLE ZERO entry documenting the reset.
   */
  resetRun(
    store: TrustFabricStore,
    runId: string,
    actor: string,
    reason?: string
  ): AttackSimulationResetResult {
    const run = this.getRunById(store, runId);
    if (!run) {
      throw new SimulationNotFoundError(`Simulation run '${runId}' not found.`);
    }

    const syntheticAgentIds = Array.from(
      new Set([run.attacker.agent_id, ...run.auxiliary_synthetic_agent_ids])
    );

    // Safety rail: refuse to touch any non-synthetic agent ID
    for (const aid of syntheticAgentIds) {
      if (!aid.startsWith('SIM-AGT-')) {
        throw new SimulationSafetyError(
          `Safety block: refusing to reset non-synthetic agent '${aid}'.`
        );
      }
    }

    const resetReason =
      reason?.trim() ||
      `Safe simulation reset for ${run.run_id} (${run.scenario_id}) — preserving all permanent audit & forensic evidence.`;

    let containmentReleased = false;
    // Release any active containment on synthetic incidents belonging to this run
    for (const incId of run.evidence_refs.incident_ids) {
      const incident = store.phantomIncidents.find(
        (i) => i.incident_id === incId
      );
      if (
        incident &&
        incident.agent_id.startsWith('SIM-AGT-') &&
        incident.containment_status === 'CONTAINED'
      ) {
        const agent = IdentityService.getAgent(store, incident.agent_id);
        if (agent && agent.status === 'SUSPENDED') {
          PhantomNetService.releaseContainment(store, incident.incident_id, {
            reason: resetReason,
            resolve_incident: true,
            executed_by: actor,
          });
          containmentReleased = true;
        }
      }
    }

    let credentialsRevoked = 0;
    let permissionsRevoked = 0;
    const cleanedAgents: string[] = [];

    for (const aid of syntheticAgentIds) {
      const agent = IdentityService.getAgent(store, aid);
      if (!agent) continue;

      // Revoke remaining active synthetic credentials & remove sandbox secrets
      for (const cred of store.credentials) {
        if (cred.agent_id === aid && cred.is_active) {
          IdentityService.revokeCredential(store, aid, cred.id, resetReason);
          credentialsRevoked += 1;
        }
      }
      store.demoSandboxSecrets.delete(aid);

      // Revoke remaining active synthetic permissions
      for (const perm of store.permissions) {
        if (perm.agent_id === aid && perm.status === 'ACTIVE') {
          AuthorizationService.revokePermission(store, aid, perm.id);
          permissionsRevoked += 1;
        }
      }

      // Revoke synthetic delegations involving this synthetic actor
      const nowIso = new Date().toISOString();
      for (const dlg of store.delegations) {
        if (
          (dlg.parent_agent_id === aid || dlg.child_agent_id === aid) &&
          dlg.is_active
        ) {
          dlg.is_active = false;
          dlg.revoked_at = nowIso;
        }
      }

      // Mark synthetic actor DEACTIVATED so it can never be reused after reset
      if (agent.status !== 'DEACTIVATED') {
        IdentityService.deactivateAgent(store, agent, resetReason);
      }
      cleanedAgents.push(aid);
    }

    const resetAt = new Date().toISOString();
    run.status = 'RESET';
    run.reset_at = resetAt;
    run.reset_by = actor;
    run.attacker.final_status =
      IdentityService.getAgent(store, run.attacker.agent_id)?.status ??
      'DEACTIVATED';
    if (containmentReleased) {
      run.containment_outcome.status = 'RELEASED_ON_RESET';
      run.containment_outcome.synthetic_agent_contained = false;
      run.containment_outcome.reason = `${run.containment_outcome.reason} Reset released synthetic containment while preserving permanent forensic evidence.`;
    }

    // Record immutable AuditService event + ORACLE ZERO evidence for the reset itself
    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Simulation Run Safely Reset',
      agent_id: run.attacker.agent_id,
      agent_name: run.attacker.agent_name,
      resource_name: run.scenario_id,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: run.run_id,
      summary: `Safely reset synthetic simulation run ${run.run_id} (${cleanedAgents.length} synthetic actor(s) cleaned; permanent audit/ORACLE ZERO evidence preserved).`,
      payload: {
        run_id: run.run_id,
        scenario_id: run.scenario_id,
        reset_by: actor,
        synthetic_agents_cleaned: cleanedAgents,
        synthetic_containment_released: containmentReleased,
        synthetic_credentials_revoked: credentialsRevoked,
        synthetic_permissions_revoked: permissionsRevoked,
        permanent_evidence_preserved: true,
        is_demo_data: true,
      },
    });

    const oracleIndexed = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: null,
      agent_id: run.attacker.agent_id,
      resource_id: run.scenario_id,
      event_timestamp: auditRec.created_at,
      provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
      provenance_reference: `ATTACK_SIMULATION:reset:${run.run_id}`,
      source_digest: auditRec.sha256_hash,
      decision: 'ALLOW',
      severity: 'INFO',
      audit_record_id: auditRec.id,
      incident_id: run.evidence_refs.incident_ids[0] ?? null,
      summary: `Safe simulation reset for ${run.run_id} (${run.scenario_title}) — permanent evidence preserved`,
      metadata: {
        run_id: run.run_id,
        scenario_id: run.scenario_id,
        reset_by: actor,
        permanent_evidence_preserved: true,
      },
      is_synthetic_demo: true,
      actor_reference: actor,
    });

    return {
      run_id: run.run_id,
      scenario_id: run.scenario_id,
      reset_at: resetAt,
      reset_by: actor,
      synthetic_agents_cleaned: cleanedAgents,
      synthetic_containment_released: containmentReleased,
      synthetic_credentials_revoked: credentialsRevoked,
      synthetic_permissions_revoked: permissionsRevoked,
      permanent_evidence_preserved: true,
      preserved_counts: {
        audit_records: store.auditRecords.length,
        oracle_evidence: store.oracleEvidence.length,
        proofloop_records: store.proofLoopRecords.length,
        phantom_incidents: store.phantomIncidents.length,
      },
      reset_audit_record_id: auditRec.id,
      reset_oracle_evidence_id: oracleIndexed.evidence.evidence_id,
    };
  },
};
