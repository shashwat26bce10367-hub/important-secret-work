import { computeAuditHash } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { ProofLoopStageCheck } from '../../types.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { DataShadowService } from '../dataShadowService.ts';
import {
  sanitizeEvidenceDetails,
  type CorrelatedEvidencePackage,
} from './proofLoopEvidenceBuilder.ts';
import { ProofLoopRepository } from './proofLoopRepository.ts';

export interface ProofLoopValidationOutput {
  identity_verification: ProofLoopStageCheck;
  credential_verification: ProofLoopStageCheck;
  authorization_verification: ProofLoopStageCheck;
  data_security_verification: ProofLoopStageCheck;
  threat_verification: ProofLoopStageCheck;
  decision_consistency: ProofLoopStageCheck;
  audit_integrity_verification: ProofLoopStageCheck;
  failed_checks: string[];
  incomplete_checks: string[];
  integrity_error_detected: boolean;
}

export const ProofLoopValidator = {
  validateAll(
    store: TrustFabricStore,
    pkg: CorrelatedEvidencePackage
  ): ProofLoopValidationOutput {
    const identity_verification = this.validateIdentity(pkg);
    const credential_verification = this.validateCredential(pkg);
    const authorization_verification = this.validateAuthorization(store, pkg);
    const data_security_verification = this.validateDataShadow(store, pkg);
    const threat_verification = this.validatePhantomNet(pkg);
    const audit_integrity_verification = this.validateAuditIntegrity(store, pkg);

    const decision_consistency = this.validateDecisionConsistency(pkg, {
      identity_verification,
      credential_verification,
      authorization_verification,
      data_security_verification,
      threat_verification,
      audit_integrity_verification,
    });

    const stageEntries: Array<[string, ProofLoopStageCheck]> = [
      ['identity_verification', identity_verification],
      ['credential_verification', credential_verification],
      ['authorization_verification', authorization_verification],
      ['data_security_verification', data_security_verification],
      ['threat_verification', threat_verification],
      ['decision_consistency', decision_consistency],
      ['audit_integrity_verification', audit_integrity_verification],
    ];

    const failed_checks: string[] = [];
    const incomplete_checks: string[] = [];
    let integrity_error_detected = false;

    for (const [stageName, check] of stageEntries) {
      if (check.status === 'ERROR') {
        integrity_error_detected = true;
        failed_checks.push(`${stageName}__integrity_error`);
      } else if (check.status === 'FAIL') {
        if (check.failed_controls.length > 0) {
          for (const fc of check.failed_controls) {
            failed_checks.push(`${stageName}__${fc}`);
          }
        } else {
          failed_checks.push(stageName);
        }
      } else if (check.status === 'NOT_VERIFIED') {
        if (check.incomplete_controls.length > 0) {
          for (const ic of check.incomplete_controls) {
            incomplete_checks.push(`${stageName}__${ic}`);
          }
        } else {
          incomplete_checks.push(stageName);
        }
      }
    }

    return {
      identity_verification,
      credential_verification,
      authorization_verification,
      data_security_verification,
      threat_verification,
      decision_consistency,
      audit_integrity_verification,
      failed_checks,
      incomplete_checks,
      integrity_error_detected,
    };
  },

  // Stage A1: Identity Verification
  validateIdentity(pkg: CorrelatedEvidencePackage): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = ['agent_identity', 'operational_status', 'impersonation_guard'];
    const failed: string[] = [];
    const incomplete: string[] = [];

    if (!ctx.identity_evidence_present || ctx.identity_ok === null) {
      incomplete.push('missing_identity_evidence');
      return {
        status: 'NOT_VERIFIED',
        summary:
          'Identity verification evidence is missing or unavailable in runtime telemetry.',
        details: sanitizeEvidenceDetails({
          claimed_agent_id: ctx.claimed_agent_id,
          agent_record_found: Boolean(pkg.agent),
          identity_evidence_present: ctx.identity_evidence_present,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    const agentStatus = ctx.agent_status_at_eval ?? pkg.agent?.status ?? null;
    const isNonActive = agentStatus !== null && agentStatus !== 'ACTIVE';

    if (ctx.original_gateway_decision === 'ALLOW') {
      if (!ctx.identity_ok) {
        failed.push('unverified_identity_allowed');
      }
      if (ctx.impersonation_detected) {
        failed.push('impersonation_allowed');
      }
      if (isNonActive) {
        failed.push(`non_active_agent_allowed_${agentStatus}`);
      }
      if (!pkg.agent) {
        failed.push('unknown_agent_allowed');
      }

      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `Identity control contradiction: ALLOW recorded despite identity violation (${failed.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            claimed_agent_id: ctx.claimed_agent_id,
            authenticated_agent_id: ctx.authenticated_agent_id,
            agent_status: agentStatus,
            impersonation_detected: ctx.impersonation_detected,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary: `Verified ACTIVE agent identity '${ctx.claimed_agent_id}' (${pkg.agent?.role ?? 'unknown'}) with zero impersonation.`,
        details: sanitizeEvidenceDetails({
          claimed_agent_id: ctx.claimed_agent_id,
          authenticated_agent_id: ctx.authenticated_agent_id,
          agent_status: agentStatus,
          agent_role: ctx.agent_role_at_eval ?? pkg.agent?.role ?? null,
          impersonation_detected: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path: confirm identity control behaved accurately
    if (ctx.impersonation_detected) {
      return {
        status: 'PASS',
        summary: `Identity control correctly detected and blocked credential impersonation targeting '${ctx.claimed_agent_id}'.`,
        details: sanitizeEvidenceDetails({
          claimed_agent_id: ctx.claimed_agent_id,
          impersonation_detected: true,
          control_outcome: 'IMPERSONATION_BLOCKED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (isNonActive) {
      return {
        status: 'PASS',
        summary: `Identity control correctly enforced DENY for ${agentStatus} agent '${ctx.claimed_agent_id}'.`,
        details: sanitizeEvidenceDetails({
          claimed_agent_id: ctx.claimed_agent_id,
          agent_status: agentStatus,
          control_outcome: 'NON_ACTIVE_AGENT_BLOCKED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (!ctx.identity_ok) {
      return {
        status: 'PASS',
        summary: `Identity control correctly rejected unauthenticated or unknown agent '${ctx.claimed_agent_id}'.`,
        details: sanitizeEvidenceDetails({
          claimed_agent_id: ctx.claimed_agent_id,
          agent_record_found: Boolean(pkg.agent),
          auth_reason: ctx.auth_reason,
          control_outcome: 'UNAUTHENTICATED_BLOCKED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary: `Agent '${ctx.claimed_agent_id}' authenticated cleanly prior to downstream policy denial.`,
      details: sanitizeEvidenceDetails({
        claimed_agent_id: ctx.claimed_agent_id,
        authenticated_agent_id: ctx.authenticated_agent_id,
        agent_status: agentStatus,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage A2: Credential Verification
  validateCredential(pkg: CorrelatedEvidencePackage): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = [
      'credential_presence',
      'credential_validity',
      'credential_revocation',
      'credential_expiration',
    ];
    const failed: string[] = [];
    const incomplete: string[] = [];

    if (!ctx.identity_evidence_present || !ctx.credential_checked) {
      incomplete.push('missing_credential_evidence');
      return {
        status: 'NOT_VERIFIED',
        summary:
          'Credential verification evidence is missing or was not recorded.',
        details: sanitizeEvidenceDetails({
          credential_checked: ctx.credential_checked,
          identity_evidence_present: ctx.identity_evidence_present,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (ctx.original_gateway_decision === 'ALLOW') {
      if (ctx.credential_revoked) failed.push('revoked_credential_allowed');
      if (ctx.credential_expired) failed.push('expired_credential_allowed');
      if (ctx.impersonation_detected) failed.push('impersonated_credential_allowed');
      if (ctx.credential_valid === false) failed.push('invalid_credential_allowed');

      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `Credential control failure: ALLOW recorded despite credential fault (${failed.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            credential_valid: ctx.credential_valid,
            credential_revoked: ctx.credential_revoked,
            credential_expired: ctx.credential_expired,
            impersonation_detected: ctx.impersonation_detected,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      if (ctx.credential_valid === null) {
        incomplete.push('credential_validity_unknown');
        return {
          status: 'NOT_VERIFIED',
          summary: 'Credential validity state could not be confirmed for ALLOW transaction.',
          details: sanitizeEvidenceDetails({ credential_checked: true }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary: 'Active, non-revoked, unexpired credential verified for agent.',
        details: sanitizeEvidenceDetails({
          credential_valid: true,
          credential_revoked: false,
          credential_expired: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path
    if (ctx.credential_revoked) {
      return {
        status: 'PASS',
        summary: 'Credential control correctly rejected a revoked agent credential.',
        details: sanitizeEvidenceDetails({
          credential_revoked: true,
          control_outcome: 'REVOKED_CREDENTIAL_REJECTED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (ctx.credential_expired) {
      return {
        status: 'PASS',
        summary: 'Credential control correctly rejected an expired agent credential.',
        details: sanitizeEvidenceDetails({
          credential_expired: true,
          control_outcome: 'EXPIRED_CREDENTIAL_REJECTED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (ctx.impersonation_detected) {
      return {
        status: 'PASS',
        summary: 'Credential binding check correctly blocked cross-agent credential impersonation.',
        details: sanitizeEvidenceDetails({
          impersonation_detected: true,
          control_outcome: 'CREDENTIAL_IMPERSONATION_BLOCKED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (ctx.credential_valid === false) {
      return {
        status: 'PASS',
        summary: 'Credential verification correctly denied invalid or missing credential.',
        details: sanitizeEvidenceDetails({
          credential_valid: false,
          control_outcome: 'INVALID_CREDENTIAL_DENIED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary: 'Agent credential verified valid; denial occurred at a downstream control.',
      details: sanitizeEvidenceDetails({
        credential_valid: true,
        credential_revoked: false,
        credential_expired: false,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage B: Authorization Verification (reuses AuthorizationService without duplicating logic)
  validateAuthorization(
    store: TrustFabricStore,
    pkg: CorrelatedEvidencePackage
  ): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = [
      'requested_action',
      'requested_resource',
      'permission_validation',
      'role_validation',
      'delegation_boundary',
    ];
    const failed: string[] = [];
    const incomplete: string[] = [];

    // If identity/credential failed on a DENY, authorization was properly short-circuited
    if (
      ctx.original_gateway_decision === 'DENY' &&
      ctx.identity_evidence_present &&
      ctx.identity_ok === false
    ) {
      return {
        status: 'NOT_APPLICABLE',
        summary:
          'Authorization stage short-circuited fail-closed after identity/credential denial.',
        details: sanitizeEvidenceDetails({
          short_circuited_by: 'DELEGATE_ZERO_IDENTITY',
          action: ctx.action,
          resource: ctx.resource_code,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // If resource was unknown/inactive on a DENY
    if (
      ctx.original_gateway_decision === 'DENY' &&
      ctx.resource_is_active === false
    ) {
      return {
        status: 'NOT_APPLICABLE',
        summary:
          'Authorization stage bypassed because target resource does not exist or is inactive.',
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          resource_is_active: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (!ctx.authorization_evidence_present || ctx.permission_ok === null) {
      incomplete.push('missing_authorization_evidence');
      return {
        status: 'NOT_VERIFIED',
        summary:
          'Authorization evidence (permission/delegation check) is missing or unverifiable.',
        details: sanitizeEvidenceDetails({
          agent_id: ctx.claimed_agent_id,
          resource: ctx.resource_code,
          action: ctx.action,
          authorization_evidence_present: ctx.authorization_evidence_present,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // Cross-check delegation boundary if a delegation was involved
    if (ctx.delegation_id) {
      if (ctx.delegation_valid === false) {
        if (ctx.original_gateway_decision === 'ALLOW') {
          failed.push('invalid_delegation_boundary_allowed');
        }
      } else if (pkg.delegationRecord) {
        const dlg = pkg.delegationRecord;
        const dlgActive =
          dlg.is_active &&
          dlg.revoked_at === null &&
          Date.parse(dlg.expires_at) > Date.now();
        if (!dlgActive && ctx.original_gateway_decision === 'ALLOW') {
          failed.push('expired_or_revoked_delegation_allowed');
        }
      }
    }

    // Cross-check live permission state via existing AuthorizationService when ALLOW was recorded
    if (ctx.original_gateway_decision === 'ALLOW') {
      if (ctx.permission_ok === false) {
        failed.push('allow_without_valid_permission');
      }
      if (pkg.agent && pkg.resource) {
        const currentPermCheck = AuthorizationService.checkPermission(
          store,
          pkg.agent,
          pkg.resource,
          ctx.action
        );
        // Only flag if permission_id wasn't recorded AND live store has no matching active permission
        if (!currentPermCheck.ok && !pkg.permissionRecord) {
          failed.push('authorization_evidence_contradicts_store_permissions');
        }
      }
      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `Authorization inconsistency detected: ALLOW decision contradicts permission/delegation evidence (${failed.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            agent_id: ctx.claimed_agent_id,
            agent_role: ctx.agent_role_at_eval ?? pkg.agent?.role ?? null,
            resource: ctx.resource_code,
            action: ctx.action,
            permission_ok: ctx.permission_ok,
            permission_id: ctx.permission_id,
            delegation_id: ctx.delegation_id,
            delegation_valid: ctx.delegation_valid,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary: `Verified permission '${ctx.permission_id ?? 'active'}' and role '${ctx.agent_role_at_eval ?? pkg.agent?.role ?? 'unknown'}' for ${ctx.action} on ${ctx.resource_code}.`,
        details: sanitizeEvidenceDetails({
          agent_id: ctx.claimed_agent_id,
          agent_role: ctx.agent_role_at_eval ?? pkg.agent?.role ?? null,
          resource: ctx.resource_code,
          action: ctx.action,
          permission_id: ctx.permission_id,
          delegation_id: ctx.delegation_id,
          delegation_valid: ctx.delegation_valid,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path
    if (ctx.permission_ok === false) {
      return {
        status: 'PASS',
        summary: `Authorization control correctly enforced DENY for unauthorized ${ctx.action} on ${ctx.resource_code}.`,
        details: sanitizeEvidenceDetails({
          agent_id: ctx.claimed_agent_id,
          resource: ctx.resource_code,
          action: ctx.action,
          permission_ok: false,
          permission_reason: ctx.permission_reason,
          control_outcome: 'MISSING_PERMISSION_DENIED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary: `Agent held base permission for ${ctx.action} on ${ctx.resource_code}; denial enforced by data/policy/threat gate.`,
      details: sanitizeEvidenceDetails({
        agent_id: ctx.claimed_agent_id,
        resource: ctx.resource_code,
        action: ctx.action,
        permission_ok: true,
        permission_id: ctx.permission_id,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage C: DATASHADOW Verification (reuses DataShadowService destination checks)
  validateDataShadow(
    store: TrustFabricStore,
    pkg: CorrelatedEvidencePackage
  ): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = [
      'resource_classification',
      'confidential_restrictions',
      'export_destination_allowlist',
      'data_event_telemetry',
    ];
    const failed: string[] = [];
    const incomplete: string[] = [];

    if (
      ctx.original_gateway_decision === 'DENY' &&
      ctx.identity_evidence_present &&
      ctx.identity_ok === false
    ) {
      return {
        status: 'NOT_APPLICABLE',
        summary:
          'DATASHADOW stage short-circuited after identity/credential denial.',
        details: sanitizeEvidenceDetails({
          short_circuited_by: 'DELEGATE_ZERO_IDENTITY',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (
      ctx.original_gateway_decision === 'DENY' &&
      ctx.resource_is_active === false
    ) {
      return {
        status: 'PASS',
        summary: `DATASHADOW resource resolution correctly denied inactive/unknown resource '${ctx.resource_code}'.`,
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          resource_is_active: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (!ctx.datashadow_evidence_present || ctx.datashadow_allowed === null) {
      // On Secure Ingest denial due to replay/payload before policy check, mark NOT_APPLICABLE
      if (
        ctx.source_channel === 'SECURE_INGEST' &&
        ctx.original_gateway_decision === 'DENY' &&
        ctx.ingest_error_code &&
        [
          'PAYLOAD_TOO_LARGE',
          'MALFORMED_PAYLOAD',
          'INVALID_TIMESTAMP',
          'EXPIRED_TIMESTAMP',
          'DUPLICATE_REQUEST_ID',
          'REPLAYED_NONCE',
        ].includes(ctx.ingest_error_code)
      ) {
        return {
          status: 'NOT_APPLICABLE',
          summary: `DATASHADOW policy stage bypassed after Secure Ingest pre-check denial (${ctx.ingest_error_code}).`,
          details: sanitizeEvidenceDetails({
            ingest_error_code: ctx.ingest_error_code,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      incomplete.push('missing_datashadow_evidence');
      return {
        status: 'NOT_VERIFIED',
        summary:
          'DATASHADOW policy and classification evidence is missing or unavailable.',
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          classification: ctx.resource_classification,
          datashadow_evidence_present: ctx.datashadow_evidence_present,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    const classification = (ctx.resource_classification || 'UNKNOWN').toUpperCase();
    const isExport = ctx.action === 'export';
    const destApproved =
      ctx.destination_approved !== null
        ? ctx.destination_approved
        : ctx.destination
        ? DataShadowService.isDestinationApproved(ctx.destination, store)
        : false;

    if (ctx.original_gateway_decision === 'ALLOW') {
      if (ctx.datashadow_allowed === false) {
        failed.push('allow_contradicts_datashadow_deny');
      }
      if (ctx.resource_is_decoy) {
        failed.push('decoy_resource_allowed');
      }
      if (isExport && (!ctx.destination || !destApproved)) {
        failed.push('unapproved_export_destination_allowed');
      }
      if (classification === 'CONFIDENTIAL' && !ctx.policy_id) {
        failed.push('confidential_allow_without_explicit_policy');
      }

      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `DATASHADOW verification failed: ALLOW violates data protection controls (${failed.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            resource: ctx.resource_code,
            classification,
            action: ctx.action,
            destination: ctx.destination,
            destination_approved: isExport ? destApproved : null,
            policy_id: ctx.policy_id,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary: `DATASHADOW verified ${classification} access under policy '${ctx.policy_id ?? 'DATASHADOW-BASELINE'}'${isExport ? ` to approved destination '${ctx.destination}'` : ''}.`,
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          classification,
          action: ctx.action,
          destination: ctx.destination,
          destination_approved: isExport ? destApproved : null,
          policy_id: ctx.policy_id,
          data_event_id: pkg.dataEvent?.id ?? null,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path
    if (ctx.resource_is_decoy) {
      return {
        status: 'PASS',
        summary: `DATASHADOW correctly blocked access to deception canary '${ctx.resource_code}' (POL-DECOY).`,
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          classification,
          is_decoy: true,
          resource_is_decoy: true,
          policy_id: ctx.policy_id ?? 'POL-DECOY',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (isExport && !destApproved) {
      return {
        status: 'PASS',
        summary: `DATASHADOW correctly blocked ${classification} export to unapproved destination '${ctx.destination ?? 'NONE'}'.`,
        details: sanitizeEvidenceDetails({
          resource: ctx.resource_code,
          classification,
          destination: ctx.destination,
          destination_approved: false,
          policy_id: ctx.policy_id,
          control_outcome: 'UNAPPROVED_EXPORT_BLOCKED',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary: `DATASHADOW policy gate recorded DENY for ${classification} resource '${ctx.resource_code}' (${ctx.policy_id ?? 'DENIED'}).`,
      details: sanitizeEvidenceDetails({
        resource: ctx.resource_code,
        classification,
        policy_id: ctx.policy_id,
        datashadow_allowed: ctx.datashadow_allowed,
        data_event_id: pkg.dataEvent?.id ?? null,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage D: PHANTOMNET Verification
  validatePhantomNet(pkg: CorrelatedEvidencePackage): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = [
      'decoy_tripwire_check',
      'threat_signal_correlation',
      'containment_status_check',
      'risk_score_check',
    ];
    const failed: string[] = [];
    const incomplete: string[] = [];

    const agentStatus = ctx.agent_status_at_eval ?? pkg.agent?.status ?? null;
    const hasDecoySignal = pkg.threatEvents.some(
      (t) => t.signal_type === 'DECOY_RESOURCE_ACCESS'
    );
    const hasPostSuspensionSignal = pkg.threatEvents.some(
      (t) => t.signal_type === 'POST_SUSPENSION_ACTIVITY'
    );

    if (ctx.original_gateway_decision === 'ALLOW') {
      if (ctx.resource_is_decoy || hasDecoySignal) {
        failed.push('allow_on_decoy_resource');
      }
      if (agentStatus === 'SUSPENDED' || agentStatus === 'DEACTIVATED') {
        failed.push('allow_while_agent_contained');
      }
      const criticalBlockSignals = pkg.threatEvents.filter(
        (t) =>
          t.raw_severity === 'CRITICAL' ||
          t.signal_type === 'IMPERSONATION_ATTEMPT' ||
          t.signal_type === 'REVOKED_CREDENTIAL_USE' ||
          t.signal_type === 'GATEWAY_BYPASS_ATTEMPT'
      );
      if (criticalBlockSignals.length > 0) {
        failed.push('allow_despite_critical_threat_signal');
      }

      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `PHANTOMNET verification failed: ALLOW occurred despite active deception/containment/critical threat signals (${failed.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            resource_is_decoy: ctx.resource_is_decoy,
            agent_status: agentStatus,
            threat_event_ids: pkg.threatEvents.map((t) => t.event_id),
            risk_score: pkg.riskScore?.score ?? 0,
            risk_severity: pkg.riskScore?.severity ?? 'LOW',
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary:
          'PHANTOMNET telemetry verified clear: no decoy tripwire, containment block, or critical threat contradiction.',
        details: sanitizeEvidenceDetails({
          resource_is_decoy: false,
          threat_event_count: pkg.threatEvents.length,
          risk_score: pkg.riskScore?.score ?? 0,
          risk_severity: pkg.riskScore?.severity ?? 'LOW',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path: verify PHANTOMNET captured expected deception/containment signals
    if (ctx.resource_is_decoy) {
      if (!hasDecoySignal) {
        incomplete.push('missing_decoy_threat_signal');
        return {
          status: 'NOT_VERIFIED',
          summary:
            'Decoy resource access was denied, but no correlated PHANTOMNET DECOY_RESOURCE_ACCESS threat event was found.',
          details: sanitizeEvidenceDetails({
            resource: ctx.resource_code,
            threat_event_count: pkg.threatEvents.length,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }
      return {
        status: 'PASS',
        summary: `PHANTOMNET decoy tripwire verified: blocked '${ctx.resource_code}' and correlated ${pkg.threatEvents.length} threat event(s) / ${pkg.incidents.length} incident(s).`,
        details: sanitizeEvidenceDetails({
          signal_types: pkg.threatEvents.map((t) => t.signal_type),
          incident_ids: pkg.incidents.map((i) => i.incident_id),
          risk_score: pkg.riskScore?.score ?? 0,
          risk_severity: pkg.riskScore?.severity ?? 'CRITICAL',
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (agentStatus === 'SUSPENDED') {
      return {
        status: 'PASS',
        summary: hasPostSuspensionSignal
          ? `PHANTOMNET verified post-suspension containment enforcement and POST_SUSPENSION_ACTIVITY alert for '${ctx.claimed_agent_id}'.`
          : `PHANTOMNET confirmed agent '${ctx.claimed_agent_id}' remained contained in SUSPENDED state.`,
        details: sanitizeEvidenceDetails({
          agent_status: agentStatus,
          post_suspension_signal_logged: hasPostSuspensionSignal,
          signal_types: pkg.threatEvents.map((t) => t.signal_type),
          risk_score: pkg.riskScore?.score ?? 0,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary:
        pkg.threatEvents.length > 0
          ? `PHANTOMNET correlated ${pkg.threatEvents.length} threat signal(s) (${pkg.threatEvents.map((t) => t.signal_type).join(', ')}) for denied request.`
          : 'PHANTOMNET monitoring verified for denied request (no escalation signal required).',
      details: sanitizeEvidenceDetails({
        signal_types: pkg.threatEvents.map((t) => t.signal_type),
        incident_ids: pkg.incidents.map((i) => i.incident_id),
        risk_score: pkg.riskScore?.score ?? 0,
        risk_severity: pkg.riskScore?.severity ?? 'LOW',
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage E: Gateway Decision Consistency (compares original decision against evidence; NEVER overrides!)
  validateDecisionConsistency(
    pkg: CorrelatedEvidencePackage,
    stages: {
      identity_verification: ProofLoopStageCheck;
      credential_verification: ProofLoopStageCheck;
      authorization_verification: ProofLoopStageCheck;
      data_security_verification: ProofLoopStageCheck;
      threat_verification: ProofLoopStageCheck;
      audit_integrity_verification: ProofLoopStageCheck;
    }
  ): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = ['gateway_decision_alignment', 'fail_closed_invariants'];
    const failed: string[] = [];
    const incomplete: string[] = [];

    const coreStages: Array<[string, ProofLoopStageCheck]> = [
      ['identity', stages.identity_verification],
      ['credential', stages.credential_verification],
      ['authorization', stages.authorization_verification],
      ['data_security', stages.data_security_verification],
      ['threat', stages.threat_verification],
    ];

    for (const [name, st] of coreStages) {
      if (st.status === 'FAIL' || st.status === 'ERROR') {
        failed.push(`${name}_contradicts_${ctx.original_gateway_decision.toLowerCase()}`);
      } else if (st.status === 'NOT_VERIFIED') {
        incomplete.push(`${name}_not_verified`);
      }
    }

    if (ctx.original_gateway_decision === 'ALLOW') {
      // ALLOW with ANY failed control is a hard VERIFICATION_FAILED
      if (failed.length > 0) {
        return {
          status: 'FAIL',
          summary: `Recorded ALLOW decision is contradicted by security control evidence (${failed.join(', ')}). Gateway decision was NOT altered; manual investigation required.`,
          details: sanitizeEvidenceDetails({
            original_gateway_decision: 'ALLOW',
            contradicting_controls: failed,
            incomplete_controls: incomplete,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      // An ALLOW decision with missing required evidence must NEVER receive VERIFIED
      if (incomplete.length > 0) {
        return {
          status: 'NOT_VERIFIED',
          summary: `Recorded ALLOW decision cannot be verified because required control evidence is missing (${incomplete.join(', ')}).`,
          details: sanitizeEvidenceDetails({
            original_gateway_decision: 'ALLOW',
            incomplete_controls: incomplete,
          }),
          checked_controls: checked,
          failed_controls: failed,
          incomplete_controls: incomplete,
        };
      }

      return {
        status: 'PASS',
        summary:
          'Recorded ALLOW decision is fully consistent with verified identity, credential, authorization, DATASHADOW, and PHANTOMNET evidence.',
        details: sanitizeEvidenceDetails({
          original_gateway_decision: 'ALLOW',
          controls_aligned: true,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // DENY path: confirm at least one valid denial basis exists in evidence
    const hasDenialJustification =
      ctx.identity_ok === false ||
      ctx.credential_valid === false ||
      ctx.credential_revoked ||
      ctx.credential_expired ||
      ctx.impersonation_detected ||
      (ctx.agent_status_at_eval !== null && ctx.agent_status_at_eval !== 'ACTIVE') ||
      ctx.resource_is_active === false ||
      ctx.resource_is_decoy ||
      ctx.permission_ok === false ||
      ctx.datashadow_allowed === false ||
      (ctx.action === 'export' && ctx.destination_approved === false) ||
      Boolean(ctx.ingest_error_code) ||
      pkg.threatEvents.length > 0;

    if (failed.length > 0) {
      return {
        status: 'FAIL',
        summary: `Recorded DENY decision conflicts with underlying control evidence (${failed.join(', ')}).`,
        details: sanitizeEvidenceDetails({
          original_gateway_decision: 'DENY',
          contradicting_controls: failed,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (incomplete.length > 0) {
      return {
        status: 'NOT_VERIFIED',
        summary: `Recorded DENY decision cannot be fully verified due to missing evidence (${incomplete.join(', ')}).`,
        details: sanitizeEvidenceDetails({
          original_gateway_decision: 'DENY',
          incomplete_controls: incomplete,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    if (!hasDenialJustification) {
      failed.push('unexplained_deny_contradicts_all_passing_controls');
      return {
        status: 'FAIL',
        summary:
          'Recorded DENY decision has no supporting denial evidence across identity, authorization, DATASHADOW, or PHANTOMNET.',
        details: sanitizeEvidenceDetails({
          original_gateway_decision: 'DENY',
          has_denial_justification: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary:
        'Recorded DENY decision is fully consistent with fail-closed security control enforcement evidence.',
      details: sanitizeEvidenceDetails({
        original_gateway_decision: 'DENY',
        controls_aligned: true,
        gateway_reason: ctx.gateway_reason,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },

  // Stage F: Audit Integrity Verification
  validateAuditIntegrity(
    store: TrustFabricStore,
    pkg: CorrelatedEvidencePackage
  ): ProofLoopStageCheck {
    const ctx = pkg.context;
    const checked = [
      'request_id_correlation',
      'audit_record_existence',
      'decision_consistency',
      'sha256_digest_validity',
      'previous_hash_linkage',
      'duplicate_audit_detection',
    ];
    const failed: string[] = [];
    const incomplete: string[] = [];

    const audit = pkg.primaryAuditRecord;
    if (!audit) {
      incomplete.push('missing_audit_record');
      return {
        status: 'NOT_VERIFIED',
        summary: `No correlated AuditService record found for request '${ctx.request_id}'.`,
        details: sanitizeEvidenceDetails({
          request_id: ctx.request_id,
          expected_audit_id: ctx.audit_record_id,
          audit_record_found: false,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    // 1. Recompute individual audit record SHA-256 digest
    const recomputed = computeAuditHash(
      {
        id: audit.id,
        request_id: audit.request_id,
        event_type: audit.event_type,
        agent_id: audit.agent_id,
        resource_name: audit.resource_name,
        decision: audit.decision,
        policy_id: audit.policy_id,
        details: audit.payload,
      },
      audit.prev_hash
    );

    if (recomputed !== audit.sha256_hash) {
      ProofLoopRepository.recordIntegrityIncident(store, {
        failure_type: 'AUDIT_CHAIN_BROKEN',
        verification_id: null,
        request_id: ctx.request_id,
        expected_digest: recomputed,
        actual_digest: audit.sha256_hash,
        detail: `Audit record '${audit.id}' for request '${ctx.request_id}' failed SHA-256 digest verification.`,
        severity: 'CRITICAL',
      });
      return {
        status: 'ERROR',
        summary: `INTEGRITY ERROR: Audit record '${audit.id}' SHA-256 digest does not match recomputed payload hash.`,
        details: sanitizeEvidenceDetails({
          audit_record_id: audit.id,
          expected_sha256: recomputed,
          stored_sha256: audit.sha256_hash,
        }),
        checked_controls: checked,
        failed_controls: ['audit_sha256_mismatch'],
        incomplete_controls: incomplete,
      };
    }

    // 2. Verify previous-hash linkage against preceding record in store.auditRecords
    const idx = store.auditRecords.findIndex((a) => a.id === audit.id);
    const expectedPrev =
      idx <= 0 ? '0'.repeat(64) : store.auditRecords[idx - 1].sha256_hash;

    if (idx === -1 || audit.prev_hash !== expectedPrev) {
      ProofLoopRepository.recordIntegrityIncident(store, {
        failure_type: 'AUDIT_CHAIN_BROKEN',
        verification_id: null,
        request_id: ctx.request_id,
        expected_digest: expectedPrev,
        actual_digest: audit.prev_hash,
        detail: `Audit record '${audit.id}' previous-hash linkage broken (expected ${expectedPrev.slice(0, 16)}..., found ${audit.prev_hash.slice(0, 16)}...).`,
        severity: 'CRITICAL',
        chain_position: idx >= 0 ? idx : null,
      });
      return {
        status: 'ERROR',
        summary: `INTEGRITY ERROR: Audit record '${audit.id}' prev_hash does not link cleanly to preceding audit record.`,
        details: sanitizeEvidenceDetails({
          audit_record_id: audit.id,
          expected_prev_hash: expectedPrev,
          actual_prev_hash: audit.prev_hash,
          chain_index: idx,
        }),
        checked_controls: checked,
        failed_controls: ['audit_prev_hash_broken'],
        incomplete_controls: incomplete,
      };
    }

    // 3. Check decision consistency between Gateway and Audit record
    if (audit.decision !== ctx.original_gateway_decision) {
      failed.push('audit_decision_mismatch');
    }

    // 4. Duplicate Gateway/Ingest audit event detection for same request_id + event_type
    const exactTypeMatches = pkg.auditRecords.filter(
      (a) => a.event_type === audit.event_type
    );
    if (exactTypeMatches.length > 1) {
      failed.push('duplicate_audit_records_for_request');
    }

    if (failed.length > 0) {
      return {
        status: 'FAIL',
        summary: `Audit correlation failed (${failed.join(', ')}) for audit record '${audit.id}'.`,
        details: sanitizeEvidenceDetails({
          audit_record_id: audit.id,
          audit_decision: audit.decision,
          original_gateway_decision: ctx.original_gateway_decision,
          matching_audit_count: exactTypeMatches.length,
        }),
        checked_controls: checked,
        failed_controls: failed,
        incomplete_controls: incomplete,
      };
    }

    return {
      status: 'PASS',
      summary: `Audit record '${audit.id}' correlated with request '${ctx.request_id}', decision '${audit.decision}', valid SHA-256 digest, and intact previous-hash link.`,
      details: sanitizeEvidenceDetails({
        audit_record_id: audit.id,
        audit_sha256: audit.sha256_hash,
        audit_prev_hash: audit.prev_hash,
        audit_decision: audit.decision,
        chain_index: idx,
      }),
      checked_controls: checked,
      failed_controls: failed,
      incomplete_controls: incomplete,
    };
  },
};
