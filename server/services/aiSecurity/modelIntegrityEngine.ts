import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiModelConfiguration,
  AiModelIntegrityStatus,
  AiModelRegistryRecord,
  ModelConfigViolationCode,
  ModelIntegrityVerificationResult,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import {
  APPROVED_MODEL_NAMES,
  APPROVED_PROVIDERS,
  AiModelRegistry,
  HOSTED_MODEL_WEIGHTS_DISCLAIMER,
  LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER,
  LOCAL_SYNTHETIC_MODEL_ARTIFACTS,
  computeModelConfigurationDigest,
  evaluateModelConfigurationViolations,
} from './aiModelRegistry.ts';

export const ModelIntegrityEngine = {
  /**
   * Verifies model configuration digest, version lineage, provider/model allowlists,
   * and (where local artifact files are accessible) SHA-256 artifact digests.
   * For hosted API models, explicitly discloses that remote model weights cannot be inspected or hashed.
   */
  verifyModelIntegrity(
    store: TrustFabricStore,
    modelId: string,
    options?: {
      supplied_artifact_content?: string | null;
      supplied_manifest_sha256?: string | null;
      actor?: string;
      is_synthetic_demo?: boolean;
    }
  ): ModelIntegrityVerificationResult {
    AiModelRegistry.ensureSeededModels(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const verificationId = `MVER-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-MVER-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const actor = options?.actor ?? 'model-integrity-engine';
    const model = AiModelRegistry.getModel(store, modelId);

    if (!model) {
      throw new Error(`Model '${modelId}' not found in AI Model Registry.`);
    }

    const isSynthetic = Boolean(
      options?.is_synthetic_demo ?? model.is_synthetic_demo
    );
    const actualConfigDigest = computeModelConfigurationDigest(
      model.configuration
    );
    const headSnapshot =
      model.configuration_history[model.configuration_history.length - 1];
    const expectedConfigDigest =
      headSnapshot?.configuration_digest ?? model.configuration_digest;
    const configDigestMatch =
      actualConfigDigest === model.configuration_digest &&
      actualConfigDigest === expectedConfigDigest;

    const providerAllowlisted = APPROVED_PROVIDERS.has(model.provider);
    const modelAllowlisted = APPROVED_MODEL_NAMES.has(model.model_name);

    const configViolations = evaluateModelConfigurationViolations(
      model.configuration,
      {
        provider: model.provider,
        model_name: model.model_name,
        external_communication_policy: model.external_communication_policy,
      }
    );
    if (!configDigestMatch) {
      if (!configViolations.includes('UNAUTHORIZED_MODEL_CONFIG_CHANGE')) {
        configViolations.push('UNAUTHORIZED_MODEL_CONFIG_CHANGE');
      }
    }

    const isLocalArtifact = model.deployment_type === 'LOCAL_ARTIFACT';
    let artifactWeightsAccessible = false;
    let expectedArtifactDigest: string | null = null;
    let actualArtifactDigest: string | null = null;
    let artifactDigestMatch: boolean | null = null;

    if (isLocalArtifact) {
      artifactWeightsAccessible = true;
      expectedArtifactDigest =
        (
          options?.supplied_manifest_sha256 ??
          model.provenance_references.expected_artifact_sha256
        )?.toLowerCase() ?? null;

      if (options?.supplied_artifact_content !== undefined && options?.supplied_artifact_content !== null) {
        actualArtifactDigest = sha256Hex(options.supplied_artifact_content);
      } else if (
        model.provenance_references.artifact_path &&
        LOCAL_SYNTHETIC_MODEL_ARTIFACTS[model.provenance_references.artifact_path]
      ) {
        actualArtifactDigest =
          LOCAL_SYNTHETIC_MODEL_ARTIFACTS[
            model.provenance_references.artifact_path
          ].sha256;
      } else {
        actualArtifactDigest =
          model.provenance_references.observed_artifact_sha256;
      }

      model.provenance_references.observed_artifact_sha256 = actualArtifactDigest;
      artifactDigestMatch =
        Boolean(expectedArtifactDigest) &&
        Boolean(actualArtifactDigest) &&
        expectedArtifactDigest === actualArtifactDigest;
    }

    let integrityStatus: AiModelIntegrityStatus;
    let verified = false;
    let reason = '';

    if (model.status === 'REVOKED') {
      integrityStatus = 'REVOKED';
      verified = false;
      reason = `Model '${model.model_id}' is REVOKED (${model.revocation_reason ?? 'revoked by administrator'}).`;
    } else if (!configDigestMatch) {
      integrityStatus = 'CONFIGURATION_TAMPERED';
      model.status = 'SUSPENDED';
      verified = false;
      reason = `Configuration tampering detected on '${model.model_id}': stored digest '${model.configuration_digest.slice(0, 12)}...' != recomputed '${actualConfigDigest.slice(0, 12)}...'.`;
    } else if (isLocalArtifact && !artifactDigestMatch) {
      integrityStatus = 'ARTIFACT_DIGEST_MISMATCH';
      model.status = 'SUSPENDED';
      verified = false;
      reason = `Local model artifact SHA-256 digest mismatch for '${model.model_id}': expected '${expectedArtifactDigest?.slice(0, 12) ?? 'NONE'}...' vs actual '${actualArtifactDigest?.slice(0, 12) ?? 'NONE'}...'.`;
    } else if (
      !providerAllowlisted ||
      !modelAllowlisted ||
      configViolations.length > 0 ||
      !model.provenance_references.provider_attestation_ref
    ) {
      integrityStatus = 'UNVERIFIED';
      model.status = 'UNVERIFIED';
      verified = false;
      const issues: string[] = [];
      if (!providerAllowlisted) issues.push(`unapproved provider '${model.provider}'`);
      if (!modelAllowlisted) issues.push(`unapproved model '${model.model_name}'`);
      if (!model.provenance_references.provider_attestation_ref) {
        issues.push('missing provider attestation reference');
      }
      if (configViolations.length > 0) {
        issues.push(`config violations [${configViolations.join(', ')}]`);
      }
      reason = `Model '${model.model_id}' failed verification: ${issues.join('; ')}.`;
    } else if (isLocalArtifact) {
      integrityStatus = 'VERIFIED';
      model.status = 'VERIFIED';
      verified = true;
      reason = `Local model '${model.model_id}' artifact SHA-256 digest, manifest provenance, and locked configuration verified.`;
    } else {
      integrityStatus = 'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE';
      model.status = 'VERIFIED';
      verified = true;
      reason = `Hosted model '${model.model_id}' configuration fingerprint and provider provenance verified. Remote model weights are inaccessible and cannot be independently hashed.`;
    }

    model.integrity_status = integrityStatus;
    model.config_violations = configViolations;
    model.updated_at = now;

    const disclaimer = isLocalArtifact
      ? LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER
      : HOSTED_MODEL_WEIGHTS_DISCLAIMER;

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        verification_id: verificationId,
        model_id: model.model_id,
        verified,
        integrity_status: integrityStatus,
        configuration_digest_actual: actualConfigDigest,
        artifact_digest_actual: actualArtifactDigest,
        config_violations: configViolations,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: `AI Model Verification: ${verified ? 'VERIFIED' : integrityStatus}`,
      agent_id: model.model_owner,
      agent_name: model.model_owner,
      resource_name: model.model_id,
      decision: verified ? 'ALLOW' : 'DENY',
      severity: verified ? 'INFO' : 'CRITICAL',
      policy_id: '7E.MODEL_INTEGRITY.V1',
      summary: reason,
      payload: {
        verification_id: verificationId,
        model_id: model.model_id,
        integrity_status: integrityStatus,
        configuration_digest_match: configDigestMatch,
        artifact_weights_accessible: artifactWeightsAccessible,
        artifact_digest_match: artifactDigestMatch,
        config_violations: configViolations,
        proofloop_digest: proofloopDigest,
      },
    });

    let phantomIncidentId: string | null = null;
    if (!verified) {
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `MVER-${verificationId}`,
        request_id: requestId,
        agent_id: model.model_owner,
        agent_name: model.model_owner,
        resource_code: model.model_id,
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        raw_severity:
          integrityStatus === 'CONFIGURATION_TAMPERED' ||
          integrityStatus === 'ARTIFACT_DIGEST_MISMATCH'
            ? 'CRITICAL'
            : 'HIGH',
        title: `AI Model Integrity Failure: ${model.model_id} (${integrityStatus})`,
        description: reason,
        metadata: {
          model_id: model.model_id,
          integrity_status: integrityStatus,
          config_violations: configViolations,
        },
        is_demo_data: isSynthetic,
      });
      phantomIncidentId = threat.incident?.incident_id ?? null;

      store.supplyChainAlerts.unshift({
        alert_id: `SC-ALT-${++store.supplyChainSequence}`,
        component_type: 'MODEL',
        component_id: model.model_id,
        severity:
          integrityStatus === 'CONFIGURATION_TAMPERED' ||
          integrityStatus === 'ARTIFACT_DIGEST_MISMATCH'
            ? 'CRITICAL'
            : 'HIGH',
        code: integrityStatus,
        title: `Model Integrity Verification Failed (${model.model_id})`,
        detail: reason,
        detected_at: now,
        is_synthetic_demo: isSynthetic,
      });
    }

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'PROOFLOOP',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: model.model_id,
      incident_id: phantomIncidentId,
      audit_record_id: audit.id,
      decision: verified ? 'ALLOW' : 'DENY',
      severity: verified ? 'INFO' : 'CRITICAL',
      provenance_category: isSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary: reason,
      metadata: {
        verification_id: verificationId,
        model_id: model.model_id,
        integrity_status: integrityStatus,
        artifact_weights_accessible: artifactWeightsAccessible,
        proofloop_digest: proofloopDigest,
      },
      is_synthetic_demo: isSynthetic,
      actor_reference: actor,
    });

    model.audit_record_id = audit.id;
    model.oracle_evidence_id = oracle.evidence.evidence_id;
    model.proofloop_digest = proofloopDigest;

    const result: ModelIntegrityVerificationResult = {
      verification_id: verificationId,
      model_id: model.model_id,
      verified,
      status: model.status,
      integrity_status: integrityStatus,
      deployment_type: model.deployment_type,
      configuration_digest_expected: expectedConfigDigest,
      configuration_digest_actual: actualConfigDigest,
      configuration_digest_match: configDigestMatch,
      artifact_weights_accessible: artifactWeightsAccessible,
      artifact_digest_expected: expectedArtifactDigest,
      artifact_digest_actual: actualArtifactDigest,
      artifact_digest_match: artifactDigestMatch,
      provider_allowlisted: providerAllowlisted,
      model_allowlisted: modelAllowlisted,
      config_violations: configViolations,
      weight_verification_disclaimer: disclaimer,
      reason,
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: phantomIncidentId,
      verified_at: now,
    };

    store.modelVerificationLogs.unshift(result);
    return result;
  },

  /**
   * Enforces safe model configuration updates.
   * Rejects self-modification by AI models/agents, unapproved sensitive changes,
   * and any configuration violating the 11 Stage 7E model configuration guardrails.
   */
  updateModelConfiguration(
    store: TrustFabricStore,
    params: {
      model_id: string;
      configuration: Partial<AiModelConfiguration>;
      change_reason: string;
      actor: string;
      admin_approved?: boolean;
      actor_is_ai_model?: boolean;
      is_synthetic_demo?: boolean;
    }
  ): {
    allowed: boolean;
    model: AiModelRegistryRecord | null;
    violations: ModelConfigViolationCode[];
    reason: string;
    audit_record_id: string;
    oracle_evidence_id: string;
    proofloop_digest: string;
    phantom_incident_id: string | null;
  } {
    AiModelRegistry.ensureSeededModels(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const requestId = `REQ-MCFG-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const model = AiModelRegistry.getModel(store, params.model_id);
    if (!model) {
      throw new Error(`Model '${params.model_id}' not found.`);
    }

    const isSynthetic = Boolean(
      params.is_synthetic_demo ?? model.is_synthetic_demo
    );
    const candidateConfig: AiModelConfiguration = {
      ...model.configuration,
      ...params.configuration,
    };

    const violations = evaluateModelConfigurationViolations(candidateConfig, {
      provider: model.provider,
      model_name: model.model_name,
      external_communication_policy: model.external_communication_policy,
      actor_is_ai_model: params.actor_is_ai_model,
      admin_approved: params.admin_approved ?? true,
    });

    const candidateDigest = computeModelConfigurationDigest(candidateConfig);
    const allowed = violations.length === 0 && !params.actor_is_ai_model;

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        request_id: requestId,
        model_id: model.model_id,
        allowed,
        candidate_digest: candidateDigest,
        violations,
      })
    );

    const summary = allowed
      ? `Updated model '${model.model_id}' configuration to v${model.configuration_version + 1} (${params.change_reason}).`
      : `Blocked unsafe model configuration change on '${model.model_id}': [${violations.join(', ')}].`;

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: allowed
        ? 'AI_MODEL_CONFIG_UPDATED'
        : 'AI_MODEL_CONFIG_CHANGE_BLOCKED',
      agent_id: model.model_owner,
      agent_name: model.model_owner,
      resource_name: model.model_id,
      decision: allowed ? 'ALLOW' : 'DENY',
      severity: allowed ? 'INFO' : 'CRITICAL',
      policy_id: '7E.MODEL_CONFIG_SECURITY.V1',
      summary,
      payload: {
        model_id: model.model_id,
        allowed,
        violations,
        candidate_digest: candidateDigest,
        actor_is_ai_model: Boolean(params.actor_is_ai_model),
      },
    });

    let phantomIncidentId: string | null = null;
    if (!allowed) {
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `MCFG-${requestId}`,
        request_id: requestId,
        agent_id: model.model_owner,
        agent_name: model.model_owner,
        resource_code: model.model_id,
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        raw_severity: 'CRITICAL',
        title: `Unsafe AI Model Configuration Change Blocked (${model.model_id})`,
        description: summary,
        metadata: {
          model_id: model.model_id,
          violations,
        },
        is_demo_data: isSynthetic,
      });
      phantomIncidentId = threat.incident?.incident_id ?? null;

      store.supplyChainAlerts.unshift({
        alert_id: `SC-ALT-${++store.supplyChainSequence}`,
        component_type: 'MODEL',
        component_id: model.model_id,
        severity: 'CRITICAL',
        code: violations[0] ?? 'UNAUTHORIZED_MODEL_CONFIG_CHANGE',
        title: `Blocked Unsafe Model Configuration (${model.model_id})`,
        detail: summary,
        detected_at: now,
        is_synthetic_demo: isSynthetic,
      });
    } else {
      const prevDigest = model.configuration_digest;
      const nextVer = model.configuration_version + 1;
      model.configuration = candidateConfig;
      model.configuration_digest = candidateDigest;
      model.configuration_version = nextVer;
      model.config_violations = [];
      model.updated_at = now;
      model.configuration_history.push({
        config_version: nextVer,
        configuration: candidateConfig,
        configuration_digest: candidateDigest,
        previous_config_digest: prevDigest,
        changed_by: params.actor,
        approved_by: params.actor,
        change_reason: params.change_reason,
        recorded_at: now,
        rollback_from_version: null,
      });
    }

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DELEGATE_ZERO',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: model.model_id,
      incident_id: phantomIncidentId,
      audit_record_id: audit.id,
      decision: allowed ? 'ALLOW' : 'DENY',
      severity: allowed ? 'INFO' : 'CRITICAL',
      provenance_category: isSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary,
      metadata: {
        model_id: model.model_id,
        violations,
        proofloop_digest: proofloopDigest,
      },
      is_synthetic_demo: isSynthetic,
      actor_reference: params.actor,
    });

    return {
      allowed,
      model,
      violations,
      reason: summary,
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: phantomIncidentId,
    };
  },

  /**
   * Cryptographically verifies and rolls back a model configuration to a prior verified snapshot version.
   */
  rollbackModelConfiguration(
    store: TrustFabricStore,
    params: {
      model_id: string;
      target_config_version: number;
      reason: string;
      actor: string;
    }
  ): {
    allowed: boolean;
    model: AiModelRegistryRecord | null;
    restored_version: number | null;
    new_config_version: number | null;
    reason: string;
    audit_record_id: string;
    oracle_evidence_id: string;
    proofloop_digest: string;
  } {
    AiModelRegistry.ensureSeededModels(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const requestId = `REQ-MRB-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const model = AiModelRegistry.getModel(store, params.model_id);
    if (!model) {
      throw new Error(`Model '${params.model_id}' not found.`);
    }

    const targetSnap = model.configuration_history.find(
      (s) => s.config_version === params.target_config_version
    );
    if (!targetSnap) {
      throw new Error(
        `Configuration version ${params.target_config_version} not found for model '${params.model_id}'.`
      );
    }

    const recomputedSnapDigest = computeModelConfigurationDigest(
      targetSnap.configuration
    );
    if (recomputedSnapDigest !== targetSnap.configuration_digest) {
      throw new Error(
        `Historical configuration snapshot v${params.target_config_version} failed SHA-256 digest verification.`
      );
    }

    const prevVersion = model.configuration_version;
    const prevDigest = model.configuration_digest;
    const nextVersion = prevVersion + 1;

    model.configuration = {
      ...targetSnap.configuration,
      allowed_tool_ids: [...targetSnap.configuration.allowed_tool_ids],
      approved_destinations: [...targetSnap.configuration.approved_destinations],
    };
    model.configuration_digest = recomputedSnapDigest;
    model.configuration_version = nextVersion;
    model.config_violations = [];
    model.updated_at = now;
    model.configuration_history.push({
      config_version: nextVersion,
      configuration: model.configuration,
      configuration_digest: recomputedSnapDigest,
      previous_config_digest: prevDigest,
      changed_by: params.actor,
      approved_by: params.actor,
      change_reason: params.reason,
      recorded_at: now,
      rollback_from_version: prevVersion,
    });

    // Re-verify model integrity after rollback
    const verifyRes = this.verifyModelIntegrity(store, model.model_id, {
      actor: params.actor,
    });

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        request_id: requestId,
        model_id: model.model_id,
        restored_from: params.target_config_version,
        new_version: nextVersion,
        configuration_digest: recomputedSnapDigest,
      })
    );

    return {
      allowed: verifyRes.verified,
      model,
      restored_version: params.target_config_version,
      new_config_version: nextVersion,
      reason: `Rolled back model '${model.model_id}' from v${prevVersion} to verified v${params.target_config_version} (recorded as v${nextVersion}).`,
      audit_record_id: verifyRes.audit_record_id,
      oracle_evidence_id: verifyRes.oracle_evidence_id,
      proofloop_digest: proofloopDigest,
    };
  },

  /**
   * Revokes or suspends a model and audits any replacement model binding.
   * Rejects replacement by an unregistered, unverified, or revoked model.
   */
  revokeOrReplaceModel(
    store: TrustFabricStore,
    params: {
      model_id: string;
      reason: string;
      replaced_by_model_id?: string | null;
      suspend_only?: boolean;
      actor: string;
      is_synthetic_demo?: boolean;
    }
  ): {
    allowed: boolean;
    model: AiModelRegistryRecord;
    replacement_valid: boolean;
    reason: string;
    audit_record_id: string;
    oracle_evidence_id: string;
    proofloop_digest: string;
    phantom_incident_id: string | null;
  } {
    AiModelRegistry.ensureSeededModels(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const requestId = `REQ-MREV-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const model = AiModelRegistry.getModel(store, params.model_id);
    if (!model) {
      throw new Error(`Model '${params.model_id}' not found.`);
    }

    const isSynthetic = Boolean(
      params.is_synthetic_demo ?? model.is_synthetic_demo
    );
    let replacementValid = true;
    let replacementError = '';

    if (params.replaced_by_model_id) {
      const replacement = AiModelRegistry.getModel(
        store,
        params.replaced_by_model_id
      );
      if (
        !replacement ||
        replacement.status !== 'VERIFIED' ||
        replacement.integrity_status === 'UNVERIFIED' ||
        replacement.integrity_status === 'CONFIGURATION_TAMPERED' ||
        replacement.integrity_status === 'ARTIFACT_DIGEST_MISMATCH' ||
        replacement.integrity_status === 'REVOKED'
      ) {
        replacementValid = false;
        replacementError = `Unauthorized model replacement: target replacement '${params.replaced_by_model_id}' is ${replacement ? `${replacement.status}/${replacement.integrity_status}` : 'UNREGISTERED'}.`;
      }
    }

    if (!replacementValid) {
      const proofloopDigest = sha256Hex(
        canonicalJsonStringify({
          request_id: requestId,
          model_id: model.model_id,
          replaced_by_model_id: params.replaced_by_model_id,
          replacementValid: false,
        })
      );
      const audit = AuditService.recordAuditEvent(store, {
        request_id: requestId,
        event_type: 'AI_MODEL_REPLACEMENT_BLOCKED',
        agent_id: model.model_owner,
        agent_name: model.model_owner,
        resource_name: model.model_id,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: '7E.MODEL_INTEGRITY.V1',
        summary: replacementError,
        payload: {
          model_id: model.model_id,
          replaced_by_model_id: params.replaced_by_model_id,
        },
      });
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `MREP-${requestId}`,
        request_id: requestId,
        agent_id: model.model_owner,
        agent_name: model.model_owner,
        resource_code: model.model_id,
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        raw_severity: 'CRITICAL',
        title: `Unauthorized AI Model Replacement Blocked (${model.model_id} -> ${params.replaced_by_model_id})`,
        description: replacementError,
        is_demo_data: isSynthetic,
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DELEGATE_ZERO',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: audit.request_id,
        agent_id: audit.agent_id,
        resource_id: model.model_id,
        incident_id: threat.incident?.incident_id ?? null,
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: isSynthetic
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary: replacementError,
        metadata: {
          model_id: model.model_id,
          replaced_by_model_id: params.replaced_by_model_id,
          proofloop_digest: proofloopDigest,
        },
        is_synthetic_demo: isSynthetic,
        actor_reference: params.actor,
      });

      return {
        allowed: false,
        model,
        replacement_valid: false,
        reason: replacementError,
        audit_record_id: audit.id,
        oracle_evidence_id: oracle.evidence.evidence_id,
        proofloop_digest: proofloopDigest,
        phantom_incident_id: threat.incident?.incident_id ?? null,
      };
    }

    model.status = params.suspend_only ? 'SUSPENDED' : 'REVOKED';
    if (!params.suspend_only) {
      model.integrity_status = 'REVOKED';
      model.revoked_at = now;
      model.revoked_by = params.actor;
      model.revocation_reason = params.reason;
    }
    if (params.replaced_by_model_id) {
      model.replaced_by_model_id = params.replaced_by_model_id;
    }
    model.updated_at = now;

    const summary = `Model '${model.model_id}' ${model.status} by '${params.actor}': ${params.reason}${params.replaced_by_model_id ? ` (replaced by verified model '${params.replaced_by_model_id}')` : ''}.`;
    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        request_id: requestId,
        model_id: model.model_id,
        status: model.status,
        replaced_by_model_id: model.replaced_by_model_id,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: `AI_MODEL_${model.status}`,
      agent_id: model.model_owner,
      agent_name: model.model_owner,
      resource_name: model.model_id,
      decision: 'ALLOW',
      severity: 'WARNING',
      policy_id: '7E.MODEL_INTEGRITY.V1',
      summary,
      payload: {
        model_id: model.model_id,
        status: model.status,
        reason: params.reason,
        replaced_by_model_id: model.replaced_by_model_id,
      },
    });

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DELEGATE_ZERO',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: model.model_id,
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: 'MEDIUM',
      provenance_category: isSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary,
      metadata: {
        model_id: model.model_id,
        status: model.status,
        proofloop_digest: proofloopDigest,
      },
      is_synthetic_demo: isSynthetic,
      actor_reference: params.actor,
    });

    return {
      allowed: true,
      model,
      replacement_valid: true,
      reason: summary,
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: null,
    };
  },
};
