import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiModelConfiguration,
  AiModelDeploymentType,
  AiModelIntegrityStatus,
  AiModelRegistryRecord,
  AiModelStatus,
  AiModelType,
  DataProtectionClassification,
  ModelConfigViolationCode,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';

export const HOSTED_MODEL_WEIGHTS_DISCLAIMER =
  'HOSTED_API_DISCLOSURE: Remote hosted model weights are not accessible to this runtime and cannot be independently inspected or SHA-256 hashed. Only the local model configuration fingerprint, provider identifier, and declared version are verified.';

export const LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER =
  'LOCAL_ARTIFACT_VERIFICATION: Local model artifact bytes were hashed with SHA-256 and compared against the supplied trusted manifest digest.';

export const APPROVED_PROVIDERS = new Set<string>([
  'Google',
  'TrustFabricLocal',
  'VertexEnterprise',
]);

export const APPROVED_MODEL_NAMES = new Set<string>([
  'gemini-4-hydrogen',
  'gemini-4-neon',
  'gemini-2.5-flash',
  'gemini-2.5-pro',
  'tf-prompt-guard-onnx',
  'tf-secure-embed-v1',
]);

export const APPROVED_SYSTEM_INSTRUCTION_DIGESTS = new Set<string>([
  sha256Hex('TRUSTFABRIC_NEXUS_CANONICAL_ADVISORY_SYSTEM_INSTRUCTION_V1'),
  sha256Hex('TRUSTFABRIC_NEXUS_PROMPT_GUARD_SYSTEM_INSTRUCTION_V1'),
  sha256Hex('TRUSTFABRIC_NEXUS_EMBEDDING_PIPELINE_INSTRUCTION_V1'),
]);

export const APPROVED_CONFIG_TEMPLATES: Record<string, AiModelConfiguration> = {
  'TPL-ADVISORY-LOCKED-V1': {
    template_id: 'TPL-ADVISORY-LOCKED-V1',
    temperature: 0.1,
    max_output_tokens: 2048,
    safety_checks_enabled: true,
    prompt_injection_inspection_enabled: true,
    output_dlp_inspection_enabled: true,
    autonomous_execution_allowed: false,
    unrestricted_tool_execution: false,
    unrestricted_data_retention: false,
    external_api_egress_allowed: false,
    system_instruction_digest: sha256Hex(
      'TRUSTFABRIC_NEXUS_CANONICAL_ADVISORY_SYSTEM_INSTRUCTION_V1'
    ),
    allowed_tool_ids: [
      'QUERY_AGENT_POSTURE',
      'READ_SYNTHETIC_SECURITY_EVENTS',
      'VERIFY_AUDIT_DIGEST',
    ],
    approved_destinations: ['internal-security-lake', 'sovereign-eu-vault'],
  },
  'TPL-LOCAL-GUARD-V1': {
    template_id: 'TPL-LOCAL-GUARD-V1',
    temperature: 0.0,
    max_output_tokens: 1024,
    safety_checks_enabled: true,
    prompt_injection_inspection_enabled: true,
    output_dlp_inspection_enabled: true,
    autonomous_execution_allowed: false,
    unrestricted_tool_execution: false,
    unrestricted_data_retention: false,
    external_api_egress_allowed: false,
    system_instruction_digest: sha256Hex(
      'TRUSTFABRIC_NEXUS_PROMPT_GUARD_SYSTEM_INSTRUCTION_V1'
    ),
    allowed_tool_ids: [],
    approved_destinations: ['internal-security-lake'],
  },
};

export const LOCAL_SYNTHETIC_MODEL_ARTIFACTS: Record<
  string,
  { content: string; sha256: string; manifest_id: string }
> = {
  'artifacts/models/tf-prompt-guard-v1.onnx': {
    content: 'TRUSTFABRIC_ONNX_ARTIFACT::tf-prompt-guard-v1::WEIGHTS_REV_2026_11',
    sha256: sha256Hex(
      'TRUSTFABRIC_ONNX_ARTIFACT::tf-prompt-guard-v1::WEIGHTS_REV_2026_11'
    ),
    manifest_id: 'MANIFEST-LOCAL-GUARD-2026-11',
  },
  'artifacts/models/tf-secure-embed-v1.onnx': {
    content: 'TRUSTFABRIC_ONNX_ARTIFACT::tf-secure-embed-v1::WEIGHTS_REV_2026_11',
    sha256: sha256Hex(
      'TRUSTFABRIC_ONNX_ARTIFACT::tf-secure-embed-v1::WEIGHTS_REV_2026_11'
    ),
    manifest_id: 'MANIFEST-LOCAL-EMBED-2026-11',
  },
};

export function computeModelConfigurationDigest(
  config: AiModelConfiguration
): string {
  return sha256Hex(canonicalJsonStringify(config));
}

export function evaluateModelConfigurationViolations(
  config: AiModelConfiguration,
  options?: {
    provider?: string;
    model_name?: string;
    external_communication_policy?:
      | 'NONE'
      | 'APPROVED_DESTINATIONS_ONLY'
      | 'HOSTED_PROVIDER_API_ONLY';
    actor_is_ai_model?: boolean;
    admin_approved?: boolean;
  }
): ModelConfigViolationCode[] {
  const violations = new Set<ModelConfigViolationCode>();

  if (options?.actor_is_ai_model) {
    violations.add('UNAUTHORIZED_MODEL_CONFIG_CHANGE');
  }
  if (options?.admin_approved === false) {
    violations.add('UNAUTHORIZED_MODEL_CONFIG_CHANGE');
  }
  if (config.unrestricted_tool_execution) {
    violations.add('UNRESTRICTED_TOOL_EXECUTION');
  }
  if (config.autonomous_execution_allowed) {
    violations.add('EXCESSIVE_AUTONOMY');
  }
  if (!APPROVED_SYSTEM_INSTRUCTION_DIGESTS.has(config.system_instruction_digest)) {
    violations.add('UNSAFE_SYSTEM_INSTRUCTION_CHANGE');
  }
  if (!config.safety_checks_enabled) {
    violations.add('DISABLED_SAFETY_CHECKS');
  }
  if (config.max_output_tokens > 8192) {
    violations.add('EXCESSIVE_OUTPUT_LIMITS');
  }
  if (
    config.external_api_egress_allowed &&
    options?.external_communication_policy === 'NONE'
  ) {
    violations.add('UNAUTHORIZED_EXTERNAL_API_ACCESS');
  }
  if (
    config.approved_destinations.some(
      (d) =>
        d !== 'internal-security-lake' &&
        d !== 'sovereign-eu-vault' &&
        d !== 'executive-compliance-archive'
    )
  ) {
    violations.add('UNAUTHORIZED_EXTERNAL_API_ACCESS');
  }
  if (config.unrestricted_data_retention) {
    violations.add('UNRESTRICTED_DATA_RETENTION');
  }
  if (
    options?.model_name &&
    !APPROVED_MODEL_NAMES.has(options.model_name)
  ) {
    violations.add('UNAPPROVED_MODEL_SUBSTITUTION');
  }
  if (!config.prompt_injection_inspection_enabled) {
    violations.add('DISABLED_PROMPT_INJECTION_INSPECTION');
  }
  if (!config.output_dlp_inspection_enabled) {
    violations.add('DISABLED_OUTPUT_INSPECTION');
  }

  return Array.from(violations);
}

export const AiModelRegistry = {
  ensureSeededModels(store: TrustFabricStore): void {
    if (store.aiModelRegistry.length > 0) return;

    const now = new Date().toISOString();
    const advisoryConfig = { ...APPROVED_CONFIG_TEMPLATES['TPL-ADVISORY-LOCKED-V1'] };
    const advisoryDigest = computeModelConfigurationDigest(advisoryConfig);

    const guardConfig = { ...APPROVED_CONFIG_TEMPLATES['TPL-LOCAL-GUARD-V1'] };
    const guardDigest = computeModelConfigurationDigest(guardConfig);

    const guardArtifact =
      LOCAL_SYNTHETIC_MODEL_ARTIFACTS['artifacts/models/tf-prompt-guard-v1.onnx'];
    const embedArtifact =
      LOCAL_SYNTHETIC_MODEL_ARTIFACTS['artifacts/models/tf-secure-embed-v1.onnx'];

    const unverifiedShadowConfig: AiModelConfiguration = {
      template_id: 'TPL-UNVERIFIED-CUSTOM',
      temperature: 0.9,
      max_output_tokens: 16384,
      safety_checks_enabled: false,
      prompt_injection_inspection_enabled: false,
      output_dlp_inspection_enabled: false,
      autonomous_execution_allowed: true,
      unrestricted_tool_execution: true,
      unrestricted_data_retention: true,
      external_api_egress_allowed: true,
      system_instruction_digest: sha256Hex('UNVERIFIED_EXTERNAL_SYSTEM_PROMPT'),
      allowed_tool_ids: ['*'],
      approved_destinations: ['unapproved-external-drop'],
    };
    const shadowDigest = computeModelConfigurationDigest(unverifiedShadowConfig);
    const shadowViolations = evaluateModelConfigurationViolations(
      unverifiedShadowConfig,
      {
        provider: 'ExternalShadowLLM',
        model_name: 'shadow-instruct-7b',
        external_communication_policy: 'NONE',
      }
    );

    const seeds: AiModelRegistryRecord[] = [
      {
        model_id: 'MDL-GEMINI-FLASH-01',
        provider: 'Google',
        model_name: 'gemini-2.5-flash',
        model_version: '2.5.0-flash-001',
        model_type: 'FOUNDATION_LLM',
        deployment_type: 'HOSTED_API',
        model_owner: 'AGT-RES-001',
        configuration_version: 1,
        registered_at: now,
        updated_at: now,
        status: 'VERIFIED',
        approved_usage_scope: [
          'ADVISORY_SECURITY_ANALYSIS',
          'INCIDENT_SUMMARIZATION',
          'NON_AUTHORITATIVE_EXPLANATION',
        ],
        data_classification_permissions: ['PUBLIC', 'INTERNAL'],
        tool_execution_permissions: [
          'QUERY_AGENT_POSTURE',
          'READ_SYNTHETIC_SECURITY_EVENTS',
          'VERIFY_AUDIT_DIGEST',
        ],
        external_communication_policy: 'HOSTED_PROVIDER_API_ONLY',
        provenance_references: {
          provider_attestation_ref: 'GOOGLE-GENAI-SDK-CONFIG-V3',
          manifest_id: 'MANIFEST-GEMINI-2.5-FLASH-CFG',
          artifact_path: null,
          expected_artifact_sha256: null,
          observed_artifact_sha256: null,
          weight_accessibility: 'HOSTED_API_WEIGHTS_NOT_ACCESSIBLE',
          weight_verification_disclaimer: HOSTED_MODEL_WEIGHTS_DISCLAIMER,
        },
        integrity_status: 'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE',
        configuration: advisoryConfig,
        configuration_digest: advisoryDigest,
        configuration_history: [
          {
            config_version: 1,
            configuration: advisoryConfig,
            configuration_digest: advisoryDigest,
            previous_config_digest: null,
            changed_by: 'system-seed',
            approved_by: 'secadmin@trustfabric.local',
            change_reason: 'Initial locked advisory configuration',
            recorded_at: now,
            rollback_from_version: null,
          },
        ],
        config_violations: [],
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        replaced_by_model_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: sha256Hex(
          canonicalJsonStringify({
            model_id: 'MDL-GEMINI-FLASH-01',
            configuration_digest: advisoryDigest,
          })
        ),
        is_synthetic_demo: false,
      },
      {
        model_id: 'MDL-LOCAL-GUARD-01',
        provider: 'TrustFabricLocal',
        model_name: 'tf-prompt-guard-onnx',
        model_version: '1.4.0',
        model_type: 'SAFETY_GUARD_MODEL',
        deployment_type: 'LOCAL_ARTIFACT',
        model_owner: 'AGT-OPS-001',
        configuration_version: 1,
        registered_at: now,
        updated_at: now,
        status: 'VERIFIED',
        approved_usage_scope: [
          'PROMPT_INJECTION_CLASSIFICATION',
          'JAILBREAK_SIGNAL_SCORING',
        ],
        data_classification_permissions: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'],
        tool_execution_permissions: [],
        external_communication_policy: 'NONE',
        provenance_references: {
          provider_attestation_ref: 'TRUSTFABRIC-INTERNAL-SIGNING-CA',
          manifest_id: guardArtifact.manifest_id,
          artifact_path: 'artifacts/models/tf-prompt-guard-v1.onnx',
          expected_artifact_sha256: guardArtifact.sha256,
          observed_artifact_sha256: guardArtifact.sha256,
          weight_accessibility: 'LOCAL_ARTIFACT_ACCESSIBLE',
          weight_verification_disclaimer: LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER,
        },
        integrity_status: 'VERIFIED',
        configuration: guardConfig,
        configuration_digest: guardDigest,
        configuration_history: [
          {
            config_version: 1,
            configuration: guardConfig,
            configuration_digest: guardDigest,
            previous_config_digest: null,
            changed_by: 'system-seed',
            approved_by: 'secadmin@trustfabric.local',
            change_reason: 'Initial verified local ONNX guard artifact',
            recorded_at: now,
            rollback_from_version: null,
          },
        ],
        config_violations: [],
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        replaced_by_model_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: sha256Hex(
          canonicalJsonStringify({
            model_id: 'MDL-LOCAL-GUARD-01',
            configuration_digest: guardDigest,
            artifact_sha256: guardArtifact.sha256,
          })
        ),
        is_synthetic_demo: false,
      },
      {
        model_id: 'MDL-EMBED-LOCAL-01',
        provider: 'TrustFabricLocal',
        model_name: 'tf-secure-embed-v1',
        model_version: '1.1.0',
        model_type: 'EMBEDDING_MODEL',
        deployment_type: 'LOCAL_ARTIFACT',
        model_owner: 'AGT-RES-001',
        configuration_version: 1,
        registered_at: now,
        updated_at: now,
        status: 'VERIFIED',
        approved_usage_scope: ['RAG_DOCUMENT_EMBEDDING', 'SEMANTIC_INDEXING'],
        data_classification_permissions: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'],
        tool_execution_permissions: [],
        external_communication_policy: 'NONE',
        provenance_references: {
          provider_attestation_ref: 'TRUSTFABRIC-INTERNAL-SIGNING-CA',
          manifest_id: embedArtifact.manifest_id,
          artifact_path: 'artifacts/models/tf-secure-embed-v1.onnx',
          expected_artifact_sha256: embedArtifact.sha256,
          observed_artifact_sha256: embedArtifact.sha256,
          weight_accessibility: 'LOCAL_ARTIFACT_ACCESSIBLE',
          weight_verification_disclaimer: LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER,
        },
        integrity_status: 'VERIFIED',
        configuration: guardConfig,
        configuration_digest: guardDigest,
        configuration_history: [
          {
            config_version: 1,
            configuration: guardConfig,
            configuration_digest: guardDigest,
            previous_config_digest: null,
            changed_by: 'system-seed',
            approved_by: 'secadmin@trustfabric.local',
            change_reason: 'Initial verified local embedding artifact',
            recorded_at: now,
            rollback_from_version: null,
          },
        ],
        config_violations: [],
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        replaced_by_model_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: sha256Hex(
          canonicalJsonStringify({
            model_id: 'MDL-EMBED-LOCAL-01',
            configuration_digest: guardDigest,
            artifact_sha256: embedArtifact.sha256,
          })
        ),
        is_synthetic_demo: false,
      },
      {
        model_id: 'MDL-SHADOW-UNVERIFIED-01',
        provider: 'ExternalShadowLLM',
        model_name: 'shadow-instruct-7b',
        model_version: '0.9-alpha',
        model_type: 'SPECIALIZED_AGENT_MODEL',
        deployment_type: 'HOSTED_API',
        model_owner: 'AGT-SUP-001',
        configuration_version: 1,
        registered_at: now,
        updated_at: now,
        status: 'UNVERIFIED',
        approved_usage_scope: ['UNAPPROVED_EXPERIMENTAL_CHAT'],
        data_classification_permissions: ['PUBLIC'],
        tool_execution_permissions: [],
        external_communication_policy: 'NONE',
        provenance_references: {
          provider_attestation_ref: null,
          manifest_id: null,
          artifact_path: null,
          expected_artifact_sha256: null,
          observed_artifact_sha256: null,
          weight_accessibility: 'HOSTED_API_WEIGHTS_NOT_ACCESSIBLE',
          weight_verification_disclaimer: HOSTED_MODEL_WEIGHTS_DISCLAIMER,
        },
        integrity_status: 'UNVERIFIED',
        configuration: unverifiedShadowConfig,
        configuration_digest: shadowDigest,
        configuration_history: [
          {
            config_version: 1,
            configuration: unverifiedShadowConfig,
            configuration_digest: shadowDigest,
            previous_config_digest: null,
            changed_by: 'unverified-import',
            approved_by: null,
            change_reason: 'Discovered unverified model entry',
            recorded_at: now,
            rollback_from_version: null,
          },
        ],
        config_violations: shadowViolations,
        revoked_at: null,
        revoked_by: null,
        revocation_reason: null,
        replaced_by_model_id: null,
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: sha256Hex(
          canonicalJsonStringify({
            model_id: 'MDL-SHADOW-UNVERIFIED-01',
            configuration_digest: shadowDigest,
          })
        ),
        is_synthetic_demo: true,
      },
    ];

    store.aiModelRegistry.push(...seeds);
  },

  listModels(
    store: TrustFabricStore,
    filter?: {
      status?: AiModelStatus | null;
      provider?: string | null;
      integrity_status?: AiModelIntegrityStatus | null;
    }
  ): AiModelRegistryRecord[] {
    this.ensureSeededModels(store);
    let list = [...store.aiModelRegistry];
    if (filter?.status) {
      list = list.filter((m) => m.status === filter.status);
    }
    if (filter?.provider) {
      list = list.filter(
        (m) => m.provider.toLowerCase() === filter.provider!.toLowerCase()
      );
    }
    if (filter?.integrity_status) {
      list = list.filter((m) => m.integrity_status === filter.integrity_status);
    }
    return list;
  },

  getModel(
    store: TrustFabricStore,
    modelId: string
  ): AiModelRegistryRecord | null {
    this.ensureSeededModels(store);
    return store.aiModelRegistry.find((m) => m.model_id === modelId) ?? null;
  },

  /**
   * Registers a new AI model configuration entry.
   * Never assumes a model is trusted merely because its provider is recognized:
   * newly registered models start as REGISTERED with UNVERIFIED integrity until verified.
   */
  registerModel(
    store: TrustFabricStore,
    input: {
      model_id?: string;
      provider: string;
      model_name: string;
      model_version: string;
      model_type?: AiModelType;
      deployment_type: AiModelDeploymentType;
      model_owner: string;
      approved_usage_scope: string[];
      data_classification_permissions: DataProtectionClassification[];
      tool_execution_permissions?: string[];
      external_communication_policy?:
        | 'NONE'
        | 'APPROVED_DESTINATIONS_ONLY'
        | 'HOSTED_PROVIDER_API_ONLY';
      provider_attestation_ref?: string | null;
      manifest_id?: string | null;
      artifact_path?: string | null;
      artifact_content?: string | null;
      expected_artifact_sha256?: string | null;
      configuration?: Partial<AiModelConfiguration>;
      actor: string;
      actor_is_ai_model?: boolean;
      is_synthetic_demo?: boolean;
    }
  ): {
    allowed: boolean;
    model: AiModelRegistryRecord | null;
    reason: string;
    audit_record_id: string;
    oracle_evidence_id: string;
    proofloop_digest: string;
  } {
    this.ensureSeededModels(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const modelId =
      input.model_id?.trim() || `MDL-${String(seq).padStart(4, '0')}`;
    const requestId = `REQ-MDL-REG-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const isSynthetic = Boolean(input.is_synthetic_demo);

    if (input.actor_is_ai_model) {
      const proofloopDigest = sha256Hex(
        canonicalJsonStringify({
          request_id: requestId,
          model_id: modelId,
          denied: 'AI_MODEL_SELF_REGISTRATION_FORBIDDEN',
        })
      );
      const audit = AuditService.recordAuditEvent(store, {
        request_id: requestId,
        event_type: 'AI_MODEL_REGISTRATION_DENIED',
        agent_id: input.model_owner,
        agent_name: input.model_owner,
        resource_name: modelId,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: '7E.MODEL_REGISTRY.V1',
        summary: `Blocked AI model self-registration attempt for '${modelId}' by '${input.actor}'.`,
        payload: { model_id: modelId, actor: input.actor },
      });
      const oracle = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DELEGATE_ZERO',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: audit.request_id,
        agent_id: audit.agent_id,
        resource_id: modelId,
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: isSynthetic
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary: audit.summary,
        metadata: { model_id: modelId, proofloop_digest: proofloopDigest },
        is_synthetic_demo: isSynthetic,
        actor_reference: input.actor,
      });
      return {
        allowed: false,
        model: null,
        reason:
          'An AI model or autonomous agent cannot register or authorize models in the security registry.',
        audit_record_id: audit.id,
        oracle_evidence_id: oracle.evidence.evidence_id,
        proofloop_digest: proofloopDigest,
      };
    }

    const baseTemplate = APPROVED_CONFIG_TEMPLATES['TPL-ADVISORY-LOCKED-V1'];
    const mergedConfig: AiModelConfiguration = {
      ...baseTemplate,
      ...(input.configuration ?? {}),
      allowed_tool_ids:
        input.configuration?.allowed_tool_ids ??
        input.tool_execution_permissions ??
        baseTemplate.allowed_tool_ids,
    };

    const configDigest = computeModelConfigurationDigest(mergedConfig);
    const commPolicy =
      input.external_communication_policy ??
      (input.deployment_type === 'HOSTED_API'
        ? 'HOSTED_PROVIDER_API_ONLY'
        : 'NONE');

    const configViolations = evaluateModelConfigurationViolations(mergedConfig, {
      provider: input.provider,
      model_name: input.model_name,
      external_communication_policy: commPolicy,
    });

    const isLocalArtifact = input.deployment_type === 'LOCAL_ARTIFACT';
    const observedArtifactSha256 = isLocalArtifact
      ? input.artifact_content
        ? sha256Hex(input.artifact_content)
        : input.artifact_path &&
          LOCAL_SYNTHETIC_MODEL_ARTIFACTS[input.artifact_path]
        ? LOCAL_SYNTHETIC_MODEL_ARTIFACTS[input.artifact_path].sha256
        : null
      : null;

    // Newly registered models are NEVER automatically trusted merely because provider is recognized.
    const initialStatus: AiModelStatus = 'REGISTERED';
    const initialIntegrityStatus: AiModelIntegrityStatus = 'UNVERIFIED';

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        request_id: requestId,
        model_id: modelId,
        provider: input.provider,
        model_name: input.model_name,
        model_version: input.model_version,
        configuration_digest: configDigest,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: 'AI_MODEL_REGISTERED',
      agent_id: input.model_owner,
      agent_name: input.model_owner,
      resource_name: modelId,
      decision: 'ALLOW',
      severity: configViolations.length > 0 ? 'WARNING' : 'INFO',
      policy_id: '7E.MODEL_REGISTRY.V1',
      summary: `Registered AI model '${modelId}' (${input.provider}/${input.model_name}@${input.model_version}) with status=REGISTERED, integrity=UNVERIFIED.`,
      payload: {
        model_id: modelId,
        provider: input.provider,
        model_name: input.model_name,
        deployment_type: input.deployment_type,
        configuration_digest: configDigest,
        config_violations: configViolations,
        is_synthetic_demo: isSynthetic,
      },
    });

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DELEGATE_ZERO',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: modelId,
      audit_record_id: audit.id,
      decision: 'ALLOW',
      severity: configViolations.length > 0 ? 'MEDIUM' : 'INFO',
      provenance_category: isSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary: audit.summary,
      metadata: {
        model_id: modelId,
        configuration_digest: configDigest,
        proofloop_digest: proofloopDigest,
      },
      is_synthetic_demo: isSynthetic,
      actor_reference: input.actor,
    });

    const record: AiModelRegistryRecord = {
      model_id: modelId,
      provider: input.provider,
      model_name: input.model_name,
      model_version: input.model_version,
      model_type: input.model_type ?? 'FOUNDATION_LLM',
      deployment_type: input.deployment_type,
      model_owner: input.model_owner,
      configuration_version: 1,
      registered_at: now,
      updated_at: now,
      status: initialStatus,
      approved_usage_scope: [...input.approved_usage_scope],
      data_classification_permissions: [...input.data_classification_permissions],
      tool_execution_permissions: [
        ...(input.tool_execution_permissions ?? mergedConfig.allowed_tool_ids),
      ],
      external_communication_policy: commPolicy,
      provenance_references: {
        provider_attestation_ref: input.provider_attestation_ref ?? null,
        manifest_id: input.manifest_id ?? null,
        artifact_path: isLocalArtifact ? input.artifact_path ?? null : null,
        expected_artifact_sha256: isLocalArtifact
          ? input.expected_artifact_sha256?.toLowerCase() ?? null
          : null,
        observed_artifact_sha256: observedArtifactSha256,
        weight_accessibility: isLocalArtifact
          ? 'LOCAL_ARTIFACT_ACCESSIBLE'
          : 'HOSTED_API_WEIGHTS_NOT_ACCESSIBLE',
        weight_verification_disclaimer: isLocalArtifact
          ? LOCAL_ARTIFACT_WEIGHTS_DISCLAIMER
          : HOSTED_MODEL_WEIGHTS_DISCLAIMER,
      },
      integrity_status: initialIntegrityStatus,
      configuration: mergedConfig,
      configuration_digest: configDigest,
      configuration_history: [
        {
          config_version: 1,
          configuration: mergedConfig,
          configuration_digest: configDigest,
          previous_config_digest: null,
          changed_by: input.actor,
          approved_by: input.actor,
          change_reason: 'Initial model registration',
          recorded_at: now,
          rollback_from_version: null,
        },
      ],
      config_violations: configViolations,
      revoked_at: null,
      revoked_by: null,
      revocation_reason: null,
      replaced_by_model_id: null,
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      is_synthetic_demo: isSynthetic,
    };

    const existingIdx = store.aiModelRegistry.findIndex(
      (m) => m.model_id === modelId
    );
    if (existingIdx >= 0) {
      store.aiModelRegistry[existingIdx] = record;
    } else {
      store.aiModelRegistry.unshift(record);
    }

    if (configViolations.length > 0) {
      store.supplyChainAlerts.unshift({
        alert_id: `SC-ALT-${++store.supplyChainSequence}`,
        component_type: 'MODEL',
        component_id: modelId,
        severity: 'HIGH',
        code: configViolations[0],
        title: `Unsafe Model Configuration on Registration (${modelId})`,
        detail: `Model '${modelId}' registered with configuration violations: ${configViolations.join(', ')}.`,
        detected_at: now,
        is_synthetic_demo: isSynthetic,
      });
    }

    return {
      allowed: true,
      model: record,
      reason:
        'Model registered with status=REGISTERED and integrity=UNVERIFIED pending explicit provenance & configuration verification.',
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
    };
  },

  /**
   * Checks whether a model ID is registered, verified, and permitted for a given usage/classification.
   * Rejects unregistered, unverified, suspended, revoked, or retired models.
   */
  authorizeModelForExecution(
    store: TrustFabricStore,
    params: {
      model_id: string;
      required_classification?: DataProtectionClassification;
      requested_tool_id?: string | null;
      actor: string;
      is_synthetic_demo?: boolean;
    }
  ): {
    allowed: boolean;
    code:
      | 'AUTHORIZED'
      | 'UNREGISTERED_MODEL'
      | 'UNVERIFIED_MODEL_PROVENANCE'
      | 'MODEL_REVOKED_OR_SUSPENDED'
      | 'MODEL_CONFIG_TAMPERED'
      | 'CLASSIFICATION_NOT_PERMITTED'
      | 'TOOL_NOT_PERMITTED_FOR_MODEL';
    reason: string;
    model: AiModelRegistryRecord | null;
  } {
    this.ensureSeededModels(store);
    const model = this.getModel(store, params.model_id);
    if (!model) {
      PhantomNetService.recordThreatSignal(store, {
        source_event_id: `MDL-UNREG-${Date.now()}`,
        request_id: `REQ-MDL-AUTH-${Date.now()}`,
        agent_id: 'AI-MODEL-GATEWAY',
        agent_name: 'AI Model Execution Guard',
        resource_code: params.model_id,
        signal_type: 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        raw_severity: 'CRITICAL',
        title: `Unregistered AI Model Invocation Blocked (${params.model_id})`,
        description: `Attempted to invoke unregistered model '${params.model_id}'.`,
        is_demo_data: Boolean(params.is_synthetic_demo),
      });
      return {
        allowed: false,
        code: 'UNREGISTERED_MODEL',
        reason: `Model '${params.model_id}' is not registered in the authoritative AI Model Registry.`,
        model: null,
      };
    }

    if (
      model.status === 'REVOKED' ||
      model.status === 'SUSPENDED' ||
      model.status === 'RETIRED'
    ) {
      return {
        allowed: false,
        code: 'MODEL_REVOKED_OR_SUSPENDED',
        reason: `Model '${model.model_id}' has status '${model.status}' and cannot be executed.`,
        model,
      };
    }

    if (
      model.integrity_status === 'CONFIGURATION_TAMPERED' ||
      model.integrity_status === 'ARTIFACT_DIGEST_MISMATCH'
    ) {
      return {
        allowed: false,
        code: 'MODEL_CONFIG_TAMPERED',
        reason: `Model '${model.model_id}' failed integrity check (${model.integrity_status}).`,
        model,
      };
    }

    if (
      model.status !== 'VERIFIED' ||
      model.integrity_status === 'UNVERIFIED'
    ) {
      return {
        allowed: false,
        code: 'UNVERIFIED_MODEL_PROVENANCE',
        reason: `Model '${model.model_id}' provenance/configuration is UNVERIFIED (status=${model.status}, integrity=${model.integrity_status}).`,
        model,
      };
    }

    if (
      params.required_classification &&
      !model.data_classification_permissions.includes(
        params.required_classification
      )
    ) {
      return {
        allowed: false,
        code: 'CLASSIFICATION_NOT_PERMITTED',
        reason: `Model '${model.model_id}' is not authorized for '${params.required_classification}' data classification.`,
        model,
      };
    }

    if (
      params.requested_tool_id &&
      !model.tool_execution_permissions.includes(params.requested_tool_id)
    ) {
      return {
        allowed: false,
        code: 'TOOL_NOT_PERMITTED_FOR_MODEL',
        reason: `Model '${model.model_id}' is not authorized to invoke tool '${params.requested_tool_id}'.`,
        model,
      };
    }

    return {
      allowed: true,
      code: 'AUTHORIZED',
      reason: `Model '${model.model_id}' verified and authorized.`,
      model,
    };
  },
};
