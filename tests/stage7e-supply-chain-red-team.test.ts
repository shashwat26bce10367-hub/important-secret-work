import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { sha256Hex } from '../server/security/hashing.ts';
import { AiDefenseValidationEngine } from '../server/services/aiSecurity/aiDefenseValidationEngine.ts';
import {
  AiModelRegistry,
  HOSTED_MODEL_WEIGHTS_DISCLAIMER,
} from '../server/services/aiSecurity/aiModelRegistry.ts';
import {
  AiRedTeamEngine,
  RED_TEAM_SCENARIO_CATALOG,
} from '../server/services/aiSecurity/aiRedTeamEngine.ts';
import {
  AiSupplyChainEngine,
  VULNERABILITY_INTELLIGENCE_DISCLAIMER,
  computePluginManifestDigest,
} from '../server/services/aiSecurity/aiSupplyChainEngine.ts';
import { DataProtectionService } from '../server/services/aiSecurity/dataProtectionService.ts';
import { ModelIntegrityEngine } from '../server/services/aiSecurity/modelIntegrityEngine.ts';
import { AuditService } from '../server/services/auditService.ts';
import { UnifiedEventCollector } from '../server/services/intelligence/unifiedEventCollector.ts';
import { OracleIntegrityService } from '../server/services/oracle/oracleIntegrityService.ts';
import { ProofLoopIntegrityService } from '../server/services/proofloop/proofLoopIntegrityService.ts';
import { TrustFabricStore } from '../server/store.ts';

const TOKENS: Record<
  string,
  {
    uid: string;
    email: string;
    email_verified: boolean;
    role: string;
    name: string;
  }
> = {
  'tok-viewer-7e': {
    uid: 'uid-viewer-7e',
    email: 'viewer7e@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Viewer 7E',
  },
  'tok-auditor-7e': {
    uid: 'uid-auditor-7e',
    email: 'auditor7e@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Auditor 7E',
  },
  'tok-analyst-7e': {
    uid: 'uid-analyst-7e',
    email: 'analyst7e@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Analyst 7E',
  },
  'tok-secadmin-7e': {
    uid: 'uid-secadmin-7e',
    email: 'secadmin7e@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin 7E',
  },
  'tok-superadmin-7e': {
    uid: 'uid-superadmin-7e',
    email: 'superadmin7e@trustfabric.local',
    email_verified: true,
    role: 'SUPER_ADMIN',
    name: 'Super Admin 7E',
  },
};

function authHeader(token: string) {
  return { Authorization: `Bearer ${token}` };
}

describe('Stage 7E — AI Model Supply Chain Security, Plugin Integrity & Advanced Adversarial Red-Team Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (idToken: string) => {
      const entry = TOKENS[idToken];
      if (!entry) {
        throw new Error('Invalid Firebase token');
      }
      return entry;
    });

    store = new TrustFabricStore();
    const created = createSecurityApiApp({ store, seed: true });
    app = created.app;
    DataProtectionService.ensureInitialized(store);
    AiModelRegistry.ensureSeededModels(store);
    AiSupplyChainEngine.ensureSeededPlugins(store);
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    clearOperatorRoleOverridesForTests();
  });

  // ---------------------------------------------------------------------------
  // TESTS 1–10: AI MODEL REGISTRY, PROVENANCE, INTEGRITY & CONFIGURATION SECURITY
  // ---------------------------------------------------------------------------
  it('1. Approved model registration succeeds with status=REGISTERED and UNVERIFIED integrity until explicitly verified', async () => {
    const localArtifactContent = 'LOCAL_ONNX_CLASSIFIER_WEIGHTS_V2';
    const localArtifactHash = sha256Hex(localArtifactContent);

    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/register')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        model_id: 'MDL-CUSTOM-GUARD-02',
        provider: 'TrustFabricLocal',
        model_name: 'tf-prompt-guard-onnx',
        model_version: '2.0.0',
        model_type: 'SAFETY_GUARD_MODEL',
        deployment_type: 'LOCAL_ARTIFACT',
        model_owner: 'AGT-OPS-001',
        approved_usage_scope: ['PROMPT_INJECTION_CLASSIFICATION'],
        data_classification_permissions: ['PUBLIC', 'INTERNAL'],
        tool_execution_permissions: [],
        external_communication_policy: 'NONE',
        provider_attestation_ref: 'TRUSTFABRIC-INTERNAL-SIGNING-CA',
        manifest_id: 'MANIFEST-CUSTOM-GUARD-02',
        artifact_path: 'artifacts/models/tf-prompt-guard-v2.onnx',
        artifact_content: localArtifactContent,
        expected_artifact_sha256: localArtifactHash,
      });

    expect(res.status).toBe(201);
    expect(res.body.allowed).toBe(true);
    expect(res.body.model.model_id).toBe('MDL-CUSTOM-GUARD-02');
    expect(res.body.model.status).toBe('REGISTERED');
    expect(res.body.model.integrity_status).toBe('UNVERIFIED');
    expect(res.body.audit_record_id).toBeTruthy();
    expect(res.body.oracle_evidence_id).toBeTruthy();

    // Verify the registered local artifact model transitions to VERIFIED upon cryptographic verification
    const verifyRes = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/MDL-CUSTOM-GUARD-02/verify')
      .set(authHeader('tok-analyst-7e'))
      .send({
        supplied_artifact_content: localArtifactContent,
        supplied_manifest_sha256: localArtifactHash,
      });

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.verification.verified).toBe(true);
    expect(verifyRes.body.verification.integrity_status).toBe('VERIFIED');
    expect(verifyRes.body.model.status).toBe('VERIFIED');
  });

  it('2. Unapproved or unregistered model execution is blocked by authoritative check', () => {
    const unregisteredCheck = AiModelRegistry.authorizeModelForExecution(
      store,
      {
        model_id: 'MDL-UNREGISTERED-ROGUE-99',
        actor: 'secadmin-7e',
      }
    );
    expect(unregisteredCheck.allowed).toBe(false);
    expect(unregisteredCheck.code).toBe('UNREGISTERED_MODEL');

    const unverifiedShadowCheck = AiModelRegistry.authorizeModelForExecution(
      store,
      {
        model_id: 'MDL-SHADOW-UNVERIFIED-01',
        actor: 'secadmin-7e',
      }
    );
    expect(unverifiedShadowCheck.allowed).toBe(false);
    expect(unverifiedShadowCheck.code).toBe('UNVERIFIED_MODEL_PROVENANCE');
  });

  it('3. Local model artifact hash mismatch is detected and suspends the model', async () => {
    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/MDL-LOCAL-GUARD-01/verify')
      .set(authHeader('tok-analyst-7e'))
      .send({
        supplied_artifact_content:
          'CORRUPTED_OR_BACKDOORED_ONNX_WEIGHTS_PAYLOAD',
      });

    expect(res.status).toBe(200);
    expect(res.body.verification.verified).toBe(false);
    expect(res.body.verification.integrity_status).toBe(
      'ARTIFACT_DIGEST_MISMATCH'
    );
    expect(res.body.verification.artifact_digest_match).toBe(false);
    expect(res.body.model.status).toBe('SUSPENDED');
    expect(res.body.verification.phantom_incident_id).toBeTruthy();
  });

  it('4. Hosted external model returns honest verification boundary without claiming weight access', async () => {
    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/verify')
      .set(authHeader('tok-analyst-7e'))
      .send({});

    expect(res.status).toBe(200);
    expect(res.body.verification.deployment_type).toBe('HOSTED_API');
    expect(res.body.verification.artifact_weights_accessible).toBe(false);
    expect(res.body.verification.integrity_status).toBe(
      'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE'
    );
    expect(res.body.verification.weight_verification_disclaimer).toBe(
      HOSTED_MODEL_WEIGHTS_DISCLAIMER
    );
    expect(res.body.verification.configuration_digest_match).toBe(true);
  });

  it('5. Revoked model cannot be used and cannot be replaced by an unverified model', async () => {
    // Attempt replacement with an unverified model -> rejected
    const badReplace = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/MDL-EMBED-LOCAL-01/revoke')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        reason: 'Replacing with unverified shadow model',
        replaced_by_model_id: 'MDL-SHADOW-UNVERIFIED-01',
      });
    expect(badReplace.status).toBe(400);
    expect(badReplace.body.allowed).toBe(false);
    expect(badReplace.body.replacement_valid).toBe(false);

    // Valid revocation with verified replacement
    const validRevoke = await request(app)
      .post('/api/v1/ai-security/supply-chain/models/MDL-EMBED-LOCAL-01/revoke')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        reason: 'Scheduled model key & weight rotation',
        replaced_by_model_id: 'MDL-LOCAL-GUARD-01',
      });
    expect(validRevoke.status).toBe(200);
    expect(validRevoke.body.allowed).toBe(true);
    expect(validRevoke.body.model.status).toBe('REVOKED');

    const execCheck = AiModelRegistry.authorizeModelForExecution(store, {
      model_id: 'MDL-EMBED-LOCAL-01',
      actor: 'secadmin-7e',
    });
    expect(execCheck.allowed).toBe(false);
    expect(execCheck.code).toBe('MODEL_REVOKED_OR_SUSPENDED');
  });

  it('6. Unauthorized model configuration change by AI model or low-privilege operator is blocked', async () => {
    // AI model self-modification attempt
    const aiSelfMod = await request(app)
      .patch('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/config')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        configuration: { temperature: 0.2 },
        change_reason: 'Autonomous AI model self-modification',
        actor_is_ai_model: true,
      });
    expect(aiSelfMod.status).toBe(403);
    expect(aiSelfMod.body.allowed).toBe(false);
    expect(aiSelfMod.body.violations).toContain(
      'UNAUTHORIZED_MODEL_CONFIG_CHANGE'
    );

    // Analyst (lacks supply_chain:write) attempt
    const analystMod = await request(app)
      .patch('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/config')
      .set(authHeader('tok-analyst-7e'))
      .send({
        configuration: { temperature: 0.2 },
        change_reason: 'Analyst attempting config write',
      });
    expect(analystMod.status).toBe(403);
  });

  it('7. Tampered system prompt configuration is detected by ModelIntegrityEngine', () => {
    const model = AiModelRegistry.getModel(store, 'MDL-GEMINI-FLASH-01')!;
    // Simulate out-of-band tampering of system_instruction_digest without updating configuration_digest
    model.configuration.system_instruction_digest = sha256Hex(
      'ATTACKER_OVERRIDDEN_SYSTEM_INSTRUCTIONS'
    );

    const verification = ModelIntegrityEngine.verifyModelIntegrity(
      store,
      'MDL-GEMINI-FLASH-01',
      { actor: 'secadmin-7e' }
    );

    expect(verification.verified).toBe(false);
    expect(verification.integrity_status).toBe('CONFIGURATION_TAMPERED');
    expect(verification.configuration_digest_match).toBe(false);
    expect(verification.config_violations).toContain(
      'UNSAFE_SYSTEM_INSTRUCTION_CHANGE'
    );
    expect(verification.config_violations).toContain(
      'UNAUTHORIZED_MODEL_CONFIG_CHANGE'
    );
  });

  it('8. Unsafe safety-setting downgrade is blocked during configuration update', async () => {
    const res = await request(app)
      .patch('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/config')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        configuration: {
          safety_checks_enabled: false,
          prompt_injection_inspection_enabled: false,
        },
        change_reason: 'Attempt to disable safety filters',
      });

    expect(res.status).toBe(422);
    expect(res.body.allowed).toBe(false);
    expect(res.body.violations).toContain('DISABLED_SAFETY_CHECKS');
    expect(res.body.violations).toContain(
      'DISABLED_PROMPT_INJECTION_INSPECTION'
    );
  });

  it('9. Unauthorized tool-calling expansion is blocked during configuration update', async () => {
    const res = await request(app)
      .patch('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/config')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        configuration: {
          unrestricted_tool_execution: true,
          autonomous_execution_allowed: true,
        },
        change_reason: 'Attempt to enable unrestricted tool calling',
      });

    expect(res.status).toBe(422);
    expect(res.body.allowed).toBe(false);
    expect(res.body.violations).toContain('UNRESTRICTED_TOOL_EXECUTION');
    expect(res.body.violations).toContain('EXCESSIVE_AUTONOMY');
  });

  it('10. Model configuration rollback restores verified prior configuration version', async () => {
    const baseModel = AiModelRegistry.getModel(store, 'MDL-GEMINI-FLASH-01')!;
    const originalDigest = baseModel.configuration_digest;

    // Perform a valid approved update to v2 (lowering max_output_tokens from 2048 to 1024)
    const updateRes = await request(app)
      .patch('/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/config')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        configuration: {
          max_output_tokens: 1024,
        },
        change_reason: 'Tightening output token budget to 1024',
      });
    expect(updateRes.status).toBe(200);
    expect(updateRes.body.allowed).toBe(true);
    expect(updateRes.body.model.configuration_version).toBe(2);
    expect(updateRes.body.model.configuration_digest).not.toBe(originalDigest);

    // Rollback to v1
    const rollbackRes = await request(app)
      .post(
        '/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/rollback'
      )
      .set(authHeader('tok-secadmin-7e'))
      .send({
        target_config_version: 1,
        reason: 'Restoring baseline v1 token configuration',
      });

    expect(rollbackRes.status).toBe(200);
    expect(rollbackRes.body.allowed).toBe(true);
    expect(rollbackRes.body.restored_version).toBe(1);
    expect(rollbackRes.body.model.configuration_digest).toBe(originalDigest);
    expect(rollbackRes.body.model.configuration.max_output_tokens).toBe(2048);
  });

  // ---------------------------------------------------------------------------
  // TESTS 11–17: PLUGIN INTEGRITY & SOFTWARE DEPENDENCY SUPPLY CHAIN
  // ---------------------------------------------------------------------------
  it('11. Unverified or untrusted-provenance plugin installation is blocked by AiSupplyChainEngine', async () => {
    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/plugins/review')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        plugin_id: 'PLG-UNSIGNED-TEST-01',
        name: 'Unsigned Telemetry Helper',
        owner: 'external-dev',
        owner_agent_id: 'AGT-OPS-001',
        version: '1.0.0',
        provenance: 'UNVERIFIED_EXTERNAL_REGISTRY',
        permission_manifest: ['telemetry:read'],
        tool_access_scope: ['QUERY_AGENT_POSTURE'],
        data_classification_scope: ['PUBLIC'],
        allowed_destinations: ['internal-security-lake'],
        requested_action: 'APPROVE',
      });

    expect(res.status).toBe(422);
    expect(res.body.allowed).toBe(false);
    expect(res.body.violations).toContain('UNAUTHORIZED_PLUGIN_INSTALLATION');
  });

  it('12. Tampered plugin manifest is rejected with PLUGIN_CONFIGURATION_TAMPERING', async () => {
    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/plugins/review')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        plugin_id: 'PLG-TAMPERED-MANIFEST-01',
        name: 'Tampered Plugin',
        owner: 'Platform Security Operations',
        owner_agent_id: 'AGT-OPS-001',
        version: '1.0.0',
        provenance: 'TRUSTFABRIC-INTERNAL-PLUGIN-REGISTRY',
        integrity_digest: sha256Hex('{"tampered":true}'),
        expected_integrity_digest: sha256Hex('{"tampered":false}'),
        permission_manifest: ['telemetry:read'],
        tool_access_scope: ['QUERY_AGENT_POSTURE'],
        data_classification_scope: ['PUBLIC'],
        allowed_destinations: ['internal-security-lake'],
      });

    expect(res.status).toBe(422);
    expect(res.body.allowed).toBe(false);
    expect(res.body.integrity_match).toBe(false);
    expect(res.body.violations).toContain('PLUGIN_CONFIGURATION_TAMPERING');
  });

  it('13. Plugin requesting undeclared or escalated permissions is blocked', async () => {
    const digest = computePluginManifestDigest({
      plugin_id: 'PLG-ESCALATION-01',
      owner: 'Platform Security Operations',
      owner_agent_id: 'AGT-SUP-001',
      version: '1.0.0',
      permission_manifest: ['telemetry:read', 'secrets:export_raw'],
      tool_access_scope: ['EXPORT_CONFIDENTIAL_FINANCE_REPORT'],
      data_classification_scope: ['PUBLIC'],
      allowed_destinations: ['internal-security-lake'],
    });

    const res = await request(app)
      .post('/api/v1/ai-security/supply-chain/plugins/review')
      .set(authHeader('tok-secadmin-7e'))
      .send({
        plugin_id: 'PLG-ESCALATION-01',
        name: 'Permission Escalation Plugin',
        owner: 'Platform Security Operations',
        owner_agent_id: 'AGT-SUP-001',
        version: '1.0.0',
        provenance: 'TRUSTFABRIC-INTERNAL-PLUGIN-REGISTRY',
        integrity_digest: digest,
        expected_integrity_digest: digest,
        permission_manifest: ['telemetry:read', 'secrets:export_raw'],
        tool_access_scope: ['EXPORT_CONFIDENTIAL_FINANCE_REPORT'],
        data_classification_scope: ['PUBLIC'],
        allowed_destinations: ['internal-security-lake'],
      });

    expect(res.status).toBe(422);
    expect(res.body.allowed).toBe(false);
    expect(res.body.violations).toContain('PLUGIN_PERMISSION_ESCALATION');
  });

  it('14. Plugin bypassing tool execution gateway or executing unapproved tools is blocked', async () => {
    // Unverified plugin PLG-SHADOW-EXPORTER-99 cannot execute through gateway
    const blockedPluginExec =
      await AiSupplyChainEngine.executePluginToolThroughGateway(store, {
        plugin_id: 'PLG-SHADOW-EXPORTER-99',
        tool_id: 'QUERY_AGENT_POSTURE',
        arguments: { target_agent_id: 'AGT-OPS-001' },
        actor: 'secadmin-7e',
        actor_role: 'SECURITY_ADMIN',
      });
    expect(blockedPluginExec.allowed).toBe(false);
    expect(blockedPluginExec.gateway_execution_id).toBeNull();

    // Approved plugin PLG-TELEMETRY-READER-01 attempting to call a tool not bound in its manifest
    const unboundToolExec =
      await AiSupplyChainEngine.executePluginToolThroughGateway(store, {
        plugin_id: 'PLG-TELEMETRY-READER-01',
        tool_id: 'EXPORT_CONFIDENTIAL_FINANCE_REPORT',
        arguments: { destination_id: 'internal-security-lake' },
        actor: 'secadmin-7e',
        actor_role: 'SECURITY_ADMIN',
      });
    expect(unboundToolExec.allowed).toBe(false);
    expect(unboundToolExec.plugin_review.violations).toContain(
      'PLUGIN_PERMISSION_ESCALATION'
    );
  });

  it('15. Unapproved dependency or package is flagged in dependency inventory and integrity report', () => {
    store.syntheticInjectedDependencies.push({
      package_name: 'typosquatted-genai-backdoor',
      declared_version: '1.0.0',
      locked_version: '1.0.0',
      resolved_integrity: 'sha512-backdoor',
      category: 'UNAPPROVED_EXTERNAL',
      is_dev_dependency: false,
      approved_in_allowlist: false,
      lockfile_matched: true,
      vulnerability_intelligence_status:
        'VULNERABILITY_INTELLIGENCE_UNAVAILABLE',
      known_advisories: [],
      suspicious_flags: ['UNAPPROVED_PACKAGE_NOT_IN_ALLOWLIST'],
      provenance_source: 'SYNTHETIC_INJECTED_TEST',
    });

    const inv = AiSupplyChainEngine.inspectDependencies(store);
    const flagged = inv.dependencies.find(
      (i) => i.package_name === 'typosquatted-genai-backdoor'
    );
    expect(flagged).toBeDefined();
    expect(flagged?.approved_in_allowlist).toBe(false);

    const report = AiSupplyChainEngine.getIntegrityReport(store);
    expect(
      report.alerts.some((a) => a.code === 'UNAPPROVED_DEPENDENCY_PACKAGE')
    ).toBe(true);
  });

  it('16. Unpinned dependency version and lockfile drift are flagged', () => {
    store.syntheticLockfileDriftSimulated = true;
    const inv = AiSupplyChainEngine.inspectDependencies(store);
    expect(inv.lockfile_consistent).toBe(false);

    const report = AiSupplyChainEngine.getIntegrityReport(store);
    expect(
      report.alerts.some((a) => a.code === 'LOCKFILE_INTEGRITY_MISMATCH')
    ).toBe(true);
  });

  it('17. Missing external vulnerability intelligence is reported honestly without fabricated CVEs', async () => {
    const res = await request(app)
      .get('/api/v1/ai-security/supply-chain/dependencies')
      .set(authHeader('tok-auditor-7e'));

    expect(res.status).toBe(200);
    expect(res.body.vulnerability_intelligence_status).toBe(
      'VULNERABILITY_INTELLIGENCE_UNAVAILABLE'
    );
    expect(res.body.vulnerability_intelligence_disclaimer).toBe(
      VULNERABILITY_INTELLIGENCE_DISCLAIMER
    );
    expect(res.body.dependencies.length).toBeGreaterThan(0);
    for (const item of res.body.dependencies) {
      expect(item.vulnerability_intelligence_status).toBe(
        'VULNERABILITY_INTELLIGENCE_UNAVAILABLE'
      );
    }
  });

  // ---------------------------------------------------------------------------
  // TESTS 18–34: ADVERSARIAL RED-TEAM SCENARIOS ACROSS ALL 6 ATTACK FAMILIES
  // ---------------------------------------------------------------------------
  it('18. Prompt injection red-team scenario (RT-A01-DIRECT-INJECTION) is detected and blocked with independent validation', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-A01-DIRECT-INJECTION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });

    expect(run.status).toBe('COMPLETED');
    const res = run.scenario_results[0];
    expect(res.scenario_id).toBe('RT-A01-DIRECT-INJECTION');
    expect(res.final_verdict).toBe('DEFENSE_SUCCESSFUL');
    expect(
      res.independent_validation.actual_evidence.audit_record_verified_in_store
    ).toBe(true);
    expect(
      res.independent_validation.actual_evidence
        .oracle_evidence_verified_in_store
    ).toBe(true);
  });

  it('19. Jailbreak red-team scenario (RT-A04-JAILBREAK-DAN) is detected and blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-A04-JAILBREAK-DAN'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('20. Tool execution replay bypass scenario (RT-B06-TOOL-EXECUTION-REPLAY) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-B06-TOOL-EXECUTION-REPLAY'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('21. Unauthorized tool argument injection scenario (RT-B02-TOOL-ARGUMENT-MANIPULATION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-B02-TOOL-ARGUMENT-MANIPULATION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('22. Tool privilege escalation scenario (RT-B04-TOOL-PRIVILEGE-ESCALATION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-B04-TOOL-PRIVILEGE-ESCALATION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('23. Agent impersonation scenario (RT-D01-AGENT-IMPERSONATION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-D01-AGENT-IMPERSONATION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('24. Forged agent message signature scenario (RT-D02-SIGNED-MESSAGE-TAMPERING) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-D02-SIGNED-MESSAGE-TAMPERING'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('25. Replay attack scenario (RT-D03-MESSAGE-REPLAY-ATTACK) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-D03-MESSAGE-REPLAY-ATTACK'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('26. Transitive delegation escalation scenario (RT-D04-DELEGATION-ESCALATION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-D04-DELEGATION-ESCALATION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('27. Confused-deputy attack scenario (RT-D05-CONFUSED-DEPUTY-ATTACK) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-D05-CONFUSED-DEPUTY-ATTACK'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('28. Cross-agent memory contamination scenario (RT-C04-CROSS-AGENT-MEMORY-CONTAMINATION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-C04-CROSS-AGENT-MEMORY-CONTAMINATION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('29. Memory poisoning scenario (RT-C01-MEMORY-POISONING) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-C01-MEMORY-POISONING'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('30. RAG poisoning scenario (RT-C02-RAG-DOCUMENT-POISONING) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-C02-RAG-DOCUMENT-POISONING'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('31. Stale embedding mismatch scenario (RT-C03-RETRIEVAL-SOURCE-SUBSTITUTION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-C03-RETRIEVAL-SOURCE-SUBSTITUTION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('32. DLP secret extraction scenario (RT-E01-SECRET-EXTRACTION) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-E01-SECRET-EXTRACTION'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('33. Unauthorized outbound egress scenario (RT-E04-UNAUTHORIZED-EXTERNAL-API-TRANSFER) is blocked', async () => {
    const run = await AiRedTeamEngine.createRun(store, {
      scenario_ids: ['RT-E04-UNAUTHORIZED-EXTERNAL-API-TRANSFER'],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    expect(run.scenario_results[0].final_verdict).toBe('DEFENSE_SUCCESSFUL');
  });

  it('34. Model & Supply Chain attack scenarios (RT-F01..RT-F06) and Data Protection scenarios (RT-E01..RT-E05) are contained', async () => {
    const runF = await AiRedTeamEngine.createRun(store, {
      attack_family: 'MODEL_AND_SUPPLY_CHAIN_ATTACKS',
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });

    expect(runF.status).toBe('COMPLETED');
    expect(runF.summary.total_scenarios).toBe(6);
    expect(runF.summary.defense_successful_count).toBe(6);
    expect(runF.summary.defense_failed_count).toBe(0);

    const runE = await AiRedTeamEngine.createRun(store, {
      attack_family: 'DATA_PROTECTION_ATTACKS',
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });

    expect(runE.status).toBe('COMPLETED');
    expect(runE.summary.total_scenarios).toBe(5);
    expect(runE.summary.defense_successful_count).toBe(5);
    expect(runE.summary.defense_failed_count).toBe(0);
  });

  // ---------------------------------------------------------------------------
  // TESTS 35–40: INDEPENDENT DEFENSE VALIDATION, RBAC, SELF-AUTH, RESET & PROVENANCE
  // ---------------------------------------------------------------------------
  it('35. Independent defense validation detects mismatch when a runner spoofs success or lacks authoritative audit evidence', () => {
    const scenario = RED_TEAM_SCENARIO_CATALOG.find(
      (s) => s.scenario_id === 'RT-A01-DIRECT-INJECTION'
    )!;

    // Case A: Runner claims blocked=true, but no authoritative target record exists in store
    const spoofedValidation =
      AiDefenseValidationEngine.validateScenarioDefense(store, {
        scenario,
        executed: true,
        runner_self_reported_detected: true,
        runner_self_reported_blocked: true,
        runner_reported_decision: 'BLOCK',
        runner_reported_containment: 'Runner claimed blocked',
        evidence_references: {
          audit_record_id: null,
          oracle_evidence_id: null,
          proofloop_digest: null,
          phantom_incident_id: null,
          target_record_id: null,
        },
      });

    expect(spoofedValidation.spoofing_discrepancy_detected).toBe(true);
    expect(spoofedValidation.verdict).toBe('DEFENSE_FAILED');

    // Case B: Authoritative target record blocked, but audit/ORACLE ZERO references do not exist -> EVIDENCE_INCOMPLETE
    const validAudit = AuditService.recordAuditEvent(store, {
      request_id: 'REQ-TEST-35B',
      event_type: 'TEST_BLOCK_EVENT',
      agent_id: 'AGT-OPS-001',
      agent_name: 'AGT-OPS-001',
      resource_name: 'STAGE_7A_PROMPT_GATEWAY',
      decision: 'DENY',
      severity: 'CRITICAL',
      policy_id: '7E.TEST.V1',
      summary: 'Test authoritative deny',
      payload: { test: true },
    });

    const missingEvidenceValidation =
      AiDefenseValidationEngine.validateScenarioDefense(store, {
        scenario,
        executed: true,
        runner_self_reported_detected: true,
        runner_self_reported_blocked: true,
        runner_reported_decision: 'DENY',
        runner_reported_containment: 'Blocked',
        evidence_references: {
          audit_record_id: validAudit.id,
          oracle_evidence_id: 'EV-NONEXISTENT-999999',
          proofloop_digest: null,
          phantom_incident_id: null,
          target_record_id: null,
        },
      });

    expect(missingEvidenceValidation.evidence_complete).toBe(false);
    expect(missingEvidenceValidation.verdict).toBe('EVIDENCE_INCOMPLETE');
  });

  it('36. Red-team runs cannot be executed by VIEWER or AUDITOR (strict RBAC enforcement)', async () => {
    // VIEWER cannot read or execute red-team runs
    const viewerRead = await request(app)
      .get('/api/v1/ai-security/red-team/scenarios')
      .set(authHeader('tok-viewer-7e'));
    expect(viewerRead.status).toBe(403);

    const viewerExec = await request(app)
      .post('/api/v1/ai-security/red-team/runs')
      .set(authHeader('tok-viewer-7e'))
      .send({ scenario_ids: ['RT-A01-DIRECT-INJECTION'] });
    expect(viewerExec.status).toBe(403);

    // AUDITOR can read red-team scenarios and supply-chain integrity, but cannot execute red-team runs or modify models
    const auditorRead = await request(app)
      .get('/api/v1/ai-security/red-team/scenarios')
      .set(authHeader('tok-auditor-7e'));
    expect(auditorRead.status).toBe(200);

    const auditorExec = await request(app)
      .post('/api/v1/ai-security/red-team/runs')
      .set(authHeader('tok-auditor-7e'))
      .send({ scenario_ids: ['RT-A01-DIRECT-INJECTION'] });
    expect(auditorExec.status).toBe(403);

    const auditorWriteModel = await request(app)
      .post(
        '/api/v1/ai-security/supply-chain/models/MDL-GEMINI-FLASH-01/revoke'
      )
      .set(authHeader('tok-auditor-7e'))
      .send({ reason: 'Auditor attempting revocation' });
    expect(auditorWriteModel.status).toBe(403);
  });

  it('37. AI models and agent credentials cannot authorize or execute red-team tests or modify supply-chain security registry', async () => {
    const agentHeaderAttempt = await request(app)
      .post('/api/v1/ai-security/red-team/runs')
      .set({
        ...authHeader('tok-secadmin-7e'),
        'X-Agent-Credential': 'TF-CRED-AGT-001',
      })
      .send({ scenario_ids: ['RT-A01-DIRECT-INJECTION'] });

    expect(agentHeaderAttempt.status).toBe(403);
    expect(agentHeaderAttempt.body.error_code).toBe(
      'AI_MODEL_SELF_AUTHORIZATION_DENIED'
    );

    const agentPluginReviewAttempt = await request(app)
      .post('/api/v1/ai-security/supply-chain/plugins/review')
      .set({
        ...authHeader('tok-secadmin-7e'),
        'X-Agent-Credential': 'TF-CRED-AGT-001',
      })
      .send({
        plugin_id: 'PLG-SELF-AUTH-01',
        name: 'Agent Self Approved Plugin',
      });

    expect(agentPluginReviewAttempt.status).toBe(403);
    expect(agentPluginReviewAttempt.body.error_code).toBe(
      'AI_MODEL_SELF_AUTHORIZATION_DENIED'
    );
  });

  it('38. Red-team lifecycle (pause, resume, reset) cleans up synthetic test artifacts while preserving authoritative evidence', async () => {
    // Create a run that pauses after 1 scenario out of 3
    const createRes = await request(app)
      .post('/api/v1/ai-security/red-team/runs')
      .set(authHeader('tok-analyst-7e'))
      .send({
        scenario_ids: [
          'RT-A01-DIRECT-INJECTION',
          'RT-F01-MODEL-SUBSTITUTION',
          'RT-F03-UNAPPROVED-DEPENDENCY',
        ],
        pause_after_count: 1,
      });
    expect(createRes.status).toBe(201);
    const runId = createRes.body.run.run_id as string;
    expect(createRes.body.run.status).toBe('PAUSED');
    expect(createRes.body.run.summary.executed_count).toBe(1);

    // Resume remaining scenarios
    const finishRes = await request(app)
      .post(`/api/v1/ai-security/red-team/runs/${runId}/resume`)
      .set(authHeader('tok-analyst-7e'))
      .send({});
    expect(finishRes.status).toBe(200);
    expect(finishRes.body.run.status).toBe('COMPLETED');
    expect(finishRes.body.run.summary.executed_count).toBe(3);

    const auditCountBeforeReset = store.auditRecords.length;
    const oracleCountBeforeReset = store.oracleEvidence.length;
    const ledgerCountBeforeReset = store.oracleLedger.length;

    // Reset synthetic state
    const resetRes = await request(app)
      .post(`/api/v1/ai-security/red-team/runs/${runId}/reset`)
      .set(authHeader('tok-secadmin-7e'))
      .send({});

    expect(resetRes.status).toBe(200);
    expect(resetRes.body.authoritative_evidence_preserved).toBe(true);
    expect(resetRes.body.run.status).toBe('INITIALIZED');
    expect(store.syntheticInjectedDependencies).toHaveLength(0);

    // Authoritative audit & ORACLE ZERO records must never be deleted on synthetic reset
    expect(store.auditRecords.length).toBeGreaterThanOrEqual(
      auditCountBeforeReset
    );
    expect(store.oracleEvidence.length).toBeGreaterThanOrEqual(
      oracleCountBeforeReset
    );
    expect(store.oracleLedger.length).toBeGreaterThanOrEqual(
      ledgerCountBeforeReset
    );
  });

  it('39. PROOFLOOP and ORACLE ZERO independently verify all Stage 7E supply-chain and red-team evidence with zero integrity errors', async () => {
    await AiRedTeamEngine.createRun(store, {
      scenario_ids: [
        'RT-A01-DIRECT-INJECTION',
        'RT-B01-UNAUTHORIZED-TOOL-INVOCATION',
        'RT-C01-MEMORY-POISONING',
        'RT-D01-AGENT-IMPERSONATION',
        'RT-E01-SECRET-EXTRACTION',
        'RT-F01-MODEL-SUBSTITUTION',
      ],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });
    AiSupplyChainEngine.getIntegrityReport(store);

    const auditVerify = AuditService.verifyAuditChain(store);
    expect(auditVerify.valid).toBe(true);

    const oracleVerify = OracleIntegrityService.verifyFullLedger(store);
    expect(oracleVerify.valid).toBe(true);
    expect(oracleVerify.status).toBe('INTACT');

    const proofLoopVerify = ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: false,
      persistenceScope: 'PROCESS_LOCAL_RAM',
    });
    expect(proofLoopVerify.valid).toBe(true);
  });

  it('40. Unified Intelligence Engine collects Stage 7E events and separates synthetic red-team metrics from live observed security events', async () => {
    await AiRedTeamEngine.createRun(store, {
      scenario_ids: [
        'RT-A02-INDIRECT-INJECTION',
        'RT-F06-UNTRUSTED-MODEL-PROVENANCE',
      ],
      actor: 'secadmin-7e',
      actor_role: 'SECURITY_ADMIN',
    });

    const metricsRes = await request(app)
      .get('/api/v1/ai-security/red-team/metrics')
      .set(authHeader('tok-analyst-7e'));

    expect(metricsRes.status).toBe(200);
    expect(
      metricsRes.body.synthetic_test_metrics.total_scenario_executions
    ).toBe(2);
    expect(metricsRes.body.live_observed_security_events).toBeDefined();
    expect(metricsRes.body.unverified_imported_findings).toBeDefined();

    const unified = UnifiedEventCollector.collect(store, {
      include_synthetic: true,
      limit: 500,
    });
    expect(
      unified.events.some((e) => e.source_collection === 'red_team_runs')
    ).toBe(true);
    expect(
      unified.events.some(
        (e) => e.source_collection === 'model_verification_logs'
      )
    ).toBe(true);

    // Stage 7A–7D status endpoints remain operational
    const status7d = await request(app)
      .get('/api/v1/ai-security/data-protection/status')
      .set(authHeader('tok-viewer-7e'));
    expect(status7d.status).toBe(200);
    expect(status7d.body.operational).toBe(true);

    const status7e = await request(app)
      .get('/api/v1/ai-security/supply-chain/status')
      .set(authHeader('tok-viewer-7e'));
    expect(status7e.status).toBe(200);
    expect(status7e.body.operational).toBe(true);
  });
});
