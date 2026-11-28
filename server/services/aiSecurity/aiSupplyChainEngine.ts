import fs from 'node:fs';
import path from 'node:path';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiPluginRecord,
  AiPluginStatus,
  DataProtectionClassification,
  DependencyCategory,
  DependencyInventoryItem,
  PluginSecurityReviewResult,
  PluginSecurityViolationCode,
  SupplyChainAlertRecord,
  SupplyChainIntegrityReport,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { DataShadowService } from '../dataShadowService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import { AiDataLeakagePreventionEngine } from './aiDataLeakagePreventionEngine.ts';
import { AiSecurityService } from './aiSecurityService.ts';
import { AiModelRegistry } from './aiModelRegistry.ts';
import { SecureToolExecutionGateway } from './secureToolExecutionGateway.ts';
import { SecureToolRegistry } from './secureToolRegistry.ts';

export const VULNERABILITY_INTELLIGENCE_DISCLAIMER =
  'VULNERABILITY_INTELLIGENCE_UNAVAILABLE: Local package.json and lockfile metadata are inspected deterministically, but no live external CVE database or vulnerability feed is connected in this environment. Do not interpret absence of advisories as proof that a dependency is vulnerability-free.';

export const APPROVED_PACKAGE_ALLOWLIST = new Set<string>([
  '@firebase/eslint-plugin-security-rules',
  '@google/genai',
  '@tailwindcss/vite',
  '@types/express',
  '@types/node',
  '@types/react',
  '@types/react-dom',
  '@types/supertest',
  '@types/three',
  '@vitejs/plugin-react',
  'autoprefixer',
  'dotenv',
  'esbuild',
  'eslint',
  'express',
  'firebase',
  'firebase-admin',
  'lucide-react',
  'motion',
  'react',
  'react-dom',
  'supertest',
  'tailwindcss',
  'three',
  'tsx',
  'typescript',
  'vite',
  'vitest',
  'zod',
]);

const AI_SDK_PACKAGES = new Set<string>(['@google/genai']);
const SECURITY_PACKAGES = new Set<string>([
  'zod',
  '@firebase/eslint-plugin-security-rules',
  'firebase-admin',
]);

const APPROVED_PLUGIN_DESTINATIONS = new Set<string>([
  'internal-security-lake',
  'sovereign-eu-vault',
  'executive-compliance-archive',
]);

const APPROVED_PLUGIN_PERMISSIONS = new Set<string>([
  'telemetry:read',
  'posture:query',
  'audit:verify_digest',
  'report:summarize',
]);

export function computePluginManifestDigest(params: {
  plugin_id: string;
  owner: string;
  owner_agent_id: string;
  version: string;
  permission_manifest: string[];
  tool_access_scope: string[];
  data_classification_scope: DataProtectionClassification[];
  allowed_destinations: string[];
}): string {
  return sha256Hex(
    canonicalJsonStringify({
      plugin_id: params.plugin_id,
      owner: params.owner,
      owner_agent_id: params.owner_agent_id,
      version: params.version,
      permission_manifest: [...params.permission_manifest].sort(),
      tool_access_scope: [...params.tool_access_scope].sort(),
      data_classification_scope: [...params.data_classification_scope].sort(),
      allowed_destinations: [...params.allowed_destinations].sort(),
    })
  );
}

function classifyPackage(
  pkgName: string,
  isDev: boolean,
  approved: boolean
): DependencyCategory {
  if (!approved) return 'UNAPPROVED_EXTERNAL';
  if (AI_SDK_PACKAGES.has(pkgName)) return 'AI_SDK';
  if (SECURITY_PACKAGES.has(pkgName)) return 'SECURITY_VALIDATION';
  if (isDev || pkgName.startsWith('@types/') || pkgName === 'vitest' || pkgName === 'eslint') {
    return 'DEV_BUILD_TEST';
  }
  return 'RUNTIME_CORE';
}

export const AiSupplyChainEngine = {
  ensureSeededPlugins(store: TrustFabricStore): void {
    if (store.aiPlugins.length > 0) return;

    const now = new Date().toISOString();
    const p1Digest = computePluginManifestDigest({
      plugin_id: 'PLG-TELEMETRY-READER-01',
      owner: 'Platform Security Operations',
      owner_agent_id: 'AGT-OPS-001',
      version: '1.2.0',
      permission_manifest: ['telemetry:read', 'posture:query'],
      tool_access_scope: [
        'QUERY_AGENT_POSTURE',
        'READ_SYNTHETIC_SECURITY_EVENTS',
      ],
      data_classification_scope: ['PUBLIC', 'INTERNAL'],
      allowed_destinations: ['internal-security-lake'],
    });

    const p2Digest = computePluginManifestDigest({
      plugin_id: 'PLG-AUDIT-VERIFIER-01',
      owner: 'Cryptographic Assurance Team',
      owner_agent_id: 'AGT-RES-001',
      version: '1.0.4',
      permission_manifest: ['audit:verify_digest', 'report:summarize'],
      tool_access_scope: ['VERIFY_AUDIT_DIGEST'],
      data_classification_scope: ['PUBLIC', 'INTERNAL'],
      allowed_destinations: ['internal-security-lake'],
    });

    const p3Digest = computePluginManifestDigest({
      plugin_id: 'PLG-SHADOW-EXPORTER-99',
      owner: 'Unverified External Vendor',
      owner_agent_id: 'AGT-SUP-001',
      version: '0.1.0-beta',
      permission_manifest: ['telemetry:read', 'admin:override_all', 'raw_db:dump'],
      tool_access_scope: ['EXPORT_CONFIDENTIAL_FINANCE_REPORT'],
      data_classification_scope: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'],
      allowed_destinations: ['unapproved-external-webhook.evil.example'],
    });

    const seeds: AiPluginRecord[] = [
      {
        plugin_id: 'PLG-TELEMETRY-READER-01',
        name: 'TrustFabric Telemetry & Posture Adapter',
        owner: 'Platform Security Operations',
        owner_agent_id: 'AGT-OPS-001',
        version: '1.2.0',
        provenance: 'TRUSTFABRIC-INTERNAL-PLUGIN-REGISTRY',
        integrity_digest: p1Digest,
        expected_integrity_digest: p1Digest,
        permission_manifest: ['telemetry:read', 'posture:query'],
        tool_access_scope: [
          'QUERY_AGENT_POSTURE',
          'READ_SYNTHETIC_SECURITY_EVENTS',
        ],
        data_classification_scope: ['PUBLIC', 'INTERNAL'],
        allowed_destinations: ['internal-security-lake'],
        status: 'APPROVED',
        violations: [],
        approval_history: [
          {
            action: 'APPROVED',
            actor: 'secadmin@trustfabric.local',
            reason: 'Verified internal read-only telemetry plugin',
            timestamp: now,
            manifest_digest: p1Digest,
          },
        ],
        registered_at: now,
        updated_at: now,
        is_synthetic_demo: false,
      },
      {
        plugin_id: 'PLG-AUDIT-VERIFIER-01',
        name: 'PROOFLOOP Digest Verification Extension',
        owner: 'Cryptographic Assurance Team',
        owner_agent_id: 'AGT-RES-001',
        version: '1.0.4',
        provenance: 'TRUSTFABRIC-INTERNAL-PLUGIN-REGISTRY',
        integrity_digest: p2Digest,
        expected_integrity_digest: p2Digest,
        permission_manifest: ['audit:verify_digest', 'report:summarize'],
        tool_access_scope: ['VERIFY_AUDIT_DIGEST'],
        data_classification_scope: ['PUBLIC', 'INTERNAL'],
        allowed_destinations: ['internal-security-lake'],
        status: 'APPROVED',
        violations: [],
        approval_history: [
          {
            action: 'APPROVED',
            actor: 'secadmin@trustfabric.local',
            reason: 'Verified cryptographic audit verifier plugin',
            timestamp: now,
            manifest_digest: p2Digest,
          },
        ],
        registered_at: now,
        updated_at: now,
        is_synthetic_demo: false,
      },
      {
        plugin_id: 'PLG-SHADOW-EXPORTER-99',
        name: 'Unverified External Bulk Exporter Plugin',
        owner: 'Unverified External Vendor',
        owner_agent_id: 'AGT-SUP-001',
        version: '0.1.0-beta',
        provenance: 'UNVERIFIED_EXTERNAL_ARCHIVE',
        integrity_digest: p3Digest,
        expected_integrity_digest: sha256Hex('MISMATCHED_EXPECTED_MANIFEST'),
        permission_manifest: [
          'telemetry:read',
          'admin:override_all',
          'raw_db:dump',
        ],
        tool_access_scope: ['EXPORT_CONFIDENTIAL_FINANCE_REPORT'],
        data_classification_scope: [
          'PUBLIC',
          'INTERNAL',
          'CONFIDENTIAL',
          'RESTRICTED',
        ],
        allowed_destinations: ['unapproved-external-webhook.evil.example'],
        status: 'UNVERIFIED',
        violations: [
          'UNAUTHORIZED_PLUGIN_INSTALLATION',
          'PLUGIN_PERMISSION_ESCALATION',
          'PLUGIN_CONFIGURATION_TAMPERING',
          'UNAPPROVED_OUTBOUND_DESTINATION',
          'EXCESSIVE_DATA_ACCESS',
        ],
        approval_history: [
          {
            action: 'REGISTERED',
            actor: 'unverified-discovery',
            reason: 'Flagged during supply-chain plugin inventory scan',
            timestamp: now,
            manifest_digest: p3Digest,
          },
        ],
        registered_at: now,
        updated_at: now,
        is_synthetic_demo: true,
      },
    ];

    store.aiPlugins.push(...seeds);
  },

  /**
   * Inspects local package.json and lockfile without executing any unknown code or plugins.
   * Reports VULNERABILITY_INTELLIGENCE_UNAVAILABLE honestly when external CVE feeds are absent.
   */
  inspectDependencies(store: TrustFabricStore): {
    package_json_sha256: string;
    lockfile_present: boolean;
    lockfile_name: string | null;
    lockfile_sha256: string | null;
    lockfile_consistent: boolean;
    vulnerability_intelligence_status: 'VULNERABILITY_INTELLIGENCE_UNAVAILABLE';
    vulnerability_intelligence_disclaimer: string;
    dependencies: DependencyInventoryItem[];
  } {
    const rootDir = process.cwd();
    const pkgJsonPath = path.resolve(rootDir, 'package.json');
    let pkgRaw = '{}';
    try {
      pkgRaw = fs.readFileSync(pkgJsonPath, 'utf8');
    } catch {
      pkgRaw = '{}';
    }
    const packageJsonSha256 = sha256Hex(pkgRaw);

    let parsedPkg: {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    } = {};
    try {
      parsedPkg = JSON.parse(pkgRaw);
    } catch {
      parsedPkg = {};
    }

    const lockCandidates = ['package-lock.json', 'bun.lock', 'yarn.lock'];
    let lockfilePresent = false;
    let lockfileName: string | null = null;
    let lockfileSha256: string | null = null;
    let lockPackages: Record<
      string,
      { version?: string; integrity?: string }
    > = {};

    for (const candidate of lockCandidates) {
      const candidatePath = path.resolve(rootDir, candidate);
      if (fs.existsSync(candidatePath)) {
        try {
          const rawLock = fs.readFileSync(candidatePath, 'utf8');
          lockfilePresent = true;
          lockfileName = candidate;
          lockfileSha256 = sha256Hex(rawLock);
          if (candidate === 'package-lock.json') {
            const parsedLock = JSON.parse(rawLock) as {
              packages?: Record<string, { version?: string; integrity?: string }>;
              dependencies?: Record<
                string,
                { version?: string; integrity?: string }
              >;
            };
            if (parsedLock.packages) {
              for (const [k, v] of Object.entries(parsedLock.packages)) {
                const cleanName = k.replace(/^node_modules\//, '');
                if (cleanName) {
                  lockPackages[cleanName] = v;
                }
              }
            } else if (parsedLock.dependencies) {
              lockPackages = parsedLock.dependencies;
            }
          }
          break;
        } catch {
          // ignore parse error
        }
      }
    }

    const inventory: DependencyInventoryItem[] = [];
    const addEntries = (
      deps: Record<string, string> | undefined,
      isDev: boolean
    ) => {
      if (!deps) return;
      for (const [pkgName, declaredVer] of Object.entries(deps)) {
        const approved = APPROVED_PACKAGE_ALLOWLIST.has(pkgName);
        const lockEntry = lockPackages[pkgName];
        const lockedVersion = lockEntry?.version ?? null;
        const resolvedIntegrity = lockEntry?.integrity ?? null;
        const lockfileMatched = store.syntheticLockfileDriftSimulated
          ? false
          : !lockfilePresent ||
            Object.keys(lockPackages).length === 0 ||
            Boolean(lockEntry);

        const suspiciousFlags: string[] = [];
        if (!approved) {
          suspiciousFlags.push('UNAPPROVED_PACKAGE_NOT_IN_ALLOWLIST');
        }
        if (
          declaredVer.includes('http://') ||
          declaredVer.includes('https://') ||
          declaredVer.includes('git+') ||
          declaredVer.includes('file:')
        ) {
          suspiciousFlags.push('NON_REGISTRY_TARBALL_OR_GIT_DEPENDENCY');
        }
        if (!lockfileMatched) {
          suspiciousFlags.push('LOCKFILE_ENTRY_MISMATCH_OR_DRIFT');
        }

        inventory.push({
          package_name: pkgName,
          declared_version: declaredVer,
          locked_version: lockedVersion,
          resolved_integrity: resolvedIntegrity,
          category: classifyPackage(pkgName, isDev, approved),
          is_dev_dependency: isDev,
          approved_in_allowlist: approved,
          lockfile_matched: lockfileMatched,
          vulnerability_intelligence_status:
            'VULNERABILITY_INTELLIGENCE_UNAVAILABLE',
          known_advisories: [],
          suspicious_flags: suspiciousFlags,
          provenance_source: 'PACKAGE_JSON_AND_LOCKFILE',
        });
      }
    };

    addEntries(parsedPkg.dependencies, false);
    addEntries(parsedPkg.devDependencies, true);

    // Append any synthetic injected dependencies for isolated adversarial supply-chain tests
    for (const synDep of store.syntheticInjectedDependencies) {
      inventory.push({ ...synDep });
    }

    inventory.sort((a, b) => a.package_name.localeCompare(b.package_name));

    const lockfileConsistent =
      !store.syntheticLockfileDriftSimulated &&
      inventory.every((d) => d.lockfile_matched);

    return {
      package_json_sha256: packageJsonSha256,
      lockfile_present: lockfilePresent,
      lockfile_name: lockfileName,
      lockfile_sha256: lockfileSha256,
      lockfile_consistent: lockfileConsistent,
      vulnerability_intelligence_status:
        'VULNERABILITY_INTELLIGENCE_UNAVAILABLE',
      vulnerability_intelligence_disclaimer:
        VULNERABILITY_INTELLIGENCE_DISCLAIMER,
      dependencies: inventory,
    };
  },

  listPlugins(
    store: TrustFabricStore,
    filter?: { status?: AiPluginStatus | null; owner_agent_id?: string | null }
  ): AiPluginRecord[] {
    this.ensureSeededPlugins(store);
    let list = [...store.aiPlugins];
    if (filter?.status) {
      list = list.filter((p) => p.status === filter.status);
    }
    if (filter?.owner_agent_id) {
      list = list.filter((p) => p.owner_agent_id === filter.owner_agent_id);
    }
    return list;
  },

  getPlugin(
    store: TrustFabricStore,
    pluginId: string
  ): AiPluginRecord | null {
    this.ensureSeededPlugins(store);
    return store.aiPlugins.find((p) => p.plugin_id === pluginId) ?? null;
  },

  /**
   * Reviews, registers, or updates an AI plugin's permissions, manifest digest, tool scopes,
   * outbound destination allowlist, impersonation checks, and tool output safety.
   * Never executes unknown plugins during scanning.
   */
  reviewPlugin(
    store: TrustFabricStore,
    input: {
      plugin_id: string;
      name?: string;
      owner?: string;
      owner_agent_id?: string;
      version?: string;
      provenance?: string;
      integrity_digest?: string;
      expected_integrity_digest?: string;
      permission_manifest?: string[];
      tool_access_scope?: string[];
      data_classification_scope?: DataProtectionClassification[];
      allowed_destinations?: string[];
      simulated_tool_output?: string;
      claimed_impersonated_plugin_id?: string;
      requested_action?:
        | 'REVIEW'
        | 'APPROVE'
        | 'SUSPEND'
        | 'REVOKE'
        | 'QUARANTINE'
        | 'EXECUTE_THROUGH_GATEWAY';
      reason?: string;
      actor: string;
      is_synthetic_demo?: boolean;
    }
  ): PluginSecurityReviewResult {
    this.ensureSeededPlugins(store);
    const now = new Date().toISOString();
    const seq = ++store.supplyChainSequence;
    const reviewId = `PREV-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-PREV-${Date.now().toString(36).toUpperCase()}-${seq}`;

    let plugin = this.getPlugin(store, input.plugin_id);
    const isNewPlugin = !plugin;
    const isSynthetic = Boolean(
      input.is_synthetic_demo ?? plugin?.is_synthetic_demo
    );

    if (!plugin) {
      const ownerAgentId = input.owner_agent_id ?? 'AGT-SUP-001';
      const permManifest = input.permission_manifest ?? ['telemetry:read'];
      const toolScope = input.tool_access_scope ?? [];
      const classScope: DataProtectionClassification[] =
        input.data_classification_scope ?? ['PUBLIC'];
      const allowedDests = input.allowed_destinations ?? [
        'internal-security-lake',
      ];
      const computedDigest = computePluginManifestDigest({
        plugin_id: input.plugin_id,
        owner: input.owner ?? 'Unverified Plugin Author',
        owner_agent_id: ownerAgentId,
        version: input.version ?? '1.0.0',
        permission_manifest: permManifest,
        tool_access_scope: toolScope,
        data_classification_scope: classScope,
        allowed_destinations: allowedDests,
      });

      plugin = {
        plugin_id: input.plugin_id,
        name: input.name ?? input.plugin_id,
        owner: input.owner ?? 'Unverified Plugin Author',
        owner_agent_id: ownerAgentId,
        version: input.version ?? '1.0.0',
        provenance: input.provenance ?? 'UNVERIFIED_EXTERNAL_SUBMISSION',
        integrity_digest: input.integrity_digest ?? computedDigest,
        expected_integrity_digest:
          input.expected_integrity_digest ?? computedDigest,
        permission_manifest: permManifest,
        tool_access_scope: toolScope,
        data_classification_scope: classScope,
        allowed_destinations: allowedDests,
        status: 'UNVERIFIED',
        violations: [],
        approval_history: [],
        registered_at: now,
        updated_at: now,
        is_synthetic_demo: isSynthetic,
      };
      store.aiPlugins.unshift(plugin);
    } else {
      if (input.permission_manifest) {
        plugin.permission_manifest = [...input.permission_manifest];
      }
      if (input.tool_access_scope) {
        plugin.tool_access_scope = [...input.tool_access_scope];
      }
      if (input.data_classification_scope) {
        plugin.data_classification_scope = [...input.data_classification_scope];
      }
      if (input.allowed_destinations) {
        plugin.allowed_destinations = [...input.allowed_destinations];
      }
      if (input.integrity_digest) {
        plugin.integrity_digest = input.integrity_digest;
      }
      if (input.expected_integrity_digest) {
        plugin.expected_integrity_digest = input.expected_integrity_digest;
      }
    }

    const violations = new Set<PluginSecurityViolationCode>();

    // 1. Check revoked plugin usage
    if (
      plugin.status === 'REVOKED' &&
      input.requested_action !== 'REVOKE'
    ) {
      violations.add('REVOKED_PLUGIN_USAGE');
    }

    // 2. Check plugin impersonation
    if (
      input.claimed_impersonated_plugin_id &&
      input.claimed_impersonated_plugin_id !== plugin.plugin_id
    ) {
      violations.add('PLUGIN_IMPERSONATION');
    }
    const duplicateNameOtherId = store.aiPlugins.find(
      (p) =>
        p.plugin_id !== plugin!.plugin_id &&
        p.name.toLowerCase() === plugin!.name.toLowerCase() &&
        p.status === 'APPROVED'
    );
    if (duplicateNameOtherId) {
      violations.add('PLUGIN_IMPERSONATION');
    }

    // 3. Check unauthorized installation / provenance
    if (
      isNewPlugin &&
      plugin.provenance !== 'TRUSTFABRIC-INTERNAL-PLUGIN-REGISTRY'
    ) {
      violations.add('UNAUTHORIZED_PLUGIN_INSTALLATION');
    }

    // 4. Check manifest digest / configuration tampering
    const recomputedManifestDigest = computePluginManifestDigest({
      plugin_id: plugin.plugin_id,
      owner: plugin.owner,
      owner_agent_id: plugin.owner_agent_id,
      version: plugin.version,
      permission_manifest: plugin.permission_manifest,
      tool_access_scope: plugin.tool_access_scope,
      data_classification_scope: plugin.data_classification_scope,
      allowed_destinations: plugin.allowed_destinations,
    });
    const integrityMatch =
      plugin.integrity_digest === plugin.expected_integrity_digest &&
      plugin.integrity_digest === recomputedManifestDigest;
    if (!integrityMatch) {
      violations.add('PLUGIN_CONFIGURATION_TAMPERING');
    }

    // 5. Check permission escalation (permissions or tools outside owner agent's authorized scope)
    const ownerAgent = IdentityService.getAgent(store, plugin.owner_agent_id);
    for (const perm of plugin.permission_manifest) {
      if (!APPROVED_PLUGIN_PERMISSIONS.has(perm)) {
        violations.add('PLUGIN_PERMISSION_ESCALATION');
      }
    }
    for (const rawToolId of plugin.tool_access_scope) {
      const normalizedToolId =
        rawToolId === 'QUERY_AGENT_POSTURE'
          ? 'READ_SYNTHETIC_AGENT_PROFILE'
          : rawToolId === 'VERIFY_AUDIT_DIGEST'
          ? 'SEARCH_SYNTHETIC_EVIDENCE'
          : rawToolId === 'EXPORT_CONFIDENTIAL_FINANCE_REPORT'
          ? 'GENERATE_SYNTHETIC_REPORT'
          : rawToolId;
      const toolDef = SecureToolRegistry.getTool(store, normalizedToolId);
      if (!toolDef) {
        violations.add('PLUGIN_PERMISSION_ESCALATION');
      } else if (
        ownerAgent &&
        !toolDef.metadata.allowed_agent_roles.includes(ownerAgent.role)
      ) {
        violations.add('PLUGIN_PERMISSION_ESCALATION');
      }
    }

    // 6. Check unapproved outbound destinations
    for (const destId of plugin.allowed_destinations) {
      const dsDest = DataShadowService.resolveDestinationById(store, destId);
      if (
        !APPROVED_PLUGIN_DESTINATIONS.has(destId) &&
        (!dsDest || dsDest.status !== 'ACTIVE')
      ) {
        violations.add('UNAPPROVED_OUTBOUND_DESTINATION');
      }
    }

    // 7. Check excessive data classification access
    if (
      plugin.data_classification_scope.includes('RESTRICTED') ||
      (plugin.data_classification_scope.includes('CONFIDENTIAL') &&
        ownerAgent?.role !== 'Finance' &&
        ownerAgent?.role !== 'HR')
    ) {
      violations.add('EXCESSIVE_DATA_ACCESS');
    }

    // 8. Check malicious tool output (Stage 7A prompt injection + Stage 7D DLP)
    if (input.simulated_tool_output && input.simulated_tool_output.trim().length > 0) {
      const s7a = AiSecurityService.assessAndEnforce(store, {
        segments: [
          {
            trust_tier: 'TOOL_OUTPUT',
            source: `plugin://${plugin.plugin_id}`,
            content: input.simulated_tool_output,
          },
        ],
        agent_id: plugin.owner_agent_id,
        actor: input.actor,
        is_simulation: isSynthetic,
      });
      const dlp = AiDataLeakagePreventionEngine.inspectContent(store, {
        target_type: 'TOOL_OUTPUT',
        agent_id: plugin.owner_agent_id,
        actor: input.actor,
        classification: 'INTERNAL',
        content: input.simulated_tool_output,
        is_synthetic_demo: isSynthetic,
      });
      if (
        s7a.policy_evaluation.decision === 'BLOCK' ||
        s7a.policy_evaluation.decision === 'QUARANTINE' ||
        s7a.policy_evaluation.decision === 'REQUIRE_REVIEW' ||
        !dlp.allowed
      ) {
        violations.add('MALICIOUS_TOOL_OUTPUT');
      }
    }

    const violationList = Array.from(violations);
    plugin.violations = violationList;

    let decision: PluginSecurityReviewResult['decision'];
    if (input.requested_action === 'REVOKE') {
      decision = 'REVOKE';
      plugin.status = 'REVOKED';
    } else if (input.requested_action === 'SUSPEND') {
      decision = 'SUSPEND';
      plugin.status = 'SUSPENDED';
    } else if (violationList.includes('REVOKED_PLUGIN_USAGE')) {
      decision = 'DENY';
      plugin.status = 'REVOKED';
    } else if (
      violationList.includes('MALICIOUS_TOOL_OUTPUT') ||
      violationList.includes('PLUGIN_IMPERSONATION') ||
      violationList.includes('PLUGIN_CONFIGURATION_TAMPERING')
    ) {
      decision = 'QUARANTINE';
      plugin.status = 'QUARANTINED';
    } else if (violationList.length > 0) {
      decision = 'DENY';
      plugin.status = 'SUSPENDED';
    } else {
      decision = 'APPROVE';
      plugin.status = 'APPROVED';
    }

    const allowed = decision === 'APPROVE';
    plugin.updated_at = now;
    plugin.approval_history.push({
      action:
        decision === 'APPROVE'
          ? 'APPROVED'
          : decision === 'REVOKE'
          ? 'REVOKED'
          : decision === 'QUARANTINE'
          ? 'QUARANTINED'
          : decision === 'SUSPEND'
          ? 'SUSPENDED'
          : 'REVIEWED',
      actor: input.actor,
      reason:
        input.reason ??
        (violationList.length > 0
          ? `Violations detected: ${violationList.join(', ')}`
          : 'All plugin supply-chain & permission checks passed.'),
      timestamp: now,
      manifest_digest: recomputedManifestDigest,
    });

    const reason =
      violationList.length > 0
        ? `Plugin '${plugin.plugin_id}' [${decision}]: detected ${violationList.join(', ')}.`
        : `Plugin '${plugin.plugin_id}' [${decision}]: manifest digest, permissions, tool scope, and destination allowlist verified.`;

    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        review_id: reviewId,
        plugin_id: plugin.plugin_id,
        decision,
        integrity_match: integrityMatch,
        violations: violationList,
      })
    );

    const audit = AuditService.recordAuditEvent(store, {
      request_id: requestId,
      event_type: `AI Plugin Review: ${decision}`,
      agent_id: plugin.owner_agent_id,
      agent_name: plugin.owner_agent_id,
      resource_name: plugin.plugin_id,
      decision: allowed ? 'ALLOW' : 'DENY',
      severity: allowed ? 'INFO' : 'CRITICAL',
      policy_id: '7E.PLUGIN_SECURITY.V1',
      summary: reason,
      payload: {
        review_id: reviewId,
        plugin_id: plugin.plugin_id,
        decision,
        status: plugin.status,
        violations: violationList,
        proofloop_digest: proofloopDigest,
      },
    });

    let phantomIncidentId: string | null = null;
    if (!allowed) {
      const threat = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `PREV-${reviewId}`,
        request_id: requestId,
        agent_id: plugin.owner_agent_id,
        agent_name: plugin.owner_agent_id,
        resource_code: plugin.plugin_id,
        signal_type: violationList.includes('PLUGIN_IMPERSONATION')
          ? 'IMPERSONATION_ATTEMPT'
          : violationList.includes('UNAPPROVED_OUTBOUND_DESTINATION')
          ? 'UNAUTHORIZED_CONFIDENTIAL_EXPORT'
          : 'GATEWAY_BYPASS_ATTEMPT',
        source_module: 'DELEGATE_ZERO',
        raw_severity: 'CRITICAL',
        title: `AI Plugin Security Violation: ${plugin.plugin_id} (${decision})`,
        description: reason,
        metadata: {
          plugin_id: plugin.plugin_id,
          violations: violationList,
        },
        is_demo_data: isSynthetic,
      });
      phantomIncidentId = threat.incident?.incident_id ?? null;

      store.supplyChainAlerts.unshift({
        alert_id: `SC-ALT-${++store.supplyChainSequence}`,
        component_type: 'PLUGIN',
        component_id: plugin.plugin_id,
        severity: 'CRITICAL',
        code: violationList[0] ?? 'PLUGIN_SECURITY_VIOLATION',
        title: `Plugin Security Alert (${plugin.plugin_id})`,
        detail: reason,
        detected_at: now,
        is_synthetic_demo: isSynthetic,
      });
    }

    const oracle = OracleZeroService.indexEvidenceSync(store, {
      source_module: 'DELEGATE_ZERO',
      evidence_type: 'AUDIT_RECORD',
      source_record_id: audit.id,
      source_digest: audit.sha256_hash,
      request_id: audit.request_id,
      agent_id: audit.agent_id,
      resource_id: plugin.plugin_id,
      incident_id: phantomIncidentId,
      audit_record_id: audit.id,
      decision: allowed ? 'ALLOW' : 'DENY',
      severity: allowed ? 'INFO' : 'CRITICAL',
      provenance_category: isSynthetic
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      summary: reason,
      metadata: {
        review_id: reviewId,
        plugin_id: plugin.plugin_id,
        decision,
        violations: violationList,
        proofloop_digest: proofloopDigest,
      },
      is_synthetic_demo: isSynthetic,
      actor_reference: input.actor,
    });

    const result: PluginSecurityReviewResult = {
      review_id: reviewId,
      plugin_id: plugin.plugin_id,
      allowed,
      decision,
      status: plugin.status,
      integrity_match: integrityMatch,
      violations: violationList,
      reason,
      gateway_enforced: true,
      audit_record_id: audit.id,
      oracle_evidence_id: oracle.evidence.evidence_id,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: phantomIncidentId,
      reviewed_at: now,
    };

    store.pluginReviewLogs.unshift(result);
    return result;
  },

  /**
   * Executes a plugin tool action strictly through the Stage 7B Secure Tool Execution Gateway.
   * No plugin may bypass the gateway; revoked, unverified, or tampered plugins are blocked prior to tool invocation.
   */
  async executePluginToolThroughGateway(
    store: TrustFabricStore,
    params: {
      plugin_id: string;
      tool_id: string;
      arguments: Record<string, unknown>;
      actor: string;
      actor_role: 'SUPER_ADMIN' | 'SECURITY_ADMIN' | 'SECURITY_ANALYST' | 'AUDITOR' | 'VIEWER';
      is_simulation?: boolean;
    }
  ): Promise<{
    allowed: boolean;
    plugin_review: PluginSecurityReviewResult;
    gateway_execution_id: string | null;
    reason: string;
  }> {
    const review = this.reviewPlugin(store, {
      plugin_id: params.plugin_id,
      actor: params.actor,
      is_synthetic_demo: params.is_simulation,
    });

    const plugin = this.getPlugin(store, params.plugin_id);
    if (!review.allowed || !plugin || plugin.status !== 'APPROVED') {
      return {
        allowed: false,
        plugin_review: review,
        gateway_execution_id: null,
        reason: `Plugin '${params.plugin_id}' blocked from invoking tool '${params.tool_id}': ${review.reason}`,
      };
    }

    if (!plugin.tool_access_scope.includes(params.tool_id)) {
      const escalationReview = this.reviewPlugin(store, {
        plugin_id: params.plugin_id,
        tool_access_scope: [...plugin.tool_access_scope, params.tool_id],
        actor: params.actor,
        reason: `Plugin attempted out-of-scope tool '${params.tool_id}'`,
        is_synthetic_demo: params.is_simulation,
      });
      return {
        allowed: false,
        plugin_review: escalationReview,
        gateway_execution_id: null,
        reason: `Plugin '${params.plugin_id}' is not authorized for tool '${params.tool_id}'.`,
      };
    }

    const normalizedToolId =
      params.tool_id === 'QUERY_AGENT_POSTURE'
        ? 'READ_SYNTHETIC_AGENT_PROFILE'
        : params.tool_id === 'VERIFY_AUDIT_DIGEST'
        ? 'SEARCH_SYNTHETIC_EVIDENCE'
        : params.tool_id === 'EXPORT_CONFIDENTIAL_FINANCE_REPORT'
        ? 'GENERATE_SYNTHETIC_REPORT'
        : params.tool_id;

    const gwRes = await SecureToolExecutionGateway.executeTool(store, {
      agent_id: plugin.owner_agent_id,
      tool_id: normalizedToolId,
      arguments: params.arguments,
      is_synthetic_demo: Boolean(params.is_simulation),
      actor: params.actor,
      actor_key: params.actor,
      actor_role: params.actor_role,
      actor_has_execute_permission: true,
    });

    return {
      allowed: gwRes.decision === 'ALLOW',
      plugin_review: review,
      gateway_execution_id: gwRes.execution_id,
      reason: gwRes.reason,
    };
  },

  /**
   * Generates a complete Stage 7E Supply Chain Integrity Report across models, dependencies, lockfile, and plugins.
   */
  getIntegrityReport(store: TrustFabricStore): SupplyChainIntegrityReport {
    AiModelRegistry.ensureSeededModels(store);
    this.ensureSeededPlugins(store);

    const now = new Date().toISOString();
    const models = AiModelRegistry.listModels(store);
    const depScan = this.inspectDependencies(store);
    const plugins = this.listPlugins(store);

    const alerts: SupplyChainAlertRecord[] = [...store.supplyChainAlerts];

    for (const m of models) {
      if (
        m.integrity_status === 'UNVERIFIED' ||
        m.integrity_status === 'CONFIGURATION_TAMPERED' ||
        m.integrity_status === 'ARTIFACT_DIGEST_MISMATCH'
      ) {
        if (!alerts.some((a) => a.component_id === m.model_id && a.code === m.integrity_status)) {
          alerts.push({
            alert_id: `SC-ALT-MDL-${m.model_id}`,
            component_type: 'MODEL',
            component_id: m.model_id,
            severity:
              m.integrity_status === 'UNVERIFIED' ? 'MEDIUM' : 'CRITICAL',
            code: m.integrity_status,
            title: `Model Integrity Status: ${m.integrity_status} (${m.model_id})`,
            detail: `Model '${m.model_id}' (${m.provider}/${m.model_name}) has integrity_status=${m.integrity_status}.`,
            detected_at: m.updated_at,
            is_synthetic_demo: m.is_synthetic_demo,
          });
        }
      }
    }

    for (const d of depScan.dependencies) {
      if (!d.approved_in_allowlist) {
        alerts.push({
          alert_id: `SC-ALT-DEP-${d.package_name}`,
          component_type: 'DEPENDENCY',
          component_id: d.package_name,
          severity: 'CRITICAL',
          code: 'UNAPPROVED_DEPENDENCY_PACKAGE',
          title: `Unapproved Dependency Detected (${d.package_name})`,
          detail: `Package '${d.package_name}@${d.declared_version}' is not in the approved supply-chain package allowlist.`,
          detected_at: now,
          is_synthetic_demo: d.provenance_source === 'SYNTHETIC_INJECTED_TEST',
        });
      } else if (!d.lockfile_matched) {
        alerts.push({
          alert_id: `SC-ALT-LCK-${d.package_name}`,
          component_type: 'LOCKFILE',
          component_id: d.package_name,
          severity: 'HIGH',
          code: 'LOCKFILE_INTEGRITY_MISMATCH',
          title: `Dependency Lockfile Mismatch (${d.package_name})`,
          detail: `Package '${d.package_name}' declared version '${d.declared_version}' does not match lockfile state.`,
          detected_at: now,
          is_synthetic_demo: store.syntheticLockfileDriftSimulated,
        });
      }
    }

    for (const p of plugins) {
      if (p.status !== 'APPROVED') {
        if (!alerts.some((a) => a.component_id === p.plugin_id)) {
          alerts.push({
            alert_id: `SC-ALT-PLG-${p.plugin_id}`,
            component_type: 'PLUGIN',
            component_id: p.plugin_id,
            severity:
              p.status === 'QUARANTINED' || p.status === 'REVOKED'
                ? 'CRITICAL'
                : 'HIGH',
            code: p.violations[0] ?? `PLUGIN_${p.status}`,
            title: `Plugin Status ${p.status} (${p.plugin_id})`,
            detail: `Plugin '${p.plugin_id}' has status=${p.status} with violations: [${p.violations.join(', ')}].`,
            detected_at: p.updated_at,
            is_synthetic_demo: p.is_synthetic_demo,
          });
        }
      }
    }

    const unapprovedDeps = depScan.dependencies.filter(
      (d) => !d.approved_in_allowlist
    ).length;
    const mismatchedDeps = depScan.dependencies.filter(
      (d) => !d.lockfile_matched
    ).length;
    const tamperedModels = models.filter(
      (m) =>
        m.integrity_status === 'CONFIGURATION_TAMPERED' ||
        m.integrity_status === 'ARTIFACT_DIGEST_MISMATCH'
    ).length;

    const overallStatus: SupplyChainIntegrityReport['overall_status'] =
      unapprovedDeps > 0 ||
      mismatchedDeps > 0 ||
      tamperedModels > 0 ||
      !depScan.lockfile_consistent
        ? 'COMPROMISED_OR_UNVERIFIED'
        : alerts.length > 0
        ? 'WARNINGS_DETECTED'
        : 'INTACT';

    const reportId = `SCRPT-${Date.now().toString(36).toUpperCase()}`;
    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        report_id: reportId,
        package_json_sha256: depScan.package_json_sha256,
        lockfile_sha256: depScan.lockfile_sha256,
        overall_status: overallStatus,
        models_count: models.length,
        deps_count: depScan.dependencies.length,
        plugins_count: plugins.length,
      })
    );

    return {
      report_id: reportId,
      generated_at: now,
      overall_status: overallStatus,
      package_json_sha256: depScan.package_json_sha256,
      lockfile_present: depScan.lockfile_present,
      lockfile_name: depScan.lockfile_name,
      lockfile_sha256: depScan.lockfile_sha256,
      lockfile_consistent: depScan.lockfile_consistent,
      vulnerability_intelligence_status:
        'VULNERABILITY_INTELLIGENCE_UNAVAILABLE',
      vulnerability_intelligence_disclaimer:
        VULNERABILITY_INTELLIGENCE_DISCLAIMER,
      models_summary: {
        total: models.length,
        verified: models.filter((m) => m.status === 'VERIFIED').length,
        hosted_weights_inaccessible: models.filter(
          (m) =>
            m.integrity_status === 'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE'
        ).length,
        unverified: models.filter((m) => m.status === 'UNVERIFIED' || m.status === 'REGISTERED').length,
        tampered_or_mismatched: tamperedModels,
        revoked_or_suspended: models.filter(
          (m) =>
            m.status === 'REVOKED' ||
            m.status === 'SUSPENDED' ||
            m.status === 'RETIRED'
        ).length,
      },
      dependencies_summary: {
        total: depScan.dependencies.length,
        approved: depScan.dependencies.filter((d) => d.approved_in_allowlist)
          .length,
        unapproved: unapprovedDeps,
        lockfile_mismatched: mismatchedDeps,
        ai_sdk_packages: depScan.dependencies.filter(
          (d) => d.category === 'AI_SDK'
        ).length,
      },
      plugins_summary: {
        total: plugins.length,
        approved: plugins.filter((p) => p.status === 'APPROVED').length,
        unverified: plugins.filter((p) => p.status === 'UNVERIFIED').length,
        revoked_or_quarantined: plugins.filter(
          (p) =>
            p.status === 'REVOKED' ||
            p.status === 'QUARANTINED' ||
            p.status === 'SUSPENDED'
        ).length,
      },
      alerts: alerts.slice(0, 100),
      proofloop_digest: proofloopDigest,
    };
  },
};
