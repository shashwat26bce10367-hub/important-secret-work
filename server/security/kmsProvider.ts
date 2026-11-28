/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import {
  isProductionEnvironment,
  parseKmsProviderSetting,
} from '../config.ts';
import { sha256Hex } from './hashing.ts';
import { safeOutboundFetch } from './outboundGuard.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';

export type KmsProviderType = 'gcp_kms' | 'aws_kms' | 'local_dev';

export type KmsKeyLifecycleState =
  | 'ACTIVE'
  | 'PENDING_ROTATION'
  | 'ROTATED'
  | 'REVOKED'
  | 'EXPIRED'
  | 'COMPROMISED';

export type KmsAlgorithm = 'ED25519';

export interface KmsManagedKeyMetadata {
  key_id: string;
  agent_id: string;
  tenant_id: string;
  provider: KmsProviderType;
  external_key_resource: string | null;
  algorithm: KmsAlgorithm;
  version: number;
  state: KmsKeyLifecycleState;
  exportable_private_key: false;
  public_key_spki_pem: string;
  public_key_fingerprint: string;
  created_at: string;
  created_by: string;
  expires_at: string;
  rotated_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  compromised_at: string | null;
}

export interface KmsSignRequest {
  key_id: string;
  agent_id: string;
  tenant_id: string;
  algorithm: KmsAlgorithm;
  payload: Buffer;
  actor: string;
}

export interface KmsSignResponse {
  key_id: string;
  version: number;
  provider: KmsProviderType;
  algorithm: KmsAlgorithm;
  signature_base64: string;
  signed_at: string;
}

export interface KmsHealthSnapshot {
  provider: KmsProviderType;
  status: 'OPERATIONAL' | 'DEGRADED' | 'BLOCKED' | 'UNCONFIGURED' | 'CRITICAL';
  cloud_kms_active: boolean;
  non_exportable_enforced: true;
  algorithm_policy: 'ED25519_ONLY';
  configured_project_id: string | null;
  configured_location: string | null;
  configured_keyring: string | null;
  configured_key_id: string | null;
  active_keys: number;
  pending_rotation_keys: number;
  rotated_keys: number;
  revoked_keys: number;
  expired_keys: number;
  compromised_keys: number;
  total_sign_operations: number;
  denied_sign_operations: number;
  disclaimer: string;
}

export class KmsSecurityError extends Error {
  readonly code:
    | 'KMS_UNCONFIGURED'
    | 'KMS_KEY_NOT_FOUND'
    | 'KMS_TENANT_VIOLATION'
    | 'KMS_OWNERSHIP_VIOLATION'
    | 'KMS_KEY_STATE_INVALID'
    | 'KMS_ALGORITHM_CONFUSION'
    | 'KMS_DELETION_FORBIDDEN'
    | 'KMS_REMOTE_SIGN_FAILED';

  constructor(code: KmsSecurityError['code'], message: string) {
    super(message);
    this.name = 'KmsSecurityError';
    this.code = code;
  }
}

export interface KeyManagementProvider {
  readonly providerType: KmsProviderType;
  readonly isCloudBacked: boolean;
  isConfigured(): boolean;
  generateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata>;
  registerExternalPublicKey(params: {
    agent_id: string;
    tenant_id?: string;
    public_key_spki_pem: string;
    external_key_resource: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata>;
  beginRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    reason?: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; pending_keys: string[] }>;
  completeRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
  }): Promise<{ rotated_keys: string[] }>;
  rotateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    reason?: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; previous_keys: string[] }>;
  revokeKey(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata>;
  markCompromised(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata>;
  sign(req: KmsSignRequest): Promise<KmsSignResponse>;
  verify(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    algorithm: string;
    payload: Buffer;
    signature_base64: string;
    allow_rotated_historical?: boolean;
  }): { valid: boolean; reason: string; key_state?: KmsKeyLifecycleState };
  getKeyMetadata(keyId: string, tenantId?: string): KmsManagedKeyMetadata | null;
  listKeys(filter?: { agent_id?: string; tenant_id?: string }): KmsManagedKeyMetadata[];
  getHealth(): KmsHealthSnapshot;
}

const DEFAULT_KEY_TTL_DAYS = 90;

function genKmsKeyId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function validateAlgorithmStrict(alg: string): asserts alg is KmsAlgorithm {
  if (alg !== 'ED25519') {
    throw new KmsSecurityError(
      'KMS_ALGORITHM_CONFUSION',
      `Unsupported or downgraded cryptographic algorithm '${alg}'. Only ED25519 is authorized.`
    );
  }
}

/**
 * Local development Ed25519 KMS provider.
 * Holds non-exportable crypto.KeyObject handles strictly inside module-private Map
 * (never serialized, logged, or returned to frontend). Explicitly reports
 * `cloud_kms_active: false` and status `DEGRADED` (or `CRITICAL` if used in prod).
 */
export class LocalDevKmsProvider implements KeyManagementProvider {
  readonly providerType: KmsProviderType = 'local_dev';
  readonly isCloudBacked = false;

  private readonly metadataMap = new Map<string, KmsManagedKeyMetadata>();
  private readonly privateHandles = new Map<string, crypto.KeyObject>();
  private readonly publicHandles = new Map<string, crypto.KeyObject>();
  private totalSignOps = 0;
  private deniedSignOps = 0;

  isConfigured(): boolean {
    return true;
  }

  private refreshExpiry(meta: KmsManagedKeyMetadata, nowMs = Date.now()): void {
    if (meta.state === 'ACTIVE' || meta.state === 'PENDING_ROTATION') {
      const exp = Date.parse(meta.expires_at);
      if (Number.isFinite(exp) && exp <= nowMs) {
        meta.state = 'EXPIRED';
        this.privateHandles.delete(meta.key_id);
      }
    }
  }

  private assertTenantAndOwner(
    meta: KmsManagedKeyMetadata,
    agentId: string,
    tenantId: string
  ): void {
    if (meta.tenant_id !== tenantId) {
      this.deniedSignOps += 1;
      SecurityTelemetryService.record({
        category: 'KEY_LIFECYCLE',
        severity: 'CRITICAL',
        source_module: 'KMS_PROVIDER',
        agent_id: agentId,
        tenant_id: tenantId,
        decision: 'DENY',
        summary: `Cross-tenant KMS key access blocked for key '${meta.key_id}'.`,
        metadata: { key_id: meta.key_id, requested_tenant: tenantId },
      });
      throw new KmsSecurityError(
        'KMS_TENANT_VIOLATION',
        `Cross-tenant access denied for key '${meta.key_id}'.`
      );
    }
    if (meta.agent_id !== agentId) {
      this.deniedSignOps += 1;
      SecurityTelemetryService.record({
        category: 'KEY_LIFECYCLE',
        severity: 'CRITICAL',
        source_module: 'KMS_PROVIDER',
        agent_id: agentId,
        tenant_id: tenantId,
        decision: 'DENY',
        summary: `Key ownership mismatch: agent '${agentId}' attempted to use key '${meta.key_id}' owned by '${meta.agent_id}'.`,
        metadata: { key_id: meta.key_id, owner_agent_id: meta.agent_id },
      });
      throw new KmsSecurityError(
        'KMS_OWNERSHIP_VIOLATION',
        `Key '${meta.key_id}' is not owned by agent '${agentId}'.`
      );
    }
  }

  async generateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    const tenantId = params.tenant_id || 'default';
    const ttlDays = Math.max(1, Math.min(params.ttl_days ?? DEFAULT_KEY_TTL_DAYS, 365));
    const existing = this.listKeys({ agent_id: params.agent_id, tenant_id: tenantId });
    const nextVersion = existing.reduce((max, k) => Math.max(max, k.version), 0) + 1;

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const publicSpkiPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const fingerprint = sha256Hex(publicSpkiPem);
    const keyId = genKmsKeyId('KMSLOC');
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttlDays * 86_400_000).toISOString();

    const meta: KmsManagedKeyMetadata = {
      key_id: keyId,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      provider: this.providerType,
      external_key_resource: null,
      algorithm: 'ED25519',
      version: nextVersion,
      state: 'ACTIVE',
      exportable_private_key: false,
      public_key_spki_pem: publicSpkiPem,
      public_key_fingerprint: fingerprint,
      created_at: nowIso,
      created_by: params.actor,
      expires_at: expiresAt,
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      compromised_at: null,
    };

    this.metadataMap.set(keyId, meta);
    this.privateHandles.set(keyId, privateKey);
    this.publicHandles.set(keyId, publicKey);

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'INFO',
      source_module: 'KMS_PROVIDER',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      decision: 'ALLOW',
      summary: `Generated Ed25519 key '${keyId}' v${nextVersion} via ${this.providerType}.`,
      metadata: { key_id: keyId, version: nextVersion, fingerprint },
    });

    return { ...meta };
  }

  async registerExternalPublicKey(params: {
    agent_id: string;
    tenant_id?: string;
    public_key_spki_pem: string;
    external_key_resource: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    const pubKey = crypto.createPublicKey(params.public_key_spki_pem);
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      throw new KmsSecurityError(
        'KMS_ALGORITHM_CONFUSION',
        `Registered public key must be Ed25519 (received '${String(pubKey.asymmetricKeyType)}').`
      );
    }
    const tenantId = params.tenant_id || 'default';
    const existing = this.listKeys({ agent_id: params.agent_id, tenant_id: tenantId });
    const nextVersion = existing.reduce((max, k) => Math.max(max, k.version), 0) + 1;
    const keyId = genKmsKeyId('KMSREG');
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const ttlDays = Math.max(1, Math.min(params.ttl_days ?? DEFAULT_KEY_TTL_DAYS, 365));

    const meta: KmsManagedKeyMetadata = {
      key_id: keyId,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      provider: this.providerType,
      external_key_resource: params.external_key_resource,
      algorithm: 'ED25519',
      version: nextVersion,
      state: 'ACTIVE',
      exportable_private_key: false,
      public_key_spki_pem: params.public_key_spki_pem,
      public_key_fingerprint: sha256Hex(params.public_key_spki_pem),
      created_at: nowIso,
      created_by: params.actor,
      expires_at: new Date(nowMs + ttlDays * 86_400_000).toISOString(),
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      compromised_at: null,
    };

    this.metadataMap.set(keyId, meta);
    this.publicHandles.set(keyId, pubKey);
    return { ...meta };
  }

  async beginRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    reason?: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; pending_keys: string[] }> {
    const tenantId = params.tenant_id || 'default';
    const pendingKeys: string[] = [];
    for (const meta of this.metadataMap.values()) {
      this.refreshExpiry(meta);
      if (
        meta.agent_id === params.agent_id &&
        meta.tenant_id === tenantId &&
        meta.state === 'ACTIVE'
      ) {
        meta.state = 'PENDING_ROTATION';
        pendingKeys.push(meta.key_id);
      }
    }
    const newKey = await this.generateKey({
      agent_id: params.agent_id,
      tenant_id: tenantId,
      actor: params.actor,
      ttl_days: params.ttl_days,
    });
    return { new_key: newKey, pending_keys: pendingKeys };
  }

  async completeRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
  }): Promise<{ rotated_keys: string[] }> {
    const tenantId = params.tenant_id || 'default';
    const rotated: string[] = [];
    const nowIso = new Date().toISOString();
    for (const meta of this.metadataMap.values()) {
      if (
        meta.agent_id === params.agent_id &&
        meta.tenant_id === tenantId &&
        meta.state === 'PENDING_ROTATION'
      ) {
        meta.state = 'ROTATED';
        meta.rotated_at = nowIso;
        this.privateHandles.delete(meta.key_id);
        rotated.push(meta.key_id);
      }
    }
    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'INFO',
      source_module: 'KMS_PROVIDER',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      decision: 'ALLOW',
      summary: `Completed rotation for agent '${params.agent_id}' (${rotated.length} key(s) transitioned to ROTATED).`,
      metadata: { rotated_keys: rotated },
    });
    return { rotated_keys: rotated };
  }

  async rotateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    reason?: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; previous_keys: string[] }> {
    const { new_key, pending_keys } = await this.beginRotation(params);
    const { rotated_keys } = await this.completeRotation({
      agent_id: params.agent_id,
      tenant_id: params.tenant_id,
      actor: params.actor,
    });
    return {
      new_key,
      previous_keys: rotated_keys.length > 0 ? rotated_keys : pending_keys,
    };
  }

  async revokeKey(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const tenantId = params.tenant_id || 'default';
    const meta = this.metadataMap.get(params.key_id);
    if (!meta) {
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `Key '${params.key_id}' not found.`);
    }
    this.assertTenantAndOwner(meta, params.agent_id, tenantId);
    meta.state = 'REVOKED';
    meta.revoked_at = new Date().toISOString();
    meta.revocation_reason = params.reason;
    this.privateHandles.delete(meta.key_id);

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'HIGH',
      source_module: 'KMS_PROVIDER',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      decision: 'DENY',
      summary: `Revoked key '${meta.key_id}' for agent '${params.agent_id}': ${params.reason}`,
      metadata: { key_id: meta.key_id, reason: params.reason },
    });
    return { ...meta };
  }

  async markCompromised(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const tenantId = params.tenant_id || 'default';
    const meta = this.metadataMap.get(params.key_id);
    if (!meta) {
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `Key '${params.key_id}' not found.`);
    }
    this.assertTenantAndOwner(meta, params.agent_id, tenantId);
    const nowIso = new Date().toISOString();
    meta.state = 'COMPROMISED';
    meta.compromised_at = nowIso;
    meta.revoked_at = meta.revoked_at ?? nowIso;
    meta.revocation_reason = params.reason;
    this.privateHandles.delete(meta.key_id);

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'CRITICAL',
      source_module: 'KMS_PROVIDER',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      decision: 'DENY',
      summary: `CRITICAL: Key '${meta.key_id}' marked COMPROMISED for agent '${params.agent_id}': ${params.reason}`,
      metadata: { key_id: meta.key_id, reason: params.reason },
    });
    return { ...meta };
  }

  async sign(req: KmsSignRequest): Promise<KmsSignResponse> {
    validateAlgorithmStrict(req.algorithm);
    const meta = this.metadataMap.get(req.key_id);
    if (!meta) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `Signing key '${req.key_id}' not found.`);
    }
    this.assertTenantAndOwner(meta, req.agent_id, req.tenant_id);
    this.refreshExpiry(meta);

    if (meta.state !== 'ACTIVE') {
      this.deniedSignOps += 1;
      SecurityTelemetryService.record({
        category: 'KEY_LIFECYCLE',
        severity: 'HIGH',
        source_module: 'KMS_PROVIDER',
        actor: req.actor,
        agent_id: req.agent_id,
        tenant_id: req.tenant_id,
        decision: 'DENY',
        summary: `Denied signing with non-ACTIVE key '${meta.key_id}' (state=${meta.state}).`,
        metadata: { key_id: meta.key_id, state: meta.state },
      });
      throw new KmsSecurityError(
        'KMS_KEY_STATE_INVALID',
        `Key '${meta.key_id}' cannot sign because state is '${meta.state}'.`
      );
    }

    const privateKey = this.privateHandles.get(meta.key_id);
    if (!privateKey) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError(
        'KMS_KEY_STATE_INVALID',
        `Private key handle for '${meta.key_id}' is unavailable.`
      );
    }

    const sig = crypto.sign(null, req.payload, privateKey);
    this.totalSignOps += 1;
    return {
      key_id: meta.key_id,
      version: meta.version,
      provider: this.providerType,
      algorithm: 'ED25519',
      signature_base64: sig.toString('base64'),
      signed_at: new Date().toISOString(),
    };
  }

  verify(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    algorithm: string;
    payload: Buffer;
    signature_base64: string;
    allow_rotated_historical?: boolean;
  }): { valid: boolean; reason: string; key_state?: KmsKeyLifecycleState } {
    try {
      validateAlgorithmStrict(params.algorithm);
    } catch (err) {
      return {
        valid: false,
        reason: err instanceof Error ? err.message : 'Algorithm confusion blocked.',
      };
    }

    const tenantId = params.tenant_id || 'default';
    const meta = this.metadataMap.get(params.key_id);
    if (!meta) {
      return { valid: false, reason: `Key '${params.key_id}' not found.` };
    }
    if (meta.tenant_id !== tenantId) {
      return { valid: false, reason: 'Cross-tenant key verification denied.', key_state: meta.state };
    }
    if (meta.agent_id !== params.agent_id) {
      return { valid: false, reason: 'Key substitution detected: agent_id does not own key.', key_state: meta.state };
    }
    this.refreshExpiry(meta);

    if (meta.state === 'REVOKED' || meta.state === 'COMPROMISED' || meta.state === 'EXPIRED') {
      return {
        valid: false,
        reason: `Key '${meta.key_id}' is ${meta.state} and cannot verify signatures.`,
        key_state: meta.state,
      };
    }
    if (meta.state === 'ROTATED' && params.allow_rotated_historical === false) {
      return {
        valid: false,
        reason: `Key '${meta.key_id}' is ROTATED and historical verification is disallowed for this operation.`,
        key_state: meta.state,
      };
    }

    const pubKey =
      this.publicHandles.get(meta.key_id) ?? crypto.createPublicKey(meta.public_key_spki_pem);
    try {
      const sigBuf = Buffer.from(params.signature_base64, 'base64');
      const ok = crypto.verify(null, params.payload, pubKey, sigBuf);
      return {
        valid: ok,
        reason: ok ? 'Ed25519 signature verified.' : 'Invalid cryptographic signature.',
        key_state: meta.state,
      };
    } catch {
      return { valid: false, reason: 'Malformed signature encoding.', key_state: meta.state };
    }
  }

  getKeyMetadata(keyId: string, tenantId = 'default'): KmsManagedKeyMetadata | null {
    const meta = this.metadataMap.get(keyId);
    if (!meta || meta.tenant_id !== tenantId) return null;
    this.refreshExpiry(meta);
    return { ...meta };
  }

  listKeys(filter?: { agent_id?: string; tenant_id?: string }): KmsManagedKeyMetadata[] {
    const out: KmsManagedKeyMetadata[] = [];
    for (const meta of this.metadataMap.values()) {
      this.refreshExpiry(meta);
      if (filter?.agent_id && meta.agent_id !== filter.agent_id) continue;
      if (filter?.tenant_id && meta.tenant_id !== filter.tenant_id) continue;
      out.push({ ...meta });
    }
    return out.sort((a, b) => b.version - a.version);
  }

  /**
   * Forces a key expiry timestamp in tests to verify EXPIRED lifecycle enforcement.
   */
  forceKeyExpiryForTests(keyId: string, expiresAtIso: string): void {
    const meta = this.metadataMap.get(keyId);
    if (meta) {
      meta.expires_at = expiresAtIso;
      this.refreshExpiry(meta);
    }
  }

  resetForTests(): void {
    this.metadataMap.clear();
    this.privateHandles.clear();
    this.publicHandles.clear();
    this.totalSignOps = 0;
    this.deniedSignOps = 0;
  }

  getHealth(): KmsHealthSnapshot {
    const keys = this.listKeys();
    const prod = isProductionEnvironment();
    return {
      provider: this.providerType,
      status: prod ? 'CRITICAL' : 'DEGRADED',
      cloud_kms_active: false,
      non_exportable_enforced: true,
      algorithm_policy: 'ED25519_ONLY',
      configured_project_id: null,
      configured_location: null,
      configured_keyring: null,
      configured_key_id: null,
      active_keys: keys.filter((k) => k.state === 'ACTIVE').length,
      pending_rotation_keys: keys.filter((k) => k.state === 'PENDING_ROTATION').length,
      rotated_keys: keys.filter((k) => k.state === 'ROTATED').length,
      revoked_keys: keys.filter((k) => k.state === 'REVOKED').length,
      expired_keys: keys.filter((k) => k.state === 'EXPIRED').length,
      compromised_keys: keys.filter((k) => k.state === 'COMPROMISED').length,
      total_sign_operations: this.totalSignOps,
      denied_sign_operations: this.deniedSignOps,
      disclaimer:
        'Using LocalDevKmsProvider (non-exportable in-memory Ed25519 vault). Cloud KMS is NOT active; configure TRUSTFABRIC_KMS_PROVIDER=gcp_kms or aws_kms with valid credentials for production HSM/KMS backing.',
    };
  }
}

/**
 * Google Cloud KMS REST v1 Provider Abstraction.
 * Uses SSRF-pinned `safeOutboundFetch` strictly targeting `cloudkms.googleapis.com`.
 * Fails closed (`KMS_UNCONFIGURED`) when credentials/project/location/keyring/keyId are absent.
 * Never simulates or fakes Cloud KMS responses.
 */
type GcpKmsFetchFn = typeof safeOutboundFetch;
let gcpKmsFetchOverride: GcpKmsFetchFn | null = null;

export function setGcpKmsFetchForTests(fn: GcpKmsFetchFn | null): void {
  gcpKmsFetchOverride = fn;
}

function invokeGcpKmsFetch(
  url: string,
  init?: RequestInit,
  options?: Parameters<typeof safeOutboundFetch>[2]
): Promise<Response> {
  return (gcpKmsFetchOverride ?? safeOutboundFetch)(url, init, options);
}

export class GoogleCloudKmsProvider implements KeyManagementProvider {
  readonly providerType: KmsProviderType = 'gcp_kms';
  readonly isCloudBacked = true;

  private readonly metadataMap = new Map<string, KmsManagedKeyMetadata>();
  private totalSignOps = 0;
  private deniedSignOps = 0;

  private getConfigValues() {
    return {
      projectId: (process.env.TRUSTFABRIC_KMS_PROJECT_ID || '').trim(),
      location: (process.env.TRUSTFABRIC_KMS_LOCATION || '').trim(),
      keyring: (process.env.TRUSTFABRIC_KMS_KEYRING || '').trim(),
      keyId: (process.env.TRUSTFABRIC_KMS_KEY_ID || '').trim(),
      accessToken: (process.env.TRUSTFABRIC_KMS_CREDENTIALS || '').trim(),
    };
  }

  isConfigured(): boolean {
    const cfg = this.getConfigValues();
    return Boolean(cfg.projectId && cfg.location && cfg.keyring && cfg.keyId && cfg.accessToken);
  }

  private assertConfigured(): ReturnType<GoogleCloudKmsProvider['getConfigValues']> {
    const cfg = this.getConfigValues();
    if (!cfg.projectId || !cfg.location || !cfg.keyring || !cfg.keyId || !cfg.accessToken) {
      throw new KmsSecurityError(
        'KMS_UNCONFIGURED',
        'Google Cloud KMS is not fully configured (requires TRUSTFABRIC_KMS_PROJECT_ID, TRUSTFABRIC_KMS_LOCATION, TRUSTFABRIC_KMS_KEYRING, TRUSTFABRIC_KMS_KEY_ID, and runtime IAM credentials).'
      );
    }
    return cfg;
  }

  async fetchPublicKey(resourceName: string): Promise<string> {
    const cfg = this.assertConfigured();
    const url = `https://cloudkms.googleapis.com/v1/${resourceName}/publicKey`;
    const res = await invokeGcpKmsFetch(
      url,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${cfg.accessToken}`,
        },
      },
      {
        allowedHosts: ['cloudkms.googleapis.com'],
        timeoutMs: 5000,
        expectJsonContentType: true,
      }
    );
    if (!res.ok) {
      throw new KmsSecurityError(
        'KMS_REMOTE_SIGN_FAILED',
        `GCP Cloud KMS getPublicKey failed with HTTP ${res.status}.`
      );
    }
    const body = (await res.json()) as { pem?: string; algorithm?: string };
    if (!body.pem) {
      throw new KmsSecurityError(
        'KMS_REMOTE_SIGN_FAILED',
        'GCP Cloud KMS getPublicKey returned empty PEM payload.'
      );
    }
    const pubKey = crypto.createPublicKey(body.pem);
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      throw new KmsSecurityError(
        'KMS_ALGORITHM_CONFUSION',
        `GCP Cloud KMS returned non-Ed25519 key type '${pubKey.asymmetricKeyType ?? 'unknown'}'.`
      );
    }
    return body.pem;
  }

  async generateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    const cfg = this.assertConfigured();
    const tenantId = params.tenant_id || 'default';
    const parentResource = `projects/${cfg.projectId}/locations/${cfg.location}/keyRings/${cfg.keyring}/cryptoKeys/${cfg.keyId}`;
    const createUrl = `https://cloudkms.googleapis.com/v1/${parentResource}/cryptoKeyVersions`;
    const createRes = await invokeGcpKmsFetch(
      createUrl,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          algorithm: 'EC_SIGN_ED25519',
        }),
      },
      {
        allowedHosts: ['cloudkms.googleapis.com'],
        timeoutMs: 5000,
        expectJsonContentType: true,
      }
    );

    if (!createRes.ok) {
      throw new KmsSecurityError(
        'KMS_REMOTE_SIGN_FAILED',
        `GCP Cloud KMS createCryptoKeyVersion failed with HTTP ${createRes.status}.`
      );
    }

    const created = (await createRes.json()) as { name?: string };
    const existing = this.listKeys({ agent_id: params.agent_id, tenant_id: tenantId });
    const nextVersion = existing.reduce((max, k) => Math.max(max, k.version), 0) + 1;
    const versionResource =
      created.name || `${parentResource}/cryptoKeyVersions/${nextVersion}`;
    const publicKeyPem = await this.fetchPublicKey(versionResource);

    const keyId = genKmsKeyId('KMSGCP');
    const nowIso = new Date().toISOString();
    const meta: KmsManagedKeyMetadata = {
      key_id: keyId,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      provider: 'gcp_kms',
      external_key_resource: versionResource,
      algorithm: 'ED25519',
      version: nextVersion,
      state: 'ACTIVE',
      exportable_private_key: false,
      public_key_spki_pem: publicKeyPem,
      public_key_fingerprint: sha256Hex(publicKeyPem),
      created_at: nowIso,
      created_by: params.actor,
      expires_at: new Date(
        Date.now() + (params.ttl_days ?? DEFAULT_KEY_TTL_DAYS) * 86_400_000
      ).toISOString(),
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      compromised_at: null,
    };
    this.metadataMap.set(keyId, meta);

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'INFO',
      source_module: 'GCP_CLOUD_KMS',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      resource: `KMS_KEY:${keyId}`,
      decision: 'ALLOW',
      summary: `Generated GCP Cloud KMS Ed25519 CryptoKeyVersion v${nextVersion} (${keyId}) for agent '${params.agent_id}'.`,
      metadata: {
        key_id: keyId,
        version: nextVersion,
        provider: 'gcp_kms',
        external_key_resource: versionResource,
      },
    });

    return { ...meta };
  }

  async registerExternalPublicKey(params: {
    agent_id: string;
    tenant_id?: string;
    public_key_spki_pem: string;
    external_key_resource: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    const pubKey = crypto.createPublicKey(params.public_key_spki_pem);
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      throw new KmsSecurityError('KMS_ALGORITHM_CONFUSION', 'Only Ed25519 public keys are allowed.');
    }
    const tenantId = params.tenant_id || 'default';
    const existing = this.listKeys({ agent_id: params.agent_id, tenant_id: tenantId });
    const nextVersion = existing.reduce((max, k) => Math.max(max, k.version), 0) + 1;
    const keyId = genKmsKeyId('KMSGCP');
    const nowIso = new Date().toISOString();
    const meta: KmsManagedKeyMetadata = {
      key_id: keyId,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      provider: 'gcp_kms',
      external_key_resource: params.external_key_resource,
      algorithm: 'ED25519',
      version: nextVersion,
      state: 'ACTIVE',
      exportable_private_key: false,
      public_key_spki_pem: params.public_key_spki_pem,
      public_key_fingerprint: sha256Hex(params.public_key_spki_pem),
      created_at: nowIso,
      created_by: params.actor,
      expires_at: new Date(Date.now() + (params.ttl_days ?? DEFAULT_KEY_TTL_DAYS) * 86_400_000).toISOString(),
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      compromised_at: null,
    };
    this.metadataMap.set(keyId, meta);
    return { ...meta };
  }

  async beginRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; pending_keys: string[] }> {
    this.assertConfigured();
    const tenantId = params.tenant_id || 'default';
    const pending: string[] = [];
    for (const meta of this.metadataMap.values()) {
      if (meta.agent_id === params.agent_id && meta.tenant_id === tenantId && meta.state === 'ACTIVE') {
        meta.state = 'PENDING_ROTATION';
        pending.push(meta.key_id);
      }
    }
    const newKey = await this.generateKey(params);
    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'INFO',
      source_module: 'GCP_CLOUD_KMS',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      resource: `KMS_KEY:${newKey.key_id}`,
      decision: 'ALLOW',
      summary: `Initiated GCP Cloud KMS key rotation for '${params.agent_id}' (new=${newKey.key_id}, pending=${pending.length}).`,
      metadata: { new_key_id: newKey.key_id, pending_keys: pending },
    });
    return { new_key: newKey, pending_keys: pending };
  }

  async completeRotation(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
  }): Promise<{ rotated_keys: string[] }> {
    const tenantId = params.tenant_id || 'default';
    const rotated: string[] = [];
    const nowIso = new Date().toISOString();
    for (const meta of this.metadataMap.values()) {
      if (meta.agent_id === params.agent_id && meta.tenant_id === tenantId && meta.state === 'PENDING_ROTATION') {
        meta.state = 'ROTATED';
        meta.rotated_at = nowIso;
        rotated.push(meta.key_id);
      }
    }
    if (rotated.length > 0) {
      SecurityTelemetryService.record({
        category: 'KEY_LIFECYCLE',
        severity: 'INFO',
        source_module: 'GCP_CLOUD_KMS',
        actor: params.actor,
        agent_id: params.agent_id,
        tenant_id: tenantId,
        decision: 'ALLOW',
        summary: `Completed GCP Cloud KMS key rotation for '${params.agent_id}' (${rotated.length} key(s) retired to ROTATED).`,
        metadata: { rotated_keys: rotated },
      });
    }
    return { rotated_keys: rotated };
  }

  async rotateKey(params: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<{ new_key: KmsManagedKeyMetadata; previous_keys: string[] }> {
    const { new_key, pending_keys } = await this.beginRotation(params);
    await this.completeRotation({
      agent_id: params.agent_id,
      tenant_id: params.tenant_id,
      actor: params.actor,
    });
    return { new_key, previous_keys: pending_keys };
  }

  private async destroyRemoteKeyVersion(resourceName: string | null): Promise<void> {
    if (!resourceName || !this.isConfigured()) return;
    const cfg = this.getConfigValues();
    const destroyUrl = `https://cloudkms.googleapis.com/v1/${resourceName}:destroy`;
    await invokeGcpKmsFetch(
      destroyUrl,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      },
      {
        allowedHosts: ['cloudkms.googleapis.com'],
        timeoutMs: 5000,
        expectJsonContentType: true,
      }
    );
  }

  async revokeKey(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const tenantId = params.tenant_id || 'default';
    const meta = this.metadataMap.get(params.key_id);
    if (!meta || meta.agent_id !== params.agent_id || meta.tenant_id !== tenantId) {
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `GCP KMS key '${params.key_id}' not found.`);
    }
    if (this.isConfigured() && meta.external_key_resource) {
      try {
        await this.destroyRemoteKeyVersion(meta.external_key_resource);
      } catch {
        // Local revocation state is still enforced fail-closed immediately
      }
    }
    meta.state = 'REVOKED';
    meta.revoked_at = new Date().toISOString();
    meta.revocation_reason = params.reason;
    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'HIGH',
      source_module: 'GCP_CLOUD_KMS',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      resource: `KMS_KEY:${meta.key_id}`,
      decision: 'DENY',
      summary: `Revoked GCP Cloud KMS key '${meta.key_id}' for agent '${params.agent_id}': ${params.reason}`,
      metadata: { key_id: meta.key_id, reason: params.reason },
    });
    return { ...meta };
  }

  async markCompromised(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const tenantId = params.tenant_id || 'default';
    const meta = this.metadataMap.get(params.key_id);
    if (!meta || meta.agent_id !== params.agent_id || meta.tenant_id !== tenantId) {
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `GCP KMS key '${params.key_id}' not found.`);
    }
    if (this.isConfigured() && meta.external_key_resource) {
      try {
        await this.destroyRemoteKeyVersion(meta.external_key_resource);
      } catch {
        // Local compromise block is still enforced fail-closed immediately
      }
    }
    const nowIso = new Date().toISOString();
    meta.state = 'COMPROMISED';
    meta.compromised_at = nowIso;
    meta.revoked_at = nowIso;
    meta.revocation_reason = params.reason;
    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'CRITICAL',
      source_module: 'GCP_CLOUD_KMS',
      actor: params.actor,
      agent_id: params.agent_id,
      tenant_id: tenantId,
      resource: `KMS_KEY:${meta.key_id}`,
      decision: 'DENY',
      summary: `COMPROMISED GCP Cloud KMS key '${meta.key_id}' blocked immediately: ${params.reason}`,
      metadata: { key_id: meta.key_id, reason: params.reason },
    });
    return { ...meta };
  }

  async sign(req: KmsSignRequest): Promise<KmsSignResponse> {
    validateAlgorithmStrict(req.algorithm);
    const cfg = this.assertConfigured();
    const meta = this.metadataMap.get(req.key_id);
    if (!meta) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `GCP KMS key '${req.key_id}' not registered.`);
    }
    if (meta.tenant_id !== req.tenant_id || meta.agent_id !== req.agent_id) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError('KMS_OWNERSHIP_VIOLATION', 'Key ownership or tenant verification failed.');
    }
    if (meta.state !== 'ACTIVE') {
      this.deniedSignOps += 1;
      throw new KmsSecurityError('KMS_KEY_STATE_INVALID', `Key '${meta.key_id}' is '${meta.state}'.`);
    }

    const resourceName =
      meta.external_key_resource ||
      `projects/${cfg.projectId}/locations/${cfg.location}/keyRings/${cfg.keyring}/cryptoKeys/${cfg.keyId}/cryptoKeyVersions/${meta.version}`;
    const url = `https://cloudkms.googleapis.com/v1/${resourceName}:asymmetricSign`;
    const res = await invokeGcpKmsFetch(
      url,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          data: req.payload.toString('base64'),
        }),
      },
      {
        allowedHosts: ['cloudkms.googleapis.com'],
        timeoutMs: 5000,
        expectJsonContentType: true,
      }
    );

    if (!res.ok) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError(
        'KMS_REMOTE_SIGN_FAILED',
        `GCP Cloud KMS asymmetricSign failed with HTTP ${res.status}.`
      );
    }

    const body = (await res.json()) as { signature?: string };
    if (!body.signature) {
      this.deniedSignOps += 1;
      throw new KmsSecurityError('KMS_REMOTE_SIGN_FAILED', 'GCP Cloud KMS returned empty signature.');
    }
    this.totalSignOps += 1;
    return {
      key_id: meta.key_id,
      version: meta.version,
      provider: 'gcp_kms',
      algorithm: 'ED25519',
      signature_base64: body.signature,
      signed_at: new Date().toISOString(),
    };
  }

  verify(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    algorithm: string;
    payload: Buffer;
    signature_base64: string;
    allow_rotated_historical?: boolean;
  }): { valid: boolean; reason: string; key_state?: KmsKeyLifecycleState } {
    try {
      validateAlgorithmStrict(params.algorithm);
    } catch (err) {
      return { valid: false, reason: err instanceof Error ? err.message : 'Algorithm invalid.' };
    }
    const meta = this.metadataMap.get(params.key_id);
    if (!meta || meta.tenant_id !== (params.tenant_id || 'default') || meta.agent_id !== params.agent_id) {
      return { valid: false, reason: 'Key not found or ownership mismatch.' };
    }
    if (meta.state === 'REVOKED' || meta.state === 'COMPROMISED' || meta.state === 'EXPIRED') {
      return { valid: false, reason: `Key is ${meta.state}.`, key_state: meta.state };
    }
    if (meta.state === 'ROTATED' && params.allow_rotated_historical === false) {
      return { valid: false, reason: 'Rotated key disallowed for active signing verification.', key_state: meta.state };
    }
    const pubKey = crypto.createPublicKey(meta.public_key_spki_pem);
    const ok = crypto.verify(null, params.payload, pubKey, Buffer.from(params.signature_base64, 'base64'));
    return { valid: ok, reason: ok ? 'Verified.' : 'Signature mismatch.', key_state: meta.state };
  }

  getKeyMetadata(keyId: string, tenantId = 'default'): KmsManagedKeyMetadata | null {
    const meta = this.metadataMap.get(keyId);
    return meta && meta.tenant_id === tenantId ? { ...meta } : null;
  }

  listKeys(filter?: { agent_id?: string; tenant_id?: string }): KmsManagedKeyMetadata[] {
    return Array.from(this.metadataMap.values())
      .filter((m) => (!filter?.agent_id || m.agent_id === filter.agent_id) && (!filter?.tenant_id || m.tenant_id === filter.tenant_id))
      .map((m) => ({ ...m }));
  }

  getHealth(): KmsHealthSnapshot {
    const cfg = this.getConfigValues();
    const configured = this.isConfigured();
    const keys = this.listKeys();
    return {
      provider: 'gcp_kms',
      status: configured ? 'OPERATIONAL' : 'UNCONFIGURED',
      cloud_kms_active: configured,
      non_exportable_enforced: true,
      algorithm_policy: 'ED25519_ONLY',
      configured_project_id: cfg.projectId || null,
      configured_location: cfg.location || null,
      configured_keyring: cfg.keyring || null,
      configured_key_id: cfg.keyId || null,
      active_keys: keys.filter((k) => k.state === 'ACTIVE').length,
      pending_rotation_keys: keys.filter((k) => k.state === 'PENDING_ROTATION').length,
      rotated_keys: keys.filter((k) => k.state === 'ROTATED').length,
      revoked_keys: keys.filter((k) => k.state === 'REVOKED').length,
      expired_keys: keys.filter((k) => k.state === 'EXPIRED').length,
      compromised_keys: keys.filter((k) => k.state === 'COMPROMISED').length,
      total_sign_operations: this.totalSignOps,
      denied_sign_operations: this.deniedSignOps,
      disclaimer: configured
        ? 'Google Cloud KMS provider configured via REST v1 asymmetricSign.'
        : 'Google Cloud KMS selected but credentials/key ring environment variables are not configured; failing closed.',
    };
  }
}

/**
 * Optional AWS KMS Provider Abstraction (fail-closed until AWS IAM credentials & key ARN configured).
 */
export class AwsKmsProvider implements KeyManagementProvider {
  readonly providerType: KmsProviderType = 'aws_kms';
  readonly isCloudBacked = true;

  private readonly metadataMap = new Map<string, KmsManagedKeyMetadata>();

  private getConfigValues() {
    return {
      region: (process.env.TRUSTFABRIC_KMS_LOCATION || process.env.AWS_REGION || '').trim(),
      keyId: (process.env.TRUSTFABRIC_KMS_KEY_ID || '').trim(),
      credentialsConfigured: Boolean(
        (process.env.TRUSTFABRIC_KMS_CREDENTIALS || '').trim() ||
          ((process.env.AWS_ACCESS_KEY_ID || '').trim() &&
            (process.env.AWS_SECRET_ACCESS_KEY || '').trim())
      ),
    };
  }

  isConfigured(): boolean {
    const cfg = this.getConfigValues();
    return Boolean(cfg.region && cfg.keyId && cfg.credentialsConfigured);
  }

  async generateKey(_params?: {
    agent_id: string;
    tenant_id?: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    throw new KmsSecurityError(
      'KMS_UNCONFIGURED',
      'AWS KMS key creation requires configured AWS IAM credentials and KMS key policy; not active in current environment.'
    );
  }

  async registerExternalPublicKey(params: {
    agent_id: string;
    tenant_id?: string;
    public_key_spki_pem: string;
    external_key_resource: string;
    actor: string;
    ttl_days?: number;
  }): Promise<KmsManagedKeyMetadata> {
    const pubKey = crypto.createPublicKey(params.public_key_spki_pem);
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      throw new KmsSecurityError('KMS_ALGORITHM_CONFUSION', 'Only Ed25519 keys are permitted.');
    }
    const keyId = genKmsKeyId('KMSAWS');
    const nowIso = new Date().toISOString();
    const meta: KmsManagedKeyMetadata = {
      key_id: keyId,
      agent_id: params.agent_id,
      tenant_id: params.tenant_id || 'default',
      provider: 'aws_kms',
      external_key_resource: params.external_key_resource,
      algorithm: 'ED25519',
      version: 1,
      state: 'ACTIVE',
      exportable_private_key: false,
      public_key_spki_pem: params.public_key_spki_pem,
      public_key_fingerprint: sha256Hex(params.public_key_spki_pem),
      created_at: nowIso,
      created_by: params.actor,
      expires_at: new Date(Date.now() + (params.ttl_days ?? DEFAULT_KEY_TTL_DAYS) * 86_400_000).toISOString(),
      rotated_at: null,
      revoked_at: null,
      revocation_reason: null,
      compromised_at: null,
    };
    this.metadataMap.set(keyId, meta);
    return { ...meta };
  }

  async beginRotation(): Promise<{ new_key: KmsManagedKeyMetadata; pending_keys: string[] }> {
    throw new KmsSecurityError('KMS_UNCONFIGURED', 'AWS KMS rotation requires active AWS KMS IAM integration.');
  }

  async completeRotation(): Promise<{ rotated_keys: string[] }> {
    return { rotated_keys: [] };
  }

  async rotateKey(): Promise<{ new_key: KmsManagedKeyMetadata; previous_keys: string[] }> {
    throw new KmsSecurityError('KMS_UNCONFIGURED', 'AWS KMS rotation requires active AWS KMS IAM integration.');
  }

  async revokeKey(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const meta = this.metadataMap.get(params.key_id);
    if (!meta) throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `Key '${params.key_id}' not found.`);
    meta.state = 'REVOKED';
    meta.revoked_at = new Date().toISOString();
    meta.revocation_reason = params.reason;
    return { ...meta };
  }

  async markCompromised(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    reason: string;
    actor: string;
  }): Promise<KmsManagedKeyMetadata> {
    const meta = this.metadataMap.get(params.key_id);
    if (!meta) throw new KmsSecurityError('KMS_KEY_NOT_FOUND', `Key '${params.key_id}' not found.`);
    const nowIso = new Date().toISOString();
    meta.state = 'COMPROMISED';
    meta.compromised_at = nowIso;
    meta.revoked_at = nowIso;
    meta.revocation_reason = params.reason;
    return { ...meta };
  }

  async sign(): Promise<KmsSignResponse> {
    throw new KmsSecurityError(
      'KMS_UNCONFIGURED',
      'AWS KMS remote signing requires AWS IAM credentials and region/key ARN configuration.'
    );
  }

  verify(params: {
    key_id: string;
    agent_id: string;
    tenant_id?: string;
    algorithm: string;
    payload: Buffer;
    signature_base64: string;
  }): { valid: boolean; reason: string; key_state?: KmsKeyLifecycleState } {
    try {
      validateAlgorithmStrict(params.algorithm);
    } catch (err) {
      return { valid: false, reason: err instanceof Error ? err.message : 'Algorithm invalid.' };
    }
    const meta = this.metadataMap.get(params.key_id);
    if (!meta || meta.agent_id !== params.agent_id || meta.tenant_id !== (params.tenant_id || 'default')) {
      return { valid: false, reason: 'Key not found or ownership mismatch.' };
    }
    if (meta.state !== 'ACTIVE' && meta.state !== 'ROTATED' && meta.state !== 'PENDING_ROTATION') {
      return { valid: false, reason: `Key is ${meta.state}.`, key_state: meta.state };
    }
    const pubKey = crypto.createPublicKey(meta.public_key_spki_pem);
    const ok = crypto.verify(null, params.payload, pubKey, Buffer.from(params.signature_base64, 'base64'));
    return { valid: ok, reason: ok ? 'Verified.' : 'Signature mismatch.', key_state: meta.state };
  }

  getKeyMetadata(keyId: string, tenantId = 'default'): KmsManagedKeyMetadata | null {
    const meta = this.metadataMap.get(keyId);
    return meta && meta.tenant_id === tenantId ? { ...meta } : null;
  }

  listKeys(filter?: { agent_id?: string; tenant_id?: string }): KmsManagedKeyMetadata[] {
    return Array.from(this.metadataMap.values())
      .filter((m) => (!filter?.agent_id || m.agent_id === filter.agent_id) && (!filter?.tenant_id || m.tenant_id === filter.tenant_id))
      .map((m) => ({ ...m }));
  }

  getHealth(): KmsHealthSnapshot {
    const cfg = this.getConfigValues();
    return {
      provider: 'aws_kms',
      status: 'UNCONFIGURED',
      cloud_kms_active: false,
      non_exportable_enforced: true,
      algorithm_policy: 'ED25519_ONLY',
      configured_project_id: null,
      configured_location: cfg.region || null,
      configured_keyring: null,
      configured_key_id: cfg.keyId || null,
      active_keys: 0,
      pending_rotation_keys: 0,
      rotated_keys: 0,
      revoked_keys: 0,
      expired_keys: 0,
      compromised_keys: 0,
      total_sign_operations: 0,
      denied_sign_operations: 0,
      disclaimer:
        'AWS KMS SigV4 remote signing transport is not active in this build; failing closed. Configure TRUSTFABRIC_KMS_PROVIDER=gcp_kms with GCP Cloud KMS IAM credentials for HSM-backed signing.',
    };
  }
}

export const localDevKmsProvider = new LocalDevKmsProvider();
export const googleCloudKmsProvider = new GoogleCloudKmsProvider();
export const awsKmsProvider = new AwsKmsProvider();

let customKmsProviderForTests: KeyManagementProvider | null = null;

export function setKmsProviderForTests(provider: KeyManagementProvider | null): void {
  customKmsProviderForTests = provider;
}

export function resolveConfiguredKmsProviderType(): KmsProviderType {
  return parseKmsProviderSetting(process.env.TRUSTFABRIC_KMS_PROVIDER);
}

export function getActiveKmsProvider(): KeyManagementProvider {
  if (customKmsProviderForTests) {
    return customKmsProviderForTests;
  }
  const providerType = resolveConfiguredKmsProviderType();
  if (providerType === 'gcp_kms') return googleCloudKmsProvider;
  if (providerType === 'aws_kms') return awsKmsProvider;
  return localDevKmsProvider;
}
