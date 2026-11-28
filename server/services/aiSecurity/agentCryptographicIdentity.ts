import crypto from 'node:crypto';
import { sha256Hex } from '../../security/hashing.ts';
import {
  getActiveKmsProvider,
  type KmsHealthSnapshot,
} from '../../security/kmsProvider.ts';
import { SecurityTelemetryService } from '../../security/securityTelemetryService.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentCryptographicIdentitySummary,
  AgentKeyRecord,
  AgentKeyStorageBoundary,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';

export const AGENT_KEY_STORAGE_BOUNDARY: AgentKeyStorageBoundary =
  'PROCESS_LOCAL_KEY_STORAGE';

export const AGENT_KEY_STORAGE_DISCLAIMER =
  'Ed25519 private signing keys are held exclusively in backend process-local RAM (no HSM/KMS on Starter Tier) and are never exported via APIs, logs, prompts, or ORACLE ZERO evidence.';

const DEFAULT_KEY_TTL_DAYS = 90;

/**
 * Unexported process-local private key vault keyed by store instance and key_id.
 * Private keys NEVER touch TrustFabricStore serializable arrays, HTTP responses,
 * audit records, prompts, tool outputs, or ORACLE ZERO evidence.
 */
const privateKeyVault = new WeakMap<
  TrustFabricStore,
  Map<string, crypto.KeyObject>
>();

const publicKeyCache = new WeakMap<
  TrustFabricStore,
  Map<string, crypto.KeyObject>
>();

const rotationTailByAgent = new WeakMap<
  TrustFabricStore,
  Map<string, Promise<unknown>>
>();

function getStorePrivateVault(
  store: TrustFabricStore
): Map<string, crypto.KeyObject> {
  let vault = privateKeyVault.get(store);
  if (!vault) {
    vault = new Map<string, crypto.KeyObject>();
    privateKeyVault.set(store, vault);
  }
  // Prune orphaned vault entries if store.reset() cleared store.agentCryptoKeys
  if (store.agentCryptoKeys.length === 0 && vault.size > 0) {
    vault.clear();
  }
  return vault;
}

function getStorePublicCache(
  store: TrustFabricStore
): Map<string, crypto.KeyObject> {
  let cache = publicKeyCache.get(store);
  if (!cache) {
    cache = new Map<string, crypto.KeyObject>();
    publicKeyCache.set(store, cache);
  }
  if (store.agentCryptoKeys.length === 0 && cache.size > 0) {
    cache.clear();
  }
  return cache;
}

function genKeyId(): string {
  return `AKEY-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function refreshKeyExpiryState(key: AgentKeyRecord, nowMs = Date.now()): void {
  if (key.status === 'ACTIVE') {
    const expMs = Date.parse(key.expires_at);
    if (Number.isFinite(expMs) && expMs <= nowMs) {
      key.status = 'EXPIRED';
    }
  }
}

export class AgentIdentityNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentIdentityNotFoundError';
  }
}

export class AgentKeyConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentKeyConflictError';
  }
}

function issueNewKeyPairSync(
  store: TrustFabricStore,
  agentId: string,
  actor: string,
  ttlDays = DEFAULT_KEY_TTL_DAYS
): AgentKeyRecord {
  const existingKeys = store.agentCryptoKeys.filter(
    (k) => k.agent_id === agentId
  );
  const maxVersion = existingKeys.reduce(
    (max, item) => Math.max(max, item.key_version),
    0
  );
  const nextVersion = maxVersion + 1;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(
    nowMs + ttlDays * 24 * 60 * 60 * 1000
  ).toISOString();

  // Atomically mark any prior ACTIVE keys as ROTATED before issuing the new ACTIVE key
  for (const prev of existingKeys) {
    refreshKeyExpiryState(prev, nowMs);
    if (prev.status === 'ACTIVE') {
      prev.status = 'ROTATED';
      prev.rotated_at = nowIso;
    }
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicSpkiPem = publicKey
    .export({ type: 'spki', format: 'pem' })
    .toString();
  const fingerprint = sha256Hex(publicSpkiPem);
  const keyId = genKeyId();

  const vault = getStorePrivateVault(store);
  vault.set(keyId, privateKey);
  const pubCache = getStorePublicCache(store);
  pubCache.set(keyId, publicKey);

  const record: AgentKeyRecord = {
    key_id: keyId,
    agent_id: agentId,
    algorithm: 'ED25519',
    key_version: nextVersion,
    public_key_spki_pem: publicSpkiPem,
    public_key_fingerprint: fingerprint,
    status: 'ACTIVE',
    created_at: nowIso,
    created_by: actor,
    expires_at: expiresAt,
    rotated_at: null,
    revoked_at: null,
    revocation_reason: null,
    storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
  };

  store.agentCryptoKeys.push(record);
  return { ...record };
}

export const AgentCryptographicIdentityService = {
  /**
   * Ensures an agent has a provisioned active Ed25519 identity keypair if it is ACTIVE
   * and does not yet have any keys initialized.
   */
  ensureAgentIdentity(
    store: TrustFabricStore,
    agentId: string,
    actor = 'system-identity-provisioner'
  ): AgentKeyRecord | null {
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent) {
      return null;
    }
    const vault = getStorePrivateVault(store);
    const keys = store.agentCryptoKeys.filter((k) => k.agent_id === agentId);
    const nowMs = Date.now();
    for (const k of keys) {
      refreshKeyExpiryState(k, nowMs);
    }

    const active = keys.find(
      (k) => k.status === 'ACTIVE' && vault.has(k.key_id)
    );
    if (active) {
      return { ...active };
    }

    // Do not auto-issue fresh keys for suspended/revoked agents or if all keys were explicitly revoked
    if (agent.status !== 'ACTIVE') {
      return null;
    }
    const hadRevokedWithoutReplacement =
      keys.length > 0 && keys.every((k) => k.status === 'REVOKED');
    if (hadRevokedWithoutReplacement) {
      return null;
    }

    return issueNewKeyPairSync(store, agentId, actor);
  },

  ensureAllSeededAgentIdentities(
    store: TrustFabricStore,
    actor = 'system-seed'
  ): void {
    for (const agent of store.agents) {
      if (agent.status === 'ACTIVE') {
        const hasKey = store.agentCryptoKeys.some(
          (k) => k.agent_id === agent.id
        );
        if (!hasKey) {
          issueNewKeyPairSync(store, agent.id, actor);
        }
      }
    }
  },

  getPublicIdentity(
    store: TrustFabricStore,
    agentId: string
  ): AgentCryptographicIdentitySummary {
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent) {
      throw new AgentIdentityNotFoundError(`Agent '${agentId}' not found.`);
    }

    this.ensureAgentIdentity(store, agentId, 'identity-read-provision');
    const keys = this.listAgentKeys(store, agentId);
    const active = keys.find((k) => k.status === 'ACTIVE') ?? null;
    const creds = store.credentials.filter((c) => c.agent_id === agentId);
    const nowMs = Date.now();
    const activeCreds = creds.filter(
      (c) =>
        c.is_active &&
        c.revoked_at === null &&
        (!c.expires_at || Date.parse(c.expires_at) > nowMs)
    );
    const revokedCreds = creds.filter(
      (c) => !c.is_active || c.revoked_at !== null
    );

    return {
      agent_id: agent.id,
      agent_name: agent.name,
      agent_role: agent.role,
      agent_status: agent.status,
      active_key_id: active?.key_id ?? null,
      active_key_version: active?.key_version ?? null,
      active_public_key_fingerprint: active?.public_key_fingerprint ?? null,
      active_public_key_spki_pem: active?.public_key_spki_pem ?? null,
      active_key_status: active?.status ?? (keys[keys.length - 1]?.status ?? 'NONE'),
      active_key_expires_at: active?.expires_at ?? null,
      total_keys: keys.length,
      rotated_keys: keys.filter((k) => k.status === 'ROTATED').length,
      revoked_keys: keys.filter((k) => k.status === 'REVOKED').length,
      storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
      storage_boundary_disclaimer: AGENT_KEY_STORAGE_DISCLAIMER,
      credential_active_count: activeCreds.length,
      credential_revoked_count: revokedCreds.length,
    };
  },

  listAllAgentIdentities(
    store: TrustFabricStore
  ): AgentCryptographicIdentitySummary[] {
    return store.agents.map((a) => this.getPublicIdentity(store, a.id));
  },

  listAgentKeys(store: TrustFabricStore, agentId: string): AgentKeyRecord[] {
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent) {
      throw new AgentIdentityNotFoundError(`Agent '${agentId}' not found.`);
    }
    const nowMs = Date.now();
    const keys = store.agentCryptoKeys.filter((k) => k.agent_id === agentId);
    for (const key of keys) {
      refreshKeyExpiryState(key, nowMs);
    }
    return keys
      .map((k) => ({ ...k }))
      .sort((a, b) => b.key_version - a.key_version);
  },

  getKeyRecord(
    store: TrustFabricStore,
    keyId: string
  ): AgentKeyRecord | null {
    const found = store.agentCryptoKeys.find((k) => k.key_id === keyId);
    if (!found) return null;
    refreshKeyExpiryState(found);
    return { ...found };
  },

  getPublicKeyObject(
    store: TrustFabricStore,
    keyId: string
  ): crypto.KeyObject | null {
    const record = store.agentCryptoKeys.find((k) => k.key_id === keyId);
    if (!record) return null;
    const cache = getStorePublicCache(store);
    let keyObj = cache.get(keyId);
    if (!keyObj) {
      keyObj = crypto.createPublicKey(record.public_key_spki_pem);
      cache.set(keyId, keyObj);
    }
    return keyObj;
  },

  /**
   * Serialized per-agent key rotation to prevent race conditions under concurrent requests.
   */
  rotateAgentKey(
    store: TrustFabricStore,
    agentId: string,
    actor: string,
    reason = 'Scheduled cryptographic key rotation',
    ttlDays = DEFAULT_KEY_TTL_DAYS
  ): Promise<{
    new_key: AgentKeyRecord;
    previous_rotated_keys: string[];
    audit_record_id: string;
    oracle_evidence_id: string;
  }> {
    let agentQueues = rotationTailByAgent.get(store);
    if (!agentQueues) {
      agentQueues = new Map();
      rotationTailByAgent.set(store, agentQueues);
    }
    const prior = agentQueues.get(agentId) ?? Promise.resolve();
    const task = prior
      .catch(() => undefined)
      .then(() => {
        const agent = IdentityService.getAgent(store, agentId);
        if (!agent) {
          throw new AgentIdentityNotFoundError(`Agent '${agentId}' not found.`);
        }
        if (agent.status !== 'ACTIVE') {
          throw new AgentKeyConflictError(
            `Cannot rotate cryptographic key for non-ACTIVE agent '${agentId}' (status=${agent.status}).`
          );
        }

        const previouslyActive = store.agentCryptoKeys
          .filter((k) => k.agent_id === agentId && k.status === 'ACTIVE')
          .map((k) => k.key_id);

        const newKey = issueNewKeyPairSync(store, agentId, actor, ttlDays);

        const auditRec = AuditService.recordAuditEvent(store, {
          request_id: `AKEY-ROT-${newKey.key_id}`,
          event_type: 'Stage 7C: Agent Key Rotated',
          agent_id: agentId,
          agent_name: agent.name,
          resource_name: `AGENT_KEY:${newKey.key_id}`,
          decision: 'ALLOW',
          severity: 'INFO',
          policy_id: 'STAGE7C-KEY-LIFECYCLE',
          summary: `Rotated Ed25519 key for ${agentId} to v${newKey.key_version} (${newKey.key_id}). Reason: ${reason}.`,
          payload: {
            key_id: newKey.key_id,
            key_version: newKey.key_version,
            public_key_fingerprint: newKey.public_key_fingerprint,
            previous_rotated_keys: previouslyActive,
            actor,
            storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
          },
        });

        const oracleRes = OracleZeroService.indexEvidenceSync(store, {
          evidence_type: 'AUDIT_RECORD',
          source_module: 'DELEGATE_ZERO',
          source_record_id: auditRec.id,
          request_id: `AKEY-ROT-${newKey.key_id}`,
          agent_id: agentId,
          resource_id: `AGENT_KEY:${newKey.key_id}`,
          source_digest: auditRec.sha256_hash,
          decision: 'ALLOW',
          severity: 'INFO',
          audit_record_id: auditRec.id,
          summary: `Rotated Ed25519 key v${newKey.key_version} for ${agentId}.`,
          metadata: {
            key_id: newKey.key_id,
            key_version: newKey.key_version,
            public_key_fingerprint: newKey.public_key_fingerprint,
            previous_rotated_keys: previouslyActive,
            storage_boundary: AGENT_KEY_STORAGE_BOUNDARY,
          },
          is_synthetic_demo: false,
          actor_reference: actor,
        });

        return {
          new_key: newKey,
          previous_rotated_keys: previouslyActive,
          audit_record_id: auditRec.id,
          oracle_evidence_id: oracleRes.evidence.evidence_id,
        };
      });

    agentQueues.set(agentId, task);
    return task;
  },

  revokeAgentKey(
    store: TrustFabricStore,
    agentId: string,
    keyId: string,
    reason: string,
    actor: string
  ): {
    revoked_key: AgentKeyRecord;
    audit_record_id: string;
    oracle_evidence_id: string;
  } {
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent) {
      throw new AgentIdentityNotFoundError(`Agent '${agentId}' not found.`);
    }
    const key = store.agentCryptoKeys.find(
      (k) => k.key_id === keyId && k.agent_id === agentId
    );
    if (!key) {
      throw new AgentIdentityNotFoundError(
        `Key '${keyId}' not found for agent '${agentId}'.`
      );
    }
    if (key.status === 'REVOKED') {
      throw new AgentKeyConflictError(
        `Key '${keyId}' is already REVOKED.`
      );
    }

    const nowIso = new Date().toISOString();
    key.status = 'REVOKED';
    key.revoked_at = nowIso;
    key.revocation_reason = reason;

    // Immediately drop private signing handle from RAM vault
    getStorePrivateVault(store).delete(keyId);

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: `AKEY-REV-${keyId}`,
      event_type: 'Stage 7C: Agent Key Revoked',
      agent_id: agentId,
      agent_name: agent.name,
      resource_name: `AGENT_KEY:${keyId}`,
      decision: 'DENY',
      severity: 'CRITICAL',
      policy_id: 'STAGE7C-KEY-LIFECYCLE',
      summary: `Revoked Ed25519 key ${keyId} (v${key.key_version}) for ${agentId}. Reason: ${reason}.`,
      payload: {
        key_id: keyId,
        key_version: key.key_version,
        public_key_fingerprint: key.public_key_fingerprint,
        reason,
        actor,
      },
    });

    const oracleRes = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'DELEGATE_ZERO',
      source_record_id: auditRec.id,
      request_id: `AKEY-REV-${keyId}`,
      agent_id: agentId,
      resource_id: `AGENT_KEY:${keyId}`,
      source_digest: auditRec.sha256_hash,
      decision: 'DENY',
      severity: 'HIGH',
      audit_record_id: auditRec.id,
      summary: `Revoked Ed25519 key ${keyId} for ${agentId}.`,
      metadata: {
        key_id: keyId,
        key_version: key.key_version,
        reason,
      },
      is_synthetic_demo: false,
      actor_reference: actor,
    });

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'HIGH',
      source_module: 'AGENT_CRYPTO_IDENTITY',
      actor,
      agent_id: agentId,
      decision: 'DENY',
      summary: `Revoked cryptographic key '${keyId}' for agent '${agentId}'.`,
      metadata: { key_id: keyId, key_version: key.key_version, reason },
    });

    return {
      revoked_key: { ...key },
      audit_record_id: auditRec.id,
      oracle_evidence_id: oracleRes.evidence.evidence_id,
    };
  },

  /**
   * Marks an agent cryptographic key as COMPROMISED, immediately purging
   * private material from the local vault and recording CRITICAL SIEM telemetry.
   */
  markAgentKeyCompromised(
    store: TrustFabricStore,
    agentId: string,
    keyId: string,
    reason: string,
    actor: string
  ): { compromised_key: AgentKeyRecord; audit_record_id: string } {
    const key = store.agentCryptoKeys.find(
      (k) => k.agent_id === agentId && k.key_id === keyId
    );
    if (!key) {
      throw new AgentKeyConflictError(
        `Key '${keyId}' not found for agent '${agentId}'.`
      );
    }
    const nowIso = new Date().toISOString();
    key.status = 'COMPROMISED';
    key.revoked_at = nowIso;
    key.revocation_reason = `COMPROMISED: ${reason}`;
    getStorePrivateVault(store).delete(key.key_id);

    const agent = IdentityService.getAgent(store, agentId);
    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: `AKEY-COMP-${keyId}`,
      event_type: 'Stage 7C: Agent Key Marked Compromised',
      agent_id: agentId,
      agent_name: agent?.name ?? agentId,
      resource_name: `AGENT_KEY:${keyId}`,
      decision: 'DENY',
      severity: 'CRITICAL',
      policy_id: 'STAGE7C-KEY-LIFECYCLE',
      summary: `Marked cryptographic key '${keyId}' as COMPROMISED for ${agentId}. Reason: ${reason}.`,
      payload: { key_id: keyId, reason, actor },
    });

    SecurityTelemetryService.record({
      category: 'KEY_LIFECYCLE',
      severity: 'CRITICAL',
      source_module: 'AGENT_CRYPTO_IDENTITY',
      actor,
      agent_id: agentId,
      decision: 'DENY',
      summary: `Agent key '${keyId}' marked COMPROMISED: ${reason}`,
      metadata: { key_id: keyId, key_version: key.key_version, reason },
    });

    return {
      compromised_key: { ...key },
      audit_record_id: auditRec.id,
    };
  },

  /**
   * Returns truthful health status of the active enterprise KMS provider.
   */
  getActiveKmsHealth(): KmsHealthSnapshot {
    return getActiveKmsProvider().getHealth();
  },

  /**
   * Revokes all active/rotated keys when an agent is suspended/revoked externally.
   */
  revokeAllKeysForAgent(
    store: TrustFabricStore,
    agentId: string,
    reason: string,
    actor: string
  ): number {
    let count = 0;
    const vault = getStorePrivateVault(store);
    const nowIso = new Date().toISOString();
    for (const k of store.agentCryptoKeys) {
      if (k.agent_id === agentId && k.status !== 'REVOKED') {
        k.status = 'REVOKED';
        k.revoked_at = nowIso;
        k.revocation_reason = reason;
        vault.delete(k.key_id);
        count++;
      }
    }
    if (count > 0) {
      const agent = IdentityService.getAgent(store, agentId);
      AuditService.recordAuditEvent(store, {
        request_id: `AKEY-REV-ALL-${agentId}`,
        event_type: 'Stage 7C: All Agent Keys Revoked',
        agent_id: agentId,
        agent_name: agent?.name ?? agentId,
        resource_name: `AGENT:${agentId}`,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'STAGE7C-KEY-LIFECYCLE',
        summary: `Revoked ${count} cryptographic key(s) for ${agentId}. Reason: ${reason}.`,
        payload: { count, reason, actor },
      });
    }
    return count;
  },

  /**
   * Backend-only signing helper using the private Ed25519 KeyObject in process-local RAM.
   * NEVER exposes the private key outside this module.
   */
  signCanonicalBytesWithAgentKey(
    store: TrustFabricStore,
    agentId: string,
    signingBytes: Buffer
  ): { key_id: string; signature_base64: string } {
    this.ensureAgentIdentity(store, agentId, 'system-message-signer');
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent || agent.status !== 'ACTIVE') {
      throw new AgentKeyConflictError(
        `Agent '${agentId}' is not ACTIVE and cannot sign messages.`
      );
    }

    const nowMs = Date.now();
    const activeKey = store.agentCryptoKeys.find((k) => {
      if (k.agent_id !== agentId) return false;
      refreshKeyExpiryState(k, nowMs);
      return k.status === 'ACTIVE';
    });
    if (!activeKey) {
      throw new AgentKeyConflictError(
        `Agent '${agentId}' has no ACTIVE signing key.`
      );
    }

    const vault = getStorePrivateVault(store);
    const privateKey = vault.get(activeKey.key_id);
    if (!privateKey) {
      throw new AgentKeyConflictError(
        `Private key handle for '${activeKey.key_id}' is unavailable in process-local vault.`
      );
    }

    const sig = crypto.sign(null, signingBytes, privateKey);
    return {
      key_id: activeKey.key_id,
      signature_base64: sig.toString('base64'),
    };
  },

  /**
   * Checks whether an agent holds at least one non-revoked, unexpired DELEGATE ZERO credential.
   */
  hasValidDelegateZeroCredential(
    store: TrustFabricStore,
    agentId: string,
    nowMs = Date.now()
  ): { valid: boolean; active_count: number; revoked_count: number; reason: string } {
    const creds = store.credentials.filter((c) => c.agent_id === agentId);
    const revokedCount = creds.filter(
      (c) => !c.is_active || c.revoked_at !== null
    ).length;
    const validCreds = creds.filter((c) => {
      if (!c.is_active || c.revoked_at !== null) return false;
      if (c.expires_at) {
        const exp = Date.parse(c.expires_at);
        if (!Number.isFinite(exp) || exp <= nowMs) return false;
      }
      return true;
    });
    if (creds.length === 0) {
      return {
        valid: false,
        active_count: 0,
        revoked_count: 0,
        reason: `Agent '${agentId}' has no provisioned DELEGATE ZERO credentials.`,
      };
    }
    if (validCreds.length === 0) {
      return {
        valid: false,
        active_count: 0,
        revoked_count: revokedCount,
        reason:
          revokedCount > 0
            ? `All DELEGATE ZERO credentials for '${agentId}' are revoked or expired.`
            : `All DELEGATE ZERO credentials for '${agentId}' have expired.`,
      };
    }
    return {
      valid: true,
      active_count: validCreds.length,
      revoked_count: revokedCount,
      reason: 'Active DELEGATE ZERO credential verified.',
    };
  },
};
