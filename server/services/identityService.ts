import crypto from 'node:crypto';
import {
  defaultExpiryIso,
  generateAgentSecret,
  verifyAgentSecret,
} from '../security/credentials.ts';
import { sha256Hex } from '../security/hashing.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AgentRecord,
  AgentRoleType,
  AgentStatusType,
  CredentialPublicOut,
  CredentialRecord,
} from '../types.ts';

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto.randomBytes(Math.ceil(hexLen / 2)).toString('hex').slice(0, hexLen).toUpperCase()}`;
}

export const IdentityService = {
  listAgents(store: TrustFabricStore): AgentRecord[] {
    return [...store.agents];
  },

  getAgent(store: TrustFabricStore, agentId: string): AgentRecord | null {
    return store.agents.find((a) => a.id === agentId) ?? null;
  },

  registerAgent(
    store: TrustFabricStore,
    payload: {
      id?: string;
      name: string;
      agent_type: string;
      role: AgentRoleType;
      description: string;
      model_name: string;
    }
  ): AgentRecord {
    const agentId = payload.id || genId('AGT', 6);
    if (store.agents.some((a) => a.id === agentId)) {
      throw new Error(`Agent ID '${agentId}' already exists.`);
    }
    const now = new Date().toISOString();
    const didSuffix = sha256Hex(agentId).slice(0, 16);
    const agent: AgentRecord = {
      id: agentId,
      name: payload.name,
      agent_type: payload.agent_type,
      role: payload.role,
      description: payload.description,
      status: 'ACTIVE',
      model_name: payload.model_name,
      did: `did:tf:ed25519:${didSuffix}`,
      delegator: 'Principal: Administrator',
      delegation_depth: 1,
      trust_score: 90,
      anomaly_drift: 0.04,
      is_demo_seeded: false,
      created_at: now,
      updated_at: now,
      last_activity_at: null,
    };
    store.agents.push(agent);
    return agent;
  },

  updateAgent(
    store: TrustFabricStore,
    agent: AgentRecord,
    payload: {
      name?: string;
      role?: AgentRoleType;
      description?: string;
      status?: AgentStatusType;
      trust_score?: number;
    }
  ): AgentRecord {
    if (payload.name !== undefined) agent.name = payload.name;
    if (payload.role !== undefined) agent.role = payload.role;
    if (payload.description !== undefined) agent.description = payload.description;
    if (payload.status !== undefined) agent.status = payload.status;
    if (payload.trust_score !== undefined) agent.trust_score = payload.trust_score;
    agent.updated_at = new Date().toISOString();
    return agent;
  },

  deactivateAgent(
    store: TrustFabricStore,
    agent: AgentRecord,
    reason = 'Deactivated by administrator'
  ): AgentRecord {
    const now = new Date().toISOString();
    agent.status = 'DEACTIVATED';
    agent.updated_at = now;
    for (const cred of store.credentials) {
      if (cred.agent_id === agent.id && cred.is_active) {
        cred.is_active = false;
        cred.revoked_at = now;
        cred.revocation_reason = reason;
      }
    }
    return agent;
  },

  issueCredential(
    store: TrustFabricStore,
    agent: AgentRecord,
    expiresInDays = 30,
    issuedBy = 'administrator'
  ): { credential: CredentialRecord; rawSecret: string } {
    if (agent.status !== 'ACTIVE') {
      throw new Error(
        `Cannot issue credential for non-active agent '${agent.id}' (${agent.status}).`
      );
    }
    const { rawSecret, keyPrefix, salt, secretHash } = generateAgentSecret();
    const cred: CredentialRecord = {
      id: genId('CRD', 8),
      agent_id: agent.id,
      key_prefix: keyPrefix,
      salt,
      secret_hash: secretHash,
      is_active: true,
      issued_by: issuedBy,
      created_at: new Date().toISOString(),
      expires_at: defaultExpiryIso(expiresInDays),
      revoked_at: null,
      revocation_reason: null,
    };
    store.credentials.push(cred);
    return { credential: cred, rawSecret };
  },

  toCredentialPublicOut(cred: CredentialRecord): CredentialPublicOut {
    return {
      id: cred.id,
      agent_id: cred.agent_id,
      key_prefix: cred.key_prefix,
      is_active: cred.is_active,
      issued_by: cred.issued_by,
      created_at: cred.created_at,
      expires_at: cred.expires_at,
      revoked_at: cred.revoked_at,
      revocation_reason: cred.revocation_reason,
    };
  },

  listCredentialsMetadata(
    store: TrustFabricStore,
    agentId: string
  ): CredentialRecord[] {
    return store.credentials
      .filter((c) => c.agent_id === agentId)
      .reverse();
  },

  revokeCredential(
    store: TrustFabricStore,
    agentId: string,
    credId: string,
    reason = 'Revoked by administrator'
  ): CredentialRecord | null {
    const cred = store.credentials.find(
      (c) => c.id === credId && c.agent_id === agentId
    );
    if (!cred) return null;
    cred.is_active = false;
    cred.revoked_at = new Date().toISOString();
    cred.revocation_reason = reason;
    return cred;
  },

  rotateCredentials(
    store: TrustFabricStore,
    agent: AgentRecord,
    expiresInDays = 30,
    issuedBy = 'administrator'
  ): { credential: CredentialRecord; rawSecret: string } {
    const now = new Date().toISOString();
    for (const cred of store.credentials) {
      if (cred.agent_id === agent.id && cred.is_active) {
        cred.is_active = false;
        cred.revoked_at = now;
        cred.revocation_reason = 'Rotated by administrator';
      }
    }
    return this.issueCredential(store, agent, expiresInDays, issuedBy);
  },

  authenticateRequest(
    store: TrustFabricStore,
    claimedAgentId: string,
    presentedSecret: string | null
  ): { ok: boolean; agent: AgentRecord | null; reason: string } {
    if (!presentedSecret) {
      return {
        ok: false,
        agent: null,
        reason: 'Missing agent authentication credential.',
      };
    }

    const prefix = presentedSecret.slice(0, 14);
    const candidates = store.credentials.filter((c) => c.key_prefix === prefix);

    let matchedCred: CredentialRecord | null = null;
    for (const cand of candidates) {
      if (verifyAgentSecret(presentedSecret, cand.salt, cand.secret_hash)) {
        matchedCred = cand;
        break;
      }
    }

    if (!matchedCred) {
      return { ok: false, agent: null, reason: 'Invalid agent credential.' };
    }

    if (!matchedCred.is_active || matchedCred.revoked_at !== null) {
      return {
        ok: false,
        agent: null,
        reason: 'Agent credential has been revoked or deactivated.',
      };
    }

    const nowMs = Date.now();
    if (Date.parse(matchedCred.expires_at) <= nowMs) {
      return { ok: false, agent: null, reason: 'Agent credential has expired.' };
    }

    const authenticatedAgent =
      store.agents.find((a) => a.id === matchedCred.agent_id) ?? null;
    if (!authenticatedAgent) {
      return {
        ok: false,
        agent: null,
        reason: 'Authenticated agent identity record not found.',
      };
    }

    if (authenticatedAgent.id !== claimedAgentId) {
      return {
        ok: false,
        agent: authenticatedAgent,
        reason: `Identity verification failed: credential belongs to '${authenticatedAgent.id}', cannot impersonate '${claimedAgentId}'.`,
      };
    }

    if (authenticatedAgent.status !== 'ACTIVE') {
      return {
        ok: false,
        agent: authenticatedAgent,
        reason: `Agent '${authenticatedAgent.id}' is not active (status=${authenticatedAgent.status}).`,
      };
    }

    authenticatedAgent.last_activity_at = new Date(nowMs).toISOString();
    return {
      ok: true,
      agent: authenticatedAgent,
      reason: 'Identity and credential verified.',
    };
  },
};
