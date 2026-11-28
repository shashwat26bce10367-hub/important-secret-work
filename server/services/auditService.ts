import crypto from 'node:crypto';
import { computeAuditHash } from '../security/hashing.ts';
import type { TrustFabricStore } from '../store.ts';
import type { AccessRequestRecord, AuditRecord, AllowedAction, DecisionType, RiskLevelType } from '../types.ts';

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto.randomBytes(Math.ceil(hexLen / 2)).toString('hex').slice(0, hexLen).toUpperCase()}`;
}

export const GENESIS_HASH = '0'.repeat(64);

export const AuditService = {
  computeRecordHash(rec: {
    id: string;
    request_id: string | null;
    event_type: string;
    agent_id: string;
    resource_name: string;
    decision: DecisionType;
    policy_id: string;
    payload: Record<string, unknown>;
    prev_hash: string;
  }): string {
    return computeAuditHash(
      {
        id: rec.id,
        request_id: rec.request_id,
        event_type: rec.event_type,
        agent_id: rec.agent_id,
        resource_name: rec.resource_name,
        decision: rec.decision,
        policy_id: rec.policy_id,
        details: rec.payload,
      },
      rec.prev_hash
    );
  },

  latestHash(store: TrustFabricStore): string {
    if (store.auditRecords.length === 0) {
      return GENESIS_HASH;
    }
    return store.auditRecords[store.auditRecords.length - 1].sha256_hash;
  },

  recordAuditEvent(
    store: TrustFabricStore,
    params: {
      request_id: string | null;
      event_type: string;
      agent_id: string;
      agent_name: string;
      resource_name: string;
      decision: DecisionType;
      severity: 'INFO' | 'WARNING' | 'CRITICAL';
      policy_id: string;
      summary: string;
      payload: Record<string, unknown>;
    }
  ): AuditRecord {
    const prevHash = this.latestHash(store);
    const recordId = genId('EV', 10);
    const payloadWithMeta = {
      id: recordId,
      request_id: params.request_id,
      event_type: params.event_type,
      agent_id: params.agent_id,
      resource_name: params.resource_name,
      decision: params.decision,
      policy_id: params.policy_id,
      details: params.payload,
    };
    const digest = computeAuditHash(payloadWithMeta, prevHash);
    const record: AuditRecord = {
      id: recordId,
      request_id: params.request_id,
      event_type: params.event_type,
      agent_id: params.agent_id,
      agent_name: params.agent_name,
      resource_name: params.resource_name,
      decision: params.decision,
      severity: params.severity,
      policy_id: params.policy_id,
      summary: params.summary,
      payload: { ...params.payload },
      sha256_hash: digest,
      prev_hash: prevHash,
      created_at: new Date().toISOString(),
    };
    store.auditRecords.push(record);
    return record;
  },

  recordAccessRequest(
    store: TrustFabricStore,
    params: {
      request_id: string;
      claimed_agent_id: string;
      authenticated_agent_id: string | null;
      resource_code: string;
      action: AllowedAction;
      purpose: string;
      destination: string | null;
      decision: DecisionType;
      reason: string;
      risk_level: RiskLevelType;
    }
  ): AccessRequestRecord {
    const row: AccessRequestRecord = {
      request_id: params.request_id,
      claimed_agent_id: params.claimed_agent_id,
      authenticated_agent_id: params.authenticated_agent_id,
      resource_code: params.resource_code,
      action: params.action,
      purpose: params.purpose,
      destination: params.destination,
      decision: params.decision,
      reason: params.reason,
      risk_level: params.risk_level,
      created_at: new Date().toISOString(),
    };
    store.accessRequests.push(row);
    return row;
  },

  listAuditRecords(
    store: TrustFabricStore,
    limit = 100,
    agentId?: string | null
  ): AuditRecord[] {
    const filtered = agentId
      ? store.auditRecords.filter((r) => r.agent_id === agentId)
      : store.auditRecords;
    return [...filtered].reverse().slice(0, limit);
  },

  listAccessRequests(
    store: TrustFabricStore,
    limit = 100,
    agentId?: string | null
  ): AccessRequestRecord[] {
    const filtered = agentId
      ? store.accessRequests.filter((r) => r.claimed_agent_id === agentId)
      : store.accessRequests;
    return [...filtered].reverse().slice(0, limit);
  },

  verifyAuditChain(store: TrustFabricStore): {
    valid: boolean;
    count: number;
    brokenAtId: string | null;
  } {
    let expectedPrev = '0'.repeat(64);
    for (const rec of store.auditRecords) {
      if (rec.prev_hash !== expectedPrev) {
        return { valid: false, count: store.auditRecords.length, brokenAtId: rec.id };
      }
      const recomputed = computeAuditHash(
        {
          id: rec.id,
          request_id: rec.request_id,
          event_type: rec.event_type,
          agent_id: rec.agent_id,
          resource_name: rec.resource_name,
          decision: rec.decision,
          policy_id: rec.policy_id,
          details: rec.payload,
        },
        rec.prev_hash
      );
      if (recomputed !== rec.sha256_hash) {
        return { valid: false, count: store.auditRecords.length, brokenAtId: rec.id };
      }
      expectedPrev = rec.sha256_hash;
    }
    return { valid: true, count: store.auditRecords.length, brokenAtId: null };
  },
};
