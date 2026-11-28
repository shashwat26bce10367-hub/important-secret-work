import type { TrustFabricStore } from '../../store.ts';
import type { AgentMessageEnvelope, AgentMessageType } from '../../types.ts';
import { hasPermission } from '../../security/rbac.ts';
import { AuditService } from '../auditService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { AgentMessageProtocol } from '../aiSecurity/agentMessageProtocol.ts';
import { SecureAgentMessageRouter } from '../aiSecurity/secureAgentMessageRouter.ts';
import { redactAgentRuntimeText } from './agentExecutionEngine.ts';
import {
  AgentRealtimeEventBus,
  type RealtimeViewerIdentity,
} from './agentRealtimeEventBus.ts';
import { isRuntimeAgentId } from './agentPromptRegistry.ts';
import type { AgentRuntimeMessageRecord } from './agentRuntimeTypes.ts';

const MAX_STORED_RUNTIME_MESSAGES = 200;

export interface SendSecureAgentMessageInput {
  senderAgentId: string;
  recipientAgentId: string;
  taskId: string;
  rootTaskId: string;
  correlationId: string;
  messageType: AgentMessageType;
  payload: Record<string, unknown>;
  delegationId?: string | null;
  requestedByActor: string;
  requestedByRole: string;
  ownerActorKey: string | null;
  isSyntheticDemo?: boolean;
  ttlSeconds?: number;
}

export interface VerifyAndRouteEnvelopeInput {
  envelope: AgentMessageEnvelope;
  taskId?: string | null;
  rootTaskId?: string | null;
  requestedByActor: string;
  requestedByRole: string;
  ownerActorKey: string | null;
  isSyntheticDemo?: boolean;
}

export interface SecureAgentMessageDispatchResult {
  delivered: boolean;
  record: AgentRuntimeMessageRecord;
  envelope: AgentMessageEnvelope | null;
  reason: string;
}

function recordMessageInStore(
  store: TrustFabricStore,
  rec: AgentRuntimeMessageRecord
): void {
  store.agentRuntimeMessages.unshift(rec);
  if (store.agentRuntimeMessages.length > MAX_STORED_RUNTIME_MESSAGES) {
    store.agentRuntimeMessages.length = MAX_STORED_RUNTIME_MESSAGES;
  }
}

function isAgentDisconnectedInPresence(
  store: TrustFabricStore,
  agentId: string
): string | null {
  if (!isRuntimeAgentId(agentId)) return null;
  const presence = store.agentPresenceStates.get(agentId);
  if (presence && presence.status === 'OFFLINE' && presence.disconnectReason) {
    return presence.disconnectReason;
  }
  return null;
}

function checkFailClosedSubsystems(store: TrustFabricStore): string | null {
  if (!store.auditRecordingAvailable) {
    return 'Fail-closed enforcement: AuditService is unavailable; secure inter-agent communication halted.';
  }
  if (!store.oracleZeroRecordingAvailable || !store.proofLoopVerificationAvailable) {
    return 'Fail-closed enforcement: ORACLE ZERO or PROOFLOOP evidence verification is unavailable; secure inter-agent communication halted.';
  }
  return null;
}

function buildSanitizedPreview(payload: Record<string, unknown>): string {
  try {
    const raw = JSON.stringify(payload);
    const cleaned = redactAgentRuntimeText(raw);
    return cleaned.length > 260 ? `${cleaned.slice(0, 260)}...[TRUNCATED]` : cleaned;
  } catch {
    return '[UNSERIALIZABLE_PAYLOAD]';
  }
}

export const AgentSecureMessagingBridge = {
  /**
   * Signs and routes an authenticated Stage 7C Ed25519 inter-agent message, enforcing:
   * - Fail-closed Audit & ORACLE ZERO availability
   * - Immediate DELEGATE ZERO status, credential, Ed25519 key & online presence checks
   * - Stage 7C SecureAgentMessageRouter 13-step verification (signature, digest, replay, delegation, Stage 7A)
   * - Real-time event emission (agent.message.sent / received / rejected + security.event)
   */
  async sendSecureMessage(
    store: TrustFabricStore,
    input: SendSecureAgentMessageInput
  ): Promise<SecureAgentMessageDispatchResult> {
    const nowIso = new Date().toISOString();

    const failClosedReason = checkFailClosedSubsystems(store);
    if (failClosedReason) {
      const rec: AgentRuntimeMessageRecord = {
        messageId: `MSG-BLOCKED-${Date.now()}`,
        senderAgentId: input.senderAgentId,
        recipientAgentId: input.recipientAgentId,
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        timestamp: nowIso,
        messageType: input.messageType,
        correlationId: input.correlationId,
        delegationId: input.delegationId ?? null,
        senderKeyId: null,
        contentDigest: null,
        signatureVerified: false,
        routingStatus: 'FAILED_CLOSED',
        decision: 'DENY',
        trustDecision: 'TRUST_VERIFICATION_FAILED',
        oracleEvidenceId: null,
        reason: failClosedReason,
        sanitizedPayloadPreview: buildSanitizedPreview(input.payload),
        ownerActorKey: input.ownerActorKey,
      };
      recordMessageInStore(store, rec);
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          messageType: rec.messageType,
          routingStatus: rec.routingStatus,
          reason: rec.reason,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          category: 'FAIL_CLOSED_EVIDENCE_UNAVAILABLE',
          severity: 'CRITICAL',
          reason: failClosedReason,
        },
      });
      return { delivered: false, record: rec, envelope: null, reason: failClosedReason };
    }

    // Immediate offline/disconnect safety check on sender and recipient
    const senderOffline = isAgentDisconnectedInPresence(store, input.senderAgentId);
    const recipientOffline = isAgentDisconnectedInPresence(store, input.recipientAgentId);
    if (senderOffline || recipientOffline) {
      const reason = senderOffline
        ? `Sender agent '${input.senderAgentId}' is disconnected (${senderOffline}).`
        : `Recipient agent '${input.recipientAgentId}' is disconnected (${recipientOffline}).`;
      const rec: AgentRuntimeMessageRecord = {
        messageId: `MSG-OFFLINE-${Date.now()}`,
        senderAgentId: input.senderAgentId,
        recipientAgentId: input.recipientAgentId,
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        timestamp: nowIso,
        messageType: input.messageType,
        correlationId: input.correlationId,
        delegationId: input.delegationId ?? null,
        senderKeyId: null,
        contentDigest: null,
        signatureVerified: false,
        routingStatus: 'REJECTED',
        decision: 'DENY',
        trustDecision: 'TRUST_REJECTED',
        oracleEvidenceId: null,
        reason,
        sanitizedPayloadPreview: buildSanitizedPreview(input.payload),
        ownerActorKey: input.ownerActorKey,
      };
      recordMessageInStore(store, rec);
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: recipientOffline ? input.recipientAgentId : input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          messageType: rec.messageType,
          routingStatus: 'AGENT_OFFLINE',
          reason,
        },
      });
      return { delivered: false, record: rec, envelope: null, reason };
    }

    // Immediate DELEGATE ZERO status & active credential verification before signing
    const senderAgent = IdentityService.getAgent(store, input.senderAgentId);
    const recipientAgent = IdentityService.getAgent(store, input.recipientAgentId);
    if (!senderAgent || senderAgent.status !== 'ACTIVE' || !recipientAgent || recipientAgent.status !== 'ACTIVE') {
      const reason = !senderAgent || senderAgent.status !== 'ACTIVE'
        ? `Sender agent '${input.senderAgentId}' is not ACTIVE in DELEGATE ZERO (status=${senderAgent?.status ?? 'UNKNOWN'}).`
        : `Recipient agent '${input.recipientAgentId}' is not ACTIVE in DELEGATE ZERO (status=${recipientAgent?.status ?? 'UNKNOWN'}).`;
      if (isRuntimeAgentId(input.senderAgentId)) {
        AgentRealtimeEventBus.syncAgentPresence(store, input.senderAgentId);
      }
      if (isRuntimeAgentId(input.recipientAgentId)) {
        AgentRealtimeEventBus.syncAgentPresence(store, input.recipientAgentId);
      }
      const audit = AuditService.recordAuditEvent(store, {
        request_id: input.taskId,
        event_type: 'AGENT_A2A_REVOKED_OR_INACTIVE_REJECTED',
        agent_id: input.senderAgentId,
        agent_name: senderAgent?.name ?? input.senderAgentId,
        resource_name: input.recipientAgentId,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'PHASE-B-STAGE7C-A2A',
        summary: redactAgentRuntimeText(reason),
        payload: {
          task_id: input.taskId,
          correlation_id: input.correlationId,
          sender_agent_id: input.senderAgentId,
          recipient_agent_id: input.recipientAgentId,
        },
      });
      const oracleIdx = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: audit.id,
        source_digest: audit.sha256_hash,
        request_id: input.taskId,
        agent_id: input.senderAgentId,
        resource_id: input.recipientAgentId,
        audit_record_id: audit.id,
        decision: 'DENY',
        severity: 'CRITICAL',
        provenance_category: input.isSyntheticDemo
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary: redactAgentRuntimeText(reason),
        metadata: {
          correlation_id: input.correlationId,
          task_id: input.taskId,
        },
        is_synthetic_demo: Boolean(input.isSyntheticDemo),
        actor_reference: input.requestedByActor,
      });

      const rec: AgentRuntimeMessageRecord = {
        messageId: `MSG-REVOKED-${Date.now()}`,
        senderAgentId: input.senderAgentId,
        recipientAgentId: input.recipientAgentId,
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        timestamp: nowIso,
        messageType: input.messageType,
        correlationId: input.correlationId,
        delegationId: input.delegationId ?? null,
        senderKeyId: null,
        contentDigest: null,
        signatureVerified: false,
        routingStatus: 'REJECTED',
        decision: 'DENY',
        trustDecision: 'TRUST_REVOKED',
        oracleEvidenceId: oracleIdx.evidence.evidence_id,
        reason,
        sanitizedPayloadPreview: buildSanitizedPreview(input.payload),
        ownerActorKey: input.ownerActorKey,
      };
      recordMessageInStore(store, rec);
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          messageType: rec.messageType,
          routingStatus: rec.routingStatus,
          trustDecision: rec.trustDecision,
          oracleEvidenceId: rec.oracleEvidenceId,
          reason,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          category: 'REVOKED_AGENT_COMMUNICATION_BLOCKED',
          severity: 'CRITICAL',
          senderAgentId: input.senderAgentId,
          recipientAgentId: input.recipientAgentId,
          reason,
          oracleEvidenceId: rec.oracleEvidenceId,
        },
      });
      return { delivered: false, record: rec, envelope: null, reason };
    }

    // Construct canonical signed Stage 7C envelope with explicit task_id & correlation_id
    let envelope: AgentMessageEnvelope;
    try {
      envelope = AgentMessageProtocol.createSignedEnvelope(store, {
        sender_agent_id: input.senderAgentId,
        receiver_agent_id: input.recipientAgentId,
        message_type: input.messageType,
        payload: {
          ...input.payload,
          task_id: input.taskId,
          root_task_id: input.rootTaskId,
          correlation_id: input.correlationId,
        },
        delegation_id: input.delegationId ?? null,
        correlation_id: input.correlationId,
        ttl_seconds: input.ttlSeconds ?? 300,
      });
    } catch (err) {
      const reason =
        err instanceof Error
          ? redactAgentRuntimeText(err.message)
          : 'Failed to sign Stage 7C A2A envelope.';
      const rec: AgentRuntimeMessageRecord = {
        messageId: `MSG-SIGNFAIL-${Date.now()}`,
        senderAgentId: input.senderAgentId,
        recipientAgentId: input.recipientAgentId,
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        timestamp: nowIso,
        messageType: input.messageType,
        correlationId: input.correlationId,
        delegationId: input.delegationId ?? null,
        senderKeyId: null,
        contentDigest: null,
        signatureVerified: false,
        routingStatus: 'REJECTED',
        decision: 'DENY',
        trustDecision: 'TRUST_REVOKED',
        oracleEvidenceId: null,
        reason,
        sanitizedPayloadPreview: buildSanitizedPreview(input.payload),
        ownerActorKey: input.ownerActorKey,
      };
      recordMessageInStore(store, rec);
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          reason,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId: input.taskId,
        rootTaskId: input.rootTaskId,
        agentId: input.senderAgentId,
        correlationId: input.correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          category: 'A2A_SIGNATURE_PROVISION_FAILED',
          severity: 'HIGH',
          reason,
        },
      });
      return { delivered: false, record: rec, envelope: null, reason };
    }

    return this.verifyAndRouteEnvelope(store, {
      envelope,
      taskId: input.taskId,
      rootTaskId: input.rootTaskId,
      requestedByActor: input.requestedByActor,
      requestedByRole: input.requestedByRole,
      ownerActorKey: input.ownerActorKey,
      isSyntheticDemo: input.isSyntheticDemo,
    });
  },

  /**
   * Routes a pre-signed Stage 7C AgentMessageEnvelope through SecureAgentMessageRouter.
   * WebSocket transport NEVER bypasses this verification pipeline.
   */
  async verifyAndRouteEnvelope(
    store: TrustFabricStore,
    input: VerifyAndRouteEnvelopeInput
  ): Promise<SecureAgentMessageDispatchResult> {
    const env = input.envelope;
    const taskId =
      input.taskId ??
      (typeof env.payload?.task_id === 'string' ? env.payload.task_id : null);
    const rootTaskId =
      input.rootTaskId ??
      (typeof env.payload?.root_task_id === 'string'
        ? env.payload.root_task_id
        : taskId);
    const correlationId = env.correlation_id || (rootTaskId ? `COR-${rootTaskId}` : `COR-${env.message_id}`);

    const failClosedReason = checkFailClosedSubsystems(store);
    if (failClosedReason) {
      const rec: AgentRuntimeMessageRecord = {
        messageId: env.message_id,
        senderAgentId: env.sender_agent_id,
        recipientAgentId: env.receiver_agent_id,
        taskId,
        rootTaskId,
        timestamp: env.issued_at,
        messageType: env.message_type,
        correlationId,
        delegationId: env.delegation_id ?? null,
        senderKeyId: env.sender_key_id,
        contentDigest: env.content_digest,
        signatureVerified: false,
        routingStatus: 'FAILED_CLOSED',
        decision: 'DENY',
        trustDecision: 'TRUST_VERIFICATION_FAILED',
        oracleEvidenceId: null,
        reason: failClosedReason,
        sanitizedPayloadPreview: buildSanitizedPreview(env.payload ?? {}),
        ownerActorKey: input.ownerActorKey,
      };
      recordMessageInStore(store, rec);
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId,
        rootTaskId,
        agentId: env.sender_agent_id,
        correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          routingStatus: rec.routingStatus,
          reason: failClosedReason,
        },
      });
      return { delivered: false, record: rec, envelope: env, reason: failClosedReason };
    }

    // Emit sent intent before Stage 7C evaluation
    AgentRealtimeEventBus.emit(store, {
      eventType: 'agent.message.sent',
      taskId,
      rootTaskId,
      agentId: env.sender_agent_id,
      correlationId,
      ownerActorKey: input.ownerActorKey,
      payload: {
        messageId: env.message_id,
        senderAgentId: env.sender_agent_id,
        recipientAgentId: env.receiver_agent_id,
        messageType: env.message_type,
        delegationId: env.delegation_id ?? null,
        senderKeyId: env.sender_key_id,
        contentDigest: env.content_digest,
        sanitizedPayloadPreview: buildSanitizedPreview(env.payload ?? {}),
      },
    });

    const routed = await SecureAgentMessageRouter.routeMessage(store, {
      envelope: env,
      requested_by_actor: input.requestedByActor,
      requested_by_role: input.requestedByRole,
      is_synthetic_demo: input.isSyntheticDemo,
    });

    const delivered =
      routed.routing_record.decision === 'ALLOW' &&
      (routed.routing_record.status === 'DELIVERED' ||
        routed.routing_record.status === 'DELIVERED_WITH_RESTRICTIONS');

    const rec: AgentRuntimeMessageRecord = {
      messageId: env.message_id,
      senderAgentId: env.sender_agent_id,
      recipientAgentId: env.receiver_agent_id,
      taskId,
      rootTaskId,
      timestamp: env.issued_at,
      messageType: env.message_type,
      correlationId,
      delegationId: env.delegation_id ?? null,
      senderKeyId: env.sender_key_id,
      contentDigest: env.content_digest,
      signatureVerified: routed.routing_record.signature_valid,
      routingStatus: routed.routing_record.status,
      decision: routed.routing_record.decision,
      trustDecision: routed.routing_record.trust_decision,
      oracleEvidenceId: routed.routing_record.oracle_evidence_id,
      reason: redactAgentRuntimeText(routed.routing_record.reason),
      sanitizedPayloadPreview: routed.routing_record.sanitized_payload_preview,
      ownerActorKey: input.ownerActorKey,
    };

    recordMessageInStore(store, rec);

    if (delivered) {
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.received',
        taskId,
        rootTaskId,
        agentId: env.receiver_agent_id,
        correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          messageType: rec.messageType,
          signatureVerified: rec.signatureVerified,
          routingStatus: rec.routingStatus,
          trustDecision: rec.trustDecision,
          oracleEvidenceId: rec.oracleEvidenceId,
        },
      });
    } else {
      AgentRealtimeEventBus.emit(store, {
        eventType: 'agent.message.rejected',
        taskId,
        rootTaskId,
        agentId: env.sender_agent_id,
        correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          messageType: rec.messageType,
          signatureVerified: rec.signatureVerified,
          routingStatus: rec.routingStatus,
          trustDecision: rec.trustDecision,
          oracleEvidenceId: rec.oracleEvidenceId,
          reason: rec.reason,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId,
        rootTaskId,
        agentId: env.sender_agent_id,
        correlationId,
        ownerActorKey: input.ownerActorKey,
        payload: {
          category: 'A2A_MESSAGE_REJECTED',
          severity:
            rec.routingStatus === 'REPLAY_BLOCKED' ||
            rec.routingStatus === 'CONFUSED_DEPUTY_BLOCKED' ||
            rec.routingStatus === 'PROMPT_INJECTION_BLOCKED'
              ? 'CRITICAL'
              : 'HIGH',
          messageId: rec.messageId,
          senderAgentId: rec.senderAgentId,
          recipientAgentId: rec.recipientAgentId,
          routingStatus: rec.routingStatus,
          trustDecision: rec.trustDecision,
          oracleEvidenceId: rec.oracleEvidenceId,
          reason: rec.reason,
        },
      });
    }

    return {
      delivered,
      record: rec,
      envelope: env,
      reason: rec.reason,
    };
  },

  listMessagesForViewer(
    store: TrustFabricStore,
    viewer: RealtimeViewerIdentity,
    filters?: {
      taskId?: string | null;
      agentId?: string | null;
      limit?: number;
    }
  ): Array<Omit<AgentRuntimeMessageRecord, 'ownerActorKey'>> {
    if (!hasPermission(viewer.rbacRole, 'agent_runtime:read')) {
      return [];
    }
    const isAdmin = hasPermission(viewer.rbacRole, 'agent_runtime:admin');
    const limit = Math.min(Math.max(filters?.limit ?? 80, 1), 200);

    return store.agentRuntimeMessages
      .filter((m) => {
        if (
          !isAdmin &&
          m.ownerActorKey &&
          m.ownerActorKey !== viewer.actorKey &&
          m.ownerActorKey !== 'system:autonomous-operations'
        ) {
          return false;
        }
        if (filters?.taskId && m.taskId !== filters.taskId && m.rootTaskId !== filters.taskId) {
          return false;
        }
        if (
          filters?.agentId &&
          m.senderAgentId !== filters.agentId &&
          m.recipientAgentId !== filters.agentId
        ) {
          return false;
        }
        return true;
      })
      .slice(0, limit)
      .map(({ ownerActorKey: _owner, ...pub }) => pub);
  },
};
