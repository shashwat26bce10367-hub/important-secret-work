import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import type { TrustFabricStore } from '../../store.ts';
import { AuditService } from '../auditService.ts';
import { PhantomNetService } from '../phantomNetService.ts';
import { SecureToolExecutionGateway } from '../aiSecurity/secureToolExecutionGateway.ts';
import { SecureToolRegistry } from '../aiSecurity/secureToolRegistry.ts';
import { AgentRealtimeEventBus } from './agentRealtimeEventBus.ts';
import type {
  AgentRuntimeActorContext,
  AgentRuntimeDefinition,
  AgentToolInvocationRecord,
} from './agentRuntimeTypes.ts';

function genInvocationId(): string {
  return `TINV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function safePreview(value: unknown, maxLen = 600): string {
  try {
    const raw = typeof value === 'string' ? value : JSON.stringify(value);
    const cleaned = redactSecrets(raw);
    return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}...[TRUNCATED]` : cleaned;
  } catch {
    return '[UNSERIALIZABLE_VALUE]';
  }
}

export interface DispatchAgentToolInput {
  definition: AgentRuntimeDefinition;
  taskId: string;
  stepNumber: number;
  toolId: string;
  toolArguments: Record<string, unknown>;
  justification: string;
  promptContext: string;
  actorContext: AgentRuntimeActorContext;
  approvalId?: string | null;
  timeoutMs?: number;
}

export interface DispatchAgentToolResult {
  allowed: boolean;
  approvalRequired: boolean;
  approvalId: string | null;
  invocation: AgentToolInvocationRecord;
  sanitizedOutput: Record<string, unknown> | null;
  reason: string;
}

export const AgentToolDispatcher = {
  /**
   * Routes EVERY agent tool request strictly through Stage 7B SecureToolExecutionGateway.
   * Enforces agent-level tool allowlist first, then full 15-stage fail-closed gateway execution.
   * AI agents can NEVER bypass the gateway or self-approve high-risk tools.
   */
  async dispatchTool(
    store: TrustFabricStore,
    input: DispatchAgentToolInput
  ): Promise<DispatchAgentToolResult> {
    const startedAt = performance.now();
    const nowIso = new Date().toISOString();
    const invocationId = genInvocationId();
    const normalizedToolId = input.toolId.trim().toUpperCase();
    const argsObj =
      input.toolArguments && typeof input.toolArguments === 'object' && !Array.isArray(input.toolArguments)
        ? input.toolArguments
        : {};
    const argsDigest = sha256Hex(
      canonicalJsonStringify({
        agentId: input.definition.agentId,
        toolId: normalizedToolId,
        arguments: argsObj,
      })
    );
    const redactedArgsPreview = safePreview(argsObj, 240);

    // 1. Server-controlled per-agent tool allowlist enforcement (cannot be overridden by prompt/client)
    if (!input.definition.allowedToolIds.includes(normalizedToolId)) {
      const reason = `Agent '${input.definition.agentId}' (${input.definition.role}) is not authorized to invoke tool '${normalizedToolId}'.`;
      const phantomRec = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `RT-TOOL-BLOCK-${invocationId}`,
        request_id: input.taskId,
        agent_id: input.definition.agentId,
        agent_name: input.definition.name,
        signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
        source_module: 'GATEWAY',
        resource_code: normalizedToolId,
        raw_severity: 'HIGH',
        title: `Unauthorized Tool Access Blocked (${normalizedToolId})`,
        description: reason,
        metadata: {
          defense_pillar: 'UNAUTHORIZED_TOOL_BLOCK',
          tool_id: normalizedToolId,
          invocation_id: invocationId,
          task_id: input.taskId,
          enforcement_layer: 'AGENT_TOOL_ALLOWLIST',
        },
        is_demo_data: false,
      });
      AuditService.recordAuditEvent(store, {
        request_id: input.taskId,
        event_type: `Agent Runtime Tool BLOCKED: ${normalizedToolId}`,
        agent_id: input.definition.agentId,
        agent_name: input.definition.name,
        resource_name: normalizedToolId,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'AGENT-RUNTIME-TOOL-ALLOWLIST',
        summary: reason,
        payload: {
          invocation_id: invocationId,
          tool_id: normalizedToolId,
          phantom_incident_id: phantomRec.incident.incident_id,
          threat_score: phantomRec.riskScore.score,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId: input.taskId,
        agentId: input.definition.agentId,
        ownerActorKey: input.actorContext.actorKey,
        payload: {
          category: 'UNAUTHORIZED_TOOL_BLOCKED',
          pillar: 'UNAUTHORIZED_TOOL_BLOCK',
          toolId: normalizedToolId,
          invocationId,
          severity: 'HIGH',
          summary: `Blocked unauthorized tool '${normalizedToolId}' for '${input.definition.agentId}'`,
          detail: reason,
          incidentId: phantomRec.incident.incident_id,
          riskScore: phantomRec.riskScore.score,
        },
      });
      const invocation: AgentToolInvocationRecord = {
        invocationId,
        stepNumber: input.stepNumber,
        toolId: normalizedToolId,
        argumentsDigest: argsDigest,
        redactedArgumentsPreview: redactedArgsPreview,
        gatewayExecutionId: null,
        status: 'DENIED',
        approvalId: null,
        reason,
        sanitizedOutputPreview: null,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        timestamp: nowIso,
      };
      return {
        allowed: false,
        approvalRequired: false,
        approvalId: null,
        invocation,
        sanitizedOutput: null,
        reason,
      };
    }

    // 2. Verify registered tool exists in static SecureToolRegistry
    const toolDef = SecureToolRegistry.getTool(store, normalizedToolId);
    if (!toolDef) {
      const reason = `Tool '${normalizedToolId}' is not registered in SecureToolRegistry.`;
      const phantomRec = PhantomNetService.recordThreatSignal(store, {
        source_event_id: `RT-TOOL-UNREG-${invocationId}`,
        request_id: input.taskId,
        agent_id: input.definition.agentId,
        agent_name: input.definition.name,
        signal_type: 'REPEATED_UNAUTHORIZED_ACCESS',
        source_module: 'GATEWAY',
        resource_code: normalizedToolId,
        raw_severity: 'HIGH',
        title: `Unregistered Tool Access Blocked (${normalizedToolId})`,
        description: reason,
        metadata: {
          defense_pillar: 'UNAUTHORIZED_TOOL_BLOCK',
          tool_id: normalizedToolId,
          invocation_id: invocationId,
          task_id: input.taskId,
          enforcement_layer: 'SECURE_TOOL_REGISTRY',
        },
        is_demo_data: false,
      });
      AuditService.recordAuditEvent(store, {
        request_id: input.taskId,
        event_type: `Agent Runtime Unregistered Tool BLOCKED: ${normalizedToolId}`,
        agent_id: input.definition.agentId,
        agent_name: input.definition.name,
        resource_name: normalizedToolId,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'SECURE-TOOL-REGISTRY-ALLOWLIST',
        summary: reason,
        payload: {
          invocation_id: invocationId,
          tool_id: normalizedToolId,
          phantom_incident_id: phantomRec.incident.incident_id,
          threat_score: phantomRec.riskScore.score,
        },
      });
      AgentRealtimeEventBus.emit(store, {
        eventType: 'security.event',
        taskId: input.taskId,
        agentId: input.definition.agentId,
        ownerActorKey: input.actorContext.actorKey,
        payload: {
          category: 'UNAUTHORIZED_TOOL_BLOCKED',
          pillar: 'UNAUTHORIZED_TOOL_BLOCK',
          toolId: normalizedToolId,
          invocationId,
          severity: 'HIGH',
          summary: `Blocked unregistered tool '${normalizedToolId}' for '${input.definition.agentId}'`,
          detail: reason,
          incidentId: phantomRec.incident.incident_id,
          riskScore: phantomRec.riskScore.score,
        },
      });
      const invocation: AgentToolInvocationRecord = {
        invocationId,
        stepNumber: input.stepNumber,
        toolId: normalizedToolId,
        argumentsDigest: argsDigest,
        redactedArgumentsPreview: redactedArgsPreview,
        gatewayExecutionId: null,
        status: 'DENIED',
        approvalId: null,
        reason,
        sanitizedOutputPreview: null,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        timestamp: nowIso,
      };
      return {
        allowed: false,
        approvalRequired: false,
        approvalId: null,
        invocation,
        sanitizedOutput: null,
        reason,
      };
    }

    // 3. Retrieve process-local runtime agent credential (never passed to prompts/logs/APIs)
    const agentSecret =
      store.agentRuntimeSecrets.get(input.definition.agentId) ??
      store.demoSandboxSecrets.get(input.definition.agentId) ??
      null;

    const actorHasToolExecute =
      input.actorContext.permissions.includes('ai_security:tools:execute') ||
      input.actorContext.permissions.includes('agent_runtime:execute');

    // 4. Execute through Stage 7B SecureToolExecutionGateway (15-stage fail-closed pipeline)
    const gatewayRecord = await SecureToolExecutionGateway.executeTool(store, {
      agent_id: input.definition.agentId,
      agent_secret: agentSecret,
      tool_id: normalizedToolId,
      arguments: argsObj,
      approval_id: input.approvalId ?? null,
      prompt_context: input.promptContext,
      session_id: input.taskId,
      timeout_ms: Math.min(input.timeoutMs ?? 2500, 4000),
      is_synthetic_demo: false,
      actor: input.actorContext.actor,
      actor_key: input.actorContext.actorKey,
      actor_role: input.actorContext.actorRole,
      tenant_id: input.actorContext.tenantId ?? 'default-tenant',
      actor_has_execute_permission: actorHasToolExecute,
    });

    // 5. Handle human approval requirement (AI can NEVER self-approve)
    if (gatewayRecord.status === 'APPROVAL_REQUIRED') {
      let pendingApprovalId = gatewayRecord.approval_id ?? null;
      if (!pendingApprovalId) {
        try {
          const approvalReq = SecureToolExecutionGateway.createApprovalRequest(store, {
            agent_id: input.definition.agentId,
            tool_id: normalizedToolId,
            arguments: argsObj,
            justification: redactSecrets(
              `Agent task ${input.taskId}: ${input.justification || 'High-risk tool invocation requiring human operator approval.'}`
            ).slice(0, 280),
            is_synthetic_actor: false,
            actor: input.actorContext.actor,
            actor_key: input.actorContext.actorKey,
          });
          pendingApprovalId = approvalReq.approval_id;
        } catch {
          // If arguments failed validation or approval creation failed, still fail closed as APPROVAL_REQUIRED
        }
      }

      const invocation: AgentToolInvocationRecord = {
        invocationId,
        stepNumber: input.stepNumber,
        toolId: normalizedToolId,
        argumentsDigest: argsDigest,
        redactedArgumentsPreview: redactedArgsPreview,
        gatewayExecutionId: gatewayRecord.execution_id,
        status: 'APPROVAL_REQUIRED',
        approvalId: pendingApprovalId,
        reason: redactSecrets(gatewayRecord.reason),
        sanitizedOutputPreview: null,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        timestamp: nowIso,
      };
      return {
        allowed: false,
        approvalRequired: true,
        approvalId: pendingApprovalId,
        invocation,
        sanitizedOutput: null,
        reason: invocation.reason,
      };
    }

    const allowed =
      gatewayRecord.decision === 'ALLOW' && gatewayRecord.status === 'SUCCEEDED';

    const mappedStatus: AgentToolInvocationRecord['status'] = allowed
      ? 'ALLOWED'
      : gatewayRecord.status === 'TIMED_OUT'
      ? 'TIMED_OUT'
      : gatewayRecord.status === 'BLOCKED' ||
        gatewayRecord.status === 'OUTPUT_BLOCKED'
      ? 'BLOCKED'
      : gatewayRecord.status === 'FAILED_SAFE' ||
        gatewayRecord.status === 'CANCELLED'
      ? 'FAILED'
      : 'DENIED';

    const invocation: AgentToolInvocationRecord = {
      invocationId,
      stepNumber: input.stepNumber,
      toolId: normalizedToolId,
      argumentsDigest: argsDigest,
      redactedArgumentsPreview: redactedArgsPreview,
      gatewayExecutionId: gatewayRecord.execution_id,
      status: mappedStatus,
      approvalId: gatewayRecord.approval_id ?? null,
      reason: redactSecrets(gatewayRecord.reason),
      sanitizedOutputPreview:
        allowed && gatewayRecord.sanitized_output
          ? safePreview(gatewayRecord.sanitized_output, 800)
          : null,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
      timestamp: nowIso,
    };

    return {
      allowed,
      approvalRequired: false,
      approvalId: gatewayRecord.approval_id ?? null,
      invocation,
      sanitizedOutput: allowed ? gatewayRecord.sanitized_output : null,
      reason: invocation.reason,
    };
  },
};
