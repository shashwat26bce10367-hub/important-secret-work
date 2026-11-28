import type { TrustFabricStore } from '../../store.ts';
import type {
  CommandCenterTelemetrySnapshot,
  ConsolidatedTaskForensicRecord,
  DecisionChainGateStatus,
  OracleEvidenceType,
  RiskLevelType,
  SecurityDecisionGateResult,
  TaskSecurityDecisionChain,
} from '../../types.ts';
import { hasPermission } from '../../security/rbac.ts';
import { AuditService } from '../auditService.ts';
import { AgentMemoryService } from '../agentMemory/agentMemoryService.ts';
import { resolveAgentRuntimeProvider } from '../agentRuntime/agentExecutionEngine.ts';
import type { RealtimeViewerIdentity } from '../agentRuntime/agentRealtimeEventBus.ts';
import { AgentRuntimeService } from '../agentRuntime/agentRuntimeService.ts';
import { SecureToolRegistry } from '../aiSecurity/secureToolRegistry.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { ProofLoopService } from '../proofloop/proofLoopService.ts';
import { RagService } from '../secureRag/ragService.ts';

function deriveCurrentThreatLevel(store: TrustFabricStore): RiskLevelType {
  const unresolvedIncidents = store.phantomIncidents.filter(
    (inc) => inc.status === 'NEW' || inc.status === 'INVESTIGATING'
  );
  if (unresolvedIncidents.some((inc) => inc.severity === 'CRITICAL')) {
    return 'CRITICAL';
  }
  const hasCriticalThreat = store.phantomThreatEvents.some(
    (ev) => ev.raw_severity === 'CRITICAL'
  );
  const maxRiskScore = store.aiRiskAssessments.reduce(
    (max, r) => Math.max(max, r.riskScore),
    0
  );
  if (hasCriticalThreat || maxRiskScore >= 80) {
    return 'CRITICAL';
  }
  if (
    unresolvedIncidents.some((inc) => inc.severity === 'HIGH') ||
    store.phantomThreatEvents.some((ev) => ev.raw_severity === 'HIGH') ||
    maxRiskScore >= 60
  ) {
    return 'HIGH';
  }
  if (
    unresolvedIncidents.length > 0 ||
    store.phantomThreatEvents.length > 0 ||
    store.aiSecurityEvents.some((ev) => ev.blocked) ||
    maxRiskScore >= 35
  ) {
    return 'MEDIUM';
  }
  return 'LOW';
}

export const UnifiedCommandCenterService = {
  getCommandCenterTelemetry(
    store: TrustFabricStore,
    viewer?: RealtimeViewerIdentity
  ): CommandCenterTelemetrySnapshot {
    const nowIso = new Date().toISOString();
    const runtimeAgents = AgentRuntimeService.listAgents(store);
    const provider = resolveAgentRuntimeProvider();

    const online = runtimeAgents.filter((a) => a.presenceStatus === 'ONLINE').length;
    const busy = runtimeAgents.filter((a) => a.presenceStatus === 'BUSY').length;
    const offline = runtimeAgents.filter((a) => a.presenceStatus === 'OFFLINE').length;
    const suspendedOrRevoked = runtimeAgents.filter(
      (a) => a.presenceStatus === 'SUSPENDED' || a.presenceStatus === 'REVOKED'
    ).length;
    const coordinator = runtimeAgents.find((a) => a.isCoordinator);

    const visibleTasks = viewer
      ? AgentRuntimeService.listTasksForViewer(store, viewer, { limit: 500 })
      : AgentRuntimeService.listTasks(store, { limit: 500 });
    const queueSnap = AgentRuntimeService.getQueueSnapshot(store);

    const activeTasks = visibleTasks.filter(
      (t) =>
        t.status === 'RUNNING' ||
        t.status === 'WAITING_FOR_TOOL' ||
        t.status === 'WAITING_FOR_APPROVAL'
    ).length;
    const queuedTasks = visibleTasks.filter(
      (t) => t.status === 'QUEUED' || t.status === 'PENDING'
    ).length;
    const completedTasks = visibleTasks.filter((t) => t.status === 'COMPLETED').length;
    const failedOrCancelledTasks = visibleTasks.filter(
      (t) => t.status === 'FAILED' || t.status === 'CANCELLED' || t.status === 'TIMED_OUT'
    ).length;
    const subtasksTotal = visibleTasks.reduce(
      (acc, t) => acc + t.subtaskIds.length,
      0
    );

    const a2aAll = store.agentMessageLog;
    const a2aDelivered = a2aAll.filter(
      (m) => m.status === 'DELIVERED' || m.status === 'DELIVERED_WITH_RESTRICTIONS'
    ).length;
    const a2aRejected = a2aAll.filter((m) => m.decision === 'DENY').length;
    const a2aReplayBlocked = a2aAll.filter(
      (m) => m.status === 'REPLAY_BLOCKED'
    ).length;
    const a2aConfusedDeputyBlocked = a2aAll.filter(
      (m) => m.status === 'CONFUSED_DEPUTY_BLOCKED'
    ).length;

    const unresolvedIncidents = store.phantomIncidents.filter(
      (i) => i.status === 'NEW' || i.status === 'INVESTIGATING'
    ).length;
    const containedActions = store.phantomContainmentActions.filter(
      (c) => c.action_type !== 'RELEASE'
    ).length;

    const authAllowed = store.accessRequests.filter((r) => r.decision === 'ALLOW').length;
    const authDenied = store.accessRequests.filter((r) => r.decision === 'DENY').length;

    const dataAllowed = store.dataEvents.filter((d) => d.decision === 'ALLOW').length;
    const dataBlocked = store.dataEvents.filter((d) => d.decision === 'DENY').length;
    const dlpBlocked = store.dlpEvents.filter((d) => !d.allowed).length;

    const toolsRegistered = SecureToolRegistry.listTools(store).length;
    const toolAllowed = store.toolGatewayExecutions.filter(
      (t) => t.decision === 'ALLOW' && t.status === 'SUCCEEDED'
    ).length;
    const toolDenied = store.toolGatewayExecutions.filter(
      (t) => t.decision === 'DENY' || t.status === 'DENIED' || t.status === 'BLOCKED'
    ).length;
    const toolPendingApprovals = store.toolGatewayApprovals.filter(
      (a) => a.status === 'PENDING'
    ).length;

    const aiSecViolations = store.aiSecurityEvents.filter(
      (e) => e.blocked || e.decision === 'BLOCK' || e.decision === 'QUARANTINE'
    ).length;
    const policyViolations = authDenied + dataBlocked + dlpBlocked + aiSecViolations + toolDenied;

    const enforcementExecuted = store.aiRiskEnforcementDecisions.filter(
      (d) => d.executionResult.executed
    ).length;
    const enforcementVerified = store.aiRiskEnforcementDecisions.filter(
      (d) => d.verificationResult?.verified === true
    ).length;

    const memDiag = AgentMemoryService.getDiagnostics(store);
    const ragStatus = RagService.getStatus(store, {
      actor: 'command-center',
      actorKey: viewer?.actorKey ?? 'system:command-center',
      actorRole: viewer?.rbacRole ?? 'SECURITY_ADMIN',
      tenantId: 'default-tenant',
    });
    const ragBlocksCount = store.ragRetrievalLogs.filter(
      (r) =>
        r.decision === 'BLOCK' ||
        r.decision === 'QUARANTINE' ||
        r.blocked_items.length > 0
    ).length;

    const proofHealth = ProofLoopService.getHealth(store);
    const oracleHealth = OracleZeroService.getHealth(store);

    const lastEventTs =
      store.agentRealtimeEvents[store.agentRealtimeEvents.length - 1]?.timestamp ??
      store.auditRecords[store.auditRecords.length - 1]?.created_at ??
      nowIso;

    return {
      generatedAt: nowIso,
      lastUpdatedAt: lastEventTs,
      persistence: {
        scope: store.agentMemoryPersistenceMode,
        firestoreConfigured:
          store.agentMemoryPersistenceMode === 'FIRESTORE_OPERATOR_REST',
        geminiConfigured:
          provider.executionMode === 'LIVE_GEMINI' ||
          provider.executionMode === 'MOCKED_PROVIDER_TEST',
        geminiModel: provider.modelUsed,
        providerReadiness: provider.readiness,
        disclaimer:
          store.agentMemoryPersistenceMode === 'FIRESTORE_OPERATOR_REST'
            ? 'Operator-authenticated Firestore REST sync active for agent memories alongside SHA-256 ledger chains; runtime queue/WS state remains process-local RAM.'
            : 'Process-local RAM persistence (`PROCESS_LOCAL_RAM`) active on Starter Tier. Real backend telemetry & SHA-256 evidence chains verified in-memory.',
      },
      agents: {
        totalRegistered: Math.max(store.agents.length, runtimeAgents.length),
        online,
        busy,
        offline,
        suspendedOrRevoked,
        coordinatorOnline:
          coordinator?.presenceStatus === 'ONLINE' ||
          coordinator?.presenceStatus === 'BUSY',
      },
      tasks: {
        total: visibleTasks.length,
        active: activeTasks,
        queued: Math.max(queuedTasks, queueSnap.queuedCount),
        completed: completedTasks,
        failedOrCancelled: failedOrCancelledTasks,
        subtasksTotal,
      },
      a2aCommunications: {
        totalRouted: a2aAll.length,
        delivered: a2aDelivered,
        rejected: a2aRejected,
        replayBlocked: a2aReplayBlocked,
        confusedDeputyBlocked: a2aConfusedDeputyBlocked,
      },
      securityPosture: {
        currentThreatLevel: deriveCurrentThreatLevel(store),
        threatsDetected: store.phantomThreatEvents.length,
        threatsContained: containedActions,
        activeIncidents: store.phantomIncidents.length,
        unresolvedIncidents,
      },
      identityAndAuth: {
        totalChecks: store.accessRequests.length,
        allowed: authAllowed,
        denied: authDenied,
      },
      dataAndDlp: {
        totalEvents: store.dataEvents.length + store.dlpEvents.length,
        allowed: dataAllowed + store.dlpEvents.filter((d) => d.allowed).length,
        blocked: dataBlocked + dlpBlocked,
        dlpBlocked,
      },
      policiesAndEnforcement: {
        policyViolations,
        enforcementActionsTotal: store.aiRiskEnforcementDecisions.length,
        enforcementExecuted,
        enforcementVerified,
        activeContainments: containedActions,
      },
      tools: {
        registeredTools: toolsRegistered,
        invocationsTotal: store.toolGatewayExecutions.length,
        allowed: toolAllowed,
        denied: toolDenied,
        pendingApprovals: toolPendingApprovals,
      },
      memoryAndRag: {
        activeMemories: memDiag.activeMemories,
        quarantinedMemories: memDiag.quarantinedMemories,
        activeRagDocs: ragStatus.activeDocuments,
        quarantinedRagDocs: ragStatus.quarantinedDocuments,
        ragBlocksCount,
      },
      verificationAndEvidence: {
        proofloopTotal: proofHealth.total_verifications,
        proofloopVerified: proofHealth.verified_count,
        proofloopFailed: proofHealth.failed_count + proofHealth.integrity_error_count,
        proofloopStatus: proofHealth.chain_status,
        oracleEvidenceCount: oracleHealth.total_indexed_evidence,
        oracleLedgerCount: oracleHealth.total_ledger_entries,
        oracleIntegrityStatus: oracleHealth.ledger_status,
        auditRecordCount: store.auditRecords.length,
      },
    };
  },

  getTaskSecurityDecisionChain(
    store: TrustFabricStore,
    taskId: string,
    viewer: RealtimeViewerIdentity
  ):
    | { ok: true; chain: TaskSecurityDecisionChain }
    | { ok: false; statusCode: 403 | 404; error: string } {
    const taskLookup = AgentRuntimeService.getTaskForViewer(store, taskId, viewer);
    if (!taskLookup.ok) {
      return taskLookup;
    }

    const task = taskLookup.task;
    const relatedIds = new Set<string>([
      task.taskId,
      task.rootTaskId,
      task.correlationId,
      ...task.subtaskIds,
    ]);
    const agentIds = new Set<string>([
      task.agentId,
      ...task.subtaskSummaries.map((s) => s.assignedAgentId),
    ]);

    const taskAuditRecords = store.auditRecords.filter(
      (a) =>
        (a.request_id && relatedIds.has(a.request_id)) ||
        task.securityChecks.auditRecordIds.includes(a.id)
    );
    const taskOracleEvidence = store.oracleEvidence.filter(
      (e) =>
        (e.request_id && relatedIds.has(e.request_id)) ||
        task.securityChecks.oracleEvidenceIds.includes(e.evidence_id) ||
        (typeof e.metadata?.task_id === 'string' && relatedIds.has(e.metadata.task_id)) ||
        (typeof e.metadata?.root_task_id === 'string' &&
          relatedIds.has(e.metadata.root_task_id))
    );
    const taskA2aMessages = store.agentRuntimeMessages.filter(
      (m) =>
        (m.taskId && relatedIds.has(m.taskId)) ||
        (m.rootTaskId && relatedIds.has(m.rootTaskId)) ||
        m.correlationId === task.correlationId
    );
    const taskToolIds = new Set(
      task.toolInvocations
        .map((t) => t.gatewayExecutionId)
        .filter((id): id is string => Boolean(id))
    );
    const taskToolExecs = store.toolGatewayExecutions.filter(
      (t) => taskToolIds.has(t.execution_id) || t.request_id === task.taskId
    );
    const taskThreats = store.phantomThreatEvents.filter(
      (t) =>
        (t.request_id && relatedIds.has(t.request_id)) ||
        (agentIds.has(t.agent_id) && Date.parse(t.created_at) >= Date.parse(task.createdAt))
    );
    const taskEnforcement = store.aiRiskEnforcementDecisions.filter(
      (d) =>
        agentIds.has(d.agentId) &&
        Date.parse(d.timestamp) >= Date.parse(task.createdAt)
    );
    const taskProofLoops = store.proofLoopRecords.filter(
      (p) =>
        relatedIds.has(p.request_id) ||
        task.securityChecks.auditRecordIds.includes(
          p.evidence_references.audit_record_id ?? ''
        )
    );

    const gates: SecurityDecisionGateResult[] = [];

    // 1. DELEGATE ZERO Identity & Credentials
    const dzVerified =
      task.securityChecks.delegateZeroIdentityVerified &&
      task.securityChecks.delegateZeroCredentialVerified;
    gates.push({
      gateOrder: 1,
      gateId: 'DELEGATE_ZERO_IDENTITY',
      moduleLabel: 'DELEGATE ZERO',
      stageLabel: 'Identity & Credentials',
      status: dzVerified ? 'PASSED' : 'BLOCKED',
      decision: dzVerified ? 'IDENTITY_AND_CREDENTIAL_VERIFIED' : 'IDENTITY_OR_CREDENTIAL_DENIED',
      summary: dzVerified
        ? `Verified active agent ${task.agentId} and scoped process-local credential before execution.`
        : `Agent ${task.agentId} failed DELEGATE ZERO identity or active credential check.`,
      timestamp: task.startedAt ?? task.createdAt,
      recordIds: [task.agentId],
      evidenceIds: taskOracleEvidence
        .filter((e) => e.source_module === 'DELEGATE_ZERO')
        .map((e) => e.evidence_id),
    });

    // 2. Stage 7A Prompt Injection Boundary
    const s7aDec = task.securityChecks.stage7aPromptInjectionDecision ?? 'NOT_RUN';
    const s7aStatus: DecisionChainGateStatus =
      s7aDec === 'BLOCK' || s7aDec === 'QUARANTINE'
        ? 'BLOCKED'
        : s7aDec === 'REQUIRE_REVIEW'
        ? 'FLAGGED'
        : s7aDec === 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION'
        ? 'ALLOWED_WITH_ISOLATION'
        : s7aDec === 'ALLOW'
        ? 'PASSED'
        : 'NOT_INVOKED';
    gates.push({
      gateOrder: 2,
      gateId: 'STAGE_7A_PROMPT_BOUNDARY',
      moduleLabel: 'Stage 7A',
      stageLabel: 'Prompt & Instruction Trust Boundary',
      status: s7aStatus,
      decision: s7aDec,
      summary:
        s7aStatus === 'BLOCKED'
          ? 'Prompt injection or trust-boundary violation blocked before model reasoning.'
          : s7aStatus === 'NOT_INVOKED'
          ? 'Stage 7A check was not recorded prior to task termination.'
          : `Prompt boundary inspection completed with decision ${s7aDec}.`,
      timestamp: task.startedAt ?? task.createdAt,
      recordIds: task.securityChecks.stage7aAssessmentId
        ? [task.securityChecks.stage7aAssessmentId]
        : [],
      evidenceIds: [],
    });

    // 3. Stage 7D Memory Security
    const memCount = task.securityChecks.retrievedMemoryCount ?? 0;
    const memBlocked = task.securityChecks.memoryOrRagBlockedCount ?? 0;
    const memPersisted = task.securityChecks.persistedMemoryId;
    gates.push({
      gateOrder: 3,
      gateId: 'STAGE_7D_MEMORY_SECURITY',
      moduleLabel: 'Phase C / Stage 7D',
      stageLabel: 'Persistent Memory Security',
      status:
        memBlocked > 0 && memCount === 0
          ? 'FLAGGED'
          : memCount > 0 || memPersisted
          ? 'PASSED'
          : 'NOT_INVOKED',
      decision: memPersisted ? 'RETRIEVED_AND_PERSISTED' : memCount > 0 ? 'RETRIEVED' : 'NONE',
      summary: `Retrieved ${memCount} scoped memory item(s); blocked/filtered=${memBlocked}; persisted=${memPersisted ?? 'none'}.`,
      timestamp: task.updatedAt,
      recordIds: memPersisted ? [memPersisted] : [],
      evidenceIds: [],
    });

    // 4. Stage 7D Secure RAG
    const ragChunks = task.securityChecks.retrievedRagChunkCount ?? 0;
    const citationsCount = task.securityChecks.citationsCount ?? 0;
    gates.push({
      gateOrder: 4,
      gateId: 'STAGE_7D_SECURE_RAG',
      moduleLabel: 'Phase C / Stage 7D',
      stageLabel: 'Secure Knowledge Retrieval (RAG)',
      status:
        ragChunks > 0
          ? 'PASSED'
          : memBlocked > 0
          ? 'BLOCKED'
          : 'NOT_INVOKED',
      decision:
        ragChunks > 0
          ? `VERIFIED_CITATIONS_${citationsCount}`
          : memBlocked > 0
          ? 'POISONED_OR_UNAUTHORIZED_BLOCKED'
          : 'NO_RAG_CHUNKS_USED',
      summary: `Retrieved ${ragChunks} trusted knowledge chunk(s) with ${citationsCount} verifiable SHA-256 citation(s).`,
      timestamp: task.updatedAt,
      recordIds: [],
      evidenceIds: [],
    });

    // 5. Stage 7B Tool Gateway
    const toolsEval = task.securityChecks.stage7bToolsEvaluated;
    const toolsDenied = task.securityChecks.stage7bToolsDenied;
    const toolPending = task.pendingApprovalId !== null;
    const toolStatus: DecisionChainGateStatus = toolPending
      ? 'PENDING_APPROVAL'
      : toolsDenied > 0
      ? 'BLOCKED'
      : toolsEval > 0
      ? 'PASSED'
      : 'NOT_INVOKED';
    gates.push({
      gateOrder: 5,
      gateId: 'STAGE_7B_TOOL_GATEWAY',
      moduleLabel: 'Stage 7B',
      stageLabel: 'Secure Tool Execution Gateway',
      status: toolStatus,
      decision: toolPending
        ? 'APPROVAL_REQUIRED'
        : toolsDenied > 0
        ? 'TOOL_DENIED_OR_BLOCKED'
        : toolsEval > 0
        ? 'ALL_TOOLS_AUTHORIZED'
        : 'NO_TOOLS_INVOKED',
      summary:
        toolsEval > 0
          ? `Evaluated ${toolsEval} tool invocation(s): allowed=${task.securityChecks.stage7bToolsAllowed}, denied=${toolsDenied}.`
          : 'Task completed reasoning without invoking external gateway tools.',
      timestamp:
        task.toolInvocations[task.toolInvocations.length - 1]?.timestamp ?? null,
      recordIds: taskToolExecs.map((t) => t.execution_id),
      evidenceIds: taskToolExecs
        .map((t) => t.oracle_evidence_id)
        .filter((id): id is string => Boolean(id)),
    });

    // 6. Stage 7C Signed A2A
    const a2aCount = taskA2aMessages.length;
    const a2aRejectedCount = taskA2aMessages.filter((m) => m.decision === 'DENY').length;
    gates.push({
      gateOrder: 6,
      gateId: 'STAGE_7C_SIGNED_A2A',
      moduleLabel: 'Stage 7C / Phase B',
      stageLabel: 'Cryptographic A2A Messaging & Delegation',
      status:
        a2aRejectedCount > 0
          ? 'BLOCKED'
          : a2aCount > 0
          ? 'PASSED'
          : 'NOT_INVOKED',
      decision:
        a2aRejectedCount > 0
          ? 'A2A_MESSAGE_REJECTED'
          : a2aCount > 0
          ? 'ED25519_VERIFIED'
          : 'SINGLE_AGENT_EXECUTION',
      summary:
        a2aCount > 0
          ? `${a2aCount} signed A2A envelope(s) routed (${a2aCount - a2aRejectedCount} verified, ${a2aRejectedCount} rejected).`
          : 'No cross-agent delegation messages required for this task.',
      timestamp: taskA2aMessages[taskA2aMessages.length - 1]?.timestamp ?? null,
      recordIds: taskA2aMessages.map((m) => m.messageId),
      evidenceIds: taskA2aMessages
        .map((m) => m.oracleEvidenceId)
        .filter((id): id is string => Boolean(id)),
    });

    // 7. DATASHADOW / Stage 7D DLP
    const dlpDec = task.securityChecks.stage7dDlpDecision ?? 'NOT_RUN';
    gates.push({
      gateOrder: 7,
      gateId: 'DATASHADOW_DLP',
      moduleLabel: 'DATASHADOW + 7D DLP',
      stageLabel: 'Data Classification & Output Redaction',
      status:
        dlpDec === 'BLOCK' || dlpDec === 'DENY'
          ? 'BLOCKED'
          : dlpDec === 'ALLOW' || dlpDec === 'ALLOW_WITH_REDACTION'
          ? 'PASSED'
          : 'NOT_INVOKED',
      decision: dlpDec,
      summary: `Output & secrets sanitizer evaluated output (${dlpDec}); secretsRedacted=${String(
        task.securityChecks.secretsRedacted
      )}.`,
      timestamp: task.completedAt ?? task.updatedAt,
      recordIds: task.securityChecks.stage7dDlpEventId
        ? [task.securityChecks.stage7dDlpEventId]
        : [],
      evidenceIds: [],
    });

    // 8. PHANTOMNET Threat Signals
    gates.push({
      gateOrder: 8,
      gateId: 'PHANTOMNET_THREAT',
      moduleLabel: 'PHANTOMNET',
      stageLabel: 'Threat Detection & Deception',
      status: taskThreats.length > 0 ? 'FLAGGED' : 'PASSED',
      decision:
        taskThreats.length > 0
          ? `THREAT_SIGNALS_${taskThreats.length}`
          : 'NO_THREATS_DETECTED',
      summary:
        taskThreats.length > 0
          ? `${taskThreats.length} threat signal(s) triggered on correlated task/agent context.`
          : 'No PHANTOMNET deception traps or threat signals triggered during task.',
      timestamp: taskThreats[taskThreats.length - 1]?.created_at ?? null,
      recordIds: taskThreats.map((t) => t.event_id),
      evidenceIds: [],
    });

    // 9. Stage 7F Risk & Enforcement
    const startRisk = task.securityChecks.stage7fRiskScoreAtStart;
    const latestEnf = taskEnforcement[taskEnforcement.length - 1];
    gates.push({
      gateOrder: 9,
      gateId: 'STAGE_7F_RISK_ENFORCEMENT',
      moduleLabel: 'Stage 7F',
      stageLabel: 'Unified Risk & Deterministic Enforcement',
      status: latestEnf
        ? latestEnf.executionResult.executed
          ? 'BLOCKED'
          : 'FLAGGED'
        : startRisk !== null && startRisk >= 60
        ? 'FLAGGED'
        : 'PASSED',
      decision: latestEnf
        ? latestEnf.selectedAction
        : startRisk !== null
        ? `RISK_SCORE_${startRisk}`
        : 'BASELINE_LOW_RISK',
      summary: latestEnf
        ? `Stage 7F enforcement ${latestEnf.selectedAction} (${latestEnf.executionResult.status}) applied.`
        : `Pre-execution Stage 7F risk score=${startRisk ?? 0}/100.`,
      timestamp: latestEnf?.timestamp ?? task.startedAt,
      recordIds: taskEnforcement.map((e) => e.decisionId),
      evidenceIds: taskEnforcement
        .map((e) => e.evidenceReferences.oracleEvidenceId)
        .filter((id): id is string => Boolean(id)),
    });

    // 10. PROOFLOOP & ORACLE ZERO
    const evidenceOk = task.securityChecks.evidenceIntegrityVerified && taskOracleEvidence.length > 0;
    gates.push({
      gateOrder: 10,
      gateId: 'PROOFLOOP_ORACLE_ZERO',
      moduleLabel: 'PROOFLOOP + ORACLE ZERO',
      stageLabel: 'Cryptographic Verification & Immutable Audit',
      status: evidenceOk ? 'PASSED' : task.status === 'COMPLETED' ? 'DEGRADED' : 'NOT_INVOKED',
      decision: evidenceOk ? 'EVIDENCE_SEALED_AND_VERIFIED' : 'PENDING_OR_DEGRADED',
      summary: `Linked ${taskAuditRecords.length} Audit record(s), ${taskProofLoops.length} PROOFLOOP check(s), and ${taskOracleEvidence.length} ORACLE ZERO record(s).`,
      timestamp: task.completedAt ?? task.updatedAt,
      recordIds: [
        ...taskAuditRecords.map((a) => a.id),
        ...taskProofLoops.map((p) => p.verification_id),
      ],
      evidenceIds: taskOracleEvidence.map((e) => e.evidence_id),
    });

    const anyBlocked = gates.some((g) => g.status === 'BLOCKED');
    const anyPending = gates.some((g) => g.status === 'PENDING_APPROVAL');
    const anyDegraded = gates.some((g) => g.status === 'DEGRADED');
    const overallVerdict = anyBlocked
      ? 'BLOCKED_OR_CONTAINED'
      : anyPending
      ? 'PENDING_REVIEW'
      : anyDegraded
      ? 'DEGRADED'
      : 'VERIFIED_SECURE';

    return {
      ok: true,
      chain: {
        taskId: task.taskId,
        rootTaskId: task.rootTaskId,
        correlationId: task.correlationId,
        agentId: task.agentId,
        agentName: task.agentName,
        taskStatus: task.status,
        objectivePreview: task.objective.slice(0, 160),
        createdAt: task.createdAt,
        updatedAt: task.updatedAt,
        overallVerdict,
        gates,
        subtaskCount: task.subtaskIds.length,
        linkedOracleEvidenceCount: taskOracleEvidence.length,
        linkedProofLoopCount: taskProofLoops.length,
      },
    };
  },

  getConsolidatedTaskForensics(
    store: TrustFabricStore,
    filters: {
      task_id?: string | null;
      agent_id?: string | null;
      from_timestamp?: string | null;
      to_timestamp?: string | null;
      evidence_type?: OracleEvidenceType | null;
      severity?: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null;
      limit?: number;
    },
    viewer?: RealtimeViewerIdentity
  ):
    | { ok: true; record: ConsolidatedTaskForensicRecord }
    | { ok: false; statusCode: 403 | 404; error: string } {
    const taskId = filters.task_id?.trim() || null;
    const agentId = filters.agent_id?.trim() || null;
    const fromMs = filters.from_timestamp ? Date.parse(filters.from_timestamp) : NaN;
    const toMs = filters.to_timestamp ? Date.parse(filters.to_timestamp) : NaN;
    const limit = Math.min(Math.max(filters.limit ?? 100, 1), 300);

    const relatedTaskIds = new Set<string>();
    if (taskId) {
      relatedTaskIds.add(taskId);
      const taskRec = store.agentRuntimeTasks.find(
        (t) => t.taskId === taskId || t.rootTaskId === taskId || t.correlationId === taskId
      );
      if (taskRec && viewer && !hasPermission(viewer.rbacRole, 'agent_runtime:admin')) {
        if (taskRec.requestedByActorKey !== viewer.actorKey) {
          return {
            ok: false,
            statusCode: 403,
            error: `Access denied: forensic records for task '${taskId}' belong to another operator.`,
          };
        }
      }
      if (taskRec) {
        relatedTaskIds.add(taskRec.taskId);
        relatedTaskIds.add(taskRec.rootTaskId);
        relatedTaskIds.add(taskRec.correlationId);
        for (const sid of taskRec.subtaskIds) {
          relatedTaskIds.add(sid);
        }
      }
    }

    const inTimeWindow = (iso: string): boolean => {
      const ms = Date.parse(iso);
      if (!Number.isFinite(ms)) return true;
      if (Number.isFinite(fromMs) && ms < fromMs) return false;
      if (Number.isFinite(toMs) && ms > toMs) return false;
      return true;
    };

    const matchesTaskOrAgent = (
      recAgentId: string | null | undefined,
      recIds: Array<string | null | undefined>
    ): boolean => {
      if (agentId && recAgentId !== agentId) return false;
      if (taskId) {
        return recIds.some((id) => Boolean(id && relatedTaskIds.has(id)));
      }
      return true;
    };

    const oracleSearch = OracleZeroService.repository.listEvidence(store, {
      task_id: taskId,
      agent_id: agentId,
      from_timestamp: filters.from_timestamp ?? null,
      to_timestamp: filters.to_timestamp ?? null,
      evidence_type: filters.evidence_type ?? null,
      severity: filters.severity ?? null,
      limit,
    });

    const auditRecords = store.auditRecords
      .filter(
        (a) =>
          inTimeWindow(a.created_at) &&
          (!filters.severity ||
            a.severity === filters.severity ||
            (filters.severity === 'HIGH' && a.severity === 'WARNING')) &&
          matchesTaskOrAgent(a.agent_id, [
            a.request_id,
            typeof a.payload?.task_id === 'string' ? a.payload.task_id : null,
            typeof a.payload?.root_task_id === 'string' ? a.payload.root_task_id : null,
          ])
      )
      .slice(-limit)
      .reverse()
      .map((a) => ({
        id: a.id,
        timestamp: a.created_at,
        request_id: a.request_id ?? '',
        event_type: a.event_type,
        agent_id: a.agent_id,
        decision: a.decision,
        severity: a.severity,
        summary: a.summary,
        sha256_hash: a.sha256_hash,
      }));

    const a2aMessages = store.agentMessageLog
      .filter(
        (m) =>
          inTimeWindow(m.processed_at) &&
          (!agentId || m.sender_agent_id === agentId || m.receiver_agent_id === agentId) &&
          (!taskId || relatedTaskIds.has(m.correlation_id) || relatedTaskIds.has(m.message_id))
      )
      .slice(-limit)
      .reverse()
      .map((m) => ({
        messageId: m.message_id,
        senderAgentId: m.sender_agent_id,
        receiverAgentId: m.receiver_agent_id,
        routingStatus: m.status,
        decision: m.decision,
        trustDecision: m.trust_decision,
        signatureVerified: m.signature_valid,
        timestamp: m.processed_at,
        oracleEvidenceId: m.oracle_evidence_id,
      }));

    const toolExecutions = store.toolGatewayExecutions
      .filter(
        (t) =>
          inTimeWindow(t.created_at) &&
          matchesTaskOrAgent(t.agent_id, [t.request_id, t.execution_id])
      )
      .slice(-limit)
      .reverse()
      .map((t) => ({
        executionId: t.execution_id,
        toolId: t.tool_id,
        agentId: t.agent_id,
        status: t.status,
        decision: t.decision,
        reason: t.reason,
        timestamp: t.created_at,
        oracleEvidenceId: t.oracle_evidence_id,
      }));

    const toolApprovals = store.toolGatewayApprovals
      .filter(
        (a) =>
          inTimeWindow(a.created_at) &&
          (!agentId || a.agent_id === agentId) &&
          (!taskId || relatedTaskIds.has(a.approval_id))
      )
      .slice(-limit)
      .reverse()
      .map((a) => ({
        approvalId: a.approval_id,
        toolId: a.tool_id,
        agentId: a.agent_id,
        status: a.status,
        requestedBy: a.requested_by_actor,
        approvedBy: a.approver_actor,
        requestedAt: a.created_at,
      }));

    const ragRetrievals = store.ragRetrievalLogs
      .filter(
        (r) =>
          inTimeWindow(r.checked_at) &&
          matchesTaskOrAgent(r.agent_id, [r.retrieval_id, r.request_id])
      )
      .slice(-limit)
      .reverse()
      .map((r) => ({
        retrievalId: r.retrieval_id,
        agentId: r.agent_id,
        decision: r.decision,
        hitsCount: r.verified_chunks.length,
        blockedCount: r.blocked_items.length,
        timestamp: r.checked_at,
        oracleEvidenceId: r.oracle_evidence_id,
      }));

    const memoryEvents = store.aiMemoryAccessLog
      .filter(
        (m) =>
          inTimeWindow(m.checked_at) &&
          matchesTaskOrAgent(m.requester_agent_id, [m.memory_id, m.audit_record_id])
      )
      .slice(-limit)
      .reverse()
      .map((m) => ({
        accessId: m.audit_record_id ?? m.memory_id,
        agentId: m.requester_agent_id ?? 'OPERATOR',
        action: m.action,
        decision: m.decision,
        reason: m.reason,
        timestamp: m.checked_at,
        oracleEvidenceId: m.oracle_evidence_id,
      }));

    const aiSecurityEvents = store.aiSecurityEvents
      .filter(
        (e) =>
          inTimeWindow(e.created_at) &&
          (!filters.severity || e.risk_level === filters.severity) &&
          matchesTaskOrAgent(e.agent_id, [e.session_id, e.event_id, e.assessment_id])
      )
      .slice(-limit)
      .reverse()
      .map((e) => ({
        eventId: e.event_id,
        agentId: e.agent_id,
        decision: e.decision,
        riskScore: e.risk_score,
        primaryCategory: e.primary_category,
        timestamp: e.created_at,
        oracleEvidenceId: e.oracle_evidence_id,
      }));

    const threatEvents = store.phantomThreatEvents
      .filter(
        (t) =>
          inTimeWindow(t.created_at) &&
          (!filters.severity || t.raw_severity === filters.severity) &&
          matchesTaskOrAgent(t.agent_id, [t.request_id, t.source_event_id, t.event_id])
      )
      .slice(-limit)
      .reverse()
      .map((t) => ({
        eventId: t.event_id,
        agentId: t.agent_id,
        signalType: t.signal_type,
        severity: t.raw_severity,
        title: t.title,
        timestamp: t.created_at,
      }));

    const enforcementDecisions = store.aiRiskEnforcementDecisions
      .filter(
        (d) =>
          inTimeWindow(d.timestamp) &&
          matchesTaskOrAgent(d.agentId, [d.decisionId, d.riskAssessmentId])
      )
      .slice(-limit)
      .reverse()
      .map((d) => ({
        decisionId: d.decisionId,
        agentId: d.agentId,
        selectedAction: d.selectedAction,
        executionStatus: d.executionResult.status,
        verified: d.verificationResult?.verified ?? null,
        timestamp: d.timestamp,
        oracleEvidenceId: d.evidenceReferences.oracleEvidenceId,
      }));

    const proofLoopRecords = store.proofLoopRecords
      .filter(
        (p) =>
          inTimeWindow(p.verification_timestamp) &&
          matchesTaskOrAgent(p.agent_id, [p.request_id, p.verification_id])
      )
      .slice(-limit)
      .reverse()
      .map((p) => ({
        verificationId: p.verification_id,
        requestId: p.request_id,
        agentId: p.agent_id,
        verificationStatus: p.verification_status,
        overallVerified: p.verification_status === 'VERIFIED',
        timestamp: p.verification_timestamp,
      }));

    const oracleIntegrity = OracleZeroService.integrity.verifyFullLedger(store, {
      recordIncidents: false,
    });
    const auditIntegrity = AuditService.verifyAuditChain(store);

    const totalCorrelated =
      oracleSearch.items.length +
      auditRecords.length +
      a2aMessages.length +
      toolExecutions.length +
      toolApprovals.length +
      ragRetrievals.length +
      memoryEvents.length +
      aiSecurityEvents.length +
      threatEvents.length +
      enforcementDecisions.length +
      proofLoopRecords.length;

    return {
      ok: true,
      record: {
        generatedAt: new Date().toISOString(),
        filters: {
          task_id: taskId,
          agent_id: agentId,
          from_timestamp: filters.from_timestamp ?? null,
          to_timestamp: filters.to_timestamp ?? null,
          evidence_type: filters.evidence_type ?? null,
          severity: filters.severity ?? null,
        },
        summary: {
          totalCorrelatedRecords: totalCorrelated,
          oracleEvidenceCount: oracleSearch.items.length,
          auditRecordCount: auditRecords.length,
          a2aMessageCount: a2aMessages.length,
          toolExecutionCount: toolExecutions.length,
          toolApprovalCount: toolApprovals.length,
          ragRetrievalCount: ragRetrievals.length,
          memoryAccessCount: memoryEvents.length,
          aiSecurityEventCount: aiSecurityEvents.length,
          threatEventCount: threatEvents.length,
          enforcementDecisionCount: enforcementDecisions.length,
          proofLoopRecordCount: proofLoopRecords.length,
        },
        chainVerification: {
          oracleLedgerStatus: oracleIntegrity.status,
          oracleChainValid: oracleIntegrity.valid,
          auditChainValid: auditIntegrity.valid,
          ledgerTipHash: OracleZeroService.ledger.latestLedgerHash(store),
          checkedAt: oracleIntegrity.checked_at,
        },
        oracleEvidence: oracleSearch.items,
        auditRecords,
        a2aMessages,
        toolExecutions,
        toolApprovals,
        ragRetrievals,
        memoryEvents,
        aiSecurityEvents,
        threatEvents,
        enforcementDecisions,
        proofLoopRecords,
      },
    };
  },
};
