import http from 'node:http';
import request from 'supertest';
import { WebSocket } from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { setMemoryRepositoryTransportForTests } from '../server/services/agentMemory/memoryRepository.ts';
import { setAgentRuntimeGeminiClientFactoryForTests } from '../server/services/agentRuntime/agentExecutionEngine.ts';
import {
  AGENT_RUNTIME_WS_PATH,
  attachAgentRealtimeWebSocketServer,
  type AgentRealtimeWebSocketHandle,
} from '../server/services/agentRuntime/agentRealtimeWebSocketServer.ts';
import { AgentRuntimeService } from '../server/services/agentRuntime/agentRuntimeService.ts';
import type { AgentRuntimeGeminiClientLike } from '../server/services/agentRuntime/agentRuntimeTypes.ts';
import { setMaxConcurrentAgentTasksForTests } from '../server/services/agentRuntime/agentTaskRegistry.ts';
import { setTaskQueueLimitsForTests } from '../server/services/agentRuntime/agentTaskQueue.ts';
import { AgentCryptographicIdentityService } from '../server/services/aiSecurity/agentCryptographicIdentity.ts';
import { setRagEmbeddingClientForTests } from '../server/services/secureRag/embeddingService.ts';
import type { TrustFabricStore } from '../server/store.ts';

const TEST_TOKENS: Record<
  string,
  {
    uid: string;
    email: string;
    email_verified: boolean;
    role: string;
    name: string;
  }
> = {
  'tok-viewer-pd': {
    uid: 'uid-viewer-pd',
    email: 'viewer-pd@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Phase D Viewer',
  },
  'tok-auditor-pd': {
    uid: 'uid-auditor-pd',
    email: 'auditor-pd@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Phase D Auditor',
  },
  'tok-analyst-a-pd': {
    uid: 'uid-analyst-a-pd',
    email: 'analyst-a-pd@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Phase D Analyst A',
  },
  'tok-analyst-b-pd': {
    uid: 'uid-analyst-b-pd',
    email: 'analyst-b-pd@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Phase D Analyst B',
  },
  'tok-secadmin-pd': {
    uid: 'uid-secadmin-pd',
    email: 'secadmin-pd@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Phase D Security Admin',
  },
};

function makeFinalAnswerJson(summary: string): string {
  return JSON.stringify({
    action: 'FINAL_ANSWER',
    thoughtSummary: 'Completed Phase D verification analysis.',
    finalOutput: {
      summary,
      reasoningSummary: 'Analyzed authorized TRUSTFABRIC runtime state.',
      findings: [
        {
          title: 'Phase D Verified Finding',
          severity: 'MEDIUM',
          detail: summary,
          evidenceRefs: ['PHASE-D-EVIDENCE-01'],
        },
      ],
      recommendations: ['Keep all 10 TrustFabric security gates enforced.'],
      conflictsDetected: [],
      confidence: 'HIGH',
      dataScopeNotice: 'Authorized Phase D test scope.',
      limitations: [],
    },
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface TestServerHarness {
  app: ReturnType<typeof createSecurityApiApp>['app'];
  store: TrustFabricStore;
  server: http.Server;
  wsHandle: AgentRealtimeWebSocketHandle;
  wsUrl: string;
  openSockets: Set<WebSocket>;
  close: () => Promise<void>;
}

async function createTestHarness(): Promise<TestServerHarness> {
  const { app, store } = createSecurityApiApp({ seed: true });
  const server = http.createServer(app);
  const wsHandle = attachAgentRealtimeWebSocketServer(server, store);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind ephemeral port for Phase D test harness.');
  }
  const wsUrl = `ws://127.0.0.1:${addr.port}${AGENT_RUNTIME_WS_PATH}`;
  const openSockets = new Set<WebSocket>();

  const close = async () => {
    for (const sock of Array.from(openSockets)) {
      try {
        if (sock.readyState === WebSocket.OPEN || sock.readyState === WebSocket.CONNECTING) {
          sock.terminate();
        }
      } catch {
        // ignore cleanup error
      }
    }
    openSockets.clear();
    AgentRuntimeService.shutdownRuntime(store);
    await wsHandle.shutdown();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };

  return { app, store, server, wsHandle, wsUrl, openSockets, close };
}

function connectWsAndWaitAuth(
  harness: TestServerHarness,
  token: string,
  sinceSequence?: number
): Promise<{ ws: WebSocket; authOk: Record<string, unknown>; messages: Record<string, unknown>[] }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(harness.wsUrl);
    harness.openSockets.add(ws);
    const messages: Record<string, unknown>[] = [];
    const timer = setTimeout(() => {
      reject(new Error('WS auth timeout'));
    }, 4000);

    ws.on('open', () => {
      ws.send(
        JSON.stringify({
          type: 'auth',
          token,
          ...(typeof sinceSequence === 'number' ? { sinceSequence } : {}),
        })
      );
    });

    ws.on('message', (data) => {
      const parsed = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
      messages.push(parsed);
      if (parsed.type === 'auth.ok') {
        clearTimeout(timer);
        resolve({ ws, authOk: parsed, messages });
      }
    });

    ws.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

describe('Phase D — Unified Security Command Center, Decision Chain, Forensics & Hackathon Suite', () => {
  let harness: TestServerHarness | null = null;

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setMemoryRepositoryTransportForTests(null);
    setRagEmbeddingClientForTests(null);
    setMaxConcurrentAgentTasksForTests(4);
    setTaskQueueLimitsForTests({ perAgentMaxConcurrent: 4, coordinatorMaxConcurrent: 2 });
    setFirebaseTokenVerifierForTests(async (token) => {
      const entry = TEST_TOKENS[token];
      if (!entry) throw new Error('Invalid test Firebase ID token');
      return {
        uid: entry.uid,
        email: entry.email,
        email_verified: entry.email_verified,
        name: entry.name,
        role: entry.role,
      } as never;
    });

    const deterministicClient: AgentRuntimeGeminiClientLike = {
      models: {
        generateContent: async (params) => {
          const prompt = String(params.contents || '');
          if (prompt.includes('Return strictly valid JSON: { planSummary, subtasks:')) {
            return {
              text: JSON.stringify({
                planSummary:
                  'Delegate security verification to Security Agent and audit digest to Ops Agent.',
                subtasks: [
                  {
                    stepId: 'STEP-SEC',
                    dependsOn: [],
                    targetAgentId: 'AGT-SEC-001',
                    objective: 'Inspect current security alerts and prompt safety telemetry.',
                    taskCategory: 'SECURITY_TRIAGE',
                    rationale: 'Verify threat telemetry before operations review.',
                  },
                  {
                    stepId: 'STEP-OPS',
                    dependsOn: ['STEP-SEC'],
                    targetAgentId: 'AGT-OPS-001',
                    objective: 'Inspect operations service telemetry after security review.',
                    taskCategory: 'OPERATIONS_DIAGNOSIS',
                    rationale: 'Confirm system health and ledger status.',
                  },
                ],
                directAnswerIfNoSubtasks: null,
                awaitingInputPrompt: null,
              }),
            };
          }
          if (prompt.includes('Synthesize the verified specialist agent results below')) {
            return {
              text: JSON.stringify({
                summary: 'Coordinator synthesized specialist findings across security and operations.',
                reasoningSummary: 'Verified specialist outputs across Zero Trust gates.',
                findings: [
                  {
                    title: 'Phase D Coordinated Synthesis',
                    severity: 'MEDIUM',
                    detail: 'Security and operations specialists completed cleanly.',
                    evidenceRefs: ['PHASE-D-SYNTH-01'],
                  },
                ],
                recommendations: ['Maintain all 10 TrustFabric security gates.'],
                conflictsDetected: [],
                confidence: 'HIGH',
                dataScopeNotice: 'Authorized Phase D test scope.',
                limitations: [],
              }),
            };
          }
          return {
            text: makeFinalAnswerJson('Phase D grounded multi-agent execution output.'),
          };
        },
      },
    };
    setAgentRuntimeGeminiClientFactoryForTests(() => deterministicClient);
  });

  afterEach(async () => {
    if (harness) {
      await harness.close();
      harness = null;
    }
    setAgentRuntimeGeminiClientFactoryForTests(null);
    setMemoryRepositoryTransportForTests(null);
    setRagEmbeddingClientForTests(null);
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(null);
  });

  it('executes Coordinator task across real gates and returns unified Command Center telemetry + 10-gate Task Decision Chain + correlated ORACLE forensics', async () => {
    harness = await createTestHarness();

    // 1. Ingest a verified knowledge document for Secure RAG ground-truth
    const ragRes = await request(harness.app)
      .post('/api/v1/agent-runtime/rag/documents')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({
        title: 'Phase D Zero Trust Operations Standard',
        content: 'All multi-agent tasks pass DELEGATE ZERO, Stage 7A prompt boundaries, Stage 7C Ed25519 A2A signing, PROOFLOOP verification, and ORACLE ZERO ledger indexing.',
        source_origin: 'POLICY_DOC',
        classification: 'INTERNAL',
      });
    expect(ragRes.status).toBe(201);

    // 2. Execute Coordinator multi-agent task synchronously for deterministic verification
    const taskRes = await request(harness.app)
      .post('/api/v1/agent-runtime/tasks')
      .set('Authorization', 'Bearer tok-analyst-a-pd')
      .send({
        agent_id: 'AGT-COORD-001',
        objective: 'Investigate current security posture and operations health with Zero Trust verification.',
        auto_start: true,
      });
    expect(taskRes.status).toBe(201);
    const task = taskRes.body.task;
    expect(task.status).toBe('COMPLETED');
    expect(task.subtaskIds.length).toBeGreaterThanOrEqual(2);

    // 3. Verify GET /api/v1/intelligence/command-center returns live unified counts & persistence metadata
    const ccRes = await request(harness.app)
      .get('/api/v1/intelligence/command-center')
      .set('Authorization', 'Bearer tok-analyst-a-pd');
    expect(ccRes.status).toBe(200);
    expect(ccRes.body.agents.totalRegistered).toBeGreaterThanOrEqual(5);
    expect(ccRes.body.agents.coordinatorOnline).toBe(true);
    expect(ccRes.body.tasks.completed).toBeGreaterThanOrEqual(1);
    expect(ccRes.body.a2aCommunications.totalRouted).toBeGreaterThanOrEqual(2);
    expect(ccRes.body.verificationAndEvidence.oracleEvidenceCount).toBeGreaterThan(0);
    expect(ccRes.body.persistence.scope).toBe('PROCESS_LOCAL_RAM');
    expect(ccRes.body.lastUpdatedAt).toBeTruthy();

    // 4. Verify 10-gate Task Security Decision Chain for the executed task
    const chainRes = await request(harness.app)
      .get(`/api/v1/intelligence/tasks/${task.taskId}/decision-chain`)
      .set('Authorization', 'Bearer tok-analyst-a-pd');
    expect(chainRes.status).toBe(200);
    expect(chainRes.body.taskId).toBe(task.taskId);
    expect(chainRes.body.gates).toHaveLength(10);
    expect(chainRes.body.gates.map((g: { gateId: string }) => g.gateId)).toEqual([
      'DELEGATE_ZERO_IDENTITY',
      'STAGE_7A_PROMPT_BOUNDARY',
      'STAGE_7D_MEMORY_SECURITY',
      'STAGE_7D_SECURE_RAG',
      'STAGE_7B_TOOL_GATEWAY',
      'STAGE_7C_SIGNED_A2A',
      'DATASHADOW_DLP',
      'PHANTOMNET_THREAT',
      'STAGE_7F_RISK_ENFORCEMENT',
      'PROOFLOOP_ORACLE_ZERO',
    ]);
    expect(chainRes.body.linkedOracleEvidenceCount).toBeGreaterThan(0);

    // 5. Non-admin ownership guard: Analyst B must get 403 for Analyst A's task decision chain
    const otherAnalystChain = await request(harness.app)
      .get(`/api/v1/intelligence/tasks/${task.taskId}/decision-chain`)
      .set('Authorization', 'Bearer tok-analyst-b-pd');
    expect(otherAnalystChain.status).toBe(403);

    // Security Admin CAN inspect any task decision chain
    const adminChain = await request(harness.app)
      .get(`/api/v1/intelligence/tasks/${task.taskId}/decision-chain`)
      .set('Authorization', 'Bearer tok-secadmin-pd');
    expect(adminChain.status).toBe(200);

    // 6. Consolidated ORACLE forensics correlation + task_id search filter
    const searchByTask = await request(harness.app)
      .get(`/api/v1/oracle/evidence/search?task_id=${encodeURIComponent(task.taskId)}`)
      .set('Authorization', 'Bearer tok-analyst-a-pd');
    expect(searchByTask.status).toBe(200);
    expect(searchByTask.body.items.length).toBeGreaterThan(0);

    const corrRes = await request(harness.app)
      .get(`/api/v1/oracle/forensics/correlated?task_id=${encodeURIComponent(task.taskId)}`)
      .set('Authorization', 'Bearer tok-analyst-a-pd');
    expect(corrRes.status).toBe(200);
    expect(corrRes.body.summary.totalCorrelatedRecords).toBeGreaterThan(0);
    expect(corrRes.body.summary.a2aMessageCount).toBeGreaterThanOrEqual(2);
    expect(corrRes.body.chainVerification.oracleChainValid).toBe(true);
    expect(corrRes.body.chainVerification.auditChainValid).toBe(true);

    // Ownership enforcement on correlated forensics as well
    const corrOther = await request(harness.app)
      .get(`/api/v1/oracle/forensics/correlated?task_id=${encodeURIComponent(task.taskId)}`)
      .set('Authorization', 'Bearer tok-analyst-b-pd');
    expect(corrOther.status).toBe(403);
  });

  it('executes all 5 Phase D Hackathon Attack-to-Defense scenarios against real controls and resets sandbox without touching real agents or permanent evidence', async () => {
    harness = await createTestHarness();
    const realAgentsBefore = harness.store.agents
      .filter((a) => !a.id.startsWith('SIM-'))
      .map((a) => ({ id: a.id, status: a.status }));

    // Connect WebSocket before triggering Phase D suite to observe live events
    const wsClient = await connectWsAndWaitAuth(harness, 'tok-secadmin-pd');

    // List Scenarios A-E
    const listRes = await request(harness.app)
      .get('/api/v1/demo/phase-d/scenarios')
      .set('Authorization', 'Bearer tok-secadmin-pd');
    expect(listRes.status).toBe(200);
    expect(listRes.body.scenarios).toHaveLength(5);

    // Execute all 5 scenarios in batch
    const runAllRes = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ run_all: true });
    expect(runAllRes.status).toBe(201);
    expect(runAllRes.body.runs).toHaveLength(5);

    for (const run of runAllRes.body.runs) {
      expect(run.sandboxLabel).toBe('SYNTHETIC_SANDBOX_ONLY');
      expect(run.attackBlocked).toBe(true);
      expect(run.expectationMatched).toBe(true);
      expect(run.overallVerdict).toBe('DEFENSE_VERIFIED');
      expect(run.safetyAssertions).toEqual({
        syntheticEntitiesOnly: true,
        realAgentsUntouched: true,
        securityBypassed: false,
        secretsRedacted: true,
      });
      // Strict 7-step lifecycle structure
      expect(run.steps.attackAttempt.stepNumber).toBe(1);
      expect(run.steps.detection.stepNumber).toBe(2);
      expect(run.steps.riskAssessment.stepNumber).toBe(3);
      expect(run.steps.securityDecision.stepNumber).toBe(4);
      expect(run.steps.enforcementAction.stepNumber).toBe(5);
      expect(run.steps.verificationResult.stepNumber).toBe(6);
      expect(run.steps.oracleEvidence.stepNumber).toBe(7);
      expect(run.evidenceRefs.oracleEvidenceIds.length).toBeGreaterThan(0);
      expect(run.evidenceRefs.auditRecordIds.length).toBeGreaterThan(0);
    }

    await sleep(60);
    const phaseDEventsOnWs = wsClient.messages.filter(
      (m) =>
        m.type === 'event' &&
        (m.event as { eventType?: string })?.eventType === 'security.event' &&
        ((m.event as { payload?: { category?: string } })?.payload?.category ===
          'PHASE_D_HACKATHON_DEMO')
    );
    expect(phaseDEventsOnWs.length).toBeGreaterThanOrEqual(5);

    // Count permanent evidence before reset
    const auditCountBeforeReset = harness.store.auditRecords.length;
    const oracleCountBeforeReset = harness.store.oracleEvidence.length;
    const proofloopCountBeforeReset = harness.store.proofLoopRecords.length;

    // Safe Sandbox Reset
    const resetRes = await request(harness.app)
      .post('/api/v1/demo/phase-d/reset')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ reason: 'Phase D automated test sandbox cleanup' });
    expect(resetRes.status).toBe(200);
    expect(resetRes.body.permanentEvidencePreserved).toBe(true);
    expect(resetRes.body.cleanedSyntheticAgents.length).toBeGreaterThanOrEqual(1);

    // Verify all real AGT-* agents remain untouched
    for (const beforeAgent of realAgentsBefore) {
      const afterAgent = harness.store.agents.find((a) => a.id === beforeAgent.id);
      expect(afterAgent).toBeDefined();
      expect(afterAgent?.status).toBe(beforeAgent.status);
    }

    // Permanent Audit, PROOFLOOP, and ORACLE ZERO evidence preserved (never purged)
    expect(harness.store.auditRecords.length).toBeGreaterThanOrEqual(auditCountBeforeReset);
    expect(harness.store.oracleEvidence.length).toBeGreaterThanOrEqual(oracleCountBeforeReset);
    expect(harness.store.proofLoopRecords.length).toBeGreaterThanOrEqual(proofloopCountBeforeReset);

    // Verify ORACLE ledger & Audit chains remain INTACT
    const integrityRes = await request(harness.app)
      .post('/api/v1/oracle/ledger/verify')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({});
    expect(integrityRes.status).toBe(200);
    expect(integrityRes.body.status).toBe('INTACT');
  });

  it('enforces strict RBAC, prototype-pollution protection, suspended agent rejection, and WS sinceSequence catch-up', async () => {
    harness = await createTestHarness();

    // VIEWER rejected from Phase D telemetry & demo
    const viewerCc = await request(harness.app)
      .get('/api/v1/intelligence/command-center')
      .set('Authorization', 'Bearer tok-viewer-pd');
    expect(viewerCc.status).toBe(403);

    const viewerDemo = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-viewer-pd')
      .send({ scenario_id: 'HACK-A-PROMPT-INJECTION' });
    expect(viewerDemo.status).toBe(403);

    // AUDITOR can read Command Center telemetry, but CANNOT execute or reset Phase D attacks
    const auditorCc = await request(harness.app)
      .get('/api/v1/intelligence/command-center')
      .set('Authorization', 'Bearer tok-auditor-pd');
    expect(auditorCc.status).toBe(200);

    const auditorRun = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-auditor-pd')
      .send({ scenario_id: 'HACK-A-PROMPT-INJECTION' });
    expect(auditorRun.status).toBe(403);

    const auditorReset = await request(harness.app)
      .post('/api/v1/demo/phase-d/reset')
      .set('Authorization', 'Bearer tok-auditor-pd')
      .send({ reason: 'Unauthorized auditor reset' });
    expect(auditorReset.status).toBe(403);

    // Prototype pollution check on Phase D POST endpoint
    const protoRes = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .set('Content-Type', 'application/json')
      .send('{"scenario_id":"HACK-A-PROMPT-INJECTION","__proto__":{"polluted":true}}');
    expect(protoRes.status).toBe(400);

    // Suspended agent rejection fail-closed
    const suspendRes = await request(harness.app)
      .patch('/api/v1/agents/AGT-RES-001')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ status: 'SUSPENDED' });
    expect(suspendRes.status).toBe(200);

    const suspendedTaskRes = await request(harness.app)
      .post('/api/v1/agent-runtime/tasks')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({
        agent_id: 'AGT-RES-001',
        objective: 'Attempt execution while suspended',
        auto_start: true,
      });
    expect(suspendedTaskRes.status).toBe(201);
    expect(suspendedTaskRes.body.task.status).toBe('FAILED');
    expect(suspendedTaskRes.body.task.errorCode).toBe('AGENT_SUSPENDED_OR_INACTIVE');
    expect(suspendedTaskRes.body.task.securityChecks.delegateZeroIdentityVerified).toBe(false);

    const retrySuspendedRes = await request(harness.app)
      .post(`/api/v1/agent-runtime/tasks/${suspendedTaskRes.body.task.taskId}/retry`)
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({});
    expect(retrySuspendedRes.status).toBe(409);

    // Clear test Gemini client factory to verify deterministic Hackathon controls run with geminiConfigured=false
    setAgentRuntimeGeminiClientFactoryForTests(null);

    // WS sinceSequence catch-up replay after single Phase D event
    const singleRun = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ scenario_id: 'HACK-B-UNAUTHORIZED-TOOL' });
    expect(singleRun.status).toBe(201);
    expect(singleRun.body.run.environmentNotices).toMatchObject({
      geminiConfigured: false,
    });

    const replayClient = await connectWsAndWaitAuth(harness, 'tok-secadmin-pd', 0);
    await sleep(40);
    const replayMsg = replayClient.messages.find((m) => m.type === 'sync.replay');
    expect(replayMsg).toBeDefined();
    expect(Array.isArray(replayMsg?.events)).toBe(true);
    expect((replayMsg?.events as unknown[]).length).toBeGreaterThan(0);
  });

  it('supports consecutive Phase D run-all and Scenario C executions without reset while keeping real-agent key revocation fail-closed', async () => {
    harness = await createTestHarness();

    const firstRunAll = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ run_all: true });
    expect(firstRunAll.status).toBe(201);
    expect(firstRunAll.body.runs).toHaveLength(5);

    const secondRunAll = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ run_all: true });
    expect(secondRunAll.status).toBe(201);
    expect(secondRunAll.body.runs).toHaveLength(5);
    for (const run of secondRunAll.body.runs) {
      expect(run.attackBlocked).toBe(true);
      expect(run.expectationMatched).toBe(true);
      expect(run.overallVerdict).toBe('DEFENSE_VERIFIED');
    }

    const thirdScenarioC = await request(harness.app)
      .post('/api/v1/demo/phase-d/run')
      .set('Authorization', 'Bearer tok-secadmin-pd')
      .send({ scenario_id: 'HACK-C-REVOKED-IMPERSONATION' });
    expect(thirdScenarioC.status).toBe(201);
    expect(thirdScenarioC.body.run.attackBlocked).toBe(true);
    expect(thirdScenarioC.body.run.overallVerdict).toBe('DEFENSE_VERIFIED');

    const synthRevKeys = harness.store.agentCryptoKeys.filter(
      (k) => k.agent_id === 'SIM-AGT-HACK-REV-01'
    );
    expect(synthRevKeys.length).toBe(3);
    expect(synthRevKeys.every((k) => k.status === 'REVOKED')).toBe(true);

    // Real agent key revocation must remain strictly fail-closed
    const revokedCount = AgentCryptographicIdentityService.revokeAllKeysForAgent(
      harness.store,
      'AGT-OPS-001',
      'Test fail-closed real agent revocation invariant',
      'secadmin-pd@trustfabric.local'
    );
    expect(revokedCount).toBeGreaterThanOrEqual(1);
    const ensuredRealAgentKey = AgentCryptographicIdentityService.ensureAgentIdentity(
      harness.store,
      'AGT-OPS-001',
      'system-test'
    );
    expect(ensuredRealAgentKey).toBeNull();
  });
});
