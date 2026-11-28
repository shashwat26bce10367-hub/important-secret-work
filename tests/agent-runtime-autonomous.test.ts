import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { setAgentRuntimeGeminiClientFactoryForTests } from '../server/services/agentRuntime/agentExecutionEngine.ts';
import { AgentRuntimeService } from '../server/services/agentRuntime/agentRuntimeService.ts';
import {
  AUTONOMOUS_ACTOR_KEY,
  AutonomousAgentScheduler,
} from '../server/services/agentRuntime/autonomousAgentScheduler.ts';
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
  'tok-viewer-auto': {
    uid: 'uid-viewer-auto',
    email: 'viewer-auto@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Autonomous Test Viewer',
  },
  'tok-auditor-auto': {
    uid: 'uid-auditor-auto',
    email: 'auditor-auto@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Autonomous Test Auditor',
  },
  'tok-analyst-a-auto': {
    uid: 'uid-analyst-a-auto',
    email: 'analyst-a-auto@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Autonomous Analyst A',
  },
  'tok-analyst-b-auto': {
    uid: 'uid-analyst-b-auto',
    email: 'analyst-b-auto@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Autonomous Analyst B',
  },
  'tok-secadmin-auto': {
    uid: 'uid-secadmin-auto',
    email: 'secadmin-auto@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Autonomous Security Admin',
  },
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 5000,
  intervalMs = 25
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await sleep(intervalMs);
  }
  throw new Error(`Condition not met within ${timeoutMs}ms`);
}

function makeFinalAnswerText(summary: string): string {
  return JSON.stringify({
    action: 'FINAL_ANSWER',
    thoughtSummary: 'Completed routine authorized health and policy check.',
    finalOutput: {
      summary,
      reasoningSummary: 'Verified authorized synthetic platform telemetry and guardrails.',
      findings: [
        {
          title: 'Routine Check Normal',
          severity: 'LOW',
          detail: summary,
          evidenceRefs: ['ROUTINE-SYN-001'],
        },
      ],
      recommendations: ['Continue periodic autonomous readiness monitoring.'],
      conflictsDetected: [],
      confidence: 'HIGH',
      dataScopeNotice: 'Strictly authorized synthetic TRUSTFABRIC routine scope.',
      limitations: [],
    },
  });
}

describe('Autonomous Gemini Agent Scheduler & Controls', () => {
  const adminHeaders = { Authorization: 'Bearer tok-secadmin-auto' };
  const analystAHeaders = { Authorization: 'Bearer tok-analyst-a-auto' };
  const analystBHeaders = { Authorization: 'Bearer tok-analyst-b-auto' };
  const auditorHeaders = { Authorization: 'Bearer tok-auditor-auto' };
  const viewerHeaders = { Authorization: 'Bearer tok-viewer-auto' };

  const savedApiKey = process.env.GEMINI_API_KEY;
  const storesToShutdown: TrustFabricStore[] = [];

  function createHarness() {
    const created = createSecurityApiApp({ seed: true });
    storesToShutdown.push(created.store);
    return created;
  }

  beforeEach(() => {
    process.env.GEMINI_API_KEY = 'test-autonomous-runtime-provider-key';
    setAgentRuntimeGeminiClientFactoryForTests(null);
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (token) => {
      const claim = TEST_TOKENS[token];
      if (!claim) throw new Error('Invalid test token');
      return claim;
    });
  });

  afterEach(() => {
    while (storesToShutdown.length > 0) {
      const st = storesToShutdown.pop()!;
      AgentRuntimeService.shutdownRuntime(st);
    }
    setAgentRuntimeGeminiClientFactoryForTests(null);
    setFirebaseTokenVerifierForTests(null);
    clearOperatorRoleOverridesForTests();
    if (savedApiKey === undefined) {
      delete process.env.GEMINI_API_KEY;
    } else {
      process.env.GEMINI_API_KEY = savedApiKey;
    }
  });

  it('enforces authentication, strict RBAC, and strict input validation on /autonomous routes', async () => {
    const { app } = createHarness();

    await request(app).get('/api/v1/agent-runtime/autonomous').expect(401);
    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .send({ action: 'PAUSE' })
      .expect(401);

    await request(app)
      .get('/api/v1/agent-runtime/autonomous')
      .set(viewerHeaders)
      .expect(403);
    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(viewerHeaders)
      .send({ action: 'RUN_NOW' })
      .expect(403);

    // AUDITOR can read autonomous status but cannot mutate/execute it
    const auditorGet = await request(app)
      .get('/api/v1/agent-runtime/autonomous')
      .set(auditorHeaders)
      .expect(200);
    expect(auditorGet.body.autonomous).toBeTruthy();

    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(auditorHeaders)
      .send({ action: 'RUN_NOW' })
      .expect(403);

    // Unknown action or extra strict-schema field returns 422
    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(analystAHeaders)
      .send({ action: 'DROP_ALL_AGENTS' })
      .expect(422);

    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(analystAHeaders)
      .send({ action: 'PAUSE', unexpectedField: true })
      .expect(422);

    // Prototype pollution guard returns 400
    await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set('Authorization', 'Bearer tok-secadmin-auto')
      .set('Content-Type', 'application/json')
      .send('{"action":"PAUSE","__proto__":{"polluted":true}}')
      .expect(400);
  });

  it('fails closed with 503 and creates zero fabricated tasks when GEMINI_API_KEY is missing', async () => {
    delete process.env.GEMINI_API_KEY;
    setAgentRuntimeGeminiClientFactoryForTests(null);
    const { app, store } = createHarness();

    const startRes = await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(adminHeaders)
      .send({ action: 'START' })
      .expect(503);

    expect(startRes.body.autonomous.enabled).toBe(false);
    expect(startRes.body.autonomous.providerExecutionMode).toBe('UNAVAILABLE');
    expect(startRes.body.autonomous.providerReadiness).toBe('UNAVAILABLE_NO_API_KEY');

    const runRes = await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(analystAHeaders)
      .send({ action: 'RUN_NOW', agent_id: 'AGT-OPS-001' })
      .expect(503);

    expect(runRes.body.dispatched).toBe(false);
    expect(runRes.body.task).toBeNull();
    expect(runRes.body.autonomous.totalDispatched).toBe(0);
    expect(store.agentRuntimeTasks.length).toBe(0);
  });

  it('executes real routine tasks via RUN_NOW, allows authenticated operators to view them, and keeps private tasks isolated', async () => {
    setAgentRuntimeGeminiClientFactoryForTests(() => ({
      models: {
        generateContent: async () => ({
          text: makeFinalAnswerText(
            'Platform health nominal; queue capacity open and all guardrails active.'
          ),
        }),
      },
    }));

    const { app, store } = createHarness();

    // 1. Trigger a normal autonomous task
    const runRes = await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(analystAHeaders)
      .send({ action: 'RUN_NOW', agent_id: 'AGT-OPS-001' })
      .expect(201);

    expect(runRes.body.dispatched).toBe(true);
    const autoTaskId = runRes.body.task.taskId as string;
    expect(runRes.body.task.requestedByActorKey).toBe(AUTONOMOUS_ACTOR_KEY);

    // Wait for async queue execution to complete
    await waitForCondition(() => {
      const task = AgentRuntimeService.getTask(store, autoTaskId);
      return task?.status === 'COMPLETED';
    });

    const autoStatus = AutonomousAgentScheduler.getStatus(store);
    expect(autoStatus.totalDispatched).toBe(1);
    expect(autoStatus.totalCompleted).toBe(1);
    expect(autoStatus.totalFailed).toBe(0);

    // 2. Also create a private task owned by analyst-a
    const privateTaskRes = await request(app)
      .post('/api/v1/agent-runtime/tasks')
      .set(analystAHeaders)
      .send({
        agent_id: 'AGT-SEC-001',
        task_category: 'SECURITY_INVESTIGATION',
        objective: 'Analyst A private task that Analyst B must not inspect.',
        auto_start: true,
      })
      .expect(201);
    const privateTaskId = privateTaskRes.body.task.taskId as string;

    // 3. Analyst B & Auditor CAN see the autonomous system task, but Analyst B CANNOT see Analyst A's private task
    const analystBTasks = await request(app)
      .get('/api/v1/agent-runtime/tasks')
      .set(analystBHeaders)
      .expect(200);

    const bIds = (analystBTasks.body.tasks as Array<{ taskId: string }>).map((t) => t.taskId);
    expect(bIds).toContain(autoTaskId);
    expect(bIds).not.toContain(privateTaskId);

    const auditorTasks = await request(app)
      .get('/api/v1/agent-runtime/tasks')
      .set(auditorHeaders)
      .expect(200);
    expect((auditorTasks.body.tasks as Array<{ taskId: string }>).map((t) => t.taskId)).toContain(
      autoTaskId
    );

    await request(app)
      .get(`/api/v1/agent-runtime/tasks/${privateTaskId}`)
      .set(analystBHeaders)
      .expect(403);

    await request(app)
      .get(`/api/v1/agent-runtime/tasks/${autoTaskId}`)
      .set(analystBHeaders)
      .expect(200);

    // 4. Real-time events for the autonomous task are visible to analyst B & auditor, not private task events
    const eventsB = await request(app)
      .get('/api/v1/agent-runtime/events')
      .set(analystBHeaders)
      .expect(200);
    const eventTaskIds = (eventsB.body.events as Array<{ taskId: string | null }>).map(
      (e) => e.taskId
    );
    expect(eventTaskIds).toContain(autoTaskId);
    expect(eventTaskIds).not.toContain(privateTaskId);
  });

  it('supports START and PAUSE scheduler lifecycle with bounded intervals', async () => {
    setAgentRuntimeGeminiClientFactoryForTests(() => ({
      models: {
        generateContent: async () => ({
          text: makeFinalAnswerText('Routine research digest verified.'),
        }),
      },
    }));

    const { app } = createHarness();

    const startRes = await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(adminHeaders)
      .send({ action: 'START', interval_ms: 20_000 })
      .expect(200);

    expect(startRes.body.autonomous.enabled).toBe(true);
    expect(startRes.body.autonomous.intervalMs).toBe(20_000);
    expect(startRes.body.autonomous.nextScheduledAt).toBeTruthy();

    const pauseRes = await request(app)
      .post('/api/v1/agent-runtime/autonomous')
      .set(adminHeaders)
      .send({ action: 'PAUSE', reason: 'Operator pause test' })
      .expect(200);

    expect(pauseRes.body.autonomous.enabled).toBe(false);
    expect(pauseRes.body.autonomous.nextScheduledAt).toBeNull();
    expect(pauseRes.body.autonomous.lastError).toBe('Operator pause test');
  });
});
