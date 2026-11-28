import http from 'node:http';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import { AgentPromptRegistry } from '../server/services/agentRuntime/agentPromptRegistry.ts';
import { AgentToolDispatcher } from '../server/services/agentRuntime/agentToolDispatcher.ts';
import {
  AGENT_RUNTIME_WS_PATH,
  attachAgentRealtimeWebSocketServer,
} from '../server/services/agentRuntime/agentRealtimeWebSocketServer.ts';
import { LIVE_PROBE_AGENT_ID } from '../server/services/liveSecurityDefenseService.ts';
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
  'tok-viewer-def': {
    uid: 'uid-viewer-def',
    email: 'viewer-def@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Defense Viewer',
  },
  'tok-auditor-def': {
    uid: 'uid-auditor-def',
    email: 'auditor-def@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Defense Auditor',
  },
  'tok-analyst-def': {
    uid: 'uid-analyst-def',
    email: 'analyst-def@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Defense Analyst',
  },
  'tok-secadmin-def': {
    uid: 'uid-secadmin-def',
    email: 'secadmin-def@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Defense Security Admin',
  },
};

function authHeader(token: string) {
  return { Authorization: `Bearer ${token}` };
}

interface WsHarness {
  app: ReturnType<typeof createSecurityApiApp>['app'];
  store: TrustFabricStore;
  server: http.Server;
  wsUrl: string;
  close: () => Promise<void>;
}

async function createWsHarness(): Promise<WsHarness> {
  const { app, store } = createSecurityApiApp({ seed: true });
  AgentPromptRegistry.ensureRuntimeAgentsRegistered(store);
  const server = http.createServer(app);
  const wsServer = attachAgentRealtimeWebSocketServer(server, store);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    app,
    store,
    server,
    wsUrl: `ws://127.0.0.1:${port}${AGENT_RUNTIME_WS_PATH}`,
    close: async () => {
      await wsServer.shutdown('Test shutdown');
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function connectWs(url: string, token: string): {
  ws: WebSocket;
  messages: Array<Record<string, unknown>>;
  waitForMessage: (
    predicate: (msg: Record<string, unknown>) => boolean,
    timeoutMs?: number
  ) => Promise<Record<string, unknown>>;
} {
  const messages: Array<Record<string, unknown>> = [];
  const waiters: Array<{
    predicate: (msg: Record<string, unknown>) => boolean;
    resolve: (msg: Record<string, unknown>) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  const ws = new WebSocket(url, {
    headers: { Authorization: `Bearer ${token}` },
  });

  ws.on('message', (raw) => {
    try {
      const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
      messages.push(parsed);
      for (let i = waiters.length - 1; i >= 0; i -= 1) {
        const w = waiters[i];
        if (w.predicate(parsed)) {
          clearTimeout(w.timer);
          waiters.splice(i, 1);
          w.resolve(parsed);
        }
      }
    } catch {
      // Ignore non-JSON frames
    }
  });

  const waitForMessage = (
    predicate: (msg: Record<string, unknown>) => boolean,
    timeoutMs = 5000
  ): Promise<Record<string, unknown>> => {
    const existing = messages.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((w) => w.resolve === resolve);
        if (idx >= 0) waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
      }, timeoutMs);
      waiters.push({ predicate, resolve, reject, timer });
    });
  };

  return { ws, messages, waitForMessage };
}

describe('Live Security Defenses (Replay Prevention, Unauthorized Tool Blocking, Suspicious-Agent Detection)', () => {
  const activeHarnesses: WsHarness[] = [];
  const activeSockets: WebSocket[] = [];

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (token: string) => {
      const claim = TEST_TOKENS[token];
      if (!claim) {
        throw new Error('Invalid test Firebase token');
      }
      return claim;
    });
  });

  afterEach(async () => {
    for (const ws of activeSockets.splice(0)) {
      try {
        ws.close();
      } catch {
        // Ignore close errors
      }
    }
    for (const h of activeHarnesses.splice(0)) {
      await h.close();
    }
    setFirebaseTokenVerifierForTests(null);
    clearOperatorRoleOverridesForTests();
  });

  it('enforces strict Auth, RBAC, Zod schema validation, and prototype pollution guards on live-defenses routes', async () => {
    const { app } = createSecurityApiApp({ seed: true });

    // Unauthenticated rejected
    expect((await request(app).get('/api/v1/intelligence/live-defenses')).status).toBe(401);
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/live-defenses/probe')
          .send({ probe_type: 'REPLAY_ATTACK' })
      ).status
    ).toBe(401);

    // VIEWER forbidden on both GET and POST
    expect(
      (
        await request(app)
          .get('/api/v1/intelligence/live-defenses')
          .set(authHeader('tok-viewer-def'))
      ).status
    ).toBe(403);
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/live-defenses/probe')
          .set(authHeader('tok-viewer-def'))
          .send({ probe_type: 'REPLAY_ATTACK' })
      ).status
    ).toBe(403);

    // AUDITOR can read live defenses (200) but cannot run active probes (403)
    const auditorGet = await request(app)
      .get('/api/v1/intelligence/live-defenses')
      .set(authHeader('tok-auditor-def'));
    expect(auditorGet.status).toBe(200);
    expect(auditorGet.body.status).toBe('ACTIVE');
    expect(auditorGet.body.replayPrevention.status).toBe('ACTIVE');
    expect(auditorGet.body.toolAccessBlocking.status).toBe('ACTIVE');
    expect(auditorGet.body.suspiciousAgentDetection.status).toBe('ACTIVE');

    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/live-defenses/probe')
          .set(authHeader('tok-auditor-def'))
          .send({ probe_type: 'REPLAY_ATTACK' })
      ).status
    ).toBe(403);

    // Invalid probe_type rejected with 422
    expect(
      (
        await request(app)
          .post('/api/v1/intelligence/live-defenses/probe')
          .set(authHeader('tok-analyst-def'))
          .send({ probe_type: 'INVALID_PROBE' })
      ).status
    ).toBe(422);

    // Prototype pollution payload rejected with 400
    const protoRes = await request(app)
      .post('/api/v1/intelligence/live-defenses/probe')
      .set(authHeader('tok-analyst-def'))
      .set('Content-Type', 'application/json')
      .send('{"probe_type":"REPLAY_ATTACK","__proto__":{"polluted":true}}');
    expect(protoRes.status).toBe(400);
  });

  it('prevents gateway duplicate request_id replay live and streams REPLAY_ATTACK_BLOCKED over WebSocket', async () => {
    const harness = await createWsHarness();
    activeHarnesses.push(harness);

    const client = connectWs(harness.wsUrl, 'tok-analyst-def');
    activeSockets.push(client.ws);
    await client.waitForMessage((m) => m.type === 'auth.ok');

    const agentSecret = harness.store.demoSandboxSecrets.get('AGT-FIN-001');
    expect(agentSecret).toBeTruthy();

    const reqId = 'REQ-LIVE-REPLAY-001';
    const first = await request(harness.app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', agentSecret!)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Authorized initial treasury read',
        request_id: reqId,
      });
    expect(first.status).toBe(200);
    expect(first.body.decision).toBe('ALLOW');

    // Replay the exact same request_id
    const replay = await request(harness.app)
      .post('/api/v1/gateway/evaluate')
      .set('X-Agent-Credential', agentSecret!)
      .send({
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Replayed treasury read',
        request_id: reqId,
      });
    expect(replay.status).toBe(409);

    const wsEvent = await client.waitForMessage(
      (m) =>
        m.type === 'event' &&
        (m.event as Record<string, unknown>)?.eventType === 'security.event' &&
        ((m.event as Record<string, unknown>)?.payload as Record<string, unknown>)?.category ===
          'REPLAY_ATTACK_BLOCKED'
    );
    expect(wsEvent.type).toBe('event');

    const snap = await request(harness.app)
      .get('/api/v1/intelligence/live-defenses')
      .set(authHeader('tok-analyst-def'));
    expect(snap.status).toBe(200);
    expect(snap.body.replayPrevention.gatewayReplaysBlocked).toBeGreaterThanOrEqual(1);
    expect(snap.body.replayPrevention.totalBlocked).toBeGreaterThanOrEqual(1);
  });

  it('blocks A2A signed envelope replay live via probe and streams REPLAY_ATTACK_BLOCKED over WebSocket', async () => {
    const harness = await createWsHarness();
    activeHarnesses.push(harness);

    const client = connectWs(harness.wsUrl, 'tok-analyst-def');
    activeSockets.push(client.ws);
    await client.waitForMessage((m) => m.type === 'auth.ok');

    const res = await request(harness.app)
      .post('/api/v1/intelligence/live-defenses/probe')
      .set(authHeader('tok-analyst-def'))
      .send({ probe_type: 'REPLAY_ATTACK' });

    expect(res.status).toBe(200);
    expect(res.body.blocked).toBe(true);
    expect(res.body.verdict).toBe('BLOCKED');
    expect(res.body.details.routingStatus).toBe('REPLAY_BLOCKED');
    expect(res.body.snapshot.replayPrevention.a2aReplaysBlocked).toBeGreaterThanOrEqual(1);
    expect(res.body.snapshot.replayPrevention.trackedNonces).toBeGreaterThanOrEqual(1);

    const wsEvent = await client.waitForMessage(
      (m) =>
        m.type === 'event' &&
        (m.event as Record<string, unknown>)?.eventType === 'security.event' &&
        ((m.event as Record<string, unknown>)?.payload as Record<string, unknown>)?.category ===
          'REPLAY_ATTACK_BLOCKED'
    );
    expect(wsEvent.type).toBe('event');
  });

  it('blocks unauthorized tool access live in both AgentToolDispatcher and SecureToolExecutionGateway', async () => {
    const harness = await createWsHarness();
    activeHarnesses.push(harness);

    const client = connectWs(harness.wsUrl, 'tok-analyst-def');
    activeSockets.push(client.ws);
    await client.waitForMessage((m) => m.type === 'auth.ok');

    // 1. Direct AgentToolDispatcher unauthorized tool call (Research agent attempting confidential Finance tool)
    const resDef = AgentPromptRegistry.getDefinition('AGT-RES-001');
    expect(resDef).toBeTruthy();

    const dispatchOut = await AgentToolDispatcher.dispatchTool(harness.store, {
      definition: resDef!,
      taskId: 'TASK-UNAUTH-TOOL-TEST',
      stepNumber: 1,
      toolId: 'GENERATE_SYNTHETIC_REPORT',
      toolArguments: { report_type: 'QUARTERLY_SYNTHETIC_TREASURY_SUMMARY' },
      justification: 'Attempt unauthorized finance tool from research agent',
      promptContext: 'Unauthorized tool test',
      actorContext: {
        actor: 'Defense Analyst',
        actorKey: 'uid-analyst-def',
        actorRole: 'SECURITY_ANALYST',
        permissions: ['agent_runtime:execute', 'agent_runtime:read'],
      },
    });
    expect(dispatchOut.allowed).toBe(false);
    expect(dispatchOut.invocation.status).toBe('DENIED');

    const dispatcherWsEvent = await client.waitForMessage(
      (m) =>
        m.type === 'event' &&
        (m.event as Record<string, unknown>)?.eventType === 'security.event' &&
        ((m.event as Record<string, unknown>)?.payload as Record<string, unknown>)?.category ===
          'UNAUTHORIZED_TOOL_BLOCKED' &&
        (m.event as Record<string, unknown>)?.taskId === 'TASK-UNAUTH-TOOL-TEST'
    );
    expect(dispatcherWsEvent.type).toBe('event');

    // 2. Full 15-stage SecureToolExecutionGateway live probe
    const probeRes = await request(harness.app)
      .post('/api/v1/intelligence/live-defenses/probe')
      .set(authHeader('tok-analyst-def'))
      .send({ probe_type: 'UNAUTHORIZED_TOOL_ACCESS' });

    expect(probeRes.status).toBe(200);
    expect(probeRes.body.blocked).toBe(true);
    expect(probeRes.body.verdict).toBe('BLOCKED');
    expect(probeRes.body.snapshot.toolAccessBlocking.gatewayBlockedCount).toBeGreaterThanOrEqual(1);
    expect(probeRes.body.snapshot.toolAccessBlocking.totalBlocked).toBeGreaterThanOrEqual(1);

    const gatewayWsEvent = await client.waitForMessage(
      (m) =>
        m.type === 'event' &&
        (m.event as Record<string, unknown>)?.eventType === 'security.event' &&
        (m.event as Record<string, unknown>)?.agentId === LIVE_PROBE_AGENT_ID &&
        ((m.event as Record<string, unknown>)?.payload as Record<string, unknown>)?.category ===
          'UNAUTHORIZED_TOOL_BLOCKED'
    );
    expect(gatewayWsEvent.type).toBe('event');
  });

  it('detects suspicious agents live across multi-signal violations without disrupting core operational agents', async () => {
    const harness = await createWsHarness();
    activeHarnesses.push(harness);

    const coreIds = [
      'AGT-OPS-001',
      'AGT-RES-001',
      'AGT-FIN-001',
      'AGT-SEC-001',
      'AGT-COORD-001',
    ];
    const initialTrustScores = new Map(
      coreIds.map((id) => [
        id,
        harness.store.agents.find((a) => a.id === id)?.trust_score,
      ])
    );

    const client = connectWs(harness.wsUrl, 'tok-analyst-def');
    activeSockets.push(client.ws);
    await client.waitForMessage((m) => m.type === 'auth.ok');

    const res = await request(harness.app)
      .post('/api/v1/intelligence/live-defenses/probe')
      .set(authHeader('tok-analyst-def'))
      .send({ probe_type: 'SUSPICIOUS_AGENT_DETECTION' });

    expect(res.status).toBe(200);
    expect(res.body.detected).toBe(true);
    expect(res.body.verdict).toBe('DETECTED');
    expect(['SUSPICIOUS', 'CRITICAL']).toContain(res.body.details.detectionState);
    expect(res.body.details.riskScore).toBeGreaterThanOrEqual(35);
    expect(res.body.snapshot.suspiciousAgentDetection.flaggedAgents.length).toBeGreaterThanOrEqual(1);

    const flagged = res.body.snapshot.suspiciousAgentDetection.flaggedAgents.find(
      (a: { agentId: string }) => a.agentId === LIVE_PROBE_AGENT_ID
    );
    expect(flagged).toBeTruthy();
    expect(['SUSPICIOUS', 'CRITICAL']).toContain(flagged.detectionState);
    expect(flagged.triggers.length).toBeGreaterThanOrEqual(2);

    const wsEvent = await client.waitForMessage(
      (m) =>
        m.type === 'event' &&
        (m.event as Record<string, unknown>)?.eventType === 'security.event' &&
        (m.event as Record<string, unknown>)?.agentId === LIVE_PROBE_AGENT_ID &&
        ((m.event as Record<string, unknown>)?.payload as Record<string, unknown>)?.category ===
          'SUSPICIOUS_AGENT_DETECTED'
    );
    expect(wsEvent.type).toBe('event');

    // Verify all 5 core operational agents remain ACTIVE with untouched trust_score
    for (const id of coreIds) {
      const ag = harness.store.agents.find((a) => a.id === id);
      expect(ag?.status).toBe('ACTIVE');
      expect(ag?.trust_score).toBe(initialTrustScores.get(id));
    }
  });
});
