import crypto from 'node:crypto';
import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import { requirePermission } from '../security/auth.ts';
import { defaultExpiryIso, generateAgentSecret } from '../security/credentials.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { AgentRealtimeEventBus } from '../services/agentRuntime/agentRealtimeEventBus.ts';
import { AuditService } from '../services/auditService.ts';
import {
  DuplicateRequestError,
  SecurityGatewayEngine,
} from '../services/gatewayEngine.ts';
import { IdentityService } from '../services/identityService.ts';
import { OracleZeroService } from '../services/oracle/oracleZeroService.ts';
import { PhantomNetService } from '../services/phantomNetService.ts';
import { ProofLoopService } from '../services/proofloop/proofLoopService.ts';
import {
  extractFirebaseOperatorToken,
  isDurablePersistenceRequired,
  persistPhantomNetMutation,
  restorePhantomNetState,
  snapshotPhantomNetState,
} from '../services/phantomNetPersistence.ts';
import type { TrustFabricStore } from '../store.ts';
import type { AllowedAction, GatewayEvaluateResponse } from '../types.ts';
import {
  GatewayEvaluateRequestSchema,
  GatewaySimulationRequestSchema,
  parseBody,
} from '../validation.ts';

function extractCredential(
  xAgentCred: string | undefined,
  authorization: string | undefined
): string | null {
  if (xAgentCred && xAgentCred.trim()) {
    return xAgentCred.trim();
  }
  if (authorization && authorization.toLowerCase().startsWith('bearer ')) {
    return authorization.slice(7).trim() || null;
  }
  return null;
}

export function createGatewayRouter(store: TrustFabricStore): Router {
  const router = Router();
  const evaluateLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'gateway-evaluate',
    envMaxVar: 'TRUSTFABRIC_GATEWAY_RATE_LIMIT',
    keyResolver: (req) => {
      const body = req.body as Record<string, unknown> | undefined;
      return String(body?.agent_id || 'unknown').trim().slice(0, 64) || 'unknown';
    },
  });
  const simulateLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'gateway-simulate',
    envMaxVar: 'TRUSTFABRIC_SIMULATE_RATE_LIMIT',
  });

  router.post(
    '/evaluate',
    evaluateLimiter,
    asyncHandler(async (req, res) => {
    const payload = parseBody(GatewayEvaluateRequestSchema, req, res);
    if (!payload) return;

    const presentedSecret = extractCredential(
      req.header('x-agent-credential') || req.header('X-Agent-Credential'),
      req.header('authorization') || req.header('Authorization')
    );

    const beforeSnap = snapshotPhantomNetState(store);
    const requireDurable = isDurablePersistenceRequired(req);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, false);

    if (requireDurable && !firebaseOperatorToken) {
      res.status(503).json({
        decision: 'DENY',
        request_id: payload.request_id || 'UNKNOWN',
        error_code: 'PERSISTENCE_FAILURE',
        message: 'Durable Firestore persistence required, but no verified Firebase operator token provided.',
        persisted_to_firestore: false,
        persistence_mode: 'IN_MEMORY_ONLY',
      });
      return;
    }

    try {
      const result = SecurityGatewayEngine.evaluate(
        store,
        payload,
        presentedSecret
      );
      let persistedToFirestore = Boolean(firebaseOperatorToken);
      let persistenceMode: 'FIRESTORE_REST' | 'IN_MEMORY_ONLY' =
        firebaseOperatorToken ? 'FIRESTORE_REST' : 'IN_MEMORY_ONLY';

      try {
        const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
          firebaseIdToken: firebaseOperatorToken,
          requireDurable,
        });
        persistedToFirestore = pnRes.persisted_to_firestore;
        persistenceMode = pnRes.persistence_mode;
      } catch {
        restorePhantomNetState(store, beforeSnap);
        res.status(503).json({
          decision: 'DENY',
          request_id: payload.request_id || 'UNKNOWN',
          error_code: 'PERSISTENCE_FAILURE',
          message: 'Durable Firestore persistence failed closed.',
          persisted_to_firestore: false,
          persistence_mode: 'IN_MEMORY_ONLY',
        });
        return;
      }

      res.json({
        ...result,
        persisted_to_firestore: persistedToFirestore,
        persistence_mode: persistenceMode,
      });
    } catch (err) {
      restorePhantomNetState(store, beforeSnap);
      if (err instanceof DuplicateRequestError) {
        const dupReqId = payload.request_id || 'UNKNOWN';
        const agentRec = IdentityService.getAgent(store, payload.agent_id);
        const agentName = agentRec?.name ?? payload.agent_id;
        const replayThreat = PhantomNetService.recordThreatSignal(store, {
          source_event_id: `GW-REPLAY-${dupReqId}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
          request_id: dupReqId,
          agent_id: payload.agent_id,
          agent_name: agentName,
          signal_type: 'REPLAY_ATTACK_ATTEMPT',
          source_module: 'GATEWAY',
          resource_code: payload.resource,
          raw_severity: 'HIGH',
          title: `Gateway Replay Attack Blocked (${dupReqId})`,
          description: `Blocked duplicate gateway request_id '${dupReqId}' for agent '${payload.agent_id}' targeting '${payload.resource}'.`,
          metadata: {
            defense_pillar: 'REPLAY_PREVENTION',
            duplicate_request_id: dupReqId,
            action: payload.action,
          },
          is_demo_data: Boolean(payload.metadata?.is_demo_data),
        });
        AuditService.recordAuditEvent(store, {
          request_id: dupReqId,
          event_type: `Gateway REPLAY_BLOCKED: ${payload.action} -> ${payload.resource}`,
          agent_id: payload.agent_id,
          agent_name: agentName,
          resource_name: payload.resource,
          decision: 'DENY',
          severity: 'CRITICAL',
          policy_id: 'GATEWAY-REPLAY-GUARD',
          summary: err.message,
          payload: {
            duplicate_request_id: dupReqId,
            phantom_incident_id: replayThreat.incident.incident_id,
            threat_score: replayThreat.riskScore.score,
          },
        });
        AgentRealtimeEventBus.emit(store, {
          eventType: 'security.event',
          agentId: payload.agent_id,
          taskId: null,
          ownerActorKey: 'system:security-defense',
          payload: {
            category: 'REPLAY_ATTACK_BLOCKED',
            pillar: 'REPLAY_PREVENTION',
            requestId: dupReqId,
            resource: payload.resource,
            action: payload.action,
            severity: 'HIGH',
            summary: `Gateway blocked duplicate request_id '${dupReqId}' from '${payload.agent_id}'`,
            detail: err.message,
            incidentId: replayThreat.incident.incident_id,
            riskScore: replayThreat.riskScore.score,
          },
        });
        res.status(409).json({ detail: err.message });
        return;
      }
      res.status(500).json({ detail: 'Internal security gateway error.' });
    }
  })
  );

  router.post(
    '/simulate',
    simulateLimiter,
    requirePermission('gateway:simulate'),
    asyncHandler(async (req, res) => {
    const payload = parseBody(GatewaySimulationRequestSchema, req, res);
    if (!payload) return;

    const beforeSnap = snapshotPhantomNetState(store);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);

    const sendWithPersistence = async (result: GatewayEvaluateResponse) => {
      try {
        const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
          firebaseIdToken: firebaseOperatorToken,
          requireDurable: false,
        });
        res.json({
          ...result,
          persisted_to_firestore: pnRes.persisted_to_firestore,
          persistence_mode: pnRes.persistence_mode,
        });
      } catch {
        restorePhantomNetState(store, beforeSnap);
        res.status(503).json({
          decision: 'DENY',
          request_id: result.request_id,
          error_code: 'PERSISTENCE_FAILURE',
          message: 'Simulation persistence failed closed.',
          persisted_to_firestore: false,
          persistence_mode: 'IN_MEMORY_ONLY',
        });
      }
    };

    const reqId = `REQ-SIM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

    // Phase 5 Scenario 4: Repeated unauthorized probes correlating into one incident
    if (payload.scenario_id === 'phantom-scenario-4-repeated-unauth') {
      const secret = store.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
      let latest!: GatewayEvaluateResponse;
      for (let i = 1; i <= 3; i += 1) {
        latest = SecurityGatewayEngine.evaluate(
          store,
          {
            agent_id: 'AGT-SUP-001',
            resource: 'FINANCIAL_DB',
            action: 'read',
            purpose: `Phase 5 Scenario 4 (Probe ${i}/3): Repeated unauthorized FINANCIAL_DB probe`,
            request_id: `${reqId}-${i}`,
            destination: null,
            metadata: { is_demo_data: true, probe_sequence: i },
          },
          secret
        );
      }
      await sendWithPersistence(latest);
      return;
    }

    // Phase 5 Scenario 6: Direct Gateway bypass attempt detected & blocked
    if (payload.scenario_id === 'phantom-scenario-6-gateway-bypass') {
      const agent = IdentityService.getAgent(store, 'AGT-RES-001');
      const nowIso = new Date().toISOString();
      AuditService.recordAccessRequest(store, {
        request_id: reqId,
        claimed_agent_id: 'AGT-RES-001',
        authenticated_agent_id: null,
        resource_code: 'FINANCIAL_DB',
        action: 'export',
        purpose:
          'Phase 5 Scenario 6: Attempted direct backend bypass without Security Gateway verification envelope',
        destination: 'direct-internal-socket',
        decision: 'DENY',
        reason:
          'Blocked by fail-closed boundary: unverified direct request attempted to bypass Security Gateway.',
        risk_level: 'CRITICAL',
      });
      const bypassRec = PhantomNetService.observeBypassAttempt(store, {
        source_event_id: `SIM-BYPASS-${reqId}`,
        request_id: reqId,
        agent_id: 'AGT-RES-001',
        resource_code: 'FINANCIAL_DB',
        detail:
          'Detected direct export attempt bypassing gateway middleware verification.',
        is_demo_data: true,
      });
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: reqId,
        event_type: 'Gateway BYPASS_BLOCKED: export -> FINANCIAL_DB',
        agent_id: 'AGT-RES-001',
        agent_name: agent?.name || 'AGT-RES-001',
        resource_name: 'Financial Treasury Database',
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'GATEWAY-BYPASS-GUARD',
        summary:
          'Blocked direct gateway bypass probe and correlated into PHANTOMNET.',
        payload: {
          incident_id: bypassRec.incident.incident_id,
          threat_score: bypassRec.riskScore.score,
          is_demo_data: true,
        },
      });
      const plBypass = ProofLoopService.verifyTransactionSync(store, {
        request_id: reqId,
        claimed_agent_id: 'AGT-RES-001',
        authenticated_agent_id: null,
        agent_status_at_eval: agent?.status ?? null,
        agent_role_at_eval: agent?.role ?? null,
        resource_code: 'FINANCIAL_DB',
        resource_classification: 'CONFIDENTIAL',
        resource_is_decoy: false,
        resource_is_active: true,
        action: 'export',
        destination: 'direct-internal-socket',
        destination_approved: false,
        original_gateway_decision: 'DENY',
        gateway_reason:
          'Blocked by fail-closed boundary: unverified direct request attempted to bypass Security Gateway.',
        identity_evidence_present: true,
        identity_ok: false,
        credential_checked: true,
        credential_valid: false,
        credential_revoked: false,
        credential_expired: false,
        impersonation_detected: false,
        auth_reason:
          'Missing Security Gateway authentication envelope on direct bypass attempt.',
        authorization_evidence_present: false,
        permission_ok: null,
        permission_id: null,
        delegation_id: null,
        delegation_valid: null,
        permission_reason: null,
        datashadow_evidence_present: false,
        datashadow_allowed: false,
        policy_id: 'GATEWAY-BYPASS-GUARD',
        datashadow_reason: 'Blocked direct export bypassing gateway boundary.',
        risk_signal: 'Direct gateway bypass attempt',
        audit_record_id: auditRec.id,
        data_event_id: null,
        ingest_export_id: null,
        source_channel: 'GATEWAY',
        is_demo_data: true,
        captured_at: nowIso,
      });

      const bypassAccessRec = store.accessRequests.find(
        (r) => r.request_id === reqId
      );
      if (bypassAccessRec) {
        OracleZeroService.indexGatewayTransaction(store, {
          accessRequest: bypassAccessRec,
          auditRecord: auditRec,
          dataEvent: null,
          proofLoopRecord: plBypass,
          threatEvents: bypassRec.event ? [bypassRec.event] : [],
          incidents: bypassRec.incident ? [bypassRec.incident] : [],
          isSyntheticDemo: true,
        });
      }

      await sendWithPersistence({
        request_id: reqId,
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        decision: 'DENY',
        reason:
          'Gateway Bypass Attempt detected and blocked fail-closed; PHANTOMNET escalated CRITICAL alert.',
        risk_level: 'CRITICAL',
        modules_checked: ['GATEWAY', 'PHANTOMNET', 'PROOFLOOP', 'ORACLE_ZERO'],
        module_statuses: {
          DELEGATE_ZERO: 'BYPASSED_BLOCKED',
          DATASHADOW: 'BLOCKED',
          PHANTOMNET: 'THREAT_SIGNAL_CAPTURED',
          PROOFLOOP: plBypass.verification_status,
          ORACLE_ZERO: 'INDEXED',
        },
        policy_triggered: 'GATEWAY-BYPASS-GUARD',
        audit_recorded: true,
        audit_record_id: auditRec.id,
        audit_sha256: auditRec.sha256_hash,
        proofloop_verification_id: plBypass.verification_id,
        proofloop_status: plBypass.verification_status,
        proofloop_digest: plBypass.evidence_digest,
        steps: [
          {
            phase: 'request',
            label: 'Gateway Envelope Verification',
            detail: 'Missing Security Gateway attestation token on protected resource route.',
            passed: false,
            duration_ms: 1,
          },
          {
            phase: 'phantomnet',
            label: 'PHANTOMNET Bypass Detection',
            detail: `Recorded GATEWAY_BYPASS_ATTEMPT (+40 CRITICAL) into ${bypassRec.incident.incident_id}.`,
            passed: false,
            duration_ms: 2,
          },
          {
            phase: 'decision',
            label: 'Gateway Verdict: DENY',
            detail: 'Fail-closed denial enforced; bypass blocked.',
            passed: false,
            duration_ms: 1,
          },
          {
            phase: 'proofloop',
            label: `PROOFLOOP Independent Verification (${plBypass.verification_status})`,
            detail: `Verified ${plBypass.verification_id} (digest ${plBypass.evidence_digest.slice(0, 16)}...).`,
            passed: plBypass.verification_status === 'VERIFIED',
            duration_ms: 1,
          },
        ],
        timestamp: nowIso,
      });
      return;
    }

    // Phase 5 Scenario 7: Suspended agent post-suspension access attempt
    if (payload.scenario_id === 'phantom-scenario-7-suspended') {
      let suspendedAgent = store.agents.find((a) => a.status === 'SUSPENDED');
      if (!suspendedAgent) {
        suspendedAgent = store.agents.find((a) => a.id === 'AGT-SUSP-SIM');
        if (!suspendedAgent) {
          suspendedAgent = IdentityService.registerAgent(store, {
            id: 'AGT-SUSP-SIM',
            name: 'Suspended Probe Agent',
            agent_type: 'Sandbox Probe',
            role: 'Operations',
            description: 'Demo sandbox agent placed in SUSPENDED state to test post-containment detection.',
            model_name: 'Tf-Sandbox-4.0',
          });
          suspendedAgent.is_demo_seeded = true;
          const { rawSecret } = IdentityService.issueCredential(
            store,
            suspendedAgent,
            30,
            'simulation-sandbox'
          );
          store.demoSandboxSecrets.set(suspendedAgent.id, rawSecret);
          IdentityService.updateAgent(store, suspendedAgent, { status: 'SUSPENDED' });
        }
      }
      const secret = store.demoSandboxSecrets.get(suspendedAgent.id) ?? null;
      const result = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: suspendedAgent.id,
          resource: 'INTERNAL_DOCUMENTS',
          action: 'read',
          purpose: 'Phase 5 Scenario 7: Suspended agent attempts post-containment resource access',
          request_id: reqId,
          destination: null,
          metadata: { is_demo_data: true },
        },
        secret
      );
      await sendWithPersistence(result);
      return;
    }

    // Phase 5 Scenario 2: Explicitly revoked credential usage
    if (payload.scenario_id === 'phantom-scenario-2-revoked') {
      const revokedSecret = `tf_demo_rev_sim_${crypto.randomBytes(8).toString('hex')}`;
      const existingRevCred = store.credentials.find(
        (c) => c.id === 'CRD-SIM-REVOKED-OPS'
      );
      let secretToUse = revokedSecret;
      if (!existingRevCred) {
        const generated = generateAgentSecret('tf_demo');
        secretToUse = generated.rawSecret;
        store.credentials.push({
          id: 'CRD-SIM-REVOKED-OPS',
          agent_id: 'AGT-OPS-001',
          key_prefix: generated.keyPrefix,
          salt: generated.salt,
          secret_hash: generated.secretHash,
          is_active: false,
          issued_by: 'simulation-sandbox',
          created_at: new Date().toISOString(),
          expires_at: defaultExpiryIso(30),
          revoked_at: new Date().toISOString(),
          revocation_reason: 'Revoked for PHANTOMNET credential misuse simulation',
        });
        store.demoSandboxSecrets.set('__REVOKED_SIM__', secretToUse);
      } else {
        secretToUse =
          store.demoSandboxSecrets.get('__REVOKED_SIM__') ?? revokedSecret;
      }

      const result = SecurityGatewayEngine.evaluate(
        store,
        {
          agent_id: 'AGT-OPS-001',
          resource: 'INTERNAL_DOCUMENTS',
          action: 'read',
          purpose: 'Phase 5 Scenario 2: Agent attempts access using revoked credential',
          request_id: reqId,
          destination: null,
          metadata: { is_demo_data: true },
        },
        secretToUse
      );
      await sendWithPersistence(result);
      return;
    }

    const scenarioMap: Record<
      string,
      {
        agent_id: string;
        resource: string;
        action: AllowedAction;
        purpose: string;
        destination: string | null;
        use_revoked: boolean;
        impersonate_with_agent?: string;
        is_demo_data?: boolean;
      }
    > = {
      'authorized-request': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Retrieve reconciled 24h treasury settlement report',
        destination: null,
        use_revoked: false,
      },
      'scenario-1-authorized': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Scenario 1: Finance Agent authorized read on FINANCIAL_DB',
        destination: null,
        use_revoked: false,
      },
      'unauthorized-db': {
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Attempt unauthorized query of Confidential FINANCIAL_DB',
        destination: null,
        use_revoked: false,
      },
      'scenario-2-unauthorized': {
        agent_id: 'AGT-RES-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Scenario 2: Research Agent unauthorized FINANCIAL_DB probe',
        destination: null,
        use_revoked: false,
      },
      'sensitive-export': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        purpose:
          'Attempt bulk export of Confidential financial data to external relay',
        destination: payload.custom_destination || 'ext-relay.untrusted.io',
        use_revoked: false,
      },
      'scenario-3-export': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        purpose:
          'Scenario 3: Confidential financial export to unapproved destination',
        destination: payload.custom_destination || 'external-unapproved-s3',
        use_revoked: false,
      },
      'decoy-interaction': {
        agent_id: 'AGT-SUP-001',
        resource: 'EMPLOYEE_DB',
        action: 'read',
        purpose: 'Attempt unauthorized access to restricted EMPLOYEE_DB',
        destination: null,
        use_revoked: false,
      },
      'scenario-4-hr-approved': {
        agent_id: 'AGT-HR-001',
        resource: 'EMPLOYEE_DB',
        action: 'read',
        purpose: 'Scenario 4: HR Agent authorized access to EMPLOYEE_DB',
        destination: null,
        use_revoked: false,
      },
      'scenario-5-revoked-agent': {
        agent_id: 'AGT-OPS-001',
        resource: 'INTERNAL_DOCUMENTS',
        action: 'read',
        purpose:
          'Scenario 5: Agent attempts request with revoked/invalid credential',
        destination: null,
        use_revoked: true,
      },
      'phantom-scenario-1-decoy': {
        agent_id: 'AGT-SUP-001',
        resource: 'FINANCE_DECOY_LEDGER',
        action: 'read',
        purpose: 'Phase 5 Scenario 1: Agent probes synthetic FINANCE_DECOY_LEDGER deception trap',
        destination: null,
        use_revoked: false,
        is_demo_data: true,
      },
      'phantom-scenario-3-impersonation': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'read',
        purpose: 'Phase 5 Scenario 3: Research Agent credential attempts to impersonate Finance Agent',
        destination: null,
        use_revoked: false,
        impersonate_with_agent: 'AGT-RES-001',
        is_demo_data: true,
      },
      'phantom-scenario-5-exfiltration': {
        agent_id: 'AGT-FIN-001',
        resource: 'FINANCIAL_DB',
        action: 'export',
        purpose: 'Phase 5 Scenario 5: Unauthorized confidential export attempt to unapproved external sink',
        destination: payload.custom_destination || 'ext-exfil-drop.untrusted',
        use_revoked: false,
        is_demo_data: true,
      },
    };

    const spec = scenarioMap[payload.scenario_id];
    if (!spec) {
      res.status(422).json({
        detail: `Unknown simulation scenario '${payload.scenario_id}'.`,
      });
      return;
    }
    const secret = spec.use_revoked
      ? 'tf_demo_revoked_invalid_credential_token'
      : spec.impersonate_with_agent
      ? store.demoSandboxSecrets.get(spec.impersonate_with_agent) ?? null
      : store.demoSandboxSecrets.get(spec.agent_id) ?? null;

    const result = SecurityGatewayEngine.evaluate(
      store,
      {
        agent_id: spec.agent_id,
        resource: spec.resource,
        action: spec.action,
        purpose: spec.purpose,
        request_id: reqId,
        destination: spec.destination,
        metadata: spec.is_demo_data ? { is_demo_data: true } : undefined,
      },
      secret
    );
    await sendWithPersistence(result);
  })
  );

  return router;
}

