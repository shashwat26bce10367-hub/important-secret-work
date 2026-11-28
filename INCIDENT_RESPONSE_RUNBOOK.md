# TRUSTFABRIC NEXUS — Security Incident Response Runbook

## 1. Severity Classification & Triage SLAs

All security detections flow into the centralized SIEM (`GET /api/v1/intelligence/telemetry`) and immutable ORACLE ZERO evidence ledger.

| Severity | Examples | Initial Triage SLA | Containment SLA |
|---|---|---|---|
| **CRITICAL** | Compromised agent key, active replay attack with valid signature, sandbox escape attempt, Redis outage fail-closed in prod, brute-force admin takeover | 15 minutes | 30 minutes |
| **HIGH** | Privileged MFA failure, cross-origin WebSocket hijack attempt, SSRF private-IP block, DataShadow confidential exfiltration block, malicious executable upload | 1 hour | 4 hours |
| **MEDIUM** | Repeated rate-limit violations, non-critical schema/input tampering, transient external API errors | 4 hours | 24 hours |
| **LOW / INFO** | Routine role audits, successful key rotations, snapshot creation | Daily review | N/A |

## 2. Playbook A — Suspected Privileged Operator Compromise

1. **Detect**: Alert on `AUTH_EVENT` / `MFA_FAILURE` (`suspicious: true`) in `GET /api/v1/intelligence/telemetry?category=AUTH_EVENT`.
2. **Contain Immediately**:
   - Call `POST /api/v1/auth/sessions/revoke` with `{ "uid": "<target_uid>", "reason": "Suspected compromise" }` (requires `SUPER_ADMIN` with fresh step-up MFA).
   - Active HTTP sessions AND active WebSocket connections (`/ws/agent-runtime`) for that UID are evicted immediately with code `4001`.
   - Downgrade role if necessary via `PATCH /api/v1/users/:uid/role` to `VIEWER`.
3. **Investigate**: Export SIEM audit report (`GET /api/v1/intelligence/telemetry/export?format=json`) and verify cross-module chain integrity (`GET /api/v1/system/integrity`).
4. **Recover**: Require hardware/TOTP MFA re-enrollment in Identity Platform before restoring privileges.

## 3. Playbook B — Compromised Autonomous AI Agent or Signing Key

1. **Detect**: Alert on `KEY_LIFECYCLE`, `REPLAY_ATTEMPT`, `AI_PROMPT_INJECTION`, or `TOOL_EXECUTION_FAILURE`.
2. **Contain Immediately**:
   - Quarantine/revoke the agent via DELEGATE ZERO (`POST /api/v1/agents/:agentId/suspend` or Security Response Plan execution).
   - Mark the agent's signing key `COMPROMISED` (immediately blocks signing and verification).
   - Revoke active delegations and credentials bound to the agent.
3. **Preserve Evidence**: Record/escalate the SIEM alert (`POST /api/v1/intelligence/telemetry/:eventId/escalate`) and verify ORACLE ZERO hash chain (`GET /api/v1/oracle/integrity`).
4. **Eradicate & Recover**: Inspect recent tool gateway executions and sandbox logs, patch prompt/tool policies, mint a fresh Ed25519 key version, and reactivate under heightened behavioral monitoring.

## 4. Playbook C — Replay Attack or Distributed Redis Outage

1. **Detect**: `REPLAY_ATTEMPT` spikes or `REPLAY_SERVICE_UNAVAILABLE` (`503` / fail-closed) alerts in SIEM and `GET /api/v1/security/hardening-status`.
2. **Verify Fail-Closed Posture**: Confirm `distributed_replay.metrics.fail_closed === true` and `distributed_rate_limiting.metrics.redis_outage_fail_closed_denials` incrementing during Redis unavailability — do NOT disable fail-closed protection to bypass an outage.
3. **Remediate**: Restore Redis cluster health/failover replica, verify TLS connectivity and latency (`redis_last_ping_ms`), and confirm `overall_status` returns to `OPERATIONAL`.

## 5. Playbook D — Sandbox Escape or SSRF Exfiltration Attempt

1. **Detect**: `TOOL_EXECUTION_FAILURE` (`COMMAND_INJECTION_BLOCKED`, `DOCKER_SOCKET_BLOCKED`, `METADATA_ENDPOINT_BLOCKED`, `PRIVILEGE_ESCALATION_BLOCKED`) or `SSRF_ATTEMPT`.
2. **Contain**: Confirm Stage 7 blocked the invocation prior to execution; suspend the originating agent and inspect its prompt/RAG inputs for indirect prompt injection.
3. **Harden**: Verify Docker sandbox worker host has zero orphaned containers (`docker ps -a --filter name=tf-sbx-`) and confirm seccomp profile integrity (`docker/sandbox-worker/seccomp-profile.json`).

## 6. Post-Incident Evidence Export & Review

1. Export SIEM telemetry in JSON and CSV (`GET /api/v1/intelligence/telemetry/export?format=json|csv`).
2. Create an encrypted recovery snapshot (`RecoverySnapshotService.createSnapshot` + `encryptRecoverySnapshot`) for forensic preservation.
3. Conduct a blameless post-mortem within 5 business days and add a regression test case to `tests/master-security-hardening.test.ts`.
