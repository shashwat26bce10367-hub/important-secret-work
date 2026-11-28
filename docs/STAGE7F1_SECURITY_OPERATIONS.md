# TRUSTFABRIC NEXUS — Stage 7F.1 Security Operations & Configuration Guide

## 1. Controlled Bootstrap Administrator Initialization

Hardcoded personal administrator emails have been removed from all backend code, frontend code, Firestore security rules, and environment templates. Bootstrap administrator privilege elevation is **disabled by default**.

### Initialization Procedure (First-Time Setup)
1. Provision a dedicated administrator account in Firebase Authentication and verify its email address.
2. Temporarily configure the following environment variables on the backend server only:
   - `TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED=true`
   - `TRUSTFABRIC_BOOTSTRAP_ADMIN_UID=<firebase-uid>` (preferred) and/or `TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL=<verified-admin-email>`
3. Start the server and sign in as the configured bootstrap administrator to assign persistent RBAC roles (`SUPER_ADMIN`, `SECURITY_ADMIN`, `SECURITY_ANALYST`, `AUDITOR`, `VIEWER`) in the Firestore `/users/{uid}` directory (and Firebase Auth custom claim `rbac_role="SUPER_ADMIN"` where Firebase Admin SDK credentials are configured).
4. **Immediately disable bootstrap mode** after initialization by setting:
   - `TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED=false`
   - Clear `TRUSTFABRIC_BOOTSTRAP_ADMIN_UID` and `TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL`
   - Restart the backend process.

### Security Invariants
- Empty or malformed bootstrap configuration never grants `SUPER_ADMIN`.
- In production (`NODE_ENV=production`), setting `TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED=true` without a valid UID or email causes startup configuration validation to fail closed.
- Legacy `admin` or `SECURITY_ADMIN` roles are **never** automatically promoted to `SUPER_ADMIN`.
- Self-created Firestore `/users/{uid}` profiles are strictly restricted to `VIEWER` (`role == 'user'`).

---

## 2. Safe Demo Data Seeding Default

Synthetic demonstration agents, credentials, policies, and telemetry are **disabled by default** (`TRUSTFABRIC_SEED_DEMO_DATA=false`).

- **Default / Production Behavior**: The authoritative backend starts clean with zero seeded demo entities.
- **Production Enforcement**: Setting `TRUSTFABRIC_SEED_DEMO_DATA=true` while `NODE_ENV=production` is rejected at startup.
- **Hackathon / Local Demonstration Opt-In**: Explicitly set `TRUSTFABRIC_SEED_DEMO_DATA=true` in a non-production environment (`NODE_ENV=development`) before starting the server.

---

## 3. Authenticated Dual-Control Enforcement Workflow

High-impact Stage 7F enforcement actions (`QUARANTINE`, `CONTAIN`, `REVOKE_CREDENTIAL`, `SUSPEND_AGENT`) and authorized policy exceptions require **server-side authenticated dual control**:

1. Operator A (`SECURITY_ADMIN` or `SUPER_ADMIN`) calls `POST /api/v1/ai-risk/enforcement/evaluate` (producing a `PENDING_DUAL_APPROVAL` decision with a canonical SHA-256 `bindingDigest`).
2. Operator B (a **distinct**, active, non-suspended `SECURITY_ADMIN` or `SUPER_ADMIN` with their own verified session token) calls `POST /api/v1/ai-risk/enforcement/:decisionId/approve` (or `/reject`).
   - Request-body approver fields (`approverActor`, `approverKey`) are rejected by strict Zod validation (`HTTP 400`).
   - Self-approval, synthetic approvers, unauthorized roles (`VIEWER`, `AUDITOR`, `SECURITY_ANALYST`), suspended operators, expired approvals, replayed approvals, and payload/binding mismatches are rejected.
3. Execution via `POST /api/v1/ai-risk/enforcement/execute` verifies the active approval record, marks it `CONSUMED` (single-use anti-replay), performs a **fail-closed pre-execution evidence check** across `AuditService`, `PROOFLOOP`, and `ORACLE ZERO`, mutates authoritative state, and runs independent canonical closed-loop verification.

---

## 4. Dependency & Supply-Chain Reproducibility Audit

- **Active Lockfile**: `bun.lock` (present in repository root; verified with Bun `1.4.4`). No `package-lock.json` is maintained alongside `bun.lock`.
- **Real Audit Command Executed**: `bun audit`
- **Observed Findings**:
  - 2 transitive advisories in `@grpc/grpc-js@1.9.16` (pulled transitively via `firebase > @firebase/firestore-compat > @firebase/firestore > @grpc/grpc-js`; server-side `firebase-admin` already resolves `@grpc/grpc-js@1.14.7`):
    - **HIGH** `GHSA-m9gg-hp2v-232j` (`<1.13.6`): `getAuthContext` allows unauthorized certificates.
    - **LOW** `GHSA-f596-whhp-79r4` (`<1.13.6`): Server error messages transmitted in status messages.
- **Policy**: No arbitrary package upgrades were performed during Stage 7F.1 remediation to preserve lockfile reproducibility and Firebase SDK stability. Production deployments should evaluate upgrading the Firebase client SDK line when `@firebase/firestore` updates its `@grpc/grpc-js` range.

---

## 5. Honest Remaining Platform Limitations

- **Process-Local State**: Runtime rate-limiting, credential replay caches, Stage 7F approval records (`PROCESS_LOCAL_APPROVAL_STATE`), and in-memory evidence (`PROCESS_LOCAL_RAM`) are process-local unless backed by Redis / durable Firestore commits.
- **MFA Status**: `NOT_CONFIGURED` (depends on Firebase Identity Platform MFA enrollment).
- **Firebase Custom Claims**: `BLOCKED_BY_PLATFORM_LIMITATION` in sandbox environments without Firebase Admin service-account credentials.
- **Firebase App Check**: `NOT_CONFIGURED`.
- **Firestore Rules Verification**: Validated statically via `npm run lint:rules` (`@firebase/eslint-plugin-security-rules`) and `firestore.rules.test.ts`; live Firebase Emulator Suite runtime testing is not available in this sandbox.
- **AI Supply-Chain Model Integrity**: Hosted LLM APIs expose configuration/model metadata verification only (no local binary weight hash verification); external CVE feeds are marked `VULNERABILITY_INTELLIGENCE_UNAVAILABLE`.
- **Legacy `/backend` Python Directory**: Isolated and deprecated — never mounted or started by the authoritative Node.js + Express runtime (`server.ts`).
