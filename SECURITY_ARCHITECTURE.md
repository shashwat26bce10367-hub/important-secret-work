# TRUSTFABRIC NEXUS — Enterprise Security Architecture

## 1. Defense-in-Depth Control Plane Overview

TrustFabric Nexus operates as a zero-trust AI agent security control plane built on Node.js 22+, Express, TypeScript, WebSocket (`ws`), React 19, Vite, and Firebase/Firestore. All five original TrustFabric modules (**DELEGATE ZERO**, **DATASHADOW**, **PHANTOMNET**, **PROOFLOOP**, **ORACLE ZERO**), Stages 7A–7F AI security controls, and Phases A–D agent orchestration run behind a unified server-side security perimeter.

```
[Browser / Operator UI (React 19, No Client Secrets, In-Memory Token Only)]
        │  HTTPS / WSS (Strict Origin + CSP + HSTS + CORS Allowlist)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    TRUSTFABRIC EXPRESS SECURITY GATEWAY                 │
│  • Request Size & Timeout Guards   • Security Headers (CSP/HSTS/XFO)   │
│  • Distributed Rate Limiter (Redis Lua Sliding Window + Abuse Block)   │
│  • Firebase ID Token Verification + Server-Side RBAC (5 Enterprise Roles)│
│  • Privileged MFA & Step-Up Auth Enforcement + Session Revocation      │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────────┐  ┌─────────────────────┐  ┌─────────────────────────┐
│ CRYPTO & IDENTITY │  │ AI AGENT RUNTIME &  │  │ TELEMETRY, EVIDENCE &   │
│  • KMS Provider   │  │ TOOL SANDBOX        │  │ RECOVERY                │
│    (GCP/AWS/Dev)  │  │  • 13-Stage Secure  │  │  • Centralized SIEM     │
│  • Non-Exportable │  │    Tool Gateway     │  │    Telemetry Service    │
│    Ed25519 Keys   │  │  • Isolated Docker  │  │  • ORACLE ZERO Hash     │
│  • Distributed    │  │    Sandbox Worker   │  │    Chain & Evidence     │
│    Redis Replay   │  │    (Non-Root, RO,   │  │  • PROOFLOOP Verifier   │
│    (SET NX PX)    │  │    Network=None,    │  │  • AES-256-GCM Encrypted│
│  • DELEGATE ZERO  │  │    Seccomp)         │  │    DR Snapshots         │
│  • DATASHADOW DLP │  │  • Durable Redis    │  │  • Outbound DNS-Pinned  │
│    & Upload Guard │  │    Queue + DLQ      │  │    SSRF Guard           │
└───────────────────┘  └─────────────────────┘  └─────────────────────────┘
```

## 2. Trust Boundaries & Zero-Trust Invariants

| Trust Boundary | Security Control | Failure Mode |
|---|---|---|
| Browser ↔ API Gateway | Strict CORS allowlist (wildcards forbidden in prod), Helmet-grade headers, HTTPS-only cookies/tokens kept in memory (never `localStorage`), Zod schema validation | Fail Closed (`400`/`403`) |
| Browser ↔ WebSocket (`/ws/agent-runtime`) | Origin allowlist validation (CSWSH prevention), no query-string tokens, first-frame/header auth, revoked/expired session eviction, per-connection sliding-window rate limit | Fail Closed (`403`/`4001`/`4029`) |
| Agent ↔ Agent / Gateway | Ed25519 signatures via KMS abstraction (`ED25519` only — algorithm confusion blocked), atomic Redis `SET NX PX` replay & cross-agent nonce protection, SHA-256 request fingerprinting | Fail Closed (`REPLAY_SERVICE_UNAVAILABLE` / `INVALID_SIGNATURE`) |
| Operator ↔ Privileged Controls | 5-role RBAC matrix (`SUPER_ADMIN`, `SECURITY_ADMIN`, `OPERATOR`, `AUDITOR`, `VIEWER`), server-side MFA & step-up freshness enforcement (`mfaEnforcement.ts`), server-side session revocation watermark | Fail Closed (`401`/`403`) |
| AI Agent ↔ Tools | 13-stage `SecureToolExecutionGateway`, Stage 7 strict schema + `SandboxExecutionWorker` argument validation (command injection, traversal, host fs, `docker.sock`, cloud metadata, private network, privilege escalation), isolated non-root read-only Docker container worker (`--network=none`, `--cap-drop=ALL`, seccomp) | Fail Closed (`BLOCKED`) |
| Server ↔ External Hosts | `outboundGuard.ts` strict HTTPS + host allowlist + DNS resolution timeout + private/loopback/IPv6/NAT64 blocking + IP-pinned TLS transport + redirect rejection | Fail Closed (`OutboundSecurityError`) |
| Persistence & Recovery | Authoritative `firestore.rules` (linted via `@firebase/eslint-plugin-security-rules`), tamper-evident SHA-256 hash chains across Audit / ProofLoop / Oracle Zero, AES-256-GCM + scrypt encrypted DR snapshots | Fail Closed (`503` / `422`) |

## 3. Cryptographic & Key Management Boundary

- **Provider Abstraction (`server/security/kmsProvider.ts`)**: Unified `KeyManagementProvider` interface supporting `GoogleCloudKmsProvider`, `AwsKmsProvider`, and `LocalDevKmsProvider`.
- **Non-Exportable Keys**: Private key handles never leave the KMS provider or process-local `Map<string, crypto.KeyObject>`; all public metadata explicitly enforces `exportable_private_key: false`.
- **Lifecycle States**: `ACTIVE` → `PENDING_ROTATION` → `ROTATED` (historical verification only) | `EXPIRED` | `REVOKED` | `COMPROMISED` (immediate sign & verify block).
- **Algorithm Pinning**: Only `ED25519` is accepted; any downgrade or confusion attempt (`RS256`, `HS256`, `none`) raises `KmsSecurityError('KMS_ALGORITHM_CONFUSION')` and emits CRITICAL SIEM telemetry.

## 4. Truthful Environment Status Reporting

The control plane never fabricates active status for unconfigured cloud dependencies. `GET /api/v1/security/hardening-status` aggregates live status across all 8 hardening domains using five explicit states: `OPERATIONAL`, `DEGRADED`, `BLOCKED`, `UNCONFIGURED`, and `CRITICAL`.
