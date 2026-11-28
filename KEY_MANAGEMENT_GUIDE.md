# TRUSTFABRIC NEXUS — Cryptographic Key Management Guide

## 1. Key Architecture & Non-Exportable Enforcement

All autonomous agent signing keys are managed through the centralized `KeyManagementProvider` abstraction (`server/security/kmsProvider.ts`).

- **Supported Algorithm**: `ED25519` exclusively. Any request specifying `RS256`, `HS256`, `ES256`, or `none` is rejected with `KmsSecurityError('KMS_ALGORITHM_CONFUSION')` and logged as a `CRITICAL` SIEM event.
- **Private Key Isolation**: Private keys are NEVER written to Firestore, API responses, audit logs, ORACLE ZERO evidence records, environment dumps, or frontend state (`exportable_private_key: false`).
- **Tenant & Ownership Binding**: Every signing and verification call enforces strict `(tenant_id, agent_id, key_id)` binding. Cross-tenant or cross-agent key substitution throws `KMS_TENANT_VIOLATION` or `KMS_OWNERSHIP_VIOLATION`.

## 2. Supported KMS Providers

| Provider | Env Setting | Storage Boundary | Production Approved? |
|---|---|---|---|
| **Google Cloud KMS** | `TRUSTFABRIC_KMS_PROVIDER=gcp_kms` | HSM / Cloud KMS asymmetric signing (`v1` REST API via `outboundGuard.ts`) | **Yes** |
| **AWS KMS** | `TRUSTFABRIC_KMS_PROVIDER=aws_kms` | AWS KMS HSM-backed asymmetric signing | **Yes** |
| **Local Development Provider** | `TRUSTFABRIC_KMS_PROVIDER=local_dev` | Process-local `Map<string, crypto.KeyObject>` in Node RAM | **No** (reports `DEGRADED` in dev, `CRITICAL` in prod) |

When `gcp_kms` or `aws_kms` is selected without valid credentials/resource identifiers, the provider reports `status: "UNCONFIGURED"` and **fails closed** (`KMS_UNCONFIGURED`) on all signing and key creation operations.

## 3. Key Lifecycle States & Zero-Downtime Rotation

```
  [ACTIVE] ──beginRotation──▶ [PENDING_ROTATION] ──completeRotation──▶ [ROTATED]
     │                               │                                      │
     ├── TTL expiry ──▶ [EXPIRED]    ├── revokeKey ──▶ [REVOKED]            └── historical verify only
     └── markCompromised ────────────────────────────▶ [COMPROMISED] (sign & verify blocked immediately)
```

### Standard Scheduled Rotation (Recommended Every 30–90 Days)
1. **Begin Rotation**: Call `kms.beginRotation({ agent_id, tenant_id, actor })`. A new `ACTIVE` key version (`v+1`) is minted while the previous version moves to `PENDING_ROTATION` (verifying in-flight messages without downtime).
2. **Drain In-Flight Messages**: Wait at least `TRUSTFABRIC_REPLAY_TTL_SECONDS` (default 900s) so in-flight signed envelopes complete verification.
3. **Complete Rotation**: Call `kms.completeRotation({ agent_id, tenant_id, actor })`. Previous keys transition to `ROTATED` (signing blocked; historical audit verification permitted when `allow_rotated_historical: true`).

## 4. Emergency Compromise Response

If an agent runtime host, key version, or credential is suspected of compromise:
1. Invoke `kms.markCompromised(...)` and `AgentCryptographicIdentityService.markAgentKeyCompromised(...)`.
2. The private key handle is immediately purged from memory, state transitions to `COMPROMISED`, and **both** signing and verification using that `key_id` are immediately blocked.
3. All active DELEGATE ZERO credentials for the affected agent should be revoked, and a new key version provisioned only after host remediation.
4. Confirm the `KEY_LIFECYCLE` (`CRITICAL`) SIEM event and immutable ORACLE ZERO audit record were recorded.

## 5. Secrets & Backup Encryption Key Rotation

- **Admin & Session Secrets (`TRUSTFABRIC_ADMIN_KEY`, `TRUSTFABRIC_SESSION_SECRET`)**: Rotate every 90 days via secret manager; invalidate active sessions via `POST /api/v1/auth/sessions/revoke`.
- **DR Backup Encryption Key (`TRUSTFABRIC_BACKUP_ENCRYPTION_KEY`)**: Derived via `scrypt` (`N=16384, r=8, p=1`) with unique 16-byte random salt and 12-byte random IV per snapshot using `AES-256-GCM` with authenticated metadata (`AAD`). Retain previous backup keys in read-only KMS archive for historical snapshot decryption until retention expires.
