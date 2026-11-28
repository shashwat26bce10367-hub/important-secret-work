# TRUSTFABRIC NEXUS — Disaster Recovery & Backup Guide

## 1. Recovery Objectives (RPO & RTO)

| Tier | Component | Target RPO | Target RTO | Backup Mechanism |
|---|---|---|---|---|
| Tier 0 | Audit, ProofLoop, ORACLE ZERO Evidence & Governance State | **15 minutes** | **30 minutes** | AES-256-GCM encrypted versioned recovery snapshots (`RecoverySnapshotService`) + Firestore PITR |
| Tier 1 | Durable Agent Queue & Replay State | **1 minute** | **10 minutes** | Redis AOF (`appendfsync everysec`) + RDB snapshots + stalled-job crash recovery (`recoverStalledJobs`) |
| Tier 2 | Cryptographic Agent Keys | **0 (immutable)** | **15 minutes** | Cloud KMS multi-region HSM key ring (never stored on application host) |

## 2. Encrypted Snapshot Format & Integrity Guarantees

TrustFabric's `encryptRecoverySnapshot` / `decryptRecoverySnapshot` (`server/services/recoverySnapshotService.ts`) provides cryptographically authenticated recovery bundles:

- **Cipher**: `AES-256-GCM` with 12-byte random IV and 16-byte authentication tag.
- **Key Derivation**: `scrypt` (`N=16384, r=8, p=1`) with unique 16-byte random salt per snapshot from `TRUSTFABRIC_BACKUP_ENCRYPTION_KEY` (minimum 24–32 characters).
- **Authenticated Additional Data (AAD)**: Bound to `trustfabric.encrypted-backup.v1:<snapshot_id>:<snapshot_digest>` so swapping snapshot metadata or tampering with a single byte fails decryption immediately.
- **Secret Scrubbing**: All private keys, raw tokens, and credentials are stripped (`secrets_stripped: true`) prior to encryption.
- **Fail-Closed Validation on Restore**: Decrypted snapshots must pass full `RecoverySnapshotService.validateSnapshot(...)` cross-module hash-chain verification (Audit + ProofLoop + ORACLE ZERO) before atomic recovery (`recoverAtomically`) mutates live state.

## 3. Current Environment Status (Honest Disclosure)

In the local workspace runtime, automated off-host cloud backup storage (`TRUSTFABRIC_BACKUP_PROVIDER`) is **UNCONFIGURED** (reported transparently by `getBackupReadinessStatus()` and `GET /api/v1/security/hardening-status`). All cryptographic encryption, decryption, tamper-detection, and atomic restore primitives are implemented and verified by automated tests.

## 4. Backup & Restore Procedure

### Creating an Encrypted Backup
1. Trigger a versioned snapshot via `POST /api/v1/system/snapshots` (requires `system:snapshot:create`).
2. Encrypt the snapshot envelope using `encryptRecoverySnapshot(snapshot, process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY)`.
3. Upload the resulting `trustfabric.encrypted-backup.v1` JSON artifact to an immutable/versioned GCS or S3 bucket with CMEK/SSE-KMS and Object Lock enabled.

### Atomic Disaster Recovery Restore
1. Retrieve the latest verified encrypted backup envelope from off-host storage.
2. Decrypt and validate with `decryptRecoverySnapshot(envelope, TRUSTFABRIC_BACKUP_ENCRYPTION_KEY)`. If tampered or corrupted, decryption throws immediately and the system remains fail-closed.
3. Restore atomically via `POST /api/v1/system/snapshots/recover` (requires `SUPER_ADMIN` with fresh step-up MFA when `TRUSTFABRIC_MFA_ENFORCEMENT_MODE=enforced`).
4. Run `GET /api/v1/system/integrity` and confirm `overall_status === "INTACT"` across all hash chains.
5. On server startup, `getDurableQueueProvider().recoverStalledJobs()` automatically re-queues any interrupted jobs whose worker lease expired during the outage.

## 5. Recommended DR Drill Schedule

- **Weekly**: Automated CI/cron test verifying snapshot creation → AES-256-GCM encryption → tamper rejection → clean decryption → atomic restore.
- **Monthly**: Staging failover drill validating Redis replica promotion and stalled durable queue recovery.
- **Quarterly**: Full region recovery tabletop and backup key rotation audit.
