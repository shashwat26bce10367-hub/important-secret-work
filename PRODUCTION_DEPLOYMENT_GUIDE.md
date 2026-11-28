# TRUSTFABRIC NEXUS — Production Deployment Guide

## 1. Prerequisites & Required External Infrastructure

Running TrustFabric Nexus in **production** (`NODE_ENV=production` and `TRUSTFABRIC_ENV=production`) requires external hardened infrastructure. When any required production dependency is missing, TrustFabric fails closed rather than silently degrading.

| Dependency | Purpose | Minimum Requirement |
|---|---|---|
| **Redis 7+ (TLS)** | Distributed replay protection (`SET NX PX`), distributed sliding-window rate limiting, durable agent queue, distributed job locks, session revocation watermarks | TLS (`rediss://`), strong AUTH password, AOF + RDB persistence, private VPC network |
| **Cloud KMS / HSM** | Non-exportable Ed25519 agent signing keys & versioned rotation | Google Cloud KMS (`gcp_kms`) or AWS KMS (`aws_kms`) with least-privilege IAM |
| **Google Cloud Identity Platform** | Server-side TOTP / WebAuthn MFA & step-up authentication for `SUPER_ADMIN` and `SECURITY_ADMIN` | Firebase project upgraded to Blaze + Identity Platform MFA enabled |
| **Docker Engine + Seccomp** | OS-isolated non-root AI tool sandbox execution | Docker 24+ with `docker/sandbox-worker/Dockerfile` built as `trustfabric-sandbox-worker:latest` |
| **Encrypted Off-Host Backup Storage** | Automated AES-256-GCM DR snapshots (RPO 15m / RTO 30m) | GCS bucket with CMEK + Object Lock or S3 bucket with SSE-KMS + Object Lock |

## 2. Pre-Deployment Build & Security Verification

Run the automated build and security pipeline before deploying any release:

```bash
npm ci
npm run build
npm run lint
npm run security:scan
npm run security:dependencies
npx vitest run --fileParallelism=false
```

Build the isolated AI tool sandbox image:

```bash
docker build -t trustfabric-sandbox-worker:latest ./docker/sandbox-worker
```

## 3. Production Environment Configuration

1. Copy `.env.example` to your secret manager (Google Secret Manager / AWS Secrets Manager / Vault) — **never commit real secrets to the repository**.
2. Set aligned environment variables:
   - `NODE_ENV=production`
   - `TRUSTFABRIC_ENV=production`
   - `TRUSTFABRIC_CORS_ORIGINS=https://nexus.yourdomain.com` (explicit HTTPS origins; `*` is rejected on startup)
   - `TRUSTFABRIC_ADMIN_KEY` (≥ 32 random chars, high entropy)
   - `TRUSTFABRIC_SESSION_SECRET` (≥ 32 random chars, distinct from admin key)
   - `TRUSTFABRIC_REDIS_URL=rediss://:<strong-password>@redis.internal:6380`
   - `TRUSTFABRIC_REDIS_TLS=true`
   - `TRUSTFABRIC_REPLAY_FAIL_CLOSED=true`
   - `TRUSTFABRIC_KMS_PROVIDER=gcp_kms` (plus `TRUSTFABRIC_KMS_PROJECT_ID`, `TRUSTFABRIC_KMS_LOCATION`, `TRUSTFABRIC_KMS_KEYRING`, `TRUSTFABRIC_KMS_KEY_ID`, `TRUSTFABRIC_KMS_CREDENTIALS`)
   - `TRUSTFABRIC_MFA_ENFORCEMENT_MODE=enforced`
   - `TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED=true`
   - `TRUSTFABRIC_SANDBOX_MODE=docker`
   - `TRUSTFABRIC_SANDBOX_IMAGE=trustfabric-sandbox-worker:latest`
   - `TRUSTFABRIC_BACKUP_PROVIDER=gcs` (or `s3`) + `TRUSTFABRIC_BACKUP_ENCRYPTION_KEY` (≥ 32 chars)
   - `TRUSTFABRIC_SEED_DEMO_DATA=false`
   - `TRUSTFABRIC_ALLOW_BOOTSTRAP_ADMIN=false`

## 4. Container Orchestration Deployment

Use the provided hardened production compose baseline (`docker-compose.production.yml`) as the reference stack (or translate its security directives to Cloud Run / GKE / ECS):

- Non-root UID `65532` across application and sandbox containers.
- Read-only root filesystems (`read_only: true`) with size-bounded `noexec,nosuid` `/tmp` tmpfs mounts.
- All Linux capabilities dropped (`cap_drop: [ALL]`) and `no-new-privileges:true`.
- Private internal bridge network for Redis (`internal: true`) and `--network=none` for tool sandbox containers.
- Zero `privileged: true` flags and zero `/var/run/docker.sock` mounts into untrusted worker containers.

Deploy with:

```bash
docker compose -f docker-compose.production.yml up -d
```

## 5. Post-Deployment Verification Checklist

1. `GET /api/v1/health` returns `status: "HEALTHY"`, `rate_limiter_scope: "DISTRIBUTED_REDIS"`, `replay_protection_scope: "DISTRIBUTED_REDIS"`.
2. Authenticated `GET /api/v1/security/hardening-status` reports `OPERATIONAL` for:
   - `distributed_replay`
   - `kms_key_lifecycle`
   - `privileged_mfa`
   - `sandbox_isolation`
   - `distributed_rate_limiting`
   - `durable_agent_queue`
   - `backup_disaster_recovery`
   - `siem_telemetry`
3. Verify `PATCH /api/v1/users/:uid/role` returns `403 MFA_REQUIRED` for a non-MFA admin token.
4. Verify cross-origin WebSocket upgrades to `/ws/agent-runtime` from an untrusted `Origin` return `403`.
5. Confirm TLS 1.2+/1.3 termination, HSTS headers, and CSP enforcement at the ingress load balancer.
