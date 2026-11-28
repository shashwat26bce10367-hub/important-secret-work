# TRUSTFABRIC NEXUS — Security Configuration Reference

All security configuration is centralized in `server/config.ts`, validated fail-closed at startup via `validateConfigSecurity(cfg)`, and documented as placeholders in `.env.example`.

## 1. Core Runtime & Transport

| Variable | Default | Production Requirement | Description |
|---|---|---|---|
| `NODE_ENV` | `development` | `production` (must match `TRUSTFABRIC_ENV`) | Node runtime environment; conflicting values fail closed at startup |
| `TRUSTFABRIC_ENV` | `development` | `production` | TrustFabric control-plane mode |
| `PORT` | `3000` | `1–65535` | HTTP/WebSocket server bind port |
| `TRUSTFABRIC_CORS_ORIGINS` | `http://localhost:3000` | Explicit comma-separated HTTPS origins | Wildcard `*` is rejected in production; also enforced on WebSocket `Origin` header |
| `TRUSTFABRIC_TRUST_PROXY` | `false` | `true` only behind trusted reverse proxy | Controls whether `X-Forwarded-For` is trusted for rate-limiting IP extraction |
| `TRUSTFABRIC_MAX_REQUEST_BYTES` | `1048576` (1 MiB) | `≤ 2097152` | Maximum JSON/body request size |
| `TRUSTFABRIC_REQUEST_TIMEOUT_MS` | `30000` | `1000–120000` | HTTP server request timeout |

## 2. Authentication, Secrets & Privileged MFA

| Variable | Default | Production Requirement | Description |
|---|---|---|---|
| `TRUSTFABRIC_ADMIN_KEY` | Dev fallback only | High-entropy ≥ 32 chars (no placeholders) | Local dev/test admin key (disabled for HMAC session login in prod) |
| `TRUSTFABRIC_SESSION_SECRET` | Dev fallback only | High-entropy ≥ 32 chars, distinct from admin key | HMAC signing secret for bounded sessions |
| `TRUSTFABRIC_MFA_ENFORCEMENT_MODE` | `unconfigured` | `enforced` | Controls server-side privileged MFA enforcement (`enforced` \| `advisory` \| `unconfigured`) |
| `TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED` | `false` | `true` | Indicates Google Cloud Identity Platform MFA is active |
| `TRUSTFABRIC_STEP_UP_MAX_AGE_SECONDS` | `900` (15m) | `300–900` | Max `auth_time` age for step-up privileged operations |
| `TRUSTFABRIC_PRIVILEGED_SESSION_TTL_SECONDS` | `3600` (1h) | `900–3600` | Maximum privileged session lifetime |
| `TRUSTFABRIC_SEED_DEMO_DATA` | `true` (dev) / `false` (prod) | `false` | Disables synthetic demo records in production |
| `TRUSTFABRIC_ALLOW_BOOTSTRAP_ADMIN` | `false` | `false` | Disables bootstrap admin elevation in production |

## 3. Distributed Redis, Replay Protection & Rate Limiting

| Variable | Default | Production Requirement | Description |
|---|---|---|---|
| `TRUSTFABRIC_REDIS_URL` | *(empty)* | `rediss://...` (TLS) | Shared Redis endpoint for replay protection, rate limiting, durable queue, and session revocation |
| `TRUSTFABRIC_REDIS_TLS` | `false` | `true` | Enforces TLS transport for Redis connections |
| `TRUSTFABRIC_REPLAY_TTL_SECONDS` | `900` | `300–3600` | Nonce & message-ID retention window in Redis (`SET NX PX`) |
| `TRUSTFABRIC_REPLAY_MAX_CLOCK_SKEW_SECONDS` | `300` | `60–300` | Maximum permitted envelope clock skew |
| `TRUSTFABRIC_REPLAY_FAIL_CLOSED` | `true` | `true` | Denies requests (`REPLAY_SERVICE_UNAVAILABLE`) if Redis is unreachable |

## 4. Enterprise KMS & Key Lifecycle

| Variable | Default | Production Requirement | Description |
|---|---|---|---|
| `TRUSTFABRIC_KMS_PROVIDER` | `local_dev` | `gcp_kms` or `aws_kms` | Active cryptographic key management provider |
| `TRUSTFABRIC_KMS_PROJECT_ID` | *(empty)* | GCP project ID | Required when `gcp_kms` is selected |
| `TRUSTFABRIC_KMS_LOCATION` | *(empty)* | GCP region / AWS region | KMS key ring region |
| `TRUSTFABRIC_KMS_KEYRING` | *(empty)* | GCP key ring name | Required for `gcp_kms` |
| `TRUSTFABRIC_KMS_KEY_ID` | *(empty)* | Cloud KMS key name / AWS ARN | Target asymmetric signing key resource |
| `TRUSTFABRIC_KMS_CREDENTIALS` | *(empty)* | Secret-manager IAM credential / bearer | Auth material for Cloud KMS signing API |

## 5. AI Tool Sandbox, SIEM & Backups

| Variable | Default | Production Requirement | Description |
|---|---|---|---|
| `TRUSTFABRIC_SANDBOX_MODE` | `subprocess` | `docker` | Tool sandbox execution mode (`docker` requires Docker daemon) |
| `TRUSTFABRIC_SANDBOX_IMAGE` | `trustfabric-sandbox-worker:latest` | Pinned immutable image digest | Hardened non-root sandbox worker image |
| `TRUSTFABRIC_SANDBOX_TIMEOUT_MS` | `10000` | `250–60000` | Hard execution timeout per sandboxed tool invocation |
| `TRUSTFABRIC_TELEMETRY_RETENTION_HOURS` | `168` (7d) | `168–2160` | Retention horizon for in-process SIEM telemetry buffer |
| `TRUSTFABRIC_BACKUP_PROVIDER` | `unconfigured` | `gcs` or `s3` | Off-host encrypted backup storage provider |
| `TRUSTFABRIC_BACKUP_ENCRYPTION_KEY` | *(empty)* | ≥ 32 chars high-entropy secret | Master passphrase for AES-256-GCM + scrypt DR snapshots |
