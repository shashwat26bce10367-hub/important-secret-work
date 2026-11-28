/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { getConfig, isProductionEnvironment } from '../config.ts';
import { DistributedRateLimiter } from './distributedRateLimit.ts';
import { DistributedReplayService } from './distributedReplay.ts';
import { getActiveKmsProvider } from './kmsProvider.ts';
import { getMfaPolicySnapshot } from './mfaEnforcement.ts';
import { getSharedRedisAdapter } from './redisClient.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';
import { SandboxExecutionWorker } from '../services/aiSecurity/sandboxExecutionWorker.ts';
import { getDurableQueueProvider } from '../services/agentRuntime/durableQueueAdapter.ts';
import { getBackupReadinessStatus } from '../services/recoverySnapshotService.ts';

export type HardeningControlStatus =
  | 'OPERATIONAL'
  | 'DEGRADED'
  | 'BLOCKED'
  | 'UNCONFIGURED'
  | 'CRITICAL';

export interface HardeningControlSummary {
  id: string;
  label: string;
  status: HardeningControlStatus;
  mode: string;
  active: boolean;
  disclaimer: string;
  metrics: Record<string, string | number | boolean | null>;
}

export interface SecurityHardeningStatusReport {
  overall_status: HardeningControlStatus;
  checked_at: string;
  environment: string;
  is_production: boolean;
  redis_configured: boolean;
  controls: {
    distributed_replay: HardeningControlSummary;
    kms_key_lifecycle: HardeningControlSummary;
    privileged_mfa: HardeningControlSummary;
    sandbox_isolation: HardeningControlSummary;
    distributed_rate_limiting: HardeningControlSummary;
    durable_agent_queue: HardeningControlSummary;
    backup_disaster_recovery: HardeningControlSummary;
    siem_telemetry: HardeningControlSummary;
    external_siem: HardeningControlSummary;
    telemetry_persistence: HardeningControlSummary;
  };
  telemetry: ReturnType<typeof SecurityTelemetryService.getMetrics>;
}

function computeOverallStatus(
  statuses: HardeningControlStatus[]
): HardeningControlStatus {
  if (statuses.includes('CRITICAL')) return 'CRITICAL';
  if (statuses.includes('BLOCKED')) return 'BLOCKED';
  if (statuses.includes('UNCONFIGURED')) return 'UNCONFIGURED';
  if (statuses.includes('DEGRADED')) return 'DEGRADED';
  return 'OPERATIONAL';
}

/**
 * Computes a truthful, live snapshot of all enterprise security hardening
 * controls. Never fabricates OPERATIONAL status for unconfigured cloud
 * services, missing Redis, missing KMS, missing Identity Platform MFA,
 * or unavailable Docker daemon.
 */
export async function getSecurityHardeningStatus(): Promise<SecurityHardeningStatusReport> {
  const cfg = getConfig();
  const isProd = isProductionEnvironment(cfg.env);
  const redisAdapter = getSharedRedisAdapter();
  const redisConfigured = Boolean(redisAdapter && redisAdapter.mode === 'REDIS_REMOTE');

  const [replayHealth, rateLimitHealth, sandboxHealth, queueHealth] =
    await Promise.all([
      DistributedReplayService.checkHealth(),
      DistributedRateLimiter.checkHealth(),
      SandboxExecutionWorker.getHealth(),
      getDurableQueueProvider().getHealth(),
    ]);

  const kmsHealth = getActiveKmsProvider().getHealth();
  const mfaPolicy = getMfaPolicySnapshot();
  const backupStatus = getBackupReadinessStatus();
  const telemetry = SecurityTelemetryService.getMetrics();
  const telemetryHealth = SecurityTelemetryService.getTelemetryHealth();

  const distributed_replay: HardeningControlSummary = {
    id: 'distributed_replay',
    label: 'Distributed Replay Protection',
    status: replayHealth.status,
    mode: replayHealth.backend_mode,
    active: replayHealth.status === 'OPERATIONAL',
    disclaimer:
      replayHealth.backend_mode === 'DISTRIBUTED_REDIS'
        ? 'Shared Redis atomic SET NX PX replay store active with fail-closed semantics.'
        : 'Shared Redis is not configured in this runtime; replay checks use an isolated local adapter (fail-closed in production when Redis is absent).',
    metrics: {
      fail_closed: replayHealth.fail_closed,
      ttl_seconds: replayHealth.ttl_seconds,
      max_clock_skew_seconds: replayHealth.max_clock_skew_seconds,
      checks_total: replayHealth.checks_total,
      replays_blocked: replayHealth.replays_blocked,
      cross_agent_nonce_blocked: replayHealth.cross_agent_nonce_blocked,
      redis_connected: replayHealth.redis_connected,
      redis_last_ping_ms: replayHealth.redis_last_ping_ms,
    },
  };

  const kms_key_lifecycle: HardeningControlSummary = {
    id: 'kms_key_lifecycle',
    label: 'KMS & Cryptographic Key Lifecycle',
    status: kmsHealth.status,
    mode: kmsHealth.provider,
    active: kmsHealth.cloud_kms_active,
    disclaimer: kmsHealth.disclaimer,
    metrics: {
      cloud_kms_active: kmsHealth.cloud_kms_active,
      non_exportable_enforced: kmsHealth.non_exportable_enforced,
      algorithm_policy: kmsHealth.algorithm_policy,
      active_keys: kmsHealth.active_keys,
      rotated_keys: kmsHealth.rotated_keys,
      revoked_keys: kmsHealth.revoked_keys,
      compromised_keys: kmsHealth.compromised_keys,
      total_sign_operations: kmsHealth.total_sign_operations,
      denied_sign_operations: kmsHealth.denied_sign_operations,
    },
  };

  const privileged_mfa: HardeningControlSummary = {
    id: 'privileged_mfa',
    label: 'Privileged MFA & Step-Up Authentication',
    status: mfaPolicy.status,
    mode: mfaPolicy.enforcement_mode,
    active: mfaPolicy.server_side_enforcement_active,
    disclaimer: mfaPolicy.disclaimer,
    metrics: {
      identity_platform_configured: mfaPolicy.identity_platform_configured,
      server_side_enforcement_active: mfaPolicy.server_side_enforcement_active,
      step_up_max_age_seconds: mfaPolicy.step_up_max_age_seconds,
      privileged_session_ttl_seconds: mfaPolicy.privileged_session_ttl_seconds,
      revoked_principals_count: mfaPolicy.revoked_principals_count,
      failed_auth_attempts_window: mfaPolicy.failed_auth_attempts_window,
      suspicious_logins_detected: mfaPolicy.suspicious_logins_detected,
    },
  };

  const sandbox_isolation: HardeningControlSummary = {
    id: 'sandbox_isolation',
    label: 'AI Tool Sandbox Isolation',
    status: sandboxHealth.status,
    mode: sandboxHealth.mode,
    active: sandboxHealth.container_isolation_active,
    disclaimer: sandboxHealth.disclaimer,
    metrics: {
      docker_daemon_available: sandboxHealth.docker_daemon_available,
      container_isolation_active: sandboxHealth.container_isolation_active,
      sandbox_image_configured: sandboxHealth.sandbox_image_configured,
      sandbox_image: sandboxHealth.sandbox_image,
      seccomp_profile_present: sandboxHealth.seccomp_profile_present,
      non_root_enforced: sandboxHealth.non_root_enforced,
      docker_socket_mounted: sandboxHealth.docker_socket_mounted,
      privileged_containers_allowed: sandboxHealth.privileged_containers_allowed,
      total_executions: sandboxHealth.total_executions,
      blocked_adversarial_attempts: sandboxHealth.blocked_adversarial_attempts,
    },
  };

  const distributed_rate_limiting: HardeningControlSummary = {
    id: 'distributed_rate_limiting',
    label: 'Distributed Rate Limiting & Abuse Controls',
    status: rateLimitHealth.status,
    mode: rateLimitHealth.backend,
    active:
      rateLimitHealth.backend === 'DISTRIBUTED_REDIS' &&
      rateLimitHealth.redis_connected &&
      rateLimitHealth.status === 'OPERATIONAL',
    disclaimer:
      rateLimitHealth.backend === 'DISTRIBUTED_REDIS' &&
      rateLimitHealth.redis_connected
        ? 'Shared Redis sliding-window distributed rate limiter is verified connected and active across instances.'
        : rateLimitHealth.backend === 'DISTRIBUTED_REDIS'
        ? `Shared Redis rate limiter is BLOCKED/UNREACHABLE (${rateLimitHealth.last_error ?? 'PING failed'}); sensitive endpoints fail closed with HTTP 503.`
        : 'Using process-local rate limit fallback because TRUSTFABRIC_REDIS_URL is not configured (production sensitive routes fail closed).',
    metrics: {
      total_checks: rateLimitHealth.total_checks,
      total_blocked: rateLimitHealth.total_blocked,
      abuse_temp_blocks: rateLimitHealth.abuse_temp_blocks,
      concurrency_blocks: rateLimitHealth.concurrency_blocks,
      redis_outage_fail_closed_denials:
        rateLimitHealth.redis_outage_fail_closed_denials,
      redis_connected: rateLimitHealth.redis_connected,
      redis_last_ping_ms: rateLimitHealth.redis_last_ping_ms,
      active_policies: rateLimitHealth.active_policies,
    },
  };

  const durable_agent_queue: HardeningControlSummary = {
    id: 'durable_agent_queue',
    label: 'Durable Agent Queue & Crash Recovery',
    status: queueHealth.status,
    mode: queueHealth.backend_mode,
    active:
      queueHealth.backend_mode === 'REDIS_DURABLE_QUEUE' &&
      queueHealth.status === 'OPERATIONAL',
    disclaimer:
      queueHealth.backend_mode === 'REDIS_DURABLE_QUEUE' &&
      queueHealth.status === 'OPERATIONAL'
        ? 'Redis-backed durable queue with distributed locks, retries, DLQ, and crash recovery is verified connected.'
        : queueHealth.status === 'BLOCKED'
        ? 'Durable agent queue is BLOCKED because Redis is unreachable or unconfigured in production; enqueue/claim operations fail closed.'
        : 'Using local durable queue adapter in development/test (configure Redis for production cross-restart durability).',
    metrics: {
      total_jobs: queueHealth.total_jobs,
      queued_jobs: queueHealth.queued_jobs,
      running_jobs: queueHealth.running_jobs,
      completed_jobs: queueHealth.completed_jobs,
      dead_letter_jobs: queueHealth.dead_letter_jobs,
      active_workers: queueHealth.active_workers,
      stalled_jobs_recovered: queueHealth.stalled_jobs_recovered,
      idempotent_dedup_hits: queueHealth.idempotent_dedup_hits,
    },
  };

  const backup_disaster_recovery: HardeningControlSummary = {
    id: 'backup_disaster_recovery',
    label: 'Encrypted Backups & Disaster Recovery',
    status: backupStatus.status,
    mode: backupStatus.provider,
    active: backupStatus.cloud_backup_active,
    disclaimer: backupStatus.disclaimer,
    metrics: {
      encryption_algorithm: backupStatus.encryption_algorithm,
      encryption_key_configured: backupStatus.encryption_key_configured,
      bucket_configured: backupStatus.bucket_configured,
      credentials_configured: backupStatus.credentials_configured,
      cloud_backup_active: backupStatus.cloud_backup_active,
      invalid_provider_rejected: backupStatus.invalid_provider_rejected,
      retention_days: backupStatus.retention_days,
      target_rpo_minutes: backupStatus.target_rpo_minutes,
      target_rto_minutes: backupStatus.target_rto_minutes,
    },
  };

  const siemMode = telemetryHealth.external_siem_connected
    ? 'EXTERNAL_SIEM_CONNECTED'
    : telemetryHealth.external_siem_configured
    ? 'EXTERNAL_SIEM_UNAVAILABLE'
    : telemetryHealth.persistent_telemetry_operational
    ? 'PERSISTENT_LOCAL_TELEMETRY_ONLY'
    : 'IN_MEMORY_TELEMETRY_ONLY';

  const siemOverallStatus: HardeningControlStatus =
    telemetryHealth.external_siem_configured &&
    !telemetryHealth.external_siem_connected
      ? telemetryHealth.external_siem_status === 'BLOCKED'
        ? 'BLOCKED'
        : 'DEGRADED'
      : 'OPERATIONAL';

  const siem_telemetry: HardeningControlSummary = {
    id: 'siem_telemetry',
    label:
      siemMode === 'IN_MEMORY_TELEMETRY_ONLY'
        ? 'In-Process Security Telemetry (In-Memory)'
        : 'Centralized SIEM Security Telemetry',
    status: siemOverallStatus,
    mode: siemMode,
    active: telemetryHealth.in_memory_operational,
    disclaimer: telemetryHealth.disclaimer,
    metrics: {
      in_memory_operational: telemetryHealth.in_memory_operational,
      persistent_telemetry_operational:
        telemetryHealth.persistent_telemetry_operational,
      persistent_store_mode: telemetryHealth.persistent_store_mode,
      persisted_events_count: telemetryHealth.persisted_events_count,
      external_siem_configured: telemetryHealth.external_siem_configured,
      external_siem_connected: telemetryHealth.external_siem_connected,
      external_siem_status: telemetryHealth.external_siem_status,
      external_siem_events_forwarded:
        telemetryHealth.external_siem_events_forwarded,
      external_siem_events_failed: telemetryHealth.external_siem_events_failed,
      total_events: telemetry.total_events,
      unacknowledged_alerts: telemetry.unacknowledged_alerts,
      critical_count: telemetry.critical_count,
      high_count: telemetry.high_count,
      failed_auth_count: telemetry.failed_auth_count,
      replay_attempt_count: telemetry.replay_attempt_count,
      ssrf_detection_count: telemetry.ssrf_detection_count,
      tool_execution_denial_count: telemetry.tool_execution_denial_count,
      retention_hours: telemetry.retention_hours,
    },
  };

  const externalSiemStatus: HardeningControlStatus =
    telemetryHealth.external_siem_connected
      ? 'OPERATIONAL'
      : telemetryHealth.external_siem_configured
      ? telemetryHealth.external_siem_status === 'BLOCKED'
        ? 'BLOCKED'
        : 'DEGRADED'
      : 'UNCONFIGURED';

  const external_siem: HardeningControlSummary = {
    id: 'external_siem',
    label: 'External SIEM Collector',
    status: externalSiemStatus,
    mode: telemetryHealth.external_siem_status,
    active: telemetryHealth.external_siem_connected,
    disclaimer: telemetryHealth.external_siem_connected
      ? `External SIEM collector verified connected (${telemetryHealth.external_siem_events_forwarded} event(s) forwarded).`
      : telemetryHealth.external_siem_configured
      ? `External SIEM collector configured but unavailable (${telemetryHealth.external_siem_last_error ?? 'awaiting delivery'}).`
      : 'External SIEM collector is optional and UNCONFIGURED (TRUSTFABRIC_SIEM_ENDPOINT not set).',
    metrics: {
      configured: telemetryHealth.external_siem_configured,
      connected: telemetryHealth.external_siem_connected,
      events_forwarded: telemetryHealth.external_siem_events_forwarded,
      events_failed: telemetryHealth.external_siem_events_failed,
    },
  };

  const telemetryPersistenceStatus: HardeningControlStatus =
    telemetryHealth.persistent_telemetry_operational
      ? 'OPERATIONAL'
      : telemetryHealth.persistent_store_last_error
      ? 'DEGRADED'
      : 'UNCONFIGURED';

  const telemetry_persistence: HardeningControlSummary = {
    id: 'telemetry_persistence',
    label: 'Persistent Telemetry Storage',
    status: telemetryPersistenceStatus,
    mode: telemetryHealth.persistent_store_mode,
    active: telemetryHealth.persistent_telemetry_operational,
    disclaimer: telemetryHealth.persistent_telemetry_operational
      ? `Durable telemetry store (${telemetryHealth.persistent_store_mode}) active with ${telemetryHealth.persisted_events_count} persisted event(s).`
      : telemetryHealth.persistent_store_last_error
      ? `Configured telemetry store encountered an error: ${telemetryHealth.persistent_store_last_error}.`
      : 'Persistent telemetry storage is optional and UNCONFIGURED (TRUSTFABRIC_TELEMETRY_STORE_PATH not set; container overlay storage is ephemeral so no local path is fabricated by default).',
    metrics: {
      operational: telemetryHealth.persistent_telemetry_operational,
      persisted_events_count: telemetryHealth.persisted_events_count,
      store_mode: telemetryHealth.persistent_store_mode,
    },
  };

  const controls = {
    distributed_replay,
    kms_key_lifecycle,
    privileged_mfa,
    sandbox_isolation,
    distributed_rate_limiting,
    durable_agent_queue,
    backup_disaster_recovery,
    siem_telemetry,
    external_siem,
    telemetry_persistence,
  };

  const overall_status = computeOverallStatus(
    Object.values(controls).map((c) => c.status)
  );

  return {
    overall_status,
    checked_at: new Date().toISOString(),
    environment: cfg.env,
    is_production: isProd,
    redis_configured: redisConfigured,
    controls,
    telemetry,
  };
}
