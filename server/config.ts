import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { securityLog } from './security/logger.ts';

export interface FirebaseAppletConfig {
  projectId: string;
  appId?: string;
  apiKey?: string;
  authDomain?: string;
  firestoreDatabaseId?: string;
}

export type ResolvedEnvironmentName = 'production' | 'development' | 'test';

export interface RuntimeEnvironmentInfo {
  env: ResolvedEnvironmentName;
  isProduction: boolean;
  nodeEnv: string | null;
  trustfabricEnv: string | null;
  source: 'TRUSTFABRIC_ENV+NODE_ENV' | 'TRUSTFABRIC_ENV' | 'NODE_ENV' | 'default';
}

export type TrustProxyPolicy = boolean | number | string;

export interface TrustFabricConfig {
  port: number;
  env: ResolvedEnvironmentName;
  isProduction: boolean;
  appName: string;
  apiVersion: string;
  adminKey: string;
  sessionSecret: string;
  bootstrapAdminEnabled: boolean;
  bootstrapAdminUid: string;
  bootstrapAdminEmail: string;
  corsOrigins: string[];
  approvedDestinations: string[];
  maxRequestBytes: number;
  requestTimeoutMs: number;
  trustProxy: TrustProxyPolicy;
  seedDemoData: boolean;
  firebaseProjectId: string;
  firestoreDatabaseId: string;
  redisUrl: string;
  redisTls: boolean;
  replayTtlSeconds: number;
  replayMaxClockSkewSeconds: number;
  replayFailClosed: boolean;
  kmsProvider: 'gcp_kms' | 'aws_kms' | 'local_dev';
  mfaEnforcementMode: 'enforced' | 'advisory' | 'unconfigured';
  identityPlatformEnabled: boolean;
  sandboxMode: 'docker' | 'subprocess';
  sandboxImage: string;
  sandboxTimeoutMs: number;
  telemetryRetentionHours: number;
  backupProvider: BackupProviderName;
}

export type KmsProviderSetting = 'gcp_kms' | 'aws_kms' | 'local_dev';
export type MfaModeSetting = 'enforced' | 'advisory' | 'unconfigured';
export type SandboxModeSetting = 'docker' | 'subprocess';
export type BackupProviderName = 'unconfigured' | 'gcs' | 's3';

export const ACCEPTED_KMS_PROVIDERS = [
  'gcp_kms',
  'google_cloud_kms',
  'aws_kms',
  'local_dev',
] as const;

export const ACCEPTED_MFA_MODES = [
  'enforced',
  'advisory',
  'unconfigured',
] as const;

export const ACCEPTED_SANDBOX_MODES = ['docker', 'subprocess'] as const;

export const ACCEPTED_BACKUP_PROVIDERS = ['unconfigured', 'gcs', 's3'] as const;

export function parseKmsProviderSetting(raw?: string): KmsProviderSetting {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || trimmed === 'local_dev') return 'local_dev';
  if (trimmed === 'gcp_kms' || trimmed === 'google_cloud_kms') return 'gcp_kms';
  if (trimmed === 'aws_kms') return 'aws_kms';
  throw new Error(
    `[TRUSTFABRIC] Invalid TRUSTFABRIC_KMS_PROVIDER value "${raw}". Accepted values are strictly: ${ACCEPTED_KMS_PROVIDERS.join(', ')}. Silent downgrade to local_dev is forbidden.`
  );
}

export function parseMfaEnforcementMode(raw?: string): MfaModeSetting {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || trimmed === 'unconfigured') return 'unconfigured';
  if (trimmed === 'enforced') return 'enforced';
  if (trimmed === 'advisory') return 'advisory';
  throw new Error(
    `[TRUSTFABRIC] Invalid TRUSTFABRIC_MFA_ENFORCEMENT_MODE value "${raw}". Accepted values are strictly: ${ACCEPTED_MFA_MODES.join(', ')}. Silent downgrade to unconfigured is forbidden.`
  );
}

export function parseSandboxMode(raw?: string): SandboxModeSetting {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || trimmed === 'subprocess') return 'subprocess';
  if (trimmed === 'docker') return 'docker';
  throw new Error(
    `[TRUSTFABRIC] Invalid TRUSTFABRIC_SANDBOX_MODE value "${raw}". Accepted values are strictly: ${ACCEPTED_SANDBOX_MODES.join(', ')}. Silent fallback to subprocess is forbidden.`
  );
}

export function parseBackupProviderSetting(raw?: string): BackupProviderName {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || trimmed === 'unconfigured') return 'unconfigured';
  if (trimmed === 'gcs') return 'gcs';
  if (trimmed === 's3') return 's3';
  throw new Error(
    `[TRUSTFABRIC] Invalid TRUSTFABRIC_BACKUP_PROVIDER value "${raw}". Accepted values are strictly: ${ACCEPTED_BACKUP_PROVIDERS.join(', ')}.`
  );
}

function readFirebaseConfig(): FirebaseAppletConfig {
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (fs.existsSync(configPath)) {
      const raw = fs.readFileSync(configPath, 'utf-8');
      return JSON.parse(raw) as FirebaseAppletConfig;
    }
  } catch {
    // Fallback to env vars if file missing or unreadable
  }
  return {
    projectId: process.env.FIREBASE_PROJECT_ID || '',
    firestoreDatabaseId: process.env.FIRESTORE_DATABASE_ID || '(default)',
  };
}

export const DEV_FALLBACK_ADMIN_KEY = 'tf_admin_dev_change_me_before_prod';
export const DEV_FALLBACK_SESSION_SECRET =
  'tf_session_secret_dev_change_me_before_prod';

const WEAK_PLACEHOLDER_PREFIXES = ['my_', 'replace_', 'example_', 'your_'];
const SAFE_UID_PATTERN = /^[a-zA-Z0-9_-]{4,128}$/;
const STRICT_EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function sanitizeBootstrapAdminUid(raw?: string): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed || !SAFE_UID_PATTERN.test(trimmed)) return '';
  const lower = trimmed.toLowerCase();
  if (WEAK_PLACEHOLDER_PREFIXES.some((p) => lower.startsWith(p))) return '';
  return trimmed;
}

export function sanitizeBootstrapAdminEmail(raw?: string): string {
  const trimmed = (raw ?? '').trim().toLowerCase();
  if (!trimmed || !STRICT_EMAIL_PATTERN.test(trimmed)) return '';
  if (
    WEAK_PLACEHOLDER_PREFIXES.some((p) => trimmed.startsWith(p)) ||
    trimmed.endsWith('@example.com') ||
    trimmed.includes('replace_with')
  ) {
    return '';
  }
  return trimmed;
}

/**
 * Authoritative controlled bootstrap SUPER_ADMIN check.
 * - Disabled by default (`bootstrapAdminEnabled` must be explicitly `true`).
 * - Requires verified email (`emailVerified === true`).
 * - Empty or invalid UID/email configuration NEVER grants SUPER_ADMIN.
 * - If both UID and email are configured, BOTH must match.
 * - Never elevates SECURITY_ADMIN or legacy admin mappings.
 */
export function isBootstrapAdminIdentity(
  cfg: Pick<
    TrustFabricConfig,
    'bootstrapAdminEnabled' | 'bootstrapAdminUid' | 'bootstrapAdminEmail'
  >,
  uid: string | null | undefined,
  email: string | null | undefined,
  emailVerified: boolean,
): boolean {
  if (!cfg.bootstrapAdminEnabled || emailVerified !== true) {
    return false;
  }
  const configuredUid = sanitizeBootstrapAdminUid(cfg.bootstrapAdminUid);
  const configuredEmail = sanitizeBootstrapAdminEmail(cfg.bootstrapAdminEmail);
  if (!configuredUid && !configuredEmail) {
    return false;
  }
  const normalizedUid = (uid ?? '').trim();
  const normalizedEmail = (email ?? '').trim().toLowerCase();

  if (configuredUid && configuredEmail) {
    return normalizedUid === configuredUid && normalizedEmail === configuredEmail;
  }
  if (configuredUid) {
    return normalizedUid.length > 0 && normalizedUid === configuredUid;
  }
  return normalizedEmail.length > 0 && normalizedEmail === configuredEmail;
}

function normalizeEnvToken(raw?: string): string | null {
  const trimmed = (raw ?? '').trim().toLowerCase();
  return trimmed.length > 0 ? trimmed : null;
}

function toCanonicalEnv(token: string): ResolvedEnvironmentName {
  if (token === 'production') return 'production';
  if (token === 'test') return 'test';
  return 'development';
}

/**
 * Single authoritative runtime environment resolver used by both server.ts
 * and all backend security/config modules.
 *
 * Fails closed when NODE_ENV and TRUSTFABRIC_ENV contradict each other
 * regarding production vs non-production mode.
 */
export function resolveRuntimeEnvironment(
  envOverride?: string
): RuntimeEnvironmentInfo {
  const nodeEnv = normalizeEnvToken(process.env.NODE_ENV);
  const trustfabricEnv = normalizeEnvToken(process.env.TRUSTFABRIC_ENV);

  if (nodeEnv && trustfabricEnv) {
    const nodeIsProd = nodeEnv === 'production';
    const trustIsProd = trustfabricEnv === 'production';
    if (nodeIsProd !== trustIsProd) {
      throw new Error(
        `[TRUSTFABRIC] Conflicting runtime environment configuration: NODE_ENV="${nodeEnv}" contradicts TRUSTFABRIC_ENV="${trustfabricEnv}". Align both variables before startup.`
      );
    }
  }

  const override = normalizeEnvToken(envOverride);
  if (override) {
    const env = toCanonicalEnv(override);
    return {
      env,
      isProduction: env === 'production',
      nodeEnv,
      trustfabricEnv,
      source: trustfabricEnv && nodeEnv
        ? 'TRUSTFABRIC_ENV+NODE_ENV'
        : trustfabricEnv
          ? 'TRUSTFABRIC_ENV'
          : nodeEnv
            ? 'NODE_ENV'
            : 'default',
    };
  }

  if (trustfabricEnv && nodeEnv) {
    const env = toCanonicalEnv(trustfabricEnv);
    return {
      env,
      isProduction: env === 'production',
      nodeEnv,
      trustfabricEnv,
      source: 'TRUSTFABRIC_ENV+NODE_ENV',
    };
  }

  if (trustfabricEnv) {
    const env = toCanonicalEnv(trustfabricEnv);
    return {
      env,
      isProduction: env === 'production',
      nodeEnv: null,
      trustfabricEnv,
      source: 'TRUSTFABRIC_ENV',
    };
  }

  if (nodeEnv) {
    const env = toCanonicalEnv(nodeEnv);
    return {
      env,
      isProduction: env === 'production',
      nodeEnv,
      trustfabricEnv: null,
      source: 'NODE_ENV',
    };
  }

  const kService = (process.env.K_SERVICE || '').trim();
  const isHostedNonDevKService =
    Boolean(kService) && !kService.startsWith('ais-dev-');
  const explicitProdRequired =
    isHostedNonDevKService ||
    (process.env.TRUSTFABRIC_REQUIRE_EXPLICIT_PRODUCTION || '')
      .trim()
      .toLowerCase() === 'true';

  if (explicitProdRequired) {
    throw new Error(
      '[TRUSTFABRIC] Hosted runtime missing explicit environment declaration: set both NODE_ENV and TRUSTFABRIC_ENV (e.g. NODE_ENV=production TRUSTFABRIC_ENV=production).'
    );
  }

  return {
    env: 'development',
    isProduction: false,
    nodeEnv: null,
    trustfabricEnv: null,
    source: 'default',
  };
}

export function isProductionEnvironment(envOverride?: string): boolean {
  return resolveRuntimeEnvironment(envOverride).isProduction;
}

export function parseTrustProxySetting(raw?: string): TrustProxyPolicy {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) {
    return false;
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'off' || lower === 'none') {
    return false;
  }
  if (lower === 'true') {
    return true;
  }
  if (/^\d+$/.test(trimmed)) {
    const hops = Number(trimmed);
    if (hops >= 1 && hops <= 10) {
      return hops;
    }
    throw new Error(
      `[TRUSTFABRIC] Invalid TRUSTFABRIC_TRUST_PROXY hop count "${trimmed}". Expected integer between 1 and 10.`
    );
  }
  if (
    lower === 'loopback' ||
    lower === 'linklocal' ||
    lower === 'uniquelocal'
  ) {
    return lower;
  }
  // Allow explicit comma-separated proxy IPs / CIDRs / Express named presets
  const parts = trimmed
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  const validToken =
    /^(loopback|linklocal|uniquelocal|([0-9]{1,3}\.){3}[0-9]{1,3}(\/\d{1,2})?|[0-9a-fA-F:]+(\/\d{1,3})?)$/;
  if (parts.length > 0 && parts.every((p) => validToken.test(p))) {
    return parts.join(', ');
  }
  throw new Error(
    `[TRUSTFABRIC] Invalid TRUSTFABRIC_TRUST_PROXY value "${trimmed}". Use "false", hop count (e.g. "1"), "loopback", or explicit trusted proxy IP/CIDR list.`
  );
}

export function assertProductionBuildArtifacts(
  distDir: string = path.resolve(process.cwd(), 'dist')
): string {
  const indexHtml = path.join(distDir, 'index.html');
  if (!fs.existsSync(indexHtml)) {
    throw new Error(
      `[TRUSTFABRIC] Production startup aborted: required build artifact "${indexHtml}" is missing. Run "npm run build" before starting in production; Vite dev middleware is strictly forbidden in production.`
    );
  }
  return indexHtml;
}

function isWeakOrFallbackSecret(
  val: string,
  fallbackValue: string,
  minLength: number
): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < minLength) return true;
  if (trimmed === fallbackValue) return true;
  const lower = trimmed.toLowerCase();
  if (new Set(lower).size < 6) {
    return true;
  }
  if (
    lower.includes('change_me') ||
    lower.includes('changeme') ||
    lower.includes('password') ||
    lower.includes('secret123') ||
    lower.includes('admin123') ||
    /(?:^|[_-])123456(?:$|[_-])/.test(lower) ||
    lower.includes('qwerty') ||
    lower.includes('trustfabric_default') ||
    WEAK_PLACEHOLDER_PREFIXES.some((p) => lower.startsWith(p))
  ) {
    return true;
  }
  return false;
}

export function getSecretSecurityIssues(cfg: TrustFabricConfig): string[] {
  if (!isProductionEnvironment(cfg.env)) {
    return [];
  }
  const issues: string[] = [];
  if (!cfg.adminKey.trim()) {
    issues.push('TRUSTFABRIC_ADMIN_KEY is missing in production.');
  } else if (
    isWeakOrFallbackSecret(cfg.adminKey, DEV_FALLBACK_ADMIN_KEY, 24)
  ) {
    issues.push(
      'TRUSTFABRIC_ADMIN_KEY must be a strong non-default secret (>=24 chars) in production.'
    );
  }

  if (!cfg.sessionSecret.trim()) {
    issues.push('TRUSTFABRIC_SESSION_SECRET is missing in production.');
  } else if (
    isWeakOrFallbackSecret(
      cfg.sessionSecret,
      DEV_FALLBACK_SESSION_SECRET,
      32
    )
  ) {
    issues.push(
      'TRUSTFABRIC_SESSION_SECRET must be a strong non-default secret (>=32 chars) in production.'
    );
  }

  if (
    cfg.adminKey.trim() &&
    cfg.sessionSecret.trim() &&
    cfg.adminKey.trim() === cfg.sessionSecret.trim()
  ) {
    issues.push(
      'TRUSTFABRIC_ADMIN_KEY and TRUSTFABRIC_SESSION_SECRET must be distinct in production.'
    );
  }

  return issues;
}

export function getSecurityConfigIssues(cfg: TrustFabricConfig): string[] {
  const issues = [...getSecretSecurityIssues(cfg)];
  if (!isProductionEnvironment(cfg.env)) {
    return issues;
  }

  if (cfg.trustProxy === true) {
    issues.push(
      'TRUSTFABRIC_TRUST_PROXY=true (unbounded proxy trust) is forbidden in production; specify an explicit hop count (e.g. "1") or trusted proxy CIDR/loopback.'
    );
  }

  if (cfg.corsOrigins.some((origin) => origin === '*')) {
    issues.push(
      'TRUSTFABRIC_CORS_ORIGINS cannot contain wildcard "*" in production.'
    );
  }

  if (cfg.seedDemoData) {
    issues.push(
      'TRUSTFABRIC_SEED_DEMO_DATA=true is forbidden in production mode to isolate synthetic demo agents, credentials, and events.'
    );
  }

  if (
    cfg.bootstrapAdminEnabled &&
    !cfg.bootstrapAdminUid &&
    !cfg.bootstrapAdminEmail
  ) {
    issues.push(
      'TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED=true requires a valid TRUSTFABRIC_BOOTSTRAP_ADMIN_UID and/or TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL.'
    );
  }

  if (cfg.port < 1 || cfg.port > 65535 || !Number.isInteger(cfg.port)) {
    issues.push(`Invalid server port "${String(cfg.port)}". Expected integer 1-65535.`);
  }

  if (cfg.redisUrl) {
    try {
      const parsed = new URL(cfg.redisUrl);
      if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
        issues.push('TRUSTFABRIC_REDIS_URL must use redis:// or rediss:// protocol.');
      } else if (parsed.protocol === 'redis:' && !cfg.redisTls) {
        issues.push(
          'TRUSTFABRIC_REDIS_URL requires TLS in production (use rediss:// or set TRUSTFABRIC_REDIS_TLS=true).'
        );
      }
    } catch {
      issues.push('TRUSTFABRIC_REDIS_URL is not a valid URL.');
    }
  }

  if (cfg.sandboxTimeoutMs < 250 || cfg.sandboxTimeoutMs > 60_000) {
    issues.push('TRUSTFABRIC_SANDBOX_TIMEOUT_MS must be between 250 and 60000 ms.');
  }

  return issues;
}

let warnedBootstrapConfigIssue = false;

export function validateConfigSecurity(
  cfg: TrustFabricConfig = getConfig()
): void {
  // Always assert consistent environment resolution first
  resolveRuntimeEnvironment(cfg.env);

  const issues = getSecurityConfigIssues(cfg);
  if (issues.length > 0) {
    throw new Error(
      `[TRUSTFABRIC] Production security configuration invalid: ${issues.join(' ')}`
    );
  }
  if (
    !warnedBootstrapConfigIssue &&
    cfg.bootstrapAdminEnabled &&
    !cfg.bootstrapAdminUid &&
    !cfg.bootstrapAdminEmail
  ) {
    warnedBootstrapConfigIssue = true;
    securityLog('warn', 'bootstrap_admin_invalid_configuration', {
      message:
        'TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED=true was set without a valid UID or email; bootstrap SUPER_ADMIN creation remains safely disabled.',
    });
  }
}

export function getConfig(): TrustFabricConfig {
  const fb = readFirebaseConfig();
  const runtimeEnv = resolveRuntimeEnvironment();
  const isProd = runtimeEnv.isProduction;
  const approvedRaw =
    process.env.TRUSTFABRIC_APPROVED_DESTINATIONS ||
    'internal-erp-archive,sec-compliance-bucket,treasury-ledger-sink';
  const corsRaw =
    process.env.TRUSTFABRIC_CORS_ORIGINS ||
    'http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173';

  const parsedMaxBytes = Number(process.env.TRUSTFABRIC_MAX_REQUEST_BYTES);
  const maxRequestBytes =
    Number.isFinite(parsedMaxBytes) && parsedMaxBytes >= 64
      ? Math.floor(parsedMaxBytes)
      : 1_048_576;

  const parsedTimeoutMs = Number(process.env.TRUSTFABRIC_REQUEST_TIMEOUT_MS);
  const requestTimeoutMs =
    Number.isFinite(parsedTimeoutMs) &&
    parsedTimeoutMs >= 1_000 &&
    parsedTimeoutMs <= 120_000
      ? Math.floor(parsedTimeoutMs)
      : 30_000;

  return {
    port: Number(
      process.env.APP_PORT ||
      process.env.DEFAULT_APP_PORT ||
      (process.env.PORT && process.env.PORT !== '8080' && process.env.PORT !== '8000'
        ? process.env.PORT
        : 3000)
    ),
    env: runtimeEnv.env,
    isProduction: isProd,
    appName: process.env.TRUSTFABRIC_APP_NAME || 'TRUSTFABRIC Security Platform',
    apiVersion: process.env.TRUSTFABRIC_API_VERSION || '1.0.0',
    adminKey: isProd
      ? (process.env.TRUSTFABRIC_ADMIN_KEY || '').trim()
      : process.env.TRUSTFABRIC_ADMIN_KEY || DEV_FALLBACK_ADMIN_KEY,
    sessionSecret: isProd
      ? (process.env.TRUSTFABRIC_SESSION_SECRET || '').trim()
      : process.env.TRUSTFABRIC_SESSION_SECRET || DEV_FALLBACK_SESSION_SECRET,
    bootstrapAdminEnabled:
      (process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_ENABLED || 'false')
        .trim()
        .toLowerCase() === 'true',
    bootstrapAdminUid: sanitizeBootstrapAdminUid(
      process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_UID
    ),
    bootstrapAdminEmail: sanitizeBootstrapAdminEmail(
      process.env.TRUSTFABRIC_BOOTSTRAP_ADMIN_EMAIL
    ),
    corsOrigins: (() => {
      const origins = corsRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const appUrlRaw = (process.env.APP_URL || '').trim();
      if (appUrlRaw && appUrlRaw !== '*') {
        try {
          const parsedAppUrl = new URL(appUrlRaw);
          if (
            (parsedAppUrl.protocol === 'https:' || parsedAppUrl.protocol === 'http:') &&
            !origins.includes(parsedAppUrl.origin)
          ) {
            origins.push(parsedAppUrl.origin);
          }
        } catch {
          // Ignore malformed APP_URL
        }
      }
      return origins;
    })(),
    approvedDestinations: approvedRaw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    maxRequestBytes,
    requestTimeoutMs,
    trustProxy: parseTrustProxySetting(process.env.TRUSTFABRIC_TRUST_PROXY),
    seedDemoData:
      (process.env.TRUSTFABRIC_SEED_DEMO_DATA || 'false')
        .trim()
        .toLowerCase() === 'true',
    firebaseProjectId:
      process.env.FIREBASE_PROJECT_ID || fb.projectId || 'gen-lang-client-0853792078',
    firestoreDatabaseId:
      process.env.FIRESTORE_DATABASE_ID ||
      fb.firestoreDatabaseId ||
      'ai-studio-trustfabricnexus-f61bb084-3f4b-4caa-b6dd-b42fd75de041',
    redisUrl: (process.env.TRUSTFABRIC_REDIS_URL || '').trim(),
    redisTls:
      (process.env.TRUSTFABRIC_REDIS_TLS || '').trim().toLowerCase() === 'true',
    replayTtlSeconds: (() => {
      const v = Number(process.env.TRUSTFABRIC_REPLAY_TTL_SECONDS);
      return Number.isFinite(v) && v >= 10 && v <= 86_400 ? Math.floor(v) : 900;
    })(),
    replayMaxClockSkewSeconds: (() => {
      const v = Number(process.env.TRUSTFABRIC_REPLAY_MAX_CLOCK_SKEW_SECONDS);
      return Number.isFinite(v) && v >= 0 && v <= 3600 ? Math.floor(v) : 300;
    })(),
    replayFailClosed:
      (process.env.TRUSTFABRIC_REPLAY_FAIL_CLOSED || 'true')
        .trim()
        .toLowerCase() !== 'false',
    kmsProvider: parseKmsProviderSetting(process.env.TRUSTFABRIC_KMS_PROVIDER),
    mfaEnforcementMode: parseMfaEnforcementMode(
      process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE
    ),
    identityPlatformEnabled:
      (process.env.TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED || 'false')
        .trim()
        .toLowerCase() === 'true',
    sandboxMode: parseSandboxMode(process.env.TRUSTFABRIC_SANDBOX_MODE),
    sandboxImage: (process.env.TRUSTFABRIC_SANDBOX_IMAGE || '').trim(),
    sandboxTimeoutMs: (() => {
      const v = Number(process.env.TRUSTFABRIC_SANDBOX_TIMEOUT_MS);
      return Number.isFinite(v) && v >= 250 && v <= 60_000 ? Math.floor(v) : 10_000;
    })(),
    telemetryRetentionHours: (() => {
      const v = Number(process.env.TRUSTFABRIC_TELEMETRY_RETENTION_HOURS);
      return Number.isFinite(v) && v >= 1 && v <= 8760 ? Math.floor(v) : 168;
    })(),
    backupProvider: parseBackupProviderSetting(process.env.TRUSTFABRIC_BACKUP_PROVIDER),
  };
}
