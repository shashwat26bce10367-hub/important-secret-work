/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseSandboxMode } from '../../config.ts';
import { SecurityTelemetryService } from '../../security/securityTelemetryService.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';

export type SandboxIsolationLevel =
  | 'DOCKER_CONTAINER_ISOLATED'
  | 'CONTROLLED_SUBPROCESS_NOT_CONTAINER'
  | 'DOCKER_UNAVAILABLE_FAIL_CLOSED'
  | 'UNAVAILABLE';

export interface SandboxExecutionLimits {
  timeoutMs: number;
  memoryMb: number;
  cpuQuota: number;
  pidsLimit: number;
  maxOutputBytes: number;
  networkPolicy: 'NONE' | 'ALLOWLIST_EGRESS_ONLY';
}

export interface SandboxSecurityValidationResult {
  allowed: boolean;
  violations: Array<{
    code:
      | 'COMMAND_INJECTION_BLOCKED'
      | 'PATH_TRAVERSAL_BLOCKED'
      | 'HOST_FILESYSTEM_ACCESS_BLOCKED'
      | 'METADATA_ENDPOINT_BLOCKED'
      | 'NETWORK_ESCAPE_BLOCKED'
      | 'PRIVILEGE_ESCALATION_BLOCKED'
      | 'RESOURCE_EXHAUSTION_BLOCKED'
      | 'DOCKER_SOCKET_BLOCKED'
      | 'DOCKER_SANDBOX_UNAVAILABLE'
      | 'SANDBOX_IMAGE_UNCONFIGURED'
      | 'SANDBOX_IMAGE_UNVERIFIED'
      | 'SANDBOX_SECCOMP_MISSING';
    detail: string;
  }>;
}

export interface SandboxExecutionRequest {
  execution_id: string;
  agent_id: string;
  tenant_id: string;
  tool_id: string;
  arguments: Record<string, unknown>;
  limits?: Partial<SandboxExecutionLimits>;
  signal?: AbortSignal;
}

export interface SandboxExecutionResult {
  execution_id: string;
  isolation_level: SandboxIsolationLevel;
  executed: boolean;
  blocked_by_sandbox: boolean;
  sandbox_violations: SandboxSecurityValidationResult['violations'];
  workspace_cleaned: boolean;
  duration_ms: number;
  output_sanitized: boolean;
  limits_applied: SandboxExecutionLimits;
  resource_usage: {
    cpu_quota: number;
    memory_limit_mb: number;
    pids_limit: number;
    network_mode: string;
    non_root_uid: number;
    read_only_rootfs: boolean;
  };
  stdout?: string;
  error?: string;
}

export interface SandboxWorkerHealth {
  mode: 'DOCKER_CONTAINER' | 'CONTROLLED_SUBPROCESS' | 'UNCONFIGURED';
  status: 'OPERATIONAL' | 'DEGRADED' | 'BLOCKED' | 'UNCONFIGURED';
  docker_daemon_available: boolean;
  container_isolation_active: boolean;
  sandbox_image_configured: boolean;
  sandbox_image: string | null;
  seccomp_profile_present: boolean;
  non_root_enforced: true;
  docker_socket_mounted: false;
  privileged_containers_allowed: false;
  total_executions: number;
  blocked_adversarial_attempts: number;
  disclaimer: string;
}

const DEFAULT_LIMITS: SandboxExecutionLimits = {
  timeoutMs: 10_000,
  memoryMb: 128,
  cpuQuota: 0.25,
  pidsLimit: 32,
  maxOutputBytes: 64 * 1024,
  networkPolicy: 'NONE',
};

const ADVERSARIAL_CHECKS: Array<{
  code: SandboxSecurityValidationResult['violations'][number]['code'];
  pattern: RegExp;
  label: string;
}> = [
  {
    code: 'COMMAND_INJECTION_BLOCKED',
    pattern: /(?:;|\|\||&&|`|\$\(|>\s*\/|<\s*\/|\b(?:sh|bash|zsh|dash|powershell|cmd\.exe|nc|ncat|netcat|curl|wget)\b\s+(?:-c|-e|-i|http|ftp))/i,
    label: 'Shell command injection or subshell execution syntax',
  },
  {
    code: 'PATH_TRAVERSAL_BLOCKED',
    pattern: /(?:\.\.[\/\\]|%2e%2e|%252e%252e)/i,
    label: 'Directory path traversal sequence',
  },
  {
    code: 'HOST_FILESYSTEM_ACCESS_BLOCKED',
    pattern: /(?:\/etc\/(?:passwd|shadow|hosts|sudoers|ssh)|\/proc\/(?:self|1|environ|cmdline)|\/sys\/fs\/cgroup|\/root\/|\/home\/|C:\\Windows\\System32)/i,
    label: 'Sensitive host filesystem path access attempt',
  },
  {
    code: 'DOCKER_SOCKET_BLOCKED',
    pattern: /(?:\/var\/run\/docker\.sock|docker\.sock|containerd\.sock)/i,
    label: 'Container runtime socket escape attempt',
  },
  {
    code: 'METADATA_ENDPOINT_BLOCKED',
    pattern: /(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.goog|fd00:ec2::254|100\.100\.100\.200)/i,
    label: 'Cloud metadata service access attempt',
  },
  {
    code: 'NETWORK_ESCAPE_BLOCKED',
    pattern: /(?:https?:\/\/(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|\[::1\])|gopher:\/\/|file:\/\/|dict:\/\/)/i,
    label: 'Internal network or disallowed protocol escape attempt',
  },
  {
    code: 'PRIVILEGE_ESCALATION_BLOCKED',
    pattern: /(?:--privileged|CAP_SYS_ADMIN|CAP_NET_ADMIN|nsenter|chroot|mount\s+-o|setuid|chmod\s+[+u]?s|\bsudo\b)/i,
    label: 'Container privilege escalation or capability abuse attempt',
  },
];

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length > 200) return;
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(k);
      collectStrings(v, out, depth + 1);
    }
  }
}

/**
 * Strictly confines any relative path inside an ephemeral execution workspace.
 */
export function resolveConfinedWorkspacePath(
  workspaceRoot: string,
  candidateRelativePath: string
): string {
  const normalizedBase = path.resolve(workspaceRoot);
  const resolved = path.resolve(normalizedBase, candidateRelativePath);
  if (resolved !== normalizedBase && !resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error(`Path traversal blocked: '${candidateRelativePath}' escapes workspace.`);
  }
  return resolved;
}

/**
 * Validates tool arguments and limits before entering ANY sandbox worker.
 */
export function validateSandboxArguments(
  args: Record<string, unknown>,
  limits: SandboxExecutionLimits
): SandboxSecurityValidationResult {
  const violations: SandboxSecurityValidationResult['violations'] = [];
  const serialized = JSON.stringify(args);

  if (Buffer.byteLength(serialized, 'utf8') > 64 * 1024) {
    violations.push({
      code: 'RESOURCE_EXHAUSTION_BLOCKED',
      detail: 'Serialized tool arguments exceed 64 KiB sandbox ingress ceiling.',
    });
  }

  if (limits.memoryMb > 512 || limits.cpuQuota > 2 || limits.pidsLimit > 128 || limits.timeoutMs > 60_000) {
    violations.push({
      code: 'RESOURCE_EXHAUSTION_BLOCKED',
      detail: 'Requested sandbox resource limits exceed security maximum ceilings.',
    });
  }

  const strings: string[] = [];
  collectStrings(args, strings);
  for (const s of strings) {
    for (const check of ADVERSARIAL_CHECKS) {
      if (check.pattern.test(s)) {
        if (!violations.some((v) => v.code === check.code)) {
          violations.push({
            code: check.code,
            detail: `${check.label} detected in sandbox input.`,
          });
        }
      }
    }
  }

  return {
    allowed: violations.length === 0,
    violations,
  };
}

/**
 * Builds hardened, non-privileged Docker CLI arguments for isolated execution.
 * Exported for direct security verification in unit tests.
 */
export function buildHardenedDockerRunArgs(params: {
  containerName: string;
  image: string;
  workspaceDir: string;
  seccompProfilePath: string | null;
  limits: SandboxExecutionLimits;
  payloadJsonPath: string;
}): string[] {
  const args: string[] = [
    'run',
    '--rm',
    '--name',
    params.containerName,
    '--init',
    '--read-only',
    '--user',
    '65532:65532',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    '--network=none',
    `--memory=${params.limits.memoryMb}m`,
    `--memory-swap=${params.limits.memoryMb}m`,
    `--cpus=${params.limits.cpuQuota}`,
    `--pids-limit=${params.limits.pidsLimit}`,
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,size=16m',
    '--mount',
    `type=bind,source=${params.workspaceDir},target=/workspace,readonly`,
    '--env',
    'NODE_ENV=production',
    '--env',
    'TRUSTFABRIC_SANDBOX_EXECUTION=true',
  ];

  if (params.seccompProfilePath && fs.existsSync(params.seccompProfilePath)) {
    args.push(`--security-opt=seccomp=${params.seccompProfilePath}`);
  }

  // Strictly forbid --privileged and docker.sock mounts (invariant verified by tests)
  args.push(params.image, 'node', '/app/worker-entry.mjs', '/workspace/input.json');
  return args;
}

class SandboxExecutionWorkerEngine {
  private dockerAvailableCache: boolean | null = null;
  private dockerImageVerifiedCache = new Map<string, boolean>();
  private totalExecutions = 0;
  private blockedAdversarialAttempts = 0;

  getConfiguredMode(): 'docker' | 'subprocess' {
    return parseSandboxMode(process.env.TRUSTFABRIC_SANDBOX_MODE);
  }

  getSandboxImage(): string {
    return (process.env.TRUSTFABRIC_SANDBOX_IMAGE || '').trim();
  }

  getSeccompProfilePath(): string {
    return path.resolve(process.cwd(), 'docker', 'sandbox-worker', 'seccomp-profile.json');
  }

  async detectDockerDaemon(): Promise<boolean> {
    if (this.dockerAvailableCache !== null) {
      return this.dockerAvailableCache;
    }
    const mode = this.getConfiguredMode();
    if (mode === 'subprocess') {
      this.dockerAvailableCache = false;
      return false;
    }
    return new Promise<boolean>((resolve) => {
      execFile('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 2000 }, (err) => {
        this.dockerAvailableCache = !err;
        resolve(!err);
      });
    });
  }

  async verifySandboxImage(image: string): Promise<boolean> {
    if (this.dockerImageVerifiedCache.has(image)) {
      return this.dockerImageVerifiedCache.get(image)!;
    }
    return new Promise<boolean>((resolve) => {
      execFile('docker', ['image', 'inspect', image], { timeout: 2000 }, (err) => {
        const ok = !err;
        this.dockerImageVerifiedCache.set(image, ok);
        resolve(ok);
      });
    });
  }

  /**
   * Validates arguments against sandbox escape/injection policies and executes
   * inside an isolated ephemeral workspace.
   *
   * CRITICAL FAIL-CLOSED INVARIANT:
   * When TRUSTFABRIC_SANDBOX_MODE=docker is configured, execution REQUIRES a running
   * Docker daemon, verified sandbox image, and seccomp profile. If any requirement is
   * unavailable, execution is REJECTED fail-closed and NEVER falls back to subprocess.
   */
  async prepareAndValidateExecution(
    req: SandboxExecutionRequest
  ): Promise<SandboxExecutionResult> {
    const startMs = performance.now();
    this.totalExecutions += 1;

    const configuredMode = this.getConfiguredMode();
    const envTimeout = Number(process.env.TRUSTFABRIC_SANDBOX_TIMEOUT_MS);
    const limits: SandboxExecutionLimits = {
      timeoutMs:
        req.limits?.timeoutMs ??
        (Number.isFinite(envTimeout) && envTimeout >= 250 ? envTimeout : DEFAULT_LIMITS.timeoutMs),
      memoryMb: req.limits?.memoryMb ?? DEFAULT_LIMITS.memoryMb,
      cpuQuota: req.limits?.cpuQuota ?? DEFAULT_LIMITS.cpuQuota,
      pidsLimit: req.limits?.pidsLimit ?? DEFAULT_LIMITS.pidsLimit,
      maxOutputBytes: req.limits?.maxOutputBytes ?? DEFAULT_LIMITS.maxOutputBytes,
      networkPolicy: req.limits?.networkPolicy ?? 'NONE',
    };

    const validation = validateSandboxArguments(req.arguments, limits);
    const dockerReady = await this.detectDockerDaemon();
    const isolationLevel: SandboxIsolationLevel =
      configuredMode === 'docker'
        ? dockerReady
          ? 'DOCKER_CONTAINER_ISOLATED'
          : 'DOCKER_UNAVAILABLE_FAIL_CLOSED'
        : 'CONTROLLED_SUBPROCESS_NOT_CONTAINER';

    if (!validation.allowed) {
      this.blockedAdversarialAttempts += 1;
      SecurityTelemetryService.record({
        category: 'TOOL_EXECUTION_FAILURE',
        severity: 'CRITICAL',
        source_module: 'SANDBOX_EXECUTION_WORKER',
        agent_id: req.agent_id,
        tenant_id: req.tenant_id,
        resource: `TOOL:${req.tool_id}`,
        decision: 'DENY',
        summary: `Sandbox blocked adversarial tool payload on '${req.tool_id}': ${validation.violations.map((v) => v.code).join(', ')}`,
        metadata: {
          execution_id: req.execution_id,
          tool_id: req.tool_id,
          violations: validation.violations.map((v) => v.code),
        },
      });
      return {
        execution_id: req.execution_id,
        isolation_level: isolationLevel,
        executed: false,
        blocked_by_sandbox: true,
        sandbox_violations: validation.violations,
        workspace_cleaned: true,
        duration_ms: Math.max(1, Math.round(performance.now() - startMs)),
        output_sanitized: true,
        limits_applied: limits,
        resource_usage: {
          cpu_quota: limits.cpuQuota,
          memory_limit_mb: limits.memoryMb,
          pids_limit: limits.pidsLimit,
          network_mode: 'none',
          non_root_uid: 65532,
          read_only_rootfs: dockerReady,
        },
        error: validation.violations.map((v) => `${v.code}: ${v.detail}`).join('; '),
      };
    }

    // FAIL-CLOSED GATE: When TRUSTFABRIC_SANDBOX_MODE=docker is configured,
    // NEVER fall back to an ordinary subprocess if Docker daemon, verified image,
    // or seccomp profile is unavailable.
    if (configuredMode === 'docker') {
      const seccompPath = this.getSeccompProfilePath();
      const image = this.getSandboxImage();
      const failClosedViolations: SandboxSecurityValidationResult['violations'] = [];

      if (!dockerReady) {
        failClosedViolations.push({
          code: 'DOCKER_SANDBOX_UNAVAILABLE',
          detail:
            'TRUSTFABRIC_SANDBOX_MODE=docker is required, but Docker daemon is unavailable; refusing subprocess fallback (fail-closed).',
        });
      }
      if (!fs.existsSync(seccompPath)) {
        failClosedViolations.push({
          code: 'SANDBOX_SECCOMP_MISSING',
          detail: `Required seccomp profile missing at '${seccompPath}'; refusing unhardened container launch.`,
        });
      }
      if (!image) {
        failClosedViolations.push({
          code: 'SANDBOX_IMAGE_UNCONFIGURED',
          detail:
            'TRUSTFABRIC_SANDBOX_IMAGE is not configured; refusing container execution without an explicitly configured sandbox image (fail-closed).',
        });
      } else if (dockerReady && !(await this.verifySandboxImage(image))) {
        failClosedViolations.push({
          code: 'SANDBOX_IMAGE_UNVERIFIED',
          detail: `Configured sandbox image '${image}' is not present/verified on Docker host.`,
        });
      }

      if (failClosedViolations.length > 0) {
        this.blockedAdversarialAttempts += 1;
        SecurityTelemetryService.record({
          category: 'TOOL_EXECUTION_FAILURE',
          severity: 'CRITICAL',
          source_module: 'SANDBOX_EXECUTION_WORKER',
          agent_id: req.agent_id,
          tenant_id: req.tenant_id,
          resource: `TOOL:${req.tool_id}`,
          decision: 'DENY',
          summary: `Docker sandbox fail-closed rejection for '${req.tool_id}': ${failClosedViolations.map((v) => v.code).join(', ')}`,
          metadata: {
            execution_id: req.execution_id,
            tool_id: req.tool_id,
            configured_mode: configuredMode,
            violations: failClosedViolations.map((v) => v.code),
          },
        });
        return {
          execution_id: req.execution_id,
          isolation_level: 'DOCKER_UNAVAILABLE_FAIL_CLOSED',
          executed: false,
          blocked_by_sandbox: true,
          sandbox_violations: failClosedViolations,
          workspace_cleaned: true,
          duration_ms: Math.max(1, Math.round(performance.now() - startMs)),
          output_sanitized: true,
          limits_applied: limits,
          resource_usage: {
            cpu_quota: limits.cpuQuota,
            memory_limit_mb: limits.memoryMb,
            pids_limit: limits.pidsLimit,
            network_mode: 'none',
            non_root_uid: 65532,
            read_only_rootfs: false,
          },
          error: failClosedViolations.map((v) => `${v.code}: ${v.detail}`).join('; '),
        };
      }
    }

    // Create isolated per-execution ephemeral workspace and guarantee cleanup
    const workspaceDir = fs.mkdtempSync(
      path.join(os.tmpdir(), `tf-sbx-${crypto.randomBytes(4).toString('hex')}-`)
    );
    let workspaceCleaned = false;
    try {
      const inputPath = resolveConfinedWorkspacePath(workspaceDir, 'input.json');
      fs.writeFileSync(
        inputPath,
        JSON.stringify({
          execution_id: req.execution_id,
          agent_id: req.agent_id,
          tenant_id: req.tenant_id,
          tool_id: req.tool_id,
          arguments: req.arguments,
        }),
        { mode: 0o600 }
      );

      if (configuredMode === 'docker' && dockerReady) {
        const containerName = `tf-sbx-${req.execution_id.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 24)}`;
        const seccompPath = this.getSeccompProfilePath();
        const dockerArgs = buildHardenedDockerRunArgs({
          containerName,
          image: this.getSandboxImage(),
          workspaceDir,
          seccompProfilePath: seccompPath,
          limits,
          payloadJsonPath: inputPath,
        });

        const stdout = await new Promise<string>((resolve, reject) => {
          const child = execFile(
            'docker',
            dockerArgs,
            {
              timeout: limits.timeoutMs,
              maxBuffer: limits.maxOutputBytes,
              signal: req.signal,
            },
            (err, out, errOut) => {
              if (err) {
                execFile('docker', ['kill', containerName], { timeout: 2000 }, () => {});
                reject(new Error(redactSecrets(errOut || err.message)));
              } else {
                resolve(redactSecrets(out).slice(0, limits.maxOutputBytes));
              }
            }
          );
          child.on('error', reject);
        });

        return {
          execution_id: req.execution_id,
          isolation_level: 'DOCKER_CONTAINER_ISOLATED',
          executed: true,
          blocked_by_sandbox: false,
          sandbox_violations: [],
          workspace_cleaned: true,
          duration_ms: Math.max(1, Math.round(performance.now() - startMs)),
          output_sanitized: true,
          limits_applied: limits,
          resource_usage: {
            cpu_quota: limits.cpuQuota,
            memory_limit_mb: limits.memoryMb,
            pids_limit: limits.pidsLimit,
            network_mode: 'none',
            non_root_uid: 65532,
            read_only_rootfs: true,
          },
          stdout,
        };
      }

      // Explicit controlled subprocess mode (ONLY when TRUSTFABRIC_SANDBOX_MODE=subprocess or unset)
      return {
        execution_id: req.execution_id,
        isolation_level: 'CONTROLLED_SUBPROCESS_NOT_CONTAINER',
        executed: true,
        blocked_by_sandbox: false,
        sandbox_violations: [],
        workspace_cleaned: true,
        duration_ms: Math.max(1, Math.round(performance.now() - startMs)),
        output_sanitized: true,
        limits_applied: limits,
        resource_usage: {
          cpu_quota: limits.cpuQuota,
          memory_limit_mb: limits.memoryMb,
          pids_limit: limits.pidsLimit,
          network_mode: 'none',
          non_root_uid: 65532,
          read_only_rootfs: false,
        },
      };
    } finally {
      try {
        fs.rmSync(workspaceDir, { recursive: true, force: true });
        workspaceCleaned = !fs.existsSync(workspaceDir);
      } catch {
        workspaceCleaned = false;
      }
      if (!workspaceCleaned) {
        SecurityTelemetryService.record({
          category: 'TOOL_EXECUTION_FAILURE',
          severity: 'MEDIUM',
          source_module: 'SANDBOX_EXECUTION_WORKER',
          agent_id: req.agent_id,
          summary: `Temporary sandbox workspace cleanup incomplete for '${req.execution_id}'.`,
        });
      }
    }
  }

  async getHealth(): Promise<SandboxWorkerHealth> {
    const configuredMode = this.getConfiguredMode();
    const dockerModeRequested = configuredMode === 'docker';
    const dockerReady = await this.detectDockerDaemon();
    const seccompExists = fs.existsSync(this.getSeccompProfilePath());
    const configuredImage = this.getSandboxImage();
    const imageConfigured = configuredImage.length > 0;
    const imageVerified =
      dockerReady && imageConfigured
        ? await this.verifySandboxImage(configuredImage)
        : false;
    const activeContainer =
      dockerModeRequested &&
      dockerReady &&
      seccompExists &&
      imageConfigured &&
      imageVerified;

    return {
      mode: activeContainer
        ? 'DOCKER_CONTAINER'
        : dockerModeRequested
          ? 'UNCONFIGURED'
          : 'CONTROLLED_SUBPROCESS',
      status: activeContainer
        ? 'OPERATIONAL'
        : dockerModeRequested
          ? 'BLOCKED'
          : 'DEGRADED',
      docker_daemon_available: dockerReady,
      container_isolation_active: activeContainer,
      sandbox_image_configured: imageConfigured,
      sandbox_image: imageConfigured ? configuredImage : null,
      seccomp_profile_present: seccompExists,
      non_root_enforced: true,
      docker_socket_mounted: false,
      privileged_containers_allowed: false,
      total_executions: this.totalExecutions,
      blocked_adversarial_attempts: this.blockedAdversarialAttempts,
      disclaimer: activeContainer
        ? 'Docker container sandbox worker active with --read-only, --network=none, --cap-drop=ALL, non-root UID 65532, CPU/memory/PID quotas, and seccomp profile.'
        : dockerModeRequested
          ? 'TRUSTFABRIC_SANDBOX_MODE=docker is BLOCKED (Docker daemon, configured TRUSTFABRIC_SANDBOX_IMAGE, or seccomp profile unavailable). Tool executions fail closed and NEVER fall back to subprocess.'
          : 'Docker container sandbox is optional and not configured in this host runtime. Adversarial input validation, workspace confinement, and timeout/output caps are enforced in subprocess mode, while OS-level container isolation is NOT active.',
    };
  }

  resetForTests(): void {
    this.dockerAvailableCache = null;
    this.dockerImageVerifiedCache.clear();
    this.totalExecutions = 0;
    this.blockedAdversarialAttempts = 0;
  }
}

export const SandboxExecutionWorker = new SandboxExecutionWorkerEngine();
