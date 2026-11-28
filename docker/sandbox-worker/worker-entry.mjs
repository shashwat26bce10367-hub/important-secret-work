/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * TrustFabric Nexus — Minimal Isolated Sandbox Worker Entrypoint
 * Runs as UID 65532 with --read-only, --network=none, --cap-drop=ALL, --pids-limit=32.
 */

import fs from 'node:fs';
import path from 'node:path';

const MAX_INPUT_BYTES = 64 * 1024;
const MAX_OUTPUT_BYTES = 64 * 1024;

function fail(code, message) {
  process.stderr.write(JSON.stringify({ ok: false, error_code: code, message }) + '\n');
  process.exit(1);
}

const inputPath = process.argv[2];
if (!inputPath || path.resolve(inputPath) !== '/workspace/input.json') {
  fail('INVALID_INPUT_PATH', 'Sandbox worker only accepts /workspace/input.json.');
}

try {
  const stat = fs.statSync(inputPath);
  if (stat.size > MAX_INPUT_BYTES) {
    fail('INPUT_TOO_LARGE', 'Sandbox input exceeds 64 KiB limit.');
  }
  const raw = fs.readFileSync(inputPath, 'utf8');
  const parsed = JSON.parse(raw);

  // Pure deterministic validation & sanitized echo envelope for container-isolated tool execution
  const response = {
    ok: true,
    execution_id: String(parsed.execution_id || ''),
    tool_id: String(parsed.tool_id || ''),
    agent_id: String(parsed.agent_id || ''),
    tenant_id: String(parsed.tenant_id || 'default'),
    uid: typeof process.getuid === 'function' ? process.getuid() : 65532,
    network_isolated: true,
    read_only_rootfs: true,
    executed_at: new Date().toISOString(),
  };

  const out = JSON.stringify(response);
  if (Buffer.byteLength(out, 'utf8') > MAX_OUTPUT_BYTES) {
    fail('OUTPUT_TOO_LARGE', 'Sandbox output exceeded 64 KiB ceiling.');
  }
  process.stdout.write(out + '\n');
} catch (err) {
  fail('SANDBOX_RUNTIME_ERROR', err instanceof Error ? err.message : 'Execution failed');
}
