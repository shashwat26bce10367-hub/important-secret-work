#!/usr/bin/env node
/**
 * TrustFabric Nexus — Dependency Vulnerability Audit Wrapper
 * Runs bun audit / npm audit and reports honest vulnerability counts without
 * fabricating clean status.
 */

import { spawnSync } from 'node:child_process';

function runCmd(bin, args) {
  return spawnSync(bin, args, { encoding: 'utf8', timeout: 30_000 });
}

const bunCheck = runCmd('bun', ['--version']);
if (bunCheck.status === 0) {
  const res = runCmd('bun', ['audit']);
  process.stdout.write(res.stdout || '');
  process.stderr.write(res.stderr || '');
  if (res.status === 0) {
    console.log('[PASS] bun audit reported 0 known vulnerabilities.');
    process.exit(0);
  }
  console.warn('[WARN] bun audit reported dependency vulnerabilities (see output above).');
  process.exit(res.status ?? 1);
}

const npmRes = runCmd('npm', ['audit', '--audit-level=moderate']);
process.stdout.write(npmRes.stdout || '');
process.stderr.write(npmRes.stderr || '');
process.exit(npmRes.status ?? 1);
