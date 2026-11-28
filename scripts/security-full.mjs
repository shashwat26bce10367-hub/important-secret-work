#!/usr/bin/env node
/**
 * TrustFabric Nexus — Full Automated Security Verification Orchestrator
 * Executes secrets scan, static scan, Firestore rules lint, dependency audit,
 * Vitest security suite, and TypeScript check. Reports PASS/WARN/FAIL/BLOCKED honestly.
 */

import { spawnSync } from 'node:child_process';

const steps = [
  { name: 'Secrets Scan', cmd: 'node', args: ['scripts/security-secrets-scan.mjs'], blocking: true },
  { name: 'Static Security Policy Gate', cmd: 'node', args: ['scripts/security-static-scan.mjs'], blocking: true },
  { name: 'Firestore Security Rules Lint', cmd: 'npm', args: ['run', 'lint:rules'], blocking: true },
  { name: 'Dependency Vulnerability Audit', cmd: 'node', args: ['scripts/security-deps-scan.mjs'], blocking: false },
  { name: 'TypeScript Type Check', cmd: 'npm', args: ['run', 'lint'], blocking: true },
  { name: 'Vitest Full Security & Regression Suite', cmd: 'npx', args: ['vitest', 'run', '--fileParallelism=false'], blocking: true },
];

const externalTools = ['semgrep', 'gitleaks', 'trivy', 'osv-scanner', 'docker', 'redis-server'];
let failedBlocking = 0;

console.log('=== TRUSTFABRIC NEXUS — FULL SECURITY VERIFICATION ===');
for (const step of steps) {
  console.log(`\n▶ Running: ${step.name}`);
  const res = spawnSync(step.cmd, step.args, { stdio: 'inherit' });
  if (res.status === 0) {
    console.log(`  [PASS] ${step.name}`);
  } else if (step.blocking) {
    console.error(`  [FAIL] ${step.name} (exit ${res.status})`);
    failedBlocking += 1;
  } else {
    console.warn(`  [WARN] ${step.name} reported non-zero findings (exit ${res.status})`);
  }
}

console.log('\n=== EXTERNAL SCANNER AVAILABILITY ===');
for (const tool of externalTools) {
  const check = spawnSync('which', [tool], { encoding: 'utf8' });
  if (check.status === 0) {
    console.log(`  [AVAILABLE] ${tool} (${check.stdout.trim()})`);
  } else {
    console.log(`  [BLOCKED] ${tool} — not installed in host runtime`);
  }
}

process.exit(failedBlocking > 0 ? 1 : 0);
