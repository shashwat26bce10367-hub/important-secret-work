#!/usr/bin/env node
/**
 * TrustFabric Nexus — Automated Repository Secret Scanner
 * Scans source files (excluding node_modules, dist, .env.example, and test fixtures)
 * for high-confidence hardcoded secrets, private keys, and cloud credentials.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const IGNORE_DIRS = new Set([
  'node_modules',
  'dist',
  '.git',
  '.aistudio',
  'coverage',
  'public',
]);
const IGNORE_FILES = new Set([
  '.env.example',
  'package-lock.json',
  'bun.lock',
  'security-secrets-scan.mjs',
  'security-static-scan.mjs',
]);

const SECRET_RULES = [
  { id: 'PRIVATE_KEY_BLOCK', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { id: 'AWS_ACCESS_KEY_ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'OPENAI_OR_STRIPE_LIVE_KEY', re: /\b(?:sk_live_|sk-proj-)[A-Za-z0-9_-]{20,}\b/ },
  { id: 'GITHUB_PAT', re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { id: 'SLACK_TOKEN', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
  { id: 'HARDCODED_BEARER_JWT', re: /Bearer\s+eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/ },
];

const findings = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'tests') continue; // Test fixtures intentionally exercise redaction rules
      walk(full);
    } else if (entry.isFile()) {
      if (IGNORE_FILES.has(entry.name)) continue;
      if (!/\.(ts|tsx|js|jsx|mjs|cjs|json|yml|yaml|env|sh|py)$/.test(entry.name)) continue;
      const rel = path.relative(ROOT, full);
      if (rel === 'firebase-applet-config.json') continue; // Public Firebase web client config (not a secret)
      const content = fs.readFileSync(full, 'utf8');
      const lines = content.split('\n');
      lines.forEach((line, idx) => {
        // Skip regex pattern definitions, sanitizers, and explicitly synthetic DLP simulation fixtures
        if (
          line.includes('new RegExp') ||
          line.includes('pattern:') ||
          line.includes('re:') ||
          line.includes('tf_live_99887766554433221100aabbccdd')
        ) {
          return;
        }
        for (const rule of SECRET_RULES) {
          if (rule.re.test(line)) {
            findings.push({ file: rel, line: idx + 1, rule: rule.id });
          }
        }
      });
    }
  }
}

walk(ROOT);

if (findings.length > 0) {
  console.error(`[FAIL] Secret scan found ${findings.length} potential secret(s):`);
  for (const f of findings) {
    console.error(`  - ${f.file}:${f.line} [${f.rule}]`);
  }
  process.exit(1);
}

console.log('[PASS] Repository secret scan: 0 high-confidence hardcoded secrets detected.');
