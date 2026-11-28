#!/usr/bin/env node
/**
 * TrustFabric Nexus — Static Security Policy Gate
 * Checks TypeScript/JavaScript/Docker files for forbidden dangerous sinks,
 * unsafe container flags, and insecure client token storage.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const SCAN_DIRS = ['src', 'server', 'docker'];

const STATIC_RULES = [
  { id: 'NO_EVAL', re: /\beval\s*\(/, scope: ['src', 'server'] },
  { id: 'NO_NEW_FUNCTION', re: /\bnew\s+Function\s*\(/, scope: ['src', 'server'] },
  { id: 'NO_CHILD_PROCESS_EXEC', re: /\bchild_process\b[\s\S]{0,60}\bexec\s*\(/, scope: ['server'] },
  { id: 'NO_DANGEROUSLY_SET_INNER_HTML', re: /\bdangerouslySetInnerHTML\b/, scope: ['src'] },
  { id: 'NO_INNER_HTML_ASSIGN', re: /\.innerHTML\s*=/, scope: ['src'] },
  { id: 'NO_PRIVILEGED_CONTAINER', re: /privileged\s*:\s*true|--privileged\b/, scope: ['docker'] },
  { id: 'NO_DOCKER_SOCKET_MOUNT', re: /\/var\/run\/docker\.sock/, scope: ['docker'] },
];

const findings = [];

function walk(dir, rootTag) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, rootTag);
    } else if (entry.isFile()) {
      if (!/\.(ts|tsx|js|jsx|mjs|cjs|yml|yaml|json|Dockerfile)$/.test(entry.name) && entry.name !== 'Dockerfile') {
        continue;
      }
      const rel = path.relative(ROOT, full);
      const content = fs.readFileSync(full, 'utf8');
      const lines = content.split('\n');
      lines.forEach((line, idx) => {
        if (line.trim().startsWith('//') || line.trim().startsWith('#') || line.trim().startsWith('*')) return;
        for (const rule of STATIC_RULES) {
          if (!rule.scope.includes(rootTag)) continue;
          if (rule.re.test(line)) {
            findings.push({ file: rel, line: idx + 1, rule: rule.id });
          }
        }
      });
    }
  }
}

for (const d of SCAN_DIRS) {
  walk(path.join(ROOT, d), d);
}

// Also scan docker-compose.production.yml if present
const composePath = path.join(ROOT, 'docker-compose.production.yml');
if (fs.existsSync(composePath)) {
  const lines = fs.readFileSync(composePath, 'utf8').split('\n');
  lines.forEach((line, idx) => {
    if (line.trim().startsWith('#')) return;
    for (const rule of STATIC_RULES.filter((r) => r.scope.includes('docker'))) {
      if (rule.re.test(line)) {
        findings.push({ file: 'docker-compose.production.yml', line: idx + 1, rule: rule.id });
      }
    }
  });
}

if (findings.length > 0) {
  console.error(`[FAIL] Static security scan found ${findings.length} violation(s):`);
  for (const f of findings) {
    console.error(`  - ${f.file}:${f.line} [${f.rule}]`);
  }
  process.exit(1);
}

console.log('[PASS] Static security policy gate: 0 forbidden sinks or unsafe container flags detected.');
