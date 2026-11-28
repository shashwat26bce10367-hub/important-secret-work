import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const blueprintPath = path.resolve(process.cwd(), 'firebase-blueprint.json');
const rulesText = fs.readFileSync(rulesPath, 'utf8');
const blueprint = JSON.parse(fs.readFileSync(blueprintPath, 'utf8')) as {
  entities: Record<string, { properties: Record<string, unknown> }>;
  firestore: Record<string, { schema: { $ref: string } }>;
};

describe('Firestore Security Rules — Dirty Dozen & Eight Pillars Verification', () => {
  it('enforces rules_version 2 and global default-deny catch-all first', () => {
    expect(rulesText).toContain("rules_version = '2';");
    const catchAllIdx = rulesText.indexOf('match /{document=**}');
    const usersIdx = rulesText.indexOf('match /users/{userId}');
    expect(catchAllIdx).toBeGreaterThan(-1);
    expect(catchAllIdx).toBeLessThan(usersIdx);
    expect(rulesText).toMatch(/match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;/);
  });

  it('covers every single collection declared in firebase-blueprint.json', () => {
    const collections = Object.keys(blueprint.firestore).map((p) => p.split('/')[1]);
    for (const col of collections) {
      expect(rulesText).toContain(`match /${col}/{`);
    }
  });

  it('strictly blocks all client browser reads and writes to /credentials', () => {
    expect(rulesText).toMatch(
      /match \/credentials\/\{credentialId\}\s*\{\s*allow read, write: if false;\s*\}/
    );
  });

  it('blocks email spoofing without email_verified == true and contains zero hardcoded personal bootstrap emails', () => {
    expect(rulesText).toContain('request.auth.token.email_verified == true');
    expect(rulesText).toMatch(/isSuperAdminClaim\(\)[\s\S]*isEmailVerified\(\)/);
    expect(rulesText).not.toContain('kundusaikat770@gmail.com');
    expect(rulesText).not.toContain('@gmail.com');
  });

  it('prevents self-assigned admin escalation on /users/{userId}', () => {
    expect(rulesText).toContain("incoming().role in ['VIEWER', 'user']");
    expect(rulesText).toContain('incoming().role == existing().role');
  });

  it('enforces immutable admin-only append-only security, audit, and ingest ledgers', () => {
    for (const col of [
      'access_requests',
      'security_events',
      'data_events',
      'audit_records',
      'ingest_requests',
      'ingest_nonces',
      'ingest_exports',
    ]) {
      const idx = rulesText.indexOf(`match /${col}/`);
      const slice = rulesText.slice(idx, idx + 850);
      expect(slice).toContain('allow update, delete: if false;');
      expect(slice).toContain('isAdmin()');
      expect(slice).toMatch(/incoming\(\)\.(createdAt|created_at) == request\.time/);
    }
  });

  it('hardens legacy threat_incidents to admin-only create/update and forbids all deletes', () => {
    const idx = rulesText.indexOf('match /threat_incidents/');
    expect(idx).toBeGreaterThan(-1);
    const slice = rulesText.slice(idx, rulesText.indexOf('match /data_events/', idx));
    expect(slice).toMatch(/allow create:[\s\S]*?isAdmin\(\)/);
    expect(slice).toMatch(/allow update:[\s\S]*?isAdmin\(\)/);
    expect(slice).toContain('allow delete: if false;');
    expect(slice).not.toContain('allow delete: if isAdmin()');
  });

  it('enforces Cost-Optimization Clause (no get()/exists() in allow list blocks)', () => {
    const listLines = rulesText.split('\n').filter((line) => line.includes('allow list:'));
    expect(listLines.length).toBeGreaterThanOrEqual(16);
    for (const line of listLines) {
      expect(line).not.toContain('isAdmin()');
      expect(line).not.toContain('get(');
      expect(line).not.toContain('exists(');
    }
  });

  it('enforces Validation Blueprints (isValid*) and affectedKeys().hasOnly on every update', () => {
    const updateBlocks = rulesText.match(/allow update:[\s\S]*?;/g) || [];
    expect(updateBlocks.length).toBeGreaterThanOrEqual(8);
    for (const block of updateBlocks) {
      expect(block).toMatch(/isValid[A-Z]\w+\(incoming\(\)\)/);
      expect(block).toContain('affectedKeys().hasOnly(');
      expect(block).toMatch(/incoming\(\)\.(createdAt|created_at) == existing\(\)\.(createdAt|created_at)/);
      expect(block).toMatch(/incoming\(\)\.(updatedAt|updated_at) == request\.time/);
    }
  });

  it('enforces ID poisoning guards via isValidId() on single-doc operations', () => {
    expect(rulesText).toContain("id.size() <= 128 && id.matches('^[a-zA-Z0-9_\\\\-]+$')");
    const singleDocOps = [
      'agents',
      'resources',
      'permissions',
      'delegations',
      'policies',
      'audit_records',
      'destinations',
      'ingest_requests',
      'ingest_nonces',
      'ingest_exports',
    ];
    for (const col of singleDocOps) {
      const idx = rulesText.indexOf(`match /${col}/`);
      const block = rulesText.slice(idx, idx + 900);
      expect(block).toContain('isValidId(');
    }
  });

  it('enforces 1 MiB byte bounds, total every-element array guarding (indices 0..49), and atomic ingest_exports coupling', () => {
    expect(rulesText).toContain('data.payload_bytes <= 1048576');
    expect(rulesText).toContain('function isValidBoundedIdList50(arr, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdSlice10(arr, 0, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdSlice10(arr, 10, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdSlice10(arr, 20, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdSlice10(arr, 30, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdSlice10(arr, 40, minLen, maxLen)');
    expect(rulesText).toContain('isValidBoundedIdList50(data.allowed_agent_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.related_event_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.related_request_ids,');
    expect(rulesText).toContain("data.allowed_classifications.hasOnly(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL'])");
    expect(rulesText).toContain('existsAfter(/databases/$(database)/documents/ingest_requests/$(incoming().request_id))');
  });

  it('uses native map for audit payload rather than JSON.stringify strings', () => {
    expect(rulesText).toContain('data.payload is map');
    expect(rulesText).not.toContain('payload_json');
  });

  it('enforces PHANTOMNET immutable threat/containment ledgers, non-deletable docs, and aligned scoring_config schema', () => {
    for (const col of [
      'phantomnet_threat_events',
      'phantomnet_containment_actions',
    ]) {
      const idx = rulesText.indexOf(`match /${col}/`);
      const slice = rulesText.slice(idx, idx + 800);
      expect(slice).toContain('allow update, delete: if false;');
      expect(slice).toContain('isAdmin()');
    }

    for (const col of [
      'phantomnet_incidents',
      'phantomnet_alerts',
      'phantomnet_risk_scores',
      'phantomnet_scoring_config',
    ]) {
      const idx = rulesText.indexOf(`match /${col}/`);
      const slice = rulesText.slice(idx, idx + 1500);
      expect(slice).toContain('allow delete: if false;');
      expect(slice).toContain('isAdmin()');
    }

    // Verify PHANTOMNET scoring_config schema alignment with backend persistence
    expect(rulesText).toContain('function isValidSignalScoreMap(m)');
    expect(rulesText).toContain('auto_contain_on_bypass');
    expect(rulesText).toContain('auto_contain_critical_threshold');
    expect(rulesText).toContain('default_containment_duration_minutes');
    expect(rulesText).toContain('per_signal_caps');
    expect(rulesText).toContain('existing().acknowledged == false');
  });

  it('enforces immutable admin-only PROOFLOOP verification and integrity incident ledgers with total array guarding', () => {
    for (const col of [
      'proofloop_verifications',
      'proofloop_integrity_incidents',
    ]) {
      const idx = rulesText.indexOf(`match /${col}/`);
      expect(idx).toBeGreaterThan(-1);
      const slice = rulesText.slice(idx, idx + 850);
      expect(slice).toContain('allow update, delete: if false;');
      expect(slice).toContain('isAdmin()');
      expect(slice).toContain('isValidId(');
      expect(slice).toContain('incoming().created_at == request.time');
    }

    expect(rulesText).toContain('function isValidProofLoopStageCheck(m)');
    expect(rulesText).toContain('function isValidProofLoopEvidenceRefs(refs)');
    expect(rulesText).toContain('function isValidProofLoopVerification(data)');
    expect(rulesText).toContain('function isValidProofLoopIntegrityIncident(data)');
    expect(rulesText).toContain('isValidBoundedIdList50(data.failed_checks,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.incomplete_checks,');
    expect(rulesText).toContain('isValidBoundedIdList50(refs.threat_event_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(refs.incident_ids,');
  });

  it('enforces immutable admin-only ORACLE ZERO evidence, ledger, integrity incidents, investigations, and exports collections', () => {
    for (const col of [
      'oracle_evidence',
      'oracle_ledger_entries',
      'oracle_integrity_incidents',
      'oracle_investigations',
      'oracle_exports',
    ]) {
      const idx = rulesText.indexOf(`match /${col}/`);
      expect(idx).toBeGreaterThan(-1);
      const slice = rulesText.slice(idx, idx + 850);
      expect(slice).toContain('allow update, delete: if false;');
      expect(slice).toContain('isAdmin()');
      expect(slice).toContain('isValidId(');
      expect(slice).toContain('incoming().created_at == request.time');
    }

    expect(rulesText).toContain('function isValidOracleEvidence(data)');
    expect(rulesText).toContain('function isValidOracleLedgerEntry(data)');
    expect(rulesText).toContain('function isValidOracleIntegrityIncident(data)');
    expect(rulesText).toContain('function isValidOracleInvestigation(data)');
    expect(rulesText).toContain('function isValidOracleExport(data)');
    expect(rulesText).toContain('isValidBoundedIdList50(data.matched_evidence_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.matched_request_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.matched_agent_ids,');
    expect(rulesText).toContain('isValidBoundedIdList50(data.evidence_ids,');
  });

  it('enforces Stage 2+3 enterprise RBAC roles, SUPER_ADMIN-only role mutation, read-only AUDITOR inspection, and immutable recovery_snapshots', () => {
    expect(rulesText).toContain('function isSuperAdmin()');
    expect(rulesText).toContain('function isAuditor()');
    expect(rulesText).toContain('function isReadOnlyAuditorOrAdmin()');
    expect(rulesText).toContain(
      "data.role in ['admin', 'user', 'SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST', 'AUDITOR', 'VIEWER']"
    );
    expect(rulesText).toContain(
      "isSuperAdmin() && request.auth.uid != userId && incoming().diff(existing()).affectedKeys().hasOnly(['displayName', 'role', 'updatedAt'])"
    );
    expect(rulesText).toContain("'LIVE_BACKEND_EVIDENCE'");
    expect(rulesText).toContain("'OPERATOR_IMPORTED_EVIDENCE'");
    expect(rulesText).toContain("'UNVERIFIED_EVIDENCE'");

    // Ensure allow list never invokes isSuperAdmin() or isAuditor() either
    const listLines = rulesText.split('\n').filter((line) => line.includes('allow list:'));
    for (const line of listLines) {
      expect(line).not.toContain('isSuperAdmin()');
      expect(line).not.toContain('isAuditor()');
      expect(line).not.toContain('isReadOnlyAuditorOrAdmin()');
    }

    // Verify recovery_snapshots is append-only and restricted to SUPER_ADMIN creates
    const snapIdx = rulesText.indexOf('match /recovery_snapshots/{snapshotId}');
    expect(snapIdx).toBeGreaterThan(-1);
    const snapBlock = rulesText.slice(snapIdx, snapIdx + 700);
    expect(snapBlock).toContain('isValidRecoverySnapshot(incoming())');
    expect(snapBlock).toContain('isSuperAdmin()');
    expect(snapBlock).toContain('allow update, delete: if false;');
    expect(snapBlock).toContain('isReadOnlyAuditorOrAdmin()');
  });

  it('enforces Stage 3.5 anti-escalation: isSuperAdmin excludes legacy admin and /users enforces canonical enterprise roles', () => {
    const superStart = rulesText.indexOf('function isSuperAdmin()');
    const superEnd = rulesText.indexOf('\n    }', superStart) + 6;
    const superFn = rulesText.slice(superStart, superEnd);
    expect(superFn).toContain(".data.role == 'SUPER_ADMIN'");
    expect(superFn).not.toContain("'admin'");
    expect(superFn).not.toContain("'SECURITY_ADMIN'");

    const adminFn = rulesText.slice(
      rulesText.indexOf('function isAdmin()'),
      rulesText.indexOf('function isAuditor()')
    );
    expect(adminFn).toContain("['SUPER_ADMIN', 'SECURITY_ADMIN', 'admin']");

    const usersBlock = rulesText.slice(
      rulesText.indexOf('match /users/{userId}'),
      rulesText.indexOf('match /credentials/{credentialId}')
    );
    expect(usersBlock).toContain("incoming().role in ['VIEWER', 'user']");
    expect(usersBlock).not.toContain('isBootstrappedAdmin()');
    expect(usersBlock).toContain(
      "incoming().role in ['SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST', 'AUDITOR', 'VIEWER']"
    );
  });
});

