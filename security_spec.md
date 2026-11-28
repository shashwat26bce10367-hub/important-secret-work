# TRUSTFABRIC NEXUS — Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Default-Deny Safety Net**: Every unmatched document path in Firestore is denied (`allow read, write: if false;`).
2. **Verified Human Authentication**: All client-side Firestore reads and writes require `request.auth != null && request.auth.token.email_verified == true`.
3. **Credential Isolation**: `/credentials/{credentialId}` denies all client reads and writes (`allow read, write: if false;`). Agent credentials and salted SHA-256 hashes remain strictly server-side.
4. **PII & Role Escalation Prevention (`/users/{userId}`)**:
   - Users can read only their own profile (or admin can read).
   - Non-admin users cannot self-assign `role: "admin"` during creation or escalate `role` during updates.
   - Email-based bootstrapped admin (`kundusaikat770@gmail.com`) strictly mandates `request.auth.token.email_verified == true`.
5. **Immutable Telemetry & Audit Ledgers**: `/audit_records`, `/access_requests`, `/data_events`, and `/security_events` forbid client `update` and `delete` (`allow update, delete: if false;`) and require `createdAt == request.time`.
6. **Admin-Only Governance Writes**: `/agents`, `/resources`, `/permissions`, `/delegations`, `/policies`, and `/system_config` restrict writes (`create`, `update`, `delete`) to verified administrators (`isAdmin()`).
7. **Terminal State Locking (`/threat_incidents`)**: Once `contained == true`, non-admin updates are rejected.
8. **Query Enforcement & Cost Guard**: No `get()` or `exists()` calls appear in any `allow list` block; all `list` rules enforce `resource.data.ownerUid == request.auth.uid || isBootstrappedAdmin()`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Agent Read**: `auth = null`, `GET /agents/AGT-FIN-001` -> `PERMISSION_DENIED`.
2. **Direct Browser Credential Access**: `auth = admin`, `GET /credentials/CRD-SEED-AGT-FIN-001` -> `PERMISSION_DENIED`.
3. **Self-Assigned Admin Escalation**: Ordinary user (`uid: user-1`, `email_verified: true`) `CREATE /users/user-1` with `{ role: "admin" }` -> `PERMISSION_DENIED`.
4. **Email Spoofing Without Verification**: Spoofed token `{ email: "kundusaikat770@gmail.com", email_verified: false }` `CREATE /policies/POL-EVIL` -> `PERMISSION_DENIED`.
5. **Shadow Ghost Field Injection**: Admin `CREATE /agents/AGT-NEW` with extra undeclared field `{ isVerified: true }` -> `PERMISSION_DENIED`.
6. **ID Poisoning (1.5KB Document ID)**: Admin `CREATE /agents/<1500_chars>` -> `PERMISSION_DENIED` via `isValidId()`.
7. **Timestamp Forgery on Create**: Admin `CREATE /audit_records/EV-FAKE` with client-forged `createdAt` (`!= request.time`) -> `PERMISSION_DENIED`.
8. **Audit Trail Tampering**: Admin or user `UPDATE /audit_records/EV-1` or `DELETE /audit_records/EV-1` -> `PERMISSION_DENIED`.
9. **Non-Admin Policy Mutation**: Ordinary verified user `UPDATE /policies/POL-001` (`enabled: false`) -> `PERMISSION_DENIED`.
10. **PII Cross-User Read**: Ordinary verified user (`uid: user-1`) `GET /users/user-2` -> `PERMISSION_DENIED`.
11. **Value Poisoning on Update**: Admin `UPDATE /agents/AGT-FIN-001` with `trust_score: "999"` (string instead of int) or `name: <500 chars>` -> `PERMISSION_DENIED`.
12. **Immutable Owner Hijack on Update**: User/Admin `UPDATE /threat_incidents/thr-1` changing `ownerUid` or `createdAt` -> `PERMISSION_DENIED`.
