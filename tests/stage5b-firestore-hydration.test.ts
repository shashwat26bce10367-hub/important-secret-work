import { beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';

const { getDocsMock, getDocMock, handleFirestoreErrorMock } = vi.hoisted(() => ({
  getDocsMock: vi.fn(),
  getDocMock: vi.fn(),
  handleFirestoreErrorMock: vi.fn((error: unknown) => {
    throw error instanceof Error ? error : new Error(String(error));
  }),
}));

vi.mock('../src/firebase', () => ({
  db: { __mock: true },
  OperationType: {
    CREATE: 'create',
    UPDATE: 'update',
    DELETE: 'delete',
    LIST: 'list',
    GET: 'get',
    WRITE: 'write',
  },
  handleFirestoreError: handleFirestoreErrorMock,
}));

vi.mock('firebase/firestore', () => ({
  collection: vi.fn((_db, name: string) => ({ kind: 'collection', name })),
  doc: vi.fn((_db, col: string, id: string) => ({ kind: 'doc', col, id })),
  query: vi.fn((colRef, ...constraints: unknown[]) => ({
    kind: 'query',
    colRef,
    constraints,
  })),
  where: vi.fn((field: string, op: string, value: unknown) => ({
    kind: 'where',
    field,
    op,
    value,
  })),
  orderBy: vi.fn((field: string, dir: string) => ({
    kind: 'orderBy',
    field,
    dir,
  })),
  limit: vi.fn((count: number) => ({ kind: 'limit', count })),
  getDocs: getDocsMock,
  getDoc: getDocMock,
  serverTimestamp: vi.fn(() => 'SERVER_TS'),
  setDoc: vi.fn(),
  updateDoc: vi.fn(),
}));

import { createSecurityApiApp } from '../server/app.ts';
import { setFirebaseTokenVerifierForTests } from '../server/security/auth.ts';
import { TrustFabricStore } from '../server/store.ts';
import { loadFirestoreConfigAndCounts } from '../src/services/firestoreSync.ts';

describe('Stage 5B Item 5 — Firestore Audit Hydration Resilience & Strict Auth', () => {
  const mockUser = { uid: 'uid-op-5b', email: 'secadmin@trustfabric.local' } as never;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('1. healthy audit_records and valid system_config/primary return numeric auditCount and configDoc', async () => {
    getDocsMock.mockResolvedValueOnce({ size: 7 });
    getDocMock.mockResolvedValueOnce({
      exists: () => true,
      data: () => ({
        ed25519RotationHours: 24,
        maxDelegationDepth: 2,
        autoQuarantineOnDecoy: true,
        strictDlpInspection: true,
        evidenceRetentionDays: 180,
      }),
    });

    const result = await loadFirestoreConfigAndCounts(mockUser);

    expect(result.auditCount).toBe(7);
    expect(result.auditCountUnavailableReason).toBeNull();
    expect(result.configDoc).toEqual({
      ed25519RotationHours: 24,
      maxDelegationDepth: 2,
      autoQuarantineOnDecoy: true,
      strictDlpInspection: true,
      evidenceRetentionDays: 180,
    });
    expect(handleFirestoreErrorMock).not.toHaveBeenCalled();
  });

  it('2. missing composite index error on audit_records is non-fatal and still loads system_config/primary', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    getDocsMock.mockRejectedValueOnce(
      new Error('failed-precondition: The query requires an index.')
    );
    getDocMock.mockResolvedValueOnce({
      exists: () => true,
      data: () => ({
        ed25519RotationHours: 12,
        maxDelegationDepth: 3,
        autoQuarantineOnDecoy: true,
        strictDlpInspection: true,
        evidenceRetentionDays: 365,
      }),
    });

    const result = await loadFirestoreConfigAndCounts(mockUser);

    expect(result.auditCount).toBeNull();
    expect(result.auditCountUnavailableReason).toContain('requires an index');
    expect(result.configDoc?.ed25519RotationHours).toBe(12);
    expect(handleFirestoreErrorMock).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalledTimes(1);
    warnSpy.mockRestore();
  });

  it('3. permission-denied error on audit_records degrades safely without throwing', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    getDocsMock.mockRejectedValueOnce(
      new Error('permission-denied: Missing or insufficient permissions.')
    );
    getDocMock.mockResolvedValueOnce({
      exists: () => true,
      data: () => ({
        ed25519RotationHours: 8,
        maxDelegationDepth: 2,
        autoQuarantineOnDecoy: false,
        strictDlpInspection: true,
        evidenceRetentionDays: 90,
      }),
    });

    const result = await loadFirestoreConfigAndCounts(mockUser);

    expect(result.auditCount).toBeNull();
    expect(result.auditCountUnavailableReason).toContain('insufficient permissions');
    expect(result.configDoc?.ed25519RotationHours).toBe(8);
    expect(handleFirestoreErrorMock).not.toHaveBeenCalled();
    warnSpy.mockRestore();
  });

  it('4. network error on audit_records degrades cleanly and redacts secret substrings', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    getDocsMock.mockRejectedValueOnce(
      new Error(
        'unavailable: network failure using Bearer eyJhbGciOi.secret.tok and AIzaFakeSecretKey123456'
      )
    );
    getDocMock.mockResolvedValueOnce({
      exists: () => true,
      data: () => ({
        ed25519RotationHours: 12,
        maxDelegationDepth: 3,
        autoQuarantineOnDecoy: true,
        strictDlpInspection: true,
        evidenceRetentionDays: 365,
      }),
    });

    const result = await loadFirestoreConfigAndCounts(mockUser);

    expect(result.auditCount).toBeNull();
    expect(result.auditCountUnavailableReason).not.toContain('eyJhbGciOi');
    expect(result.auditCountUnavailableReason).not.toContain('AIzaFakeSecretKey123456');
    expect(result.auditCountUnavailableReason).toContain('[REDACTED]');
    expect(result.auditCountUnavailableReason).toContain('[REDACTED_API_KEY]');
    expect(result.configDoc).not.toBeNull();
    warnSpy.mockRestore();
  });

  it('5. missing system_config/primary document resolves cleanly with configDoc: null', async () => {
    getDocsMock.mockResolvedValueOnce({ size: 2 });
    getDocMock.mockResolvedValueOnce({
      exists: () => false,
      data: () => undefined,
    });

    const result = await loadFirestoreConfigAndCounts(mockUser);

    expect(result.auditCount).toBe(2);
    expect(result.auditCountUnavailableReason).toBeNull();
    expect(result.configDoc).toBeNull();
  });

  it('6. real backend authentication and /system/rehydrate verification remain strictly enforced', async () => {
    setFirebaseTokenVerifierForTests(async () => {
      throw new Error('Firebase ID token signature invalid');
    });
    const store = new TrustFabricStore();
    const { app } = createSecurityApiApp({ store, seed: true });

    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer invalid-firebase-token');
    expect(meRes.status).toBe(401);

    const rehydrateRes = await request(app)
      .post('/api/v1/system/rehydrate')
      .set('Authorization', 'Bearer invalid-firebase-token')
      .send({});
    expect(rehydrateRes.status).toBe(401);

    setFirebaseTokenVerifierForTests(null);
  });
});
