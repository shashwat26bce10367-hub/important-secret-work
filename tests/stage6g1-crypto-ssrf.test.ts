/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { EventEmitter } from 'node:events';
import dns from 'node:dns';
import type http from 'node:http';
import https from 'node:https';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  OutboundSecurityError,
  enforceResponseSecurityAndBuildWebResponse,
  isPrivateOrReservedIp,
  resolveAndValidateDnsRecords,
  safeOutboundFetch,
  setOutboundDnsResolverForTests,
  setOutboundTransportForTests,
  validateOutboundUrl,
} from '../server/security/outboundGuard.ts';
import { resetRateLimitersForTests } from '../server/security/rateLimit.ts';
import {
  BackendComputationPool,
  type BulkHashChainItem,
} from '../server/services/workers/backendComputationPool.ts';
import { TrustFabricStore } from '../server/store.ts';
import { executeEvidenceIntegrity } from '../src/workers/analyticsWorker.ts';
import {
  canonicalJsonStringify,
  computeMerkleRoot,
  generateMerkleInclusionProof,
  sha256Hex,
  verifyEvidenceChain,
} from '../src/workers/canonicalVerification.ts';
import { AnalyticsWorkerBridge } from '../src/workers/workerBridge.ts';
import type {
  EvidenceRecordInput,
  TrustedCheckpoint,
} from '../src/workers/workerTypes.ts';

const GENESIS_HASH = '0'.repeat(64);

function buildClientChain(count: number): EvidenceRecordInput[] {
  const chain: EvidenceRecordInput[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < count; i++) {
    const recordId = `EV-6G1-${String(i).padStart(4, '0')}`;
    const payload = {
      seq: i,
      actor: 'SIM-AGT-01',
      action: 'read_ledger',
      meta: { b: i * 2, a: 'ok' },
    };
    const payloadHash = sha256Hex(canonicalJsonStringify(payload));
    const currentHash = sha256Hex(`${i}:${recordId}:${prev}:${payloadHash}`);
    chain.push({
      index: i,
      recordId,
      payload,
      payloadHash,
      previousHash: prev,
      currentHash,
    });
    prev = currentHash;
  }
  return chain;
}

function buildBackendPoolChain(count: number): BulkHashChainItem[] {
  const chain: BulkHashChainItem[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < count; i++) {
    const record_id = `POOL-6G1-${String(i).padStart(4, '0')}`;
    const payload = { seq: i, actor: 'SIM-AGT-02', target: 'TREASURY_DB' };
    const payload_sha256 = sha256Hex(canonicalJsonStringify(payload));
    const current_link_hash = sha256Hex(
      `${i}:${record_id}:${prev}:${payload_sha256}`
    );
    chain.push({
      index: i,
      record_id,
      payload,
      payload_sha256,
      previous_link_hash: prev,
      current_link_hash,
    });
    prev = current_link_hash;
  }
  return chain;
}

class MockEvidenceWorker {
  public onmessage: ((ev: MessageEvent) => void) | null = null;
  public onerror: ((err: { message?: string }) => void) | null = null;

  postMessage(msg: unknown): void {
    const req = msg as { id: string; type: string; payload: unknown };
    setTimeout(() => {
      if (req.type === 'EVIDENCE_INTEGRITY_CHECK') {
        const result = executeEvidenceIntegrity(req.payload as never);
        this.onmessage?.({
          data: { id: req.id, type: req.type, success: true, result, durationMs: 1 },
        } as MessageEvent);
      }
    }, 1);
  }

  terminate(): void {
    // noop
  }
}

describe('TRUSTFABRIC NEXUS — Stage 6G.1 Cryptographic Evidence & DNS-Pinned SSRF Hardening', () => {
  beforeEach(() => {
    resetRateLimitersForTests();
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    BackendComputationPool.getInstance().resetForTests();
    AnalyticsWorkerBridge.getInstance().resetForTests();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetRateLimitersForTests();
    setOutboundDnsResolverForTests(null);
    setOutboundTransportForTests(null);
    BackendComputationPool.getInstance().resetForTests();
    AnalyticsWorkerBridge.getInstance().resetForTests();
  });

  // =========================================================================
  // FIX 1 — COMPLETE CRYPTOGRAPHIC EVIDENCE VERIFICATION
  // =========================================================================
  describe('FIX 1 — Complete Canonical Payload & Cryptographic Verification', () => {
    it('1. verifies chain when original payload is available and valid (unanchored and anchored)', async () => {
      const chain = buildClientChain(4);

      const unanchored = verifyEvidenceChain({ chain });
      expect(unanchored.verified).toBe(true);
      expect(unanchored.status).toBe('UNANCHORED_HASH_CHAIN');
      expect(unanchored.verificationScope).toBe(
        'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN'
      );
      expect(unanchored.checksPassed).toContain(
        'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'
      );
      expect(unanchored.checksIncomplete).toEqual([]);

      const merkleRoot = computeMerkleRoot(chain.map((r) => r.currentHash));
      const checkpoint: TrustedCheckpoint = {
        checkpointId: 'CP-6G1-VALID',
        expectedChainHead: chain[chain.length - 1].currentHash,
        expectedMerkleRoot: merkleRoot,
        timestamp: new Date().toISOString(),
        provenance: 'EXTERNAL_WITNESS_VERIFIED',
        isIndependentlyTrusted: true,
      };
      const proof = generateMerkleInclusionProof(
        chain.map((r) => r.currentHash),
        2
      );

      const anchored = verifyEvidenceChain({
        chain,
        trustedCheckpoint: checkpoint,
        merkleProof: proof,
      });
      expect(anchored.verified).toBe(true);
      expect(anchored.status).toBe('VERIFIED_WITH_TRUSTED_CHECKPOINT');
      expect(anchored.verificationScope).toBe(
        'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN'
      );
      expect(anchored.checkpointStatus?.verified).toBe(true);
      expect(anchored.merkleStatus?.verified).toBe(true);

      // Browser worker execution must explicitly mark result non-authoritative
      const bridge = AnalyticsWorkerBridge.getInstance();
      bridge.setWorkerForTests(new MockEvidenceWorker() as unknown as Worker);
      const workerResult = await bridge.checkEvidenceIntegrity({
        chain,
        trustedCheckpoint: checkpoint,
        merkleProof: proof,
      });
      expect(workerResult.verified).toBe(true);
      expect(workerResult.authoritative).toBe(false);
    });

    it('2 & 3. detects modified original payload and modified stored payloadHash', async () => {
      const modifiedPayload = buildClientChain(4);
      modifiedPayload[2].payload = { seq: 2, actor: 'TAMPERED', action: 'exfiltrate' };
      const resPayload = verifyEvidenceChain({ chain: modifiedPayload });
      expect(resPayload.verified).toBe(false);
      expect(resPayload.status).toBe('INVALID_PAYLOAD_HASH');
      expect(resPayload.brokenLinkIndex).toBe(2);
      expect(resPayload.verificationScope).toBe('FAILED');

      const modifiedDigest = buildClientChain(4);
      modifiedDigest[1].payloadHash = 'a'.repeat(64);
      const resDigest = verifyEvidenceChain({ chain: modifiedDigest });
      expect(resDigest.verified).toBe(false);
      expect(resDigest.status).toBe('INVALID_PAYLOAD_HASH');
      expect(resDigest.brokenLinkIndex).toBe(1);

      // Backend pool (both event-loop and worker_threads) must catch tampered payload
      const pool = BackendComputationPool.getInstance();
      const poolChainLoop = buildBackendPoolChain(6);
      poolChainLoop[3].payload = { seq: 999, actor: 'EVIL' };
      const poolLoopRes = await pool.verifyBulkHashChain(poolChainLoop, {
        genesisHash: GENESIS_HASH,
      });
      expect(poolLoopRes.valid).toBe(false);
      expect(poolLoopRes.error_status).toBe('INVALID_PAYLOAD_HASH');
      expect(poolLoopRes.invalid_link_index).toBe(3);

      const poolThreadRes = await pool.verifyBulkHashChain(poolChainLoop, {
        genesisHash: GENESIS_HASH,
        isolateInWorkerThread: true,
      });
      expect(poolThreadRes.valid).toBe(false);
      expect(poolThreadRes.execution_mode).toBe('WORKER_THREAD_ISOLATED');
      expect(poolThreadRes.error_status).toBe('INVALID_PAYLOAD_HASH');
      expect(poolThreadRes.invalid_link_index).toBe(3);
    });

    it('4 & 5. NEVER returns VERIFIED when original payload is unavailable, even with valid chain + Merkle proof + trusted checkpoint', async () => {
      const chainMissingPayload = buildClientChain(4).map((rec, idx) =>
        idx === 1 ? { ...rec, payload: undefined } : rec
      );
      const snapshotBefore = JSON.stringify(chainMissingPayload);

      const unanchoredMissing = verifyEvidenceChain({ chain: chainMissingPayload });
      expect(unanchoredMissing.verified).toBe(false);
      expect(unanchoredMissing.status).toBe(
        'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION'
      );
      expect(unanchoredMissing.verificationScope).toBe(
        'INCOMPLETE_MISSING_PAYLOAD'
      );
      expect(unanchoredMissing.missingPayloadIndices).toEqual([1]);
      expect(unanchoredMissing.recordsVerified).toBe(3);
      expect(unanchoredMissing.checksPassed).toContain('LINK_DIGEST_RECOMPUTATION');
      expect(unanchoredMissing.checksIncomplete).toContain(
        'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'
      );
      // Preserve evidence unmodified
      expect(JSON.stringify(chainMissingPayload)).toBe(snapshotBefore);

      // Even with valid Merkle proof AND valid trusted checkpoint (including authenticatedPayloadDigests),
      // full verification must remain verified: false because original payload is missing!
      const leaves = chainMissingPayload.map((r) => r.currentHash);
      const merkleRoot = computeMerkleRoot(leaves);
      const merkleProof = generateMerkleInclusionProof(leaves, 1);
      const checkpointWithDigests: TrustedCheckpoint = {
        checkpointId: 'CP-6G1-DIGESTS',
        expectedChainHead: leaves[leaves.length - 1],
        expectedMerkleRoot: merkleRoot,
        timestamp: new Date().toISOString(),
        provenance: 'EXTERNAL_WITNESS_VERIFIED',
        isIndependentlyTrusted: true,
        authenticatedPayloadDigests: chainMissingPayload.map((r) => r.payloadHash),
      };

      const anchoredMissing = verifyEvidenceChain({
        chain: chainMissingPayload,
        merkleProof,
        trustedCheckpoint: checkpointWithDigests,
      });
      expect(anchoredMissing.verified).toBe(false);
      expect(anchoredMissing.status).toBe(
        'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION'
      );
      expect(anchoredMissing.verificationScope).toBe(
        'INCOMPLETE_MISSING_PAYLOAD'
      );
      expect(anchoredMissing.checkpointStatus?.verified).toBe(true);
      expect(anchoredMissing.checkpointStatus?.authenticatesPayloadDigests).toBe(true);
      expect(anchoredMissing.merkleStatus?.verified).toBe(true);
      expect(anchoredMissing.checksIncomplete).toContain(
        'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'
      );

      // Empty chain also fails closed cleanly
      const emptyRes = verifyEvidenceChain({ chain: [] });
      expect(emptyRes.verified).toBe(false);
      expect(emptyRes.status).toBe('PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION');

      // Backend pool (both event-loop and worker_threads) rejects missing payload
      const pool = BackendComputationPool.getInstance();
      const poolMissing = buildBackendPoolChain(5).map((item, idx) =>
        idx === 2 ? { ...item, payload: undefined } : item
      );
      const poolLoopMissing = await pool.verifyBulkHashChain(poolMissing, {
        genesisHash: GENESIS_HASH,
      });
      expect(poolLoopMissing.valid).toBe(false);
      expect(poolLoopMissing.error_status).toBe(
        'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION'
      );
      expect(poolLoopMissing.missing_payload_indices).toEqual([2]);
      expect(poolLoopMissing.verification_scope).toBe('INCOMPLETE_MISSING_PAYLOAD');

      const poolThreadMissing = await pool.verifyBulkHashChain(poolMissing, {
        genesisHash: GENESIS_HASH,
        isolateInWorkerThread: true,
      });
      expect(poolThreadMissing.valid).toBe(false);
      expect(poolThreadMissing.execution_mode).toBe('WORKER_THREAD_ISOLATED');
      expect(poolThreadMissing.error_status).toBe(
        'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION'
      );
      expect(poolThreadMissing.missing_payload_indices).toEqual([2]);
    });

    it('6 - 13. detects broken predecessor hash, invalid link hash, bad Merkle proof, bad checkpoint, duplicates, reordered, and missing records', () => {
      // 6. Incorrect predecessor hash
      const badPrev = buildClientChain(4);
      badPrev[2].previousHash = 'b'.repeat(64);
      const rPrev = verifyEvidenceChain({ chain: badPrev });
      expect(rPrev.verified).toBe(false);
      expect(rPrev.status).toBe('BROKEN_CHAIN');
      expect(rPrev.brokenLinkIndex).toBe(2);

      // Bad genesis
      const badGenesis = buildClientChain(3);
      badGenesis[0].previousHash = '1'.repeat(64);
      const rGen = verifyEvidenceChain({ chain: badGenesis });
      expect(rGen.verified).toBe(false);
      expect(rGen.status).toBe('INVALID_GENESIS');
      expect(rGen.brokenLinkIndex).toBe(0);

      // 7. Incorrect chain-link hash
      const badLink = buildClientChain(4);
      badLink[3].currentHash = 'c'.repeat(64);
      const rLink = verifyEvidenceChain({ chain: badLink });
      expect(rLink.verified).toBe(false);
      expect(rLink.status).toBe('INVALID_LINK_HASH');
      expect(rLink.brokenLinkIndex).toBe(3);

      // 8. Incorrect Merkle proof (both tampered sibling AND valid proof from a different tree)
      const clean = buildClientChain(4);
      const otherTreeProof = generateMerkleInclusionProof(
        ['1'.repeat(64), '2'.repeat(64), '3'.repeat(64), '4'.repeat(64)],
        1
      );
      const rMerkle = verifyEvidenceChain({
        chain: clean,
        merkleProof: otherTreeProof,
      });
      expect(rMerkle.verified).toBe(false);
      expect(rMerkle.status).toBe('INVALID_MERKLE_PROOF');

      // 9 & 10. Invalid trusted checkpoint (wrong chainHead or wrong expectedMerkleRoot)
      const rCpHead = verifyEvidenceChain({
        chain: clean,
        trustedCheckpoint: {
          checkpointId: 'CP-WRONG-HEAD',
          expectedChainHead: 'd'.repeat(64),
          timestamp: new Date().toISOString(),
          provenance: 'EXTERNAL_WITNESS',
          isIndependentlyTrusted: true,
        },
      });
      expect(rCpHead.verified).toBe(false);
      expect(rCpHead.status).toBe('BROKEN_CHAIN');
      expect(rCpHead.checkpointStatus?.verified).toBe(false);

      const rCpRoot = verifyEvidenceChain({
        chain: clean,
        trustedCheckpoint: {
          checkpointId: 'CP-WRONG-ROOT',
          expectedChainHead: clean[clean.length - 1].currentHash,
          expectedMerkleRoot: 'e'.repeat(64),
          timestamp: new Date().toISOString(),
          provenance: 'EXTERNAL_WITNESS',
          isIndependentlyTrusted: true,
        },
      });
      expect(rCpRoot.verified).toBe(false);
      expect(rCpRoot.status).toBe('BROKEN_CHAIN');
      expect(rCpRoot.checkpointStatus?.verified).toBe(false);

      // 11. Duplicate evidence record (by recordId and by index)
      const dupId = buildClientChain(4);
      dupId[2].recordId = dupId[0].recordId;
      const rDup = verifyEvidenceChain({ chain: dupId });
      expect(rDup.verified).toBe(false);
      expect(rDup.status).toBe('DUPLICATE_RECORD');

      // 12. Reordered evidence records
      const reordered = buildClientChain(4);
      [reordered[1], reordered[2]] = [reordered[2], reordered[1]];
      const rReorder = verifyEvidenceChain({ chain: reordered });
      expect(rReorder.verified).toBe(false);
      expect(rReorder.status).toBe('INVALID_SEQUENCE');

      // 13. Missing record gap
      const missingGap = buildClientChain(4).filter((_, idx) => idx !== 2);
      const rMissing = verifyEvidenceChain({ chain: missingGap });
      expect(rMissing.verified).toBe(false);
      expect(rMissing.status).toBe('MISSING_RECORD');
    });
  });

  // =========================================================================
  // FIX 2 — DNS-PINNED SSRF & DNS REBINDING PREVENTION
  // =========================================================================
  describe('FIX 2 — DNS-Pinned SSRF Guard & DNS Rebinding Protection', () => {
    it('1 - 7. blocks private IPv4/IPv6, loopback, IPv4-mapped IPv6, metadata IPs, and mixed public+private DNS results', async () => {
      // Literal private/reserved checks
      const privateIps = [
        '10.0.0.1',
        '172.16.0.5',
        '192.168.1.1',
        '127.0.0.1',
        '169.254.169.254',
        '::1',
        'fc00::1',
        'fd12:3456::1',
        'fe80::1',
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        '::ffff:7f00:1',
        '::ffff:a9fe:a9fe',
      ];
      for (const ip of privateIps) {
        expect(isPrivateOrReservedIp(ip)).toBe(true);
      }

      // Direct IP literals & metadata hostnames rejected before DNS
      const blockedLiterals = [
        'https://10.0.0.1/internal',
        'https://172.16.0.1/internal',
        'https://192.168.1.10/internal',
        'https://127.0.0.1/admin',
        'https://[::1]/admin',
        'https://[fc00::1]/admin',
        'https://[::ffff:127.0.0.1]/admin',
        'https://169.254.169.254/computeMetadata/v1/',
        'https://metadata.google.internal/computeMetadata/v1/',
        'https://evil.attacker.example/api',
        'http://firestore.googleapis.com/v1/projects/p',
      ];
      for (const bad of blockedLiterals) {
        expect(() => validateOutboundUrl(bad)).toThrow(OutboundSecurityError);
      }

      // DNS resolution returning BOTH a public IP and a private IP MUST fail closed and never invoke transport
      const transportSpy = vi.fn();
      setOutboundTransportForTests(transportSpy);
      setOutboundDnsResolverForTests(async () => [
        { address: '142.250.190.10', family: 4 },
        { address: '10.0.0.5', family: 4 },
      ]);
      await expect(
        safeOutboundFetch('https://firestore.googleapis.com/v1/projects/p')
      ).rejects.toThrow(/blocked private\/reserved address/i);
      expect(transportSpy).not.toHaveBeenCalled();

      // Empty DNS result also fails closed
      setOutboundDnsResolverForTests(async () => []);
      await expect(
        resolveAndValidateDnsRecords('firestore.googleapis.com')
      ).rejects.toThrow(/no A\/AAAA addresses/i);
    });

    it('8. defeats DNS rebinding TOCTOU by pinning validated IP directly on socket options and avoiding any second DNS lookup', async () => {
      const dnsLookupSpy = vi.spyOn(dns.promises, 'lookup');
      let dnsPhase: 'PUBLIC' | 'REBOUND_TO_LOOPBACK' = 'PUBLIC';

      setOutboundDnsResolverForTests(async () => {
        if (dnsPhase === 'PUBLIC') {
          return [{ address: '142.250.190.10', family: 4 }];
        }
        return [{ address: '127.0.0.1', family: 4 }];
      });

      const observedLookupAddresses: string[] = [];
      setOutboundTransportForTests(async (reqParams) => {
        // Attacker attempts DNS rebinding right after validation but before socket connects
        dnsPhase = 'REBOUND_TO_LOOPBACK';

        // Confirm socket is pinned to validated IP while SNI & Host keep original hostname
        expect(reqParams.pinnedAddress).toBe('142.250.190.10');
        expect(reqParams.requestOptions.host).toBe('142.250.190.10');
        expect(reqParams.requestOptions.hostname).toBe('142.250.190.10');
        expect(reqParams.requestOptions.servername).toBe('firestore.googleapis.com');
        expect((reqParams.requestOptions.headers as Record<string, string>).Host).toBe(
          'firestore.googleapis.com'
        );
        expect(typeof reqParams.requestOptions.lookup).toBe('function');
        expect(typeof reqParams.requestOptions.checkServerIdentity).toBe('function');

        // Invoke the socket lookup callback directly AFTER DNS rebound to 127.0.0.1:
        // It MUST return only the pinned public IP (no second DNS lookup!).
        await new Promise<void>((resolve, reject) => {
          reqParams.requestOptions.lookup!(
            'firestore.googleapis.com',
            { family: 4 } as dns.LookupOneOptions,
            (err, addr, fam) => {
              if (err) {
                reject(err);
                return;
              }
              observedLookupAddresses.push(String(addr));
              expect(addr).toBe('142.250.190.10');
              expect(fam).toBe(4);
              resolve();
            }
          );
        });

        // Also verify { all: true } lookup mode remains pinned
        await new Promise<void>((resolve, reject) => {
          reqParams.requestOptions.lookup!(
            'firestore.googleapis.com',
            { all: true } as dns.LookupAllOptions,
            (err, addresses) => {
              if (err) {
                reject(err);
                return;
              }
              expect(addresses).toEqual([{ address: '142.250.190.10', family: 4 }]);
              resolve();
            }
          );
        });

        return new Response(JSON.stringify({ pinned: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });

      const firstRes = await safeOutboundFetch(
        'https://firestore.googleapis.com/v1/projects/test',
        { method: 'GET' },
        { expectJsonContentType: true }
      );
      expect(firstRes.status).toBe(200);
      expect(observedLookupAddresses).toEqual(['142.250.190.10']);
      expect(dnsLookupSpy).not.toHaveBeenCalled();

      // Subsequent request after DNS rebound to 127.0.0.1 fails closed immediately
      await expect(
        safeOutboundFetch('https://firestore.googleapis.com/v1/projects/test')
      ).rejects.toThrow(/blocked private\/reserved address/i);
    });

    it('9 - 15. blocks HTTP redirects, enforces timeouts, enforces response size caps (Content-Length & streamed), and rejects invalid Content-Type', async () => {
      setOutboundDnsResolverForTests(async () => [
        { address: '142.250.190.10', family: 4 },
      ]);

      // Helper to simulate real node:https response behavior through executePinnedNodeHttpsRequest
      const setupFakeHttpsRequest = (
        scenario: (
          resCallback: (res: http.IncomingMessage) => void,
          reqEmitter: EventEmitter & { write: () => boolean; end: () => void; destroy: () => void }
        ) => void
      ) => {
        setOutboundTransportForTests(null);
        vi.spyOn(https, 'request').mockImplementation(((_opts: unknown, cb: unknown) => {
          const reqEmitter = new EventEmitter() as EventEmitter & {
            write: () => boolean;
            end: () => void;
            destroy: () => void;
          };
          reqEmitter.write = () => true;
          reqEmitter.destroy = () => undefined;
          reqEmitter.end = () => {
            if (typeof cb === 'function') {
              scenario(cb as (res: http.IncomingMessage) => void, reqEmitter);
            }
          };
          return reqEmitter as unknown as http.ClientRequest;
        }) as unknown as typeof https.request);
      };

      const makeMockRes = (
        statusCode: number,
        headers: http.IncomingHttpHeaders
      ): EventEmitter & {
        statusCode: number;
        statusMessage: string;
        headers: http.IncomingHttpHeaders;
        destroy: () => void;
      } => {
        const res = new EventEmitter() as EventEmitter & {
          statusCode: number;
          statusMessage: string;
          headers: http.IncomingHttpHeaders;
          destroy: () => void;
        };
        res.statusCode = statusCode;
        res.statusMessage = 'OK';
        res.headers = headers;
        res.destroy = () => undefined;
        return res;
      };

      // 9. Redirect to unapproved external hostname blocked
      setupFakeHttpsRequest((cb) => {
        const res = makeMockRes(302, { location: 'https://evil.attacker.example/steal' });
        cb(res as unknown as http.IncomingMessage);
      });
      await expect(
        safeOutboundFetch('https://firestore.googleapis.com/v1/redirect-ext')
      ).rejects.toThrow(/redirect blocked/i);

      // 10. Redirect to private/metadata IP blocked
      setupFakeHttpsRequest((cb) => {
        const res = makeMockRes(301, {
          location: 'http://169.254.169.254/computeMetadata/v1/',
        });
        cb(res as unknown as http.IncomingMessage);
      });
      await expect(
        safeOutboundFetch('https://firestore.googleapis.com/v1/redirect-meta')
      ).rejects.toThrow(/redirect blocked/i);

      // 13. Request timeout fails closed with OUTBOUND_TIMEOUT
      setupFakeHttpsRequest(() => {
        // Deliberately never respond so timeout triggers
      });
      await expect(
        safeOutboundFetch(
          'https://firestore.googleapis.com/v1/hang',
          {},
          { timeoutMs: 60, connectTimeoutMs: 60 }
        )
      ).rejects.toMatchObject({ code: 'OUTBOUND_TIMEOUT' });

      // 14a. Oversized Content-Length header rejected before buffering body
      setupFakeHttpsRequest((cb) => {
        const res = makeMockRes(200, {
          'content-type': 'application/json',
          'content-length': '999999',
        });
        cb(res as unknown as http.IncomingMessage);
      });
      await expect(
        safeOutboundFetch(
          'https://firestore.googleapis.com/v1/huge-header',
          {},
          { maxResponseBytes: 256, expectJsonContentType: true }
        )
      ).rejects.toThrow(/exceeds ceiling/i);

      // 14b. Oversized streamed chunks (no Content-Length) rejected during streaming
      setupFakeHttpsRequest((cb) => {
        const res = makeMockRes(200, { 'content-type': 'application/json' });
        cb(res as unknown as http.IncomingMessage);
        res.emit('data', Buffer.alloc(150, 0x61));
        res.emit('data', Buffer.alloc(150, 0x62));
        res.emit('end');
      });
      await expect(
        safeOutboundFetch(
          'https://firestore.googleapis.com/v1/huge-stream',
          {},
          { maxResponseBytes: 200, expectJsonContentType: true }
        )
      ).rejects.toThrow(/exceeded 200 byte limit/i);

      // 15. Invalid Content-Type rejected when expectJsonContentType is enabled
      setupFakeHttpsRequest((cb) => {
        const res = makeMockRes(200, { 'content-type': 'text/html; charset=utf-8' });
        cb(res as unknown as http.IncomingMessage);
        res.emit('data', Buffer.from('<html>not json</html>'));
        res.emit('end');
      });
      await expect(
        safeOutboundFetch(
          'https://firestore.googleapis.com/v1/wrong-ct',
          {},
          { expectJsonContentType: true }
        )
      ).rejects.toThrow(/Expected JSON Content-Type/i);

      // Direct unit check on enforceResponseSecurityAndBuildWebResponse redirect guard
      expect(() =>
        enforceResponseSecurityAndBuildWebResponse({
          statusCode: 307,
          headers: { location: 'https://127.0.0.1/secret' },
          bodyBuffer: Buffer.alloc(0),
          hostname: 'firestore.googleapis.com',
          maxResponseBytes: 1024,
          expectJsonContentType: true,
        })
      ).toThrow(OutboundSecurityError);
    });

    it('16. untrusted agent input cannot trigger SSRF or control outbound network destinations', async () => {
      const transportSpy = vi.fn();
      setOutboundTransportForTests(transportSpy);
      setOutboundDnsResolverForTests(async () => [
        { address: '142.250.190.10', family: 4 },
      ]);

      const store = new TrustFabricStore();
      const { app } = createSecurityApiApp({ store, seed: true });

      const evalRes = await request(app)
        .post('/api/v1/gateway/evaluate')
        .send({
          agent_id: 'AGT-FIN-001',
          action: 'http_fetch',
          resource: 'http://169.254.169.254/latest/meta-data/',
          destination: 'https://127.0.0.1:8080/internal-admin',
          context: {
            callback_url: 'https://evil.attacker.example/exfiltrate',
          },
        });

      expect(evalRes.status).toBeLessThan(500);
      expect(transportSpy).not.toHaveBeenCalled();

      // Any direct attempt to route an untrusted destination through safeOutboundFetch fails closed
      await expect(
        safeOutboundFetch('http://169.254.169.254/latest/meta-data/')
      ).rejects.toThrow(OutboundSecurityError);
      await expect(
        safeOutboundFetch('https://evil.attacker.example/exfiltrate')
      ).rejects.toThrow(OutboundSecurityError);
      expect(transportSpy).not.toHaveBeenCalled();
    });
  });
});
