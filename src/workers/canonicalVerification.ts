/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type {
  EvidenceIntegrityPayload,
  EvidenceIntegrityResult,
  EvidenceRecordInput,
  EvidenceVerificationStatus,
  MerkleInclusionProof,
  TrustedCheckpoint,
} from './workerTypes';

export const HEX64_REGEX = /^[a-f0-9]{64}$/i;
export const DEFAULT_GENESIS_HASH = '0'.repeat(64);
export const CANONICAL_CONTRACT_VERSION = 'tf-chain-v1';

/**
 * Standard pure-JS SHA-256 implementation (FIPS 180-4) for deterministic,
 * synchronous, cross-environment hashing in browser, web worker, and node.
 */
function sha256(ascii: string): string {
  const mathPow = Math.pow;
  const maxWord = mathPow(2, 32);
  let i = 0;
  let j = 0;
  let result = '';

  const words: number[] = [];
  const asciiBitLength = ascii.length * 8;

  let hash: number[] = [];
  const k: number[] = [];
  let primeCounter = 0;

  const isPrime = (candidate: number) => {
    for (let factor = 2, maxFactor = Math.sqrt(candidate); factor <= maxFactor; factor++) {
      if (candidate % factor === 0) return false;
    }
    return true;
  };

  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (isPrime(candidate)) {
      if (primeCounter < 8) {
        hash[primeCounter] = (mathPow(candidate, 1 / 2) * maxWord) | 0;
      }
      k[primeCounter] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      primeCounter++;
    }
  }

  ascii += '\x80';
  while ((ascii.length % 64) - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;

  for (j = 0; j < words.length; ) {
    const w = words.slice(j, (j += 16));
    const oldHash = hash;
    hash = hash.slice(0, 8);

    for (i = 0; i < 64; i++) {
      const i2 = i + j;
      const w15 = w[i - 15];
      const w2 = w[i - 2];

      const a = hash[0];
      const e = hash[4];
      const temp1 =
        hash[7] +
        (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) +
        ((e & hash[5]) ^ (~e & hash[6])) +
        k[i] +
        (w[i] =
          i < 16
            ? w[i]
            : (w[i - 16] +
                (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) +
                w[i - 7] +
                (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10))) |
              0);

      const temp2 =
        (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) +
        ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

      hash = [(temp1 + temp2) | 0, a, hash[1], hash[2], (hash[3] + temp1) | 0, e, hash[5], hash[6]];
    }

    for (i = 0; i < 8; i++) {
      hash[i] = (hash[i] + oldHash[i]) | 0;
    }
  }

  for (i = 0; i < 8; i++) {
    for (let b = 3; b >= 0; b--) {
      const byte = (hash[i] >> (b * 8)) & 255;
      result += (byte < 16 ? '0' : '') + byte.toString(16);
    }
  }
  return result;
}

export function sha256Hex(input: string): string {
  return sha256(input);
}

/**
 * Deterministic JSON stringify matching backend canonicalization rules.
 */
export function sortJsonKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonKeys);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(value as Record<string, unknown>).sort();
    for (const k of keys) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) {
        sorted[k] = sortJsonKeys(v);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(sortJsonKeys(value));
}

/**
 * Computes canonical Merkle root for an array of leaf hashes with odd-node duplicate handling.
 */
export function computeMerkleRoot(leaves: string[]): string {
  if (leaves.length === 0) {
    return sha256Hex('EMPTY_MERKLE_TREE');
  }

  let currentLevel = [...leaves];
  while (currentLevel.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i];
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : left;
      nextLevel.push(sha256Hex(`${left}:${right}`));
    }
    currentLevel = nextLevel;
  }
  return currentLevel[0];
}

/**
 * Generates a canonical Merkle inclusion proof for a given leaf index.
 */
export function generateMerkleInclusionProof(
  leaves: string[],
  leafIndex: number
): MerkleInclusionProof {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error('Cannot generate Merkle proof for empty leaf array.');
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= leaves.length) {
    throw new Error(`Invalid Merkle leafIndex ${leafIndex}.`);
  }

  const siblings: MerkleInclusionProof['siblings'] = [];
  let level = [...leaves];
  let idx = leafIndex;

  while (level.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      if (i === idx || i + 1 === idx) {
        if (idx % 2 === 0) {
          siblings.push({ position: 'right', hash: right });
        } else {
          siblings.push({ position: 'left', hash: left });
        }
      }
      nextLevel.push(sha256Hex(`${left}:${right}`));
    }
    idx = Math.floor(idx / 2);
    level = nextLevel;
  }

  return {
    leafHash: leaves[leafIndex],
    leafIndex,
    siblings,
    expectedRoot: level[0],
  };
}

/**
 * Verifies a cryptographic Merkle inclusion proof including leaf index parity.
 */
export function verifyMerkleInclusionProof(proof: MerkleInclusionProof): boolean {
  if (
    !proof ||
    typeof proof !== 'object' ||
    !HEX64_REGEX.test(proof.leafHash) ||
    !HEX64_REGEX.test(proof.expectedRoot) ||
    !Number.isInteger(proof.leafIndex) ||
    proof.leafIndex < 0 ||
    !Array.isArray(proof.siblings)
  ) {
    return false;
  }

  let current = proof.leafHash;
  let idx = proof.leafIndex;
  for (const sibling of proof.siblings) {
    if (!sibling || !HEX64_REGEX.test(sibling.hash)) return false;
    const expectedPos = idx % 2 === 1 ? 'left' : 'right';
    if (sibling.position !== expectedPos) {
      return false;
    }
    if (sibling.position === 'left') {
      current = sha256Hex(`${sibling.hash}:${current}`);
    } else {
      current = sha256Hex(`${current}:${sibling.hash}`);
    }
    idx = Math.floor(idx / 2);
  }

  return idx === 0 && current.toLowerCase() === proof.expectedRoot.toLowerCase();
}

/**
 * Verifies a single evidence chain link's cryptographic validity.
 */
export function verifyChainLink(
  record: EvidenceRecordInput,
  expectedPrevHash: string,
  expectedIndex: number
): {
  valid: boolean;
  payloadAvailable: boolean;
  status?: EvidenceVerificationStatus;
  detail?: string;
} {
  // 1. Schema & format validation
  if (!record || typeof record !== 'object') {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'VERIFICATION_ERROR',
      detail: 'Invalid record object schema.',
    };
  }
  if (typeof record.recordId !== 'string' || !record.recordId.trim()) {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'VERIFICATION_ERROR',
      detail: 'Missing recordId in evidence record.',
    };
  }
  if (!Number.isInteger(record.index) || record.index < 0) {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'INVALID_SEQUENCE',
      detail: `Invalid index: ${record.index}.`,
    };
  }
  if (!HEX64_REGEX.test(record.payloadHash)) {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'INVALID_PAYLOAD_HASH',
      detail: `Invalid payloadHash format: ${record.payloadHash}.`,
    };
  }
  if (!HEX64_REGEX.test(record.currentHash)) {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'INVALID_LINK_HASH',
      detail: `Invalid currentHash format: ${record.currentHash}.`,
    };
  }

  // 2. Genesis / sequence checks
  if (expectedIndex === 0) {
    if (record.previousHash !== expectedPrevHash) {
      return {
        valid: false,
        payloadAvailable: false,
        status: 'INVALID_GENESIS',
        detail: `Genesis previousHash mismatch. Expected ${expectedPrevHash}, received ${record.previousHash}.`,
      };
    }
  } else if (record.previousHash !== expectedPrevHash) {
    return {
      valid: false,
      payloadAvailable: false,
      status: 'BROKEN_CHAIN',
      detail: `Broken chain link at index ${record.index}. Expected ${expectedPrevHash}, received ${record.previousHash}.`,
    };
  }

  // 3. Payload canonicalization check (required for complete verification)
  let canonicalPayloadString = '';
  const payloadAvailable =
    record.payload !== undefined &&
    record.payload !== null &&
    typeof record.payload === 'object';

  if (payloadAvailable) {
    canonicalPayloadString = canonicalJsonStringify(record.payload);
    const computedPayloadHash = sha256Hex(canonicalPayloadString);
    if (computedPayloadHash.toLowerCase() !== record.payloadHash.toLowerCase()) {
      return {
        valid: false,
        payloadAvailable: true,
        status: 'INVALID_PAYLOAD_HASH',
        detail: `Canonical payload hash mismatch at record ${record.recordId}. Expected ${computedPayloadHash}, found ${record.payloadHash}.`,
      };
    }
  }

  // 4. Link digest recomputation check
  // Format A (Standard Pipeline): index:recordId:previousHash:payloadHash
  const expectedLinkHashA = sha256Hex(
    `${record.index}:${record.recordId}:${record.previousHash}:${record.payloadHash}`
  );
  // Format B (ProofLoop Legacy): previousHash|canonicalPayload
  const expectedLinkHashB = canonicalPayloadString
    ? sha256Hex(`${record.previousHash}|${canonicalPayloadString}`)
    : '';

  const linkHashMatches =
    record.currentHash.toLowerCase() === expectedLinkHashA.toLowerCase() ||
    (Boolean(expectedLinkHashB) &&
      record.currentHash.toLowerCase() === expectedLinkHashB.toLowerCase());

  if (!linkHashMatches) {
    return {
      valid: false,
      payloadAvailable,
      status: 'INVALID_LINK_HASH',
      detail: `Recomputed chain link hash diverges from currentHash at record ${record.recordId} (index ${record.index}).`,
    };
  }

  return { valid: true, payloadAvailable };
}

/**
 * Performs full end-to-end cryptographic evidence verification.
 * Requires original canonical payload for every record to return verified=true.
 */
export function verifyEvidenceChain(payload: EvidenceIntegrityPayload): EvidenceIntegrityResult {
  const chain = payload.chain;
  if (!Array.isArray(chain) || chain.length === 0) {
    return {
      verified: false,
      status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
      brokenLinkIndex: null,
      recordsVerified: 0,
      verificationScope: 'INCOMPLETE_MISSING_PAYLOAD',
      checksPassed: [],
      checksFailed: [],
      checksIncomplete: ['CHAIN_POPULATED', 'CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
      missingPayloadIndices: [],
      details: 'Empty evidence chain: no evidence payloads available for cryptographic verification.',
    };
  }

  const seenIds = new Set<string>();
  const seenIndices = new Set<number>();
  const missingPayloadIndices: number[] = [];
  let expectedPrev = payload.genesisHash || DEFAULT_GENESIS_HASH;
  let expectedIndex = 0;

  for (let i = 0; i < chain.length; i++) {
    const rec = chain[i];

    // Duplicate detection
    if (seenIds.has(rec.recordId)) {
      return {
        verified: false,
        status: 'DUPLICATE_RECORD',
        brokenLinkIndex: i,
        recordsVerified: i,
        verificationScope: 'FAILED',
        checksFailed: ['DUPLICATE_CHECK'],
        details: `Duplicate recordId '${rec.recordId}' detected at index ${i}.`,
      };
    }
    seenIds.add(rec.recordId);

    if (seenIndices.has(rec.index)) {
      return {
        verified: false,
        status: 'DUPLICATE_RECORD',
        brokenLinkIndex: i,
        recordsVerified: i,
        verificationScope: 'FAILED',
        checksFailed: ['DUPLICATE_CHECK'],
        details: `Duplicate index ${rec.index} detected at chain position ${i}.`,
      };
    }
    seenIndices.add(rec.index);

    // Sequence continuity check (distinguish reordered vs genuinely missing)
    if (rec.index < expectedIndex) {
      return {
        verified: false,
        status: 'INVALID_SEQUENCE',
        brokenLinkIndex: i,
        recordsVerified: i,
        verificationScope: 'FAILED',
        checksFailed: ['SEQUENCE_CONTINUITY'],
        details: `Out-of-order sequence index ${rec.index} at position ${i} (expected ${expectedIndex}).`,
      };
    }
    if (rec.index > expectedIndex) {
      const expectedExistsLater = chain
        .slice(i + 1)
        .some((later) => later.index === expectedIndex);
      if (expectedExistsLater) {
        return {
          verified: false,
          status: 'INVALID_SEQUENCE',
          brokenLinkIndex: i,
          recordsVerified: i,
          verificationScope: 'FAILED',
          checksFailed: ['SEQUENCE_CONTINUITY'],
          details: `Reordered sequence: index ${rec.index} appeared before expected index ${expectedIndex}.`,
        };
      }
      return {
        verified: false,
        status: 'MISSING_RECORD',
        brokenLinkIndex: i,
        recordsVerified: i,
        verificationScope: 'FAILED',
        checksFailed: ['SEQUENCE_CONTINUITY'],
        details: `Missing sequence index ${expectedIndex} before record ${rec.recordId} (index ${rec.index}).`,
      };
    }

    // Cryptographic link verification
    const linkCheck = verifyChainLink(rec, expectedPrev, expectedIndex);
    if (!linkCheck.valid) {
      return {
        verified: false,
        status: linkCheck.status || 'BROKEN_CHAIN',
        brokenLinkIndex: i,
        recordsVerified: i,
        verificationScope: 'FAILED',
        checksFailed: [linkCheck.status || 'BROKEN_CHAIN'],
        details: linkCheck.detail,
      };
    }

    if (!linkCheck.payloadAvailable) {
      missingPayloadIndices.push(i);
    }

    expectedPrev = rec.currentHash;
    expectedIndex++;
  }

  const chainHead = chain[chain.length - 1].currentHash;
  const computedChainMerkleRoot = computeMerkleRoot(chain.map((c) => c.currentHash));
  const checksPassed: string[] = [
    'DUPLICATE_CHECK',
    'SEQUENCE_CONTINUITY',
    'GENESIS_CHECK',
    'PREDECESSOR_HASH_LINKAGE',
    'LINK_DIGEST_RECOMPUTATION',
  ];

  // Merkle proof verification if requested (must also match chain leaves and root)
  let merkleStatus: EvidenceIntegrityResult['merkleStatus'] | undefined;
  if (payload.merkleProof) {
    const proofMatchesChainLeaf =
      payload.merkleProof.leafIndex >= 0 &&
      payload.merkleProof.leafIndex < chain.length &&
      payload.merkleProof.leafHash.toLowerCase() ===
        chain[payload.merkleProof.leafIndex].currentHash.toLowerCase();
    const proofMatchesChainRoot =
      payload.merkleProof.expectedRoot.toLowerCase() ===
      computedChainMerkleRoot.toLowerCase();
    const merkleVerified =
      verifyMerkleInclusionProof(payload.merkleProof) &&
      proofMatchesChainLeaf &&
      proofMatchesChainRoot;

    merkleStatus = {
      verified: merkleVerified,
      expectedRoot: payload.merkleProof.expectedRoot,
      computedRoot: computedChainMerkleRoot,
    };
    if (!merkleVerified) {
      return {
        verified: false,
        status: 'INVALID_MERKLE_PROOF',
        brokenLinkIndex: null,
        recordsVerified: chain.length - missingPayloadIndices.length,
        verificationScope: 'FAILED',
        checksPassed,
        checksFailed: ['MERKLE_INCLUSION_PROOF'],
        missingPayloadIndices,
        details: 'Merkle inclusion proof failed cryptographic validation against chain root/leaf.',
        chainHead,
        merkleStatus,
      };
    }
    checksPassed.push('MERKLE_INCLUSION_PROOF');
  }

  // Checkpoint verification if provided
  let checkpointStatus: EvidenceIntegrityResult['checkpointStatus'] | undefined;
  if (payload.trustedCheckpoint) {
    const cp = payload.trustedCheckpoint;
    const headMatches =
      HEX64_REGEX.test(cp.expectedChainHead) &&
      chainHead.toLowerCase() === cp.expectedChainHead.toLowerCase();
    const merkleMatchesCheckpoint =
      !cp.expectedMerkleRoot ||
      (HEX64_REGEX.test(cp.expectedMerkleRoot) &&
        computedChainMerkleRoot.toLowerCase() === cp.expectedMerkleRoot.toLowerCase());
    const cpMatches = headMatches && merkleMatchesCheckpoint;

    const authenticatesMissingPayloads =
      cp.isIndependentlyTrusted &&
      Array.isArray(cp.authenticatedPayloadDigests) &&
      cp.authenticatedPayloadDigests.length === chain.length &&
      missingPayloadIndices.every(
        (idx) =>
          typeof cp.authenticatedPayloadDigests?.[idx] === 'string' &&
          HEX64_REGEX.test(cp.authenticatedPayloadDigests[idx]) &&
          cp.authenticatedPayloadDigests[idx].toLowerCase() ===
            chain[idx].payloadHash.toLowerCase()
      );

    checkpointStatus = {
      verified: cpMatches,
      checkpointId: cp.checkpointId,
      provenance: cp.provenance,
      isIndependentlyTrusted: cp.isIndependentlyTrusted,
      ...(missingPayloadIndices.length > 0
        ? { authenticatesPayloadDigests: authenticatesMissingPayloads }
        : {}),
    };

    if (!cpMatches) {
      return {
        verified: false,
        status: 'BROKEN_CHAIN',
        brokenLinkIndex: chain.length - 1,
        recordsVerified: chain.length - missingPayloadIndices.length,
        verificationScope: 'FAILED',
        checksPassed,
        checksFailed: ['TRUSTED_CHECKPOINT_MATCH'],
        missingPayloadIndices,
        details: `Chain head '${chainHead}' or Merkle root does not match trusted checkpoint '${cp.expectedChainHead}'.`,
        chainHead,
        checkpointStatus,
        ...(merkleStatus ? { merkleStatus } : {}),
      };
    }
    checksPassed.push('TRUSTED_CHECKPOINT_HEAD');
    if (authenticatesMissingPayloads) {
      checksPassed.push('CHECKPOINT_AUTHENTICATED_PAYLOAD_DIGESTS');
    }
  }

  // Strict enforcement: missing original payload MUST NOT report VERIFIED or VERIFIED_WITH_TRUSTED_CHECKPOINT
  if (missingPayloadIndices.length > 0) {
    return {
      verified: false,
      status: 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION',
      brokenLinkIndex: null,
      recordsVerified: chain.length - missingPayloadIndices.length,
      verificationScope: 'INCOMPLETE_MISSING_PAYLOAD',
      checksPassed,
      checksFailed: [],
      checksIncomplete: ['CANONICAL_PAYLOAD_SHA256_RECOMPUTATION'],
      missingPayloadIndices,
      details: `Original canonical payload unavailable for ${missingPayloadIndices.length} of ${chain.length} record(s) (indices: ${missingPayloadIndices.join(', ')}); chain-link verification passed, but full payload SHA-256 recomputation could not be completed.`,
      chainHead,
      ...(checkpointStatus ? { checkpointStatus } : {}),
      ...(merkleStatus ? { merkleStatus } : {}),
    };
  }

  checksPassed.push('CANONICAL_PAYLOAD_SHA256_RECOMPUTATION');

  if (payload.trustedCheckpoint && checkpointStatus) {
    return {
      verified: true,
      status: payload.trustedCheckpoint.isIndependentlyTrusted
        ? 'VERIFIED_WITH_TRUSTED_CHECKPOINT'
        : 'VERIFIED',
      brokenLinkIndex: null,
      recordsVerified: chain.length,
      verificationScope: 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN',
      checksPassed,
      checksFailed: [],
      checksIncomplete: [],
      missingPayloadIndices: [],
      details: payload.trustedCheckpoint.isIndependentlyTrusted
        ? 'Canonical payloads, hash chain, and independently trusted external checkpoint verified.'
        : 'Canonical payloads, hash chain, and local checkpoint verified.',
      chainHead,
      checkpointStatus,
      ...(merkleStatus ? { merkleStatus } : {}),
    };
  }

  // Complete payload + chain verification without external checkpoint -> honest UNANCHORED_HASH_CHAIN
  return {
    verified: true,
    status: 'UNANCHORED_HASH_CHAIN',
    brokenLinkIndex: null,
    recordsVerified: chain.length,
    verificationScope: 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN',
    checksPassed,
    checksFailed: [],
    checksIncomplete: [],
    missingPayloadIndices: [],
    details:
      'Canonical payloads and cryptographic hash chain verified; no independent external trust checkpoint configured.',
    chainHead,
    ...(merkleStatus ? { merkleStatus } : {}),
  };
}
