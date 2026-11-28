import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { RagChunkRecord, RagDocumentSource, RagEmbeddingRecord } from '../../types.ts';
import type { RagSearchHit } from './ragTypes.ts';

interface CachedQueryEntry {
  key: string;
  createdAtMs: number;
  hits: RagSearchHit[];
  reason: string;
}

const MAX_CACHE_ENTRIES = 64;
const CACHE_TTL_MS = 60_000;

const queryCacheByStore = new WeakMap<
  TrustFabricStore,
  Map<string, CachedQueryEntry>
>();

function getStoreCache(store: TrustFabricStore): Map<string, CachedQueryEntry> {
  let cache = queryCacheByStore.get(store);
  if (!cache) {
    cache = new Map();
    queryCacheByStore.set(store, cache);
  }
  return cache;
}

export function computeVectorAndLexicalScore(
  query: string,
  queryVec: number[],
  docText: string,
  embVec: number[]
): number {
  let cosineComponent = 0;
  if (
    queryVec.length > 0 &&
    embVec.length > 0 &&
    queryVec.length === embVec.length
  ) {
    let dot = 0;
    let qNormSq = 0;
    let eNormSq = 0;
    for (let i = 0; i < queryVec.length; i += 1) {
      dot += queryVec[i] * embVec[i];
      qNormSq += queryVec[i] * queryVec[i];
      eNormSq += embVec[i] * embVec[i];
    }
    const denom = Math.sqrt(qNormSq) * Math.sqrt(eNormSq);
    const cos = denom > 0 ? dot / denom : 0;
    cosineComponent = Math.max(0, Math.min(1, (cos + 1) / 2));
  }

  const qWords = new Set(
    query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((w) => w.length >= 3)
  );
  const dLower = docText.toLowerCase();
  let overlap = 0;
  for (const w of qWords) {
    if (dLower.includes(w)) overlap += 1;
  }
  const lexicalScore = qWords.size > 0 ? overlap / qWords.size : 0;

  let rawCosine = 0;
  if (
    queryVec.length > 0 &&
    embVec.length > 0 &&
    queryVec.length === embVec.length
  ) {
    let dot = 0;
    let qNormSq = 0;
    let eNormSq = 0;
    for (let i = 0; i < queryVec.length; i += 1) {
      dot += queryVec[i] * embVec[i];
      qNormSq += queryVec[i] * queryVec[i];
      eNormSq += embVec[i] * embVec[i];
    }
    const denom = Math.sqrt(qNormSq) * Math.sqrt(eNormSq);
    rawCosine = denom > 0 ? dot / denom : 0;
  }

  // Prevent irrelevant documents with zero lexical overlap and weak cosine similarity from matching
  if (qWords.size > 0 && overlap === 0 && rawCosine < 0.35) {
    return 0;
  }

  const combined =
    queryVec.length === embVec.length && embVec.length > 0
      ? 0.55 * lexicalScore + 0.45 * cosineComponent
      : lexicalScore;

  return Math.round(Math.min(1, Math.max(0, combined)) * 1000) / 1000;
}

export const RagVectorStore = {
  buildCacheKey(
    store: TrustFabricStore,
    params: {
      tenantId: string;
      actorKey: string;
      agentId: string;
      agentRole: string;
      queryDigest: string;
      topK: number;
      docFilterIds?: string[];
      includeClassifications?: string[];
    }
  ): string {
    return sha256Hex(
      canonicalJsonStringify({
        corpusVersion: store.ragCorpusMutationVersion,
        tenantId: params.tenantId,
        actorKey: params.actorKey,
        agentId: params.agentId,
        agentRole: params.agentRole,
        queryDigest: params.queryDigest,
        topK: params.topK,
        docFilterIds: params.docFilterIds ?? [],
        includeClassifications: params.includeClassifications ?? [],
      })
    );
  },

  getCachedQuery(
    store: TrustFabricStore,
    cacheKey: string,
    nowMs = Date.now()
  ): CachedQueryEntry | null {
    const cache = getStoreCache(store);
    const entry = cache.get(cacheKey);
    if (!entry) return null;
    if (nowMs - entry.createdAtMs > CACHE_TTL_MS) {
      cache.delete(cacheKey);
      return null;
    }
    // Refresh LRU order
    cache.delete(cacheKey);
    cache.set(cacheKey, entry);
    return entry;
  },

  putCachedQuery(
    store: TrustFabricStore,
    cacheKey: string,
    value: { hits: RagSearchHit[]; reason: string },
    nowMs = Date.now()
  ): void {
    const cache = getStoreCache(store);
    if (cache.has(cacheKey)) {
      cache.delete(cacheKey);
    } else if (cache.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey) cache.delete(oldestKey);
    }
    cache.set(cacheKey, {
      key: cacheKey,
      createdAtMs: nowMs,
      hits: value.hits,
      reason: value.reason,
    });
  },

  invalidateCache(store: TrustFabricStore): void {
    store.ragCorpusMutationVersion += 1;
    getStoreCache(store).clear();
  },

  getCacheSize(store: TrustFabricStore): number {
    return getStoreCache(store).size;
  },

  scoreCandidates(
    store: TrustFabricStore,
    params: {
      query: string;
      queryVector: number[];
      docFilterIds?: string[];
      includeClassifications?: string[];
    }
  ): Array<{
    emb: RagEmbeddingRecord;
    doc: RagDocumentSource | null;
    chunk: RagChunkRecord | null;
    score: number;
  }> {
    const docById = new Map(store.ragDocuments.map((d) => [d.doc_id, d]));

    return store.ragEmbeddings
      .map((emb) => {
        if (
          params.docFilterIds &&
          params.docFilterIds.length > 0 &&
          !params.docFilterIds.includes(emb.doc_id)
        ) {
          return null;
        }
        const doc = docById.get(emb.doc_id) ?? null;
        if (doc?.deleted || doc?.outdated) {
          return null;
        }
        const chunk = doc?.chunks.find((c) => c.chunk_id === emb.chunk_id) ?? null;
        if (
          params.includeClassifications &&
          !params.includeClassifications.includes(emb.classification)
        ) {
          return null;
        }
        const text = chunk?.content ?? doc?.title ?? emb.chunk_id;
        const score = computeVectorAndLexicalScore(
          params.query,
          params.queryVector,
          `${doc?.title ?? ''} ${text}`,
          emb.synthetic_vector
        );
        if (score <= 0) {
          return null;
        }
        return { emb, doc, chunk, score };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => b.score - a.score);
  },
};
