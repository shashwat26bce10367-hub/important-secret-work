import { GoogleGenAI } from '@google/genai';
import { sha256Hex } from '../../security/hashing.ts';
import type { EmbeddingProviderMode } from './ragTypes.ts';

export const DEFAULT_GEMINI_EMBEDDING_MODEL = 'gemini-embedding-2';

export interface RagEmbeddingClientLike {
  models: {
    embedContent(params: {
      model: string;
      contents: string | string[];
    }): Promise<{
      embeddings?: Array<{ values?: number[] }>;
    }>;
  };
}

type RagEmbeddingClientFactory = (apiKey: string) => RagEmbeddingClientLike;

let customEmbeddingClientFactory: RagEmbeddingClientFactory | null = null;

export function setRagEmbeddingClientForTests(
  factory: RagEmbeddingClientFactory | null
): void {
  customEmbeddingClientFactory = factory;
}

function getConfiguredGeminiApiKey(): string | null {
  const raw = (process.env.GEMINI_API_KEY || '').trim();
  if (!raw || raw === 'YOUR_API_KEY' || raw === 'PLACEHOLDER' || raw.length < 10) {
    return null;
  }
  return raw;
}

export function computeLocalLexicalHashVector(text: string, dims = 16): number[] {
  const vec = new Array<number>(dims).fill(0);
  const tokens = text
    .toLowerCase()
    .replace(/[^a-z0-9\s_-]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  if (tokens.length === 0) return vec;

  for (const tok of tokens) {
    const hash = sha256Hex(tok);
    for (let i = 0; i < dims; i += 1) {
      const byte = parseInt(hash.slice(i * 2, i * 2 + 2), 16);
      vec[i] += (byte / 255) * 2 - 1;
    }
  }

  const norm = Math.sqrt(vec.reduce((acc, v) => acc + v * v, 0)) || 1;
  return vec.map((v) => Math.round((v / norm) * 10_000) / 10_000);
}

export const EmbeddingService = {
  getActiveProviderMode(): EmbeddingProviderMode {
    if (customEmbeddingClientFactory || getConfiguredGeminiApiKey()) {
      return 'GEMINI_EMBEDDING_2';
    }
    return 'HYBRID_LEXICAL_HASH_LOCAL';
  },

  async embedTexts(texts: string[]): Promise<{
    provider: EmbeddingProviderMode;
    vectors: number[][];
  }> {
    if (texts.length === 0) {
      return {
        provider: this.getActiveProviderMode(),
        vectors: [],
      };
    }

    const apiKey = getConfiguredGeminiApiKey();
    if (customEmbeddingClientFactory || apiKey) {
      try {
        const client = customEmbeddingClientFactory
          ? customEmbeddingClientFactory(apiKey ?? 'TEST_EMBEDDING_KEY')
          : (new GoogleGenAI({
              apiKey: apiKey!,
              httpOptions: {
                headers: {
                  'User-Agent': 'aistudio-build',
                },
              },
            }) as unknown as RagEmbeddingClientLike);

        const response = await client.models.embedContent({
          model: DEFAULT_GEMINI_EMBEDDING_MODEL,
          contents: texts,
        });

        const embs = response?.embeddings;
        if (
          Array.isArray(embs) &&
          embs.length === texts.length &&
          embs.every((e) => Array.isArray(e?.values) && e.values.length > 0)
        ) {
          return {
            provider: 'GEMINI_EMBEDDING_2',
            vectors: embs.map((e) =>
              (e.values as number[]).map((n) => Math.round(n * 10_000) / 10_000)
            ),
          };
        }
      } catch {
        // Explicit fallback to local deterministic lexical+hash vectors when embedding call is unavailable
      }
    }

    return {
      provider: 'HYBRID_LEXICAL_HASH_LOCAL',
      vectors: texts.map((t) => computeLocalLexicalHashVector(t)),
    };
  },
};
