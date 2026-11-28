import { sha256Hex } from '../../security/hashing.ts';

export interface DocumentChunkSlice {
  chunkIndex: number;
  content: string;
  chunkDigest: string;
  startOffset: number;
  endOffset: number;
}

export const DEFAULT_CHUNK_SIZE = 450;
export const DEFAULT_CHUNK_OVERLAP = 60;
export const MAX_DOCUMENT_CHUNKS = 40;

export function chunkDocumentText(
  normalizedText: string,
  options?: {
    chunkSize?: number;
    chunkOverlap?: number;
    maxChunks?: number;
  }
): DocumentChunkSlice[] {
  const chunkSize = Math.max(
    120,
    Math.min(1200, Math.trunc(options?.chunkSize ?? DEFAULT_CHUNK_SIZE))
  );
  const overlap = Math.max(
    0,
    Math.min(chunkSize - 40, Math.trunc(options?.chunkOverlap ?? DEFAULT_CHUNK_OVERLAP))
  );
  const maxChunks = Math.max(
    1,
    Math.min(MAX_DOCUMENT_CHUNKS, Math.trunc(options?.maxChunks ?? MAX_DOCUMENT_CHUNKS))
  );

  const text = normalizedText.trim();
  if (!text) return [];
  if (text.length <= chunkSize) {
    return [
      {
        chunkIndex: 0,
        content: text,
        chunkDigest: sha256Hex(text),
        startOffset: 0,
        endOffset: text.length,
      },
    ];
  }

  const slices: DocumentChunkSlice[] = [];
  let cursor = 0;

  while (cursor < text.length && slices.length < maxChunks) {
    let end = Math.min(text.length, cursor + chunkSize);
    if (end < text.length) {
      const windowSlice = text.slice(cursor, end);
      const lastParagraph = windowSlice.lastIndexOf('\n\n');
      const lastSentence = Math.max(
        windowSlice.lastIndexOf('. '),
        windowSlice.lastIndexOf('\n')
      );
      if (lastParagraph >= chunkSize * 0.45) {
        end = cursor + lastParagraph;
      } else if (lastSentence >= chunkSize * 0.5) {
        end = cursor + lastSentence + 1;
      }
    }

    const chunkContent = text.slice(cursor, end).trim();
    if (chunkContent.length > 0) {
      slices.push({
        chunkIndex: slices.length,
        content: chunkContent,
        chunkDigest: sha256Hex(chunkContent),
        startOffset: cursor,
        endOffset: end,
      });
    }

    if (end >= text.length) break;
    const nextCursor = Math.max(cursor + 1, end - overlap);
    cursor = nextCursor;
  }

  return slices;
}
