import zlib from 'node:zlib';
import { promisify } from 'node:util';
import type { NextFunction, Request, Response } from 'express';

const gzipAsync = promisify(zlib.gzip);
const brotliCompressAsync = promisify(zlib.brotliCompress);

export const SAFE_COMPRESSION_MIN_BYTES = 1024;
export const SAFE_COMPRESSION_MAX_BUFFER_BYTES = 10 * 1024 * 1024; // 10 MiB safety ceiling

const BREACH_EXEMPT_PATH_RE =
  /\/(auth|mfa|credentials|exports|secure-ingest|sessions|users\/|security\/hardening-status|system\/rehydrate|(gateway|response)\/evaluate)/i;

const COMPRESSIBLE_MIME_RE =
  /^(application\/json|application\/javascript|text\/javascript|text\/html|text\/css|text\/plain|text\/csv|image\/svg\+xml)(?:$|[;\s])|\+json(?:$|[;\s])|\+xml(?:$|[;\s])/i;

export function isBreachExemptPath(urlPath: string): boolean {
  return BREACH_EXEMPT_PATH_RE.test(urlPath || '');
}

export function selectPreferredEncoding(
  acceptEncodingHeader: string | undefined
): 'br' | 'gzip' | null {
  if (!acceptEncodingHeader) return null;
  const normalized = acceptEncodingHeader.toLowerCase();

  let brQ = -1;
  let gzipQ = -1;

  for (const part of normalized.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [tokenRaw, ...params] = trimmed.split(';');
    const token = tokenRaw.trim();
    let q = 1;
    for (const param of params) {
      const [k, v] = param.split('=').map((s) => s.trim());
      if (k === 'q' && v !== undefined) {
        const parsed = Number(v);
        if (Number.isFinite(parsed)) q = parsed;
      }
    }
    if (token === 'br' && brQ < 0) brQ = q;
    if (token === 'gzip' && gzipQ < 0) gzipQ = q;
  }

  // Prefer gzip before br for predictable low-CPU latency in Node event loop,
  // unless client explicitly disables gzip (q=0) and allows br.
  if (gzipQ > 0) return 'gzip';
  if (brQ > 0) return 'br';
  return null;
}

function isCompressibleContentType(contentType: unknown): boolean {
  if (typeof contentType !== 'string') return false;
  return COMPRESSIBLE_MIME_RE.test(contentType.trim());
}

function normalizeChunk(chunk: unknown, encoding?: BufferEncoding): Buffer | null {
  if (chunk === undefined || chunk === null) return null;
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk);
  if (typeof chunk === 'string') return Buffer.from(chunk, encoding || 'utf8');
  return null;
}

/**
 * BREACH-hardened Express response compression middleware:
 * - Compresses GET JSON/text/JS/SVG responses >= 1024 bytes using gzip (or br).
 * - Strictly exempts authentication, credential, MFA, token, session, export,
 *   gateway evaluation, no-store, cookie-setting, streaming >10 MiB, and error (>=400)
 *   responses to eliminate BREACH compression side-channel risk.
 * - Preserves existing Vary headers (e.g., CORS Vary: Origin) via res.vary('Accept-Encoding').
 */
export function createSafeCompressionMiddleware() {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.method !== 'GET') {
      next();
      return;
    }

    const requestPath = req.originalUrl || req.url || req.path || '';
    if (isBreachExemptPath(requestPath)) {
      next();
      return;
    }

    const encoding = selectPreferredEncoding(req.header('accept-encoding'));
    res.vary('Accept-Encoding');
    if (!encoding) {
      next();
      return;
    }

    const rawWrite = res.write.bind(res) as (...args: unknown[]) => boolean;
    const rawEnd = res.end.bind(res) as (...args: unknown[]) => Response;

    const chunks: Buffer[] = [];
    let bufferedBytes = 0;
    let bypassed = false;
    let finalizing = false;

    const restoreRawMethods = () => {
      res.write = rawWrite as Response['write'];
      res.end = rawEnd as Response['end'];
    };

    const flushUncompressed = () => {
      bypassed = true;
      restoreRawMethods();
      for (const part of chunks) {
        rawWrite(part);
      }
      chunks.length = 0;
      bufferedBytes = 0;
    };

    const shouldBypassForHeaders = (): boolean => {
      if (res.headersSent) return true;
      if (res.statusCode < 200 || res.statusCode === 204 || res.statusCode === 304 || res.statusCode >= 400) {
        return true;
      }
      if (res.getHeader('content-encoding')) return true;
      if (res.getHeader('set-cookie')) return true;
      const cacheControl = String(res.getHeader('cache-control') || '').toLowerCase();
      if (cacheControl.includes('no-store')) return true;
      const contentType = res.getHeader('content-type');
      if (!isCompressibleContentType(contentType)) return true;
      return false;
    };

    res.write = ((
      chunk: unknown,
      encodingOrCb?: BufferEncoding | ((error: Error | null | undefined) => void),
      cb?: (error: Error | null | undefined) => void
    ): boolean => {
      if (bypassed || finalizing) {
        return rawWrite(chunk, encodingOrCb, cb);
      }

      const strEnc = typeof encodingOrCb === 'string' ? encodingOrCb : undefined;
      const callback = typeof encodingOrCb === 'function' ? encodingOrCb : cb;

      if (shouldBypassForHeaders()) {
        flushUncompressed();
        return rawWrite(chunk, strEnc, callback);
      }

      const buf = normalizeChunk(chunk, strEnc);
      if (!buf) {
        flushUncompressed();
        return rawWrite(chunk, strEnc, callback);
      }

      if (bufferedBytes + buf.length > SAFE_COMPRESSION_MAX_BUFFER_BYTES) {
        flushUncompressed();
        return rawWrite(buf, undefined, callback);
      }

      chunks.push(buf);
      bufferedBytes += buf.length;
      if (callback) callback(null);
      return true;
    }) as Response['write'];

    res.end = ((
      chunkOrCb?: unknown,
      encodingOrCb?: BufferEncoding | (() => void),
      cb?: () => void
    ): Response => {
      if (bypassed || finalizing) {
        return rawEnd(chunkOrCb, encodingOrCb, cb);
      }

      const callback =
        typeof chunkOrCb === 'function'
          ? (chunkOrCb as () => void)
          : typeof encodingOrCb === 'function'
          ? (encodingOrCb as () => void)
          : cb;
      const strEnc = typeof encodingOrCb === 'string' ? encodingOrCb : undefined;
      const finalChunk = typeof chunkOrCb === 'function' ? null : normalizeChunk(chunkOrCb, strEnc);

      if (finalChunk && finalChunk.length > 0) {
        if (bufferedBytes + finalChunk.length > SAFE_COMPRESSION_MAX_BUFFER_BYTES) {
          flushUncompressed();
          return rawEnd(finalChunk, undefined, callback);
        }
        chunks.push(finalChunk);
        bufferedBytes += finalChunk.length;
      }

      if (bufferedBytes < SAFE_COMPRESSION_MIN_BYTES || shouldBypassForHeaders()) {
        const combined = chunks.length === 1 ? chunks[0] : chunks.length > 1 ? Buffer.concat(chunks) : undefined;
        bypassed = true;
        restoreRawMethods();
        chunks.length = 0;
        bufferedBytes = 0;
        return combined ? rawEnd(combined, undefined, callback) : rawEnd(callback);
      }

      finalizing = true;
      restoreRawMethods();
      const rawBuffer = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
      chunks.length = 0;
      bufferedBytes = 0;

      const compressFn =
        encoding === 'br'
          ? (buf: Buffer) =>
              brotliCompressAsync(buf, {
                params: {
                  [zlib.constants.BROTLI_PARAM_QUALITY]: 4,
                },
              })
          : (buf: Buffer) => gzipAsync(buf, { level: 6 });

      void compressFn(rawBuffer)
        .then((compressed) => {
          if (res.writableEnded || res.destroyed) return;
          if (!compressed || compressed.length >= rawBuffer.length) {
            rawEnd(rawBuffer, undefined, callback);
            return;
          }
          if (!res.headersSent) {
            res.removeHeader('Content-Length');
            res.setHeader('Content-Encoding', encoding);
            res.vary('Accept-Encoding');
            const etag = res.getHeader('etag');
            if (typeof etag === 'string' && !etag.startsWith('W/')) {
              res.setHeader('ETag', `W/${etag}`);
            }
          }
          rawEnd(compressed, undefined, callback);
        })
        .catch(() => {
          if (!res.writableEnded && !res.destroyed) {
            rawEnd(rawBuffer, undefined, callback);
          }
        });

      return res;
    }) as Response['end'];

    next();
  };
}
