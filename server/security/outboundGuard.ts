/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { SecurityTelemetryService } from './securityTelemetryService.ts';

export const DEFAULT_APPROVED_OUTBOUND_HOSTS = [
  'firestore.googleapis.com',
  'identitytoolkit.googleapis.com',
  'securetoken.googleapis.com',
  'generativelanguage.googleapis.com',
] as const;

export type DnsLookupAddress = { address: string; family: number };
export type OutboundDnsResolver = (hostname: string) => Promise<DnsLookupAddress[]>;

export interface PinnedTransportRequest {
  url: URL;
  pinnedAddress: string;
  pinnedFamily: number;
  requestOptions: https.RequestOptions;
  body?: Buffer;
  timeoutMs: number;
  connectTimeoutMs: number;
  maxResponseBytes: number;
  expectJsonContentType: boolean;
  signal: AbortSignal;
}

export type OutboundTransportExecutor = (
  req: PinnedTransportRequest
) => Promise<Response>;

export class OutboundSecurityError extends Error {
  readonly code:
    | 'SSRF_INVALID_URL'
    | 'SSRF_DISALLOWED_SCHEME'
    | 'SSRF_EMBEDDED_CREDENTIALS'
    | 'SSRF_IP_LITERAL_BLOCKED'
    | 'SSRF_HOST_NOT_ALLOWLISTED'
    | 'SSRF_DNS_PRIVATE_IP'
    | 'SSRF_DNS_RESOLUTION_FAILED'
    | 'SSRF_REDIRECT_BLOCKED'
    | 'OUTBOUND_TIMEOUT'
    | 'OUTBOUND_CONTENT_TYPE_INVALID'
    | 'OUTBOUND_RESPONSE_TOO_LARGE';

  constructor(code: OutboundSecurityError['code'], message: string) {
    super(message);
    this.name = 'OutboundSecurityError';
    this.code = code;
  }
}

let customDnsResolver: OutboundDnsResolver | null = null;
let customTransportExecutor: OutboundTransportExecutor | null = null;

export function setOutboundDnsResolverForTests(
  resolver: OutboundDnsResolver | null
): void {
  customDnsResolver = resolver;
}

export function setOutboundTransportForTests(
  executor: OutboundTransportExecutor | null
): void {
  customTransportExecutor = executor;
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function inIpv4Cidr(ipUint32: number, baseIp: string, prefixLen: number): boolean {
  const base = parseIpv4ToUint32(baseIp);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~((1 << (32 - prefixLen)) - 1)) >>> 0;
  return (ipUint32 & mask) === (base & mask);
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to loopback, private,
 * link-local, metadata, carrier-grade NAT, multicast, or unspecified ranges.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  // Strip IPv6 zone index (e.g. fe80::1%eth0)
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }

  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) {
      return isPrivateOrReservedIp(mapped);
    }
    const hexMatch = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIp(v4);
    }
  }

  if (net.isIPv4(ip)) {
    const num = parseIpv4ToUint32(ip);
    if (num === null) return true;
    return (
      inIpv4Cidr(num, '0.0.0.0', 8) || // Current network / unspecified
      inIpv4Cidr(num, '10.0.0.0', 8) || // RFC1918 private
      inIpv4Cidr(num, '100.64.0.0', 10) || // RFC6598 CGNAT
      inIpv4Cidr(num, '127.0.0.0', 8) || // Loopback
      inIpv4Cidr(num, '169.254.0.0', 16) || // Link-local / Cloud metadata 169.254.169.254
      inIpv4Cidr(num, '172.16.0.0', 12) || // RFC1918 private
      inIpv4Cidr(num, '192.0.0.0', 24) || // IETF protocol assignments
      inIpv4Cidr(num, '192.168.0.0', 16) || // RFC1918 private
      inIpv4Cidr(num, '198.18.0.0', 15) || // Benchmarking
      inIpv4Cidr(num, '224.0.0.0', 4) || // Multicast
      inIpv4Cidr(num, '240.0.0.0', 4) // Reserved / Broadcast
    );
  }

  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    // Expand first group to inspect prefix
    const firstGroup = ip.split(':')[0] || '0';
    const firstWord = parseInt(firstGroup, 16);
    if (Number.isNaN(firstWord)) return true;
    // fc00::/7 Unique local address
    if ((firstWord & 0xfe00) === 0xfc00) return true;
    // fe80::/10 Link-local
    if ((firstWord & 0xffc0) === 0xfe80) return true;
    // fec0::/10 Deprecated site-local
    if ((firstWord & 0xffc0) === 0xfec0) return true;
    // ff00::/8 Multicast
    if ((firstWord & 0xff00) === 0xff00) return true;
    // 64:ff9b::/96 NAT64 well-known prefix (can embed IPv4 loopback/private)
    if (ip.startsWith('64:ff9b:') || ip.startsWith('0064:ff9b:')) return true;
    // 100::/64 Discard-Only Address Block (RFC 6666)
    if (ip.startsWith('100::') || ip.startsWith('0100::')) return true;
    // 2001:db8::/32 Documentation & 2001:10::/28 ORCHID
    if (
      ip.startsWith('2001:db8:') ||
      ip.startsWith('2001:0db8:') ||
      ip.startsWith('2001:10:') ||
      ip.startsWith('2001:0010:')
    ) {
      return true;
    }
    return false;
  }

  // Fail closed on any malformed/unrecognized IP representation
  return true;
}

/**
 * Validates outbound URLs against scheme, credentials, raw IP/metadata/localhost rules,
 * and an explicit host allowlist before any DNS or network operation occurs.
 */
export function validateOutboundUrl(
  rawUrl: string,
  allowedHosts: readonly string[] = DEFAULT_APPROVED_OUTBOUND_HOSTS
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new OutboundSecurityError('SSRF_INVALID_URL', 'Malformed outbound URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new OutboundSecurityError(
      'SSRF_DISALLOWED_SCHEME',
      `Disallowed outbound scheme '${parsed.protocol}'. Only HTTPS is permitted.`
    );
  }

  if (parsed.username || parsed.password) {
    throw new OutboundSecurityError(
      'SSRF_EMBEDDED_CREDENTIALS',
      'Embedded URL credentials are forbidden in outbound requests.'
    );
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const strippedHost =
    rawHost.startsWith('[') && rawHost.endsWith(']')
      ? rawHost.slice(1, -1)
      : rawHost;

  if (
    !strippedHost ||
    strippedHost === 'localhost' ||
    strippedHost.endsWith('.localhost') ||
    strippedHost.endsWith('.local') ||
    strippedHost.endsWith('.internal') ||
    strippedHost === 'metadata.google.internal'
  ) {
    throw new OutboundSecurityError(
      'SSRF_IP_LITERAL_BLOCKED',
      `Blocked internal/metadata hostname '${strippedHost}'.`
    );
  }

  if (net.isIP(strippedHost) !== 0) {
    throw new OutboundSecurityError(
      'SSRF_IP_LITERAL_BLOCKED',
      `Direct IP literal destinations are forbidden ('${strippedHost}').`
    );
  }

  const allowSet = new Set(
    allowedHosts.map((h) => h.trim().toLowerCase().replace(/\.+$/, ''))
  );
  if (!allowSet.has(strippedHost)) {
    throw new OutboundSecurityError(
      'SSRF_HOST_NOT_ALLOWLISTED',
      `Outbound host '${strippedHost}' is not in the approved destination allowlist.`
    );
  }

  return parsed;
}

/**
 * Resolves all A and AAAA records for an allowlisted hostname and rejects the destination
 * if ANY returned address violates private/loopback/link-local/reserved/metadata policies.
 */
export async function resolveAndValidateDnsRecords(
  hostname: string,
  dnsTimeoutMs = 3000
): Promise<DnsLookupAddress[]> {
  try {
    const lookupPromise: Promise<DnsLookupAddress[]> = customDnsResolver
      ? customDnsResolver(hostname)
      : dns.promises.lookup(hostname, { all: true, verbatim: true });

    let timer: ReturnType<typeof setTimeout> | null = null;
    const records = await Promise.race([
      lookupPromise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(
            new OutboundSecurityError(
              'OUTBOUND_TIMEOUT',
              `DNS resolution timed out for '${hostname}' after ${dnsTimeoutMs}ms.`
            )
          );
        }, Math.max(100, dnsTimeoutMs));
        if (typeof timer === 'object' && 'unref' in timer) {
          timer.unref();
        }
      }),
    ]).finally(() => {
      if (timer) clearTimeout(timer);
    });

    if (!Array.isArray(records) || records.length === 0) {
      throw new OutboundSecurityError(
        'SSRF_DNS_RESOLUTION_FAILED',
        `DNS resolution returned no A/AAAA addresses for '${hostname}'.`
      );
    }

    const validated: DnsLookupAddress[] = [];
    for (const rec of records) {
      const ipFamily = rec?.address ? net.isIP(rec.address) : 0;
      if (!rec?.address || ipFamily === 0 || isPrivateOrReservedIp(rec.address)) {
        SecurityTelemetryService.record({
          category: 'SSRF_ATTEMPT',
          severity: 'CRITICAL',
          source_module: 'OUTBOUND_SSRF_GUARD',
          resource: hostname,
          decision: 'DENY',
          summary: `Blocked DNS resolution to private/reserved IP for '${hostname}'.`,
          metadata: { hostname, error_code: 'SSRF_DNS_PRIVATE_IP' },
        });
        throw new OutboundSecurityError(
          'SSRF_DNS_PRIVATE_IP',
          `DNS resolved '${hostname}' to blocked private/reserved address.`
        );
      }
      validated.push({
        address: rec.address,
        family: rec.family === 6 || ipFamily === 6 ? 6 : 4,
      });
    }

    return validated;
  } catch (err) {
    if (err instanceof OutboundSecurityError) {
      throw err;
    }
    throw new OutboundSecurityError(
      'SSRF_DNS_RESOLUTION_FAILED',
      err instanceof Error
        ? `DNS validation failed for '${hostname}': ${err.message}`
        : `DNS validation failed for '${hostname}'.`
    );
  }
}

export async function resolveAndValidateDns(hostname: string): Promise<string[]> {
  const validated = await resolveAndValidateDnsRecords(hostname);
  return validated.map((r) => r.address);
}

function buildNormalizedHeaders(
  initHeaders: HeadersInit | undefined,
  originalHostHeader: string,
  bodyLength?: number
): Record<string, string> {
  const out: Record<string, string> = {};
  if (initHeaders) {
    const headersObj = new Headers(initHeaders);
    headersObj.forEach((value, key) => {
      if (key.toLowerCase() === 'host') return;
      out[key] = value;
    });
  }
  out.Host = originalHostHeader;
  if (bodyLength !== undefined && !Object.keys(out).some((k) => k.toLowerCase() === 'content-length')) {
    out['Content-Length'] = String(bodyLength);
  }
  return out;
}

async function normalizeRequestBody(body: BodyInit | null | undefined): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8');
  if (typeof (body as Blob).arrayBuffer === 'function') {
    const ab = await (body as Blob).arrayBuffer();
    return Buffer.from(ab);
  }
  throw new OutboundSecurityError(
    'SSRF_INVALID_URL',
    'Unsupported outbound request body type.'
  );
}

/**
 * Validates HTTP response headers, redirect prohibition, Content-Length/body size limits,
 * and Content-Type enforcement into a standard Web Response object.
 */
export function enforceResponseSecurityAndBuildWebResponse(
  params: {
    statusCode: number;
    statusMessage?: string;
    headers: http.IncomingHttpHeaders;
    bodyBuffer: Buffer;
    hostname: string;
    maxResponseBytes: number;
    expectJsonContentType: boolean;
  }
): Response {
  const status = params.statusCode;

  if (status >= 300 && status < 400) {
    throw new OutboundSecurityError(
      'SSRF_REDIRECT_BLOCKED',
      `Outbound HTTP ${status} redirect blocked from '${params.hostname}'. Automatic redirects are disabled.`
    );
  }

  const webHeaders = new Headers();
  for (const [k, v] of Object.entries(params.headers)) {
    if (Array.isArray(v)) {
      for (const item of v) webHeaders.append(k, item);
    } else if (typeof v === 'string') {
      webHeaders.set(k, v);
    }
  }

  const contentLengthHeader = webHeaders.get('content-length');
  if (contentLengthHeader) {
    const declaredLen = Number(contentLengthHeader);
    if (Number.isFinite(declaredLen) && declaredLen > params.maxResponseBytes) {
      throw new OutboundSecurityError(
        'OUTBOUND_RESPONSE_TOO_LARGE',
        `Outbound response Content-Length (${declaredLen}) exceeds ceiling (${params.maxResponseBytes}).`
      );
    }
  }

  if (params.bodyBuffer.byteLength > params.maxResponseBytes) {
    throw new OutboundSecurityError(
      'OUTBOUND_RESPONSE_TOO_LARGE',
      `Outbound response size (${params.bodyBuffer.byteLength}) exceeds ceiling (${params.maxResponseBytes}).`
    );
  }

  if (params.expectJsonContentType && status >= 200 && status < 300) {
    const ct = (webHeaders.get('content-type') || '').toLowerCase();
    if (!ct || (!ct.includes('application/json') && !ct.includes('+json'))) {
      throw new OutboundSecurityError(
        'OUTBOUND_CONTENT_TYPE_INVALID',
        `Expected JSON Content-Type from '${params.hostname}', received '${ct || 'none'}'.`
      );
    }
  }

  const isNullBodyStatus = status === 204 || status === 205 || status === 304;
  return new Response(isNullBodyStatus ? null : new Uint8Array(params.bodyBuffer), {
    status,
    statusText: params.statusMessage || '',
    headers: webHeaders,
  });
}

async function executePinnedNodeHttpsRequest(
  reqParams: PinnedTransportRequest
): Promise<Response> {
  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onAbort = () => {
      req.destroy();
      fail(
        new OutboundSecurityError(
          'OUTBOUND_TIMEOUT',
          `Outbound request to '${reqParams.url.hostname}' was aborted or timed out.`
        )
      );
    };

    const overallTimer = setTimeout(() => {
      req.destroy();
      fail(
        new OutboundSecurityError(
          'OUTBOUND_TIMEOUT',
          `Outbound request to '${reqParams.url.hostname}' exceeded ${reqParams.timeoutMs}ms timeout.`
        )
      );
    }, reqParams.timeoutMs);
    if (typeof overallTimer === 'object' && 'unref' in overallTimer) {
      overallTimer.unref();
    }

    let connectTimer: NodeJS.Timeout | null = setTimeout(() => {
      req.destroy();
      fail(
        new OutboundSecurityError(
          'OUTBOUND_TIMEOUT',
          `Outbound TLS/TCP connection to '${reqParams.url.hostname}' (${reqParams.pinnedAddress}) timed out after ${reqParams.connectTimeoutMs}ms.`
        )
      );
    }, reqParams.connectTimeoutMs);
    if (typeof connectTimer === 'object' && 'unref' in connectTimer) {
      connectTimer.unref();
    }

    const cleanup = () => {
      clearTimeout(overallTimer);
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }
      reqParams.signal.removeEventListener('abort', onAbort);
    };

    if (reqParams.signal.aborted) {
      cleanup();
      reject(
        new OutboundSecurityError(
          'OUTBOUND_TIMEOUT',
          `Outbound request to '${reqParams.url.hostname}' aborted before socket creation.`
        )
      );
      return;
    }

    reqParams.signal.addEventListener('abort', onAbort, { once: true });

    const req = https.request(reqParams.requestOptions, (res) => {
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }

      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        req.destroy();
        fail(
          new OutboundSecurityError(
            'SSRF_REDIRECT_BLOCKED',
            `Outbound HTTP ${status} redirect blocked from '${reqParams.url.hostname}' (location: '${String(
              res.headers.location || ''
            )}').`
          )
        );
        return;
      }

      const declaredLen = Number(res.headers['content-length']);
      if (Number.isFinite(declaredLen) && declaredLen > reqParams.maxResponseBytes) {
        res.destroy();
        req.destroy();
        fail(
          new OutboundSecurityError(
            'OUTBOUND_RESPONSE_TOO_LARGE',
            `Outbound response Content-Length (${declaredLen}) exceeds ceiling (${reqParams.maxResponseBytes}).`
          )
        );
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on('data', (chunk: Buffer) => {
        totalBytes += chunk.byteLength;
        if (totalBytes > reqParams.maxResponseBytes) {
          res.destroy();
          req.destroy();
          fail(
            new OutboundSecurityError(
              'OUTBOUND_RESPONSE_TOO_LARGE',
              `Outbound response body exceeded ${reqParams.maxResponseBytes} byte limit.`
            )
          );
          return;
        }
        chunks.push(chunk);
      });

      res.on('error', (err) => {
        fail(err instanceof Error ? err : new Error(String(err)));
      });

      res.on('end', () => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          const webResponse = enforceResponseSecurityAndBuildWebResponse({
            statusCode: status,
            statusMessage: res.statusMessage,
            headers: res.headers,
            bodyBuffer: Buffer.concat(chunks),
            hostname: reqParams.url.hostname,
            maxResponseBytes: reqParams.maxResponseBytes,
            expectJsonContentType: reqParams.expectJsonContentType,
          });
          resolve(webResponse);
        } catch (err) {
          reject(err);
        }
      });
    });

    req.on('socket', (socket) => {
      socket.once('secureConnect', () => {
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
      });
    });

    req.on('error', (err) => {
      fail(err instanceof Error ? err : new Error(String(err)));
    });

    if (reqParams.body && reqParams.body.byteLength > 0) {
      req.write(reqParams.body);
    }
    req.end();
  });
}

export interface SafeOutboundFetchOptions {
  allowedHosts?: readonly string[];
  timeoutMs?: number;
  connectTimeoutMs?: number;
  maxResponseBytes?: number;
  expectJsonContentType?: boolean;
}

/**
 * DNS-pinned SSRF-hardened outbound HTTPS client:
 * 1. Normalizes & validates URL (HTTPS only, no embedded credentials, no IP literals/localhost/metadata, strict allowlist).
 * 2. Resolves ALL A/AAAA records once and fails closed if any address is private/loopback/reserved.
 * 3. Pins the validated IP directly into `node:https` socket options (`host` + static `lookup`) so zero second DNS resolution occurs.
 * 4. Preserves original hostname for TLS SNI (`servername`), X.509 certificate verification (`tls.checkServerIdentity`), and HTTP `Host` header.
 * 5. Disables and fails closed on HTTP 3xx redirects (`SSRF_REDIRECT_BLOCKED`).
 * 6. Enforces connect & overall timeouts, streaming byte ceilings, and JSON Content-Type validation.
 */
export async function safeOutboundFetch(
  rawUrl: string,
  init: RequestInit = {},
  options: SafeOutboundFetchOptions = {}
): Promise<Response> {
  let parsed: URL;
  try {
    parsed = validateOutboundUrl(
      rawUrl,
      options.allowedHosts ?? DEFAULT_APPROVED_OUTBOUND_HOSTS
    );
  } catch (err) {
    if (err instanceof OutboundSecurityError) {
      SecurityTelemetryService.record({
        category: 'SSRF_ATTEMPT',
        severity: 'HIGH',
        source_module: 'OUTBOUND_SSRF_GUARD',
        resource: rawUrl.slice(0, 120),
        decision: 'DENY',
        summary: `Blocked disallowed outbound URL (${err.code}).`,
        metadata: { error_code: err.code },
      });
    }
    throw err;
  }
  const validatedRecords = await resolveAndValidateDnsRecords(
    parsed.hostname,
    Math.min(options.connectTimeoutMs ?? 3000, 5000)
  );
  const pinned =
    validatedRecords.find((r) => r.family === 4) ?? validatedRecords[0];

  const timeoutMs = Math.max(50, Math.min(options.timeoutMs ?? 5000, 30_000));
  const connectTimeoutMs = Math.max(
    50,
    Math.min(options.connectTimeoutMs ?? timeoutMs, timeoutMs)
  );
  const maxResponseBytes = Math.max(
    128,
    options.maxResponseBytes ?? 5 * 1024 * 1024
  );

  const body = await normalizeRequestBody(init.body);
  const headers = buildNormalizedHeaders(
    init.headers,
    parsed.host,
    body?.byteLength
  );

  const requestOptions: https.RequestOptions = {
    protocol: 'https:',
    host: pinned.address,
    hostname: pinned.address,
    port: parsed.port ? Number(parsed.port) : 443,
    family: pinned.family,
    path: `${parsed.pathname}${parsed.search}`,
    method: (init.method || 'GET').toUpperCase(),
    servername: parsed.hostname,
    rejectUnauthorized: true,
    agent: false,
    checkServerIdentity: (_connectedHost, cert) =>
      tls.checkServerIdentity(parsed.hostname, cert),
    lookup: (_reqHost, optsOrCb, maybeCb) => {
      const cb =
        typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
      const opts = typeof optsOrCb === 'object' ? optsOrCb : undefined;
      if (!cb) return;
      if ((opts as dns.LookupAllOptions | undefined)?.all) {
        (
          cb as (
            err: NodeJS.ErrnoException | null,
            addresses: dns.LookupAddress[]
          ) => void
        )(null, [{ address: pinned.address, family: pinned.family }]);
        return;
      }
      (
        cb as (
          err: NodeJS.ErrnoException | null,
          address: string,
          family: number
        ) => void
      )(null, pinned.address, pinned.family);
    },
    headers,
  };

  const controller = new AbortController();
  const callerSignal = init.signal;
  let onCallerAbort: (() => void) | null = null;
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort();
    } else {
      onCallerAbort = () => controller.abort();
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }

  try {
    const executor = customTransportExecutor ?? executePinnedNodeHttpsRequest;
    return await executor({
      url: parsed,
      pinnedAddress: pinned.address,
      pinnedFamily: pinned.family,
      requestOptions,
      body,
      timeoutMs,
      connectTimeoutMs,
      maxResponseBytes,
      expectJsonContentType: Boolean(options.expectJsonContentType),
      signal: controller.signal,
    });
  } finally {
    if (callerSignal && onCallerAbort) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}
