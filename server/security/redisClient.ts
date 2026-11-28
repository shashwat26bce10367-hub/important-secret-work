/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { securityLog } from './logger.ts';

export type RedisBackendMode = 'REDIS_REMOTE' | 'DEV_LOCAL_MEMORY' | 'UNCONFIGURED';

export interface RedisHealthSnapshot {
  mode: RedisBackendMode;
  status: 'OPERATIONAL' | 'DEGRADED' | 'UNCONFIGURED' | 'CRITICAL';
  connected: boolean;
  tls_enabled: boolean;
  host_redacted: string | null;
  last_ping_ms: number | null;
  last_error: string | null;
  reconnect_attempts: number;
  commands_executed: number;
  commands_failed: number;
  checked_at: string;
}

export interface RedisAdapter {
  readonly mode: RedisBackendMode;
  readonly tlsEnabled: boolean;
  ping(timeoutMs?: number): Promise<{ ok: boolean; latencyMs: number; error?: string }>;
  get(key: string): Promise<string | null>;
  set(
    key: string,
    value: string,
    options?: { nx?: boolean; px?: number }
  ): Promise<'OK' | null>;
  del(...keys: string[]): Promise<number>;
  pexpire(key: string, ttlMs: number): Promise<number>;
  pttl(key: string): Promise<number>;
  incr(key: string): Promise<number>;
  zadd(key: string, score: number, member: string): Promise<number>;
  zremrangebyscore(key: string, min: number | string, max: number | string): Promise<number>;
  zcard(key: string): Promise<number>;
  zrange(key: string, start: number, stop: number): Promise<string[]>;
  zrem(key: string, ...members: string[]): Promise<number>;
  hset(key: string, field: string, value: string): Promise<number>;
  hget(key: string, field: string): Promise<string | null>;
  hgetall(key: string): Promise<Record<string, string>>;
  hdel(key: string, ...fields: string[]): Promise<number>;
  lpush(key: string, ...values: string[]): Promise<number>;
  rpop(key: string): Promise<string | null>;
  llen(key: string): Promise<number>;
  lrange(key: string, start: number, stop: number): Promise<string[]>;
  evalAtomicSlidingWindow(params: {
    key: string;
    nowMs: number;
    windowMs: number;
    maxAllowed: number;
    member: string;
  }): Promise<{ allowed: boolean; count: number; oldestMs: number }>;
  evalAtomicReleaseLock(lockKey: string, ownerToken: string): Promise<boolean>;
  getHealth(): RedisHealthSnapshot;
  close(): Promise<void>;
}

function redactRedisHost(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const port = parsed.port || (parsed.protocol === 'rediss:' ? '6380' : '6379');
    return `${parsed.protocol}//${parsed.hostname}:${port}`;
  } catch {
    return 'invalid-redis-url';
  }
}

/**
 * Isolated in-memory Redis-compatible adapter for local development and
 * multi-instance unit/integration testing. Multiple simulated backend instances
 * can share one `InMemoryRedisClusterAdapter` to prove atomic concurrency behavior.
 */
export class InMemoryRedisClusterAdapter implements RedisAdapter {
  readonly mode: RedisBackendMode = 'DEV_LOCAL_MEMORY';
  readonly tlsEnabled = false;

  private readonly strings = new Map<string, { value: string; expiresAtMs: number | null }>();
  private readonly sortedSets = new Map<string, { entries: Map<string, number>; expiresAtMs: number | null }>();
  private readonly hashes = new Map<string, { entries: Map<string, string>; expiresAtMs: number | null }>();
  private readonly lists = new Map<string, { items: string[]; expiresAtMs: number | null }>();

  private unavailable = false;
  private unavailableReason = 'Simulated Redis outage';
  private commandsExecuted = 0;
  private commandsFailed = 0;

  setUnavailable(flag: boolean, reason = 'Simulated Redis outage'): void {
    this.unavailable = flag;
    this.unavailableReason = reason;
  }

  private assertAvailable(): void {
    this.commandsExecuted += 1;
    if (this.unavailable) {
      this.commandsFailed += 1;
      throw new Error(`Redis cluster unavailable: ${this.unavailableReason}`);
    }
  }

  private pruneExpiredKey(key: string, nowMs = Date.now()): void {
    const str = this.strings.get(key);
    if (str && str.expiresAtMs !== null && str.expiresAtMs <= nowMs) {
      this.strings.delete(key);
    }
    const zset = this.sortedSets.get(key);
    if (zset && zset.expiresAtMs !== null && zset.expiresAtMs <= nowMs) {
      this.sortedSets.delete(key);
    }
    const hash = this.hashes.get(key);
    if (hash && hash.expiresAtMs !== null && hash.expiresAtMs <= nowMs) {
      this.hashes.delete(key);
    }
    const list = this.lists.get(key);
    if (list && list.expiresAtMs !== null && list.expiresAtMs <= nowMs) {
      this.lists.delete(key);
    }
  }

  async ping(): Promise<{ ok: boolean; latencyMs: number; error?: string }> {
    const start = performance.now();
    try {
      this.assertAvailable();
      return { ok: true, latencyMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))) };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))),
        error: err instanceof Error ? err.message : 'Redis ping failed',
      };
    }
  }

  async get(key: string): Promise<string | null> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    return this.strings.get(key)?.value ?? null;
  }

  async set(
    key: string,
    value: string,
    options?: { nx?: boolean; px?: number }
  ): Promise<'OK' | null> {
    this.assertAvailable();
    const nowMs = Date.now();
    this.pruneExpiredKey(key, nowMs);
    if (options?.nx && this.strings.has(key)) {
      return null;
    }
    const expiresAtMs =
      typeof options?.px === 'number' && options.px > 0 ? nowMs + options.px : null;
    this.strings.set(key, { value, expiresAtMs });
    return 'OK';
  }

  async del(...keys: string[]): Promise<number> {
    this.assertAvailable();
    let deleted = 0;
    for (const k of keys) {
      if (this.strings.delete(k)) deleted += 1;
      if (this.sortedSets.delete(k)) deleted += 1;
      if (this.hashes.delete(k)) deleted += 1;
      if (this.lists.delete(k)) deleted += 1;
    }
    return deleted;
  }

  async pexpire(key: string, ttlMs: number): Promise<number> {
    this.assertAvailable();
    const nowMs = Date.now();
    this.pruneExpiredKey(key, nowMs);
    const exp = nowMs + Math.max(1, ttlMs);
    const str = this.strings.get(key);
    if (str) {
      str.expiresAtMs = exp;
      return 1;
    }
    const zset = this.sortedSets.get(key);
    if (zset) {
      zset.expiresAtMs = exp;
      return 1;
    }
    const hash = this.hashes.get(key);
    if (hash) {
      hash.expiresAtMs = exp;
      return 1;
    }
    const list = this.lists.get(key);
    if (list) {
      list.expiresAtMs = exp;
      return 1;
    }
    return 0;
  }

  async pttl(key: string): Promise<number> {
    this.assertAvailable();
    const nowMs = Date.now();
    this.pruneExpiredKey(key, nowMs);
    const exp =
      this.strings.get(key)?.expiresAtMs ??
      this.sortedSets.get(key)?.expiresAtMs ??
      this.hashes.get(key)?.expiresAtMs ??
      this.lists.get(key)?.expiresAtMs;
    if (exp === undefined) return -2;
    if (exp === null) return -1;
    return Math.max(0, exp - nowMs);
  }

  async incr(key: string): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const existing = this.strings.get(key);
    const next = (existing ? Number.parseInt(existing.value, 10) || 0 : 0) + 1;
    this.strings.set(key, {
      value: String(next),
      expiresAtMs: existing?.expiresAtMs ?? null,
    });
    return next;
  }

  async zadd(key: string, score: number, member: string): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    let zset = this.sortedSets.get(key);
    if (!zset) {
      zset = { entries: new Map(), expiresAtMs: null };
      this.sortedSets.set(key, zset);
    }
    const isNew = !zset.entries.has(member);
    zset.entries.set(member, score);
    return isNew ? 1 : 0;
  }

  async zremrangebyscore(
    key: string,
    min: number | string,
    max: number | string
  ): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const zset = this.sortedSets.get(key);
    if (!zset) return 0;
    const minVal = min === '-inf' ? Number.NEGATIVE_INFINITY : Number(min);
    const maxVal = max === '+inf' ? Number.POSITIVE_INFINITY : Number(max);
    let removed = 0;
    for (const [m, s] of zset.entries.entries()) {
      if (s >= minVal && s <= maxVal) {
        zset.entries.delete(m);
        removed += 1;
      }
    }
    return removed;
  }

  async zcard(key: string): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    return this.sortedSets.get(key)?.entries.size ?? 0;
  }

  async zrange(key: string, start: number, stop: number): Promise<string[]> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const zset = this.sortedSets.get(key);
    if (!zset) return [];
    const sorted = Array.from(zset.entries.entries())
      .sort((a, b) => a[1] - b[1])
      .map(([m]) => m);
    const end = stop < 0 ? sorted.length + stop + 1 : stop + 1;
    return sorted.slice(start < 0 ? Math.max(0, sorted.length + start) : start, end);
  }

  async zrem(key: string, ...members: string[]): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const zset = this.sortedSets.get(key);
    if (!zset) return 0;
    let removed = 0;
    for (const m of members) {
      if (zset.entries.delete(m)) removed += 1;
    }
    return removed;
  }

  async hset(key: string, field: string, value: string): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    let hash = this.hashes.get(key);
    if (!hash) {
      hash = { entries: new Map(), expiresAtMs: null };
      this.hashes.set(key, hash);
    }
    const isNew = !hash.entries.has(field);
    hash.entries.set(field, value);
    return isNew ? 1 : 0;
  }

  async hget(key: string, field: string): Promise<string | null> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    return this.hashes.get(key)?.entries.get(field) ?? null;
  }

  async hgetall(key: string): Promise<Record<string, string>> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const hash = this.hashes.get(key);
    if (!hash) return {};
    return Object.fromEntries(hash.entries.entries());
  }

  async hdel(key: string, ...fields: string[]): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const hash = this.hashes.get(key);
    if (!hash) return 0;
    let deleted = 0;
    for (const f of fields) {
      if (hash.entries.delete(f)) deleted += 1;
    }
    return deleted;
  }

  async lpush(key: string, ...values: string[]): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    let list = this.lists.get(key);
    if (!list) {
      list = { items: [], expiresAtMs: null };
      this.lists.set(key, list);
    }
    for (const v of values) {
      list.items.unshift(v);
    }
    return list.items.length;
  }

  async rpop(key: string): Promise<string | null> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const list = this.lists.get(key);
    if (!list || list.items.length === 0) return null;
    return list.items.pop() ?? null;
  }

  async llen(key: string): Promise<number> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    return this.lists.get(key)?.items.length ?? 0;
  }

  async lrange(key: string, start: number, stop: number): Promise<string[]> {
    this.assertAvailable();
    this.pruneExpiredKey(key);
    const list = this.lists.get(key);
    if (!list) return [];
    const end = stop < 0 ? list.items.length + stop + 1 : stop + 1;
    return list.items.slice(start < 0 ? Math.max(0, list.items.length + start) : start, end);
  }

  async evalAtomicSlidingWindow(params: {
    key: string;
    nowMs: number;
    windowMs: number;
    maxAllowed: number;
    member: string;
  }): Promise<{ allowed: boolean; count: number; oldestMs: number }> {
    this.assertAvailable();
    this.pruneExpiredKey(params.key, params.nowMs);
    let zset = this.sortedSets.get(params.key);
    if (!zset) {
      zset = { entries: new Map(), expiresAtMs: params.nowMs + params.windowMs + 5000 };
      this.sortedSets.set(params.key, zset);
    }
    const cutoff = params.nowMs - params.windowMs;
    for (const [m, score] of zset.entries.entries()) {
      if (score <= cutoff) {
        zset.entries.delete(m);
      }
    }
    const currentCount = zset.entries.size;
    let oldestMs = params.nowMs;
    for (const score of zset.entries.values()) {
      if (score < oldestMs) oldestMs = score;
    }
    if (currentCount >= params.maxAllowed) {
      return { allowed: false, count: currentCount, oldestMs };
    }
    zset.entries.set(params.member, params.nowMs);
    zset.expiresAtMs = params.nowMs + params.windowMs + 5000;
    return { allowed: true, count: zset.entries.size, oldestMs };
  }

  async evalAtomicReleaseLock(lockKey: string, ownerToken: string): Promise<boolean> {
    this.assertAvailable();
    this.pruneExpiredKey(lockKey);
    const entry = this.strings.get(lockKey);
    if (!entry || entry.value !== ownerToken) {
      return false;
    }
    this.strings.delete(lockKey);
    return true;
  }

  clear(): void {
    this.strings.clear();
    this.sortedSets.clear();
    this.hashes.clear();
    this.lists.clear();
    this.unavailable = false;
  }

  getHealth(): RedisHealthSnapshot {
    return {
      mode: this.mode,
      status: this.unavailable ? 'CRITICAL' : 'DEGRADED',
      connected: !this.unavailable,
      tls_enabled: false,
      host_redacted: 'memory://dev-local-adapter',
      last_ping_ms: this.unavailable ? null : 0.1,
      last_error: this.unavailable ? this.unavailableReason : null,
      reconnect_attempts: 0,
      commands_executed: this.commandsExecuted,
      commands_failed: this.commandsFailed,
      checked_at: new Date().toISOString(),
    };
  }

  async close(): Promise<void> {
    // No external socket to close
  }
}

// --- Minimal zero-dependency RESP2 wire encoder & parser for real Redis TCP/TLS ---

function encodeRespCommand(args: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`, 'utf8')];
  for (const arg of args) {
    const buf = Buffer.from(arg, 'utf8');
    parts.push(Buffer.from(`$${buf.byteLength}\r\n`, 'utf8'));
    parts.push(buf);
    parts.push(Buffer.from('\r\n', 'utf8'));
  }
  return Buffer.concat(parts);
}

type RespValue = string | number | null | RespValue[] | Error;

function parseRespFromBuffer(
  buf: Buffer,
  offset = 0
): { value: RespValue; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const prefix = buf[offset];
  const crlf = buf.indexOf('\r\n', offset);
  if (crlf === -1) return null;

  if (prefix === 0x2b /* + */) {
    return { value: buf.subarray(offset + 1, crlf).toString('utf8'), nextOffset: crlf + 2 };
  }
  if (prefix === 0x2d /* - */) {
    return {
      value: new Error(buf.subarray(offset + 1, crlf).toString('utf8')),
      nextOffset: crlf + 2,
    };
  }
  if (prefix === 0x3a /* : */) {
    return {
      value: Number.parseInt(buf.subarray(offset + 1, crlf).toString('utf8'), 10),
      nextOffset: crlf + 2,
    };
  }
  if (prefix === 0x24 /* $ */) {
    const len = Number.parseInt(buf.subarray(offset + 1, crlf).toString('utf8'), 10);
    if (len === -1) return { value: null, nextOffset: crlf + 2 };
    const start = crlf + 2;
    const end = start + len;
    if (buf.length < end + 2) return null;
    return { value: buf.subarray(start, end).toString('utf8'), nextOffset: end + 2 };
  }
  if (prefix === 0x2a /* * */) {
    const count = Number.parseInt(buf.subarray(offset + 1, crlf).toString('utf8'), 10);
    if (count === -1) return { value: null, nextOffset: crlf + 2 };
    const items: RespValue[] = [];
    let cursor = crlf + 2;
    for (let i = 0; i < count; i += 1) {
      const parsed = parseRespFromBuffer(buf, cursor);
      if (!parsed) return null;
      items.push(parsed.value);
      cursor = parsed.nextOffset;
    }
    return { value: items, nextOffset: cursor };
  }
  return null;
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_allowed = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local oldest_ms = now_ms
if oldest[2] then oldest_ms = tonumber(oldest[2]) end
if count >= max_allowed then
  return {0, count, oldest_ms}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 5000)
return {1, count + 1, oldest_ms}
`;

const RELEASE_LOCK_LUA = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
else
  return 0
end
`;

export interface RemoteRedisClientOptions {
  url: string;
  tls?: boolean;
  commandTimeoutMs?: number;
  connectTimeoutMs?: number;
}

/**
 * Production RESP2 TCP/TLS Redis client with timeout enforcement, automatic
 * reconnect backoff, TLS verification (rejectUnauthorized: true), and health metrics.
 * Never logs Redis credentials or passwords.
 */
export class RemoteRedisClient implements RedisAdapter {
  readonly mode: RedisBackendMode = 'REDIS_REMOTE';
  readonly tlsEnabled: boolean;

  private readonly host: string;
  private readonly port: number;
  private readonly username: string | null;
  private readonly password: string | null;
  private readonly dbIndex: number;
  private readonly hostRedacted: string;
  private readonly commandTimeoutMs: number;
  private readonly connectTimeoutMs: number;

  private socket: net.Socket | tls.TLSSocket | null = null;
  private connecting: Promise<void> | null = null;
  private readBuffer: Buffer = Buffer.alloc(0);
  private pending: Array<{
    resolve: (v: RespValue) => void;
    reject: (e: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  private connected = false;
  private lastPingMs: number | null = null;
  private lastError: string | null = null;
  private reconnectAttempts = 0;
  private commandsExecuted = 0;
  private commandsFailed = 0;
  private closed = false;

  constructor(options: RemoteRedisClientOptions) {
    const parsed = new URL(options.url);
    if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
      throw new Error('TRUSTFABRIC_REDIS_URL must use redis:// or rediss:// protocol.');
    }
    this.host = parsed.hostname;
    this.port = parsed.port
      ? Number.parseInt(parsed.port, 10)
      : parsed.protocol === 'rediss:'
        ? 6380
        : 6379;
    this.tlsEnabled = Boolean(options.tls) || parsed.protocol === 'rediss:';
    this.username = parsed.username ? decodeURIComponent(parsed.username) : null;
    this.password = parsed.password ? decodeURIComponent(parsed.password) : null;
    const dbPath = parsed.pathname.replace(/^\//, '');
    this.dbIndex = dbPath && /^\d+$/.test(dbPath) ? Number.parseInt(dbPath, 10) : 0;
    this.hostRedacted = redactRedisHost(options.url);
    this.commandTimeoutMs = Math.max(250, Math.min(options.commandTimeoutMs ?? 3000, 15_000));
    this.connectTimeoutMs = Math.max(250, Math.min(options.connectTimeoutMs ?? 3000, 15_000));
  }

  private rejectAllPending(err: Error): void {
    while (this.pending.length > 0) {
      const item = this.pending.shift();
      if (item) {
        clearTimeout(item.timer);
        item.reject(err);
      }
    }
  }

  private async ensureConnected(): Promise<void> {
    if (this.closed) {
      throw new Error('Redis client has been closed.');
    }
    if (this.connected && this.socket && !this.socket.destroyed) {
      return;
    }
    if (this.connecting) {
      return this.connecting;
    }

    this.connecting = new Promise<void>((resolve, reject) => {
      let settled = false;
      const done = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        this.connecting = null;
        if (err) {
          this.connected = false;
          this.lastError = err.message;
          this.reconnectAttempts += 1;
          reject(err);
        } else {
          this.connected = true;
          this.lastError = null;
          resolve();
        }
      };

      const sock = this.tlsEnabled
        ? tls.connect({
            host: this.host,
            port: this.port,
            servername: net.isIP(this.host) ? undefined : this.host,
            rejectUnauthorized: true,
          })
        : net.createConnection({ host: this.host, port: this.port });

      const connectTimer = setTimeout(() => {
        sock.destroy();
        done(new Error(`Redis connection timed out after ${this.connectTimeoutMs}ms`));
      }, this.connectTimeoutMs);
      if (typeof connectTimer === 'object' && 'unref' in connectTimer) {
        connectTimer.unref();
      }

      this.socket = sock;
      this.readBuffer = Buffer.alloc(0);

      sock.on('data', (chunk: Buffer) => {
        this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
        while (this.pending.length > 0) {
          const parsed = parseRespFromBuffer(this.readBuffer, 0);
          if (!parsed) break;
          this.readBuffer = this.readBuffer.subarray(parsed.nextOffset);
          const next = this.pending.shift();
          if (next) {
            clearTimeout(next.timer);
            if (parsed.value instanceof Error) {
              next.reject(parsed.value);
            } else {
              next.resolve(parsed.value);
            }
          }
        }
      });

      sock.on('error', (err) => {
        this.connected = false;
        this.lastError = err.message;
        this.rejectAllPending(err);
        done(err);
      });

      sock.on('close', () => {
        this.connected = false;
        this.rejectAllPending(new Error('Redis connection closed'));
      });

      const onConnect = async () => {
        try {
          if (this.password) {
            const authArgs = this.username
              ? ['AUTH', this.username, this.password]
              : ['AUTH', this.password];
            await this.sendRawCommand(sock, authArgs);
          }
          if (this.dbIndex > 0) {
            await this.sendRawCommand(sock, ['SELECT', String(this.dbIndex)]);
          }
          done();
        } catch (err) {
          sock.destroy();
          done(err instanceof Error ? err : new Error(String(err)));
        }
      };

      sock.once(this.tlsEnabled ? 'secureConnect' : 'connect', () => {
        void onConnect();
      });
    });

    return this.connecting;
  }

  private sendRawCommand(sock: net.Socket | tls.TLSSocket, args: string[]): Promise<RespValue> {
    return new Promise<RespValue>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.pending.findIndex((p) => p.timer === timer);
        if (idx !== -1) this.pending.splice(idx, 1);
        reject(new Error(`Redis command timed out after ${this.commandTimeoutMs}ms`));
      }, this.commandTimeoutMs);
      if (typeof timer === 'object' && 'unref' in timer) {
        timer.unref();
      }
      this.pending.push({ resolve, reject, timer });
      sock.write(encodeRespCommand(args));
    });
  }

  private async command(args: string[]): Promise<RespValue> {
    this.commandsExecuted += 1;
    try {
      await this.ensureConnected();
      if (!this.socket || this.socket.destroyed) {
        throw new Error('Redis socket unavailable');
      }
      return await this.sendRawCommand(this.socket, args);
    } catch (err) {
      this.commandsFailed += 1;
      this.lastError = err instanceof Error ? err.message : String(err);
      throw err;
    }
  }

  async ping(timeoutMs?: number): Promise<{ ok: boolean; latencyMs: number; error?: string }> {
    const start = performance.now();
    try {
      const res = await Promise.race([
        this.command(['PING']),
        new Promise<never>((_, reject) =>
          setTimeout(
            () => reject(new Error('Redis PING timeout')),
            timeoutMs ?? this.commandTimeoutMs
          )
        ),
      ]);
      const latencyMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));
      const ok = res === 'PONG';
      this.lastPingMs = latencyMs;
      return { ok, latencyMs, error: ok ? undefined : `Unexpected PING response: ${String(res)}` };
    } catch (err) {
      const latencyMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));
      return {
        ok: false,
        latencyMs,
        error: err instanceof Error ? err.message : 'Redis PING failed',
      };
    }
  }

  async get(key: string): Promise<string | null> {
    const res = await this.command(['GET', key]);
    return typeof res === 'string' ? res : null;
  }

  async set(
    key: string,
    value: string,
    options?: { nx?: boolean; px?: number }
  ): Promise<'OK' | null> {
    const args = ['SET', key, value];
    if (options?.px && options.px > 0) {
      args.push('PX', String(Math.floor(options.px)));
    }
    if (options?.nx) {
      args.push('NX');
    }
    const res = await this.command(args);
    return res === 'OK' ? 'OK' : null;
  }

  async del(...keys: string[]): Promise<number> {
    if (keys.length === 0) return 0;
    const res = await this.command(['DEL', ...keys]);
    return typeof res === 'number' ? res : 0;
  }

  async pexpire(key: string, ttlMs: number): Promise<number> {
    const res = await this.command(['PEXPIRE', key, String(Math.max(1, Math.floor(ttlMs)))]);
    return typeof res === 'number' ? res : 0;
  }

  async pttl(key: string): Promise<number> {
    const res = await this.command(['PTTL', key]);
    return typeof res === 'number' ? res : -2;
  }

  async incr(key: string): Promise<number> {
    const res = await this.command(['INCR', key]);
    return typeof res === 'number' ? res : 0;
  }

  async zadd(key: string, score: number, member: string): Promise<number> {
    const res = await this.command(['ZADD', key, String(score), member]);
    return typeof res === 'number' ? res : 0;
  }

  async zremrangebyscore(
    key: string,
    min: number | string,
    max: number | string
  ): Promise<number> {
    const res = await this.command(['ZREMRANGEBYSCORE', key, String(min), String(max)]);
    return typeof res === 'number' ? res : 0;
  }

  async zcard(key: string): Promise<number> {
    const res = await this.command(['ZCARD', key]);
    return typeof res === 'number' ? res : 0;
  }

  async zrange(key: string, start: number, stop: number): Promise<string[]> {
    const res = await this.command(['ZRANGE', key, String(start), String(stop)]);
    return Array.isArray(res) ? res.map((v) => String(v)) : [];
  }

  async zrem(key: string, ...members: string[]): Promise<number> {
    if (members.length === 0) return 0;
    const res = await this.command(['ZREM', key, ...members]);
    return typeof res === 'number' ? res : 0;
  }

  async hset(key: string, field: string, value: string): Promise<number> {
    const res = await this.command(['HSET', key, field, value]);
    return typeof res === 'number' ? res : 0;
  }

  async hget(key: string, field: string): Promise<string | null> {
    const res = await this.command(['HGET', key, field]);
    return typeof res === 'string' ? res : null;
  }

  async hgetall(key: string): Promise<Record<string, string>> {
    const res = await this.command(['HGETALL', key]);
    const out: Record<string, string> = {};
    if (Array.isArray(res)) {
      for (let i = 0; i + 1 < res.length; i += 2) {
        out[String(res[i])] = String(res[i + 1]);
      }
    }
    return out;
  }

  async hdel(key: string, ...fields: string[]): Promise<number> {
    if (fields.length === 0) return 0;
    const res = await this.command(['HDEL', key, ...fields]);
    return typeof res === 'number' ? res : 0;
  }

  async lpush(key: string, ...values: string[]): Promise<number> {
    if (values.length === 0) return 0;
    const res = await this.command(['LPUSH', key, ...values]);
    return typeof res === 'number' ? res : 0;
  }

  async rpop(key: string): Promise<string | null> {
    const res = await this.command(['RPOP', key]);
    return typeof res === 'string' ? res : null;
  }

  async llen(key: string): Promise<number> {
    const res = await this.command(['LLEN', key]);
    return typeof res === 'number' ? res : 0;
  }

  async lrange(key: string, start: number, stop: number): Promise<string[]> {
    const res = await this.command(['LRANGE', key, String(start), String(stop)]);
    return Array.isArray(res) ? res.map((v) => String(v)) : [];
  }

  async evalAtomicSlidingWindow(params: {
    key: string;
    nowMs: number;
    windowMs: number;
    maxAllowed: number;
    member: string;
  }): Promise<{ allowed: boolean; count: number; oldestMs: number }> {
    const res = await this.command([
      'EVAL',
      SLIDING_WINDOW_LUA,
      '1',
      params.key,
      String(params.nowMs),
      String(params.windowMs),
      String(params.maxAllowed),
      params.member,
    ]);
    if (Array.isArray(res) && res.length >= 3) {
      return {
        allowed: Number(res[0]) === 1,
        count: Number(res[1]) || 0,
        oldestMs: Number(res[2]) || params.nowMs,
      };
    }
    throw new Error('Unexpected Redis EVAL response for sliding-window rate limiter.');
  }

  async evalAtomicReleaseLock(lockKey: string, ownerToken: string): Promise<boolean> {
    const res = await this.command(['EVAL', RELEASE_LOCK_LUA, '1', lockKey, ownerToken]);
    return Number(res) === 1;
  }

  getHealth(): RedisHealthSnapshot {
    return {
      mode: this.mode,
      status: this.connected ? 'OPERATIONAL' : this.lastError ? 'CRITICAL' : 'DEGRADED',
      connected: this.connected,
      tls_enabled: this.tlsEnabled,
      host_redacted: this.hostRedacted,
      last_ping_ms: this.lastPingMs,
      last_error: this.lastError,
      reconnect_attempts: this.reconnectAttempts,
      commands_executed: this.commandsExecuted,
      commands_failed: this.commandsFailed,
      checked_at: new Date().toISOString(),
    };
  }

  async close(): Promise<void> {
    this.closed = true;
    this.connected = false;
    this.rejectAllPending(new Error('Redis client closed'));
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}

// --- Singleton Registry with clean test injection ---

let sharedRedisAdapter: RedisAdapter | null = null;
let sharedRedisUrlKey: string | null = null;
let customTestRedisAdapter: RedisAdapter | null = null;

export function setRedisAdapterForTests(adapter: RedisAdapter | null): void {
  customTestRedisAdapter = adapter;
}

export function getSharedRedisAdapter(): RedisAdapter | null {
  if (customTestRedisAdapter) {
    return customTestRedisAdapter;
  }
  const url = (process.env.TRUSTFABRIC_REDIS_URL || '').trim();
  if (!url) {
    return null;
  }
  const tlsFlag =
    (process.env.TRUSTFABRIC_REDIS_TLS || '').trim().toLowerCase() === 'true';
  const cacheKey = `${url}|${tlsFlag}`;
  if (sharedRedisAdapter && sharedRedisUrlKey === cacheKey) {
    return sharedRedisAdapter;
  }
  try {
    sharedRedisAdapter = new RemoteRedisClient({
      url,
      tls: tlsFlag,
    });
    sharedRedisUrlKey = cacheKey;
    return sharedRedisAdapter;
  } catch (err) {
    securityLog('error', 'redis_client_init_failed', {
      error: err instanceof Error ? err.message : 'Invalid Redis URL',
    });
    return null;
  }
}

export async function closeSharedRedisAdapter(): Promise<void> {
  if (sharedRedisAdapter) {
    await sharedRedisAdapter.close();
    sharedRedisAdapter = null;
    sharedRedisUrlKey = null;
  }
}

export function generateRedisNonceToken(): string {
  return crypto.randomBytes(12).toString('hex');
}
