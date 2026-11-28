# TRUSTFABRIC NEXUS — Performance & Scaling Architecture

> **Architecture Reference Date:** 2026-11-27  
> **Runtime Stack:** React 19 + TypeScript + Vite 8 + Three.js WebGL + Express 4 + Node.js v22 `node:worker_threads` + WebSocket (`ws`) + Cloud Firestore REST (Operator-Authenticated).

---

## 1. Performance Architecture Feature Matrix

Every requested performance and platform safety domain is classified accurately below:

| Optimization Feature | Status | Primary Modules | Architectural Implementation & Rationale |
|---|---|---|---|
| **Web Workers** | **IMPLEMENTED & WIRED** | `src/workers/workerBridge.ts`, `src/workers/analyticsWorker.ts`, `EvidenceCorrelationGraphPanel.tsx`, `RiskHeatmapPanel.tsx`, `LiveThreatObservatoryPanel.tsx` | Multi-worker pool up to `4` lazy workers (`hardwareConcurrency`-bounded), `HIGH`/`NORMAL`/`LOW` priority queue, `AbortSignal`, crash auto-recovery (max 3 restarts/30s), `O(1)` BFS cursor (`executeCorrelationGraph`), strict `2 MB` size limit, secret/circular rejection, and UI panel offloading. |
| **Backend `worker_threads`** | **IMPLEMENTED & WIRED** | `server/services/workers/backendComputationPool.ts` | Persistent reusable `node:worker_threads` pool (`maxConcurrency` capped `<= 4`, `128 MiB` V8 heap cap per worker, `32`-slot backpressure queue), message RPC for bulk SHA-256 chain verification (`>=250` links), Merkle digests (`>=500` hashes), forensic clusters (`>=200` nodes / `>=600` edges), `worker.unref()` when idle, and 45s idle extra-worker reclamation. |
| **Caching** | **IMPLEMENTED & WIRED** | `server/services/caching/safeCacheService.ts`, `requestDeduplicator.ts`, `policies.ts`, `health.ts`, `behavioralIntelligence.ts`, `intelligence.ts`, `oracle.ts`, `proofloop.ts`, `phantomnet.ts`, `src/services/api.ts` | Server `SafeCacheService` uses `O(1)` Map LRU eviction, `16 MiB` memory ceiling, monotonic domain version counters (`setIfVersionMatches`), RBAC role + store-signature cache keys, and immediate mutation invalidation. Client `api.ts` caches strictly allowlisted non-sensitive `GET` routes for `2500ms` using non-reversible FNV-1a token hashes. |
| **React Optimization** | **IMPLEMENTED & WIRED** | `src/components/common/VirtualList.tsx`, `src/App.tsx`, `EvidenceVaultView.tsx`, `AnalyticsView.tsx`, `PhantomNetView.tsx`, `CommandCenterView.tsx`, `AttackSimView.tsx`, `AgentUniverseView.tsx`, `LiveThreatObservatoryPanel.tsx` | Windowed viewport virtualization (`<VirtualList />` with `threshold={30}`) across long telemetry/audit/anomaly/event lists; `React.memo` across core views and visualization panels; stable `useCallback` props from `App.tsx`. |
| **Three.js Optimization** | **IMPLEMENTED & WIRED** | `src/components/three/NexusCoreScene.tsx`, `src/components/three/AgentTrustGraph3D.tsx` | Shared pooled geometry primitives, DPR caps (`<= 1.75–2`), `SwiftShader` software-GL downgrade detection, scratch vectors/matrices, `IntersectionObserver` pause when offscreen, `prefers-reduced-motion` animation scaling, `50ms` throttled raycast picking + hover equality guard, consolidated `__TRUSTFABRIC_THREE_TELEMETRY__`, and WebGL disposal on unmount. |
| **Code Splitting** | **IMPLEMENTED & WIRED** | `vite.config.ts`, `src/App.tsx`, `AnalyticsView.tsx`, `AttackSimView.tsx`, `AiSecurityDashboardPanel.tsx` | Route- and tab-level `React.lazy` + `<Suspense>` across primary views, `NexusCoreScene`, 3 Analytics sub-panels, 4 AI Security panels, and 4 AttackSim demo panels; clean Rollup `manualChunks` (`vendor-react`, `vendor-motion`, `vendor-three`, `vendor-firebase`, `vendor-icons`). |
| **API Optimization** | **IMPLEMENTED & WIRED** | `src/services/api.ts`, `server/security/safeCompression.ts`, `server.ts`, `server/app.ts` | Client in-flight `GET` coalescing (zero duplicate parallel GETs), BREACH-exempt async `gzip`/`br` HTTP compression (`>=1KB` JSON/assets), `1y immutable` cache headers on hashed `/assets/*`, `no-cache` on `index.html`, and `Cache-Control: no-store, private` on `/auth/*`, `/users/*`, `/security/*`, `/credentials/*`. |
| **WebSocket Optimization** | **IMPLEMENTED & WIRED** | `server/services/agentRuntime/agentRealtimeWebSocketServer.ts`, `src/services/agentRealtimeClient.ts`, `src/App.tsx`, `AgentUniverseView.tsx` | Bounded server WS connections (`maxClients=48`), `perMessageDeflate: false` (BREACH safety), heartbeat timeout reaping, bounded client backoff (`1.5s–20s`), `120ms` UI snapshot refresh coalescing on WS bursts, and suppression of duplicate `1800ms` HTTP polling in `AgentUniverseView` when WS is `CONNECTED`. |
| **Database Optimization** | **IMPLEMENTED & WIRED** | `server/services/phantomNetPersistence.ts`, `server/store.ts` | Batched Firestore REST `beginTransaction` / `batchGet` / `commit` writes (`BATCH_SIZE = 200`), deterministic request timeouts, operator-token verification, and explicit `process-local RAM` + integrity verification without speculative unindexed N+1 loops. *(Cloud SQL/relational DB is not used in this Firebase/Express architecture.)* |
| **Service Worker** | **DELIBERATELY NOT INTRODUCED** | `server.ts`, `vite.config.ts`, `index.html` | **Deliberate Architectural Decision:** TrustFabric Nexus handles live, RBAC-gated zero-trust security telemetry, token sessions, and embedded iframe previews. A Service Worker risks stale/cached privileged API responses, token leakage across operator sessions, and preview HMR/lifecycle interference, while hashed Vite `/assets/*` already achieve optimal static caching via `Cache-Control: public, max-age=31536000, immutable`. |
| **Memory Management** | **IMPLEMENTED & WIRED** | `server/services/reliability/memoryRetentionService.ts`, `SafeCacheService`, `BackendComputationPool`, `FrontendPerfMonitor` | Ephemeral store collections prune above soft/hard watermarks while preserving pinned E2E/forensic chains; `SafeCacheService` enforces `500` entries + `16 MiB` ceiling; `worker_threads` cap V8 heap at `128 MiB`; frontend perf transitions use a bounded 50-item ring buffer. |
| **Performance Monitoring** | **IMPLEMENTED & WIRED** | `server/services/reliability/performanceProfilerService.ts`, `src/utils/frontendPerfMonitor.ts`, `ReliabilityDashboardPanel.tsx` | Backend profiler tracks live runtime API p50/p95, event loop delay/ELU, heap/RSS, synthetic load tiers, and `dist/` chunk metrics. Frontend `PerformanceObserver` tracks `FCP`, `LCP`, `CLS`, `INP`, `Long Tasks`, and module transition timings (`__TRUSTFABRIC_PERF__`). |
| **Security Preservation** | **IMPLEMENTED & VERIFIED** | `server/app.ts`, `server/security/*`, `firestore.rules`, `scripts/security-*.mjs` | Zero degradation to RBAC, MFA gates, SSRF DNS pinning, strict production CSP (`'unsafe-inline'` banned in `script-src`), fail-closed persistence, secret sanitization, static policy scanning, and BREACH exemptions. Verified `100%` passing after all optimizations. |

---

## 2. End-to-End Request & Compute Flow

```
[Browser UI (React 19 + Lazy Routes + VirtualList)]
   ├──► Off-thread analytics ──► [AnalyticsWorkerBridge (<=4 Web Workers, Priority + Abort)]
   ├──► 3D Scenes (NexusCore / TrustGraph) ──► [IntersectionObserver Pause + Throttled Picking]
   └──► HTTP GET (api.ts)
           ├──► Sensitive (/auth, /gateway, /credentials, /audit, /exports) ──► Direct Network (No Cache/No Compression)
           └──► Non-sensitive GET ──► [In-Flight Dedup + 2.5s Token-Scoped LRU] ──► Express /api/v1/*
                                                                                       │
                     ┌─────────────────────────────────────────────────────────────────┴────────────────────────┐
                     ▼                                                                                          ▼
      [safeCompression (BREACH-Exempt)]                                                        [RBAC + safeCache (O(1) LRU) + RequestDeduplicator]
                     │                                                                                          │
                     ▼                                                                                          ▼
      gzip / br for >=1KB JSON/JS/CSS                                                          [Persistent node:worker_threads Pool (1..4 Workers)]
      & Immutable 1y /assets/* Cache                                                           Bulk SHA-256 Chain / Merkle Digests / Graph BFS
```
