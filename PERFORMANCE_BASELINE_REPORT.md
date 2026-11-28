# TRUSTFABRIC NEXUS — Performance Baseline & System Inventory Report

> **Audit Date:** 2026-11-27  
> **Scope:** Full-stack frontend (React 19 + Vite 8 + Three.js), browser Web Workers, backend Express API + `node:worker_threads`, WebSocket realtime stream, caching, database/persistence patterns, memory retention, and security posture.  
> **Baseline Verification Status Before Optimization:**  
> - `npm test` (Vitest): **40 / 40 test files passed (600 / 600 tests)** in `130.43s`  
> - `npm run build:backend` (`tsc --noEmit`): **PASS (0 errors)**  
> - `npm run security:scan`: **PASS (0 hardcoded secrets, 0 forbidden sinks, `firestore.rules` lint pass)**  
> - `npm run build` (`vite build`): **PASS (1,727 modules, 2.03s)** with Vite chunk-size warning on `index-*.js` (`690.31 kB`)

---

## 1. Existing Optimization Inventory & Classification

Every optimization area is categorized strictly by observed source integration, call sites, and runtime behavior prior to applying optimizations:

| Optimization Area | Module / Files Audited | Classification | Observed Evidence & Root Gap |
|---|---|---|---|
| **Backend `worker_threads` Pooling** | `server/services/workers/backendComputationPool.ts`, `server/routes/*` | **IMPLEMENTED BUT PARTIALLY INTEGRATED** | `verifyBulkHashChain` spawns a brand-new `new Worker(..., { eval: true })` and calls `worker.terminate()` on **every** invocation (`>=250` items or `isolateInWorkerThread: true`), adding ~75–127 ms spawn overhead per batch. `computeReportDigests` and `computeForensicGraphClusters` execute only with `setImmediate` event-loop chunking. Live routes (`oracle.ts`, `proofloop.ts`, `audit.ts`) do not route large-chain verifications through the pool. |
| **Browser Web Workers** | `src/workers/workerBridge.ts`, `src/workers/analyticsWorker.ts`, `src/workers/canonicalVerification.ts`, `src/components/*` | **IMPLEMENTED BUT NOT PROPERLY USED** | `AnalyticsWorkerBridge` enforces strict 2 MB payload caps, secret/circular rejection, timeouts, and queue bounds (`maxConcurrency=4`, `maxQueueLength=32`), yet instantiates only **1** `Worker` (sequential execution), sets `workerFailed = true` permanently with no crash recovery, lacks priority scheduling / `AbortSignal` / Transferable fast paths, and has **0 UI call sites** in `src/components/`. Heavy aggregation, correlation graphs, risk heatmaps, and evidence checks still execute synchronously on the browser main thread. |
| **Server-Side Safe Caching** | `server/services/caching/safeCacheService.ts`, `server/services/caching/requestDeduplicator.ts`, `server/routes/*.ts` | **IMPLEMENTED BUT PARTIALLY INTEGRATED** | Versioned conditional writes (`setIfVersionMatches`) and `requestDeduplicator.executeScoped` are integrated on `policies`, `health`, `behavioralIntelligence`, `intelligence`, and invalidated across `agents`/`policies`/`health`/`behavioral`/`intelligence`. Gaps: `evictOldest()` performs an `O(N)` linear scan on every full-capacity insert instead of `O(1)` Map LRU ordering; missing byte-size tracking and per-namespace stats; `oracle/statistics`, `oracle/graph`, `proofloop/statistics`, and `phantomnet/analytics` are uncached. Redis adapter is optional/unconfigured in container (`PROCESS_LOCAL_MEMORY`). |
| **Client-Side API Caching & Dedup** | `src/services/api.ts`, `src/App.tsx`, `src/components/views/AgentUniverseView.tsx` | **MISSING** | Zero in-flight GET request deduplication, zero `AbortSignal` forwarding/cancellation on unmount or tab switch, zero short-TTL GET caching for non-sensitive catalog/stats endpoints, and zero cache purge on logout/token change/401. In addition, `AgentUniverseView` polls `loadRuntimeState()` (5–6 GETs) every `1800ms` while tasks run even when WebSocket status is `CONNECTED`, and `App.tsx` fires redundant `refreshRuntimeSnapshot()` bursts on multiple WS events without coalescing. |
| **Route-Level Code Splitting** | `src/App.tsx`, `vite.config.ts` | **IMPLEMENTED BUT PARTIALLY INTEGRATED** | Primary top-level views except `CommandCenterView` use `React.lazy`, and `vendor-three`, `vendor-firebase`, `vendor-icons` have `manualChunks`. However, `AnalyticsView` eagerly bundles 3 massive sub-views (`409.60 kB`), `AttackSimView` eagerly bundles 4 sub-views (`234.16 kB`), and `index-*.js` bundles `react`, `react-dom`, `motion`, `CommandCenterView`, `commandCenterData.ts` (1,600 lines), `api.ts` (4,232 lines), and static `NexusCoreScene` references (`690.31 kB` > 500 kB Vite limit). |
| **Three.js / WebGL Optimization** | `src/components/three/NexusCoreScene.tsx`, `src/components/three/AgentTrustGraph3D.tsx` | **IMPLEMENTED BUT PARTIALLY INTEGRATED** | Both scenes reuse shared geometries, cap DPR, detect software GL (`SwiftShader`), use pooled/scratch matrices/vectors in `NexusCoreScene`, and dispose geometries/materials/PMREM targets on unmount. Gaps: `NexusCoreScene` writes conflicting `window.__TRUSTFABRIC_THREE_TELEMETRY__` objects twice per sample; neither scene pauses rendering when scrolled offscreen via `IntersectionObserver`; neither handles `prefers-reduced-motion`; `AgentTrustGraph3D` runs unthrottled `pointermove` raycasting triggering `setHoveredAgentId` React state updates on every pixel move. |
| **React Rendering & Virtualization** | `src/App.tsx`, `EvidenceVaultView.tsx`, `AnalyticsView.tsx`, `PhantomNetView.tsx`, `AgentUniverseView.tsx`, `LiveThreatObservatoryPanel.tsx` | **MISSING** | Major view components lack `React.memo`; inline callbacks in `App.tsx` prevent child memoization; `App.tsx` centralizes 50+ states causing whole-tree re-renders on every WebSocket telemetry event or refresh burst. Large scrollable lists and tables (`EvidenceVaultView`, `PhantomNetView`, `AnalyticsView`, `AgentUniverseView`) slice fixed windows or render full DOM rows without reusable viewport virtualization. |
| **WebSocket Realtime Transport** | `server/services/agentRuntime/agentRealtimeWebSocketServer.ts`, `src/services/agentRealtimeClient.ts` | **FULLY IMPLEMENTED AND INTEGRATED** | Server enforces bounded client caps (`maxClients=48`), `perMessageDeflate: false` (BREACH mitigation), structured heartbeat ping/pong timeouts, origin/auth checks, and clean reconnect backoff on client (`1.5s–20s`). Client triggers micro-refresh storms in consumer views on high-frequency events, which should be coalesced. |
| **HTTP Caching & Compression** | `server.ts`, `server/app.ts` | **MISSING** | Production static serving (`express.static(distDir)`) sets no explicit `Cache-Control: public, max-age=31536000, immutable` on hashed `/assets/*` bundles or explicit `no-cache` on `index.html`, and no safe response compression (excluding auth/secret/CSRF endpoints against BREACH) is configured. |
| **Memory & Resource Retention** | `server/services/reliability/memoryRetentionService.ts`, `server/services/phantomNetPersistence.ts` | **FULLY IMPLEMENTED AND INTEGRATED** | Bounded store pruning (`enforceRetention`), Firestore REST batching (`beginTransaction`/`batchGet`/`commit`), deterministic timeouts, and clean shutdown hooks exist and are integrated into operational endpoints. |
| **Backend Profiler & Telemetry** | `server/services/reliability/performanceProfilerService.ts` | **FULLY IMPLEMENTED AND INTEGRATED** | Multi-tier load testing, p50/p95/p99 calculation (honest omission when `sample < 100`), ELU, heap/RSS tracking, and real `dist/` chunk inspection are active. Missing live browser Web Vitals / Long Task / route transition monitor (`frontendPerfMonitor.ts`). |
| **Security Architecture** | `server/security/*`, `firestore.rules`, `scripts/security-*.mjs` | **FULLY IMPLEMENTED AND INTEGRATED** | Strict RBAC, Firebase token verification, fail-closed durable persistence options, strict CSP (`'unsafe-inline'` omitted for `script-src` in prod), secret redaction, SSRF checks, and static policy gates are active. Must be preserved 100%. |
| **Service Worker / Offline Cache** | `vite.config.ts`, `index.html` | **NOT NECESSARY** | Authenticated real-time security telemetry must never be served stale offline; hashed `/assets/*` benefit cleanly from HTTP immutable caching without Service Worker complexity or CSP/auth risks in the preview iframe. |

---

## 2. Measured Baseline Numbers (Pre-Optimization)

### 2.1 Frontend Production Bundle (`npm run build`, 1,727 modules)
- **Build Time:** `2.03s`
- **Total JS Size (`dist/assets/*.js`):** `2,958.15 KB` (raw binary KiB; `3,029,145 B` / `~2.89 MiB`)
- **Total CSS Size:** `84.88 KB` (`86,916 B`)
- **Largest Chunks:**
  - `index-BufjarWZ.js`: **`690.31 kB`** (`674.14 KiB`, gzip `193.07 kB`) — *triggers Vite >500 kB chunk warning*
  - `vendor-three-BWLRM7uP.js`: `595.43 kB` (`581.48 KiB`, gzip `147.16 kB`)
  - `vendor-firebase-CE3kvzA4.js`: `567.39 kB` (`554.10 KiB`, gzip `170.28 kB`)
  - `AnalyticsView-vBYQORpG.js`: **`409.60 kB`** (`400.00 KiB`, gzip `66.85 kB`)
  - `AttackSimView-Cjlfy_Hp.js`: **`234.16 kB`** (`228.67 KiB`, gzip `39.60 kB`)
  - `EvidenceVaultView-DqjWc5bD.js`: `115.52 kB` (`112.81 KiB`, gzip `19.78 kB`)
  - Remaining lazy view chunks (`UnifiedAIRiskIntelligenceView`, `AgentUniverseView`, `PhantomNetView`, `ProofLoopView`, `DataShadowView`, `IdentityCoreView`, `SystemConfigView`, `PolicyArchitectView`): `21.45 kB – 66.45 kB`
- **Core Web Vitals / Real Browser FPS:** *Unavailable in headless container without Chromium/DevTools telemetry; client telemetry hooks (`__TRUSTFABRIC_THREE_TELEMETRY__` and upcoming `frontendPerfMonitor.ts`) capture real values inside active browser sessions without server fabrication.*

### 2.2 Synthetic Analytics & Worker Computation Baselines
Measured directly via `npx tsx` using `performance.now()` (Node v22 on container CPU, 2 vCPU):

| Benchmark Workload | Dataset Scale | Baseline Execution (ms) | Execution Context |
|---|---|---|---|
| Event Aggregation (`executeAggregateEvents`) | `1,000` events | `2.470 ms` | Main-thread synchronous JS |
| Event Aggregation (`executeAggregateEvents`) | `10,000` events | `7.617 ms` | Main-thread synchronous JS |
| Event Aggregation (`executeAggregateEvents`) | `50,000` events | `22.125 ms` | Main-thread synchronous JS |
| Risk Scoring (`executeRiskAnalysis`) | `1,000` actors | `2.083 ms` | Main-thread synchronous JS |
| Risk Scoring (`executeRiskAnalysis`) | `5,000` actors | `5.804 ms` | Main-thread synchronous JS |
| Risk Scoring (`executeRiskAnalysis`) | `20,000` actors | `22.087 ms` | Main-thread synchronous JS |
| Correlation Graph (`executeCorrelationGraph`) | `500` nodes / `1,000` links | `1.565 ms` | Main-thread synchronous JS (`queue.shift()` BFS) |
| Correlation Graph (`executeCorrelationGraph`) | `2,000` nodes / `4,000` links | `3.307 ms` | Main-thread synchronous JS |
| Correlation Graph (`executeCorrelationGraph`) | `5,000` nodes / `10,000` links | `10.883 ms` | Main-thread synchronous JS |

### 2.3 Backend `node:worker_threads` Hash-Chain Verification Baseline
- `100` links (`EVENT_LOOP_CHUNKED_POOL`): `4.877 ms`
- `5` consecutive batches × `300` links (`WORKER_THREAD_ISOLATED`, spawn-per-job):
  - Per-batch latencies: `[126.984, 75.408, 76.283, 88.580, 84.347] ms`
  - **Total (`5 × 300`):** **`451.621 ms`** (~`90.3 ms` average per batch due to repeated worker spawn/eval/teardown)

### 2.4 Backend `SafeCacheService` O(N) Eviction Churn Baseline
- Workload: Cache pre-filled to `maxEntries = 500`, followed by `2,000` sequential `set` (evicting 1 entry per insert) + `get` operations:
  - **Measured duration:** **`39.913 ms`** (quadratic eviction scan)

### 2.5 Backend Reliability Profiler Baseline (`PerformanceProfilerService.runBenchmarkSuite`, `STANDARD`)
- **Total Suite Duration:** measured within container (`~3.4s`)
- **Key Operation Latencies:**
  - `UNIFIED_INTELLIGENCE_ANALYSIS` (n=10): avg `594.86 ms`, p50 `598.07 ms`, p95 `666.68 ms`
  - `BEHAVIORAL_ANALYSIS` (n=10): avg `53.98 ms`, p50 `54.11 ms`, p95 `68.33 ms`
  - `RESPONSE_ORCHESTRATION` (n=15): avg `55.47 ms`, p50 `54.18 ms`, p95 `72.04 ms`
  - `E2E_LIFECYCLE_TRANSACTION` (n=4): avg `765.38 ms`, p50 `753.72 ms`, p95 `854.38 ms`
- **Synthetic Load Tiers:**
  - `NORMAL_TRAFFIC` (5 conc / 30 reqs): `1,124.25 RPS`, avg `0.88 ms`, p50 `0.60 ms`, p95 `1.63 ms`, 0% errors
  - `ELEVATED_CONCURRENT_TRAFFIC` (15 conc / 60 reqs): `1,129.88 RPS`, avg `0.88 ms`, p50 `0.61 ms`, p95 `1.30 ms`, 0% errors
  - `BOUNDED_BURST_TRAFFIC` (35 conc / 105 reqs): `1,231.52 RPS`, avg `0.81 ms`, p50 `0.65 ms`, p95 `1.42 ms`, **`p99 = 4.69 ms`**, 0% errors
- **Process Memory Baseline:** `heapUsed = 32.00 MB`, `rss = 127.60 MB`

---

## 3. Target Optimization Plan

1. **Bundle & Code-Splitting (`vite.config.ts`, `App.tsx`, `AnalyticsView.tsx`, `AttackSimView.tsx`):**
   - Lazy-load `AiSecurityDashboardPanel`, `IntelligenceValidationView`, and `ReliabilityDashboardPanel` inside `AnalyticsView`.
   - Lazy-load `HackathonDemoPanel`, `EndToEndTrustView`, `SignatureDemoView`, and `ResponseOrchestrationPanel` inside `AttackSimView`.
   - Lazy-load `NexusCoreScene` and `CommandCenterView` cleanly via `Suspense` in `App.tsx`, and split stable React/Motion vendor chunks (`vendor-react`, `vendor-motion`) so initial `index-*.js` drops comfortably below Vite's `500 kB` threshold without fragmentation.
2. **React Responsiveness & UI Virtualization (`VirtualList.tsx`, views, `App.tsx`):**
   - Build an accessible, zero-dependency `VirtualList` component and apply it to long evidence, threat, anomaly, event, and audit feeds (`EvidenceVaultView`, `PhantomNetView`, `AnalyticsView`, `AgentUniverseView`, `LiveThreatObservatoryPanel`).
   - Memoize heavy panels/views (`React.memo`), stabilize `App.tsx` handler references with `useCallback`, coalesce WS-triggered `refreshRuntimeSnapshot()` bursts (debounce/throttle), and stop duplicate polling in `AgentUniverseView` when WebSocket is `CONNECTED`.
3. **Browser Web Worker Pool + Real UI Integration (`workerBridge.ts`, `analyticsWorker.ts`, visualization/view panels):**
   - Upgrade `AnalyticsWorkerBridge` from a single worker to a true bounded multi-worker pool (lazy up to `maxConcurrency`, automatic crash replacement with bounded backoff, priority queue `HIGH`/`NORMAL`/`LOW`, `AbortSignal` support), switch `executeCorrelationGraph` BFS from `queue.shift()` to an `O(1)` index pointer, and wire `analyticsWorkerBridge` into `EvidenceCorrelationGraphPanel`, `RiskHeatmapPanel`, `LiveThreatObservatoryPanel`, `AnalyticsView`, and `EvidenceVaultView`.
4. **Backend Persistent `worker_threads` Pool + Safe Caching & Dedup:**
   - Replace spawn-per-job execution in `BackendComputationPool` with persistent, lazily initialized reusable `Worker` threads (retaining `WORKER_THREAD_ISOLATED` & `WORKER_THREAD_HYBRID_POOL` contract fields, timeouts, crash recovery, queue backpressure, and clean `shutdown()`), and expose pooled large-chain verification on read/verify paths where safe.
   - Upgrade `SafeCacheService` to `O(1)` LRU eviction using ES `Map` insertion order + approximate byte/namespace tracking; extend `safeCache` + `requestDeduplicator.executeScoped` to `oracle/statistics`, `oracle/graph`, `proofloop/statistics`, and `phantomnet/analytics` with RBAC-scoped keys and mutation invalidation.
   - Add safe in-flight GET deduplication, `AbortSignal`, short-TTL GET caching for read-only non-sensitive catalog/stats endpoints, and full cache purge on logout/token change/401/mutations in `src/services/api.ts`.
5. **Three.js / WebGL Frame Pacing & Overhead Reduction (`NexusCoreScene.tsx`, `AgentTrustGraph3D.tsx`):**
   - Unify duplicate `window.__TRUSTFABRIC_THREE_TELEMETRY__` emission into one canonical payload, add `IntersectionObserver` visibility pausing and `prefers-reduced-motion` support to both scenes, and throttle `pointermove` raycasting + equality-guard hover state updates in `AgentTrustGraph3D`.
6. **HTTP Caching, Safe Compression & Frontend Observability (`server.ts`, `server/app.ts`, `frontendPerfMonitor.ts`):**
   - Set immutable cache headers on Vite `/assets/*` and `no-cache` on `index.html`; add safe response compression for public/non-secret static & JSON responses while explicitly bypassing auth/credential/cookie/CSRF routes (BREACH protection).
   - Add `src/utils/frontendPerfMonitor.ts` (`PerformanceObserver` FCP/LCP/CLS/INP/Long-Tasks + route transitions + bounded ring buffer).
