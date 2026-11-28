export interface RouteTransitionMetric {
  from_module: string;
  to_module: string;
  duration_ms: number;
  recorded_at: string;
}

export interface FrontendPerfSnapshot {
  supported: boolean;
  fcp_ms: number | null;
  lcp_ms: number | null;
  cls: number | null;
  inp_ms: number | null;
  long_task_count: number;
  max_long_task_ms: number;
  total_blocking_approx_ms: number;
  route_transitions_count: number;
  last_route_transition: RouteTransitionMetric | null;
  recent_route_transitions: RouteTransitionMetric[];
  updated_at: string;
}

const MAX_ROUTE_TRANSITIONS = 50;

class FrontendPerfMonitor {
  private initialized = false;
  private observers: PerformanceObserver[] = [];
  private fcpMs: number | null = null;
  private lcpMs: number | null = null;
  private cls = 0;
  private hasClsEntry = false;
  private inpMs: number | null = null;
  private longTaskCount = 0;
  private maxLongTaskMs = 0;
  private totalBlockingApproxMs = 0;
  private routeTransitions: RouteTransitionMetric[] = [];

  init(): void {
    if (this.initialized) return;
    if (typeof window === 'undefined' || typeof PerformanceObserver === 'undefined') {
      return;
    }
    this.initialized = true;

    const supportedTypes = Array.isArray(PerformanceObserver.supportedEntryTypes)
      ? PerformanceObserver.supportedEntryTypes
      : [];

    // 1. First Contentful Paint (FCP)
    if (supportedTypes.includes('paint')) {
      try {
        const obs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (entry.name === 'first-contentful-paint') {
              this.fcpMs = Number(entry.startTime.toFixed(2));
            }
          }
          this.publishTelemetry();
        });
        obs.observe({ type: 'paint', buffered: true });
        this.observers.push(obs);
      } catch {
        // Ignore unsupported entry options in restricted runtimes
      }
    }

    // 2. Largest Contentful Paint (LCP)
    if (supportedTypes.includes('largest-contentful-paint')) {
      try {
        const obs = new PerformanceObserver((list) => {
          const entries = list.getEntries();
          const last = entries[entries.length - 1];
          if (last) {
            this.lcpMs = Number(last.startTime.toFixed(2));
            this.publishTelemetry();
          }
        });
        obs.observe({ type: 'largest-contentful-paint', buffered: true });
        this.observers.push(obs);
      } catch {
        // Ignore
      }
    }

    // 3. Cumulative Layout Shift (CLS)
    if (supportedTypes.includes('layout-shift')) {
      try {
        const obs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries() as Array<
            PerformanceEntry & { hadRecentInput?: boolean; value?: number }
          >) {
            if (!entry.hadRecentInput && typeof entry.value === 'number') {
              this.hasClsEntry = true;
              this.cls = Number((this.cls + entry.value).toFixed(4));
            }
          }
          this.publishTelemetry();
        });
        obs.observe({ type: 'layout-shift', buffered: true });
        this.observers.push(obs);
      } catch {
        // Ignore
      }
    }

    // 4. Interaction to Next Paint (INP approximation via event timing / fallback first-input)
    if (supportedTypes.includes('event')) {
      try {
        const obs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries() as Array<
            PerformanceEntry & { interactionId?: number }
          >) {
            if (entry.interactionId && entry.interactionId > 0) {
              const latency = Number(entry.duration.toFixed(2));
              if (this.inpMs === null || latency > this.inpMs) {
                this.inpMs = latency;
              }
            }
          }
          this.publishTelemetry();
        });
        obs.observe({
          type: 'event',
          buffered: true,
          durationThreshold: 40,
        } as PerformanceObserverInit);
        this.observers.push(obs);
      } catch {
        // Ignore
      }
    } else if (supportedTypes.includes('first-input')) {
      try {
        const obs = new PerformanceObserver((list) => {
          const entry = list.getEntries()[0] as
            | (PerformanceEntry & { processingStart?: number })
            | undefined;
          if (entry && typeof entry.processingStart === 'number') {
            this.inpMs = Number((entry.processingStart - entry.startTime).toFixed(2));
            this.publishTelemetry();
          }
        });
        obs.observe({ type: 'first-input', buffered: true });
        this.observers.push(obs);
      } catch {
        // Ignore
      }
    }

    // 5. Long Tasks (>50ms main thread blocking)
    if (supportedTypes.includes('longtask')) {
      try {
        const obs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            this.longTaskCount += 1;
            const dur = Number(entry.duration.toFixed(2));
            if (dur > this.maxLongTaskMs) {
              this.maxLongTaskMs = dur;
            }
            if (dur > 50) {
              this.totalBlockingApproxMs = Number(
                (this.totalBlockingApproxMs + (dur - 50)).toFixed(2)
              );
            }
          }
          this.publishTelemetry();
        });
        obs.observe({ type: 'longtask', buffered: true });
        this.observers.push(obs);
      } catch {
        // Ignore
      }
    }

    this.publishTelemetry();
  }

  recordModuleNavigation(fromModule: string, toModule: string, durationMs: number): void {
    if (!fromModule || !toModule || fromModule === toModule) return;
    const boundedDuration = Number(Math.max(0, durationMs).toFixed(2));
    this.routeTransitions.push({
      from_module: fromModule.slice(0, 64),
      to_module: toModule.slice(0, 64),
      duration_ms: boundedDuration,
      recorded_at: new Date().toISOString(),
    });
    if (this.routeTransitions.length > MAX_ROUTE_TRANSITIONS) {
      this.routeTransitions.splice(0, this.routeTransitions.length - MAX_ROUTE_TRANSITIONS);
    }
    this.publishTelemetry();
  }

  getSnapshot(): FrontendPerfSnapshot {
    const supported =
      typeof window !== 'undefined' && typeof PerformanceObserver !== 'undefined';
    return {
      supported,
      fcp_ms: this.fcpMs,
      lcp_ms: this.lcpMs,
      cls: this.hasClsEntry ? this.cls : supported ? 0 : null,
      inp_ms: this.inpMs,
      long_task_count: this.longTaskCount,
      max_long_task_ms: Number(this.maxLongTaskMs.toFixed(2)),
      total_blocking_approx_ms: this.totalBlockingApproxMs,
      route_transitions_count: this.routeTransitions.length,
      last_route_transition:
        this.routeTransitions.length > 0
          ? this.routeTransitions[this.routeTransitions.length - 1]
          : null,
      recent_route_transitions: this.routeTransitions.slice(-10),
      updated_at: new Date().toISOString(),
    };
  }

  private publishTelemetry(): void {
    if (typeof window === 'undefined') return;
    (
      window as unknown as {
        __TRUSTFABRIC_PERF__?: FrontendPerfSnapshot;
      }
    ).__TRUSTFABRIC_PERF__ = this.getSnapshot();
  }

  destroy(): void {
    for (const obs of this.observers) {
      try {
        obs.disconnect();
      } catch {
        // Ignore
      }
    }
    this.observers = [];
    this.initialized = false;
  }

  resetForTests(): void {
    this.destroy();
    this.fcpMs = null;
    this.lcpMs = null;
    this.cls = 0;
    this.hasClsEntry = false;
    this.inpMs = null;
    this.longTaskCount = 0;
    this.maxLongTaskMs = 0;
    this.totalBlockingApproxMs = 0;
    this.routeTransitions = [];
    if (typeof window !== 'undefined') {
      delete (window as unknown as { __TRUSTFABRIC_PERF__?: FrontendPerfSnapshot })
        .__TRUSTFABRIC_PERF__;
    }
  }
}

export const frontendPerfMonitor = new FrontendPerfMonitor();
