import React from 'react';
import { ShieldAlert } from 'lucide-react';
import { dismissBootScreen } from '../utils/bootScreen';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
  details: string | null;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '', details: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    let message = error.message || 'An unexpected application error occurred.';
    let details: string | null = null;
    try {
      const parsed = JSON.parse(error.message) as {
        error?: string;
        operationType?: string;
        path?: string;
      };
      if (parsed && parsed.error) {
        message = parsed.error;
        details = `Operation: ${parsed.operationType ?? 'unknown'} · Path: ${
          parsed.path ?? 'n/a'
        }`;
      }
    } catch {
      // Standard Error string
    }
    return { hasError: true, message, details };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    dismissBootScreen();
    console.error('TRUSTFABRIC ErrorBoundary caught error:', error, errorInfo);
    const msg = error?.message || '';
    const isStaleBundleMismatch =
      /reading '(useState|useEffect|useRef|useMemo|useCallback|useContext)'/i.test(msg) ||
      /Invalid hook call/i.test(msg) ||
      /Failed to fetch dynamically imported module|Importing a module script failed/i.test(msg);
    if (isStaleBundleMismatch && typeof window !== 'undefined') {
      try {
        const key = 'trustfabric_chunk_reload_at';
        const lastReload = Number(window.sessionStorage.getItem(key) || '0');
        if (!Number.isFinite(lastReload) || Date.now() - lastReload > 15_000) {
          window.sessionStorage.setItem(key, String(Date.now()));
          window.location.reload();
        }
      } catch {
        // Ignore storage restrictions and keep fallback UI visible
      }
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen w-screen bg-[#05070B] text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-lg w-full obsidian-glass rounded-2xl p-6 border border-rose-500/40 space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-rose-500/15 border border-rose-500/40">
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              </div>
              <div>
                <p className="text-[11px] font-mono-tech text-rose-400 uppercase">
                  TRUSTFABRIC Fault Containment
                </p>
                <h1 className="font-display text-lg font-semibold text-slate-100">
                  Security Control Plane Interrupted
                </h1>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed break-words">
              {this.state.message}
            </p>
            {this.state.details && (
              <p className="font-mono-tech text-[11px] text-slate-400 bg-slate-950/80 border border-slate-800 rounded-lg px-3 py-2">
                {this.state.details}
              </p>
            )}
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400"
              >
                Reload Nexus Interface
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
