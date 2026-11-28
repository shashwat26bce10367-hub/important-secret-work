import React from 'react';
import { Loader2 } from 'lucide-react';

interface ViewLoadingFallbackProps {
  viewName?: string;
}

export const ViewLoadingFallback: React.FC<ViewLoadingFallbackProps> = ({
  viewName = 'Secure Module',
}) => {
  return (
    <div
      role="status"
      aria-live="polite"
      className="w-full h-full min-h-[420px] flex flex-col items-center justify-center p-8 space-y-4 text-center select-none"
    >
      <div className="relative flex items-center justify-center w-16 h-16 rounded-2xl bg-slate-900/80 border border-cyan-500/30 shadow-[0_0_24px_rgba(34,211,238,0.15)]">
        <Loader2 className="w-8 h-8 text-cyan-400 animate-spin" />
        <div className="absolute inset-0 rounded-2xl border border-cyan-400/20 animate-ping pointer-events-none" />
      </div>
      <div className="space-y-1">
        <h3 className="text-sm font-semibold tracking-wider text-slate-200 uppercase">
          Initializing {viewName}
        </h3>
        <p className="text-xs text-slate-400 font-mono">
          Loading isolated subsystem &bull; verifying integrity
        </p>
      </div>
    </div>
  );
};
