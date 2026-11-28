import React, { useEffect } from 'react';
import {
  Activity,
  Compass,
  Cpu,
  Database,
  Eye,
  EyeOff,
  FileSearch,
  Fingerprint,
  Layers,
  Lock,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  Sliders,
  Waypoints,
  X,
  Zap,
} from 'lucide-react';
import { ModuleId, NexusLayerState } from '../../types/nexus';

export interface ModuleDefinition {
  id: ModuleId;
  label: string;
  codeName: string;
  tone: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const MODULES: ModuleDefinition[] = [
  {
    id: 'nexus',
    label: 'Command Center',
    codeName: 'TrustFabric Core',
    tone: 'Monumental 3D Universe',
    description: 'Live autonomous security core, active entities, and trust boundaries.',
    icon: Compass,
  },
  {
    id: 'agents',
    label: 'Agent Universe',
    codeName: 'Entity Constellation',
    tone: 'Spatial Ecosystem',
    description: 'Navigate autonomous agents, permissions, risk profiles, and timelines.',
    icon: Cpu,
  },
  {
    id: 'identity',
    label: 'Identity Core',
    codeName: 'Delegate Zero',
    tone: 'Cryptographic Lab',
    description: 'Ed25519 fingerprints, delegation chains, and instant key revocation.',
    icon: Fingerprint,
  },
  {
    id: 'datashadow',
    label: 'Data Intelligence',
    codeName: 'DataShadow',
    tone: 'Fluid Stream Matrix',
    description: 'Public, internal, and confidential information flows & DLP interruptions.',
    icon: Database,
  },
  {
    id: 'phantomnet',
    label: 'Threat Observatory',
    codeName: 'PhantomNet',
    tone: 'Investigative Mesh',
    description: 'Threat constellations, deception honeypots, and incident containment.',
    icon: Radar,
  },
  {
    id: 'airisk',
    label: 'AI Risk Engine',
    codeName: 'Unified Risk',
    tone: 'Deterministic Command',
    description:
      '10-factor AI agent risk scoring, causal campaign correlation, dual-control enforcement & verification.',
    icon: ShieldAlert,
  },
  {
    id: 'simulation',
    label: 'Attack Simulation',
    codeName: 'Kinetic Sandbox',
    tone: 'Interactive Strike Lab',
    description: 'Simulate authorized, blocked, exfiltration, and decoy attack pathways.',
    icon: Zap,
  },
  {
    id: 'proofloop',
    label: 'Verification Engine',
    codeName: 'ProofLoop',
    tone: 'Precision Sequence',
    description: '5-stage deterministic verification trace from identity to Merkle receipt.',
    icon: Activity,
  },
  {
    id: 'evidence',
    label: 'Evidence Vault',
    codeName: 'Oracle Zero',
    tone: 'Forensic Archive',
    description: 'Immutable SHA-256 chained security evidence and forensic payloads.',
    icon: FileSearch,
  },
  {
    id: 'policy',
    label: 'Policy Architect',
    codeName: 'Rule Synthesis',
    tone: 'Policy Engineering',
    description: 'Visual permission flow construction and live rule evaluation.',
    icon: Lock,
  },
  {
    id: 'analytics',
    label: 'Intelligence Analytics',
    codeName: 'Spatial Telemetry',
    tone: 'Temporal & Polar Matrix',
    description: '24h posture horizon, autonomy-vs-trust radar, and access gravity.',
    icon: Network,
  },
  {
    id: 'config',
    label: 'System Configuration',
    codeName: 'OS Control Plane',
    tone: 'Technical Settings',
    description: 'Node.js Security Gateway, Firebase Auth, key rotation, and retention.',
    icon: Settings,
  },
];

interface SpatialNavProps {
  activeModule: ModuleId;
  onSelectModule: (id: ModuleId) => void;
  radialOpen: boolean;
  onToggleRadial: (open?: boolean) => void;
  zenMode: boolean;
  onToggleZenMode: () => void;
  layers: NexusLayerState;
  onToggleLayer: (key: keyof NexusLayerState) => void;
  cameraPreset: 'orbital' | 'top' | 'core' | 'horizon';
  onChangeCameraPreset: (preset: 'orbital' | 'top' | 'core' | 'horizon') => void;
  dockCollapsed: boolean;
  onToggleDock: () => void;
  globalPosturePct: number | null;
  blockedCount: number;
}

const PRIMARY_RAIL: ModuleId[] = [
  'nexus',
  'agents',
  'identity',
  'datashadow',
  'phantomnet',
  'airisk',
  'simulation',
];

export const SpatialNav: React.FC<SpatialNavProps> = ({
  activeModule,
  onSelectModule,
  radialOpen,
  onToggleRadial,
  zenMode,
  onToggleZenMode,
  layers,
  onToggleLayer,
  cameraPreset,
  onChangeCameraPreset,
  dockCollapsed,
  onToggleDock,
  globalPosturePct,
  blockedCount,
}) => {
  const currentDef = MODULES.find((m) => m.id === activeModule) ?? MODULES[0];
  const isSpatialViewport =
    activeModule === 'nexus' || activeModule === 'agents' || activeModule === 'simulation';

  // Keyboard shortcut: 'm' or 'k' to toggle Radial Orbital Wheel, 'h' for Zen Mode, Escape to close
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        e.target instanceof HTMLInputElement ||
        e.target instanceof HTMLTextAreaElement ||
        e.target instanceof HTMLSelectElement
      ) {
        return;
      }
      if (e.key === 'Escape' && radialOpen) {
        onToggleRadial(false);
      } else if ((e.key === 'm' || e.key === 'M') && !e.metaKey && !e.ctrlKey) {
        onToggleRadial();
      } else if ((e.key === 'h' || e.key === 'H') && !e.metaKey && !e.ctrlKey) {
        onToggleZenMode();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [radialOpen, onToggleRadial, onToggleZenMode]);

  if (zenMode) {
    return (
      <div className="fixed bottom-5 right-6 z-40">
        <button
          type="button"
          onClick={onToggleZenMode}
          className="obsidian-glass px-4 py-2 rounded-lg text-xs font-medium text-slate-200 hover:text-cyan-300 hover:border-cyan-400/50 transition-colors flex items-center gap-2 whitespace-nowrap"
        >
          <Eye className="w-3.5 h-3.5 text-cyan-400" />
          <span>Show Interface (H)</span>
        </button>
      </div>
    );
  }

  return (
    <>
      {/* TOP FLOATING SPATIAL BAR */}
      <header className="fixed top-4 left-1/2 -translate-x-1/2 z-30 w-[min(1380px,96vw)] pointer-events-none">
        <div className="obsidian-glass rounded-xl px-5 py-2.5 flex items-center justify-between gap-6 pointer-events-auto">
          {/* Zone 1: Clean Brand Wordmark */}
          <button
            type="button"
            onClick={() => onSelectModule('nexus')}
            className="font-display text-base font-semibold tracking-wider text-slate-100 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 text-left"
          >
            TRUSTFABRIC
          </button>

          {/* Zone 2: Spatial Ribbon (Primary Spaces + Orbital Matrix Trigger) */}
          <nav className="hidden lg:flex items-center gap-5" aria-label="Primary spatial modules">
            {PRIMARY_RAIL.map((id) => {
              const mod = MODULES.find((m) => m.id === id)!;
              const active = activeModule === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => onSelectModule(id)}
                  className={`text-xs font-medium transition-colors whitespace-nowrap shrink-0 py-1 border-b ${
                    active
                      ? 'text-cyan-300 border-cyan-400'
                      : 'text-slate-400 border-transparent hover:text-slate-100'
                  }`}
                >
                  {mod.label}
                </button>
              );
            })}
            <span className="h-3.5 w-px bg-slate-700/70" aria-hidden="true" />
            <button
              type="button"
              onClick={() => onToggleRadial(true)}
              className={`text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 py-1 border-b ${
                !PRIMARY_RAIL.includes(activeModule)
                  ? 'text-cyan-300 border-cyan-400'
                  : 'text-slate-300 border-transparent hover:text-cyan-300'
              }`}
            >
              <Compass className="w-3.5 h-3.5 text-cyan-400" />
              <span>
                {!PRIMARY_RAIL.includes(activeModule) ? currentDef.label : 'All Modules'}
              </span>
            </button>
          </nav>

          {/* Zone 3: Single Primary Action + Compact Posture Readout */}
          <div className="flex items-center gap-4 shrink-0">
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400 whitespace-nowrap">
              <span>Posture</span>
              <span className="font-mono-tech text-slate-100 tabular-nums font-medium">
                {globalPosturePct !== null ? `${globalPosturePct}%` : 'N/A'}
              </span>
              <span aria-hidden="true">·</span>
              <span>Blocked</span>
              <span className="font-mono-tech text-rose-400 tabular-nums font-medium">
                {blockedCount}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onToggleRadial()}
              className="px-3.5 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 hover:border-cyan-300/60 transition-colors whitespace-nowrap shrink-0 flex items-center gap-2"
            >
              <Waypoints className="w-3.5 h-3.5" />
              <span>Nexus Map (M)</span>
            </button>
          </div>
        </div>
      </header>

      {/* COLLAPSIBLE BOTTOM SPATIAL DOCK (3D Viewport Controls) */}
      {isSpatialViewport && (
        <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-30 flex flex-col items-center gap-1.5 pointer-events-none">
          <button
            type="button"
            onClick={onToggleDock}
            className="pointer-events-auto obsidian-panel px-3 py-1 rounded-md text-[11px] font-medium text-slate-400 hover:text-slate-100 transition-colors whitespace-nowrap"
          >
            {dockCollapsed ? 'Show Controls' : 'Hide Controls'}
          </button>

          {!dockCollapsed && (
            <div className="pointer-events-auto obsidian-glass rounded-xl px-4 py-2 flex flex-wrap items-center justify-center gap-4 max-w-[94vw]">
              {/* Camera Presets */}
              <div className="flex items-center gap-1">
                <span className="text-[11px] text-slate-500 mr-1.5 whitespace-nowrap">Camera</span>
                {(['orbital', 'top', 'core', 'horizon'] as const).map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => onChangeCameraPreset(preset)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium capitalize transition-colors whitespace-nowrap shrink-0 ${
                      cameraPreset === preset
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/40'
                        : 'text-slate-400 hover:text-slate-100 border border-transparent'
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>

              <span className="h-4 w-px bg-slate-800 hidden md:block" aria-hidden="true" />

              {/* Spatial Layers */}
              <div className="flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-slate-500 mr-1 shrink-0" />
                {(
                  [
                    ['trustBoundaries', 'Boundaries'],
                    ['dataPathways', 'Pathways'],
                    ['threatVectors', 'Threats'],
                    ['autoRotate', 'Orbit'],
                  ] as [keyof NexusLayerState, string][]
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => onToggleLayer(key)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      layers[key]
                        ? 'bg-slate-800 text-slate-100 border border-slate-600/60'
                        : 'text-slate-500 hover:text-slate-300 border border-transparent'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <span className="h-4 w-px bg-slate-800 hidden md:block" aria-hidden="true" />

              {/* Zen Mode */}
              <button
                type="button"
                onClick={onToggleZenMode}
                className="px-2.5 py-1 rounded-md text-xs font-medium text-slate-400 hover:text-cyan-300 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <EyeOff className="w-3.5 h-3.5" />
                <span>Zen View (H)</span>
              </button>
            </div>
          )}
        </div>
      )}

      {/* RADIAL ORBITAL MODULE SWITCHER OVERLAY */}
      {radialOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#04060A]/90 p-6"
          role="dialog"
          aria-modal="true"
          aria-label="TrustFabric Nexus Orbital Navigation"
        >
          <button
            type="button"
            onClick={() => onToggleRadial(false)}
            className="fixed top-6 right-6 obsidian-panel p-2.5 rounded-lg text-slate-300 hover:text-white hover:border-cyan-400/50 transition-colors"
            aria-label="Close Nexus Map"
          >
            <X className="w-5 h-5" />
          </button>

          <div className="w-full max-w-5xl flex flex-col items-center">
            <div className="text-center mb-6">
              <p className="text-xs font-mono-tech text-cyan-400 tracking-widest uppercase">
                TrustFabric Operating System
              </p>
              <h2 className="font-display text-2xl font-semibold text-slate-100 mt-1">
                Select Spatial Environment
              </h2>
            </div>

            {/* Desktop Radial Orbital Ring + Fallback Accessible Grid */}
            <div className="relative w-full max-w-[780px] h-[540px] hidden md:flex items-center justify-center">
              {/* Concentric Orbital Rings SVG */}
              <svg
                className="absolute inset-0 w-full h-full pointer-events-none"
                viewBox="0 0 780 540"
              >
                <circle
                  cx="390"
                  cy="270"
                  r="135"
                  fill="none"
                  stroke="rgba(56, 189, 248, 0.16)"
                  strokeWidth="1"
                  strokeDasharray="4 6"
                />
                <circle
                  cx="390"
                  cy="270"
                  r="235"
                  fill="none"
                  stroke="rgba(148, 163, 184, 0.14)"
                  strokeWidth="1"
                />
                <circle
                  cx="390"
                  cy="270"
                  r="62"
                  fill="rgba(8, 14, 26, 0.9)"
                  stroke="rgba(34, 211, 238, 0.45)"
                  strokeWidth="1.5"
                />
              </svg>

              {/* Center Nucleus Button -> Command Center */}
              <button
                type="button"
                onClick={() => {
                  onSelectModule('nexus');
                  onToggleRadial(false);
                }}
                className={`relative z-10 w-28 h-28 rounded-full flex flex-col items-center justify-center text-center transition-transform hover:scale-105 ${
                  activeModule === 'nexus'
                    ? 'bg-cyan-500/20 border border-cyan-300 text-cyan-100 shadow-lg shadow-cyan-500/20'
                    : 'bg-[#0B1220] border border-cyan-500/40 text-slate-200 hover:border-cyan-300'
                }`}
              >
                <Compass className="w-6 h-6 text-cyan-400 mb-1" />
                <span className="font-display text-xs font-semibold">Core Nexus</span>
              </button>

              {/* Outer 10 Orbital Module Nodes */}
              {MODULES.filter((m) => m.id !== 'nexus').map((mod, idx, arr) => {
                const angle = (idx / arr.length) * Math.PI * 2 - Math.PI / 2;
                const rx = 295;
                const ry = 212;
                const x = 390 + Math.cos(angle) * rx;
                const y = 270 + Math.sin(angle) * ry;
                const Icon = mod.icon;
                const isActive = activeModule === mod.id;

                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => {
                      onSelectModule(mod.id);
                      onToggleRadial(false);
                    }}
                    style={{
                      left: `${x}px`,
                      top: `${y}px`,
                      transform: 'translate(-50%, -50%)',
                    }}
                    className={`absolute w-44 px-3.5 py-2.5 rounded-xl text-left transition-all border ${
                      isActive
                        ? 'bg-cyan-950/90 border-cyan-400 text-white shadow-lg shadow-cyan-950/60'
                        : 'obsidian-glass hover:border-cyan-400/60 hover:bg-slate-900/95 text-slate-200'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          isActive ? 'text-cyan-300' : 'text-cyan-400/80'
                        }`}
                      />
                      <span className="font-display text-xs font-semibold truncate">
                        {mod.label}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 truncate">{mod.codeName}</p>
                  </button>
                );
              })}
            </div>

            {/* Compact Responsive Grid for Smaller Screens */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 w-full md:hidden max-h-[70vh] overflow-y-auto">
              {MODULES.map((mod) => {
                const Icon = mod.icon;
                const isActive = activeModule === mod.id;
                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => {
                      onSelectModule(mod.id);
                      onToggleRadial(false);
                    }}
                    className={`p-3.5 rounded-xl text-left border transition-colors ${
                      isActive
                        ? 'bg-cyan-950/80 border-cyan-400 text-white'
                        : 'obsidian-glass text-slate-200 hover:border-cyan-400/50'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4 text-cyan-400 shrink-0" />
                      <span className="font-display text-sm font-semibold">{mod.label}</span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{mod.description}</p>
                  </button>
                );
              })}
            </div>

            <div className="mt-4 flex items-center gap-4 text-xs text-slate-500">
              <span>Press M to toggle map</span>
              <span aria-hidden="true">·</span>
              <span>Press H for Zen Viewport</span>
              <span aria-hidden="true">·</span>
              <span>Drag 3D Space to Orbit</span>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
