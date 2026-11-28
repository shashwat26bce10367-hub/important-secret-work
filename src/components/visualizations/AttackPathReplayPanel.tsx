import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  SkipBack,
  SkipForward,
} from 'lucide-react';
import type { AttackSimulationRunOut } from '../../types/api';
import { buildAttackPathModel } from '../../services/commandCenterData';

interface AttackPathReplayPanelProps {
  runs: AttackSimulationRunOut[];
  activeRun: AttackSimulationRunOut | null;
  onSelectRun: (run: AttackSimulationRunOut) => void;
  onReplayStepChange?: (stepIndex: number) => void;
}

const SPEED_OPTIONS = [0.5, 1, 2] as const;

export const AttackPathReplayPanel: React.FC<AttackPathReplayPanelProps> = ({
  runs,
  activeRun,
  onSelectRun,
  onReplayStepChange,
}) => {
  const selectedRun = activeRun ?? runs[0] ?? null;
  const pathModel = useMemo(
    () => (selectedRun ? buildAttackPathModel(selectedRun) : null),
    [selectedRun]
  );

  const [replayIndex, setReplayIndex] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [speed, setSpeed] = useState<(typeof SPEED_OPTIONS)[number]>(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  // Reset visual replay index when user switches completed runs (visual-only, zero backend calls)
  useEffect(() => {
    setIsPlaying(false);
    setReplayIndex(0);
    setSelectedNodeId(null);
  }, [selectedRun?.run_id]);

  useEffect(() => {
    onReplayStepChange?.(replayIndex);
  }, [replayIndex, onReplayStepChange]);

  useEffect(() => {
    if (!isPlaying || !pathModel || pathModel.replaySteps.length === 0) return;
    const intervalMs = Math.round(1100 / speed);
    const timer = window.setInterval(() => {
      setReplayIndex((prev) => {
        if (prev >= pathModel.replaySteps.length - 1) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [isPlaying, speed, pathModel]);

  if (!selectedRun || !pathModel) {
    return (
      <div className="obsidian-panel rounded-xl p-5 text-center space-y-2 border border-slate-800">
        <p className="text-sm font-medium text-slate-200">
          No Completed Attack Simulation Selected
        </p>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Execute any of the 10 attack scenarios to inspect its chronological attack path,
          actual module activation states, and step-by-step replay timeline. Attack paths are never
          fabricated before a real simulation run completes.
        </p>
      </div>
    );
  }

  const totalSteps = pathModel.replaySteps.length;
  const currentStep = pathModel.replaySteps[Math.min(replayIndex, Math.max(0, totalSteps - 1))] ?? null;
  const inspectedNode =
    pathModel.nodes.find((n) => n.id === selectedNodeId) ??
    pathModel.nodes.find((n) => currentStep && n.module === currentStep.module && n.active) ??
    pathModel.nodes[0];

  return (
    <div className="space-y-4">
      {/* Run Selector & Visual-Only Replay Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span className="font-mono-tech text-violet-300">SYNTHETIC_DEMO_EVIDENCE</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono-tech text-slate-300">{pathModel.runId}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono-tech tabular-nums">{pathModel.durationMs}ms</span>
            <span aria-hidden="true">·</span>
            <span>Visual Replay Only (Read-Only)</span>
          </div>
          <h3 className="font-display text-sm font-semibold text-slate-100 mt-0.5 truncate">
            {pathModel.scenarioTitle}
          </h3>
        </div>

        {runs.length > 1 && (
          <select
            aria-label="Select completed attack run to replay"
            value={selectedRun.run_id}
            onChange={(e) => {
              const found = runs.find((r) => r.run_id === e.target.value);
              if (found) onSelectRun(found);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.scenario_id} · {r.run_id}
              </option>
            ))}
          </select>
        )}
      </div>

      {/* 9-Node Attack Progression Path (Strict NOT_TRIGGERED Visual Inactivity) */}
      <div>
        <div className="flex items-center justify-between text-[11px] text-slate-400 mb-2">
          <span className="font-medium text-slate-300">
            Attack Progression & Module Activation Map
          </span>
          <span>
            Active: {pathModel.nodes.filter((n) => n.active).length}/{pathModel.nodes.length} stages
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          {pathModel.nodes.map((node) => {
            const isCurrentModule = Boolean(
              currentStep && node.active && currentStep.module === node.module
            );
            const isSelected = inspectedNode?.id === node.id;
            const inactive = !node.active;

            return (
              <button
                key={node.id}
                type="button"
                onClick={() => setSelectedNodeId(node.id)}
                data-activation-status={node.activationStatus}
                data-active={node.active ? 'true' : 'false'}
                className={`text-left p-2.5 rounded-xl border transition-colors ${
                  inactive
                    ? 'bg-slate-950/45 border-slate-800/60 opacity-50 hover:opacity-75'
                    : isSelected || isCurrentModule
                    ? 'bg-cyan-950/55 border-cyan-400/70'
                    : 'bg-slate-900/75 border-slate-800 hover:border-slate-600'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech">
                  <span className={inactive ? 'text-slate-500' : 'text-cyan-300'}>
                    0{node.order}. {node.module.replace(/_/g, ' ')}
                  </span>
                  <span
                    className={
                      inactive
                        ? 'text-slate-500'
                        : node.outcome === 'DENY' || node.kind === 'THREAT_DETECTION'
                        ? 'text-rose-300'
                        : 'text-emerald-300'
                    }
                  >
                    {inactive ? node.activationStatus : node.outcome}
                  </span>
                </div>
                <p
                  className={`text-xs font-medium mt-1 truncate ${
                    inactive ? 'text-slate-500' : 'text-slate-100'
                  }`}
                >
                  {node.label}
                </p>
                <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">{node.detail}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Synchronized Incident Timeline & Visual Replay Controls */}
      <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setIsPlaying(false);
                setReplayIndex(0);
              }}
              aria-label="Reset replay to start"
              className="p-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setIsPlaying(false);
                setReplayIndex((i) => Math.max(0, i - 1));
              }}
              disabled={replayIndex <= 0}
              aria-label="Step backward"
              className="p-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white disabled:opacity-40 transition-colors"
            >
              <SkipBack className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                if (replayIndex >= totalSteps - 1) {
                  setReplayIndex(0);
                }
                setIsPlaying((p) => !p);
              }}
              className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-100 hover:bg-cyan-500/30 transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{isPlaying ? 'Pause' : 'Replay'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setIsPlaying(false);
                setReplayIndex((i) => Math.min(totalSteps - 1, i + 1));
              }}
              disabled={replayIndex >= totalSteps - 1}
              aria-label="Step forward"
              className="p-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white disabled:opacity-40 transition-colors"
            >
              <SkipForward className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex items-center gap-2 text-[11px]">
            <span className="text-slate-400">Speed</span>
            <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
              {SPEED_OPTIONS.map((sp) => (
                <button
                  key={sp}
                  type="button"
                  onClick={() => setSpeed(sp)}
                  className={`px-2 py-0.5 rounded font-mono-tech text-[11px] transition-colors ${
                    speed === sp
                      ? 'bg-cyan-500/25 text-cyan-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {sp}x
                </button>
              ))}
            </div>
            <span className="font-mono-tech text-slate-300 tabular-nums ml-1">
              Step {totalSteps > 0 ? replayIndex + 1 : 0}/{totalSteps}
            </span>
          </div>
        </div>

        {/* Chronological Step Scrubber Strip */}
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {pathModel.replaySteps.map((st) => {
            const isActive = st.stepIndex === replayIndex;
            const isPast = st.stepIndex < replayIndex;
            const isNotTriggered = st.status === 'NOT_TRIGGERED';
            return (
              <React.Fragment key={`${st.stepIndex}-${st.label}`}>
                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setReplayIndex(st.stepIndex);
                  }}
                  className={`px-2.5 py-1.5 rounded-lg border text-left transition-colors shrink-0 ${
                    isActive
                      ? 'bg-cyan-950/70 border-cyan-400 text-cyan-100'
                      : isNotTriggered
                      ? 'bg-slate-950/50 border-slate-800/60 text-slate-500 opacity-55'
                      : isPast
                      ? 'bg-slate-900/90 border-slate-700 text-slate-200'
                      : 'bg-slate-900/45 border-slate-800 text-slate-400 hover:border-slate-600'
                  }`}
                >
                  <div className="text-[10px] font-mono-tech flex items-center gap-1.5 whitespace-nowrap">
                    <span>#{st.stepIndex + 1}</span>
                    <span>{st.module.replace(/_/g, ' ')}</span>
                    {st.isContainmentMarker && <span className="text-amber-300">CONTAIN</span>}
                    {st.isVerificationMarker && <span className="text-emerald-300">VERIFY</span>}
                  </div>
                  <div className="text-[11px] font-medium truncate max-w-[140px] mt-0.5">
                    {st.label}
                  </div>
                </button>
                {st.stepIndex < totalSteps - 1 && (
                  <ArrowRight className="w-3 h-3 text-slate-600 shrink-0" />
                )}
              </React.Fragment>
            );
          })}
        </div>

        {/* Current Event Detail Readout */}
        {currentStep && (
          <div className="p-3 rounded-lg bg-slate-900/75 border border-slate-800 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <div className="flex items-center gap-2">
                {currentStep.status === 'BLOCKED' || currentStep.status === 'DETECTED' ? (
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                )}
                <span className="font-medium text-slate-100">{currentStep.label}</span>
                <span className="text-slate-500" aria-hidden="true">
                  ·
                </span>
                <span className="font-mono-tech text-cyan-300">{currentStep.module}</span>
              </div>
              <span className="font-mono-tech text-slate-400 tabular-nums">
                {new Date(currentStep.timestamp).toISOString().slice(11, 23)} UTC
              </span>
            </div>
            <p className="text-xs text-slate-300">{currentStep.detail}</p>
            <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono-tech text-slate-400 pt-1">
              <span>Status: {currentStep.status}</span>
              {currentStep.decision && <span>Decision: {currentStep.decision}</span>}
              {currentStep.requestId && <span>Req: {currentStep.requestId}</span>}
              {currentStep.evidenceId && <span>Evidence: {currentStep.evidenceId}</span>}
            </div>
          </div>
        )}
      </div>

      {/* Selected Node Record References */}
      {inspectedNode && (
        <div className="p-3 rounded-xl bg-slate-900/60 border border-slate-800 text-xs space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-slate-200">
              Stage Detail · {inspectedNode.label}
            </span>
            <span className="font-mono-tech text-[11px] text-slate-400">
              {inspectedNode.activationStatus}
            </span>
          </div>
          <p className="text-slate-400">{inspectedNode.detail}</p>
          <p className="font-mono-tech text-[11px] text-slate-500">
            Records:{' '}
            {inspectedNode.recordIds.length > 0
              ? inspectedNode.recordIds.join(', ')
              : 'None recorded for this stage'}
          </p>
        </div>
      )}
    </div>
  );
};
