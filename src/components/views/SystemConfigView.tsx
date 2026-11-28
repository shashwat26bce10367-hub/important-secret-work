import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Database,
  KeyRound,
  Lock,
  Mail,
  RefreshCw,
  Server,
  Shield,
  Unlock,
} from 'lucide-react';
import {
  EnterpriseRole,
  HardeningControlStatusOut,
  HealthResponse,
  MfaStatusResponse,
  SecurityHardeningStatusOut,
} from '../../types/api';
import { trustfabricApi } from '../../services/api';
import { SystemConfigState } from '../../types/nexus';

interface SystemConfigViewProps {
  config: SystemConfigState;
  backendStatus: 'connecting' | 'connected' | 'offline';
  backendHealth: HealthResponse | null;
  adminAuthenticated: boolean;
  adminToken?: string | null;
  operatorEmail: string | null;
  operatorUid?: string | null;
  operatorEmailVerified?: boolean;
  operatorRole: 'admin' | 'user' | null;
  rbacRole?: EnterpriseRole | null;
  isReadOnlyOperator?: boolean;
  mfaStatus?: MfaStatusResponse | null;
  firestoreConnected: boolean;
  authError: string | null;
  verificationNotice?: string | null;
  verificationBusy?: boolean;
  onUpdateConfig: (next: SystemConfigState) => void;
  onSaveConfig: (next: SystemConfigState) => Promise<void>;
  onTestConnection: (apiBaseUrl: string) => Promise<void>;
  onAuthenticateAdmin: (adminKey: string) => Promise<void>;
  onLogoutAdmin: () => void;
  onSignInOperator: () => void | Promise<void>;
  onSignOutOperator: () => Promise<void>;
  onSendEmailVerification?: () => Promise<void>;
  onRefreshOperatorSession?: () => Promise<void>;
}

export const SystemConfigView: React.FC<SystemConfigViewProps> = ({
  config,
  backendStatus,
  backendHealth,
  adminAuthenticated,
  adminToken = null,
  operatorEmail,
  operatorUid = null,
  operatorEmailVerified = true,
  operatorRole,
  rbacRole = null,
  isReadOnlyOperator = false,
  mfaStatus = null,
  firestoreConnected,
  authError,
  verificationNotice = null,
  verificationBusy = false,
  onUpdateConfig,
  onSaveConfig,
  onTestConnection,
  onAuthenticateAdmin,
  onLogoutAdmin,
  onSignInOperator,
  onSignOutOperator,
  onSendEmailVerification,
  onRefreshOperatorSession,
}) => {
  const [savedNotice, setSavedNotice] = useState(false);
  const [copiedUid, setCopiedUid] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [testingConn, setTestingConn] = useState(false);
  const [connError, setConnError] = useState<string | null>(null);

  const [adminKeyInput, setAdminKeyInput] = useState('');
  const [adminLoading, setAdminLoading] = useState(false);
  const [adminError, setAdminError] = useState<string | null>(null);

  const [hardeningStatus, setHardeningStatus] =
    useState<SecurityHardeningStatusOut | null>(null);
  const [hardeningLoading, setHardeningLoading] = useState(false);
  const [hardeningError, setHardeningError] = useState<string | null>(null);

  const loadHardeningStatus = useCallback(async () => {
    if (!adminToken || backendStatus !== 'connected') {
      setHardeningStatus(null);
      return;
    }
    setHardeningLoading(true);
    setHardeningError(null);
    try {
      const data = await trustfabricApi.getSecurityHardeningStatus(
        config.apiBaseUrl,
        adminToken
      );
      setHardeningStatus(data);
    } catch (err) {
      setHardeningError(
        err instanceof Error ? err.message : 'Unable to fetch hardening diagnostics.'
      );
    } finally {
      setHardeningLoading(false);
    }
  }, [adminToken, backendStatus, config.apiBaseUrl]);

  useEffect(() => {
    void loadHardeningStatus();
  }, [loadHardeningStatus]);

  const statusTone = (status: HardeningControlStatusOut): string => {
    switch (status) {
      case 'OPERATIONAL':
        return 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300';
      case 'DEGRADED':
        return 'bg-amber-500/15 border-amber-500/40 text-amber-300';
      case 'UNCONFIGURED':
        return 'bg-slate-800/80 border-slate-600/60 text-slate-300';
      case 'BLOCKED':
        return 'bg-orange-500/15 border-orange-500/40 text-orange-300';
      case 'CRITICAL':
        return 'bg-rose-500/15 border-rose-500/40 text-rose-300';
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveError(null);
    try {
      await onSaveConfig(config);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 2400);
    } catch (err) {
      setSaveError(
        err instanceof Error ? err.message : 'Unable to save configuration.'
      );
    }
  };

  const handleTest = async () => {
    setTestingConn(true);
    setConnError(null);
    try {
      await onTestConnection(config.apiBaseUrl);
    } catch (err) {
      setConnError(err instanceof Error ? err.message : 'Unable to reach Security Gateway.');
    } finally {
      setTestingConn(false);
    }
  };

  const handleAdminUnlock = async () => {
    if (!adminKeyInput.trim()) return;
    setAdminLoading(true);
    setAdminError(null);
    try {
      await onAuthenticateAdmin(adminKeyInput.trim());
      setAdminKeyInput('');
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : 'Administrator authentication failed.');
    } finally {
      setAdminLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-8 px-6 overflow-y-auto">
      <div className="max-w-6xl mx-auto space-y-5">
        {/* Header */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-mono-tech text-slate-400 uppercase tracking-wider">
              OS Control Plane · Infrastructure & Policy Guardrails
            </p>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              System Configuration
            </h1>
          </div>

          {savedNotice && (
            <span className="text-xs font-medium text-emerald-400 flex items-center gap-1.5">
              <Check className="w-4 h-4" />
              <span>Configuration applied to TrustFabric Core</span>
            </span>
          )}
        </div>

        <form onSubmit={handleSave} className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left Column: Backend Engine & Admin Session */}
          <div className="lg:col-span-6 space-y-5">
            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                <div className="flex items-center gap-2">
                  <Server className="w-4 h-4 text-cyan-400" />
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Node.js Security Gateway & Cloud Bridge
                  </h2>
                </div>
                <span
                  className={`font-mono-tech text-[11px] uppercase ${
                    backendStatus === 'connected'
                      ? 'text-emerald-400'
                      : backendStatus === 'connecting'
                      ? 'text-cyan-300'
                      : 'text-rose-400'
                  }`}
                >
                  {backendStatus}
                </span>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">Execution Mode</label>
                <div className="grid grid-cols-2 gap-2">
                  {(['simulated', 'fastapi-bridge'] as const).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => onUpdateConfig({ ...config, backendMode: mode })}
                      className={`py-2 px-3 rounded-lg text-xs font-medium border transition-colors ${
                        config.backendMode === mode
                          ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-200'
                          : 'bg-slate-950/70 border-slate-800 text-slate-400'
                      }`}
                    >
                      {mode === 'simulated' ? 'Disconnected (Read-Only)' : 'Live Node.js Gateway'}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">
                  Security Gateway Base URL (Empty = Same-Origin /api/v1)
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={config.apiBaseUrl}
                    placeholder="/api/v1 (same-origin)"
                    onChange={(e) => onUpdateConfig({ ...config, apiBaseUrl: e.target.value })}
                    className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                  <button
                    type="button"
                    onClick={handleTest}
                    disabled={testingConn}
                    className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${testingConn ? 'animate-spin' : ''}`} />
                    <span>Test /health</span>
                  </button>
                </div>
                {backendHealth && (
                  <div className="mt-2 space-y-1">
                    <p className="font-mono-tech text-[11px] text-emerald-300">
                      {backendHealth.application_name} · v{backendHealth.api_version} · DB:{' '}
                      {backendHealth.database_status} ({backendHealth.environment})
                    </p>
                    <p className="font-mono-tech text-[10px] text-slate-400">
                      Persistence: {backendHealth.persistence_status ?? 'PROCESS_LOCAL_RAM'} · Autonomous Durable:{' '}
                      {backendHealth.autonomous_durable_persistence ? 'YES' : 'NO (Starter Tier RAM)'} · MFA:{' '}
                      {mfaStatus?.status ?? backendHealth.mfa_readiness?.status ?? backendHealth.mfa_status ?? 'NOT_CONFIGURED'}
                    </p>
                  </div>
                )}
                {connError && <p className="mt-2 text-xs text-rose-300">{connError}</p>}
              </div>

              {/* Firebase Operator Auth & Cloud Firestore Status */}
              <div className="pt-3 border-t border-slate-800/80 space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">Firebase Operator Identity</span>
                  <span
                    className={`font-mono-tech text-[11px] uppercase ${
                      firestoreConnected ? 'text-emerald-400' : 'text-amber-300'
                    }`}
                  >
                    Firestore: {firestoreConnected ? 'Reachable' : 'Standby'}
                  </span>
                </div>
                {operatorEmail ? (
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2 p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 text-xs">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <p className="text-slate-100 truncate font-medium">{operatorEmail}</p>
                          <span
                            className={`font-mono-tech text-[10px] uppercase ${
                              operatorEmailVerified ? 'text-emerald-400' : 'text-amber-300'
                            }`}
                          >
                            {operatorEmailVerified ? 'Email Verified' : 'Email Unverified'}
                          </span>
                        </div>
                        <p className="font-mono-tech text-[10px] text-cyan-300 uppercase">
                          Server-Verified RBAC Role: {rbacRole ?? (operatorRole === 'admin' ? 'SUPER_ADMIN' : 'VIEWER')}
                          {isReadOnlyOperator ? ' · READ-ONLY' : ''}
                        </p>
                        {operatorUid && (
                          <div className="flex items-center gap-1.5 font-mono-tech text-[10px] text-slate-400">
                            <span className="truncate">UID: {operatorUid}</span>
                            <button
                              type="button"
                              onClick={() => {
                                if (typeof navigator !== 'undefined' && navigator.clipboard) {
                                  void navigator.clipboard.writeText(operatorUid).then(() => {
                                    setCopiedUid(true);
                                    window.setTimeout(() => setCopiedUid(false), 1800);
                                  });
                                }
                              }}
                              className="text-slate-400 hover:text-cyan-300 shrink-0 inline-flex items-center gap-0.5"
                              title="Copy Firebase UID"
                            >
                              {copiedUid ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </button>
                          </div>
                        )}
                        <p className="font-mono-tech text-[10px] text-amber-300/90">
                          MFA: {mfaStatus?.status ?? 'NOT_CONFIGURED'} (Identity Platform required)
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => void onSignOutOperator()}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:text-white shrink-0"
                      >
                        Sign Out
                      </button>
                    </div>

                    {!operatorEmailVerified && (
                      <div className="p-3 rounded-xl bg-amber-950/35 border border-amber-500/35 space-y-2 text-xs">
                        <p className="text-amber-200 leading-relaxed">
                          Your Email/Password account is signed in, but Firebase has not verified this email address yet.
                          Verify your email to enable Cloud Firestore sync and elevated operator roles.
                        </p>
                        <div className="flex flex-wrap items-center gap-2">
                          {onSendEmailVerification && (
                            <button
                              type="button"
                              disabled={verificationBusy}
                              onClick={() => void onSendEmailVerification()}
                              className="px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-400/50 text-amber-100 hover:bg-amber-500/30 disabled:opacity-50 inline-flex items-center gap-1.5"
                            >
                              <Mail className="w-3.5 h-3.5" />
                              <span>{verificationBusy ? 'Working...' : 'Send Verification Email'}</span>
                            </button>
                          )}
                          {onRefreshOperatorSession && (
                            <button
                              type="button"
                              disabled={verificationBusy}
                              onClick={() => void onRefreshOperatorSession()}
                              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 hover:bg-slate-800 disabled:opacity-50 inline-flex items-center gap-1.5"
                            >
                              <RefreshCw className={`w-3.5 h-3.5 ${verificationBusy ? 'animate-spin' : ''}`} />
                              <span>I Verified — Refresh Session</span>
                            </button>
                          )}
                        </div>
                        {verificationNotice && (
                          <p className="text-[11px] text-emerald-300">{verificationNotice}</p>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center justify-between gap-2 p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 text-xs">
                    <span className="text-slate-400">
                      Sign in with Email &amp; Password or Google to verify your operator role &amp; sync Cloud Firestore.
                    </span>
                    <button
                      type="button"
                      onClick={() => void onSignInOperator()}
                      className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 shrink-0"
                    >
                      Operator Sign-In
                    </button>
                  </div>
                )}
                {authError && <p className="text-xs text-rose-300">{authError}</p>}
                {saveError && <p className="text-xs text-rose-300">{saveError}</p>}
              </div>
            </div>

            {/* Administrator Authorization Session */}
            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                <div className="flex items-center gap-2">
                  {adminAuthenticated ? (
                    <Unlock className="w-4 h-4 text-emerald-400" />
                  ) : (
                    <Lock className="w-4 h-4 text-amber-300" />
                  )}
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Administrator Authorization Session
                  </h2>
                </div>
                <span
                  className={`font-mono-tech text-[11px] uppercase ${
                    adminAuthenticated ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {adminAuthenticated ? 'Unlocked (In-Memory)' : 'Read-Only'}
                </span>
              </div>

              <p className="text-xs text-slate-400">
                Required for privileged mutations (registering agents, issuing/revoking credentials,
                assigning permissions, classifying resources, or editing policies). Tokens remain in
                memory only and are never written to localStorage.
              </p>

              {adminAuthenticated ? (
                <div className="flex items-center justify-between gap-3 p-3 rounded-xl bg-emerald-950/35 border border-emerald-500/35 text-xs">
                  <span className="text-emerald-200">
                    Administrator bearer session active.
                  </span>
                  <button
                    type="button"
                    onClick={onLogoutAdmin}
                    className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:text-white"
                  >
                    Lock Session
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex items-center gap-2">
                    <input
                      type="password"
                      value={adminKeyInput}
                      onChange={(e) => setAdminKeyInput(e.target.value)}
                      placeholder="Enter TRUSTFABRIC_ADMIN_KEY"
                      className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                    />
                    <button
                      type="button"
                      onClick={handleAdminUnlock}
                      disabled={adminLoading || !adminKeyInput.trim()}
                      className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50 whitespace-nowrap"
                    >
                      {adminLoading ? 'Verifying...' : 'Unlock Admin'}
                    </button>
                  </div>
                  {adminError && <p className="text-xs text-rose-300">{adminError}</p>}
                </div>
              )}
            </div>

            <div className="obsidian-glass rounded-2xl p-5 space-y-4">
              <div className="flex items-center gap-2 pb-3 border-b border-slate-800/80">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <h2 className="font-display text-base font-semibold text-slate-100">
                  Identity, Delegation & Evidence Retention
                </h2>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1.5">
                    Ed25519 Key Rotation (Hours)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={168}
                    value={config.ed25519RotationHours}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        ed25519RotationHours: Number(e.target.value) || 12,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1.5">
                    Max Delegation Depth
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={6}
                    value={config.maxDelegationDepth}
                    onChange={(e) =>
                      onUpdateConfig({
                        ...config,
                        maxDelegationDepth: Number(e.target.value) || 3,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Right Column: Enterprise Integrations & Save */}
          <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 flex flex-col justify-between">
            <div>
              <div className="pb-3 border-b border-slate-800/80">
                <div className="flex items-center gap-2">
                  <Database className="w-4 h-4 text-violet-400" />
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Enterprise Systems & Identity Providers
                  </h2>
                </div>
                <p className="text-[11px] text-slate-400 mt-1">
                  Profile inventory metadata only — no live external SCIM/OAuth connector is wired in this runtime.
                </p>
              </div>

              <div className="mt-4 space-y-2.5">
                {config.integrations.map((item) => (
                  <div
                    key={item.id}
                    className="p-3.5 rounded-xl bg-slate-900/65 border border-slate-800 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-semibold text-slate-100">{item.name}</span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-400">{item.category}</span>
                      </div>
                      <p className="font-mono-tech text-[11px] text-slate-400 mt-1 truncate">
                        {item.endpoint}
                      </p>
                    </div>
                    <span className="px-3 py-1.5 rounded-lg text-[11px] font-mono-tech border bg-slate-950 border-slate-700 text-slate-300 shrink-0">
                      Metadata Only · No Live Link
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Shield className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Changes propagate immediately across active policy gates.</span>
              </div>
              <button
                type="submit"
                className="px-5 py-2.5 rounded-xl bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0"
              >
                Save Configuration
              </button>
            </div>
          </div>
        </form>

        {/* Enterprise Security Hardening & Live Production Readiness Panel */}
        <section className="obsidian-glass rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
            <div className="flex items-center gap-2.5">
              <Activity className="w-4 h-4 text-cyan-400" />
              <div>
                <h2 className="font-display text-base font-semibold text-slate-100">
                  Enterprise Security Hardening &amp; Production Readiness
                </h2>
                <p className="text-[11px] text-slate-400">
                  Live backend control plane status — unconfigured external services (Redis, Cloud KMS, Identity Platform MFA, Docker Sandbox) are reported honestly.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              {hardeningStatus && (
                <span
                  className={`px-2.5 py-1 rounded-lg border font-mono-tech text-[11px] uppercase ${statusTone(
                    hardeningStatus.overall_status
                  )}`}
                >
                  Overall: {hardeningStatus.overall_status}
                </span>
              )}
              <button
                type="button"
                onClick={() => void loadHardeningStatus()}
                disabled={hardeningLoading || !adminToken}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${hardeningLoading ? 'animate-spin' : ''}`} />
                <span>Refresh Status</span>
              </button>
            </div>
          </div>

          {!adminToken ? (
            <div className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 text-xs text-slate-400 flex items-center gap-2.5">
              <Lock className="w-4 h-4 text-amber-300 shrink-0" />
              <span>
                Sign in with Firebase or unlock an administrator session to inspect live security hardening controls and SIEM telemetry counters.
              </span>
            </div>
          ) : hardeningError ? (
            <div className="p-4 rounded-xl bg-rose-950/35 border border-rose-500/40 text-xs text-rose-200">
              {hardeningError}
            </div>
          ) : !hardeningStatus ? (
            <div className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 text-xs text-slate-400">
              Loading live enterprise hardening diagnostics...
            </div>
          ) : (
            <div className="space-y-4">
              {!hardeningStatus.controls.privileged_mfa.active && (
                <div className="p-3.5 rounded-xl bg-amber-950/35 border border-amber-500/40 flex items-start gap-2.5 text-xs text-amber-200">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold text-amber-100">
                      Privileged MFA Enforcement Not Active ({hardeningStatus.controls.privileged_mfa.mode.toUpperCase()})
                    </p>
                    <p className="text-amber-200/85 mt-0.5">
                      {hardeningStatus.controls.privileged_mfa.disclaimer}
                    </p>
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                {Object.values(hardeningStatus.controls).map((ctrl) => (
                  <div
                    key={ctrl.id}
                    className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800/90 flex flex-col justify-between gap-2"
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <h3 className="text-xs font-semibold text-slate-100 leading-snug">
                          {ctrl.label}
                        </h3>
                        <span
                          className={`px-2 py-0.5 rounded border font-mono-tech text-[10px] uppercase shrink-0 ${statusTone(
                            ctrl.status
                          )}`}
                        >
                          {ctrl.status}
                        </span>
                      </div>
                      <p className="font-mono-tech text-[10px] text-cyan-300/90 break-all">
                        Mode: {ctrl.mode}
                      </p>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {ctrl.disclaimer}
                    </p>
                  </div>
                ))}
              </div>

              {/* SIEM Telemetry Counters */}
              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5 pt-2 border-t border-slate-800/80">
                {[
                  { label: 'SIEM Events', value: hardeningStatus.telemetry.total_events },
                  { label: 'Critical Alerts', value: hardeningStatus.telemetry.critical_count },
                  { label: 'Failed Auths', value: hardeningStatus.telemetry.failed_auth_count },
                  { label: 'Replay Blocks', value: hardeningStatus.telemetry.replay_attempt_count },
                  { label: 'SSRF Blocks', value: hardeningStatus.telemetry.ssrf_detection_count },
                  { label: 'Tool Denials', value: hardeningStatus.telemetry.tool_execution_denial_count },
                ].map((kpi) => (
                  <div
                    key={kpi.label}
                    className="p-2.5 rounded-lg bg-slate-900/75 border border-slate-800 text-center"
                  >
                    <p className="font-mono-tech text-base font-semibold text-slate-100">
                      {kpi.value}
                    </p>
                    <p className="text-[10px] text-slate-400 uppercase tracking-wider mt-0.5">
                      {kpi.label}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
