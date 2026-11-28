import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, Mail, ShieldCheck, UserPlus, X } from 'lucide-react';

type AuthMode = 'signin' | 'register' | 'reset';

interface OperatorAuthModalProps {
  open: boolean;
  onClose: () => void;
  onEmailSignIn: (email: string, password: string) => Promise<void>;
  onEmailRegister: (email: string, password: string, displayName?: string) => Promise<void>;
  onGoogleSignIn: () => Promise<void>;
  onPasswordReset: (email: string) => Promise<void>;
  onOpenAdminKeyModal?: () => void;
}

export const OperatorAuthModal: React.FC<OperatorAuthModalProps> = ({
  open,
  onClose,
  onEmailSignIn,
  onEmailRegister,
  onGoogleSignIn,
  onPasswordReset,
  onOpenAdminKeyModal,
}) => {
  const [mode, setMode] = useState<AuthMode>('signin');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setPassword('');
      setConfirmPassword('');
      setShowPassword(false);
      setError(null);
      setNotice(null);
      setMode('signin');
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, busy, onClose]);

  if (!open) return null;

  const switchMode = (nextMode: AuthMode) => {
    setMode(nextMode);
    setError(null);
    setNotice(null);
    setPassword('');
    setConfirmPassword('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }

    if (mode === 'reset') {
      setBusy(true);
      try {
        await onPasswordReset(trimmedEmail);
        setNotice(
          'If an account exists for that email, a Firebase password reset link has been sent.'
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to send reset email.');
      } finally {
        setBusy(false);
      }
      return;
    }

    if (!password) {
      setError('Please enter your password.');
      return;
    }

    if (mode === 'register') {
      if (password.length < 8) {
        setError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setBusy(true);
    try {
      if (mode === 'signin') {
        await onEmailSignIn(trimmedEmail, password);
      } else {
        await onEmailRegister(trimmedEmail, password, displayName.trim() || undefined);
      }
      setPassword('');
      setConfirmPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleGoogle = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await onGoogleSignIn();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google Sign-In failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-auth-modal-title"
    >
      <div className="w-full max-w-md obsidian-glass rounded-2xl p-6 space-y-4 border border-cyan-500/40 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-[11px] font-mono-tech text-cyan-400 uppercase tracking-wider flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Firebase Operator Identity</span>
            </p>
            <h2
              id="operator-auth-modal-title"
              className="font-display text-lg font-semibold text-slate-100 mt-0.5"
            >
              {mode === 'signin'
                ? 'Sign In to TrustFabric Nexus'
                : mode === 'register'
                ? 'Create Operator Account'
                : 'Reset Operator Password'}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {mode === 'signin'
                ? 'Use your registered Firebase Email & Password or Google account.'
                : mode === 'register'
                ? 'Register a new Email & Password identity. Email verification is required for operator access.'
                : 'Enter your registered email address to receive a Firebase password reset link.'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            aria-label="Close sign-in dialog"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/80 disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Mode Tabs */}
        {mode !== 'reset' && (
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-slate-950/90 border border-slate-800">
            <button
              type="button"
              onClick={() => switchMode('signin')}
              disabled={busy}
              className={`py-1.5 px-3 rounded-lg text-xs font-medium transition-colors flex items-center justify-center gap-1.5 ${
                mode === 'signin'
                  ? 'bg-cyan-500/20 border border-cyan-400/50 text-cyan-100'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Email &amp; Password</span>
            </button>
            <button
              type="button"
              onClick={() => switchMode('register')}
              disabled={busy}
              className={`py-1.5 px-3 rounded-lg text-xs font-medium transition-colors flex items-center justify-center gap-1.5 ${
                mode === 'register'
                  ? 'bg-cyan-500/20 border border-cyan-400/50 text-cyan-100'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              <span>Create Account</span>
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3">
          {mode === 'register' && (
            <div>
              <label
                htmlFor="operator-auth-name"
                className="block text-[11px] text-slate-400 mb-1"
              >
                Display Name (Optional)
              </label>
              <input
                id="operator-auth-name"
                type="text"
                maxLength={120}
                autoComplete="name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Security Operator"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          )}

          <div>
            <label
              htmlFor="operator-auth-email"
              className="block text-[11px] text-slate-400 mb-1"
            >
              Email Address
            </label>
            <div className="relative">
              <Mail className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="operator-auth-email"
                type="email"
                required
                autoFocus
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@domain.com"
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          {mode !== 'reset' && (
            <div>
              <div className="flex items-center justify-between mb-1">
                <label
                  htmlFor="operator-auth-password"
                  className="block text-[11px] text-slate-400"
                >
                  Password
                </label>
                {mode === 'signin' && (
                  <button
                    type="button"
                    onClick={() => switchMode('reset')}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300"
                  >
                    Forgot password?
                  </button>
                )}
              </div>
              <div className="relative">
                <Lock className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="operator-auth-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'register' ? 'At least 8 characters' : 'Enter your password'}
                  className="w-full pl-9 pr-9 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          )}

          {mode === 'register' && (
            <div>
              <label
                htmlFor="operator-auth-confirm"
                className="block text-[11px] text-slate-400 mb-1"
              >
                Confirm Password
              </label>
              <input
                id="operator-auth-confirm"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={8}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your password"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          )}

          {error && (
            <p className="text-xs text-rose-300 bg-rose-950/40 border border-rose-500/35 rounded-lg px-3 py-2">
              {error}
            </p>
          )}

          {notice && (
            <p className="text-xs text-emerald-300 bg-emerald-950/35 border border-emerald-500/35 rounded-lg px-3 py-2">
              {notice}
            </p>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-50 transition-colors"
          >
            {busy
              ? mode === 'signin'
                ? 'Signing In...'
                : mode === 'register'
                ? 'Creating Account...'
                : 'Sending Reset Link...'
              : mode === 'signin'
              ? 'Sign In with Email & Password'
              : mode === 'register'
              ? 'Create Account & Send Verification'
              : 'Send Password Reset Email'}
          </button>

          {mode === 'reset' && (
            <button
              type="button"
              onClick={() => switchMode('signin')}
              disabled={busy}
              className="w-full py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-300 hover:text-white"
            >
              Back to Sign In
            </button>
          )}
        </form>

        {mode !== 'reset' && (
          <>
            <div className="flex items-center gap-3">
              <div className="h-px flex-1 bg-slate-800" />
              <span className="text-[10px] font-mono-tech uppercase text-slate-500">or</span>
              <div className="h-px flex-1 bg-slate-800" />
            </div>

            <button
              type="button"
              onClick={() => void handleGoogle()}
              disabled={busy}
              className="w-full py-2 px-4 rounded-lg bg-slate-900 border border-slate-700 text-xs font-medium text-slate-100 hover:bg-slate-800 disabled:opacity-50 transition-colors"
            >
              Continue with Google
            </button>

            {onOpenAdminKeyModal && (
              <div className="pt-1 text-center">
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenAdminKeyModal();
                  }}
                  disabled={busy}
                  className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300"
                >
                  <KeyRound className="w-3 h-3" />
                  <span>Unlock with backend Administrator Key instead</span>
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
