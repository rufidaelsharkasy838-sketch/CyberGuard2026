import React, { useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  Building2,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Mail,
  ShieldCheck,
  User,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../lib/api';
import { canAccessPage, getDefaultPathForRole, getPageFromPath } from '../lib/rbac';
import { supabaseConfigError } from '../lib/supabase';
import { CyberGuardLogo } from '../components/ui/CyberGuardLogo';
import { GlassCard } from '../components/ui/GlassCard';

interface AuthPageProps {
  mode: 'login' | 'register';
}

export const AuthPage: React.FC<AuthPageProps> = ({ mode }) => {
  const { user, isLoading, authError, clearAuthError, login, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [showPassword, setShowPassword] = useState(false);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [department, setDepartment] = useState('General');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [rateLimitCooldown, setRateLimitCooldown] = useState(0);

  useEffect(() => {
    setErrorMessage(null);
    setErrorCode(null);
    setSuccessMessage(null);
    setRateLimitCooldown(0);
  }, [mode]);

  useEffect(() => {
    if (rateLimitCooldown <= 0) return;
    const timer = window.setTimeout(() => {
      setRateLimitCooldown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [rateLimitCooldown]);

  if (!isLoading && user) {
    const requestedFrom = (location.state as { from?: string } | null)?.from;
    if (requestedFrom && requestedFrom !== '/login' && requestedFrom !== '/register') {
      const targetPage = getPageFromPath(requestedFrom);
      if (canAccessPage(user.role, targetPage)) {
        return <Navigate to={requestedFrom} replace />;
      }
    }
    return <Navigate to={getDefaultPathForRole(user.role)} replace />;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (rateLimitCooldown > 0) return;
    clearAuthError();
    setErrorMessage(null);
    setErrorCode(null);
    setSuccessMessage(null);
    setSubmitting(true);

    try {
      if (mode === 'login') {
        const authenticated = await login(email.trim(), password);
        const requestedFrom = (location.state as { from?: string } | null)?.from;
        if (requestedFrom && requestedFrom !== '/login' && requestedFrom !== '/register') {
          const targetPage = getPageFromPath(requestedFrom);
          if (canAccessPage(authenticated.role, targetPage)) {
            navigate(requestedFrom, { replace: true });
            return;
          }
        }
        navigate(getDefaultPathForRole(authenticated.role), { replace: true });
      } else {
        const result = await register({
          email: email.trim(),
          password,
          fullName: fullName.trim(),
          department: department.trim() || 'General',
        });

        if (result.requiresEmailConfirmation) {
          setSuccessMessage(
            `Account created for ${result.user.email} (${result.user.role}). Please confirm your email address, then sign in.`,
          );
          setPassword('');
        } else {
          navigate(getDefaultPathForRole(result.user.role), { replace: true });
        }
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorCode(err.code);
        setErrorMessage(err.message);
        if (err.code === 'EMAIL_RATE_LIMIT_EXCEEDED' || err.status === 429) {
          setRateLimitCooldown(30);
        }
      } else if (err instanceof Error) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage('Authentication request failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const activeError = errorMessage || authError;
  const isEmailRateLimited =
    mode === 'register' && errorCode === 'EMAIL_RATE_LIMIT_EXCEEDED';

  return (
    <div className="min-h-screen cyber-grid-bg flex flex-col justify-center px-4 py-10 sm:px-6 lg:px-8">
      <div className="mx-auto w-full max-w-5xl grid grid-cols-1 gap-8 lg:grid-cols-12 items-stretch">
        {/* Left Brand Showcase */}
        <GlassCard className="lg:col-span-6 p-8 sm:p-10 flex flex-col justify-between relative overflow-hidden">
          <div
            className="pointer-events-none absolute -top-24 -right-24 h-64 w-64 rounded-full bg-gradient-to-br from-cyan-500/20 via-blue-600/15 to-violet-600/20 blur-3xl"
            aria-hidden="true"
          />

          <div>
            <CyberGuardLogo />
            <p className="mt-8 text-xs font-medium text-cyan-400">
              Zero-Trust Security Workspace · Supabase Auth & RBAC
            </p>
            <h1 className="mt-2 font-display text-3xl sm:text-4xl font-bold tracking-tight text-white">
              Unified Incident & Vulnerability Command
            </h1>
            <p className="mt-4 text-sm text-slate-300 leading-relaxed">
              CyberGuard brings real-time threat triage, CVE remediation tracking, and audit-ready access governance into one deep-navy operational workspace.
            </p>
          </div>

          <div className="mt-8 space-y-4 border-t border-slate-800/80 pt-6">
            <p className="text-xs font-medium text-slate-400">Role-Based Access Architecture</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="rounded-xl border border-slate-700/80 bg-slate-900/70 px-3 py-2.5 text-left">
                <p className="text-xs font-semibold text-white">Admin</p>
                <p className="text-[11px] text-slate-400 mt-0.5">Users, audit & executive</p>
              </div>
              <div className="rounded-xl border border-slate-700/80 bg-slate-900/70 px-3 py-2.5 text-left">
                <p className="text-xs font-semibold text-white">Analyst</p>
                <p className="text-[11px] text-slate-400 mt-0.5">SOC triage & CVEs</p>
              </div>
              <div className="rounded-xl border border-slate-700/80 bg-slate-900/70 px-3 py-2.5 text-left">
                <p className="text-xs font-semibold text-white">Employee</p>
                <p className="text-[11px] text-slate-400 mt-0.5">Report & track own cases</p>
              </div>
            </div>
          </div>
        </GlassCard>

        {/* Right Form Surface */}
        <GlassCard className="lg:col-span-6 p-8 sm:p-10 flex flex-col justify-center">
          <div className="mb-6 flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-2xl font-bold text-white">
                {mode === 'login' ? 'Sign in to CyberGuard' : 'Create Workspace Account'}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                {mode === 'login'
                  ? 'Sign in with your verified corporate credentials. Access is governed by your assigned role.'
                  : 'New self-registered accounts are provisioned with Employee access by default.'}
              </p>
            </div>
            <ShieldCheck className="h-7 w-7 text-cyan-400 shrink-0" aria-hidden="true" />
          </div>

          {supabaseConfigError && (
            <div
              role="status"
              className="mb-4 flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-3 text-xs text-amber-200"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" aria-hidden="true" />
              <span>
                {supabaseConfigError} Browser session persistence is paused while server-backed authentication remains active.
              </span>
            </div>
          )}

          {activeError && (
            <div
              role="alert"
              className={`mb-4 rounded-xl border px-3.5 py-3 text-xs ${
                isEmailRateLimited
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-100'
                  : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
              }`}
            >
              <div className="flex items-start gap-2.5">
                <AlertCircle
                  className={`h-4 w-4 shrink-0 mt-0.5 ${
                    isEmailRateLimited ? 'text-amber-400' : 'text-rose-400'
                  }`}
                  aria-hidden="true"
                />
                <div className="space-y-1.5">
                  <p>{activeError}</p>
                  {isEmailRateLimited && (
                    <p className="text-[11px] text-amber-200/90">
                      Wait for the verification email quota to reset{rateLimitCooldown > 0 ? ` (${rateLimitCooldown}s cooldown)` : ''}, ask an Administrator to provision your user directly in User Management, or{' '}
                      <button
                        type="button"
                        onClick={() => {
                          clearAuthError();
                          navigate('/login');
                        }}
                        className="font-semibold text-cyan-300 underline underline-offset-2 hover:text-cyan-200"
                      >
                        sign in with an existing account
                      </button>
                      .
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          {successMessage && (
            <div
              role="status"
              className="mb-4 flex items-start gap-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-3 text-xs text-emerald-200"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" aria-hidden="true" />
              <span>{successMessage}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div>
                  <label htmlFor="cg-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                    <input
                      id="cg-name"
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full rounded-xl border border-slate-700/80 bg-slate-950/70 py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
                      placeholder="Enter your full name"
                      required
                      minLength={2}
                      disabled={submitting}
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="cg-department" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Department
                  </label>
                  <div className="relative">
                    <Building2 className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                    <input
                      id="cg-department"
                      type="text"
                      value={department}
                      onChange={(e) => setDepartment(e.target.value)}
                      className="w-full rounded-xl border border-slate-700/80 bg-slate-950/70 py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
                      placeholder="Engineering, Finance, Operations..."
                      disabled={submitting}
                    />
                  </div>
                </div>
              </>
            )}

            <div>
              <label htmlFor="cg-email" className="block text-xs font-medium text-slate-300 mb-1.5">
                Corporate Email
              </label>
              <div className="relative">
                <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                <input
                  id="cg-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-xl border border-slate-700/80 bg-slate-950/70 py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
                  placeholder="name@company.io"
                  required
                  disabled={submitting}
                />
              </div>
            </div>

            <div>
              <label htmlFor="cg-password" className="block text-xs font-medium text-slate-300 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                <input
                  id="cg-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-xl border border-slate-700/80 bg-slate-950/70 py-2.5 pl-10 pr-10 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
                  placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter your password'}
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  disabled={submitting}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting || isLoading || rateLimitCooldown > 0}
              className="mt-2 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 via-cyan-500 to-blue-600 px-4 py-3 text-sm font-semibold text-white shadow-[0_0_24px_-4px_rgba(34,211,238,0.45)] hover:opacity-95 disabled:opacity-60 transition-opacity"
            >
              <span>
                {submitting
                  ? mode === 'login'
                    ? 'Signing in...'
                    : 'Creating account...'
                  : rateLimitCooldown > 0
                    ? `Please wait (${rateLimitCooldown}s)`
                    : mode === 'login'
                      ? 'Sign In'
                      : 'Create Employee Account'}
              </span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </form>

          <div className="mt-6 flex items-center justify-between border-t border-slate-800/80 pt-5 text-xs text-slate-400">
            <span>
              {mode === 'login' ? 'Need an employee account?' : 'Already have an account?'}
            </span>
            <button
              type="button"
              onClick={() => {
                clearAuthError();
                navigate(mode === 'login' ? '/register' : '/login');
              }}
              className="font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              {mode === 'login' ? 'Register Account' : 'Sign In Instead'}
            </button>
          </div>
        </GlassCard>
      </div>
    </div>
  );
};
