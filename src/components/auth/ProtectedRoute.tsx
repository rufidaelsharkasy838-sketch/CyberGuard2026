import React from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { getDefaultPathForRole } from '../../lib/rbac';
import { UserRole } from '../../types/cyberguard';
import { CyberGuardLogo } from '../ui/CyberGuardLogo';
import { GlassCard } from '../ui/GlassCard';

interface ProtectedRouteProps {
  allowedRoles?: UserRole[];
  children: React.ReactNode;
}

export const ProtectedRoute: React.FC<ProtectedRouteProps> = ({ allowedRoles, children }) => {
  const { user, isLoading } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  if (isLoading) {
    return (
      <div className="min-h-screen cyber-grid-bg flex flex-col items-center justify-center px-4 text-slate-100">
        <GlassCard className="w-full max-w-sm p-8 text-center">
          <div className="flex justify-center">
            <CyberGuardLogo />
          </div>
          <div className="mt-6 flex items-center justify-center gap-3 text-sm text-slate-300">
            <span
              className="h-4 w-4 rounded-full border-2 border-cyan-400 border-t-transparent animate-spin"
              aria-hidden="true"
            />
            <span>Verifying authenticated session...</span>
          </div>
        </GlassCard>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  if (allowedRoles && !allowedRoles.includes(user.role)) {
    const fallbackPath = getDefaultPathForRole(user.role);
    return (
      <div className="min-h-[60vh] flex items-center justify-center px-4 py-12">
        <GlassCard className="w-full max-w-lg p-8 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-400">
            <ShieldAlert className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="mt-5 font-display text-xl font-bold text-white">
            Access Restricted
          </h1>
          <p className="mt-2 text-sm text-slate-300">
            Your signed-in role (<span className="font-semibold text-cyan-300">{user.role}</span>)
            does not have permission to access this workspace section.
          </p>
          <p className="mt-1 font-mono text-xs text-slate-500">
            Required role: {allowedRoles.join(' or ')}
          </p>
          <div className="mt-6 flex justify-center">
            <button
              type="button"
              onClick={() => navigate(fallbackPath, { replace: true })}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-5 py-2.5 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Return to My Workspace
            </button>
          </div>
        </GlassCard>
      </div>
    );
  }

  return <>{children}</>;
};
