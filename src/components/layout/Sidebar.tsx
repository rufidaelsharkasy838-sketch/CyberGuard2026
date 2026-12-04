import React from 'react';
import {
  BarChart3,
  Bell,
  Bug,
  FileText,
  LayoutDashboard,
  LogOut,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { canAccessPage, getDefaultPageForRole } from '../../lib/rbac';
import { AuthUser, PageId } from '../../types/cyberguard';
import { CyberGuardLogo } from '../ui/CyberGuardLogo';

interface SidebarProps {
  currentUser: AuthUser;
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  onLogout: () => Promise<void>;
  loggingOut?: boolean;
  unreadNotifications: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

interface NavGroup {
  label: string;
  items: {
    id: PageId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
  }[];
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'CG';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentUser,
  activePage,
  onNavigate,
  onLogout,
  loggingOut = false,
  unreadNotifications,
  mobileOpen,
  onCloseMobile,
}) => {
  const allGroups: NavGroup[] = [
    {
      label: 'Dashboards',
      items: [
        { id: 'admin-dashboard', label: 'Dashboard', icon: LayoutDashboard },
        { id: 'analyst-dashboard', label: 'Security Analyst', icon: ShieldCheck },
        { id: 'employee-dashboard', label: 'Employee Portal', icon: UserCheck },
      ],
    },
    {
      label: 'Security Operations',
      items: [
        { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
        { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
        { id: 'analytics', label: 'Analytics', icon: BarChart3 },
      ],
    },
    {
      label: 'Governance & Alerts',
      items: [
        {
          id: 'notifications',
          label: 'Notifications',
          icon: Bell,
          badge: unreadNotifications > 0 ? unreadNotifications : undefined,
        },
        { id: 'users', label: 'User Management', icon: Users },
        { id: 'audit-logs', label: 'Audit Logs', icon: FileText },
      ],
    },
  ];

  const groups = allGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => canAccessPage(currentUser.role, item.id)),
    }))
    .filter((group) => group.items.length > 0);

  const handleSelect = (id: PageId) => {
    onNavigate(id);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex h-full flex-col bg-[#060C1A]/95 border-r border-slate-800/80 backdrop-blur-xl">
      <div className="flex items-center justify-between px-5 py-5 border-b border-slate-800/70">
        <button
          type="button"
          onClick={() => handleSelect(getDefaultPageForRole(currentUser.role))}
          className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-lg"
        >
          <CyberGuardLogo />
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden flex h-8 w-8 items-center justify-center rounded-lg border border-slate-700/70 text-slate-400 hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Main Navigation">
        {groups.map((group) => (
          <div key={group.label}>
            <p className="px-3 mb-2 text-[11px] font-medium text-slate-500 tracking-wide">
              {group.label}
            </p>
            <div className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelect(item.id)}
                    className={`group flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-all duration-150 whitespace-nowrap ${
                      isActive
                        ? 'bg-gradient-to-r from-blue-600/25 via-cyan-500/15 to-transparent text-white border border-cyan-400/30 shadow-[0_0_18px_-6px_rgba(34,211,238,0.45)]'
                        : 'text-slate-400 border border-transparent hover:bg-slate-800/50 hover:text-slate-100'
                    }`}
                  >
                    <span className="flex items-center gap-3 min-w-0">
                      <Icon
                        className={`h-4 w-4 shrink-0 transition-colors ${
                          isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300'
                        }`}
                      />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.badge !== undefined && (
                      <span className="font-mono text-[11px] font-semibold text-cyan-300 tabular-nums">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-800/70 p-4 space-y-2.5">
        <div className="flex items-center gap-3 rounded-xl bg-slate-900/70 border border-slate-800/80 px-3 py-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-blue-500/30 to-violet-500/30 border border-blue-400/30 text-xs font-semibold text-cyan-200">
            {getInitials(currentUser.fullName)}
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-xs font-semibold text-slate-100 truncate">{currentUser.fullName}</p>
            <p className="text-[11px] text-slate-400 truncate">
              {currentUser.role} · {currentUser.department}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void onLogout()}
          disabled={loggingOut}
          className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-800 bg-slate-900/60 px-3 py-2 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-200 disabled:opacity-50 transition-colors whitespace-nowrap"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{loggingOut ? 'Signing Out...' : 'Sign Out'}</span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 h-screen sticky top-0">{navContent}</aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 w-72 max-w-[85vw] h-full">{navContent}</div>
        </div>
      )}
    </>
  );
};
