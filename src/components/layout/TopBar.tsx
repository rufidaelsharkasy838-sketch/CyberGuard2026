import React from 'react';
import { Bell, LogOut, Menu, Plus } from 'lucide-react';
import { AuthUser, PageId } from '../../types/cyberguard';

interface TopBarProps {
  currentUser: AuthUser;
  activePage: PageId;
  pageTitle: string;
  sectionLabel: string;
  unreadNotifications: number;
  loggingOut?: boolean;
  onOpenMobileMenu: () => void;
  onNavigate: (page: PageId) => void;
  onOpenReportModal: () => void;
  onLogout: () => Promise<void>;
}

export const TopBar: React.FC<TopBarProps> = ({
  currentUser,
  activePage,
  pageTitle,
  sectionLabel,
  unreadNotifications,
  loggingOut = false,
  onOpenMobileMenu,
  onNavigate,
  onOpenReportModal,
  onLogout,
}) => {
  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-slate-800/80 bg-[#060B18]/85 px-4 sm:px-6 lg:px-8 backdrop-blur-xl">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-700/70 bg-slate-900/60 text-slate-300 hover:border-cyan-400/40 hover:text-white transition-colors"
        >
          <Menu className="h-4 w-4" />
        </button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
          <span className="hidden sm:inline text-slate-500 whitespace-nowrap">{sectionLabel}</span>
          <span className="hidden sm:inline text-slate-700" aria-hidden="true">
            /
          </span>
          <span className="font-display font-semibold text-white truncate">{pageTitle}</span>
        </nav>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        <span className="hidden md:inline text-xs text-slate-400 whitespace-nowrap shrink-0">
          {currentUser.role}
        </span>

        <button
          type="button"
          onClick={() => onNavigate('notifications')}
          aria-label={`View notifications (${unreadNotifications} unread)`}
          className={`relative flex h-9 items-center gap-2 rounded-lg border px-3 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
            activePage === 'notifications'
              ? 'border-cyan-400/40 bg-cyan-500/15 text-cyan-200'
              : 'border-slate-700/70 bg-slate-900/60 text-slate-300 hover:border-cyan-400/35 hover:text-white'
          }`}
        >
          <Bell className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="hidden sm:inline">Alerts</span>
          {unreadNotifications > 0 && (
            <span className="font-mono text-cyan-300 tabular-nums">{unreadNotifications}</span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenReportModal}
          className="inline-flex h-9 items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 px-3.5 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all whitespace-nowrap shrink-0"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Report Incident</span>
        </button>

        <button
          type="button"
          onClick={() => void onLogout()}
          disabled={loggingOut}
          aria-label="Sign out"
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700/70 bg-slate-900/60 px-3 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-200 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="hidden sm:inline">{loggingOut ? 'Signing Out...' : 'Sign Out'}</span>
        </button>
      </div>
    </header>
  );
};
