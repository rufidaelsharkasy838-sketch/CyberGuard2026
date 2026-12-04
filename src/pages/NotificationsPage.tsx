import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowUpRight,
  Bell,
  Check,
  CheckCheck,
  CheckCircle2,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../lib/api';
import { canAccessPage } from '../lib/rbac';
import {
  NotificationCategory,
  NotificationItem,
  NotificationMetaResponse,
  NotificationsListResponse,
  NotificationSummary,
  PageId,
  Severity,
  UserRole,
} from '../types/cyberguard';
import { GlassCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { Pagination } from '../components/ui/Pagination';
import { SeverityText } from '../components/ui/SemanticStatus';
import { SlideOverDrawer } from '../components/ui/SlideOverDrawer';

interface NotificationsPageProps {
  onNavigate: (page: PageId) => void;
  refreshTrigger?: number;
  onUnreadCountChange?: (unreadCount: number) => void;
  onNotificationsChanged?: () => void;
}

const PAGE_SIZE = 6;

const DEFAULT_SUMMARY: NotificationSummary = {
  total: 0,
  unreadCount: 0,
  readCount: 0,
  criticalUnreadCount: 0,
};

export const NotificationsPage: React.FC<NotificationsPageProps> = ({
  onNavigate,
  refreshTrigger = 0,
  onUnreadCountChange,
  onNotificationsChanged,
}) => {
  const { user, authorizedFetch } = useAuth();
  const canDispatchByRole = user?.role === 'Admin' || user?.role === 'Security Analyst';

  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [summary, setSummary] = useState<NotificationSummary>(DEFAULT_SUMMARY);
  const [meta, setMeta] = useState<NotificationMetaResponse | null>(null);

  const [filter, setFilter] = useState<'all' | 'unread' | 'read'>('all');
  const [categoryFilter, setCategoryFilter] = useState<'All' | NotificationCategory>('All');
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [totalItems, setTotalItems] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [markingId, setMarkingId] = useState<string | null>(null);
  const [markingAll, setMarkingAll] = useState(false);

  // Dispatch Alert Drawer State (Admin & Security Analyst only)
  const [dispatchOpen, setDispatchOpen] = useState(false);
  const [dispatchTitle, setDispatchTitle] = useState('');
  const [dispatchDescription, setDispatchDescription] = useState('');
  const [dispatchSeverity, setDispatchSeverity] = useState<Severity>('High');
  const [dispatchCategory, setDispatchCategory] = useState<NotificationCategory>('Threat Alert');
  const [dispatchTargetResource, setDispatchTargetResource] = useState('incidents');
  const [dispatchRoles, setDispatchRoles] = useState<UserRole[]>(['Security Analyst']);
  const [dispatchRecipientIds, setDispatchRecipientIds] = useState<string[]>([]);
  const [dispatching, setDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState<string | null>(null);

  const fetchNotifications = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        filter,
        category: categoryFilter,
        severity: severityFilter,
        page: String(page),
        limit: String(PAGE_SIZE),
      });
      if (search.trim()) {
        params.set('search', search.trim());
      }

      const data = await authorizedFetch<NotificationsListResponse>(
        `/notifications?${params.toString()}`,
      );
      setNotifications(Array.isArray(data?.notifications) ? data.notifications : []);
      setTotalItems(data?.pagination?.total ?? 0);
      if (data?.summary) {
        setSummary(data.summary);
        onUnreadCountChange?.(data.summary.unreadCount);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load notifications.');
    } finally {
      setLoading(false);
    }
  }, [
    authorizedFetch,
    categoryFilter,
    filter,
    onUnreadCountChange,
    page,
    search,
    severityFilter,
  ]);

  useEffect(() => {
    void fetchNotifications();
  }, [fetchNotifications, refreshTrigger]);

  useEffect(() => {
    if (!canDispatchByRole) {
      setMeta(null);
      return;
    }
    let active = true;
    authorizedFetch<NotificationMetaResponse>('/notifications/meta')
      .then((res) => {
        if (!active) return;
        setMeta(res);
        if (Array.isArray(res?.allowedCategories) && res.allowedCategories.length > 0) {
          setDispatchCategory(res.allowedCategories[0]);
        }
        if (Array.isArray(res?.allowedRoles) && res.allowedRoles.length > 0) {
          setDispatchRoles(
            res.allowedRoles.includes('Security Analyst')
              ? ['Security Analyst']
              : [res.allowedRoles[0]],
          );
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [authorizedFetch, canDispatchByRole]);

  const handleMarkRead = async (item: NotificationItem) => {
    setMarkingId(item.id);
    setError(null);
    try {
      const res = await authorizedFetch<{
        notification: NotificationItem;
        summary?: NotificationSummary;
      }>(`/notifications/${item.id}/read`, {
        method: 'PATCH',
        body: { isRead: true },
      });

      const updated = res.notification;
      setNotifications((prev) => {
        const next = prev.map((n) => (n.id === item.id ? updated : n));
        return filter === 'unread' ? next.filter((n) => !n.read) : next;
      });

      if (res.summary) {
        setSummary(res.summary);
        onUnreadCountChange?.(res.summary.unreadCount);
      } else {
        setSummary((prev) => {
          const nextUnread = Math.max(0, prev.unreadCount - 1);
          onUnreadCountChange?.(nextUnread);
          return {
            ...prev,
            unreadCount: nextUnread,
            readCount: prev.readCount + 1,
          };
        });
      }

      setFeedback(`Marked "${item.title}" as read.`);
      onNotificationsChanged?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to mark notification as read.');
    } finally {
      setMarkingId(null);
    }
  };

  const handleMarkAllRead = async () => {
    if (summary.unreadCount === 0) return;
    setMarkingAll(true);
    setError(null);
    try {
      const res = await authorizedFetch<{
        updatedCount: number;
        summary?: NotificationSummary;
      }>('/notifications/read-all', {
        method: 'PATCH',
      });

      if (res.summary) {
        setSummary(res.summary);
        onUnreadCountChange?.(res.summary.unreadCount);
      }

      setFeedback(
        res.updatedCount > 0
          ? `Marked ${res.updatedCount} unread notification(s) as read.`
          : 'All notifications are already marked as read.',
      );
      onNotificationsChanged?.();
      await fetchNotifications();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to mark all notifications as read.');
    } finally {
      setMarkingAll(false);
    }
  };

  const toggleRoleSelection = (role: UserRole) => {
    setDispatchRoles((prev) =>
      prev.includes(role) ? prev.filter((r) => r !== role) : [...prev, role],
    );
  };

  const toggleRecipientSelection = (uid: string) => {
    setDispatchRecipientIds((prev) =>
      prev.includes(uid) ? prev.filter((id) => id !== uid) : [...prev, uid],
    );
  };

  const openDispatchDrawer = () => {
    setDispatchTitle('');
    setDispatchDescription('');
    setDispatchSeverity('High');
    setDispatchCategory(meta?.allowedCategories[0] ?? 'Threat Alert');
    setDispatchTargetResource('incidents');
    setDispatchRoles(
      meta?.allowedRoles.includes('Security Analyst')
        ? ['Security Analyst']
        : meta?.allowedRoles.slice(0, 1) ?? ['Admin'],
    );
    setDispatchRecipientIds([]);
    setDispatchError(null);
    setDispatchOpen(true);
  };

  const handleDispatchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canDispatchByRole) return;

    if (dispatchTitle.trim().length < 3) {
      setDispatchError('Notification title must be at least 3 characters.');
      return;
    }
    if (dispatchDescription.trim().length < 5) {
      setDispatchError('Notification description must be at least 5 characters.');
      return;
    }
    if (dispatchRoles.length === 0 && dispatchRecipientIds.length === 0) {
      setDispatchError('Select at least one target role or recipient.');
      return;
    }

    setDispatching(true);
    setDispatchError(null);

    try {
      const res = await authorizedFetch<{
        createdCount: number;
        notifications: NotificationItem[];
      }>('/notifications', {
        method: 'POST',
        body: {
          title: dispatchTitle.trim(),
          description: dispatchDescription.trim(),
          severity: dispatchSeverity,
          category: dispatchCategory,
          targetResource: dispatchTargetResource.trim() || null,
          recipientRoles: dispatchRoles,
          recipientIds: dispatchRecipientIds,
        },
      });

      setDispatchOpen(false);
      setFeedback(`Dispatched "${dispatchTitle.trim()}" to ${res.createdCount} recipient(s).`);
      onNotificationsChanged?.();
      await fetchNotifications();
    } catch (err) {
      setDispatchError(
        err instanceof ApiError ? err.message : 'Failed to dispatch notification.',
      );
    } finally {
      setDispatching(false);
    }
  };

  const hasActiveFilters =
    filter !== 'all' ||
    categoryFilter !== 'All' ||
    severityFilter !== 'All' ||
    search.trim().length > 0;

  const resetFilters = () => {
    setFilter('all');
    setCategoryFilter('All');
    setSeverityFilter('All');
    setSearch('');
    setPage(1);
  };

  const allowedCategories: NotificationCategory[] = meta?.allowedCategories ??
    (user?.role === 'Admin'
      ? ['Threat Alert', 'Vulnerability', 'Access Control', 'SLA Escalation', 'System']
      : ['Threat Alert', 'Vulnerability', 'SLA Escalation']);

  const allowedRoles: UserRole[] = meta?.allowedRoles ??
    (user?.role === 'Admin'
      ? ['Admin', 'Security Analyst', 'Employee']
      : ['Admin', 'Security Analyst']);

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Alert Center"
        title="Notifications"
        description="Real-time escalation alerts, CVE advisories, and role-scoped governance updates."
        actions={
          <>
            <button
              type="button"
              onClick={() => void handleMarkAllRead()}
              disabled={summary.unreadCount === 0 || markingAll}
              className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 disabled:opacity-40 transition-colors whitespace-nowrap"
            >
              <CheckCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              {markingAll ? 'Updating…' : 'Mark All Read'}
            </button>

            {canDispatchByRole && (
              <button
                type="button"
                onClick={openDispatchDrawer}
                className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-cyan-400/40 bg-cyan-500/15 px-3.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors whitespace-nowrap"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                Dispatch Alert
              </button>
            )}
          </>
        }
      />

      {/* Live Summary Metrics */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <GlassCard className="px-4 py-3.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Total Alerts
          </p>
          <p className="mt-1 font-display text-2xl font-bold text-white tabular-nums">
            {summary.total}
          </p>
        </GlassCard>

        <GlassCard className="px-4 py-3.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Unread
          </p>
          <p className="mt-1 font-display text-2xl font-bold text-cyan-300 tabular-nums">
            {summary.unreadCount}
          </p>
        </GlassCard>

        <GlassCard className="px-4 py-3.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Critical Unread
          </p>
          <p className="mt-1 font-display text-2xl font-bold text-red-400 tabular-nums">
            {summary.criticalUnreadCount}
          </p>
        </GlassCard>

        <GlassCard className="px-4 py-3.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Acknowledged
          </p>
          <p className="mt-1 font-display text-2xl font-bold text-emerald-400 tabular-nums">
            {summary.readCount}
          </p>
        </GlassCard>
      </div>

      {/* Filter & Search Toolbar */}
      <GlassCard className="p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1 min-w-[220px]">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search notifications"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search title, description, or category..."
              className="h-9 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Filter notifications by category"
              value={categoryFilter}
              onChange={(e) => {
                setCategoryFilter(e.target.value as 'All' | NotificationCategory);
                setPage(1);
              }}
              className="h-9 rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Categories</option>
              <option value="Threat Alert">Threat Alert</option>
              <option value="Vulnerability">Vulnerability</option>
              <option value="Access Control">Access Control</option>
              <option value="SLA Escalation">SLA Escalation</option>
              <option value="System">System</option>
            </select>

            <select
              aria-label="Filter notifications by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as 'All' | Severity);
                setPage(1);
              }}
              className="h-9 rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>

            <div className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
              <button
                type="button"
                onClick={() => {
                  setFilter('all');
                  setPage(1);
                }}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  filter === 'all'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                All ({summary.total})
              </button>
              <button
                type="button"
                onClick={() => {
                  setFilter('unread');
                  setPage(1);
                }}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  filter === 'unread'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Unread ({summary.unreadCount})
              </button>
              <button
                type="button"
                onClick={() => {
                  setFilter('read');
                  setPage(1);
                }}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  filter === 'read'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Read ({summary.readCount})
              </button>
            </div>
          </div>
        </div>
      </GlassCard>

      {/* Feedback & Error Banners */}
      {feedback && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
            {feedback}
          </span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-emerald-300 hover:text-white"
            aria-label="Dismiss status message"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-200"
        >
          <span className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 text-red-400 shrink-0" aria-hidden="true" />
            {error}
          </span>
          <button
            type="button"
            onClick={() => void fetchNotifications()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-red-400/40 bg-red-500/20 px-3 py-1 font-medium text-red-100 hover:bg-red-500/30 transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {/* Notifications List */}
      <GlassCard className="overflow-hidden">
        {loading && notifications.length === 0 ? (
          <div className="divide-y divide-slate-800/70">
            {[1, 2, 3, 4].map((skeleton) => (
              <div key={skeleton} className="flex items-start gap-4 px-6 py-5 animate-pulse">
                <div className="h-9 w-9 rounded-xl bg-slate-800/80 shrink-0" />
                <div className="flex-1 space-y-2.5">
                  <div className="h-3 w-48 rounded bg-slate-800/80" />
                  <div className="h-4 w-72 rounded bg-slate-800" />
                  <div className="h-3 w-full max-w-xl rounded bg-slate-800/60" />
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="divide-y divide-slate-800/70">
            {notifications.map((item) => {
              const targetAccessible = canAccessPage(user?.role, item.targetPage);
              return (
                <div
                  key={item.id}
                  className={`flex flex-col gap-4 px-6 py-5 sm:flex-row sm:items-start sm:justify-between transition-colors ${
                    item.read ? 'bg-transparent' : 'bg-cyan-500/[0.04]'
                  }`}
                >
                  <div className="flex items-start gap-4">
                    <div
                      className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border ${
                        item.read
                          ? 'border-slate-800 bg-slate-900/60 text-slate-500'
                          : 'border-cyan-400/35 bg-cyan-500/15 text-cyan-300'
                      }`}
                    >
                      <Bell className="h-4 w-4" aria-hidden="true" />
                    </div>

                    <div>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <SeverityText severity={item.severity} />
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-300">{item.category}</span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-slate-400">{item.timestamp}</span>
                        {!item.read ? (
                          <>
                            <span className="text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="font-semibold text-cyan-400">Unread</span>
                          </>
                        ) : (
                          <>
                            <span className="text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-slate-500">Read</span>
                          </>
                        )}
                      </div>

                      <h2 className="mt-1.5 font-display text-base font-semibold text-white">
                        {item.title}
                      </h2>
                      <p className="mt-1 text-sm text-slate-300">{item.description}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 sm:pl-4">
                    {!item.read && (
                      <button
                        type="button"
                        onClick={() => void handleMarkRead(item)}
                        disabled={markingId === item.id}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900/70 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-400/40 hover:text-emerald-300 disabled:opacity-50 transition-colors whitespace-nowrap"
                      >
                        <Check className="h-3.5 w-3.5" aria-hidden="true" />
                        {markingId === item.id ? 'Saving…' : 'Mark Read'}
                      </button>
                    )}

                    {targetAccessible && item.targetPage !== 'notifications' ? (
                      <button
                        type="button"
                        onClick={() => onNavigate(item.targetPage)}
                        className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 transition-colors whitespace-nowrap"
                      >
                        View Target
                        <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    ) : !targetAccessible ? (
                      <span className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900/50 px-2.5 py-1.5 text-[11px] font-medium text-slate-500 whitespace-nowrap">
                        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        Restricted Target
                      </span>
                    ) : null}
                  </div>
                </div>
              );
            })}

            {!loading && notifications.length === 0 && (
              <div className="px-6 py-12 text-center">
                <p className="text-sm font-medium text-slate-200">
                  {hasActiveFilters ? 'No matching notifications' : 'All caught up'}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {hasActiveFilters
                    ? 'Adjust or reset your active filters to view notifications.'
                    : 'No security alerts or system notifications have been recorded for your account yet.'}
                </p>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-4 inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/80 px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        <Pagination
          currentPage={page}
          pageSize={PAGE_SIZE}
          totalItems={totalItems}
          onPageChange={setPage}
        />
      </GlassCard>

      {/* Admin / Security Analyst Dispatch Notification Drawer */}
      <SlideOverDrawer
        open={dispatchOpen}
        onClose={() => setDispatchOpen(false)}
        title="Send Security Notification"
        subtitle="ALERT DISPATCH · SUPABASE PERSISTED"
      >
        <form onSubmit={(e) => void handleDispatchSubmit(e)} className="space-y-4">
          {dispatchError && (
            <div
              role="alert"
              className="rounded-xl border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200"
            >
              {dispatchError}
            </div>
          )}

          <div>
            <label htmlFor="dispatch-title" className="block text-xs font-medium text-slate-300">
              Notification Title
            </label>
            <input
              id="dispatch-title"
              type="text"
              value={dispatchTitle}
              onChange={(e) => setDispatchTitle(e.target.value)}
              placeholder="e.g., Immediate Token Rotation Required for SSO Gateway"
              required
              className="mt-1.5 h-10 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="dispatch-severity"
                className="block text-xs font-medium text-slate-300"
              >
                Severity
              </label>
              <select
                id="dispatch-severity"
                value={dispatchSeverity}
                onChange={(e) => setDispatchSeverity(e.target.value as Severity)}
                className="mt-1.5 h-10 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="dispatch-category"
                className="block text-xs font-medium text-slate-300"
              >
                Category
              </label>
              <select
                id="dispatch-category"
                value={dispatchCategory}
                onChange={(e) => setDispatchCategory(e.target.value as NotificationCategory)}
                className="mt-1.5 h-10 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              >
                {allowedCategories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="dispatch-description"
              className="block text-xs font-medium text-slate-300"
            >
              Description & Action Guidance
            </label>
            <textarea
              id="dispatch-description"
              rows={3}
              value={dispatchDescription}
              onChange={(e) => setDispatchDescription(e.target.value)}
              placeholder="Summarize the threat, SLA escalation, or compliance action required."
              required
              className="mt-1.5 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 p-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="dispatch-target" className="block text-xs font-medium text-slate-300">
              Target Resource Route
            </label>
            <select
              id="dispatch-target"
              value={dispatchTargetResource}
              onChange={(e) => setDispatchTargetResource(e.target.value)}
              className="mt-1.5 h-10 w-full rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              <option value="incidents">Incident Management (incidents)</option>
              <option value="vulnerabilities">Vulnerability Management (vulnerabilities)</option>
              <option value="notifications">Notifications Inbox (notifications)</option>
              {user?.role === 'Admin' && (
                <>
                  <option value="users">User Management (users)</option>
                  <option value="audit-logs">Audit Logs (audit-logs)</option>
                </>
              )}
              <option value="analytics">Security Analytics (analytics)</option>
            </select>
          </div>

          <div>
            <p className="text-xs font-medium text-slate-300">Target Roles</p>
            <div className="mt-2 flex flex-wrap gap-2">
              {allowedRoles.map((role) => {
                const selected = dispatchRoles.includes(role);
                return (
                  <button
                    key={role}
                    type="button"
                    onClick={() => toggleRoleSelection(role)}
                    className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors ${
                      selected
                        ? 'border-cyan-400/50 bg-cyan-500/20 text-cyan-200'
                        : 'border-slate-700/80 bg-slate-900/60 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {role}
                  </button>
                );
              })}
            </div>
          </div>

          {meta && meta.recipients.length > 0 && (
            <div>
              <p className="text-xs font-medium text-slate-300">
                Specific Recipients (Optional)
              </p>
              <div className="mt-2 max-h-40 space-y-1.5 overflow-y-auto rounded-xl border border-slate-800 bg-slate-900/60 p-2.5">
                {meta.recipients.map((recipient) => {
                  const checked = dispatchRecipientIds.includes(recipient.id);
                  return (
                    <label
                      key={recipient.id}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-xs hover:bg-slate-800/60"
                    >
                      <span className="flex items-center gap-2 text-slate-200">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleRecipientSelection(recipient.id)}
                          className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-400"
                        />
                        {recipient.fullName}
                      </span>
                      <span className="text-[11px] text-slate-400">{recipient.role}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setDispatchOpen(false)}
              className="h-9 rounded-xl border border-slate-700 px-4 text-xs font-medium text-slate-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={dispatching}
              className="inline-flex h-9 items-center gap-1.5 rounded-xl bg-cyan-500 px-4 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" aria-hidden="true" />
              {dispatching ? 'Dispatching…' : 'Send Notification'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
};
