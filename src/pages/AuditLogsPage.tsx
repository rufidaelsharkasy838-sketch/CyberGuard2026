import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import {
  AuditActionCategory,
  AuditActorOption,
  AuditLogEntry,
  AuditLogsListResponse,
  AuditLogsSummary,
  AuditResourceType,
} from '../types/cyberguard';
import { useAuth } from '../context/AuthContext';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { Pagination } from '../components/ui/Pagination';
import { SlideOverDrawer } from '../components/ui/SlideOverDrawer';

interface AuditLogsPageProps {
  refreshTrigger?: number;
}

const PAGE_SIZE = 15;

const DEFAULT_CATEGORIES: AuditActionCategory[] = [
  'Authentication',
  'Incidents',
  'Vulnerabilities',
  'Users & Access',
  'Notifications',
  'Analytics & Audit',
  'System',
];

const DEFAULT_RESOURCE_TYPES: AuditResourceType[] = [
  'auth',
  'incidents',
  'vulnerabilities',
  'users',
  'notifications',
  'analytics',
  'audit-logs',
  'system',
];

export const AuditLogsPage: React.FC<AuditLogsPageProps> = ({ refreshTrigger = 0 }) => {
  const { authorizedFetch } = useAuth();

  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [summary, setSummary] = useState<AuditLogsSummary>({
    total: 0,
    successCount: 0,
    blockedCount: 0,
    warningCount: 0,
  });
  const [actors, setActors] = useState<AuditActorOption[]>([]);
  const [categories, setCategories] = useState<AuditActionCategory[]>(DEFAULT_CATEGORIES);
  const [resourceTypes, setResourceTypes] = useState<AuditResourceType[]>(DEFAULT_RESOURCE_TYPES);
  const [totalItems, setTotalItems] = useState(0);
  const [page, setPage] = useState(1);

  const [search, setSearch] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState<'All' | AuditLogEntry['outcome']>('All');
  const [categoryFilter, setCategoryFilter] = useState<'All' | AuditActionCategory>('All');
  const [actorFilter, setActorFilter] = useState<string>('All');
  const [resourceTypeFilter, setResourceTypeFilter] = useState<'All' | AuditResourceType>('All');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);
  const [selectedLog, setSelectedLog] = useState<AuditLogEntry | null>(null);

  const buildFilterQuery = useCallback(
    (includePagination: boolean) => {
      const params = new URLSearchParams();
      if (includePagination) {
        params.set('page', String(page));
        params.set('limit', String(PAGE_SIZE));
        params.set('source', 'page');
      }
      if (search.trim()) params.set('search', search.trim());
      if (outcomeFilter !== 'All') params.set('outcome', outcomeFilter);
      if (categoryFilter !== 'All') params.set('category', categoryFilter);
      if (actorFilter !== 'All') params.set('actor', actorFilter);
      if (resourceTypeFilter !== 'All') params.set('resourceType', resourceTypeFilter);
      if (startDate) params.set('startDate', startDate);
      if (endDate) params.set('endDate', endDate);
      return params.toString();
    },
    [
      actorFilter,
      categoryFilter,
      endDate,
      outcomeFilter,
      page,
      resourceTypeFilter,
      search,
      startDate,
    ],
  );

  useEffect(() => {
    if (startDate && endDate && startDate > endDate) {
      setError('Start date must be on or before end date.');
      setLoading(false);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);

    const qs = buildFilterQuery(true);
    authorizedFetch<AuditLogsListResponse>(`/audit-logs?${qs}`)
      .then((res) => {
        if (!active) return;
        setLogs(Array.isArray(res.logs) ? res.logs : []);
        if (res.summary) setSummary(res.summary);
        if (Array.isArray(res.actors)) setActors(res.actors);
        if (Array.isArray(res.categories) && res.categories.length > 0) {
          setCategories(res.categories);
        }
        if (Array.isArray(res.resourceTypes) && res.resourceTypes.length > 0) {
          setResourceTypes(res.resourceTypes);
        }
        setTotalItems(res.pagination?.total ?? 0);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unable to retrieve audit logs.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [authorizedFetch, buildFilterQuery, refreshTrigger, reloadTick]);

  const hasActiveFilters =
    Boolean(search.trim()) ||
    outcomeFilter !== 'All' ||
    categoryFilter !== 'All' ||
    actorFilter !== 'All' ||
    resourceTypeFilter !== 'All' ||
    Boolean(startDate) ||
    Boolean(endDate);

  const handleClearFilters = () => {
    setSearch('');
    setOutcomeFilter('All');
    setCategoryFilter('All');
    setActorFilter('All');
    setResourceTypeFilter('All');
    setStartDate('');
    setEndDate('');
    setPage(1);
    setError(null);
  };

  const handleExportCsv = async () => {
    setExporting(true);
    setError(null);
    setNotice(null);
    try {
      const qs = buildFilterQuery(false);
      const res = await authorizedFetch<{
        filename: string;
        csv: string;
        exportedCount: number;
      }>(`/audit-logs/export${qs ? `?${qs}` : ''}`);

      if (typeof window !== 'undefined' && typeof document !== 'undefined') {
        const blob = new Blob([res.csv], { type: 'text/csv;charset=utf-8;' });
        const objectUrl = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = res.filename || 'cyberguard-audit-logs.csv';
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.URL.revokeObjectURL(objectUrl);
      }

      setNotice(`Exported ${res.exportedCount} audit log record(s) (${res.filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to export audit logs.');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Compliance & Forensics"
        title="Audit Logs"
        description="Immutable chronological ledger of administrative policy updates, incident escalations, and blocked security events."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setReloadTick((t) => t + 1)}
              disabled={loading}
              aria-label="Refresh audit logs"
              className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3 text-xs font-medium text-slate-200 hover:border-cyan-400/40 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 text-cyan-400 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              Refresh
            </button>

            <button
              type="button"
              onClick={() => void handleExportCsv()}
              disabled={exporting || loading}
              className="inline-flex h-9 items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/70 px-3.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              {exporting ? 'Exporting...' : 'Export CSV'}
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          title="Total Audit Events"
          value={summary.total}
          delta="Append-only"
          trend="neutral"
          context="Immutable Postgres ledger"
          icon={FileText}
          accent="cyan"
        />
        <KpiCard
          title="Successful Actions"
          value={summary.successCount}
          delta={
            summary.total > 0
              ? `${Math.round((summary.successCount / summary.total) * 100)}% share`
              : '0% share'
          }
          trend="up-good"
          context="Authorized operations"
          icon={CheckCircle2}
          accent="emerald"
        />
        <KpiCard
          title="Blocked Attempts"
          value={summary.blockedCount}
          delta={summary.blockedCount > 0 ? 'RBAC / RLS enforced' : 'None recorded'}
          trend={summary.blockedCount > 0 ? 'up-warn' : 'up-good'}
          context="Denied access or mutations"
          icon={ShieldOff}
          accent="rose"
        />
        <KpiCard
          title="Warnings"
          value={summary.warningCount}
          delta="Telemetry flags"
          trend="neutral"
          context="Anomalies & escalations"
          icon={ShieldAlert}
          accent="blue"
        />
      </div>

      {notice && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-400/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            {notice}
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-emerald-300 hover:text-white text-xs font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-400/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            {error}
          </span>
          <button
            type="button"
            onClick={() => setReloadTick((t) => t + 1)}
            className="rounded-lg border border-rose-400/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/25 transition-colors whitespace-nowrap"
          >
            Retry
          </button>
        </div>
      )}

      <GlassCard className="p-4 space-y-3">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search
              className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search audit logs"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search by actor, action, resource, or IP..."
              className="w-full rounded-xl border border-slate-700/70 bg-slate-950/60 py-2 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
            {(['All', 'Success', 'Blocked', 'Warning'] as const).map((outcome) => (
              <button
                key={outcome}
                type="button"
                onClick={() => {
                  setOutcomeFilter(outcome);
                  setPage(1);
                }}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  outcomeFilter === outcome
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {outcome}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label
              htmlFor="audit-category-filter"
              className="block text-[11px] font-medium text-slate-400 mb-1"
            >
              Action Category
            </label>
            <select
              id="audit-category-filter"
              value={categoryFilter}
              onChange={(e) => {
                setCategoryFilter(e.target.value as 'All' | AuditActionCategory);
                setPage(1);
              }}
              className="h-9 w-full rounded-lg border border-slate-700/70 bg-slate-950/70 px-3 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Categories</option>
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-actor-filter"
              className="block text-[11px] font-medium text-slate-400 mb-1"
            >
              Actor
            </label>
            <select
              id="audit-actor-filter"
              value={actorFilter}
              onChange={(e) => {
                setActorFilter(e.target.value);
                setPage(1);
              }}
              className="h-9 w-full rounded-lg border border-slate-700/70 bg-slate-950/70 px-3 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Actors</option>
              {actors.map((act) => (
                <option key={act.key} value={act.key}>
                  {act.label} ({act.role})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-resource-filter"
              className="block text-[11px] font-medium text-slate-400 mb-1"
            >
              Resource Type
            </label>
            <select
              id="audit-resource-filter"
              value={resourceTypeFilter}
              onChange={(e) => {
                setResourceTypeFilter(e.target.value as 'All' | AuditResourceType);
                setPage(1);
              }}
              className="h-9 w-full rounded-lg border border-slate-700/70 bg-slate-950/70 px-3 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Resources</option>
              {resourceTypes.map((resType) => (
                <option key={resType} value={resType}>
                  {resType}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-start-date"
              className="block text-[11px] font-medium text-slate-400 mb-1"
            >
              Start Date
            </label>
            <input
              id="audit-start-date"
              type="date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(1);
              }}
              className="h-9 w-full rounded-lg border border-slate-700/70 bg-slate-950/70 px-3 font-mono text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="audit-end-date"
              className="block text-[11px] font-medium text-slate-400 mb-1"
            >
              End Date
            </label>
            <div className="flex items-center gap-2">
              <input
                id="audit-end-date"
                type="date"
                value={endDate}
                onChange={(e) => {
                  setEndDate(e.target.value);
                  setPage(1);
                }}
                className="h-9 w-full rounded-lg border border-slate-700/70 bg-slate-950/70 px-3 font-mono text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleClearFilters}
                  className="h-9 rounded-lg border border-slate-700 bg-slate-900/70 px-3 text-xs font-medium text-slate-200 hover:border-cyan-400/40 whitespace-nowrap shrink-0"
                >
                  Clear
                </button>
              )}
            </div>
          </div>
        </div>
      </GlassCard>

      <GlassCard className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] font-medium text-slate-400">
                <th className="py-3.5 pl-6 pr-3">Timestamp</th>
                <th className="py-3.5 px-3">Actor</th>
                <th className="py-3.5 px-3">Event & Resource</th>
                <th className="py-3.5 px-3">Source IP</th>
                <th className="py-3.5 px-3">Outcome</th>
                <th className="py-3.5 pl-3 pr-6 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-sm">
              {loading &&
                Array.from({ length: 5 }).map((_, idx) => (
                  <tr key={`audit-skeleton-${idx}`} className="animate-pulse">
                    <td className="py-4 pl-6 pr-3">
                      <div className="h-3 w-36 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-28 rounded bg-slate-800" />
                      <div className="mt-1.5 h-3 w-20 rounded bg-slate-800/70" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-64 rounded bg-slate-800" />
                      <div className="mt-1.5 h-3 w-48 rounded bg-slate-800/70" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-16 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 pl-3 pr-6 text-right">
                      <div className="ml-auto h-7 w-16 rounded bg-slate-800" />
                    </td>
                  </tr>
                ))}

              {!loading && logs.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-12 text-center">
                    <p className="text-sm font-medium text-slate-200">
                      No matching audit log records
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      {hasActiveFilters
                        ? 'Adjust your search terms, actor, category, resource type, or date bounds.'
                        : 'Immutable security events will appear here as activity is recorded.'}
                    </p>
                    {hasActiveFilters && (
                      <button
                        type="button"
                        onClick={handleClearFilters}
                        className="mt-4 rounded-xl border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-400/40"
                      >
                        Reset Filters
                      </button>
                    )}
                  </td>
                </tr>
              )}

              {!loading &&
                logs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="py-3.5 pl-6 pr-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {entry.timestamp}
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap">
                      <p className="text-xs font-medium text-slate-100">{entry.actor}</p>
                      <p className="text-[11px] text-slate-500">{entry.actorRole}</p>
                    </td>
                    <td className="py-3.5 px-3 min-w-[280px]">
                      <p className="font-mono text-xs font-medium text-cyan-300">
                        {entry.action}{' '}
                        <span className="text-slate-500">· {entry.category ?? 'System'}</span>{' '}
                        <span className="text-slate-400">· {entry.resource}</span>
                      </p>
                      <p className="mt-0.5 text-xs text-slate-400">{entry.detail}</p>
                    </td>
                    <td className="py-3.5 px-3 font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                      {entry.ipAddress}
                    </td>
                    <td className="py-3.5 px-3 whitespace-nowrap">
                      {entry.outcome === 'Success' && (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Success
                        </span>
                      )}
                      {entry.outcome === 'Blocked' && (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400">
                          <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                          Blocked
                        </span>
                      )}
                      {entry.outcome === 'Warning' && (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          Warning
                        </span>
                      )}
                    </td>
                    <td className="py-3.5 pl-3 pr-6 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setSelectedLog(entry)}
                        aria-label={`Inspect ${entry.action}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 hover:text-cyan-200 transition-colors whitespace-nowrap"
                      >
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        View
                      </button>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>

        <Pagination
          currentPage={page}
          totalItems={totalItems}
          pageSize={PAGE_SIZE}
          onPageChange={setPage}
        />
      </GlassCard>

      <SlideOverDrawer
        open={Boolean(selectedLog)}
        onClose={() => setSelectedLog(null)}
        title={selectedLog?.action ?? ''}
        subtitle={selectedLog ? `${selectedLog.id} · ${selectedLog.timestamp}` : ''}
      >
        {selectedLog && (
          <div className="space-y-5">
            <div className="flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-900/60 px-3.5 py-2.5 text-xs text-slate-300">
              <Lock className="h-3.5 w-3.5 shrink-0 text-cyan-400" aria-hidden="true" />
              <span>
                Read-only forensic record. Modifications and deletions are blocked at database and API layers.
              </span>
            </div>

            <div className="grid grid-cols-2 gap-4 border-b border-slate-800 pb-5 text-xs">
              <div>
                <p className="text-slate-400">Actor</p>
                <p className="mt-1 text-slate-100 font-medium">{selectedLog.actor}</p>
              </div>
              <div>
                <p className="text-slate-400">Role</p>
                <p className="mt-1 text-slate-200">{selectedLog.actorRole}</p>
              </div>
              <div>
                <p className="text-slate-400">Action Category</p>
                <p className="mt-1 text-slate-200">{selectedLog.category ?? 'System'}</p>
              </div>
              <div>
                <p className="text-slate-400">Resource Type</p>
                <p className="mt-1 font-mono text-slate-200">
                  {selectedLog.resourceType ?? 'system'}
                </p>
              </div>
              <div>
                <p className="text-slate-400">Target Resource</p>
                <p className="mt-1 font-mono text-cyan-300 break-all">{selectedLog.resource}</p>
              </div>
              <div>
                <p className="text-slate-400">Source IP</p>
                <p className="mt-1 font-mono text-slate-200">{selectedLog.ipAddress}</p>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-300">Event Detail</h3>
              <p className="mt-2 text-sm text-slate-300 leading-relaxed">{selectedLog.detail}</p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2">Structured Record</h3>
              <pre className="rounded-xl border border-slate-800 bg-slate-950/80 p-4 font-mono text-xs text-cyan-200 overflow-x-auto">
                {JSON.stringify(selectedLog, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
};
