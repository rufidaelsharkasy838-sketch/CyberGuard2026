import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  MessageSquare,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../lib/api';
import {
  AssignableAnalystOption,
  Incident,
  IncidentMetaResponse,
  IncidentsListResponse,
  IncidentStatus,
  IncidentSummary,
  ReportableAssetOption,
  Severity,
} from '../types/cyberguard';
import { GlassCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { Pagination } from '../components/ui/Pagination';
import { IncidentStatusText, SeverityText } from '../components/ui/SemanticStatus';
import { SlideOverDrawer } from '../components/ui/SlideOverDrawer';

interface IncidentsPageProps {
  onSelectIncident: (incident: Incident) => void;
  onOpenReportModal: () => void;
  refreshTrigger?: number;
  onIncidentsChanged?: () => void;
  externalNotice?: string | null;
  onDismissExternalNotice?: () => void;
}

type SortOption =
  | 'created_at:desc'
  | 'created_at:asc'
  | 'severity:desc'
  | 'sla_due_at:asc'
  | 'incident_code:desc';

const PAGE_SIZE = 5;

const DEFAULT_VECTORS = [
  'Email & Phishing',
  'Identity & Access',
  'Cloud Storage',
  'Endpoint & Host',
  'Network Perimeter',
  'Container Runtime',
];

export const IncidentsPage: React.FC<IncidentsPageProps> = ({
  onSelectIncident,
  onOpenReportModal,
  refreshTrigger = 0,
  onIncidentsChanged,
  externalNotice = null,
  onDismissExternalNotice,
}) => {
  const { user, authorizedFetch } = useAuth();
  const canManage = user?.role === 'Admin' || user?.role === 'Security Analyst';
  const canDelete = user?.role === 'Admin';

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [summary, setSummary] = useState<IncidentSummary>({
    total: 0,
    openCount: 0,
    investigatingCount: 0,
    containedCount: 0,
    resolvedCount: 0,
    criticalActiveCount: 0,
  });
  const [vectors, setVectors] = useState<string[]>(DEFAULT_VECTORS);
  const [assets, setAssets] = useState<ReportableAssetOption[]>([]);
  const [analysts, setAnalysts] = useState<AssignableAnalystOption[]>([]);

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | IncidentStatus>('All');
  const [vectorFilter, setVectorFilter] = useState<string>('All');
  const [sortOption, setSortOption] = useState<SortOption>('created_at:desc');
  const [page, setPage] = useState(1);
  const [totalItems, setTotalItems] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Edit Drawer State (Admin & Security Analyst)
  const [editingIncident, setEditingIncident] = useState<Incident | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [editSeverity, setEditSeverity] = useState<Severity>('High');
  const [editStatus, setEditStatus] = useState<IncidentStatus>('Open');
  const [editVector, setEditVector] = useState('Email & Phishing');
  const [editAssigneeId, setEditAssigneeId] = useState('');
  const [editAssetId, setEditAssetId] = useState('');
  const [editSourceIp, setEditSourceIp] = useState('');
  const [editMitreTactic, setEditMitreTactic] = useState('');
  const [editSummary, setEditSummary] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  // Delete Confirmation State (Admin only)
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const fetchIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sortBy, sortOrder] = sortOption.split(':');
      const params = new URLSearchParams({
        page: String(page),
        limit: String(PAGE_SIZE),
        severity: severityFilter,
        status: statusFilter,
        vector: vectorFilter,
        sortBy,
        sortOrder,
      });
      if (search.trim()) {
        params.set('search', search.trim());
      }

      const data = await authorizedFetch<IncidentsListResponse>(`/incidents?${params.toString()}`);
      setIncidents(Array.isArray(data?.incidents) ? data.incidents : []);
      setTotalItems(data?.pagination?.total ?? 0);
      if (data?.summary) {
        setSummary(data.summary);
      }
      if (Array.isArray(data?.vectors) && data.vectors.length > 0) {
        setVectors(data.vectors);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load security incidents.');
    } finally {
      setLoading(false);
    }
  }, [authorizedFetch, page, search, severityFilter, sortOption, statusFilter, vectorFilter]);

  useEffect(() => {
    void fetchIncidents();
  }, [fetchIncidents, refreshTrigger]);

  useEffect(() => {
    if (externalNotice) {
      setFeedback(null);
    }
  }, [externalNotice]);

  useEffect(() => {
    if (!canManage) return;
    let active = true;
    authorizedFetch<IncidentMetaResponse>('/incidents/meta')
      .then((meta) => {
        if (!active) return;
        setAssets(Array.isArray(meta?.reportableAssets) ? meta.reportableAssets : []);
        setAnalysts(Array.isArray(meta?.assignableAnalysts) ? meta.assignableAnalysts : []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [authorizedFetch, canManage]);

  const openEditDrawer = (inc: Incident) => {
    if (!canManage) return;
    setEditingIncident(inc);
    setEditTitle(inc.title);
    setEditSeverity(inc.severity);
    setEditStatus(inc.status);
    setEditVector(inc.vector);
    setEditAssigneeId(inc.assigneeId ?? '');
    setEditAssetId(inc.assetId ?? '');
    setEditSourceIp(inc.sourceIp === 'Not captured' ? '' : inc.sourceIp);
    setEditMitreTactic(inc.mitreTactic === 'Unclassified' ? '' : inc.mitreTactic);
    setEditSummary(inc.summary);
    setEditError(null);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingIncident || !canManage) return;
    if (editTitle.trim().length < 3) {
      setEditError('Incident title must be at least 3 characters.');
      return;
    }

    setSavingEdit(true);
    setEditError(null);

    try {
      const res = await authorizedFetch<{ incident: Incident }>(
        `/incidents/${editingIncident.id}`,
        {
          method: 'PATCH',
          body: {
            title: editTitle.trim(),
            severity: editSeverity,
            status: editStatus,
            vector: editVector,
            assigneeId: editAssigneeId || null,
            assetId: editAssetId || null,
            sourceIp: editSourceIp.trim() || null,
            mitreTactic: editMitreTactic.trim() || null,
            summary: editSummary.trim(),
          },
        },
      );

      const code = res.incident.incidentCode ?? res.incident.id;
      setEditingIncident(null);
      onDismissExternalNotice?.();
      setFeedback(`Updated ${code} (${res.incident.severity} · ${res.incident.status}).`);
      onIncidentsChanged?.();
      await fetchIncidents();
    } catch (err) {
      setEditError(err instanceof ApiError ? err.message : 'Failed to update security incident.');
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDelete = async (inc: Incident) => {
    if (!canDelete) return;
    setDeletingId(inc.id);
    setError(null);
    try {
      await authorizedFetch<{ message: string; id: string }>(`/incidents/${inc.id}`, {
        method: 'DELETE',
      });
      const code = inc.incidentCode ?? inc.id;
      setConfirmDeleteId(null);
      onDismissExternalNotice?.();
      setFeedback(`Deleted incident ${code}.`);
      onIncidentsChanged?.();
      if (incidents.length === 1 && page > 1) {
        setPage((p) => p - 1);
      } else {
        await fetchIncidents();
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete incident.');
    } finally {
      setDeletingId(null);
    }
  };

  const resetFilters = () => {
    setSearch('');
    setSeverityFilter('All');
    setStatusFilter('All');
    setVectorFilter('All');
    setSortOption('created_at:desc');
    setPage(1);
  };

  const activeBanner = feedback || externalNotice;

  return (
    <div className="space-y-6">
      <PageHeader
        kicker={user?.role === 'Employee' ? 'My Incident Reports' : 'Incident Response'}
        title="Incident Management"
        description={
          user?.role === 'Employee'
            ? 'Submit security observations and monitor the investigation status of incidents you reported.'
            : 'Track, triage, assign, and contain active security incidents across cloud, identity, and endpoint infrastructure.'
        }
        actions={
          <button
            type="button"
            onClick={onOpenReportModal}
            className="inline-flex h-10 items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all whitespace-nowrap"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            Create Incident
          </button>
        }
      />

      {activeBanner && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
            {activeBanner}
          </span>
          <button
            type="button"
            onClick={() => {
              setFeedback(null);
              onDismissExternalNotice?.();
            }}
            className="text-emerald-300 hover:text-white font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 text-rose-400 shrink-0" aria-hidden="true" />
            {error}
          </span>
          <button
            type="button"
            onClick={() => void fetchIncidents()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/30 px-2.5 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <GlassCard className="p-4">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search
              className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search code, title, asset, or analyst..."
              className="w-full rounded-xl border border-slate-700/70 bg-slate-950/60 py-2 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => {
                    setSeverityFilter(sev);
                    setPage(1);
                  }}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    severityFilter === sev
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

            <select
              aria-label="Filter by incident status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'All' | IncidentStatus);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Statuses ({summary.total})</option>
              <option value="Open">Open ({summary.openCount})</option>
              <option value="Investigating">Investigating ({summary.investigatingCount})</option>
              <option value="Contained">Contained ({summary.containedCount})</option>
              <option value="Resolved">Resolved ({summary.resolvedCount})</option>
            </select>

            <select
              aria-label="Filter by attack vector"
              value={vectorFilter}
              onChange={(e) => {
                setVectorFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Vectors</option>
              {vectors.map((vec) => (
                <option key={vec} value={vec}>
                  {vec}
                </option>
              ))}
            </select>

            <select
              aria-label="Sort incidents"
              value={sortOption}
              onChange={(e) => {
                setSortOption(e.target.value as SortOption);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="created_at:desc">Sort: Newest First</option>
              <option value="created_at:asc">Sort: Oldest First</option>
              <option value="severity:desc">Sort: Highest Severity</option>
              <option value="sla_due_at:asc">Sort: Nearest SLA</option>
              <option value="incident_code:desc">Sort: Incident Code</option>
            </select>
          </div>
        </div>
      </GlassCard>

      {/* Table + Pagination */}
      <GlassCard className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] font-medium text-slate-400">
                <th className="py-3.5 pl-6 pr-3">ID</th>
                <th className="py-3.5 px-3">Title & Asset</th>
                <th className="py-3.5 px-3">Vector</th>
                <th className="py-3.5 px-3">Severity</th>
                <th className="py-3.5 px-3">Status</th>
                <th className="py-3.5 px-3">Assignee</th>
                <th className="py-3.5 pl-3 pr-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-sm">
              {loading &&
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={`inc-skeleton-${idx}`} className="animate-pulse">
                    <td className="py-4 pl-6 pr-3">
                      <div className="h-3.5 w-20 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-56 rounded bg-slate-800" />
                      <div className="mt-1.5 h-3 w-36 rounded bg-slate-800/70" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-16 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-20 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 pl-3 pr-6 text-right">
                      <div className="ml-auto h-7 w-28 rounded bg-slate-800" />
                    </td>
                  </tr>
                ))}

              {!loading &&
                incidents.map((inc) => {
                  const displayCode = inc.incidentCode ?? inc.id;
                  const isConfirming = confirmDeleteId === inc.id;

                  return (
                    <tr key={inc.id} className="transition-colors hover:bg-slate-800/40">
                      <td className="py-3.5 pl-6 pr-3 font-mono text-xs font-semibold text-cyan-300 whitespace-nowrap">
                        {displayCode}
                      </td>
                      <td className="py-3.5 px-3 min-w-[240px]">
                        <p className="font-medium text-slate-100">{inc.title}</p>
                        <p className="mt-0.5 font-mono text-xs text-slate-500">
                          {inc.affectedAsset} · {inc.slaRemaining}
                          {typeof inc.commentCount === 'number' && inc.commentCount > 0 && (
                            <span className="ml-2 inline-flex items-center gap-1 text-slate-400">
                              <MessageSquare className="h-3 w-3" aria-hidden="true" />
                              {inc.commentCount}
                            </span>
                          )}
                        </p>
                      </td>
                      <td className="py-3.5 px-3 text-xs text-slate-300 whitespace-nowrap">
                        {inc.vector}
                      </td>
                      <td className="py-3.5 px-3">
                        <SeverityText severity={inc.severity} />
                      </td>
                      <td className="py-3.5 px-3">
                        <IncidentStatusText status={inc.status} />
                      </td>
                      <td className="py-3.5 px-3 text-xs text-slate-300 whitespace-nowrap">
                        {inc.assignee}
                      </td>
                      <td className="py-3.5 pl-3 pr-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectIncident(inc)}
                            aria-label={`View ${displayCode}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 hover:text-cyan-200 transition-colors"
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            View
                          </button>

                          {canManage && (
                            <button
                              type="button"
                              onClick={() => openEditDrawer(inc)}
                              aria-label={`Edit ${displayCode}`}
                              className="inline-flex items-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/20 transition-colors"
                            >
                              <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                              Edit
                            </button>
                          )}

                          {canDelete && !isConfirming && (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(inc.id)}
                              aria-label={`Delete ${displayCode}`}
                              className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 transition-colors"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              Delete
                            </button>
                          )}

                          {canDelete && isConfirming && (
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                disabled={deletingId === inc.id}
                                onClick={() => void handleDelete(inc)}
                                className="rounded-lg bg-rose-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                              >
                                {deletingId === inc.id ? 'Deleting...' : 'Confirm'}
                              </button>
                              <button
                                type="button"
                                disabled={deletingId === inc.id}
                                onClick={() => setConfirmDeleteId(null)}
                                className="rounded-lg border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:text-white"
                              >
                                Cancel
                              </button>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>

        {!loading && incidents.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-200">No matching incidents found</p>
            <p className="mt-1 text-xs text-slate-400">
              {search || severityFilter !== 'All' || statusFilter !== 'All' || vectorFilter !== 'All'
                ? 'Try clearing active filters or submit a new security incident.'
                : 'No security incidents have been logged yet.'}
            </p>
            <div className="mt-4 flex items-center justify-center gap-2">
              {(search ||
                severityFilter !== 'All' ||
                statusFilter !== 'All' ||
                vectorFilter !== 'All') && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
                >
                  Reset Filters
                </button>
              )}
              <button
                type="button"
                onClick={onOpenReportModal}
                className="rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400"
              >
                Create Incident
              </button>
            </div>
          </div>
        ) : (
          <Pagination
            currentPage={page}
            totalItems={totalItems}
            pageSize={PAGE_SIZE}
            onPageChange={setPage}
          />
        )}
      </GlassCard>

      {/* Edit Incident Slide-Over Drawer (Admin & Security Analyst) */}
      <SlideOverDrawer
        open={Boolean(editingIncident)}
        onClose={() => {
          setEditingIncident(null);
          setEditError(null);
        }}
        title={
          editingIncident
            ? `Edit ${editingIncident.incidentCode ?? editingIncident.id}`
            : ''
        }
        subtitle="Supabase SOC Case Management · Audited Update"
      >
        <form onSubmit={handleSaveEdit} className="space-y-4">
          {editError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" aria-hidden="true" />
              <span>{editError}</span>
            </div>
          )}

          <div>
            <label htmlFor="edit-inc-title" className="block text-xs font-medium text-slate-300 mb-1.5">
              Incident Title
            </label>
            <input
              id="edit-inc-title"
              type="text"
              value={editTitle}
              onChange={(e) => setEditTitle(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              required
              minLength={3}
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="edit-inc-sev" className="block text-xs font-medium text-slate-300 mb-1.5">
                Severity
              </label>
              <select
                id="edit-inc-sev"
                value={editSeverity}
                onChange={(e) => setEditSeverity(e.target.value as Severity)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div>
              <label htmlFor="edit-inc-status" className="block text-xs font-medium text-slate-300 mb-1.5">
                Status
              </label>
              <select
                id="edit-inc-status"
                value={editStatus}
                onChange={(e) => setEditStatus(e.target.value as IncidentStatus)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="Open">Open</option>
                <option value="Investigating">Investigating</option>
                <option value="Contained">Contained</option>
                <option value="Resolved">Resolved</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="edit-inc-vector" className="block text-xs font-medium text-slate-300 mb-1.5">
                Threat Vector
              </label>
              <select
                id="edit-inc-vector"
                value={editVector}
                onChange={(e) => setEditVector(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                {vectors.map((vec) => (
                  <option key={vec} value={vec}>
                    {vec}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="edit-inc-assignee" className="block text-xs font-medium text-slate-300 mb-1.5">
                Assigned Analyst
              </label>
              <select
                id="edit-inc-assignee"
                value={editAssigneeId}
                onChange={(e) => setEditAssigneeId(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="">Unassigned</option>
                {analysts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.fullName} ({a.role})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="edit-inc-asset" className="block text-xs font-medium text-slate-300 mb-1.5">
                Affected Asset
              </label>
              <select
                id="edit-inc-asset"
                value={editAssetId}
                onChange={(e) => setEditAssetId(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
              >
                <option value="">Unspecified Asset</option>
                {assets.map((asset) => (
                  <option key={asset.id} value={asset.id}>
                    {asset.hostname}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="edit-inc-ip" className="block text-xs font-medium text-slate-300 mb-1.5">
                Source IP
              </label>
              <input
                id="edit-inc-ip"
                type="text"
                value={editSourceIp}
                onChange={(e) => setEditSourceIp(e.target.value)}
                placeholder="e.g. 185.220.101.44"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="edit-inc-mitre" className="block text-xs font-medium text-slate-300 mb-1.5">
              MITRE ATT&amp;CK Tactic
            </label>
            <input
              id="edit-inc-mitre"
              type="text"
              value={editMitreTactic}
              onChange={(e) => setEditMitreTactic(e.target.value)}
              placeholder="TA0006 · Credential Access"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="edit-inc-summary" className="block text-xs font-medium text-slate-300 mb-1.5">
              Investigation Summary
            </label>
            <textarea
              id="edit-inc-summary"
              rows={4}
              value={editSummary}
              onChange={(e) => setEditSummary(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              required
              minLength={5}
            />
          </div>

          <div className="pt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setEditingIncident(null);
                setEditError(null);
              }}
              className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingEdit}
              className="rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400 disabled:opacity-60"
            >
              {savingEdit ? 'Saving...' : 'Save Changes'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
};
