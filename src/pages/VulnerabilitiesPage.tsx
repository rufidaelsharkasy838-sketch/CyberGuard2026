import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Bug,
  CheckCircle2,
  Database,
  ExternalLink,
  Eye,
  Globe,
  Layers,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../lib/api';
import {
  AssetInventoryOption,
  CveIntelligence,
  Severity,
  VulnerabilitiesListResponse,
  Vulnerability,
  VulnerabilityMetaResponse,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilitySummary,
} from '../types/cyberguard';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { Pagination } from '../components/ui/Pagination';
import { SeverityText, VulnerabilityStatusText } from '../components/ui/SemanticStatus';
import { SlideOverDrawer } from '../components/ui/SlideOverDrawer';

interface VulnerabilitiesPageProps {
  onVulnerabilitiesChanged?: (action: string, target: string) => void;
}

type SortOption =
  | 'cvss:desc'
  | 'severity:desc'
  | 'due_date:asc'
  | 'discovered_at:desc'
  | 'cve:desc';

const PAGE_SIZE = 5;

const DEFAULT_TEAMS = [
  'Platform Infrastructure',
  'Data Engineering',
  'Edge Networking',
  'Core Backend',
  'Kubernetes Ops',
  'Identity Infrastructure',
  'Corporate IT',
  'Security Operations',
];

function getDefaultDueDateInput(): string {
  const date = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
  return date.toISOString().slice(0, 10);
}

function toDateInputValue(iso?: string): string {
  if (!iso) return getDefaultDueDateInput();
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return getDefaultDueDateInput();
  return parsed.toISOString().slice(0, 10);
}

function formatIntelDate(iso: string | null): string {
  if (!iso) return 'Not published';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function formatSourceStatusLabel(status: 'ok' | 'not_found' | 'unavailable' | 'skipped'): string {
  if (status === 'ok') return 'Connected';
  if (status === 'not_found') return 'No record';
  if (status === 'skipped') return 'Skipped';
  return 'Unavailable';
}

export const VulnerabilitiesPage: React.FC<VulnerabilitiesPageProps> = ({
  onVulnerabilitiesChanged,
}) => {
  const { user, authorizedFetch } = useAuth();
  const isAdmin = user?.role === 'Admin';
  const canManage = user?.role === 'Admin' || user?.role === 'Security Analyst';

  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [summary, setSummary] = useState<VulnerabilitySummary>({
    total: 0,
    unpatchedCount: 0,
    strictlyUnpatchedCount: 0,
    inRemediationCount: 0,
    mitigatedCount: 0,
    patchedCount: 0,
    criticalCount: 0,
    criticalOpenCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
    impactedAssetsCount: 0,
    dueWithin48hCount: 0,
  });

  const [assets, setAssets] = useState<AssetInventoryOption[]>([]);
  const [teams, setTeams] = useState<string[]>(DEFAULT_TEAMS);

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | VulnerabilityStatus>('All');
  const [sourceFilter, setSourceFilter] = useState<'All' | VulnerabilitySource>('All');
  const [teamFilter, setTeamFilter] = useState<string>('All');
  const [sortOption, setSortOption] = useState<SortOption>('cvss:desc');
  const [page, setPage] = useState(1);
  const [totalItems, setTotalItems] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Details Drawer State
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailIntel, setDetailIntel] = useState<CveIntelligence | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [updatingAssetId, setUpdatingAssetId] = useState<string | null>(null);
  const [refreshingIntel, setRefreshingIntel] = useState(false);

  // Edit / Create Drawer State
  const [editingVuln, setEditingVuln] = useState<Vulnerability | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  const [formCve, setFormCve] = useState('');
  const [formTitle, setFormTitle] = useState('');
  const [formSeverity, setFormSeverity] = useState<Severity>('High');
  const [formCvss, setFormCvss] = useState('8.1');
  const [formStatus, setFormStatus] = useState<VulnerabilityStatus>('Unpatched');
  const [formSource, setFormSource] = useState<VulnerabilitySource>('NVD');
  const [formPackage, setFormPackage] = useState('');
  const [formTeam, setFormTeam] = useState('Platform Infrastructure');
  const [formDueDate, setFormDueDate] = useState(getDefaultDueDateInput());
  const [formNote, setFormNote] = useState('');
  const [formAssetIds, setFormAssetIds] = useState<string[]>([]);
  const [savingForm, setSavingForm] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // NVD / OSV Lookup in Form Drawer
  const [lookingUpIntel, setLookingUpIntel] = useState(false);
  const [lookupNotice, setLookupNotice] = useState<{
    tone: 'success' | 'warning' | 'error';
    text: string;
  } | null>(null);

  const fetchVulnerabilities = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sortBy, sortOrder] = sortOption.split(':');
      const params = new URLSearchParams({
        page: String(page),
        limit: String(PAGE_SIZE),
        severity: severityFilter,
        status: statusFilter,
        source: sourceFilter,
        ownerTeam: teamFilter,
        sortBy,
        sortOrder,
      });
      if (search.trim()) {
        params.set('search', search.trim());
      }

      const data = await authorizedFetch<VulnerabilitiesListResponse>(
        `/vulnerabilities?${params.toString()}`,
      );
      setVulnerabilities(Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []);
      setTotalItems(data?.pagination?.total ?? 0);
      if (data?.summary) {
        setSummary(data.summary);
      }
      if (Array.isArray(data?.teams) && data.teams.length > 0) {
        setTeams(data.teams);
      }
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : 'Unable to load vulnerability inventory.',
      );
    } finally {
      setLoading(false);
    }
  }, [
    authorizedFetch,
    page,
    search,
    severityFilter,
    sortOption,
    sourceFilter,
    statusFilter,
    teamFilter,
  ]);

  useEffect(() => {
    if (!canManage) return;
    void fetchVulnerabilities();
  }, [canManage, fetchVulnerabilities]);

  useEffect(() => {
    if (!canManage) return;
    let active = true;
    authorizedFetch<VulnerabilityMetaResponse>('/vulnerabilities/meta')
      .then((meta) => {
        if (!active) return;
        setAssets(Array.isArray(meta?.assets) ? meta.assets : []);
        if (Array.isArray(meta?.teams) && meta.teams.length > 0) {
          setTeams(meta.teams);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [authorizedFetch, canManage]);

  const openDetailDrawer = async (vuln: Vulnerability) => {
    setSelectedVuln(vuln);
    setDetailIntel(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      const res = await authorizedFetch<{
        vulnerability: Vulnerability;
        intelligence: CveIntelligence | null;
      }>(`/vulnerabilities/${vuln.id}?enrich=true`);
      if (res?.vulnerability) {
        setSelectedVuln(res.vulnerability);
      }
      setDetailIntel(res?.intelligence ?? null);
    } catch (err) {
      setDetailError(
        err instanceof ApiError ? err.message : 'Unable to load CVE intelligence details.',
      );
    } finally {
      setDetailLoading(false);
    }
  };

  const handleRefreshDetailIntel = async () => {
    if (!selectedVuln) return;
    setRefreshingIntel(true);
    setDetailError(null);
    try {
      const res = await authorizedFetch<{ intelligence: CveIntelligence }>(
        `/vulnerabilities/intel?cve=${encodeURIComponent(selectedVuln.cve)}&bypassCache=true`,
      );
      setDetailIntel(res.intelligence);
    } catch (err) {
      setDetailError(
        err instanceof ApiError ? err.message : 'Unable to refresh NVD/OSV feeds.',
      );
    } finally {
      setRefreshingIntel(false);
    }
  };

  const openCreateDrawer = () => {
    setEditingVuln(null);
    setFormCve('');
    setFormTitle('');
    setFormSeverity('High');
    setFormCvss('8.2');
    setFormStatus('Unpatched');
    setFormSource('NVD');
    setFormPackage('');
    setFormTeam(teams[0] ?? 'Platform Infrastructure');
    setFormDueDate(getDefaultDueDateInput());
    setFormNote('');
    setFormAssetIds([]);
    setFormError(null);
    setLookupNotice(null);
    setCreateOpen(true);
  };

  const openEditDrawer = (v: Vulnerability) => {
    setCreateOpen(false);
    setEditingVuln(v);
    setFormCve(v.cve);
    setFormTitle(v.title);
    setFormSeverity(v.severity);
    setFormCvss(v.cvss.toFixed(1));
    setFormStatus(v.status);
    setFormSource(v.source ?? 'Manual');
    setFormPackage(v.affectedPackage);
    setFormTeam(v.ownerTeam);
    setFormDueDate(toDateInputValue(v.dueDateRaw));
    setFormNote(v.remediationNote);
    setFormAssetIds((v.linkedAssets ?? []).map((a) => a.assetId));
    setFormError(null);
    setLookupNotice(null);
  };

  const handleFetchCveIntelForForm = async () => {
    const candidate = formCve.trim();
    if (!candidate) {
      setLookupNotice({
        tone: 'error',
        text: 'Enter a CVE, GHSA, or OSV identifier first (e.g. CVE-2024-3094).',
      });
      return;
    }

    setLookingUpIntel(true);
    setLookupNotice(null);
    setFormError(null);

    try {
      const res = await authorizedFetch<{ intelligence: CveIntelligence }>(
        `/vulnerabilities/intel?cve=${encodeURIComponent(candidate)}`,
      );
      const intel = res.intelligence;
      setFormCve(intel.cve);
      if (intel.title) setFormTitle(intel.title);
      if (intel.cvss !== null) setFormCvss(intel.cvss.toFixed(1));
      if (intel.severity) setFormSeverity(intel.severity);
      if (intel.suggestedPackage) setFormPackage(intel.suggestedPackage);
      if (intel.suggestedRecommendation) setFormNote(intel.suggestedRecommendation);
      setFormSource(intel.recommendedSource);

      const nvdOk = intel.sources.nvd.status === 'ok';
      const osvOk = intel.sources.osv.status === 'ok';

      if (nvdOk || osvOk) {
        const activeFeeds = [nvdOk ? 'NVD' : null, osvOk ? 'OSV' : null]
          .filter(Boolean)
          .join(' & ');
        const warningNote =
          intel.sources.nvd.status === 'unavailable'
            ? ' (NVD temporarily unavailable — fallback applied)'
            : intel.sources.osv.status === 'unavailable'
              ? ' (OSV temporarily unavailable — fallback applied)'
              : '';
        setLookupNotice({
          tone: 'success',
          text: `Populated metadata from ${activeFeeds}${warningNote}.`,
        });
      } else {
        setLookupNotice({
          tone: 'warning',
          text:
            intel.sources.nvd.message ||
            intel.sources.osv.message ||
            'External CVE feeds returned no details; complete fields manually.',
        });
      }
    } catch (err) {
      setLookupNotice({
        tone: 'error',
        text:
          err instanceof ApiError
            ? err.message
            : 'Unable to query NVD/OSV intelligence feeds.',
      });
    } finally {
      setLookingUpIntel(false);
    }
  };

  const toggleFormAsset = (assetId: string, alreadyLinked: boolean) => {
    if (!isAdmin && editingVuln && alreadyLinked) {
      return;
    }
    setFormAssetIds((prev) =>
      prev.includes(assetId) ? prev.filter((id) => id !== assetId) : [...prev, assetId],
    );
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage) return;
    setSavingForm(true);
    setFormError(null);

    try {
      const res = await authorizedFetch<{ vulnerability: Vulnerability }>('/vulnerabilities', {
        method: 'POST',
        body: {
          cve: formCve.trim().toUpperCase(),
          title: formTitle.trim(),
          severity: formSeverity,
          cvss: Number(parseFloat(formCvss) || 0),
          status: formStatus,
          source: formSource,
          affectedPackage: formPackage.trim(),
          ownerTeam: formTeam.trim(),
          dueDate: formDueDate,
          recommendation: formNote.trim(),
          assetIds: formAssetIds,
        },
      });

      const created = res.vulnerability;
      setCreateOpen(false);
      setFeedback(
        `Logged ${created.cve} (${created.severity} · CVSS ${created.cvss.toFixed(1)}) across ${created.assetCount} linked asset(s).`,
      );
      onVulnerabilitiesChanged?.('Logged vulnerability advisory', created.cve);
      await fetchVulnerabilities();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Failed to log vulnerability.');
    } finally {
      setSavingForm(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingVuln || !canManage) return;
    setSavingForm(true);
    setFormError(null);

    try {
      const res = await authorizedFetch<{ vulnerability: Vulnerability }>(
        `/vulnerabilities/${editingVuln.id}`,
        {
          method: 'PATCH',
          body: {
            cve: formCve.trim().toUpperCase(),
            title: formTitle.trim(),
            severity: formSeverity,
            cvss: Number(parseFloat(formCvss) || editingVuln.cvss),
            status: formStatus,
            source: formSource,
            affectedPackage: formPackage.trim(),
            ownerTeam: formTeam.trim(),
            dueDate: formDueDate,
            recommendation: formNote.trim(),
            assetIds: formAssetIds,
          },
        },
      );

      const updated = res.vulnerability;
      setEditingVuln(null);
      if (selectedVuln?.id === updated.id) {
        setSelectedVuln(updated);
      }
      setFeedback(`Updated ${updated.cve} (${updated.status} · ${updated.ownerTeam}).`);
      onVulnerabilitiesChanged?.(`Updated ${updated.cve} remediation status to`, updated.status);
      await fetchVulnerabilities();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Failed to update vulnerability.');
    } finally {
      setSavingForm(false);
    }
  };

  const handleQuickStatusUpdate = async (status: VulnerabilityStatus) => {
    if (!selectedVuln || !canManage) return;
    setUpdatingStatus(true);
    setDetailError(null);
    try {
      const res = await authorizedFetch<{ vulnerability: Vulnerability }>(
        `/vulnerabilities/${selectedVuln.id}`,
        {
          method: 'PATCH',
          body: { status },
        },
      );
      setSelectedVuln(res.vulnerability);
      setFeedback(`Updated ${res.vulnerability.cve} remediation status to ${status}.`);
      onVulnerabilitiesChanged?.(`Updated ${res.vulnerability.cve} status to`, status);
      await fetchVulnerabilities();
    } catch (err) {
      setDetailError(err instanceof ApiError ? err.message : 'Unable to update patch status.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAssetPatchStatusChange = async (
    assetId: string,
    hostname: string,
    patchStatus: VulnerabilityStatus,
  ) => {
    if (!selectedVuln || !canManage) return;
    setUpdatingAssetId(assetId);
    setDetailError(null);
    try {
      const res = await authorizedFetch<{ vulnerability: Vulnerability }>(
        `/vulnerabilities/${selectedVuln.id}`,
        {
          method: 'PATCH',
          body: {
            assetPatchUpdates: [{ assetId, patchStatus }],
          },
        },
      );
      setSelectedVuln(res.vulnerability);
      setFeedback(`Updated ${hostname} patch state for ${res.vulnerability.cve} to ${patchStatus}.`);
      onVulnerabilitiesChanged?.(`Updated ${res.vulnerability.cve} asset patch status on`, hostname);
      await fetchVulnerabilities();
    } catch (err) {
      setDetailError(
        err instanceof ApiError ? err.message : 'Unable to update asset patch status.',
      );
    } finally {
      setUpdatingAssetId(null);
    }
  };

  const resetFilters = () => {
    setSearch('');
    setSeverityFilter('All');
    setStatusFilter('All');
    setSourceFilter('All');
    setTeamFilter('All');
    setSortOption('cvss:desc');
    setPage(1);
  };

  const existingLinkedSet = new Set((editingVuln?.linkedAssets ?? []).map((a) => a.assetId));

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Exposure & Patch Governance"
        title="Vulnerability Management"
        description="Prioritize CVEs by CVSS v3.1 score, asset exposure links, and live NVD/OSV intelligence."
        actions={
          <button
            type="button"
            onClick={openCreateDrawer}
            className="inline-flex h-10 items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all whitespace-nowrap"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            Log Vulnerability
          </button>
        }
      />

      {feedback && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
            {feedback}
          </span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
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
            onClick={() => void fetchVulnerabilities()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/30 px-2.5 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <KpiCard
          title="Open CVEs"
          value={summary.unpatchedCount}
          delta={`${summary.dueWithin48hCount} due within 48h`}
          trend={summary.dueWithin48hCount > 0 ? 'up-warn' : 'neutral'}
          context={`${summary.inRemediationCount} in remediation · ${summary.patchedCount} patched`}
          icon={Bug}
          accent="cyan"
        />
        <KpiCard
          title="Critical Exposures"
          value={summary.criticalCount}
          delta={`${summary.criticalOpenCount} unpatched critical`}
          trend={summary.criticalOpenCount > 0 ? 'up-warn' : 'down-good'}
          context={`High: ${summary.highCount} · Med: ${summary.mediumCount} · Low: ${summary.lowCount}`}
          icon={ShieldAlert}
          accent="rose"
        />
        <KpiCard
          title="Impacted Assets"
          value={summary.impactedAssetsCount}
          delta={`${summary.mitigatedCount + summary.patchedCount} mitigated/patched`}
          trend="up-good"
          context="tracked via asset_vulnerabilities"
          icon={CheckCircle2}
          accent="emerald"
        />
      </div>

      {/* Severity & Remediation Distribution Bar */}
      <GlassCard className="px-5 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 text-slate-300 font-medium">
            <Layers className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <span>Severity Breakdown ({summary.total} tracked CVEs)</span>
          </div>
          <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
            <span className="text-rose-300">Critical: {summary.criticalCount}</span>
            <span className="text-amber-300">High: {summary.highCount}</span>
            <span className="text-cyan-300">Medium: {summary.mediumCount}</span>
            <span className="text-emerald-300">Low: {summary.lowCount}</span>
            <span className="text-slate-400 border-l border-slate-800 pl-4">
              Unpatched: {summary.strictlyUnpatchedCount}
            </span>
          </div>
        </div>
      </GlassCard>

      {/* Search, Filter & Sort Controls */}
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
              placeholder="Search CVE ID, advisory, package, asset, or team..."
              className="w-full rounded-xl border border-slate-700/70 bg-slate-950/60 py-2 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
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
              aria-label="Filter by patch status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'All' | VulnerabilityStatus);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Patch States ({summary.total})</option>
              <option value="Unpatched">Unpatched ({summary.strictlyUnpatchedCount})</option>
              <option value="In Remediation">In Remediation ({summary.inRemediationCount})</option>
              <option value="Mitigated">Mitigated ({summary.mitigatedCount})</option>
              <option value="Patched">Patched ({summary.patchedCount})</option>
            </select>

            <select
              aria-label="Filter by advisory source"
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value as 'All' | VulnerabilitySource);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Sources</option>
              <option value="NVD">NVD</option>
              <option value="OSV">OSV</option>
              <option value="Scanner">Scanner</option>
              <option value="Manual">Manual</option>
            </select>

            <select
              aria-label="Filter by owner team"
              value={teamFilter}
              onChange={(e) => {
                setTeamFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="All">All Teams</option>
              {teams.map((team) => (
                <option key={team} value={team}>
                  {team}
                </option>
              ))}
            </select>

            <select
              aria-label="Sort vulnerabilities"
              value={sortOption}
              onChange={(e) => {
                setSortOption(e.target.value as SortOption);
                setPage(1);
              }}
              className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              <option value="cvss:desc">Sort: Highest CVSS</option>
              <option value="severity:desc">Sort: Highest Severity</option>
              <option value="due_date:asc">Sort: Nearest Due Date</option>
              <option value="discovered_at:desc">Sort: Recently Discovered</option>
              <option value="cve:desc">Sort: CVE Identifier</option>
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
                <th className="py-3.5 pl-6 pr-3">CVE & Source</th>
                <th className="py-3.5 px-3">Advisory & Package</th>
                <th className="py-3.5 px-3">CVSS</th>
                <th className="py-3.5 px-3">Severity</th>
                <th className="py-3.5 px-3">Linked Assets</th>
                <th className="py-3.5 px-3">Status</th>
                <th className="py-3.5 px-3">Due Date</th>
                <th className="py-3.5 pl-3 pr-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-sm">
              {loading &&
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={`vuln-skeleton-${idx}`} className="animate-pulse">
                    <td className="py-4 pl-6 pr-3">
                      <div className="h-3.5 w-28 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-56 rounded bg-slate-800" />
                      <div className="mt-1.5 h-3 w-36 rounded bg-slate-800/70" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-10 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-16 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-20 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3.5 w-20 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 pl-3 pr-6 text-right">
                      <div className="ml-auto h-7 w-28 rounded bg-slate-800" />
                    </td>
                  </tr>
                ))}

              {!loading &&
                vulnerabilities.map((vuln) => (
                  <tr key={vuln.id} className="transition-colors hover:bg-slate-800/40">
                    <td className="py-3.5 pl-6 pr-3 whitespace-nowrap">
                      <p className="font-mono text-xs font-semibold text-cyan-300">{vuln.cve}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {vuln.source ?? 'Manual'}
                      </p>
                    </td>
                    <td className="py-3.5 px-3 min-w-[230px]">
                      <p className="font-medium text-slate-100">{vuln.title}</p>
                      <p className="mt-0.5 font-mono text-xs text-slate-500">
                        {vuln.affectedPackage} · {vuln.ownerTeam}
                      </p>
                    </td>
                    <td className="py-3.5 px-3 font-mono text-xs font-semibold text-white tabular-nums">
                      {vuln.cvss.toFixed(1)}
                    </td>
                    <td className="py-3.5 px-3">
                      <SeverityText severity={vuln.severity} />
                    </td>
                    <td className="py-3.5 px-3 font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                      {vuln.assetCount} {vuln.assetCount === 1 ? 'host' : 'hosts'}
                    </td>
                    <td className="py-3.5 px-3">
                      <VulnerabilityStatusText status={vuln.status} />
                    </td>
                    <td className="py-3.5 px-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                      {vuln.dueDate}
                    </td>
                    <td className="py-3.5 pl-3 pr-6 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => void openDetailDrawer(vuln)}
                          aria-label={`View ${vuln.cve}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 hover:text-cyan-200 transition-colors"
                        >
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                          View
                        </button>
                        <button
                          type="button"
                          onClick={() => openEditDrawer(vuln)}
                          aria-label={`Edit ${vuln.cve}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/20 transition-colors"
                        >
                          <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                          Edit
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>

        {!loading && vulnerabilities.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-200">No matching vulnerabilities</p>
            <p className="mt-1 text-xs text-slate-400">
              {search ||
              severityFilter !== 'All' ||
              statusFilter !== 'All' ||
              sourceFilter !== 'All' ||
              teamFilter !== 'All'
                ? 'Clear active search terms or status filters to inspect all CVEs.'
                : 'No CVE advisories have been recorded in Supabase yet.'}
            </p>
            <div className="mt-4 flex items-center justify-center gap-2">
              {(search ||
                severityFilter !== 'All' ||
                statusFilter !== 'All' ||
                sourceFilter !== 'All' ||
                teamFilter !== 'All') && (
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
                onClick={openCreateDrawer}
                className="rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400"
              >
                Log Vulnerability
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

      {/* View CVE Details, Asset Mapping & Live NVD/OSV Intelligence Drawer */}
      <SlideOverDrawer
        open={Boolean(selectedVuln)}
        onClose={() => {
          setSelectedVuln(null);
          setDetailIntel(null);
          setDetailError(null);
        }}
        title={selectedVuln?.title ?? ''}
        subtitle={
          selectedVuln
            ? `${selectedVuln.cve} · CVSS ${selectedVuln.cvss.toFixed(1)} · Source: ${selectedVuln.source ?? 'Manual'}`
            : ''
        }
      >
        {selectedVuln && (
          <div className="space-y-6">
            {detailError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
              >
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" aria-hidden="true" />
                <span>{detailError}</span>
              </div>
            )}

            <div className="grid grid-cols-2 gap-4 border-b border-slate-800 pb-5 text-xs">
              <div>
                <p className="text-slate-400">Severity</p>
                <div className="mt-1">
                  <SeverityText severity={selectedVuln.severity} />
                </div>
              </div>
              <div>
                <p className="text-slate-400">Current Status</p>
                <div className="mt-1">
                  <VulnerabilityStatusText status={selectedVuln.status} />
                </div>
              </div>
              <div>
                <p className="text-slate-400">Affected Package</p>
                <p className="mt-1 font-mono text-slate-200">{selectedVuln.affectedPackage}</p>
              </div>
              <div>
                <p className="text-slate-400">Owner Team</p>
                <p className="mt-1 text-slate-200">{selectedVuln.ownerTeam}</p>
              </div>
              <div>
                <p className="text-slate-400">Discovered</p>
                <p className="mt-1 font-mono text-slate-200">{selectedVuln.discoveredAt}</p>
              </div>
              <div>
                <p className="text-slate-400">Remediation Due</p>
                <p className="mt-1 font-mono text-slate-200">{selectedVuln.dueDate}</p>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-300">Remediation Plan</h3>
              <p className="mt-2 text-sm text-slate-300 leading-relaxed">
                {selectedVuln.remediationNote}
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2.5">
                Quick Patch Status Update
              </h3>
              <div className="grid grid-cols-2 gap-2">
                {(['Unpatched', 'In Remediation', 'Mitigated', 'Patched'] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    disabled={updatingStatus}
                    onClick={() => void handleQuickStatusUpdate(status)}
                    className={`rounded-xl border px-3 py-2.5 text-xs font-medium transition-colors disabled:opacity-60 ${
                      selectedVuln.status === status
                        ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                        : 'border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-600'
                    }`}
                  >
                    {status}
                  </button>
                ))}
              </div>
            </div>

            {/* Linked Assets (asset_vulnerabilities) */}
            <div className="border-t border-slate-800 pt-5">
              <div className="flex items-center justify-between mb-3">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Server className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                  Impacted Assets ({selectedVuln.linkedAssets?.length ?? selectedVuln.assetCount})
                </h3>
                <button
                  type="button"
                  onClick={() => openEditDrawer(selectedVuln)}
                  className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
                >
                  Manage Links
                </button>
              </div>

              {selectedVuln.linkedAssets && selectedVuln.linkedAssets.length > 0 ? (
                <div className="space-y-2.5">
                  {selectedVuln.linkedAssets.map((asset) => (
                    <div
                      key={asset.assetId}
                      className="flex flex-col gap-2 rounded-xl border border-slate-800/80 bg-slate-900/50 px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0">
                        <p className="font-mono text-xs font-semibold text-slate-100 truncate">
                          {asset.hostname}
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-400">
                          {asset.environment} · {asset.assetType} · {asset.criticality}
                          {asset.ipAddress ? ` · ${asset.ipAddress}` : ''}
                        </p>
                      </div>
                      <select
                        aria-label={`Patch status for ${asset.hostname}`}
                        value={asset.patchStatus}
                        disabled={updatingAssetId === asset.assetId}
                        onChange={(e) =>
                          void handleAssetPatchStatusChange(
                            asset.assetId,
                            asset.hostname,
                            e.target.value as VulnerabilityStatus,
                          )
                        }
                        className="rounded-lg border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs font-medium text-slate-200 focus:border-cyan-400 focus:outline-none disabled:opacity-50"
                      >
                        <option value="Unpatched">Unpatched</option>
                        <option value="In Remediation">In Remediation</option>
                        <option value="Mitigated">Mitigated</option>
                        <option value="Patched">Patched</option>
                      </select>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="rounded-xl border border-dashed border-slate-800 px-3.5 py-4 text-xs text-slate-400">
                  No inventory hosts linked yet. Use Manage Links or Edit to map assets in{' '}
                  <span className="font-mono text-slate-300">asset_vulnerabilities</span>.
                </p>
              )}
            </div>

            {/* External NVD v2 & OSV v1 Intelligence Panel */}
            <div className="border-t border-slate-800 pt-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Globe className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                  External CVE Intelligence (NVD &amp; OSV)
                </h3>
                <button
                  type="button"
                  disabled={refreshingIntel || detailLoading}
                  onClick={() => void handleRefreshDetailIntel()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:border-cyan-400/40 hover:text-cyan-200 disabled:opacity-50"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${refreshingIntel ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  {refreshingIntel ? 'Syncing...' : 'Refresh Intel'}
                </button>
              </div>

              {detailLoading && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 text-xs text-slate-400 animate-pulse">
                  Querying NVD v2 &amp; OSV v1 feeds for {selectedVuln.cve}...
                </div>
              )}

              {!detailLoading && detailIntel && (
                <div className="space-y-3 rounded-xl border border-slate-800/90 bg-slate-950/60 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                      <span
                        className={
                          detailIntel.sources.nvd.status === 'ok'
                            ? 'text-emerald-300'
                            : detailIntel.sources.nvd.status === 'unavailable'
                              ? 'text-amber-300'
                              : 'text-slate-400'
                        }
                      >
                        NVD: {formatSourceStatusLabel(detailIntel.sources.nvd.status)}
                      </span>
                      <span
                        className={
                          detailIntel.sources.osv.status === 'ok'
                            ? 'text-emerald-300'
                            : detailIntel.sources.osv.status === 'unavailable'
                              ? 'text-amber-300'
                              : 'text-slate-400'
                        }
                      >
                        OSV: {formatSourceStatusLabel(detailIntel.sources.osv.status)}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      Published: {formatIntelDate(detailIntel.publishedAt)}
                    </span>
                  </div>

                  <p className="text-slate-300 leading-relaxed">{detailIntel.description}</p>

                  {detailIntel.cvssVector && (
                    <div className="rounded-lg bg-slate-900/80 px-2.5 py-1.5 font-mono text-[11px] text-cyan-300 break-all">
                      Vector: {detailIntel.cvssVector}
                    </div>
                  )}

                  {detailIntel.affectedProducts.length > 0 && (
                    <div>
                      <p className="font-semibold text-slate-300 mb-1.5">
                        Affected Products &amp; Versions
                      </p>
                      <ul className="space-y-1">
                        {detailIntel.affectedProducts.slice(0, 6).map((prod, idx) => (
                          <li
                            key={`${prod.product}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-900/50 px-2.5 py-1.5 font-mono text-[11px]"
                          >
                            <span className="text-slate-200">
                              {prod.ecosystem ? `${prod.ecosystem}: ` : ''}
                              {prod.product}
                            </span>
                            <span className="text-slate-400">{prod.versions.join(', ')}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {detailIntel.references.length > 0 && (
                    <div>
                      <p className="font-semibold text-slate-300 mb-1.5">Advisory References</p>
                      <ul className="space-y-1">
                        {detailIntel.references.slice(0, 5).map((ref) => (
                          <li key={ref.url}>
                            <a
                              href={ref.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 text-[11px] text-cyan-300 hover:text-cyan-200 break-all"
                            >
                              <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{ref.url}</span>
                            </a>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </SlideOverDrawer>

      {/* Create or Edit Vulnerability Drawer */}
      <SlideOverDrawer
        open={createOpen || Boolean(editingVuln)}
        onClose={() => {
          setCreateOpen(false);
          setEditingVuln(null);
          setFormError(null);
          setLookupNotice(null);
        }}
        title={editingVuln ? `Edit ${editingVuln.cve}` : 'Log New Vulnerability'}
        subtitle="Supabase Persistence · NVD & OSV Intelligence"
      >
        <form onSubmit={editingVuln ? handleEditSubmit : handleCreateSubmit} className="space-y-4">
          {formError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" aria-hidden="true" />
              <span>{formError}</span>
            </div>
          )}

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="vuln-cve" className="block text-xs font-medium text-slate-300">
                CVE / Advisory Identifier
              </label>
              <button
                type="button"
                disabled={lookingUpIntel}
                onClick={() => void handleFetchCveIntelForForm()}
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
              >
                <Sparkles className="h-3 w-3" aria-hidden="true" />
                {lookingUpIntel ? 'Fetching...' : 'Fetch NVD / OSV'}
              </button>
            </div>
            <input
              id="vuln-cve"
              type="text"
              value={formCve}
              onChange={(e) => setFormCve(e.target.value)}
              placeholder="CVE-2024-3094 or GHSA-xxxx-xxxx-xxxx"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
              required
            />
            {lookupNotice && (
              <p
                className={`mt-1.5 text-[11px] ${
                  lookupNotice.tone === 'success'
                    ? 'text-emerald-300'
                    : lookupNotice.tone === 'warning'
                      ? 'text-amber-300'
                      : 'text-rose-300'
                }`}
              >
                {lookupNotice.text}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="vuln-title" className="block text-xs font-medium text-slate-300 mb-1.5">
              Advisory Title
            </label>
            <input
              id="vuln-title"
              type="text"
              value={formTitle}
              onChange={(e) => setFormTitle(e.target.value)}
              placeholder="e.g. Kubernetes Ingress Controller Path Normalization Bypass"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              required
              minLength={3}
            />
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label htmlFor="vuln-cvss" className="block text-xs font-medium text-slate-300 mb-1.5">
                CVSS Score
              </label>
              <input
                id="vuln-cvss"
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={formCvss}
                onChange={(e) => setFormCvss(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
                required
              />
            </div>

            <div>
              <label htmlFor="vuln-sev" className="block text-xs font-medium text-slate-300 mb-1.5">
                Severity
              </label>
              <select
                id="vuln-sev"
                value={formSeverity}
                onChange={(e) => setFormSeverity(e.target.value as Severity)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="vuln-source"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Source
              </label>
              <select
                id="vuln-source"
                value={formSource}
                onChange={(e) => setFormSource(e.target.value as VulnerabilitySource)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="NVD">NVD</option>
                <option value="OSV">OSV</option>
                <option value="Scanner">Scanner</option>
                <option value="Manual">Manual</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="vuln-status"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Patch Status
              </label>
              <select
                id="vuln-status"
                value={formStatus}
                onChange={(e) => setFormStatus(e.target.value as VulnerabilityStatus)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                <option value="Unpatched">Unpatched</option>
                <option value="In Remediation">In Remediation</option>
                <option value="Mitigated">Mitigated</option>
                <option value="Patched">Patched</option>
              </select>
            </div>

            <div>
              <label htmlFor="vuln-pkg" className="block text-xs font-medium text-slate-300 mb-1.5">
                Affected Package
              </label>
              <input
                id="vuln-pkg"
                type="text"
                value={formPackage}
                onChange={(e) => setFormPackage(e.target.value)}
                placeholder="e.g. envoyproxy 1.30.1"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
                required
                minLength={2}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="vuln-team" className="block text-xs font-medium text-slate-300 mb-1.5">
                Assigned Owner Team
              </label>
              <select
                id="vuln-team"
                value={formTeam}
                onChange={(e) => setFormTeam(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              >
                {Array.from(new Set([...teams, formTeam].filter(Boolean))).map((team) => (
                  <option key={team} value={team}>
                    {team}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="vuln-due" className="block text-xs font-medium text-slate-300 mb-1.5">
                SLA Due Date
              </label>
              <input
                id="vuln-due"
                type="date"
                value={formDueDate}
                onChange={(e) => setFormDueDate(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
                required
              />
            </div>
          </div>

          {/* Linked Assets Multi-Select */}
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <span className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
                <Database className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                Affected Assets ({formAssetIds.length} selected)
              </span>
              {!isAdmin && editingVuln && existingLinkedSet.size > 0 && (
                <span className="text-[11px] text-slate-400">Admin required to unlink hosts</span>
              )}
            </div>
            <div className="max-h-36 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950/70 p-2 space-y-1">
              {assets.map((asset) => {
                const checked = formAssetIds.includes(asset.id);
                const locked = !isAdmin && Boolean(editingVuln) && existingLinkedSet.has(asset.id);
                return (
                  <label
                    key={asset.id}
                    className={`flex items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-xs transition-colors ${
                      locked
                        ? 'text-slate-400 cursor-not-allowed'
                        : 'text-slate-200 hover:bg-slate-900 cursor-pointer'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={locked}
                        onChange={() => toggleFormAsset(asset.id, existingLinkedSet.has(asset.id))}
                        className="rounded border-slate-600 bg-slate-900 text-cyan-400 focus:ring-cyan-400"
                      />
                      <span className="font-mono truncate">{asset.hostname}</span>
                    </span>
                    <span className="text-[11px] text-slate-500 shrink-0">
                      {asset.environment} · {asset.criticality}
                    </span>
                  </label>
                );
              })}
              {assets.length === 0 && (
                <p className="px-2 py-2 text-xs text-slate-500">
                  No inventory assets loaded.
                </p>
              )}
            </div>
          </div>

          <div>
            <label htmlFor="vuln-note" className="block text-xs font-medium text-slate-300 mb-1.5">
              Remediation Recommendation
            </label>
            <textarea
              id="vuln-note"
              rows={3}
              value={formNote}
              onChange={(e) => setFormNote(e.target.value)}
              placeholder="Document upgrade version, compensating WAF rule, or maintenance window..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              required
              minLength={5}
            />
          </div>

          <div className="pt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setCreateOpen(false);
                setEditingVuln(null);
                setFormError(null);
                setLookupNotice(null);
              }}
              className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingForm}
              className="rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400 disabled:opacity-60"
            >
              {savingForm ? 'Saving...' : editingVuln ? 'Save Changes' : 'Log Vulnerability'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
};
