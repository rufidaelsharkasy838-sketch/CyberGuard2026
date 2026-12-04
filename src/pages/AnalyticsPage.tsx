import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Bell,
  Bug,
  CheckCircle2,
  Clock,
  Download,
  RefreshCw,
  Server,
  ShieldCheck,
  TrendingDown,
  Users,
} from 'lucide-react';
import {
  AnalyticsRange,
  AnalyticsResponseDto,
  PageId,
} from '../types/cyberguard';
import { useAuth } from '../context/AuthContext';
import {
  InteractiveDonutChart,
  InteractiveIncidentLineChart,
  InteractiveVulnerabilityTrendChart,
} from '../components/charts/InteractiveCharts';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';

interface AnalyticsPageProps {
  refreshTrigger?: number;
  onNavigate?: (page: PageId) => void;
}

function defaultCustomDates() {
  const end = new Date();
  const start = new Date(end.getTime() - 29 * 86_400_000);
  return {
    startDate: start.toISOString().slice(0, 10),
    endDate: end.toISOString().slice(0, 10),
  };
}

export const AnalyticsPage: React.FC<AnalyticsPageProps> = ({
  refreshTrigger = 0,
  onNavigate,
}) => {
  const { user, authorizedFetch } = useAuth();
  const initialCustom = defaultCustomDates();

  const [range, setRange] = useState<AnalyticsRange>('30d');
  const [draftStartDate, setDraftStartDate] = useState(initialCustom.startDate);
  const [draftEndDate, setDraftEndDate] = useState(initialCustom.endDate);
  const [appliedStartDate, setAppliedStartDate] = useState(initialCustom.startDate);
  const [appliedEndDate, setAppliedEndDate] = useState(initialCustom.endDate);
  const [dateValidationError, setDateValidationError] = useState<string | null>(null);

  const [report, setReport] = useState<AnalyticsResponseDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  const buildQueryString = useCallback(() => {
    const params = new URLSearchParams();
    params.set('range', range);
    if (range === 'custom') {
      params.set('startDate', appliedStartDate);
      params.set('endDate', appliedEndDate);
    }
    return params.toString();
  }, [appliedEndDate, appliedStartDate, range]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);

    const qs = buildQueryString();
    authorizedFetch<AnalyticsResponseDto>(`/analytics?${qs}`)
      .then((data) => {
        if (!active) return;
        setReport(data);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unable to load analytics data');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [authorizedFetch, buildQueryString, refreshTrigger, reloadTick]);

  const handleSelectPreset = (preset: Exclude<AnalyticsRange, 'custom'>) => {
    setDateValidationError(null);
    setNotice(null);
    setRange(preset);
  };

  const handleSelectCustom = () => {
    setDateValidationError(null);
    setNotice(null);
    if (report?.window) {
      setDraftStartDate(report.window.startDate);
      setDraftEndDate(report.window.endDate);
      setAppliedStartDate(report.window.startDate);
      setAppliedEndDate(report.window.endDate);
    }
    setRange('custom');
  };

  const handleApplyCustomRange = (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    if (!draftStartDate || !draftEndDate) {
      setDateValidationError('Please select both a start date and an end date.');
      return;
    }
    if (draftStartDate > draftEndDate) {
      setDateValidationError('Start date must be on or before the end date.');
      return;
    }
    setDateValidationError(null);
    setAppliedStartDate(draftStartDate);
    setAppliedEndDate(draftEndDate);
    setRange('custom');
    setReloadTick((t) => t + 1);
  };

  const handleExport = async () => {
    setExporting(true);
    setError(null);
    setNotice(null);
    try {
      const qs = buildQueryString();
      const res = await authorizedFetch<{ filename: string; csv: string; generatedAt: string }>(
        `/analytics/export?${qs}`,
      );
      if (typeof window !== 'undefined' && typeof document !== 'undefined') {
        const blob = new Blob([res.csv], { type: 'text/csv;charset=utf-8;' });
        const objectUrl = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = res.filename || 'cyberguard-analytics.csv';
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.URL.revokeObjectURL(objectUrl);
      }
      setNotice(`Exported analytics summary (${res.filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to export analytics summary');
    } finally {
      setExporting(false);
    }
  };

  const scopeTitle =
    report?.scope === 'personal' || user?.role === 'Employee'
      ? 'Personal Security Reporting Analytics'
      : report?.scope === 'security' || user?.role === 'Security Analyst'
        ? 'SOC Security Intelligence & Remediation'
        : 'Organization-Wide Security Analytics';

  const scopeDescription =
    report?.scope === 'personal' || user?.role === 'Employee'
      ? 'Live summary of incidents you reported to CyberGuard SOC and your personal alert posture.'
      : report?.scope === 'security' || user?.role === 'Security Analyst'
        ? 'Live incident telemetry, SLA adherence, CVE exposure, and asset patching progress.'
        : 'Live organization-wide incident velocity, CVE remediation coverage, asset risk, and governance posture.';

  const incidents = report?.incidents;
  const vulnerabilities = report?.vulnerabilities ?? null;
  const governance = report?.governance ?? null;
  const personalAlerts = report?.personalAlerts ?? null;

  const incidentSeveritySegments = incidents
    ? [
        { label: 'Critical', value: incidents.bySeverity.Critical, color: '#FB7185' },
        { label: 'High', value: incidents.bySeverity.High, color: '#F59E0B' },
        { label: 'Medium', value: incidents.bySeverity.Medium, color: '#38BDF8' },
        { label: 'Low', value: incidents.bySeverity.Low, color: '#64748B' },
      ]
    : [];

  const vulnSeveritySegments = vulnerabilities
    ? [
        { label: 'Critical', value: vulnerabilities.bySeverity.Critical, color: '#FB7185' },
        { label: 'High', value: vulnerabilities.bySeverity.High, color: '#F59E0B' },
        { label: 'Medium', value: vulnerabilities.bySeverity.Medium, color: '#38BDF8' },
        { label: 'Low', value: vulnerabilities.bySeverity.Low, color: '#64748B' },
      ]
    : [];

  const incidentStatusEntries: Array<{
    label: 'Open' | 'Investigating' | 'Contained' | 'Resolved';
    value: number;
    barClass: string;
  }> = incidents
    ? [
        { label: 'Open', value: incidents.byStatus.Open, barClass: 'bg-rose-400' },
        { label: 'Investigating', value: incidents.byStatus.Investigating, barClass: 'bg-amber-400' },
        { label: 'Contained', value: incidents.byStatus.Contained, barClass: 'bg-violet-400' },
        { label: 'Resolved', value: incidents.byStatus.Resolved, barClass: 'bg-emerald-400' },
      ]
    : [];

  const vulnStatusEntries: Array<{
    label: 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';
    value: number;
    barClass: string;
  }> = vulnerabilities
    ? [
        { label: 'Unpatched', value: vulnerabilities.byStatus.Unpatched, barClass: 'bg-rose-400' },
        {
          label: 'In Remediation',
          value: vulnerabilities.byStatus['In Remediation'],
          barClass: 'bg-amber-400',
        },
        { label: 'Mitigated', value: vulnerabilities.byStatus.Mitigated, barClass: 'bg-cyan-400' },
        { label: 'Patched', value: vulnerabilities.byStatus.Patched, barClass: 'bg-emerald-400' },
      ]
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Security Intelligence"
        title={scopeTitle}
        description={scopeDescription}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
              {(
                [
                  { id: '7d', label: '7 Days' },
                  { id: '30d', label: '30 Days' },
                  { id: '90d', label: '90 Days' },
                ] as const
              ).map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleSelectPreset(preset.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    range === preset.id
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
              <button
                type="button"
                onClick={handleSelectCustom}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  range === 'custom'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Custom
              </button>
            </div>

            <button
              type="button"
              onClick={() => setReloadTick((t) => t + 1)}
              disabled={loading}
              aria-label="Refresh analytics"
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
              onClick={() => void handleExport()}
              disabled={exporting || loading || !report}
              className="inline-flex h-9 items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/70 px-3.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              {exporting ? 'Exporting...' : 'Export Summary'}
            </button>
          </div>
        }
      />

      {range === 'custom' && (
        <GlassCard className="p-4">
          <form
            onSubmit={handleApplyCustomRange}
            className="flex flex-wrap items-end gap-4"
          >
            <div>
              <label
                htmlFor="analytics-start-date"
                className="block text-[11px] font-medium text-slate-400 mb-1"
              >
                Start Date
              </label>
              <input
                id="analytics-start-date"
                type="date"
                value={draftStartDate}
                onChange={(e) => setDraftStartDate(e.target.value)}
                className="h-9 rounded-lg border border-slate-700 bg-slate-900/80 px-3 font-mono text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor="analytics-end-date"
                className="block text-[11px] font-medium text-slate-400 mb-1"
              >
                End Date
              </label>
              <input
                id="analytics-end-date"
                type="date"
                value={draftEndDate}
                onChange={(e) => setDraftEndDate(e.target.value)}
                className="h-9 rounded-lg border border-slate-700 bg-slate-900/80 px-3 font-mono text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="inline-flex h-9 items-center rounded-lg border border-cyan-400/35 bg-cyan-500/15 px-4 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors whitespace-nowrap shrink-0"
            >
              Apply Range
            </button>
            {dateValidationError && (
              <p className="text-xs text-rose-300" role="alert">
                {dateValidationError}
              </p>
            )}
          </form>
        </GlassCard>
      )}

      {report?.window && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span className="font-mono tabular-nums">
            Window: {report.window.startDate} to {report.window.endDate} · {report.window.days} days
          </span>
          <span className="font-mono text-slate-500">
            Scope: {report.scope}
          </span>
        </div>
      )}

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

      {loading && !report && (
        <div className="space-y-6" aria-busy="true" aria-label="Loading analytics telemetry">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {[0, 1, 2, 3].map((idx) => (
              <GlassCard key={idx} className="p-5 animate-pulse">
                <div className="h-3 w-28 rounded bg-slate-800" />
                <div className="mt-3 h-8 w-20 rounded bg-slate-800" />
                <div className="mt-4 h-3 w-36 rounded bg-slate-800/80" />
              </GlassCard>
            ))}
          </div>
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <GlassCard className="p-6 lg:col-span-8 animate-pulse">
              <div className="h-4 w-56 rounded bg-slate-800" />
              <div className="mt-4 h-56 rounded-xl bg-slate-900/70" />
            </GlassCard>
            <GlassCard className="p-6 lg:col-span-4 animate-pulse">
              <div className="h-4 w-40 rounded bg-slate-800" />
              <div className="mt-6 h-48 rounded-xl bg-slate-900/70" />
            </GlassCard>
          </div>
        </div>
      )}

      {report && incidents && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              title={report.scope === 'personal' ? 'My Reports in Window' : 'Incidents in Window'}
              value={incidents.totalInRange}
              delta={`${incidents.activeCount} active`}
              trend={incidents.criticalActiveCount > 0 ? 'up-warn' : 'neutral'}
              context={`${incidents.allTimeTotal} all-time visible`}
              icon={BarChart3}
              accent="cyan"
              onClick={onNavigate ? () => onNavigate('incidents') : undefined}
            />
            <KpiCard
              title="Mean Time to Resolve"
              value={incidents.mttrDisplay}
              delta={`${incidents.resolvedCount} resolved`}
              trend={incidents.resolvedCount > 0 ? 'down-good' : 'neutral'}
              context={
                incidents.containmentRatePct !== null
                  ? `${incidents.containmentRatePct}% contained or resolved`
                  : 'Awaiting resolved incidents'
              }
              icon={TrendingDown}
              accent="emerald"
            />
            <KpiCard
              title="SLA Compliance"
              value={incidents.slaCompliancePct !== null ? `${incidents.slaCompliancePct}%` : 'N/A'}
              delta={`${incidents.criticalActiveCount} active critical`}
              trend={
                incidents.slaCompliancePct === null
                  ? 'neutral'
                  : incidents.slaCompliancePct >= 90
                    ? 'up-good'
                    : 'up-warn'
              }
              context="Measured against SLA targets"
              icon={ShieldCheck}
              accent="blue"
            />
            {report.permissions.canViewVulnerabilities && vulnerabilities ? (
              <KpiCard
                title="Patching Progress"
                value={
                  vulnerabilities.patchingProgressPct !== null
                    ? `${vulnerabilities.patchingProgressPct}%`
                    : 'N/A'
                }
                delta={`${vulnerabilities.bySeverity.Critical} critical CVEs`}
                trend={vulnerabilities.byStatus.Unpatched > 0 ? 'up-warn' : 'up-good'}
                context={`${vulnerabilities.affectedAssets.impactedAssetsCount} impacted assets`}
                icon={Bug}
                accent="violet"
                onClick={onNavigate ? () => onNavigate('vulnerabilities') : undefined}
              />
            ) : (
              <KpiCard
                title="My Unread Alerts"
                value={personalAlerts?.unreadCount ?? 0}
                delta={`${personalAlerts?.total ?? 0} total alerts`}
                trend={(personalAlerts?.unreadCount ?? 0) > 0 ? 'up-warn' : 'up-good'}
                context="Scoped to your account"
                icon={Bell}
                accent="violet"
                onClick={onNavigate ? () => onNavigate('notifications') : undefined}
              />
            )}
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <GlassCard className="p-6 lg:col-span-8">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-base font-semibold text-white">
                  Incident & Containment Trend
                </h2>
                <span className="font-mono text-xs text-slate-400 tabular-nums">
                  {incidents.totalInRange} incidents · {incidents.resolvedCount} resolved
                </span>
              </div>
              <p className="mb-4 text-xs text-slate-400">
                Toggle series controls above the graph to inspect detection and resolution velocity
              </p>
              <InteractiveIncidentLineChart data={incidents.trend} height={260} />
            </GlassCard>

            <GlassCard className="p-6 lg:col-span-4">
              <h2 className="font-display text-base font-semibold text-white">
                Incident Severity Distribution
              </h2>
              <p className="mt-0.5 mb-6 text-xs text-slate-400">
                Breakdown across incidents inside the selected window
              </p>
              <InteractiveDonutChart
                segments={incidentSeveritySegments}
                centerLabel="In Window"
              />
            </GlassCard>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <GlassCard className="p-6 lg:col-span-5">
              <h2 className="font-display text-base font-semibold text-white">
                Incident Lifecycle Status
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Current triage stage for incidents in the active window
              </p>

              {incidents.totalInRange === 0 ? (
                <div className="mt-6 rounded-xl border border-slate-800/80 bg-slate-900/40 p-6 text-center text-xs text-slate-400">
                  No incidents recorded during {report.window.startDate} to {report.window.endDate}.
                </div>
              ) : (
                <div className="mt-5 space-y-4">
                  {incidentStatusEntries.map((entry) => {
                    const pct =
                      incidents.totalInRange > 0
                        ? Math.round((entry.value / incidents.totalInRange) * 100)
                        : 0;
                    return (
                      <div key={entry.label}>
                        <div className="mb-1.5 flex items-center justify-between text-xs">
                          <span className="font-medium text-slate-200">{entry.label}</span>
                          <span className="font-mono text-slate-400 tabular-nums">
                            {entry.value} · {pct}%
                          </span>
                        </div>
                        <div className="h-2 w-full rounded-full bg-slate-800/90 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${entry.barClass}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </GlassCard>

            <GlassCard className="p-6 lg:col-span-7">
              <h2 className="font-display text-base font-semibold text-white">
                Attack Vector & Category Distribution
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Incident telemetry grouped by reported entry surface or vector
              </p>

              {incidents.byCategory.length === 0 ? (
                <div className="mt-6 rounded-xl border border-slate-800/80 bg-slate-900/40 p-6 text-center text-xs text-slate-400">
                  No category telemetry available in this date window.
                </div>
              ) : (
                <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
                  {incidents.byCategory.map((vec) => (
                    <div
                      key={vec.label}
                      className="rounded-xl border border-slate-800/80 bg-slate-900/50 p-4 flex flex-col justify-between"
                    >
                      <p className="text-xs font-medium text-slate-300 truncate">{vec.label}</p>
                      <p className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">
                        {vec.count}
                      </p>
                      <div className="mt-3">
                        <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-blue-500"
                            style={{ width: `${vec.share}%` }}
                          />
                        </div>
                        <p className="mt-1.5 font-mono text-[11px] text-slate-400 tabular-nums">
                          {vec.share}% of window
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </GlassCard>
          </div>

          {report.permissions.canViewVulnerabilities && vulnerabilities && (
            <section aria-label="Vulnerability & Asset Exposure Analytics" className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                <div>
                  <h2 className="font-display text-lg font-semibold text-white">
                    Vulnerability & Asset Exposure Analytics
                  </h2>
                  <p className="text-xs text-slate-400">
                    Real-time CVE severity distribution, remediation progress, and impacted production hosts
                  </p>
                </div>
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate('vulnerabilities')}
                    className="inline-flex h-8 items-center rounded-lg border border-cyan-400/30 bg-cyan-500/10 px-3 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 transition-colors whitespace-nowrap"
                  >
                    Manage Vulnerabilities
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <GlassCard className="p-4">
                  <p className="text-xs text-slate-400">Tracked CVEs</p>
                  <p className="mt-1.5 font-mono text-2xl font-semibold text-white tabular-nums">
                    {vulnerabilities.total}
                  </p>
                  <p className="mt-2 font-mono text-xs text-cyan-300 tabular-nums">
                    {vulnerabilities.discoveredInRange} discovered in window
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <p className="text-xs text-slate-400">Average CVSS Score</p>
                  <p className="mt-1.5 font-mono text-2xl font-semibold text-white tabular-nums">
                    {vulnerabilities.averageCvss !== null
                      ? vulnerabilities.averageCvss.toFixed(1)
                      : 'N/A'}
                  </p>
                  <p className="mt-2 font-mono text-xs text-slate-400 tabular-nums">
                    {vulnerabilities.strictlyPatchedPct ?? 0}% strictly patched
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <p className="text-xs text-slate-400">Due Within 48 Hours</p>
                  <p className="mt-1.5 font-mono text-2xl font-semibold text-white tabular-nums">
                    {vulnerabilities.dueWithin48hCount}
                  </p>
                  <p className="mt-2 font-mono text-xs text-amber-300 tabular-nums">
                    {vulnerabilities.byStatus.Unpatched} unpatched total
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <p className="text-xs text-slate-400">Impacted Assets</p>
                  <p className="mt-1.5 font-mono text-2xl font-semibold text-white tabular-nums">
                    {vulnerabilities.affectedAssets.impactedAssetsCount}
                    <span className="text-sm text-slate-500">
                      /{vulnerabilities.affectedAssets.totalAssets}
                    </span>
                  </p>
                  <p className="mt-2 font-mono text-xs text-emerald-300 tabular-nums">
                    {vulnerabilities.affectedAssets.assetPatchCoveragePct !== null
                      ? `${vulnerabilities.affectedAssets.assetPatchCoveragePct}% link patch coverage`
                      : 'No asset links recorded'}
                  </p>
                </GlassCard>
              </div>

              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <GlassCard className="p-6 lg:col-span-8">
                  <h3 className="font-display text-base font-semibold text-white">
                    Vulnerability Discovery vs Patch Velocity
                  </h3>
                  <p className="mt-0.5 mb-4 text-xs text-slate-400">
                    CVEs discovered and patched across the selected time window
                  </p>
                  <InteractiveVulnerabilityTrendChart data={vulnerabilities.trend} height={245} />
                </GlassCard>

                <GlassCard className="p-6 lg:col-span-4 space-y-6">
                  <div>
                    <h3 className="font-display text-base font-semibold text-white">
                      CVE Severity Distribution
                    </h3>
                    <p className="mt-0.5 mb-4 text-xs text-slate-400">
                      Active and remediated CVEs by CVSS tier
                    </p>
                    <InteractiveDonutChart
                      segments={vulnSeveritySegments}
                      centerLabel="Tracked CVEs"
                    />
                  </div>

                  <div className="border-t border-slate-800/80 pt-4 space-y-2.5">
                    <p className="text-xs font-semibold text-slate-300">
                      Remediation Pipeline
                    </p>
                    {vulnStatusEntries.map((st) => {
                      const pct =
                        vulnerabilities.total > 0
                          ? Math.round((st.value / vulnerabilities.total) * 100)
                          : 0;
                      return (
                        <div key={st.label} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-slate-300">{st.label}</span>
                            <span className="font-mono text-slate-400 tabular-nums">
                              {st.value} · {pct}%
                            </span>
                          </div>
                          <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${st.barClass}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </GlassCard>
              </div>

              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <GlassCard className="lg:col-span-8 overflow-hidden">
                  <div className="flex items-center justify-between gap-3 border-b border-slate-800/80 px-6 py-4">
                    <div>
                      <h3 className="font-display text-base font-semibold text-white">
                        Most Exposed Assets
                      </h3>
                      <p className="text-xs text-slate-400">
                        Hosts ranked by unpatched CVE exposure across asset_vulnerabilities
                      </p>
                    </div>
                    <Server className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                  </div>

                  {vulnerabilities.affectedAssets.topImpactedAssets.length === 0 ? (
                    <div className="px-6 py-10 text-center text-xs text-slate-400">
                      No impacted asset records linked to tracked vulnerabilities.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800/70 text-[11px] font-medium text-slate-400">
                            <th className="py-3 pl-6 pr-3">Asset Hostname</th>
                            <th className="py-3 px-3">Environment</th>
                            <th className="py-3 px-3">Criticality</th>
                            <th className="py-3 px-3">Owner Team</th>
                            <th className="py-3 px-3 text-right">Unpatched</th>
                            <th className="py-3 pl-3 pr-6 text-right">Critical CVEs</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60 text-xs">
                          {vulnerabilities.affectedAssets.topImpactedAssets.map((asset) => (
                            <tr key={asset.assetId} className="hover:bg-slate-800/35">
                              <td className="py-3 pl-6 pr-3 font-mono font-medium text-cyan-300 whitespace-nowrap">
                                {asset.hostname}
                              </td>
                              <td className="py-3 px-3 text-slate-300 whitespace-nowrap">
                                {asset.environment}
                              </td>
                              <td className="py-3 px-3 text-slate-300 whitespace-nowrap">
                                {asset.criticality}
                              </td>
                              <td className="py-3 px-3 text-slate-400 whitespace-nowrap">
                                {asset.ownerTeam}
                              </td>
                              <td className="py-3 px-3 text-right font-mono font-semibold text-amber-300 tabular-nums">
                                {asset.unpatchedCount}
                                <span className="text-slate-500 font-normal">
                                  /{asset.totalLinkedCount}
                                </span>
                              </td>
                              <td className="py-3 pl-3 pr-6 text-right font-mono font-semibold text-rose-300 tabular-nums">
                                {asset.criticalCount}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </GlassCard>

                <GlassCard className="lg:col-span-4 p-6">
                  <h3 className="font-display text-base font-semibold text-white">
                    Exposure by Environment
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Impacted hosts relative to total registered inventory
                  </p>

                  {vulnerabilities.affectedAssets.byEnvironment.length === 0 ? (
                    <div className="mt-6 rounded-xl border border-slate-800/80 bg-slate-900/40 p-6 text-center text-xs text-slate-400">
                      No environment asset inventory records found.
                    </div>
                  ) : (
                    <div className="mt-5 space-y-3.5">
                      {vulnerabilities.affectedAssets.byEnvironment.map((env) => {
                        const pct =
                          env.assetCount > 0
                            ? Math.round((env.impactedCount / env.assetCount) * 100)
                            : 0;
                        return (
                          <div key={env.environment}>
                            <div className="mb-1.5 flex items-center justify-between text-xs">
                              <span className="font-medium text-slate-200">{env.environment}</span>
                              <span className="font-mono text-slate-400 tabular-nums">
                                {env.impactedCount}/{env.assetCount} impacted ({pct}%)
                              </span>
                            </div>
                            <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                              <div
                                className="h-full rounded-full bg-gradient-to-r from-amber-400 to-rose-400"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </GlassCard>
              </div>
            </section>
          )}

          {report.permissions.canViewOrganizationGovernance && governance && (
            <section aria-label="Organization Governance Posture" className="space-y-4">
              <div className="pt-2 border-t border-slate-800/80">
                <h2 className="font-display text-lg font-semibold text-white">
                  Organization Governance & Audit Telemetry
                </h2>
                <p className="text-xs text-slate-400">
                  Admin-scoped identity compliance, MFA adoption, and security control enforcement
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <GlassCard className="p-4">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Active Users</span>
                    <Users className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">
                    {governance.activeUsers}
                    <span className="text-sm text-slate-500">/{governance.totalUsers}</span>
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>MFA Adoption</span>
                    <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">
                    {governance.mfaAdoptionPct !== null ? `${governance.mfaAdoptionPct}%` : 'N/A'}
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Audit Events in Window</span>
                    <Clock className="h-4 w-4 text-blue-400" aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">
                    {governance.auditEventsInRange}
                  </p>
                </GlassCard>
                <GlassCard className="p-4">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Blocked Actions</span>
                    <AlertTriangle className="h-4 w-4 text-rose-400" aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">
                    {governance.blockedActionsInRange}
                  </p>
                </GlassCard>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
};
