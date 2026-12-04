import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import {
  AnalyticsResponseDto,
  CategoryBreakdownItem,
  Incident,
  IncidentStatus,
  PageId,
  VulnerabilitySummary,
} from '../types/cyberguard';
import { InteractiveIncidentLineChart } from '../components/charts/InteractiveCharts';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { IncidentStatusText, SeverityText } from '../components/ui/SemanticStatus';

interface AnalystDashboardProps {
  currentUserName: string;
  incidents: Incident[];
  vulnSummary?: VulnerabilitySummary;
  analytics?: AnalyticsResponseDto | null;
  analyticsLoading?: boolean;
  analyticsError?: string | null;
  onRetryAnalytics?: () => void;
  onSelectIncident: (incident: Incident) => void;
  onUpdateIncidentStatus: (id: string, status: IncidentStatus) => void;
  onNavigate: (page: PageId) => void;
}

export const AnalystDashboard: React.FC<AnalystDashboardProps> = ({
  currentUserName,
  incidents,
  vulnSummary,
  analytics = null,
  analyticsLoading = false,
  analyticsError = null,
  onRetryAnalytics,
  onSelectIncident,
  onUpdateIncidentStatus,
  onNavigate,
}) => {
  const [queueFilter, setQueueFilter] = useState<'All' | 'Critical' | 'Investigating'>('All');

  const activeQueue = incidents.filter((inc) => {
    if (queueFilter === 'Critical') return inc.severity === 'Critical';
    if (queueFilter === 'Investigating') return inc.status === 'Investigating' || inc.status === 'Open';
    return inc.status !== 'Resolved';
  });

  const openQueueCount = incidents.filter((i) => i.status !== 'Resolved').length;
  const highPriorityCount = incidents.filter(
    (i) => i.status !== 'Resolved' && (i.severity === 'Critical' || i.severity === 'High'),
  ).length;
  const containedOrResolvedCount = incidents.filter(
    (i) => i.status === 'Contained' || i.status === 'Resolved',
  ).length;

  const openVulns = vulnSummary?.unpatchedCount ?? analytics?.vulnerabilities?.byStatus.Unpatched ?? 0;
  const criticalVulns =
    vulnSummary?.criticalOpenCount ??
    vulnSummary?.criticalCount ??
    analytics?.vulnerabilities?.bySeverity.Critical ??
    0;
  const impactedAssetsCount =
    vulnSummary?.impactedAssetsCount ??
    analytics?.vulnerabilities?.affectedAssets.impactedAssetsCount ??
    0;

  const vectorTelemetry = useMemo<CategoryBreakdownItem[]>(() => {
    if (analytics?.incidents.byCategory) {
      return analytics.incidents.byCategory;
    }
    const counts = new Map<string, number>();
    for (const inc of incidents) {
      const vec = inc.vector?.trim() || 'Other';
      counts.set(vec, (counts.get(vec) ?? 0) + 1);
    }
    const total = incidents.length;
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([label, count]) => ({
        label,
        count,
        share: total > 0 ? Math.round((count / total) * 100) : 0,
      }));
  }, [analytics?.incidents.byCategory, incidents]);

  const recentIndicators = useMemo(
    () =>
      incidents
        .filter((inc) => Boolean(inc.sourceIp && inc.sourceIp !== 'Not captured'))
        .slice(0, 4),
    [incidents],
  );

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="SOC Tier-3 Operations"
        title="Security Analyst Workspace"
        description={`Active triage queue, MITRE ATT&CK signal correlation, and live containment actions for ${currentUserName}.`}
        actions={
          <button
            type="button"
            onClick={() => onNavigate('vulnerabilities')}
            className="inline-flex h-10 items-center gap-2 rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-4 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 transition-colors whitespace-nowrap"
          >
            Inspect CVE Correlation
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          title="My Open Queue"
          value={openQueueCount}
          delta={`${highPriorityCount} high/critical`}
          trend={highPriorityCount > 0 ? 'up-warn' : 'up-good'}
          context="active triage workload"
          icon={ShieldAlert}
          accent="cyan"
        />
        <KpiCard
          title="Mean Time to Resolve"
          value={analytics?.incidents.mttrDisplay ?? '—'}
          delta={
            analytics?.incidents.slaCompliancePct !== null &&
            analytics?.incidents.slaCompliancePct !== undefined
              ? `${analytics.incidents.slaCompliancePct}% SLA`
              : 'Live telemetry'
          }
          trend="down-good"
          context="measured from incident timestamps"
          icon={Clock}
          accent="blue"
        />
        <KpiCard
          title="Contained / Resolved"
          value={containedOrResolvedCount}
          delta={
            analytics?.incidents.containmentRatePct !== null &&
            analytics?.incidents.containmentRatePct !== undefined
              ? `${analytics.incidents.containmentRatePct}% rate`
              : 'Live window'
          }
          trend="up-good"
          context="containment progress"
          icon={CheckCircle2}
          accent="emerald"
        />
        <KpiCard
          title="Open CVEs"
          value={openVulns}
          delta={`${criticalVulns} critical`}
          trend={criticalVulns > 0 ? 'up-warn' : 'neutral'}
          context={`${impactedAssetsCount} impacted assets`}
          icon={Bug}
          accent="violet"
          onClick={() => onNavigate('vulnerabilities')}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Live Triage Queue */}
        <GlassCard className="lg:col-span-7 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-6 py-4">
            <div>
              <h2 className="font-display text-base font-semibold text-white">Active Triage Queue</h2>
              <p className="text-xs text-slate-400">Prioritized by severity and remaining SLA window</p>
            </div>
            <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900/70 p-1">
              {(['All', 'Critical', 'Investigating'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setQueueFilter(tab)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                    queueFilter === tab
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y divide-slate-800/70">
            {activeQueue.map((inc) => (
              <div
                key={inc.id}
                className="flex flex-col gap-3 px-6 py-4 sm:flex-row sm:items-center sm:justify-between hover:bg-slate-800/30 transition-colors"
              >
                <div
                  className="min-w-0 flex-1 cursor-pointer"
                  onClick={() => onSelectIncident(inc)}
                >
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-cyan-300">
                      {inc.incidentCode ?? inc.id}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <SeverityText severity={inc.severity} />
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-slate-400">{inc.slaRemaining}</span>
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{inc.title}</p>
                  <p className="mt-1 font-mono text-xs text-slate-400">
                    {inc.affectedAsset} · {inc.mitreTactic}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <IncidentStatusText status={inc.status} />
                  {inc.status !== 'Contained' && (
                    <button
                      type="button"
                      onClick={() => onUpdateIncidentStatus(inc.id, 'Contained')}
                      className="ml-2 rounded-lg border border-violet-400/35 bg-violet-500/15 px-2.5 py-1.5 text-xs font-medium text-violet-200 hover:bg-violet-500/25 transition-colors whitespace-nowrap"
                    >
                      Contain
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onSelectIncident(inc)}
                    className="rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 transition-colors whitespace-nowrap"
                  >
                    Inspect
                  </button>
                </div>
              </div>
            ))}
            {activeQueue.length === 0 && (
              <div className="px-6 py-10 text-center text-sm text-slate-400">
                No active incidents match the selected triage filter.
              </div>
            )}
          </div>
        </GlassCard>

        {/* Attack Vectors & Live Source Indicators */}
        <div className="lg:col-span-5 space-y-6">
          <GlassCard className="p-6">
            <h2 className="font-display text-base font-semibold text-white">
              Attack Vector Telemetry
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Primary entry surfaces observed across live incident telemetry
            </p>
            {vectorTelemetry.length === 0 ? (
              <div className="mt-4 rounded-xl border border-slate-800/80 bg-slate-900/40 p-5 text-center text-xs text-slate-400">
                No attack vector events recorded in the active window.
              </div>
            ) : (
              <div className="mt-5 space-y-3.5">
                {vectorTelemetry.map((vec) => (
                  <div key={vec.label}>
                    <div className="flex items-center justify-between text-xs mb-1.5">
                      <span className="text-slate-200 font-medium">{vec.label}</span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        {vec.count} events · {vec.share}%
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-800/90 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-blue-500 via-cyan-400 to-violet-500"
                        style={{ width: `${vec.share}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </GlassCard>

          <GlassCard className="p-6">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2 className="font-display text-base font-semibold text-white">
                Recent Source Indicators
              </h2>
            </div>
            {recentIndicators.length === 0 ? (
              <p className="mt-4 text-xs text-slate-400">
                No source IP indicators captured on recent incidents yet.
              </p>
            ) : (
              <div className="mt-4 space-y-3 font-mono text-xs">
                {recentIndicators.map((inc, idx) => (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc)}
                    className={`flex w-full items-center justify-between text-left hover:text-white transition-colors ${
                      idx < recentIndicators.length - 1 ? 'border-b border-slate-800/70 pb-2.5' : ''
                    }`}
                  >
                    <span className="text-rose-300 flex items-center gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      {inc.sourceIp}
                    </span>
                    <span className="text-slate-400 truncate ml-3">
                      {inc.incidentCode ?? inc.id} · {inc.vector}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </GlassCard>
        </div>
      </div>

      <GlassCard className="p-6">
        <div className="mb-3 flex items-center justify-between gap-3">
          <h2 className="font-display text-base font-semibold text-white">
            Detection vs Containment Curve
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('analytics')}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors"
          >
            Open Analytics
          </button>
        </div>

        {analyticsLoading && !analytics ? (
          <div className="h-48 animate-pulse rounded-xl bg-slate-900/60" />
        ) : analyticsError && !analytics ? (
          <div className="flex h-44 flex-col items-center justify-center gap-3 rounded-xl border border-slate-800/80 bg-slate-900/40 px-4 text-center">
            <p className="text-xs text-rose-300">{analyticsError}</p>
            {onRetryAnalytics && (
              <button
                type="button"
                onClick={onRetryAnalytics}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Retry Analytics
              </button>
            )}
          </div>
        ) : (
          <InteractiveIncidentLineChart data={analytics?.incidents.trend ?? []} height={210} />
        )}
      </GlassCard>
    </div>
  );
};
