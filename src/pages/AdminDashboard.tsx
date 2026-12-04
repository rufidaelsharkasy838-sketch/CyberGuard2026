import React, { useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Bug,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ActivityEvent,
  AnalyticsResponseDto,
  Incident,
  IncidentSummary,
  PageId,
  VulnerabilitySummary,
} from '../types/cyberguard';
import { InteractiveDonutChart, InteractiveIncidentLineChart } from '../components/charts/InteractiveCharts';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { IncidentStatusText, SeverityText } from '../components/ui/SemanticStatus';

interface AdminDashboardProps {
  currentUserName: string;
  incidents: Incident[];
  incidentSummary?: IncidentSummary;
  activities: ActivityEvent[];
  activitiesLoading?: boolean;
  activitiesError?: string | null;
  onRetryActivities?: () => void;
  openVulnCount: number;
  vulnSummary?: VulnerabilitySummary;
  analytics?: AnalyticsResponseDto | null;
  analyticsLoading?: boolean;
  analyticsError?: string | null;
  analyticsRange?: '7d' | '30d';
  onAnalyticsRangeChange?: (range: '7d' | '30d') => void;
  onRetryAnalytics?: () => void;
  onSelectIncident: (incident: Incident) => void;
  onNavigate: (page: PageId) => void;
}

export const AdminDashboard: React.FC<AdminDashboardProps> = ({
  currentUserName,
  incidents,
  incidentSummary,
  activities,
  activitiesLoading = false,
  activitiesError = null,
  onRetryActivities,
  openVulnCount,
  vulnSummary,
  analytics = null,
  analyticsLoading = false,
  analyticsError = null,
  analyticsRange,
  onAnalyticsRangeChange,
  onRetryAnalytics,
  onSelectIncident,
  onNavigate,
}) => {
  const [localRange, setLocalRange] = useState<'7d' | '30d'>('7d');
  const activeRange = analyticsRange ?? localRange;

  const handleRangeChange = (nextRange: '7d' | '30d') => {
    setLocalRange(nextRange);
    onAnalyticsRangeChange?.(nextRange);
  };

  const totalIncidents =
    incidentSummary?.total ?? analytics?.incidents.allTimeTotal ?? incidents.length;
  const criticalCount =
    incidentSummary?.criticalActiveCount ??
    analytics?.incidents.criticalActiveCount ??
    incidents.filter((i) => i.severity === 'Critical' && i.status !== 'Resolved').length;
  const resolvedCount =
    incidentSummary?.resolvedCount ??
    analytics?.incidents.resolvedCount ??
    incidents.filter((i) => i.status === 'Resolved').length;
  const openCount =
    incidentSummary?.openCount ??
    analytics?.incidents.openCount ??
    incidents.filter((i) => i.status === 'Open').length;

  const criticalVulnCount =
    vulnSummary?.criticalOpenCount ??
    vulnSummary?.criticalCount ??
    analytics?.vulnerabilities?.bySeverity.Critical ??
    0;

  const patchedPct =
    analytics?.vulnerabilities?.patchingProgressPct ??
    (vulnSummary && vulnSummary.total > 0
      ? Math.round(((vulnSummary.patchedCount + vulnSummary.mitigatedCount) / vulnSummary.total) * 100)
      : 0);

  const slaValue =
    analytics?.incidents.slaCompliancePct !== null &&
    analytics?.incidents.slaCompliancePct !== undefined
      ? `${analytics.incidents.slaCompliancePct}%`
      : 'Live';
  const mttrContext =
    analytics?.incidents.mttrDisplay && analytics.incidents.mttrDisplay !== '—'
      ? `MTTR ${analytics.incidents.mttrDisplay} average`
      : 'Synced from incident telemetry';

  const severityCounts = analytics?.incidents.bySeverity ?? {
    Critical: incidents.filter((i) => i.severity === 'Critical').length,
    High: incidents.filter((i) => i.severity === 'High').length,
    Medium: incidents.filter((i) => i.severity === 'Medium').length,
    Low: incidents.filter((i) => i.severity === 'Low').length,
  };

  const threatSegments = [
    { label: 'Critical', value: severityCounts.Critical, color: '#FB7185' },
    { label: 'High', value: severityCounts.High, color: '#F59E0B' },
    { label: 'Medium', value: severityCounts.Medium, color: '#38BDF8' },
    { label: 'Low', value: severityCounts.Low, color: '#64748B' },
  ];

  const containmentPctLabel =
    analytics?.incidents.containmentRatePct !== null &&
    analytics?.incidents.containmentRatePct !== undefined
      ? `${analytics.incidents.containmentRatePct}% contained`
      : 'Live window';

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Executive Security Command"
        title={`Welcome back, ${currentUserName}`}
        description="Organization-wide threat posture, active incident SLAs, and vulnerability exposure across production assets."
        actions={
          <div className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
            <button
              type="button"
              onClick={() => handleRangeChange('7d')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeRange === '7d'
                  ? 'bg-gradient-to-r from-blue-600/80 to-cyan-500/80 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Last 7 Days
            </button>
            <button
              type="button"
              onClick={() => handleRangeChange('30d')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeRange === '30d'
                  ? 'bg-gradient-to-r from-blue-600/80 to-cyan-500/80 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Last 30 Days
            </button>
          </div>
        }
      />

      {/* 4 Required KPI Statistics Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          title="Total Incidents"
          value={totalIncidents}
          delta={`${openCount} open`}
          trend={openCount > 0 ? 'up-warn' : 'up-good'}
          context={
            analytics
              ? `${analytics.incidents.totalInRange} in ${activeRange === '7d' ? '7-day' : '30-day'} window`
              : 'Synced from Supabase'
          }
          icon={ShieldAlert}
          accent="blue"
          onClick={() => onNavigate('incidents')}
        />
        <KpiCard
          title="Critical Threats"
          value={criticalCount}
          delta={`${criticalCount} active`}
          trend={criticalCount > 0 ? 'up-warn' : 'up-good'}
          context={`SLA target compliance ${slaValue}`}
          icon={Activity}
          accent="rose"
          onClick={() => onNavigate('incidents')}
        />
        <KpiCard
          title="Resolved Incidents"
          value={resolvedCount}
          delta={slaValue}
          trend="up-good"
          context={mttrContext}
          icon={CheckCircle2}
          accent="emerald"
          onClick={() => onNavigate('analytics')}
        />
        <KpiCard
          title="Active Vulnerabilities"
          value={openVulnCount}
          delta={`${criticalVulnCount} critical CVEs`}
          trend={criticalVulnCount > 0 ? 'up-warn' : 'neutral'}
          context={`${patchedPct}% mitigated or patched`}
          icon={Bug}
          accent="cyan"
          onClick={() => onNavigate('vulnerabilities')}
        />
      </div>

      {/* Interactive Line Chart & Donut Chart */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <GlassCard className="p-6 lg:col-span-8">
          <div className="mb-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                Incident & Resolution Velocity
              </h2>
              <p className="text-xs text-slate-400">
                Live security incident volume and resolution trend across the selected window
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('analytics')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0"
            >
              Deep Analytics
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          {analyticsLoading && !analytics ? (
            <div className="h-56 animate-pulse rounded-xl bg-slate-900/60" />
          ) : analyticsError && !analytics ? (
            <div className="flex h-52 flex-col items-center justify-center gap-3 rounded-xl border border-slate-800/80 bg-slate-900/40 px-4 text-center">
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
            <InteractiveIncidentLineChart data={analytics?.incidents.trend ?? []} />
          )}
        </GlassCard>

        <GlassCard className="p-6 lg:col-span-4 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-white">
              Threat Severity Distribution
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Click or hover any severity ring to inspect volume
            </p>
          </div>
          <div className="my-5">
            <InteractiveDonutChart segments={threatSegments} centerLabel="Events" />
          </div>
          <div className="flex items-center justify-between border-t border-slate-800/80 pt-3.5 text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              SOC Containment Rate
            </span>
            <span className="font-mono font-semibold text-emerald-400 tabular-nums">
              {containmentPctLabel}
            </span>
          </div>
        </GlassCard>
      </div>

      {/* Recent Incidents Table & Recent Activity Timeline */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <GlassCard className="xl:col-span-8 overflow-hidden">
          <div className="flex items-center justify-between gap-4 border-b border-slate-800/80 px-6 py-4">
            <div>
              <h2 className="font-display text-base font-semibold text-white">Recent Incidents</h2>
              <p className="text-xs text-slate-400">Select any row to open investigation details</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0"
            >
              View All
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800/70 text-[11px] font-medium text-slate-400">
                  <th className="py-3 pl-6 pr-3">ID</th>
                  <th className="py-3 px-3">Incident</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">Status</th>
                  <th className="py-3 px-3">Analyst</th>
                  <th className="py-3 pl-3 pr-6 text-right">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-sm">
                {incidents.slice(0, 6).map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => onSelectIncident(inc)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="py-3.5 pl-6 pr-3 font-mono text-xs font-medium text-cyan-300 whitespace-nowrap">
                      {inc.incidentCode ?? inc.id}
                    </td>
                    <td className="py-3.5 px-3 min-w-[220px]">
                      <p className="font-medium text-slate-100 line-clamp-1">{inc.title}</p>
                      <p className="font-mono text-xs text-slate-500 mt-0.5">{inc.affectedAsset}</p>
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
                    <td className="py-3.5 pl-3 pr-6 text-right font-mono text-xs text-slate-400 whitespace-nowrap">
                      {inc.detectedAt}
                    </td>
                  </tr>
                ))}
                {incidents.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-6 py-8 text-center text-xs text-slate-400">
                      No incidents logged yet. Open Incident Management to submit the first case.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </GlassCard>

        <GlassCard className="xl:col-span-4 p-6">
          <div className="mb-5 flex items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                Recent Activity Timeline
              </h2>
              <p className="text-xs text-slate-400">Live security & governance audit feed</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('audit-logs')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0"
            >
              Audit Logs
            </button>
          </div>

          {activitiesLoading && activities.length === 0 ? (
            <div className="space-y-4">
              {[0, 1, 2, 3].map((idx) => (
                <div key={idx} className="animate-pulse space-y-1.5 pl-4">
                  <div className="h-3.5 w-48 rounded bg-slate-800" />
                  <div className="h-3 w-32 rounded bg-slate-800/70" />
                </div>
              ))}
            </div>
          ) : activitiesError && activities.length === 0 ? (
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-5 text-center space-y-3">
              <p className="text-xs text-rose-300">{activitiesError}</p>
              {onRetryActivities && (
                <button
                  type="button"
                  onClick={onRetryActivities}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  Retry Timeline
                </button>
              )}
            </div>
          ) : activities.length === 0 ? (
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-5 text-center text-xs text-slate-400">
              No recent audit events recorded yet.
            </div>
          ) : (
            <ol className="relative space-y-5 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-px before:bg-slate-800">
              {activities.slice(0, 5).map((item) => (
                <li key={item.id} className="relative pl-8">
                  <span
                    className={`absolute left-1 top-1.5 h-3 w-3 rounded-full border-2 border-[#080F20] ${
                      item.category === 'incident'
                        ? 'bg-cyan-400'
                        : item.category === 'vulnerability'
                          ? 'bg-violet-400'
                          : item.category === 'access'
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                    }`}
                    aria-hidden="true"
                  />
                  <p className="text-sm text-slate-200 leading-snug">
                    <span className="font-semibold text-white">{item.actor}</span>{' '}
                    <span className="text-slate-400">{item.action}</span>{' '}
                    <span className="font-mono text-xs text-cyan-300">{item.target}</span>
                  </p>
                  <div className="mt-1 flex items-center gap-2 text-xs text-slate-500">
                    <span>{item.actorRole}</span>
                    <span aria-hidden="true">·</span>
                    <span className="inline-flex items-center gap-1 font-mono">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {item.timestamp}
                    </span>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </GlassCard>
      </div>
    </div>
  );
};
