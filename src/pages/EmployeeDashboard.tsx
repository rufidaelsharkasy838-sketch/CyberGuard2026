import React, { useState } from 'react';
import { CheckCircle2, FileWarning, Laptop, Lock, Plus, ShieldCheck } from 'lucide-react';
import { AnalyticsResponseDto, Incident } from '../types/cyberguard';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { IncidentStatusText, SeverityText } from '../components/ui/SemanticStatus';

interface EmployeeDashboardProps {
  currentUserId?: string;
  currentUserName: string;
  incidents: Incident[];
  analytics?: AnalyticsResponseDto | null;
  onOpenReportModal: () => void;
  onSelectIncident: (incident: Incident) => void;
}

export const EmployeeDashboard: React.FC<EmployeeDashboardProps> = ({
  currentUserId,
  currentUserName,
  incidents,
  analytics = null,
  onOpenReportModal,
  onSelectIncident,
}) => {
  const [completedTasks, setCompletedTasks] = useState<string[]>(['task-1', 'task-2']);

  const myReports = incidents.filter((inc) => {
    if (currentUserId && inc.reporterId) {
      return inc.reporterId === currentUserId;
    }
    return (
      inc.reportedBy.toLowerCase().includes(currentUserName.toLowerCase()) ||
      inc.reportedBy.includes('Employee')
    );
  });

  const toggleTask = (id: string) => {
    setCompletedTasks((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const checklist = [
    {
      id: 'task-1',
      title: 'Hardware Passkey (FIDO2) Enrolled',
      detail: 'YubiKey 5C verified on corporate SSO account',
    },
    {
      id: 'task-2',
      title: 'Endpoint Disk Encryption Verified',
      detail: 'macOS FileVault 2 active on mac-fin-2084.corp',
    },
    {
      id: 'task-3',
      title: 'Q4 Phishing Simulation Refresher',
      detail: '10-minute interactive recognition module due Dec 10',
    },
  ];

  const openReportCount = myReports.filter((r) => r.status !== 'Resolved').length;

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Employee Security Portal"
        kickerTone="emerald"
        title={`Hello, ${currentUserName}`}
        description="Report suspicious emails or device issues directly to the SOC and track your device compliance."
        actions={
          <button
            type="button"
            onClick={onOpenReportModal}
            className="inline-flex h-10 items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all whitespace-nowrap"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            Report Suspicious Activity
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          title="Device Compliance"
          value="Verified"
          delta="100% checks"
          trend="up-good"
          context="mac-fin-2084.corp"
          icon={Laptop}
          accent="emerald"
        />
        <KpiCard
          title="MFA Protection"
          value="FIDO2"
          delta="Hardware key"
          trend="up-good"
          context="Phishing-resistant"
          icon={Lock}
          accent="cyan"
        />
        <KpiCard
          title="My Submitted Reports"
          value={analytics?.incidents.allTimeTotal ?? myReports.length}
          delta={`${openReportCount} active`}
          trend="neutral"
          context={
            analytics?.incidents.mttrDisplay && analytics.incidents.mttrDisplay !== '—'
              ? `Avg SOC resolution ${analytics.incidents.mttrDisplay}`
              : 'Tracked via CyberGuard SOC'
          }
          icon={FileWarning}
          accent="blue"
        />
        <KpiCard
          title="Awareness Progress"
          value={`${completedTasks.length}/${checklist.length}`}
          delta="On track"
          trend="up-good"
          context="Q4 security cycle"
          icon={ShieldCheck}
          accent="violet"
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <GlassCard className="lg:col-span-7 overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-6 py-4">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                My Submitted Security Reports
              </h2>
              <p className="text-xs text-slate-400">
                Real-time status of incidents you escalated to CyberGuard SOC
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-800/70">
            {myReports.map((inc) => (
              <div
                key={inc.id}
                onClick={() => onSelectIncident(inc)}
                className="flex flex-col gap-2 px-6 py-4 sm:flex-row sm:items-center sm:justify-between cursor-pointer hover:bg-slate-800/35 transition-colors"
              >
                <div>
                  <div className="flex items-center gap-2 text-xs">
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
                    <span className="font-mono text-slate-400">{inc.detectedAt}</span>
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{inc.title}</p>
                  <p className="mt-0.5 text-xs text-slate-400">Assigned Analyst: {inc.assignee}</p>
                </div>
                <IncidentStatusText status={inc.status} />
              </div>
            ))}
            {myReports.length === 0 && (
              <div className="px-6 py-10 text-center">
                <p className="text-sm font-medium text-slate-200">No submitted reports yet</p>
                <p className="mt-1 text-xs text-slate-400">
                  Use Report Suspicious Activity to escalate phishing or device alerts to the SOC.
                </p>
              </div>
            )}
          </div>
        </GlassCard>

        <GlassCard className="lg:col-span-5 p-6">
          <h2 className="font-display text-base font-semibold text-white">
            Personal Security Hygiene Checklist
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Click any item to preview interactive completion tracking
          </p>

          <div className="mt-5 space-y-3">
            {checklist.map((item) => {
              const done = completedTasks.includes(item.id);
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => toggleTask(item.id)}
                  className={`flex w-full items-start gap-3 rounded-xl border p-4 text-left transition-colors ${
                    done
                      ? 'border-emerald-500/30 bg-emerald-500/10'
                      : 'border-slate-800 bg-slate-900/50 hover:border-cyan-400/35'
                  }`}
                >
                  <CheckCircle2
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      done ? 'text-emerald-400' : 'text-slate-600'
                    }`}
                    aria-hidden="true"
                  />
                  <div>
                    <p className={`text-sm font-medium ${done ? 'text-white' : 'text-slate-200'}`}>
                      {item.title}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-400">{item.detail}</p>
                  </div>
                </button>
              );
            })}
          </div>
        </GlassCard>
      </div>
    </div>
  );
};
