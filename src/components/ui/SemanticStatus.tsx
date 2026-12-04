import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { IncidentStatus, Severity, VulnerabilityStatus } from '../../types/cyberguard';

export const SeverityText: React.FC<{ severity: Severity }> = ({ severity }) => {
  switch (severity) {
    case 'Critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Critical
        </span>
      );
    case 'High':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          High
        </span>
      );
    case 'Medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Medium
        </span>
      );
    case 'Low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Low
        </span>
      );
  }
};

export const IncidentStatusText: React.FC<{ status: IncidentStatus }> = ({ status }) => {
  switch (status) {
    case 'Open':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-300 whitespace-nowrap">
          <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Open
        </span>
      );
    case 'Investigating':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 whitespace-nowrap">
          <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Investigating
        </span>
      );
    case 'Contained':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-300 whitespace-nowrap">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Contained
        </span>
      );
    case 'Resolved':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Resolved
        </span>
      );
  }
};

export const VulnerabilityStatusText: React.FC<{ status: VulnerabilityStatus }> = ({ status }) => {
  switch (status) {
    case 'Unpatched':
      return <span className="text-xs font-medium text-rose-400 whitespace-nowrap">Unpatched</span>;
    case 'In Remediation':
      return <span className="text-xs font-medium text-amber-400 whitespace-nowrap">In Remediation</span>;
    case 'Mitigated':
      return <span className="text-xs font-medium text-cyan-300 whitespace-nowrap">Mitigated</span>;
    case 'Patched':
      return <span className="text-xs font-medium text-emerald-400 whitespace-nowrap">Patched</span>;
  }
};
