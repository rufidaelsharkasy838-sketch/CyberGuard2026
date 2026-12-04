import React from 'react';
import { LucideIcon } from 'lucide-react';

interface GlassCardProps {
  children: React.ReactNode;
  className?: string;
  interactive?: boolean;
  onClick?: () => void;
}

export const GlassCard: React.FC<GlassCardProps> = ({
  children,
  className = '',
  interactive = false,
  onClick,
}) => {
  const baseClass = interactive ? 'glass-surface-interactive cursor-pointer' : 'glass-surface';
  return (
    <div onClick={onClick} className={`${baseClass} rounded-2xl ${className}`}>
      {children}
    </div>
  );
};

interface KpiCardProps {
  title: string;
  value: string | number;
  delta: string;
  trend: 'up-good' | 'down-good' | 'up-warn' | 'neutral';
  context: string;
  icon: LucideIcon;
  accent: 'blue' | 'rose' | 'emerald' | 'cyan' | 'violet';
  onClick?: () => void;
}

const ACCENT_MAP: Record<KpiCardProps['accent'], { iconWrap: string; glow: string }> = {
  blue: {
    iconWrap: 'bg-blue-500/15 text-blue-400 border-blue-400/25',
    glow: 'from-blue-500/15 via-transparent to-transparent',
  },
  rose: {
    iconWrap: 'bg-rose-500/15 text-rose-400 border-rose-400/25',
    glow: 'from-rose-500/15 via-transparent to-transparent',
  },
  emerald: {
    iconWrap: 'bg-emerald-500/15 text-emerald-400 border-emerald-400/25',
    glow: 'from-emerald-500/15 via-transparent to-transparent',
  },
  cyan: {
    iconWrap: 'bg-cyan-500/15 text-cyan-300 border-cyan-400/25',
    glow: 'from-cyan-500/15 via-transparent to-transparent',
  },
  violet: {
    iconWrap: 'bg-violet-500/15 text-violet-300 border-violet-400/25',
    glow: 'from-violet-500/15 via-transparent to-transparent',
  },
};

export const KpiCard: React.FC<KpiCardProps> = ({
  title,
  value,
  delta,
  trend,
  context,
  icon: Icon,
  accent,
  onClick,
}) => {
  const styles = ACCENT_MAP[accent];
  const deltaColor =
    trend === 'up-good' || trend === 'down-good'
      ? 'text-emerald-400'
      : trend === 'up-warn'
        ? 'text-rose-400'
        : 'text-slate-400';

  return (
    <GlassCard interactive={Boolean(onClick)} onClick={onClick} className="relative overflow-hidden p-5">
      <div
        className={`pointer-events-none absolute inset-0 bg-gradient-to-br ${styles.glow} opacity-60`}
        aria-hidden="true"
      />
      <div className="relative flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="text-xs font-medium text-slate-400 truncate">{title}</p>
          <p className="mt-2 font-mono text-3xl font-semibold tracking-tight text-white tabular-nums">
            {value}
          </p>
        </div>
        <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${styles.iconWrap}`}>
          <Icon className="h-5 w-5" aria-hidden="true" />
        </div>
      </div>
      <div className="relative mt-4 flex items-center gap-2 text-xs">
        <span className={`font-mono font-medium tabular-nums ${deltaColor}`}>{delta}</span>
        <span className="text-slate-600" aria-hidden="true">
          ·
        </span>
        <span className="text-slate-400 truncate">{context}</span>
      </div>
    </GlassCard>
  );
};
