import React from 'react';

interface PageHeaderProps {
  kicker: string;
  title: string;
  description: string;
  kickerTone?: 'cyan' | 'emerald' | 'violet';
  actions?: React.ReactNode;
}

export const PageHeader: React.FC<PageHeaderProps> = ({
  kicker,
  title,
  description,
  kickerTone = 'cyan',
  actions,
}) => {
  const toneClass =
    kickerTone === 'emerald'
      ? 'text-emerald-400'
      : kickerTone === 'violet'
        ? 'text-violet-300'
        : 'text-cyan-400';

  return (
    <div className="flex flex-col gap-4 border-b border-slate-800/70 pb-5 md:flex-row md:items-end md:justify-between">
      <div className="min-w-0">
        <p className={`text-xs font-medium ${toneClass}`}>{kicker}</p>
        <h1 className="mt-1 font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
          {title}
        </h1>
        <p className="mt-1 text-sm text-slate-400 max-w-3xl">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-3 shrink-0">{actions}</div>}
    </div>
  );
};
