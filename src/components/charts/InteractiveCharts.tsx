import React, { useState } from 'react';
import { TimeSeriesPoint, VulnerabilityTrendPoint } from '../../types/cyberguard';

interface LineChartProps {
  data: TimeSeriesPoint[];
  height?: number;
}

export const InteractiveIncidentLineChart: React.FC<LineChartProps> = ({ data, height = 240 }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [visibleSeries, setVisibleSeries] = useState<{
    incidents: boolean;
    resolved: boolean;
    critical: boolean;
  }>({
    incidents: true,
    resolved: true,
    critical: true,
  });

  if (data.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded-xl border border-slate-800/70 bg-slate-900/40 px-4 text-center">
        <p className="text-xs text-slate-400">
          No incident time-series intervals available for the selected date range.
        </p>
      </div>
    );
  }

  const width = 640;
  const padLeft = 36;
  const padRight = 18;
  const padTop = 18;
  const padBottom = 32;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxVal = Math.max(
    4,
    ...data.map((d) =>
      Math.max(
        visibleSeries.incidents ? d.incidents : 0,
        visibleSeries.resolved ? d.resolved : 0,
        visibleSeries.critical ? d.critical : 0,
      ),
    ),
  );
  const yCeiling = maxVal <= 10 ? maxVal : Math.ceil(maxVal / 5) * 5 || 10;

  const getX = (idx: number) =>
    data.length <= 1 ? padLeft + plotW / 2 : padLeft + (idx / (data.length - 1)) * plotW;

  const getY = (val: number) => padTop + plotH - (val / yCeiling) * plotH;

  const buildPath = (values: number[]) =>
    values
      .map((v, i) => `${i === 0 ? 'M' : 'L'} ${getX(i).toFixed(1)} ${getY(v).toFixed(1)}`)
      .join(' ');

  const buildAreaPath = (values: number[]) => {
    if (values.length === 0) return '';
    const line = buildPath(values);
    return `${line} L ${getX(values.length - 1).toFixed(1)} ${(padTop + plotH).toFixed(1)} L ${getX(0).toFixed(1)} ${(padTop + plotH).toFixed(1)} Z`;
  };

  const toggleSeries = (key: keyof typeof visibleSeries) => {
    setVisibleSeries((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      if (!next.incidents && !next.resolved && !next.critical) return prev;
      return next;
    });
  };

  const labelStep = data.length > 10 ? Math.ceil(data.length / 8) : 1;
  const activePoint = hoverIdx !== null ? data[hoverIdx] : null;

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => toggleSeries('incidents')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.incidents
                ? 'border-cyan-400/40 bg-cyan-500/10 text-cyan-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-cyan-400" aria-hidden="true" />
            Total Incidents
          </button>
          <button
            type="button"
            onClick={() => toggleSeries('resolved')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.resolved
                ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-emerald-400" aria-hidden="true" />
            Resolved
          </button>
          <button
            type="button"
            onClick={() => toggleSeries('critical')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.critical
                ? 'border-violet-400/40 bg-violet-500/10 text-violet-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-violet-400" aria-hidden="true" />
            Critical Threats
          </button>
        </div>

        <div className="font-mono text-xs text-slate-400 tabular-nums min-h-[20px]">
          {activePoint ? (
            <span>
              {activePoint.label} · {activePoint.incidents} total · {activePoint.resolved} resolved ·{' '}
              <span className="text-violet-300">{activePoint.critical} critical</span>
            </span>
          ) : (
            <span>Hover chart points for interval breakdown</span>
          )}
        </div>
      </div>

      <div className="relative w-full">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-auto overflow-visible"
          role="img"
          aria-label="Incident and threat volume line chart"
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id="cg-cyan-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#22D3EE" stopOpacity="0.0" />
            </linearGradient>
            <linearGradient id="cg-emerald-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + plotH - ratio * plotH;
            const val = Math.round(ratio * yCeiling);
            return (
              <g key={ratio}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="rgba(148,163,184,0.12)"
                  strokeDasharray="3 4"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-slate-500 font-mono text-[10px]"
                >
                  {val}
                </text>
              </g>
            );
          })}

          {data.map((d, i) => {
            const showLabel = i % labelStep === 0 || i === data.length - 1 || hoverIdx === i;
            if (!showLabel) return null;
            return (
              <text
                key={`${d.label}-${i}`}
                x={getX(i)}
                y={height - 8}
                textAnchor="middle"
                className={`font-mono text-[10px] ${hoverIdx === i ? 'fill-cyan-300 font-semibold' : 'fill-slate-500'}`}
              >
                {d.label}
              </text>
            );
          })}

          {visibleSeries.incidents && (
            <>
              <path d={buildAreaPath(data.map((d) => d.incidents))} fill="url(#cg-cyan-area)" />
              <path
                d={buildPath(data.map((d) => d.incidents))}
                fill="none"
                stroke="#22D3EE"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </>
          )}

          {visibleSeries.resolved && (
            <>
              <path d={buildAreaPath(data.map((d) => d.resolved))} fill="url(#cg-emerald-area)" />
              <path
                d={buildPath(data.map((d) => d.resolved))}
                fill="none"
                stroke="#10B981"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </>
          )}

          {visibleSeries.critical && (
            <path
              d={buildPath(data.map((d) => d.critical))}
              fill="none"
              stroke="#A78BFA"
              strokeWidth="2"
              strokeDasharray="5 4"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}

          {hoverIdx !== null && (
            <line
              x1={getX(hoverIdx)}
              y1={padTop}
              x2={getX(hoverIdx)}
              y2={padTop + plotH}
              stroke="rgba(34,211,238,0.45)"
              strokeWidth="1"
            />
          )}

          {data.map((d, i) => {
            const cx = getX(i);
            const isHovered = hoverIdx === i;
            return (
              <g key={`${d.label}-pt-${i}`}>
                {visibleSeries.incidents && (
                  <circle
                    cx={cx}
                    cy={getY(d.incidents)}
                    r={isHovered ? 5 : 3}
                    fill="#22D3EE"
                    stroke="#060B18"
                    strokeWidth="2"
                  />
                )}
                {visibleSeries.resolved && (
                  <circle
                    cx={cx}
                    cy={getY(d.resolved)}
                    r={isHovered ? 4.5 : 2.5}
                    fill="#10B981"
                    stroke="#060B18"
                    strokeWidth="1.5"
                  />
                )}
                {visibleSeries.critical && (
                  <circle
                    cx={cx}
                    cy={getY(d.critical)}
                    r={isHovered ? 4.5 : 2.5}
                    fill="#A78BFA"
                    stroke="#060B18"
                    strokeWidth="1.5"
                  />
                )}
                <rect
                  x={cx - plotW / (data.length * 2)}
                  y={padTop}
                  width={plotW / data.length}
                  height={plotH}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoverIdx(i)}
                />
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};

interface VulnerabilityLineChartProps {
  data: VulnerabilityTrendPoint[];
  height?: number;
}

export const InteractiveVulnerabilityTrendChart: React.FC<VulnerabilityLineChartProps> = ({
  data,
  height = 240,
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [visibleSeries, setVisibleSeries] = useState<{
    discovered: boolean;
    patched: boolean;
    criticalHigh: boolean;
  }>({
    discovered: true,
    patched: true,
    criticalHigh: true,
  });

  if (data.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded-xl border border-slate-800/70 bg-slate-900/40 px-4 text-center">
        <p className="text-xs text-slate-400">
          No vulnerability trend intervals available for the selected date range.
        </p>
      </div>
    );
  }

  const width = 640;
  const padLeft = 36;
  const padRight = 18;
  const padTop = 18;
  const padBottom = 32;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxVal = Math.max(
    4,
    ...data.map((d) =>
      Math.max(
        visibleSeries.discovered ? d.discovered : 0,
        visibleSeries.patched ? d.patched : 0,
        visibleSeries.criticalHigh ? d.criticalHigh : 0,
      ),
    ),
  );
  const yCeiling = maxVal <= 10 ? maxVal : Math.ceil(maxVal / 5) * 5 || 10;

  const getX = (idx: number) =>
    data.length <= 1 ? padLeft + plotW / 2 : padLeft + (idx / (data.length - 1)) * plotW;

  const getY = (val: number) => padTop + plotH - (val / yCeiling) * plotH;

  const buildPath = (values: number[]) =>
    values
      .map((v, i) => `${i === 0 ? 'M' : 'L'} ${getX(i).toFixed(1)} ${getY(v).toFixed(1)}`)
      .join(' ');

  const buildAreaPath = (values: number[]) => {
    if (values.length === 0) return '';
    const line = buildPath(values);
    return `${line} L ${getX(values.length - 1).toFixed(1)} ${(padTop + plotH).toFixed(1)} L ${getX(0).toFixed(1)} ${(padTop + plotH).toFixed(1)} Z`;
  };

  const toggleSeries = (key: keyof typeof visibleSeries) => {
    setVisibleSeries((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      if (!next.discovered && !next.patched && !next.criticalHigh) return prev;
      return next;
    });
  };

  const labelStep = data.length > 10 ? Math.ceil(data.length / 8) : 1;
  const activePoint = hoverIdx !== null ? data[hoverIdx] : null;

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => toggleSeries('discovered')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.discovered
                ? 'border-blue-400/40 bg-blue-500/10 text-blue-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-blue-400" aria-hidden="true" />
            CVEs Logged
          </button>
          <button
            type="button"
            onClick={() => toggleSeries('patched')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.patched
                ? 'border-emerald-400/40 bg-emerald-500/10 text-emerald-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-emerald-400" aria-hidden="true" />
            Patched
          </button>
          <button
            type="button"
            onClick={() => toggleSeries('criticalHigh')}
            className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              visibleSeries.criticalHigh
                ? 'border-rose-400/40 bg-rose-500/10 text-rose-200'
                : 'border-slate-700/60 bg-slate-900/40 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-rose-400" aria-hidden="true" />
            Critical / High
          </button>
        </div>

        <div className="font-mono text-xs text-slate-400 tabular-nums min-h-[20px]">
          {activePoint ? (
            <span>
              {activePoint.label} · {activePoint.discovered} logged · {activePoint.patched} patched ·{' '}
              <span className="text-rose-300">{activePoint.criticalHigh} critical/high</span>
            </span>
          ) : (
            <span>Hover chart points for vulnerability velocity</span>
          )}
        </div>
      </div>

      <div className="relative w-full">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-auto overflow-visible"
          role="img"
          aria-label="Vulnerability discovery and patching trend chart"
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id="cg-vuln-blue-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#60A5FA" stopOpacity="0.24" />
              <stop offset="100%" stopColor="#60A5FA" stopOpacity="0.0" />
            </linearGradient>
            <linearGradient id="cg-vuln-emerald-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + plotH - ratio * plotH;
            const val = Math.round(ratio * yCeiling);
            return (
              <g key={ratio}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="rgba(148,163,184,0.12)"
                  strokeDasharray="3 4"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-slate-500 font-mono text-[10px]"
                >
                  {val}
                </text>
              </g>
            );
          })}

          {data.map((d, i) => {
            const showLabel = i % labelStep === 0 || i === data.length - 1 || hoverIdx === i;
            if (!showLabel) return null;
            return (
              <text
                key={`${d.label}-v-${i}`}
                x={getX(i)}
                y={height - 8}
                textAnchor="middle"
                className={`font-mono text-[10px] ${hoverIdx === i ? 'fill-cyan-300 font-semibold' : 'fill-slate-500'}`}
              >
                {d.label}
              </text>
            );
          })}

          {visibleSeries.discovered && (
            <>
              <path
                d={buildAreaPath(data.map((d) => d.discovered))}
                fill="url(#cg-vuln-blue-area)"
              />
              <path
                d={buildPath(data.map((d) => d.discovered))}
                fill="none"
                stroke="#60A5FA"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </>
          )}

          {visibleSeries.patched && (
            <>
              <path
                d={buildAreaPath(data.map((d) => d.patched))}
                fill="url(#cg-vuln-emerald-area)"
              />
              <path
                d={buildPath(data.map((d) => d.patched))}
                fill="none"
                stroke="#10B981"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </>
          )}

          {visibleSeries.criticalHigh && (
            <path
              d={buildPath(data.map((d) => d.criticalHigh))}
              fill="none"
              stroke="#FB7185"
              strokeWidth="2"
              strokeDasharray="5 4"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}

          {hoverIdx !== null && (
            <line
              x1={getX(hoverIdx)}
              y1={padTop}
              x2={getX(hoverIdx)}
              y2={padTop + plotH}
              stroke="rgba(34,211,238,0.45)"
              strokeWidth="1"
            />
          )}

          {data.map((d, i) => {
            const cx = getX(i);
            const isHovered = hoverIdx === i;
            return (
              <g key={`${d.label}-vpt-${i}`}>
                {visibleSeries.discovered && (
                  <circle
                    cx={cx}
                    cy={getY(d.discovered)}
                    r={isHovered ? 5 : 3}
                    fill="#60A5FA"
                    stroke="#060B18"
                    strokeWidth="2"
                  />
                )}
                {visibleSeries.patched && (
                  <circle
                    cx={cx}
                    cy={getY(d.patched)}
                    r={isHovered ? 4.5 : 2.5}
                    fill="#10B981"
                    stroke="#060B18"
                    strokeWidth="1.5"
                  />
                )}
                {visibleSeries.criticalHigh && (
                  <circle
                    cx={cx}
                    cy={getY(d.criticalHigh)}
                    r={isHovered ? 4.5 : 2.5}
                    fill="#FB7185"
                    stroke="#060B18"
                    strokeWidth="1.5"
                  />
                )}
                <rect
                  x={cx - plotW / (data.length * 2)}
                  y={padTop}
                  width={plotW / data.length}
                  height={plotH}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoverIdx(i)}
                />
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};

interface DonutSegment {
  label: string;
  value: number;
  color: string;
  accent?: string;
}

interface InteractiveDonutProps {
  segments: DonutSegment[];
  centerLabel?: string;
}

export const InteractiveDonutChart: React.FC<InteractiveDonutProps> = ({
  segments,
  centerLabel = 'Active',
}) => {
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const total = segments.reduce((acc, s) => acc + s.value, 0);
  const radius = 64;
  const strokeWidth = 18;
  const circumference = 2 * Math.PI * radius;

  let cumulativeOffset = 0;
  const activeSegment = selectedIndex !== null ? segments[selectedIndex] : null;

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6">
      <div className="relative flex h-44 w-44 shrink-0 items-center justify-center">
        <svg viewBox="0 0 180 180" className="h-full w-full -rotate-90">
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="none"
            stroke="rgba(148,163,184,0.1)"
            strokeWidth={strokeWidth}
          />
          {total > 0 &&
            segments.map((seg, idx) => {
              const fraction = seg.value / total;
              const dashArray = `${fraction * circumference} ${circumference}`;
              const dashOffset = -cumulativeOffset * circumference;
              cumulativeOffset += fraction;
              const isSelected = selectedIndex === idx;
              const isDimmed = selectedIndex !== null && !isSelected;

              return (
                <circle
                  key={seg.label}
                  cx="90"
                  cy="90"
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth={isSelected ? strokeWidth + 4 : strokeWidth}
                  strokeDasharray={dashArray}
                  strokeDashoffset={dashOffset}
                  strokeLinecap="butt"
                  className="cursor-pointer transition-all duration-200"
                  style={{ opacity: isDimmed ? 0.35 : 1 }}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onMouseLeave={() => setSelectedIndex(null)}
                  onClick={() => setSelectedIndex(isSelected ? null : idx)}
                />
              );
            })}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="font-mono text-2xl font-semibold text-white tabular-nums">
            {activeSegment ? activeSegment.value : total}
          </span>
          <span className="text-xs text-slate-400">
            {activeSegment ? activeSegment.label : centerLabel}
          </span>
        </div>
      </div>

      <div className="w-full space-y-2.5">
        {segments.map((seg, idx) => {
          const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
          const isSelected = selectedIndex === idx;
          return (
            <button
              key={seg.label}
              type="button"
              onMouseEnter={() => setSelectedIndex(idx)}
              onMouseLeave={() => setSelectedIndex(null)}
              onClick={() => setSelectedIndex(isSelected ? null : idx)}
              className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left transition-colors ${
                isSelected ? 'bg-slate-800/70' : 'hover:bg-slate-800/40'
              }`}
            >
              <span className="flex items-center gap-2.5 text-sm text-slate-200">
                <span
                  className="h-2.5 w-2.5 rounded-sm shrink-0"
                  style={{ backgroundColor: seg.color }}
                  aria-hidden="true"
                />
                {seg.label}
              </span>
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                {seg.value} <span className="text-slate-600">/</span> {pct}%
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
};
