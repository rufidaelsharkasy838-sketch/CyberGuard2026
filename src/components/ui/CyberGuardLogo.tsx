import React from 'react';

interface LogoProps {
  compact?: boolean;
}

export const CyberGuardLogo: React.FC<LogoProps> = ({ compact = false }) => {
  return (
    <div className="flex items-center gap-3 select-none shrink-0">
      <div className="relative flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500/25 via-cyan-400/20 to-violet-500/25 border border-cyan-400/30 shadow-[0_0_20px_-4px_rgba(34,211,238,0.4)]">
        <svg
          width="20"
          height="20"
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
          className="text-cyan-300"
        >
          <path
            d="M12 2.5L4.5 5.8V11.6C4.5 16.4 7.7 20.8 12 22C16.3 20.8 19.5 16.4 19.5 11.6V5.8L12 2.5Z"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinejoin="round"
          />
          <path
            d="M9 12.2L11.1 14.3L15.4 9.8"
            stroke="#34D399"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </div>
      {!compact && (
        <span className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap">
          Cyber<span className="text-cyan-400">Guard</span>
        </span>
      )}
    </div>
  );
};
