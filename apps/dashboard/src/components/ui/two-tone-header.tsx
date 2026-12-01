'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface TwoToneHeaderProps {
  /** Primary title in white (e.g., "Upload" or "File") */
  primaryTitle?: string;
  /** Accent title in neon-lime (#d2f84b) (e.g., "Center" or "Explorer") */
  accentTitle?: string;
  /** Convenience single-string title. If passed without accentTitle, the last word is highlighted */
  title?: string;
  /** Specific word within title to highlight with neon-lime accent */
  accentWord?: string;
  /** Subtitle description below the main heading */
  subtitle: string;
  /** Optional right-aligned actions (e.g., Refresh button) */
  actions?: React.ReactNode;
  /** Optional container class name */
  className?: string;
}

export function TwoToneHeader({
  primaryTitle,
  accentTitle,
  title,
  accentWord,
  subtitle,
  actions,
  className,
}: TwoToneHeaderProps) {
  // Determine primary and accent text segments
  let primary = primaryTitle;
  let accent = accentTitle;

  if (title && !primary && !accent) {
    if (accentWord && title.includes(accentWord)) {
      const parts = title.split(accentWord);
      primary = parts[0]?.trim() || '';
      accent = accentWord;
    } else {
      const words = title.trim().split(/\s+/);
      if (words.length > 1) {
        accent = words.pop() || '';
        primary = words.join(' ');
      } else {
        primary = title;
        accent = '';
      }
    }
  }

  return (
    <div
      className={cn(
        'flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-1',
        className,
      )}
    >
      <div className="min-w-0">
        <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white flex items-center flex-wrap gap-x-2">
          {primary && <span>{primary}</span>}
          {accent && <span className="text-[#d2f84b]">{accent}</span>}
        </h1>
        <p className="text-xs sm:text-sm text-neutral-400 mt-1">{subtitle}</p>
      </div>

      {actions && (
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-3 sm:shrink-0">
          {actions}
        </div>
      )}
    </div>
  );
}
