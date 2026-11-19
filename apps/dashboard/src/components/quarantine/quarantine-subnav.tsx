'use client';

import React from 'react';
import { LayoutDashboard, ShieldCheck } from 'lucide-react';

export interface QuarantineSubNavProps {
  activeTab: 'operational' | 'management';
  onTabChange: (tab: 'operational' | 'management') => void;
}

export function QuarantineSubNav({ activeTab, onTabChange }: QuarantineSubNavProps) {
  return (
    <div
      role="tablist"
      data-testid="quarantine-subnav-view"
      className="flex items-center gap-2 border-b border-[#242724] pb-3 mb-6 select-none"
    >
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'operational'}
        onClick={() => onTabChange('operational')}
        className={`flex items-center gap-2 rounded-xl px-4 py-2 text-xs transition-all ${
          activeTab === 'operational'
            ? 'bg-[#d2f84b] text-black font-bold shadow-xs'
            : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:border-[#383e38]'
        }`}
      >
        <LayoutDashboard className="h-3.5 w-3.5" />
        <span>Operational Dashboard</span>
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'management'}
        onClick={() => onTabChange('management')}
        className={`flex items-center gap-2 rounded-xl px-4 py-2 text-xs transition-all ${
          activeTab === 'management'
            ? 'bg-[#d2f84b] text-black font-bold shadow-xs'
            : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:border-[#383e38]'
        }`}
      >
        <ShieldCheck className="h-3.5 w-3.5" />
        <span>Quarantine Management</span>
      </button>
    </div>
  );
}
