'use client';

import React from 'react';
import {
  Settings as SettingsIcon,
  Shield,
  Layers,
  Share2,
  Bell,
  Database,
  FileText,
} from 'lucide-react';
import { cn } from '../../lib/utils';

export interface SettingsTabItem {
  id: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const SETTINGS_TABS: SettingsTabItem[] = [
  { id: 'general', label: 'General', icon: SettingsIcon },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'scanning', label: 'Scanning', icon: Layers },
  { id: 'integration', label: 'Integration', icon: Share2 },
  { id: 'notifications', label: 'Notifications', icon: Bell },
  { id: 'storage', label: 'Storage', icon: Database },
  { id: 'retention', label: 'Audit & Retention', icon: FileText },
];

export interface SettingsTabsProps {
  activeTab: string;
  onTabChange: (tabId: string) => void;
  className?: string;
}

export function SettingsTabs({ activeTab, onTabChange, className }: SettingsTabsProps) {
  return (
    <div
      role="tablist"
      aria-label="Settings configuration sections"
      className={cn(
        'flex items-center gap-2 overflow-x-auto no-scrollbar border-b border-[#242724] pb-2',
        className,
      )}
    >
      {SETTINGS_TABS.map((tab) => {
        const isActive = activeTab === tab.id;
        const Icon = tab.icon;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            aria-controls={`tabpanel-${tab.id}`}
            id={`tab-${tab.id}`}
            onClick={() => onTabChange(tab.id)}
            className={cn(
              'flex items-center gap-2 rounded-xl px-4 py-2 text-xs shrink-0 transition-colors select-none cursor-pointer',
              isActive
                ? 'bg-[#d2f84b] text-[#0b0c0b] font-bold shadow-sm'
                : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white font-semibold',
            )}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span>{tab.label}</span>
          </button>
        );
      })}
    </div>
  );
}
