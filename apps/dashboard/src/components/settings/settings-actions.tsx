'use client';

import React from 'react';
import { RotateCcw, Save } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface SettingsActionsProps {
  onReset: () => void;
  onSave: () => void;
  isSaving?: boolean;
  isDirty?: boolean;
  className?: string;
}

export function SettingsActions({
  onReset,
  onSave,
  isSaving = false,
  isDirty = false,
  className,
}: SettingsActionsProps) {
  return (
    <div
      className={cn(
        'flex flex-col sm:flex-row items-center justify-between gap-4 pt-5 border-t border-[#242724] mt-6',
        className,
      )}
    >
      <div className="text-xs text-neutral-500">
        {isDirty ? (
          <span className="inline-flex items-center gap-1.5 text-[#e8b84c] font-medium">
            <span className="h-1.5 w-1.5 rounded-full bg-[#e8b84c]" />
            Unsaved changes detected
          </span>
        ) : (
          <span className="text-neutral-500">All configurations synchronized</span>
        )}
      </div>

      <div className="flex items-center gap-3 w-full sm:w-auto justify-end">
        <button
          type="button"
          onClick={onReset}
          aria-label="Reset to Default"
          disabled={isSaving}
          className="flex items-center gap-2 rounded-xl border border-[#242724] bg-[#141614] px-5 py-2.5 text-xs font-semibold text-neutral-300 hover:text-white hover:bg-[#1a1d1a] transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>Reset to Default</span>
        </button>

        <button
          type="button"
          onClick={onSave}
          aria-label="Save Changes"
          disabled={isSaving}
          className="flex items-center gap-2 rounded-xl bg-[#d2f84b] hover:bg-[#e2fa6c] px-6 py-2.5 text-xs font-bold text-[#0b0c0b] shadow-sm transition-colors cursor-pointer active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <Save className="h-3.5 w-3.5" />
          <span>{isSaving ? 'Saving...' : 'Save Changes'}</span>
        </button>
      </div>
    </div>
  );
}
