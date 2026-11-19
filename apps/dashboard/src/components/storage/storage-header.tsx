'use client';

import React from 'react';
import { UploadCloud } from 'lucide-react';
import { TwoToneHeader } from '../ui/two-tone-header';

export interface StorageHeaderProps {
  onUploadClick?: () => void;
}

export function StorageHeader({ onUploadClick }: StorageHeaderProps) {
  return (
    <TwoToneHeader
      primaryTitle="Trusted"
      accentTitle="Storage"
      subtitle="Manage approved, encrypted and versioned files"
      actions={
        <button
          type="button"
          onClick={onUploadClick}
          aria-label="Upload to Storage"
          className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c] transition-colors shadow-xs"
        >
          <UploadCloud className="h-4 w-4 text-black" />
          <span>Upload to Storage</span>
        </button>
      }
    />
  );
}
