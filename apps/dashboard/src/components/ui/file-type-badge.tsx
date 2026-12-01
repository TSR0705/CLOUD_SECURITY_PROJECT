'use client';

import React from 'react';
import { FileText, Globe, Image, File } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { FileTypeCategory } from '../../lib/types/files';
import { getFileTypeCategory } from '../../lib/files/file-utils';

export interface FileTypeBadgeProps {
  type?: FileTypeCategory | string;
  fileName?: string;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export function getFileCategory(fileName?: string): FileTypeCategory {
  return getFileTypeCategory(fileName || '');
}

export function FileTypeBadge({ type, fileName, size = 'md', className }: FileTypeBadgeProps) {
  const category = (type as FileTypeCategory) || getFileCategory(fileName);

  const sizeClasses = {
    sm: 'h-6 w-6 rounded-md text-[9px]',
    md: 'h-7 w-7 rounded-lg text-[10px]',
    lg: 'h-10 w-10 rounded-xl text-xs',
  };

  const iconSizes = {
    sm: 'h-3.5 w-3.5',
    md: 'h-4 w-4',
    lg: 'h-5 w-5',
  };

  switch (category) {
    case 'pdf':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-bold select-none border shrink-0',
            'bg-[#2c1517] border-[#ef5555]/40 text-[#ef5555]',
            sizeClasses[size],
            className,
          )}
          title="PDF Document"
        >
          <FileText className={iconSizes[size]} />
        </div>
      );

    case 'com':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-bold select-none border shrink-0',
            'bg-[#141d2c] border-[#5b9bf3]/40 text-[#5b9bf3]',
            sizeClasses[size],
            className,
          )}
          title="COM Binary / Command File"
        >
          <Globe className={iconSizes[size]} />
        </div>
      );

    case 'zip':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-mono font-bold select-none border shrink-0',
            'bg-[#281e12] border-[#e8b84c]/40 text-[#e8b84c]',
            sizeClasses[size],
            className,
          )}
          title="ZIP Archive"
        >
          ZIP
        </div>
      );

    case 'doc':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-mono font-bold select-none border shrink-0',
            'bg-[#132238] border-[#3b82f6]/40 text-[#5b9bf3]',
            sizeClasses[size],
            className,
          )}
          title="Word Document"
        >
          DOC
        </div>
      );

    case 'png':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-bold select-none border shrink-0',
            'bg-[#24172e] border-[#a855f7]/40 text-[#a855f7]',
            sizeClasses[size],
            className,
          )}
          title="Image File"
        >
          <Image className={iconSizes[size]} />
        </div>
      );

    case 'xlsx':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-mono font-bold select-none border shrink-0',
            'bg-[#12281a] border-[#24c875]/40 text-[#24c875]',
            sizeClasses[size],
            className,
          )}
          title="Excel Spreadsheet"
        >
          XLSX
        </div>
      );

    case 'exe':
      return (
        <div
          className={cn(
            'flex items-center justify-center font-mono font-bold select-none border shrink-0',
            'bg-[#24192a] border-[#ec4899]/40 text-[#f472b6]',
            sizeClasses[size],
            className,
          )}
          title="Executable"
        >
          EXE
        </div>
      );

    default:
      return (
        <div
          className={cn(
            'flex items-center justify-center font-mono font-bold select-none border shrink-0',
            'bg-[#181a18] border-[#2f332f] text-neutral-400',
            sizeClasses[size],
            className,
          )}
          title="File"
        >
          <File className={iconSizes[size]} />
        </div>
      );
  }
}
