'use client';

import { useEffect } from 'react';

/** Closes a dialog on Escape while it is open (unless `disabled`, e.g. while a request runs). */
export function useEscapeClose(open: boolean, onClose: () => void, disabled = false): void {
  useEffect(() => {
    if (!open || disabled) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose, disabled]);
}
