'use client';

import React, { useState, useEffect } from 'react';
import { X, AlertTriangle, Loader2 } from 'lucide-react';
import { Button } from '../ui/button';
import type { User } from '../../lib/types/domain';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface DeleteUserDialogProps {
  user: User | null;
  isOpen: boolean;
  onClose: () => void;
  onConfirmDelete: (id: string) => Promise<void>;
}

export function DeleteUserDialog({
  user,
  isOpen,
  onClose,
  onConfirmDelete,
}: DeleteUserDialogProps) {
  const [isDeleting, setIsDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  useDialogFocus(isOpen && !!user);
  if (!isOpen || !user) return null;

  const handleDelete = async () => {
    setIsDeleting(true);
    setError(null);
    try {
      await onConfirmDelete(user.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-user-title"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal Card */}
      <div className="relative w-full max-w-md rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white animate-in fade-in zoom-in-95 duration-150">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#331616] border border-[#ef5555]/30 text-[#ef5555]">
              <AlertTriangle className="h-4 w-4" />
            </div>
            <div>
              <h2 id="delete-user-title" className="text-base font-semibold text-white">
                Delete User
              </h2>
              <p className="text-xs text-neutral-400">Confirm account termination</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white transition-colors p-1 rounded-lg"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Content */}
        <div className="mt-4 text-xs text-neutral-300 space-y-2">
          <p>
            Are you sure you want to delete user <strong className="text-white">{user.name}</strong>{' '}
            (<code className="text-[#d2f84b] font-mono">{user.username}</code>)?
          </p>
          <p className="text-neutral-400">
            The account is deactivated immediately, all of its sessions are revoked and it is
            removed from this list. The record itself is kept (soft delete) because it is referenced
            by the hash-chained audit log, applications and policy versions.
          </p>
          {error && (
            <p
              role="alert"
              className="rounded-lg border border-red-900/60 bg-[#1a1111] px-2.5 py-1.5 text-red-300"
            >
              {error}
            </p>
          )}
        </div>

        {/* Footer Actions */}
        <div className="mt-6 flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            disabled={isDeleting}
            className="rounded-xl"
          >
            Cancel
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            onClick={handleDelete}
            disabled={isDeleting}
            className="rounded-xl font-semibold bg-[#ef5555] hover:bg-[#ff6b6b] text-white"
          >
            {isDeleting ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
                Deleting...
              </>
            ) : (
              'Delete User'
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}
