'use client';

/**
 * Edit the active policy as JSON. The gateway validates the document with the policy-engine
 * schema, canonicalises and hashes it, and stores it as a new immutable version; its validation
 * messages are shown as returned.
 */
import React, { useEffect, useState } from 'react';
import { X, Loader2, Save } from 'lucide-react';
import { errorMessage } from '../../lib/api/client';
import { useEscapeClose } from '../../lib/hooks/use-escape-close';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export function PolicyEditorModal({
  open,
  applicationName,
  baseVersion,
  document,
  onClose,
  onSave,
}: {
  open: boolean;
  applicationName: string;
  baseVersion: number;
  document: Record<string, unknown> | null;
  onClose: () => void;
  onSave: (doc: Record<string, unknown>) => Promise<void>;
}) {
  const [text, setText] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open && document) {
      setText(JSON.stringify(document, null, 2));
      setError(null);
    }
  }, [open, document]);

  useEscapeClose(open, onClose, busy);
  useDialogFocus(open);
  if (!open) return null;

  const save = async () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      setError(`Invalid JSON: ${(err as Error).message}`);
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      setError('The policy must be a JSON object');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSave(parsed as Record<string, unknown>);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Edit policy"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={busy ? undefined : onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 flex max-h-[90vh] w-full max-w-3xl flex-col rounded-2xl border border-[#242724] bg-[#141614] shadow-2xl">
        <div className="flex items-start justify-between border-b border-[#242724] p-5">
          <div>
            <h2 className="text-base font-bold text-white">Edit policy — {applicationName}</h2>
            <p className="mt-1 text-xs text-neutral-400">
              Based on v{baseVersion}. Saving creates v{baseVersion + 1}; existing upload sessions
              stay pinned to the version they were issued under.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            aria-label="Close"
            className="rounded-lg p-1 text-neutral-400 hover:bg-[#1f221f] hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="flex-1 overflow-hidden p-5">
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            spellCheck={false}
            aria-label="Policy document JSON"
            className="h-[50vh] w-full resize-none rounded-xl border border-[#242724] bg-[#0e100e] p-3 font-mono text-[11px] text-neutral-200 outline-none focus:border-[#d2f84b]"
          />
          {error && (
            <p
              role="alert"
              className="mt-2 max-h-24 overflow-auto rounded-lg border border-[#ef5555]/40 bg-[#281313] p-2 text-xs text-[#ef5555]"
            >
              {error}
            </p>
          )}
        </div>
        <div className="flex justify-end gap-2 border-t border-[#242724] p-4">
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            className="rounded-lg border border-[#2e322e] px-3 py-1.5 text-xs text-neutral-300 hover:text-white"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => void save()}
            disabled={busy}
            className="flex items-center gap-1.5 rounded-lg bg-[#d2f84b] px-3 py-1.5 text-xs font-bold text-black hover:bg-[#e2fa6c] disabled:opacity-50"
          >
            {busy ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Save className="h-3.5 w-3.5" />
            )}
            Validate &amp; save new version
          </button>
        </div>
      </div>
    </div>
  );
}
