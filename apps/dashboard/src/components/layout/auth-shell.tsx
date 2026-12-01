'use client';

/**
 * Frame for the sign-in and sign-up pages (operator /login, console sign-in and sign-up).
 * Built from the dashboard's own pieces: dotted grid background, the S-ribbon brand mark from the
 * top header, the dark rounded panel and dialog header, Add User form inputs and the lime button.
 */
import React from 'react';
import type { ComponentType } from 'react';
import { ArrowRight, Loader2 } from 'lucide-react';
import { cn } from '../../lib/utils';

export const authInput =
  'w-full bg-[#0e100e] border border-[#242724] rounded-xl pl-9 pr-3.5 py-2.5 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors disabled:opacity-60';

function BrandMark() {
  return (
    <svg width="36" height="36" viewBox="0 0 28 28" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path
        d="M20 6.5C18.6 5.1 16.4 5.1 15 6.5L8.5 13C7.1 14.4 7.1 16.6 8.5 18L9.5 19C10.9 20.4 13.1 20.4 14.5 19L21 12.5C22.4 11.1 22.4 8.9 21 7.5L20 6.5Z"
        stroke="white"
        strokeWidth="2.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M13.5 19L14.5 20C15.9 21.4 18.1 21.4 19.5 20L22.5 17"
        stroke="white"
        strokeWidth="2.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function AuthShell({
  tagline,
  icon: Icon,
  title,
  subtitle,
  footer,
  children,
}: {
  /** Small mono line under the product name, e.g. "Developer Console". */
  tagline: string;
  icon: ComponentType<{ className?: string }>;
  title: string;
  subtitle: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <main
      id="main-content"
      className="flex min-h-dvh w-full items-center justify-center bg-[#0b0c0b] bg-dotted-grid px-4 py-10 text-neutral-100 antialiased selection:bg-[#d2f84b] selection:text-[#0a0b0a]"
    >
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <BrandMark />
          <h1 className="text-2xl font-extrabold tracking-tight text-white">
            Secure Upload <span className="text-[#d2f84b]">Gateway</span>
          </h1>
          <p className="font-mono text-[11px] uppercase tracking-widest text-neutral-400">
            {tagline}
          </p>
        </div>

        <div className="rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl">
          <div className="flex items-center gap-2.5 border-b border-[#242724] pb-4">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[#242b1a] border border-[#3e4a24] text-[#d2f84b]">
              <Icon className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">{title}</h2>
              <p className="text-xs text-neutral-400">{subtitle}</p>
            </div>
          </div>
          <div className="mt-5">{children}</div>
        </div>

        {footer && (
          <div className="rounded-xl border border-[#242724] bg-[#0e100e] px-4 py-3 text-center font-mono text-[10px] uppercase tracking-wide text-neutral-500">
            {footer}
          </div>
        )}
      </div>
    </main>
  );
}

/** Label + icon input + optional hint/error, as in the Add User form. */
export function AuthField({
  id,
  label,
  icon: Icon,
  hint,
  error,
  children,
}: {
  id: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  hint?: string;
  error?: string | undefined;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-neutral-300">
        {label}
      </label>
      <div className="relative">
        <Icon className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-500" />
        {children}
      </div>
      {error ? (
        <p className="mt-1 font-mono text-[11px] text-red-300">{error}</p>
      ) : (
        hint && <p className="mt-1 text-[11px] text-neutral-500">{hint}</p>
      )}
    </div>
  );
}

/** Error strip from the dashboard dialogs. */
export function AuthError({ children }: { children: React.ReactNode }) {
  return (
    <p
      role="alert"
      className="rounded-lg border border-red-900/60 bg-[#1a1111] px-3 py-2 font-mono text-xs text-red-300"
    >
      {children}
    </p>
  );
}

/** Full-width lime submit button. */
export function AuthSubmit({ busy, children }: { busy: boolean; children: React.ReactNode }) {
  return (
    <button
      type="submit"
      disabled={busy}
      className={cn(
        'mt-1 flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2.5 text-sm font-bold text-black shadow-sm transition-all hover:bg-[#e2fa6c] active:scale-[0.98] cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed',
      )}
    >
      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
      <span>{children}</span>
      {!busy && <ArrowRight className="h-4 w-4" />}
    </button>
  );
}
