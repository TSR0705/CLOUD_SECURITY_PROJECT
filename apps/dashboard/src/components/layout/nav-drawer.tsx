'use client';

/**
 * Accessible slide-in navigation drawer for viewports below the `lg` breakpoint, shared by the
 * operator dashboard and the developer console.
 *
 * Behaviour: modal dialog semantics, backdrop click and Escape close it, focus moves into the
 * panel on open, Tab is kept inside the panel, focus returns to the element that opened it, the
 * page behind it cannot scroll, and it closes itself when the viewport grows to the desktop layout
 * (where the permanent sidebar takes over). Open/close state is owned by the parent; this component
 * only reports close requests through `onClose`.
 */
import React, { useEffect, useRef } from 'react';
import Link from 'next/link';
import { X } from 'lucide-react';
import { cn } from '../../lib/utils';

const DESKTOP_QUERY = '(min-width: 1024px)';
const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface NavDrawerProps {
  id: string;
  open: boolean;
  onClose: () => void;
  /** Accessible name of the dialog, e.g. "Main navigation". */
  label: string;
  /** Content of the header row next to the close button (brand mark and name). */
  header: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
}

export function NavDrawer({ id, open, onClose, label, header, children, footer }: NavDrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  // Keep the latest onClose without re-running the effects below when the parent re-renders.
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab' || !panelRef.current) return;
      const items = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (items.length === 0) return;
      const first = items[0]!;
      const last = items[items.length - 1]!;
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKey);

    const mq = window.matchMedia(DESKTOP_QUERY);
    const onWide = (e: MediaQueryListEvent) => {
      if (e.matches) onCloseRef.current();
    };
    mq.addEventListener('change', onWide);

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    return () => {
      document.removeEventListener('keydown', onKey);
      mq.removeEventListener('change', onWide);
      document.body.style.overflow = previousOverflow;
      if (opener && document.contains(opener)) opener.focus();
    };
  }, [open]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[60] lg:hidden">
      <div
        className="sug-fade-in absolute inset-0 bg-black/70 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        ref={panelRef}
        id={id}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        className="sug-drawer-in absolute inset-y-0 left-0 flex w-[min(18rem,85vw)] flex-col border-r border-[#242724] bg-[#0f110f] shadow-2xl"
      >
        <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-[#242724] px-4">
          <div className="flex min-w-0 items-center gap-2.5">{header}</div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl text-neutral-400 hover:bg-[#1c1f1c] hover:text-white"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <nav aria-label={label} className="flex-1 overflow-y-auto overscroll-contain px-3 py-4">
          {children}
        </nav>
        {footer && <div className="shrink-0 border-t border-[#242724] p-3">{footer}</div>}
      </div>
    </div>
  );
}

/** The S-ribbon brand mark used in the top bars, at drawer size. */
export function DrawerBrand({ title }: { title: string }) {
  return (
    <>
      <svg width="24" height="24" viewBox="0 0 28 28" fill="none" aria-hidden="true">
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
      <span className="truncate text-sm font-semibold tracking-tight text-white">{title}</span>
    </>
  );
}

/** One navigation link inside a drawer. */
export function DrawerLink({
  href,
  icon: Icon,
  active,
  onNavigate,
  children,
}: {
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  active: boolean;
  onNavigate: () => void;
  children: React.ReactNode;
}) {
  return (
    <Link
      href={href}
      onClick={onNavigate}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'flex min-h-11 items-center gap-3 rounded-xl px-3 text-sm font-medium transition-colors duration-150',
        active
          ? 'bg-[#d2f84b] font-semibold text-[#0a0b0a]'
          : 'text-neutral-300 hover:bg-[#181a18] hover:text-white',
      )}
    >
      <Icon className="h-4 w-4 shrink-0" />
      <span className="truncate">{children}</span>
    </Link>
  );
}
