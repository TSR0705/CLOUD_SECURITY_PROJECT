'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ChevronRight } from 'lucide-react';

export function Breadcrumbs() {
  const pathname = usePathname();
  const segments = pathname.split('/').filter(Boolean);

  if (segments.length === 0) return null;

  return (
    <nav
      aria-label="Breadcrumb"
      className="flex items-center text-xs text-[var(--color-text-secondary)]"
    >
      <Link href="/overview" className="hover:text-[var(--color-text-primary)] transition-colors">
        Gateway
      </Link>
      {segments.map((segment: string, idx: number) => {
        const isLast = idx === segments.length - 1;
        const href = `/${segments.slice(0, idx + 1).join('/')}`;
        const title = segment.charAt(0).toUpperCase() + segment.slice(1).replace(/-/g, ' ');

        return (
          <React.Fragment key={href}>
            <ChevronRight className="mx-1.5 h-3 w-3 text-[var(--color-text-tertiary)]" />
            {isLast ? (
              <span className="font-medium text-[var(--color-text-primary)]">{title}</span>
            ) : (
              <Link
                href={href}
                className="hover:text-[var(--color-text-primary)] transition-colors"
              >
                {title}
              </Link>
            )}
          </React.Fragment>
        );
      })}
    </nav>
  );
}
