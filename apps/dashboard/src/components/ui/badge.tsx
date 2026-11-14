import React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

export const badgeVariants = cva(
  'inline-flex items-center rounded-xs px-2 py-0.5 text-xs font-mono font-medium transition-colors border select-none',
  {
    variants: {
      variant: {
        neutral:
          'bg-[var(--color-surface)] text-[var(--color-text-secondary)] border-[var(--color-border)]',
        accent:
          'bg-[var(--color-accent-subtle)] text-[var(--color-accent)] border-[var(--color-accent)]',
        success:
          'bg-[var(--color-status-success-bg)] text-[var(--color-status-success)] border-[var(--color-status-success)]',
        warning:
          'bg-[var(--color-status-warning-bg)] text-[var(--color-status-warning)] border-[var(--color-status-warning)]',
        critical:
          'bg-[var(--color-status-critical-bg)] text-[var(--color-status-critical)] border-[var(--color-status-critical)]',
        info: 'bg-[var(--color-status-info-bg)] text-[var(--color-status-info)] border-[var(--color-status-info)]',
      },
      size: {
        sm: 'text-[10px] px-1.5 py-0.2',
        md: 'text-xs px-2 py-0.5',
      },
    },
    defaultVariants: {
      variant: 'neutral',
      size: 'md',
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {
  dot?: boolean;
}

export function Badge({ className, variant, size, dot, children, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant, size, className }))} {...props}>
      {dot && (
        <span
          className={cn(
            'mr-1.5 h-1.5 w-1.5 rounded-full',
            variant === 'success' && 'bg-[var(--color-status-success)]',
            variant === 'warning' && 'bg-[var(--color-status-warning)]',
            variant === 'critical' && 'bg-[var(--color-status-critical)]',
            variant === 'info' && 'bg-[var(--color-status-info)]',
            variant === 'accent' && 'bg-[var(--color-accent)]',
            (!variant || variant === 'neutral') && 'bg-[var(--color-text-secondary)]',
          )}
        />
      )}
      {children}
    </span>
  );
}
