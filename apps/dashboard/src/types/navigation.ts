import type { ComponentType } from 'react';

export type UserRole = 'admin' | 'analyst' | 'auditor';

export interface NavItem {
  id: string;
  title: string;
  href: string;
  icon: ComponentType<{ className?: string }>;
  description?: string;
  badge?: string | number;
  requiredRoles?: UserRole[];
  disabled?: boolean;
  implemented?: boolean;
}

export interface NavGroup {
  id: string;
  title: string;
  items: NavItem[];
}
