/**
 * @sug/dashboard
 * Administrative security dashboard web application
 */

export const DashboardPackageName = '@sug/dashboard' as const;

export interface DashboardInfo {
  name: typeof DashboardPackageName;
  version: string;
}

export const DashboardInfo: DashboardInfo = {
  name: DashboardPackageName,
  version: '0.1.0',
};

export * from './types/auth';
export * from './types/navigation';
export * from './lib/utils';
export * from './lib/constants/navigation';
export * from './components/layout/sidebar';
export * from './components/layout/sidebar-item';
export * from './components/layout/sidebar-group';
export * from './components/layout/top-header';
export * from './components/layout/dashboard-layout';
