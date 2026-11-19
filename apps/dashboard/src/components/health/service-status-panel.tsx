'use client';

import React from 'react';
import {
  Database,
  Code2,
  ShieldAlert,
  Package,
  Search,
  Bell,
  ChevronRight,
  CheckCircle2,
  AlertTriangle,
  XCircle,
} from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { cn } from '../../lib/utils';
import { ChartMenu } from '../ui/chart-menu';
import type { ServiceStatusItem } from '../../lib/types/domain';

export interface ServiceStatusPanelProps {
  services: ServiceStatusItem[];
  onServiceClick?: (serviceId: string) => void;
  onRefresh?: () => void;
  className?: string;
}

function getServiceIcon(iconType: ServiceStatusItem['icon']) {
  switch (iconType) {
    case 'api':
      return Code2;
    case 'scanner':
      return ShieldAlert;
    case 'quarantine':
      return Package;
    case 'analyzer':
      return Search;
    case 'notification':
      return Bell;
    case 'database':
      return Database;
    default:
      return Code2;
  }
}

export function ServiceStatusPanel({
  services,
  onServiceClick,
  onRefresh,
  className,
}: ServiceStatusPanelProps) {
  return (
    <Card
      className={cn(
        'border-[#242724] bg-[#141614] rounded-2xl p-5 flex flex-col justify-between',
        className,
      )}
    >
      <CardHeader className="p-0 pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm sm:text-base font-semibold text-white">
          Service Status
        </CardTitle>
        <ChartMenu
          label="Service Status"
          onRefresh={onRefresh}
          columns={['Service', 'Status', 'Detail']}
          rows={services.map((x) => [x.name, x.status, x.detail])}
        />
      </CardHeader>

      <CardContent className="p-0 space-y-2">
        {services.map((svc) => {
          const Icon = getServiceIcon(svc.icon);
          const isHealthy = svc.status === 'Healthy';
          const isDegraded = svc.status === 'Degraded';

          return (
            <div
              key={svc.id}
              onClick={() => onServiceClick?.(svc.id)}
              className="flex items-center justify-between p-2.5 rounded-xl border border-transparent hover:border-[#242724] hover:bg-[#191c19] transition-all cursor-pointer group"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-8 h-8 rounded-lg bg-[#1a1d1a] border border-[#242724] flex items-center justify-center text-neutral-300 group-hover:text-[#d2f84b] group-hover:border-[#383d38] transition-colors shrink-0">
                  <Icon className="h-4 w-4" />
                </div>
                <span className="text-xs sm:text-sm font-medium text-white truncate">
                  {svc.name}
                </span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span
                  className={cn(
                    'inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold border',
                    isHealthy && 'bg-[#12281b] border-[#24c875]/40 text-[#24c875]',
                    isDegraded && 'bg-[#282113] border-[#e8b84c]/40 text-[#e8b84c]',
                    !isHealthy && !isDegraded && 'bg-[#281313] border-[#ef5555]/40 text-[#ef5555]',
                  )}
                >
                  {isHealthy && <CheckCircle2 className="h-3 w-3" />}
                  {isDegraded && <AlertTriangle className="h-3 w-3" />}
                  {!isHealthy && !isDegraded && <XCircle className="h-3 w-3" />}
                  <span>{svc.status}</span>
                </span>
                <ChevronRight className="h-4 w-4 text-neutral-500 group-hover:text-white transition-colors" />
              </div>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
