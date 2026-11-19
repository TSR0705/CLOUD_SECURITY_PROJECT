'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { RadialGauge } from '../charts/radial-gauge';
import { cn } from '../../lib/utils';
import type { ResourceUsageGauges } from '../../lib/types/domain';

export interface ResourceUsagePanelProps {
  usage: ResourceUsageGauges;
  className?: string;
  onRefresh?: () => void;
}

export function ResourceUsagePanel({ usage, className, onRefresh }: ResourceUsagePanelProps) {
  return (
    <Card
      className={cn(
        'border-[#242724] bg-[#141614] rounded-2xl p-5 flex flex-col justify-between',
        className,
      )}
    >
      <CardHeader className="p-0 pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm sm:text-base font-semibold text-white">
          Resource Usage
        </CardTitle>
        <ChartMenu
          label="Resource Usage"
          onRefresh={onRefresh}
          columns={['Resource', 'Used (%)', 'Detail']}
          rows={[
            ['CPU', usage.cpu.percentage, usage.cpu.detail],
            ['Memory', usage.memory.percentage, usage.memory.detail],
            ['Storage', usage.storage.percentage, usage.storage.detail],
          ]}
        />
      </CardHeader>

      <CardContent className="p-0 pt-2">
        <div className="grid grid-cols-3 gap-2 sm:gap-4 items-center justify-around py-2">
          {/* CPU Gauge */}
          <RadialGauge
            percentage={usage.cpu.percentage}
            label={usage.cpu.label}
            detail={usage.cpu.detail}
            color="#d2f84b"
            size={96}
          />

          {/* Memory Gauge */}
          <RadialGauge
            percentage={usage.memory.percentage}
            label={usage.memory.label}
            detail={usage.memory.detail}
            color="#d2f84b"
            size={96}
          />

          {/* Storage Gauge */}
          <RadialGauge
            percentage={usage.storage.percentage}
            label={usage.storage.label}
            detail={usage.storage.detail}
            color="#d2f84b"
            size={96}
          />
        </div>
      </CardContent>
    </Card>
  );
}
