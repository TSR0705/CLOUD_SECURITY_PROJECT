'use client';

import React, { useState } from 'react';
import { Upload, Layers, ShieldAlert } from 'lucide-react';
import { useAuth } from '../../../lib/auth/context';
import { KpiCard } from '../../../components/dashboard/kpi-card';
import { ScanSuccessGauge } from '../../../components/dashboard/scan-success-gauge';
import { UploadActivityChart } from '../../../components/dashboard/upload-activity-chart';
import { ScanTrendChart } from '../../../components/dashboard/scan-trend-chart';
import { ProcessingOperationsChart } from '../../../components/dashboard/processing-operations-chart';
import {
  RecentSecurityEvents,
  type SecurityEvent,
} from '../../../components/dashboard/recent-security-events';
import { EventInspectionModal } from '../../../components/dashboard/event-inspection-modal';
import { QuickUploadModal } from '../../../components/dashboard/quick-upload-modal';

export default function OverviewPage() {
  const { user } = useAuth();
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [uploadModalOpen, setUploadModalOpen] = useState(false);

  // Extract operator first name or fallback to Tanmay
  const firstName = user?.email
    ? user.email
        .split('@')[0]
        ?.split('.')[0]
        ?.replace(/\b\w/g, (c) => c.toUpperCase()) || 'Tanmay'
    : 'Tanmay';

  return (
    <div className="space-y-5">
      {/* =========================================================================
          Row 1: Header Row (Left: Hello Tanmay | Right: Upload File + 3 KPI Cards)
          ========================================================================= */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left Column (lg:col-span-4): Greeting Title & Subtitle */}
        <div className="lg:col-span-4 flex flex-col justify-start pt-0.5">
          <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-white leading-tight">
            Hello <span className="text-[#d2f84b]">{firstName}</span>
          </h1>
          <p className="mt-1 text-xs sm:text-sm text-neutral-400 font-normal">
            Upload security at a glance
          </p>
        </div>

        {/* Right Section (lg:col-span-8): Upload Button + 3 Neon Lime Stat Cards */}
        <div className="lg:col-span-8 flex flex-col gap-3">
          {/* Top-Right Upload File Button */}
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setUploadModalOpen(true)}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2.5 text-xs sm:text-sm font-bold text-black hover:bg-[#caef6e] transition-colors cursor-pointer"
            >
              <Upload className="h-4 w-4 stroke-[2.5]" />
              <span>Upload File</span>
            </button>
          </div>

          {/* 3 Neon-Lime KPI Stat Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <KpiCard title="Total Uploads" value="1,284" change="+12.4%" icon={Layers} />
            <KpiCard title="Threats Detected" value="24" change="+33.3%" icon={ShieldAlert} />
            <KpiCard title="Quarantined Files" value="86" change="+18.6%" icon={Layers} />
          </div>
        </div>
      </div>

      {/* =========================================================================
          Row 2: Middle Visual Cards (3 Columns of Equal Height)
          Scan Success Rate (Left) | Upload Activity (Middle) | Scan Trend (Right)
          ========================================================================= */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-4 flex">
          <ScanSuccessGauge
            rate={93.3}
            successCount={1198}
            totalCount={1284}
            className="w-full h-full"
          />
        </div>
        <div className="lg:col-span-4 flex">
          <UploadActivityChart className="w-full h-full" />
        </div>
        <div className="lg:col-span-4 flex">
          <ScanTrendChart className="w-full h-full" />
        </div>
      </div>

      {/* =========================================================================
          Row 3: Bottom Operations & Audit (Equal Height)
          Processing Operations (Left) | Recent Security Events (Right)
          ========================================================================= */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-4 flex">
          <ProcessingOperationsChart totalOperations={750} className="w-full h-full" />
        </div>
        <div className="lg:col-span-8 flex">
          <RecentSecurityEvents
            onSelectEvent={(evt) => setSelectedEvent(evt)}
            className="w-full h-full"
          />
        </div>
      </div>

      {/* =========================================================================
          Interactive Overlay Drawers / Modals
          ========================================================================= */}
      <EventInspectionModal event={selectedEvent} onClose={() => setSelectedEvent(null)} />

      <QuickUploadModal open={uploadModalOpen} onClose={() => setUploadModalOpen(false)} />
    </div>
  );
}
