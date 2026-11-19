'use client';

import React, { useState } from 'react';
import { QuarantineSubNav } from '../../../components/quarantine/quarantine-subnav';
import { QuarantineOperationalDashboard } from '../../../components/quarantine/quarantine-operational-dashboard';
import { QuarantineManagement } from '../../../components/quarantine/quarantine-management';

export default function QuarantinePage() {
  const [activeTab, setActiveTab] = useState<'operational' | 'management'>('operational');

  return (
    <div className="space-y-2">
      <QuarantineSubNav activeTab={activeTab} onTabChange={setActiveTab} />

      {activeTab === 'operational' ? <QuarantineOperationalDashboard /> : <QuarantineManagement />}
    </div>
  );
}
