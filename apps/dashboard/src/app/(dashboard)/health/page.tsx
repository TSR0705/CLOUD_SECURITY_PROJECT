'use client';

import React from 'react';
import { HealthView } from '../../../components/health';
import { usePointInTime } from '../../../lib/range/range-context';

export default function HealthPage() {
  usePointInTime();
  return <HealthView />;
}
