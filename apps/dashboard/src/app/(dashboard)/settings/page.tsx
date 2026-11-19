'use client';

import React from 'react';
import { SettingsView } from '../../../components/settings';
import { usePointInTime } from '../../../lib/range/range-context';

export default function SettingsPage() {
  usePointInTime();
  return <SettingsView />;
}
