'use client';

import React from 'react';
import { RequireCustomer } from '../../../components/console/ui';
import { QuickStart } from './quickstart';

export default function DocsPage() {
  return (
    <RequireCustomer>
      <h1 className="mb-4 text-2xl font-semibold">Quick start</h1>
      <QuickStart />
    </RequireCustomer>
  );
}
