'use client';

import React from 'react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { RequireCustomer } from '../../../components/console/ui';
import { QuickStart } from './quickstart';

export default function DocsPage() {
  return (
    <RequireCustomer>
      <div className="space-y-6">
        <TwoToneHeader
          primaryTitle="Quick"
          accentTitle="Start"
          subtitle="Integrate your server with SUG: create an upload session, send the bytes, follow the decision."
        />
        <QuickStart />
      </div>
    </RequireCustomer>
  );
}
