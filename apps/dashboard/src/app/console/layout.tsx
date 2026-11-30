'use client';

import React from 'react';
import { ConsoleProvider } from '../../lib/console/context';

export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  return <ConsoleProvider>{children}</ConsoleProvider>;
}
