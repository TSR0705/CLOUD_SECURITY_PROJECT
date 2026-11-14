import type { Metadata } from 'next';
import './globals.css';
import { Providers } from '../lib/providers';

export const metadata: Metadata = {
  title: 'Secure Upload Gateway | Security Operations Console',
  description:
    'Zone 8 administrative security control plane for multi-engine analysis, policy enforcement, and audit chain verification.',
  icons: {
    icon: '/favicon.ico',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text-primary)] antialiased bg-dotted-grid selection:bg-[var(--color-accent)] selection:text-[#101110]">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
