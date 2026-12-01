import type { Metadata } from 'next';
import localFont from 'next/font/local';
import s from './welcome.module.css';
import { SiteNav } from './_components/nav';
import { Hero } from './_components/hero';
import { Pipeline } from './_components/pipeline';
import { Capabilities } from './_components/capabilities';
import { Simulation } from './_components/simulation';
import { Product } from './_components/product';
import { Developers } from './_components/developers';
import { Architecture, Closing, Footer, Pricing, UseCases } from './_components/sections';

/*
 * Public product page. Design record: docs/marketing/ (audit, research, creative direction).
 * Every technical statement on this page is taken from the code or the evidence in docs/;
 * keep it that way when editing copy (see _components/content.ts).
 * Fonts are self-hosted (SIL OFL 1.1, licences in ./fonts).
 */
const geist = localFont({
  src: './fonts/Geist-Variable.woff2',
  variable: '--font-geist',
  weight: '100 900',
  display: 'swap',
});
const geistMono = localFont({
  src: './fonts/GeistMono-Variable.woff2',
  variable: '--font-geist-mono',
  weight: '100 900',
  display: 'swap',
});
const inter = localFont({
  src: './fonts/Inter-Variable-latin.woff2',
  variable: '--font-inter',
  weight: '100 900',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'Secure Upload Gateway — file uploads, verified before they become trusted',
  description:
    'A gateway that quarantines every uploaded file, analyses it in layers, decides by fixed rules and re-verifies the exact bytes before promoting them to the storage your application trusts.',
};

export default function WelcomePage() {
  return (
    <div className={`${s.root} ${geist.variable} ${geistMono.variable} ${inter.variable}`}>
      <a href="#main" className={s.skip}>
        Skip to content
      </a>
      <SiteNav />
      <main id="main" tabIndex={-1}>
        <Hero />
        <Pipeline />
        <Capabilities />
        <Simulation />
        <Product />
        <Developers />
        <UseCases />
        <Architecture />
        <Pricing />
        <Closing />
      </main>
      <Footer />
    </div>
  );
}
