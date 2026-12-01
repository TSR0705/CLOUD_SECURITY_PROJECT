import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import s from '../welcome.module.css';
import { DOCS } from './content';
import { GatewayScene } from './scene';

const LINE_1 = ['Secure', 'file', 'uploads.'];
const LINE_2 = ['Verified', 'before', 'they', 'become'];

const MARQUEE = [
  'PDF active content',
  'Office macros',
  'External relationships',
  'Magic bytes vs. extension',
  'ZIP polyglots',
  'Archive bombs',
  'Path traversal',
  'Image trailing data',
  'ClamAV signatures',
  'YARA-X rules',
  'SHA-256 re-verification',
  'AES-256-GCM per file',
  'Hash-chained audit',
];

export function Hero() {
  /*
   * The entrance is CSS-only (see .enter / .word in the stylesheet). Only the headline words and
   * the pill animate; the lead paragraph and the buttons are painted immediately so the main
   * content is readable at first paint.
   */
  let i = 0;
  const word = (w: string, cls?: string) => (
    <span
      key={w}
      className={`${s.word} ${cls ?? ''}`}
      style={{ '--d': `${45 * i++}ms` } as React.CSSProperties}
    >
      {w}
    </span>
  );
  const enter = (ms: number) => ({ '--d': `${ms}ms` }) as React.CSSProperties;

  return (
    <section className={s.hero} id="top" aria-labelledby="hero-title">
      <div className={`${s.container} ${s.heroCopy}`}>
        <div className={s.enter} style={enter(0)}>
          <Link href="/console/signup" className={s.beamPill}>
            <span className={s.beamDot} />
            Developer beta is open
            <span className={s.beamSep} />
            <span className={s.beamCta}>
              Create a free account <ArrowRight size={13} aria-hidden />
            </span>
          </Link>
        </div>

        <h1
          id="hero-title"
          className={s.display}
          aria-label="Secure file uploads. Verified before they become trusted."
        >
          <span className={s.displayLine} aria-hidden="true">
            {LINE_1.map((w) => word(w))}
          </span>
          <span className={`${s.displayLine} ${s.displayMuted}`} aria-hidden="true">
            {LINE_2.map((w) => word(w))}
            {word('trusted.', s.trusted)}
          </span>
        </h1>

        <p className={s.lead}>
          A controlled gateway between user uploads and the storage your application trusts. Every
          file is quarantined, analysed, decided by fixed rules and re-verified byte for byte before
          promotion.
        </p>

        <div className={s.ctaRow}>
          <a href="#developers" className={`${s.btn} ${s.btnPrimary} ${s.btnShine}`}>
            Explore the developer workflow <ArrowRight size={16} aria-hidden />
          </a>
          <a
            href={DOCS.quickstart}
            className={`${s.btn} ${s.btnGhost}`}
            target="_blank"
            rel="noreferrer"
          >
            Read the documentation
          </a>
        </div>
      </div>

      <div className={s.enterScene}>
        <GatewayScene />
      </div>

      <div className={s.marquee} aria-label="What the gateway checks">
        <div className={s.marqueeTrack}>
          {[0, 1].map((dup) => (
            <ul key={dup} aria-hidden={dup === 1}>
              {MARQUEE.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          ))}
        </div>
      </div>
    </section>
  );
}
