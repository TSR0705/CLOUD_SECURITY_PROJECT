'use client';

import { useRef, useState } from 'react';
import { motion, useReducedMotion, useScroll, useTransform } from 'motion/react';
import Image, { type StaticImageData } from 'next/image';
import s from '../welcome.module.css';
import { Reveal } from './fx';
import operatorOverview from '../_assets/operator-overview.jpg';
import fileExplorer from '../_assets/file-explorer.jpg';
import consoleOverview from '../_assets/console-overview.jpg';

interface View {
  id: string;
  label: string;
  url: string;
  img: StaticImageData;
  alt: string;
  notes: string[];
}

const VIEWS: View[] = [
  {
    id: 'console',
    label: 'Developer console',
    url: '/console',
    img: consoleOverview,
    alt: 'Developer console overview with projects, API keys, monthly uploads and files by status',
    notes: [
      'Projects, active API keys and monthly uploads against the developer-beta limits.',
      'Files by status for your organisation: promoted, blocked, in review.',
      'Recent activity read from the tamper-evident audit log.',
    ],
  },
  {
    id: 'files',
    label: 'File explorer',
    url: '/files',
    img: fileExplorer,
    alt: 'Operator file explorer listing uploaded files with status, decision and hash',
    notes: [
      'Every file with its status, decision and server-computed hash.',
      'Open a file to see each finding and the rule that decided.',
      'Operators resolve files held in review; the review is audited.',
    ],
  },
  {
    id: 'operator',
    label: 'Operator overview',
    url: '/overview',
    img: operatorOverview,
    alt: 'Operator dashboard overview with scan activity, decisions and recent security events',
    notes: [
      'Upload and scan activity across all applications.',
      'Decisions over time and recent security events.',
      'Role-based access: admin, analyst, auditor.',
    ],
  },
];

export function Product() {
  const [active, setActive] = useState(0);
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const view = (VIEWS[active] ?? VIEWS[0]) as View;
  const reduce = useReducedMotion();
  const frame = useRef<HTMLDivElement>(null);
  const { scrollYProgress } = useScroll({ target: frame, offset: ['start 0.98', 'start 0.35'] });
  const rotateX = useTransform(scrollYProgress, [0, 1], [16, 0]);
  const scale = useTransform(scrollYProgress, [0, 1], [0.88, 1]);
  const glow = useTransform(scrollYProgress, [0, 1], [0, 1]);

  const onKey = (e: React.KeyboardEvent) => {
    const n = VIEWS.length;
    let next = active;
    if (e.key === 'ArrowRight') next = (active + 1) % n;
    else if (e.key === 'ArrowLeft') next = (active - 1 + n) % n;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = n - 1;
    else return;
    e.preventDefault();
    setActive(next);
    tabs.current[next]?.focus();
  };

  return (
    <section id="product" className={s.section} aria-labelledby="product-title">
      <div className={s.container}>
        <Reveal className={s.sectionHead}>
          <div>
            <p className={s.eyebrow}>The product</p>
            <h2 id="product-title" className={s.h2} style={{ marginTop: 16 }}>
              See every decision your files received.
            </h2>
          </div>
          <p className={s.body}>
            A developer console for your projects and keys, and an operator dashboard for review and
            audit. Shown here as real screenshots from a local run with test data.
          </p>
        </Reveal>

        <div className={s.tabs} role="tablist" aria-label="Product screens" onKeyDown={onKey}>
          {VIEWS.map((v, i) => (
            <button
              key={v.id}
              ref={(el) => {
                tabs.current[i] = el;
              }}
              type="button"
              role="tab"
              id={`ptab-${v.id}`}
              aria-selected={i === active}
              aria-controls={`ppanel-${v.id}`}
              tabIndex={i === active ? 0 : -1}
              className={s.tab}
              onClick={() => setActive(i)}
            >
              {v.label}
            </button>
          ))}
        </div>

        <div role="tabpanel" id={`ppanel-${view.id}`} aria-labelledby={`ptab-${view.id}`}>
          <div className={s.browserStage} ref={frame}>
            <motion.span className={s.browserGlow} style={{ opacity: glow }} aria-hidden="true" />
            <motion.div
              className={s.browser}
              style={reduce ? {} : { rotateX, scale, transformPerspective: 1400 }}
            >
              <div className={s.browserBar}>
                <span aria-hidden="true" style={{ display: 'inline-flex', gap: 6 }}>
                  <i
                    style={{
                      width: 9,
                      height: 9,
                      borderRadius: '50%',
                      background: '#2b2e2a',
                      display: 'block',
                    }}
                  />
                  <i
                    style={{
                      width: 9,
                      height: 9,
                      borderRadius: '50%',
                      background: '#2b2e2a',
                      display: 'block',
                    }}
                  />
                  <i
                    style={{
                      width: 9,
                      height: 9,
                      borderRadius: '50%',
                      background: '#2b2e2a',
                      display: 'block',
                    }}
                  />
                </span>
                <span className={s.browserUrl}>your-deployment{view.url}</span>
              </div>
              <div
                className={s.shotScroll}
                tabIndex={0}
                role="group"
                aria-label={`${view.label} screenshot`}
              >
                <Image
                  src={view.img}
                  alt={view.alt}
                  className={s.shot}
                  sizes="(min-width: 1240px) 1200px, 100vw"
                  placeholder="blur"
                />
              </div>
            </motion.div>
          </div>
          <ol className={s.annotations}>
            {view.notes.map((n, i) => (
              <li key={n}>
                <span>{i + 1}</span>
                {n}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}
