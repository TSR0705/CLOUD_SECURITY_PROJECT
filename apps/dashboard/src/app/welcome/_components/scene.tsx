'use client';

import { useEffect, useRef, useState } from 'react';
import { Check, Pause, Play, TriangleAlert, X } from 'lucide-react';
import {
  AnimatePresence,
  motion,
  useInView,
  useMotionValue,
  useReducedMotion,
  useSpring,
  useTransform,
} from 'motion/react';
import s from '../welcome.module.css';
import { DEMO_SHA } from './content';
import { SYMBOL_LOWER, SYMBOL_UPPER } from './symbol';

/*
 * Hero motion scene: files travel a light rail through the SUG gate.
 * Every state shown is a documented outcome (see docs/marketing/PRODUCT_AND_CODEBASE_AUDIT.md):
 *   clean   → checks pass → ALLOW (R7) → exact bytes re-verified → encrypted → PROMOTED
 *   blocked → ClamAV signature (EICAR test string) → BLOCK (R3) → stays in quarantine
 *   review  → MAGIC_EXTENSION_MISMATCH → QUARANTINE (R4) → IN_REVIEW
 * It is an illustration; nothing is uploaded or scanned on this page.
 */

type Kind = 'clean' | 'blocked' | 'review';
type Tone = 'lime' | 'ok' | 'bad' | 'warn' | 'info';
interface FileDef {
  name: string;
  ext: string;
  kind: Kind;
}
interface Beat {
  id: 'move' | 'c1' | 'c2' | 'c3' | 'decide' | 'verify' | 'seal' | 'drop';
  ms: number;
  text?: string;
  tone?: Tone;
  big?: boolean;
}

const QUEUE: FileDef[] = [
  { name: 'report.pdf', ext: 'PDF', kind: 'clean' },
  { name: 'avatar.png', ext: 'PNG', kind: 'clean' },
  { name: 'notes.txt', ext: 'TXT', kind: 'blocked' },
  { name: 'contract.docx', ext: 'DOC', kind: 'clean' },
  { name: 'statement.pdf', ext: 'PDF', kind: 'review' },
];

function script(f: FileDef): Beat[] {
  if (f.kind === 'blocked') {
    return [
      { id: 'move', ms: 950, text: 'Quarantined · sha256 recorded', tone: 'info' },
      { id: 'c1', ms: 520, text: 'Magic bytes · text/plain', tone: 'ok' },
      { id: 'c2', ms: 760, text: 'ClamAV · Eicar-Test-Signature', tone: 'bad' },
      { id: 'decide', ms: 900, text: 'BLOCK · R3', tone: 'bad', big: true },
      { id: 'drop', ms: 1300, text: 'BLOCKED · kept in quarantine', tone: 'bad' },
    ];
  }
  if (f.kind === 'review') {
    return [
      { id: 'move', ms: 950, text: 'Quarantined · sha256 recorded', tone: 'info' },
      { id: 'c1', ms: 820, text: 'MAGIC_EXTENSION_MISMATCH', tone: 'warn' },
      { id: 'decide', ms: 900, text: 'QUARANTINE · R4', tone: 'warn', big: true },
      { id: 'drop', ms: 1300, text: 'IN_REVIEW · an operator decides', tone: 'warn' },
    ];
  }
  return [
    { id: 'move', ms: 950, text: 'Quarantined · sha256 recorded', tone: 'info' },
    { id: 'c1', ms: 440, text: `Magic bytes · ${f.ext === 'DOC' ? 'DOCX' : f.ext}`, tone: 'ok' },
    { id: 'c2', ms: 440, text: 'ClamAV · no signature', tone: 'ok' },
    { id: 'c3', ms: 440, text: 'YARA-X · 0 matches', tone: 'ok' },
    { id: 'decide', ms: 800, text: 'ALLOW · R7', tone: 'lime', big: true },
    { id: 'verify', ms: 1250, text: 'Re-verifying the exact bytes', tone: 'info' },
    { id: 'seal', ms: 1100, text: 'PROMOTED · AES-256-GCM', tone: 'lime' },
  ];
}

const fileAt = (n: number): FileDef =>
  QUEUE[((n % QUEUE.length) + QUEUE.length) % QUEUE.length] as FileDef;

/* Scene coordinates are in "units": 1 unit = 1 % of the scene width. */
const GATE_X = 50;
const RAIL_Y = 21.5;
const TRAY_Y = 41.2;
const CARD_W = 6.4;
const CARD_H = 8.3;
const HEX = '0123456789abcdef';
const SPRING = { type: 'spring', stiffness: 70, damping: 16, mass: 0.9 } as const;

function Scramble({ locked, total = 24 }: { locked: number; total?: number }) {
  const [noise, setNoise] = useState('');
  useEffect(() => {
    if (locked >= total) return;
    const id = window.setInterval(() => {
      let out = '';
      for (let i = 0; i < total; i++) out += HEX[Math.floor(Math.random() * 16)];
      setNoise(out);
    }, 55);
    return () => window.clearInterval(id);
  }, [locked, total]);
  const target = DEMO_SHA.slice(0, total);
  return (
    <>
      <span className={s.hashOk}>{target.slice(0, locked)}</span>
      <span className={s.hashNoise}>{(noise || '·'.repeat(total)).slice(locked, total)}</span>
    </>
  );
}

function FileCard({
  def,
  state,
  u,
}: {
  def: FileDef;
  state: 'raw' | 'scan' | 'ok' | 'bad' | 'warn';
  u: number;
}) {
  return (
    <div
      className={`${s.doc} ${s[`doc-${state}`]}`}
      style={{ width: CARD_W * u, height: CARD_H * u }}
    >
      <span className={s.docFold} />
      <span className={s.docExt} style={{ fontSize: Math.max(8.5, u * 0.92) }}>
        {def.ext}
      </span>
      <span className={s.docLines}>
        <i />
        <i />
        <i />
      </span>
      {state === 'scan' && <span className={s.docScan} />}
      {(state === 'ok' || state === 'bad' || state === 'warn') && (
        <motion.span
          className={s.docBadge}
          initial={{ scale: 0 }}
          animate={{ scale: 1 }}
          transition={{ type: 'spring', stiffness: 420, damping: 16 }}
        >
          {state === 'ok' ? (
            <Check size={Math.max(9, u * 1.05)} strokeWidth={3} aria-hidden />
          ) : state === 'bad' ? (
            <X size={Math.max(9, u * 1.05)} strokeWidth={3} aria-hidden />
          ) : (
            <TriangleAlert size={Math.max(9, u * 1.0)} strokeWidth={2.5} aria-hidden />
          )}
        </motion.span>
      )}
    </div>
  );
}

export function GatewayScene() {
  const reduce = useReducedMotion();
  const wrap = useRef<HTMLDivElement>(null);
  const inner = useRef<HTMLDivElement>(null);
  const inView = useInView(wrap, { amount: 0.25 });
  const [u, setU] = useState(0);
  const [paused, setPaused] = useState(false);
  const [tick, setTick] = useState(0);
  const [beatIdx, setBeatIdx] = useState(0);
  const [locked, setLocked] = useState(0);

  useEffect(() => {
    const el = inner.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setU(el.clientWidth / 100));
    ro.observe(el);
    setU(el.clientWidth / 100);
    return () => ro.disconnect();
  }, []);

  const current = fileAt(tick);
  const beats = script(current);
  // Reduced motion: show one finished, promoted file instead of animating.
  const shownIdx = reduce ? beats.length - 1 : Math.min(beatIdx, beats.length - 1);
  const beat = beats[shownIdx] as Beat;
  const running = !reduce && !paused && inView && u > 0;

  useEffect(() => {
    if (!running) return;
    const t = window.setTimeout(() => {
      if (beatIdx < beats.length - 1) setBeatIdx((b) => b + 1);
      else {
        setTick((n) => n + 1);
        setBeatIdx(0);
      }
    }, beat.ms);
    return () => window.clearTimeout(t);
  }, [running, beatIdx, beats.length, beat.ms]);

  useEffect(() => {
    if (beat.id !== 'verify') return;
    setLocked(0);
    if (!running) return;
    const id = window.setInterval(() => setLocked((n) => Math.min(24, n + 1)), 42);
    return () => window.clearInterval(id);
  }, [beat.id, tick, running]);

  /* Pointer parallax (desktop only). */
  const mx = useMotionValue(0);
  const my = useMotionValue(0);
  const sx = useSpring(mx, { stiffness: 60, damping: 18 });
  const sy = useSpring(my, { stiffness: 60, damping: 18 });
  const floorX = useTransform(sx, (v) => v * -14);
  const gateX = useTransform(sx, (v) => v * 8);
  const gateY = useTransform(sy, (v) => v * 6);
  const filesX = useTransform(sx, (v) => v * 16);
  const onMove = (e: React.PointerEvent) => {
    if (reduce || e.pointerType !== 'mouse') return;
    const r = e.currentTarget.getBoundingClientRect();
    mx.set(((e.clientX - r.left) / r.width) * 2 - 1);
    my.set(((e.clientY - r.top) / r.height) * 2 - 1);
  };

  const scanning = ['c1', 'c2', 'c3', 'verify'].includes(beat.id);
  const gateOpen = beat.id !== 'move' && beat.id !== 'seal' && beat.id !== 'drop';
  const mood: Tone =
    current.kind === 'clean'
      ? 'lime'
      : shownIdx === 0
        ? 'lime'
        : current.kind === 'blocked'
          ? 'bad'
          : 'warn';

  /* Result of each of the three check nodes on the ring. */
  const checkIds = beats.filter((b) => b.id.startsWith('c'));
  const nodes = [0, 1, 2].map((i) => {
    const b = checkIds[i];
    if (!b) return 'off';
    const reached = beats.findIndex((x) => x.id === b.id) <= shownIdx;
    return reached ? (b.tone ?? 'ok') : 'idle';
  });

  const cards = [];
  if (u > 0) {
    for (let n = tick - 4; n <= tick + 4; n++) {
      const def = fileAt(n);
      const slot = tick - n;
      let x = GATE_X;
      let y = RAIL_Y;
      let rotateY = 0;
      let scale = 1;
      let opacity = 1;
      let state: 'raw' | 'scan' | 'ok' | 'bad' | 'warn' = 'raw';
      const fail = def.kind === 'blocked' ? 'bad' : 'warn';

      if (slot < 0) {
        x = GATE_X - 5 - -slot * 11.5;
        rotateY = 24;
        scale = 0.84;
        opacity = slot === -4 ? 0 : slot === -3 ? 0.55 : 1;
      } else if (slot === 0) {
        if (beat.id === 'drop') {
          y = TRAY_Y;
          scale = 0.66;
          state = fail;
        } else if (beat.id === 'seal') {
          state = 'ok';
        } else if (beat.id === 'decide') {
          state = def.kind === 'clean' ? 'scan' : fail;
        } else if (beat.id !== 'move') {
          state = 'scan';
        }
        if (
          def.kind !== 'clean' &&
          beat.tone &&
          beat.tone !== 'ok' &&
          beat.tone !== 'info' &&
          beat.id !== 'drop'
        ) {
          state = fail;
        }
      } else if (def.kind === 'clean') {
        x = GATE_X + 5 + slot * 11.5;
        rotateY = -24;
        scale = 0.84;
        state = 'ok';
        opacity = slot === 4 ? 0 : slot === 3 ? 0.55 : 1;
      } else {
        y = TRAY_Y;
        scale = 0.66;
        state = fail;
        x = slot === 1 ? GATE_X : GATE_X - 9;
        opacity = slot === 1 ? 1 : 0;
      }

      cards.push(
        <motion.div
          key={n}
          className={s.docWrap}
          initial={false}
          animate={{ x: x * u - (CARD_W * u) / 2, y: y * u - (CARD_H * u) / 2, opacity }}
          transition={reduce ? { duration: 0 } : { ...SPRING, opacity: { duration: 0.5 } }}
          style={{ zIndex: slot === 0 ? 5 : 3 }}
        >
          <motion.div
            initial={false}
            animate={{ rotateY, scale }}
            transition={reduce ? { duration: 0 } : SPRING}
            style={{ transformPerspective: 800 }}
          >
            <div
              className={slot === 0 || reduce ? undefined : s.bob}
              style={{ animationDelay: `${(((n % 5) + 5) % 5) * -0.7}s` }}
            >
              <FileCard def={def} state={state} u={u} />
            </div>
          </motion.div>
          {slot === 0 && beat.id !== 'drop' && (
            <span className={s.docName} style={{ fontSize: Math.max(10, u * 0.86) }}>
              {def.name}
            </span>
          )}
          {slot >= 0 && def.kind !== 'clean' && (slot === 1 || beat.id === 'drop') && (
            <span
              className={`${s.docTag} ${s[`tag-${fail}`]}`}
              style={{ fontSize: Math.max(9.5, u * 0.8) }}
            >
              {def.kind === 'blocked' ? 'BLOCKED' : 'IN_REVIEW'}
            </span>
          )}
        </motion.div>,
      );
    }
  }

  return (
    <figure className={s.scene} ref={wrap} aria-labelledby="scene-caption" onPointerMove={onMove}>
      <div className={`${s.sceneInner} ${s[`mood-${mood}`]}`} ref={inner}>
        {/* Depth: horizon glow and perspective floor */}
        <div className={s.sceneGlow} aria-hidden="true" />
        <motion.div className={s.floor} style={{ x: floorX }} aria-hidden="true">
          <div className={s.floorGrid} />
        </motion.div>

        {/* Light rail */}
        <svg className={s.track} viewBox="0 0 100 47" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="railL" x1="0" x2="1">
              <stop offset="0" stopColor="#A0A39C" stopOpacity="0" />
              <stop offset="1" stopColor="#A0A39C" stopOpacity="0.55" />
            </linearGradient>
            <linearGradient id="railR" x1="0" x2="1">
              <stop offset="0" stopColor="#DFFF83" stopOpacity="0.9" />
              <stop offset="1" stopColor="#DFFF83" stopOpacity="0" />
            </linearGradient>
          </defs>
          <line
            x1="0"
            y1={RAIL_Y}
            x2="41"
            y2={RAIL_Y}
            stroke="url(#railL)"
            strokeWidth="0.14"
            className={s.railDash}
          />
          <line x1="59" y1={RAIL_Y} x2="100" y2={RAIL_Y} stroke="url(#railR)" strokeWidth="0.16" />
          <line
            x1="59"
            y1={RAIL_Y}
            x2="100"
            y2={RAIL_Y}
            stroke="#DFFF83"
            strokeWidth="0.3"
            className={s.railPulse}
          />
          <path
            d={`M50 ${RAIL_Y + 9} V ${TRAY_Y - 5.6}`}
            stroke="currentColor"
            strokeWidth="0.12"
            strokeDasharray="0.5 0.7"
            className={s.railDrop}
          />
        </svg>

        {/* Zone labels */}
        <span className={`${s.zoneTag} ${s.zoneTagL}`} aria-hidden="true">
          Untrusted uploads
        </span>
        <span className={`${s.zoneTag} ${s.zoneTagR}`} aria-hidden="true">
          Trusted storage
        </span>
        <span className={`${s.zoneTag} ${s.zoneTagQ}`} aria-hidden="true">
          Quarantine
        </span>

        <span className={s.tray} aria-hidden="true" />

        {/* The gate */}
        <motion.div className={s.gateGroup} style={{ x: gateX, y: gateY }} aria-hidden="true">
          <svg viewBox="-50 -50 100 100" className={s.rings}>
            <circle r="46" className={s.ringOuter} />
            <circle r="39" className={s.ringTicks} />
            <circle r="46" className={`${s.ringSweep} ${scanning ? s.ringSweepOn : ''}`} />
            {[-140, -90, -40].map((deg, i) => {
              const rad = (deg * Math.PI) / 180;
              return (
                <circle
                  key={deg}
                  cx={Math.cos(rad) * 46}
                  cy={Math.sin(rad) * 46}
                  r="1.7"
                  className={`${s.ringNode} ${s[`node-${nodes[i]}`]}`}
                />
              );
            })}
          </svg>
          <AnimatePresence>
            {beat.big && (
              <motion.span
                key={`${tick}-burst`}
                className={`${s.burst} ${s[`burst-${beat.tone}`]}`}
                initial={{ scale: 0.55, opacity: 0.7 }}
                animate={{ scale: 1.7, opacity: 0 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 1.1, ease: [0.2, 0.8, 0.2, 1] }}
              />
            )}
          </AnimatePresence>
          <svg viewBox="0 0 256 256" className={s.gateSymbol}>
            <motion.path
              d={SYMBOL_UPPER}
              fill="#F4F5F1"
              animate={{ x: gateOpen ? -20 : 0, y: gateOpen ? -20 : 0 }}
              transition={{ type: 'spring', stiffness: 120, damping: 14 }}
            />
            <motion.path
              d={SYMBOL_LOWER}
              className={s.gateLower}
              animate={{ x: gateOpen ? 20 : 0, y: gateOpen ? 20 : 0 }}
              transition={{ type: 'spring', stiffness: 120, damping: 14 }}
            />
          </svg>
        </motion.div>

        {/* Files */}
        <motion.div className={s.filesLayer} style={{ x: filesX }}>
          {cards}
        </motion.div>

        {/* Callout above the gate */}
        <div className={s.callout} role="status" aria-live="off">
          <AnimatePresence mode="popLayout" initial={false}>
            <motion.span
              key={`${tick}-${beat.id}`}
              className={`${s.calloutPill} ${beat.big ? s.calloutBig : ''} ${s[`co-${beat.tone ?? 'info'}`]}`}
              initial={reduce ? false : { opacity: 0, y: 14, scale: 0.94, filter: 'blur(6px)' }}
              animate={{ opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' }}
              exit={
                reduce ? { opacity: 0 } : { opacity: 0, y: -12, scale: 0.96, filter: 'blur(6px)' }
              }
              transition={{ duration: 0.32, ease: [0.2, 0.8, 0.2, 1] }}
            >
              <i />
              {beat.text}
            </motion.span>
          </AnimatePresence>
        </div>

        {/* Exact-artifact hash strip */}
        {current.kind === 'clean' && (beat.id === 'verify' || beat.id === 'seal') && (
          <div className={s.hashWrap}>
            <motion.div
              className={s.hashStrip}
              initial={reduce ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3 }}
              aria-hidden="true"
            >
              <span className={s.hashKey}>sha256</span>
              <Scramble locked={beat.id === 'seal' || reduce ? 24 : locked} />
              <span className={s.hashEnd}>
                {beat.id === 'seal' || locked >= 24 ? '= bound ✓' : 're-read'}
              </span>
            </motion.div>
          </div>
        )}
      </div>

      <figcaption className={s.sceneCaption}>
        <span id="scene-caption">
          Illustration of the documented pipeline: allowed files are re-verified, encrypted and
          promoted; blocked or suspicious files stay in quarantine. Nothing is uploaded on this
          page.
        </span>
        {!reduce && (
          <button
            type="button"
            className={s.iconBtn}
            onClick={() => setPaused((v) => !v)}
            aria-pressed={paused}
            aria-label={paused ? 'Play animation' : 'Pause animation'}
          >
            {paused ? <Play size={14} aria-hidden /> : <Pause size={14} aria-hidden />}
          </button>
        )}
      </figcaption>
    </figure>
  );
}
