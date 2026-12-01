'use client';

import type { ReactNode } from 'react';
import { Check } from 'lucide-react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import s from '../welcome.module.css';
import { STAGES } from './content';

const EASE = [0.2, 0.8, 0.2, 1] as const;
type StageT = (typeof STAGES)[number];

/** A small label placed by percentage inside the stage, animated in with a delay. */
function Tag({
  x,
  y,
  delay = 0,
  tone = 'plain',
  from = { y: 10 },
  children,
}: {
  x: number;
  y: number;
  delay?: number;
  tone?: 'plain' | 'ok' | 'lime' | 'warn' | 'info';
  from?: { x?: number; y?: number };
  children: ReactNode;
}) {
  const reduce = useReducedMotion();
  return (
    <span className={s.svAnchor} style={{ left: `${x}%`, top: `${y}%` }}>
      <motion.span
        className={`${s.svTag} ${s[`svt-${tone}`]}`}
        initial={reduce ? false : { opacity: 0, scale: 0.9, ...from }}
        animate={{ opacity: 1, scale: 1, x: 0, y: 0 }}
        transition={{ duration: 0.45, delay: reduce ? 0 : delay, ease: EASE }}
      >
        {children}
      </motion.span>
    </span>
  );
}

const ORBIT = ['type', 'format', 'archive', 'ClamAV', 'YARA-X'];
const RULES = ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7'];

function Effects({ id }: { id: string }) {
  const reduce = useReducedMotion();
  switch (id) {
    case 'session':
      return (
        <>
          <Tag x={24} y={20} delay={0.1} tone="ok">
            name ✓
          </Tag>
          <Tag x={50} y={10} delay={0.25} tone="ok">
            type ✓
          </Tag>
          <Tag x={76} y={20} delay={0.4} tone="ok">
            size ✓
          </Tag>
          <Tag x={50} y={88} delay={0.7} tone="lime" from={{ x: -60 }}>
            upload token · single-use
          </Tag>
        </>
      );
    case 'quarantine':
      return (
        <>
          <svg
            className={s.svFrame}
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <motion.rect
              x="27"
              y="7"
              width="46"
              height="72"
              rx="4"
              className={s.svDash}
              initial={reduce ? false : { pathLength: 0 }}
              animate={{ pathLength: 1 }}
              transition={{ duration: 1, ease: EASE }}
            />
          </svg>
          <Tag x={50} y={7} delay={0.5} tone="warn">
            quarantine bucket
          </Tag>
          <Tag x={50} y={90} delay={0.9}>
            sha256 + storage version recorded
          </Tag>
        </>
      );
    case 'analysis':
      return (
        <>
          {ORBIT.map((label, i) => {
            const a = (-150 + i * 30) * (Math.PI / 180);
            return (
              <Tag
                key={label}
                x={50 + Math.cos(a) * 38}
                y={46 + Math.sin(a) * 50}
                delay={0.25 + i * 0.28}
                tone="ok"
              >
                {label} ✓
              </Tag>
            );
          })}
          <Tag x={50} y={90} delay={1.7} tone="info">
            scanner network has no internet route
          </Tag>
        </>
      );
    case 'decision':
      return (
        <>
          <span className={s.svAnchor} style={{ left: '50%', top: '88%' }}>
            <span className={s.svRules}>
              {RULES.map((r, i) => (
                <motion.i
                  key={r}
                  className={r === 'R7' ? s.svRuleHit : undefined}
                  initial={reduce ? false : { opacity: 0.25 }}
                  animate={{ opacity: 1 }}
                  transition={{ duration: 0.25, delay: reduce ? 0 : 0.2 + i * 0.16 }}
                >
                  {r}
                </motion.i>
              ))}
            </span>
          </span>
          <span className={s.svAnchor} style={{ left: '50%', top: '43%' }}>
            <motion.span
              className={s.svStamp}
              initial={reduce ? false : { opacity: 0, scale: 2.2, rotate: -24 }}
              animate={{ opacity: 1, scale: 1, rotate: -10 }}
              transition={{ type: 'spring', stiffness: 260, damping: 16, delay: reduce ? 0 : 1.45 }}
            >
              ALLOW
            </motion.span>
          </span>
        </>
      );
    case 'verify':
      return (
        <>
          <Tag x={20} y={30} delay={0.1} from={{ x: -40 }}>
            bound 9f2c41…e4b7
          </Tag>
          <Tag x={80} y={30} delay={0.3} from={{ x: 40 }}>
            re-read 9f2c41…e4b7
          </Tag>
          <Tag x={50} y={88} delay={1} tone="lime">
            sha256 = · size = · exact version
          </Tag>
        </>
      );
    case 'encrypt':
      return (
        <>
          <Tag x={20} y={26} delay={0.5} tone="lime">
            AES-256-GCM
          </Tag>
          <Tag x={80} y={26} delay={0.7}>
            per-file key
          </Tag>
          <Tag x={50} y={90} delay={0.95}>
            SUG1 envelope · identity-bound
          </Tag>
        </>
      );
    default:
      return (
        <>
          <svg
            className={s.svFrame}
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <motion.rect
              x="27"
              y="7"
              width="46"
              height="72"
              rx="4"
              className={s.svSolid}
              initial={reduce ? false : { pathLength: 0 }}
              animate={{ pathLength: 1 }}
              transition={{ duration: 0.9, ease: EASE }}
            />
          </svg>
          <Tag x={50} y={7} delay={0.4} tone="lime">
            trusted storage
          </Tag>
          <Tag x={50} y={90} delay={0.8}>
            create-only write · audit FILE_PROMOTED
          </Tag>
        </>
      );
  }
}

export function StoryVisual({ active }: { active: number }) {
  const reduce = useReducedMotion();
  const stage = (STAGES[active] ?? STAGES[0]) as StageT;
  const docState =
    stage.id === 'session'
      ? 'ghost'
      : stage.id === 'analysis' || stage.id === 'verify'
        ? 'scan'
        : stage.id === 'encrypt'
          ? 'cipher'
          : stage.id === 'trusted'
            ? 'ok'
            : 'plain';

  return (
    <div className={`${s.sv} ${s[`sv-${stage.tone}`]}`}>
      <div className={s.svHead}>
        <span className={s.figLabel}>
          Step {String(active + 1).padStart(2, '0')} / 07 · {stage.id}
        </span>
        <AnimatePresence mode="wait" initial={false}>
          <motion.span
            key={stage.status}
            initial={reduce ? false : { opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: reduce ? 0 : 6 }}
            transition={{ duration: 0.22, ease: EASE }}
            className={`${s.status} ${s[`s-${stage.tone}`]}`}
          >
            {stage.status}
          </motion.span>
        </AnimatePresence>
      </div>

      <div className={s.svStage} aria-hidden="true">
        <span className={s.svGlow} />
        <span className={`${s.bigDoc} ${s[`bd-${docState}`]}`}>
          <span className={s.docFold} />
          <b>PDF</b>
          <span className={s.bigLines}>
            <i />
            <i />
            <i />
            <i />
          </span>
          {docState === 'scan' && <span className={s.docScan} />}
          {docState === 'cipher' && <span className={s.bigCipher} />}
          {docState === 'ok' && (
            <motion.span
              className={s.bigBadge}
              initial={reduce ? false : { scale: 0 }}
              animate={{ scale: 1 }}
              transition={{ type: 'spring', stiffness: 380, damping: 15, delay: reduce ? 0 : 0.6 }}
            >
              <Check size={18} strokeWidth={3} />
            </motion.span>
          )}
        </span>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div
            key={stage.id}
            className={s.svFx}
            initial={false}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.18 }}
          >
            <Effects id={stage.id} />
          </motion.div>
        </AnimatePresence>
      </div>

      <div className={s.svFoot}>
        <div className={s.svRail} aria-hidden="true">
          {STAGES.map((st, i) => (
            <i key={st.id} className={i <= active ? s.svRailOn : undefined} />
          ))}
        </div>
      </div>
    </div>
  );
}
