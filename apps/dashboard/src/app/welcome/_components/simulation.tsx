'use client';

import { useEffect, useRef, useState } from 'react';
import { Play, RotateCcw } from 'lucide-react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import s from '../welcome.module.css';
import { Reveal } from './fx';
import { SAMPLES, type Sample, type Tone } from './content';

const FIRST = SAMPLES[0] as Sample;

const EASE = [0.2, 0.8, 0.2, 1] as const;
const STEP_MS = 520;

export function Simulation() {
  const reduce = useReducedMotion();
  const [sampleId, setSampleId] = useState(FIRST.id);
  const [shown, setShown] = useState(0);
  const [running, setRunning] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  const sample = SAMPLES.find((x) => x.id === sampleId) ?? FIRST;
  const done = shown >= sample.events.length;

  useEffect(() => {
    if (!running) return;
    if (shown >= sample.events.length) {
      setRunning(false);
      return;
    }
    timer.current = window.setTimeout(() => setShown((n) => n + 1), STEP_MS);
    return () => window.clearTimeout(timer.current);
  }, [running, shown, sample.events.length]);

  const run = () => {
    if (reduce) {
      setShown(sample.events.length);
      return;
    }
    setShown(0);
    setRunning(true);
  };

  const choose = (id: string) => {
    window.clearTimeout(timer.current);
    setRunning(false);
    setShown(0);
    setSampleId(id);
  };

  const last = [...sample.events.slice(0, shown)].reverse().find((e) => e.status);
  const status = last?.status ?? 'NOT STARTED';
  const tone: Tone = done ? sample.result.tone : (last?.tone ?? 'neutral');
  const pct = Math.round((shown / sample.events.length) * 100);
  const barColor =
    done && sample.result.tone === 'success'
      ? 'var(--success)'
      : done && sample.result.tone === 'warning'
        ? 'var(--warning)'
        : done
          ? 'var(--critical)'
          : 'var(--info)';

  return (
    <section id="simulation" className={s.section} aria-labelledby="sim-title">
      <div className={s.container}>
        <Reveal className={s.sectionHead}>
          <div>
            <p className={s.eyebrow}>Try the decision flow</p>
            <h2 id="sim-title" className={s.h2} style={{ marginTop: 16 }}>
              Four files. Four documented outcomes.
            </h2>
          </div>
          <p className={s.body}>
            Pick a sample and run it. This is a simulation in your browser: nothing is uploaded or
            scanned. Each outcome follows the behaviour documented and tested in the repository.
          </p>
        </Reveal>

        <div className={s.sim}>
          <div className={s.simSide}>
            <fieldset className={s.samples}>
              <legend className={s.figLabel} style={{ marginBottom: 8 }}>
                Sample file
              </legend>
              {SAMPLES.map((x) => (
                <label key={x.id} className={`${s.sample} ${x.id === sampleId ? s.sampleOn : ''}`}>
                  <input
                    type="radio"
                    name="sim-sample"
                    value={x.id}
                    checked={x.id === sampleId}
                    onChange={() => choose(x.id)}
                  />
                  <span>
                    <b className={s.mono} style={{ fontSize: 13 }}>
                      {x.name}
                    </b>
                    <small>{x.description}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            <button
              type="button"
              className={`${s.btn} ${s.btnPrimary}`}
              onClick={run}
              disabled={running}
            >
              {shown > 0 && !running ? (
                <RotateCcw size={16} aria-hidden />
              ) : (
                <Play size={16} aria-hidden />
              )}
              {running ? 'Running…' : shown > 0 ? 'Run again' : 'Run simulation'}
            </button>
            <p className={s.note}>
              Simulation only. The real gateway runs these checks on your server.
            </p>
          </div>

          <div className={s.simMain}>
            <div className={s.simHeader}>
              <div>
                <div className={s.figLabel}>File</div>
                <div className={s.mono} style={{ fontSize: 15, marginTop: 4 }}>
                  {sample.name}
                </div>
              </div>
              <span className={`${s.status} ${s[`s-${tone}`]}`} role="status" aria-live="polite">
                {status}
              </span>
            </div>
            <div className={s.progress} aria-hidden="true">
              <i style={{ width: `${pct}%`, background: barColor }} />
            </div>

            {shown === 0 ? (
              <div className={`${s.log} ${s.logEmpty}`}>
                Choose a sample and run the simulation.
              </div>
            ) : (
              <ol className={s.log} aria-label="Processing events">
                <AnimatePresence initial={false}>
                  {sample.events.slice(0, shown).map((e, i) => (
                    <motion.li
                      key={`${sample.id}-${i}`}
                      className={s.logRow}
                      initial={reduce ? false : { opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.3, ease: EASE }}
                    >
                      <span className={s.logTime}>+{((i * STEP_MS) / 1000).toFixed(1)}s</span>
                      <span>{e.label}</span>
                      <span className={s.logDetail}>
                        {e.tone && e.tone !== 'neutral' && (
                          <span
                            aria-hidden="true"
                            style={{
                              display: 'inline-block',
                              width: 6,
                              height: 6,
                              marginRight: 8,
                              borderRadius: 2,
                              background:
                                e.tone === 'critical'
                                  ? 'var(--critical)'
                                  : e.tone === 'warning'
                                    ? 'var(--warning)'
                                    : e.tone === 'lime'
                                      ? 'var(--lime)'
                                      : e.tone === 'info'
                                        ? 'var(--info)'
                                        : 'var(--success)',
                            }}
                          />
                        )}
                        {e.detail}
                      </span>
                    </motion.li>
                  ))}
                </AnimatePresence>
              </ol>
            )}

            {done && (
              <motion.div
                initial={reduce ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, ease: EASE }}
                className={s.simResult}
                style={{
                  borderColor:
                    sample.result.tone === 'success'
                      ? 'rgba(36,200,117,.35)'
                      : sample.result.tone === 'warning'
                        ? 'rgba(232,184,76,.35)'
                        : 'rgba(239,85,85,.35)',
                }}
              >
                <b style={{ color: 'var(--text)', fontWeight: 500 }}>{sample.result.title}</b>
                <span>{sample.result.text}</span>
              </motion.div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
