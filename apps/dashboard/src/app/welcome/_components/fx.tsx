'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { motion, useInView, useReducedMotion } from 'motion/react';
import s from '../welcome.module.css';

const EASE = [0.2, 0.8, 0.2, 1] as const;

/**
 * Fades and lifts its children into place when they scroll into view.
 * The content is visible in the server-rendered HTML; only blocks that are still below the
 * viewport when the page becomes interactive are hidden and then revealed, so nothing depends
 * on JavaScript to be readable and nothing flashes.
 */
export function Reveal({
  children,
  delay = 0,
  className,
}: {
  children: ReactNode;
  delay?: number;
  className?: string | undefined;
}) {
  const reduce = useReducedMotion();
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: '0px 0px -12% 0px' });
  const [armed, setArmed] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!reduce && el && el.getBoundingClientRect().top > window.innerHeight * 0.92) setArmed(true);
  }, [reduce]);

  const hidden = armed && !inView;
  return (
    <motion.div
      ref={ref}
      className={className}
      initial={false}
      animate={hidden ? { opacity: 0, y: 28 } : { opacity: 1, y: 0 }}
      transition={hidden ? { duration: 0 } : { duration: 0.8, delay, ease: EASE }}
    >
      {children}
    </motion.div>
  );
}

/** Card with a soft light that follows the pointer (set through CSS variables, no re-render). */
export function SpotCard({
  children,
  className,
}: {
  children: ReactNode;
  className?: string | undefined;
}) {
  const onMove = (e: React.PointerEvent<HTMLElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.setProperty('--mx', `${e.clientX - r.left}px`);
    e.currentTarget.style.setProperty('--my', `${e.clientY - r.top}px`);
  };
  return (
    <article className={`${s.spot} ${className ?? ''}`} onPointerMove={onMove}>
      {children}
    </article>
  );
}
