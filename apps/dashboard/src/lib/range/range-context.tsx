'use client';

/**
 * Global reporting window for the header date selector.
 * Range-based screens (Overview, Analytics, Threats, Audit) declare a default and read the
 * effective range; point-in-time screens declare `null`, which makes the header show today's
 * date with the arrows disabled (their numbers describe the current state, not a window).
 */
import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

export type RangeKey = '24h' | '7d' | '30d' | '90d';
export const RANGE_ORDER: RangeKey[] = ['24h', '7d', '30d', '90d'];
export const RANGE_LABEL: Record<RangeKey, string> = {
  '24h': 'Last 24 Hours',
  '7d': 'Last 7 Days',
  '30d': 'Last 30 Days',
  '90d': 'Last 90 Days',
};

interface RangeState {
  /** Range explicitly chosen by the user in the header (persists across screens). */
  chosen: RangeKey | null;
  /** Default declared by the current screen; null = point-in-time screen. */
  pageDefault: RangeKey | null | undefined;
  setChosen: (r: RangeKey) => void;
  setPageDefault: (r: RangeKey | null | undefined) => void;
}

const RangeContext = createContext<RangeState | null>(null);

export function RangeProvider({ children }: { children: React.ReactNode }) {
  const [chosen, setChosenState] = useState<RangeKey | null>(null);
  const [pageDefault, setPageDefault] = useState<RangeKey | null | undefined>(undefined);
  const setChosen = useCallback((r: RangeKey) => setChosenState(r), []);
  const value = useMemo(
    () => ({ chosen, pageDefault, setChosen, setPageDefault }),
    [chosen, pageDefault, setChosen],
  );
  return <RangeContext.Provider value={value}>{children}</RangeContext.Provider>;
}

function useRangeState(): RangeState {
  const ctx = useContext(RangeContext);
  if (!ctx) throw new Error('RangeProvider missing');
  return ctx;
}

/** Screens call this. Returns the effective range (user choice, else the screen default). */
export function usePageRange(defaultRange: RangeKey): RangeKey {
  const { chosen, setPageDefault } = useRangeState();
  useEffect(() => {
    setPageDefault(defaultRange);
    return () => setPageDefault(undefined);
  }, [defaultRange, setPageDefault]);
  return chosen ?? defaultRange;
}

/** Point-in-time screens call this so the header shows today's date. */
export function usePointInTime(): void {
  const { setPageDefault } = useRangeState();
  useEffect(() => {
    setPageDefault(null);
    return () => setPageDefault(undefined);
  }, [setPageDefault]);
}

/** Used by the header. */
export function useHeaderRange() {
  const { chosen, pageDefault, setChosen } = useRangeState();
  const isPointInTime = pageDefault === null || pageDefault === undefined;
  const effective: RangeKey = chosen ?? pageDefault ?? '7d';
  const step = (dir: -1 | 1) => {
    const i = RANGE_ORDER.indexOf(effective);
    const next = RANGE_ORDER[Math.min(RANGE_ORDER.length - 1, Math.max(0, i + dir))]!;
    setChosen(next);
  };
  return {
    effective,
    isPointInTime,
    step,
    canPrev: effective !== RANGE_ORDER[0],
    canNext: effective !== RANGE_ORDER[RANGE_ORDER.length - 1],
  };
}
