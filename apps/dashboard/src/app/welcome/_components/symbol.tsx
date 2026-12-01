/**
 * SUG symbol from the brand kit v1.0 (concept): two interlocking rounded paths,
 * a controlled passage from untrusted input to verified storage.
 */
export const SYMBOL_UPPER =
  'M91 36c-13 0-25 5-34 14L25 82c-19 19-19 50 0 69l16 16 31-31-16-16 32-32 25 25 31-31-18-18c-9-9-22-28-35-28Z';
export const SYMBOL_LOWER =
  'M165 220c13 0 25-5 34-14l32-32c19-19 19-50 0-69l-16-16-31 31 16 16-32 32-25-25-31 31 18 18c9 9 22 28 35 28Z';

export function SugSymbol({
  className,
  upper = '#F4F5F1',
  lower = '#DFFF83',
  cut = '#101110',
  title,
}: {
  className?: string | undefined;
  upper?: string;
  lower?: string;
  cut?: string;
  title?: string;
}) {
  return (
    <svg
      viewBox="0 0 256 256"
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
    >
      <path d={SYMBOL_UPPER} fill={upper} />
      <path d={SYMBOL_LOWER} fill={lower} />
      <path d="M83 173 173 83" fill="none" stroke={cut} strokeWidth="26" strokeLinecap="round" />
    </svg>
  );
}

/** Thin outline pattern derived from the symbol, for decorative backgrounds. */
export function SymbolPattern({ className }: { className?: string | undefined }) {
  return (
    <svg viewBox="0 0 980 260" className={className} aria-hidden="true" fill="none">
      {[0, 180, 360, 540, 720].map((x) => (
        <g key={x} transform={`translate(${x} 2)`} stroke="currentColor" strokeWidth="2">
          <path d={SYMBOL_UPPER} />
          <path d={SYMBOL_LOWER} />
        </g>
      ))}
    </svg>
  );
}
