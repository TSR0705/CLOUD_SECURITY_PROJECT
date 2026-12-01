/**
 * Brand mark for the product page. The symbol itself lives in components/brand so the whole
 * application uses one source; this file adds the page's decorative outline pattern.
 */
import { SYMBOL_LOWER, SYMBOL_UPPER } from '../../../components/brand/sug-symbol';

export { SugSymbol, SYMBOL_LOWER, SYMBOL_UPPER } from '../../../components/brand/sug-symbol';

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
