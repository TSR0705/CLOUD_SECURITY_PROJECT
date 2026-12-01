import { useId } from 'react';

/**
 * The SUG symbol (brand kit v1.0): two interlocking rounded paths with a diagonal passage,
 * a controlled path from untrusted input to verified storage.
 *
 * One source for the mark everywhere: product page, sign-in pages, dashboard and console headers,
 * navigation drawers. The passage is cut with a mask, so the mark works on any background.
 * Colours are the brand colours; do not recolour it per page.
 */
export const SYMBOL_UPPER =
  'M91 36c-13 0-25 5-34 14L25 82c-19 19-19 50 0 69l16 16 31-31-16-16 32-32 25 25 31-31-18-18c-9-9-22-28-35-28Z';
export const SYMBOL_LOWER =
  'M165 220c13 0 25-5 34-14l32-32c19-19 19-50 0-69l-16-16-31 31 16 16-32 32-25-25-31 31 18 18c9 9 22 28 35 28Z';
export const SYMBOL_CUT = 'M83 173 173 83';

export function SugSymbol({
  size,
  className,
  title,
  upper = '#F4F5F1',
  lower = '#DFFF83',
}: {
  /** Width and height in pixels. Omit to size it with CSS. */
  size?: number | undefined;
  className?: string | undefined;
  /** Accessible name. Omit when the mark sits next to the product name (it is then decorative). */
  title?: string | undefined;
  upper?: string | undefined;
  lower?: string | undefined;
}) {
  const maskId = `sug-cut-${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  return (
    <svg
      viewBox="0 0 256 256"
      width={size}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
    >
      <mask id={maskId} maskUnits="userSpaceOnUse" x="0" y="0" width="256" height="256">
        <rect width="256" height="256" fill="#fff" />
        <path d={SYMBOL_CUT} fill="none" stroke="#000" strokeWidth="26" strokeLinecap="round" />
      </mask>
      <g mask={`url(#${maskId})`}>
        <path d={SYMBOL_UPPER} fill={upper} />
        <path d={SYMBOL_LOWER} fill={lower} />
      </g>
    </svg>
  );
}
