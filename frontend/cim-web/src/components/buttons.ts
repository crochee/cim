import type { CSSProperties } from 'react';

/**
 * Button style presets. Primary/secondary/danger now carry a `cim-btn`
 * class whose gradient/glow/hover live in page.css; the inline object
 * keeps the remaining per-variant tokens (colors, borders, radii).
 */
export const primaryButton: CSSProperties = {
  border: 'none',
  color: '#fff',
  borderRadius: 'var(--radius-md)',
  padding: '7px 14px',
  font: 'inherit',
  fontWeight: 500,
  cursor: 'pointer',
  whiteSpace: 'nowrap',
  background: 'var(--gradient-primary)',
};

/** Secondary action button (neutral). */
export const secondaryButton: CSSProperties = {
  border: '1px solid var(--border-strong)',
  background: 'var(--bg-secondary)',
  color: 'var(--text-secondary)',
  borderRadius: 'var(--radius-md)',
  padding: '6px 13px',
  font: 'inherit',
  fontWeight: 500,
  cursor: 'pointer',
  whiteSpace: 'nowrap',
};

/** Destructive action button. */
export const dangerButton: CSSProperties = {
  border: '1px solid rgba(220, 38, 38, 0.35)',
  background: 'rgba(220, 38, 38, 0.05)',
  color: 'var(--accent-red)',
  borderRadius: 'var(--radius-md)',
  padding: '6px 13px',
  font: 'inherit',
  fontWeight: 500,
  cursor: 'pointer',
  whiteSpace: 'nowrap',
};
