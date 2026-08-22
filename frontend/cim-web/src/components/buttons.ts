import type { CSSProperties } from 'react';

/** Primary action button (industry console blue). */
export const primaryButton: CSSProperties = {
  border: 'none',
  background: 'var(--accent-primary)',
  color: '#fff',
  borderRadius: 'var(--radius-md)',
  padding: '7px 14px',
  font: 'inherit',
  fontWeight: 500,
  cursor: 'pointer',
  whiteSpace: 'nowrap',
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
