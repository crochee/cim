import type { CSSProperties } from 'react';

const boxStyle: CSSProperties = {
  font: 'inherit',
  padding: '7px 12px',
  border: '1px solid var(--border-strong)',
  borderRadius: 'var(--radius-md)',
  background: 'var(--bg-secondary)',
  color: 'var(--text-primary)',
  width: '100%',
};

export interface SearchBoxProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
}

/** Search input; filtering is client-side and instant (IAM sets are small). */
export function SearchBox({ label, value, onChange }: SearchBoxProps) {
  return (
    <div className="cim-toolbar__search">
      <input
        type="search"
        aria-label={`Search ${label}`}
        placeholder={`Search ${label.toLowerCase()}…`}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        style={boxStyle}
      />
    </div>
  );
}
