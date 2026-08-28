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
      />
    </div>
  );
}
