export function StatusPill({ enabled }: { enabled: boolean }) {
  return (
    <span className={`cim-pill ${enabled ? 'cim-pill--green' : 'cim-pill--red'}`}>
      {enabled ? 'enabled' : 'disabled'}
    </span>
  );
}
