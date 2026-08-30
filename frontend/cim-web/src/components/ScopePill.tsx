import type { JSX } from 'react';

/**
 * Account scope pill — `null` account id = platform-global (visible to
 * every account, platform-managed), otherwise the owning account.
 */
export function ScopePill({ accountId }: { accountId: string | null }): JSX.Element {
  return accountId === null ? (
    <span className="cim-pill cim-pill--yellow">global</span>
  ) : (
    <span className="cim-table__id">{accountId}</span>
  );
}
