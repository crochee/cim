import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton } from '../components/buttons';
import type { RefreshTokenSession } from '@cim/sdk';

/**
 * Login sessions: live refresh-token sessions. Read + revoke only —
 * minting happens exclusively on the `/token` endpoints. Federation
 * sessions are not stored anymore (the jwt-bearer grant mints the
 * session JWT on the token surface), so this page covers human
 * logins only.
 */
export function SessionsPage() {
  return <LoginSessions />;
}

function LoginSessions() {
  const list = useResourceList<RefreshTokenSession>(
    (params) => client.refreshTokens.list(params),
    'refresh-tokens',
    (row, query) =>
      row.sub.includes(query) || row.client_id.includes(query) || row.id.includes(query),
  );
  const toast = useToast();

  return (
    <ResourceList
      title="Login sessions"
      subtitle="Refresh-token sessions; revoking kills the next refresh — the access_token also expires within 15min (TTL)"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Subject', cell: (row) => row.preferred_username ?? row.sub },
        { header: 'Client', cell: (row) => <span className="cim-table__id">{row.client_id}</span> },
        { header: 'Scopes', cell: (row) => row.scopes.join(' ') },
        {
          header: 'State',
          cell: (row) =>
            row.revoked_at ? (
              <span style={{ color: 'var(--danger, #c62828)' }}>revoked</span>
            ) : (
              <span>active</span>
            ),
        },
        {
          header: 'Last used',
          cell: (row) => row.last_used_at.replace('T', ' ').replace(/\.\d+$/, ''),
        },
        {
          header: 'Created',
          cell: (row) => row.created_at.replace('T', ' ').replace(/\.\d+$/, ''),
        },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                disabled={row.revoked_at !== undefined && row.revoked_at !== null}
                onClick={async () => {
                  if (!window.confirm(`Revoke session ${row.id}? The next refresh will fail.`)) return;
                  try {
                    await withAuth(() => client.refreshTokens.remove(row.id));
                    toast.push('success', 'Session revoked.');
                    list.refresh();
                  } catch (cause) {
                    toast.push('error', cause instanceof Error ? cause.message : String(cause));
                  }
                }}
              >
                Revoke
              </button>
            </div>
          ),
        },
      ]}
      rows={list.rows}
      rowId={(row) => row.id}
      loading={list.loading}
      error={list.error}
      filtering={list.query.trim().length > 0}
      toolbar={
        <SearchBox label="Sessions" value={list.query} onChange={list.setQuery} />
      }
      emptyTitle="No login sessions"
      emptyDescription="Password or authorization-code logins appear here with their refresh tokens."
      onRetry={list.refresh}
      pagination={{
        total: list.total,
        page: list.page,
        pageSize: list.pageSize,
        order: list.order,
        hasPrev: list.hasPrev,
        hasNext: list.hasNext,
        onPrev: list.goPrev,
        onNext: list.goNext,
        onPageSizeChange: list.setPageSize,
        onOrderChange: list.toggleOrder,
      }}
    />
  );
}
