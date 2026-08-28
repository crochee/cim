import { useState } from 'react';
import { Link } from 'react-router-dom';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import type { RefreshTokenSession, StsSession } from '@cim/sdk';

/**
 * Sessions & temporary state: live login sessions (refresh tokens)
 * and federation STS sessions (temporary AK/SK credentials). Both are
 * read + revoke — minting happens exclusively on the token endpoints.
 */
export function SessionsPage() {
  const [tab, setTab] = useState<'logins' | 'sts'>('logins');

  return (
    <div>
      <div role="tablist">
        <button
          type="button"
          style={tab === 'logins' ? tabActive : tabIdle}
          role="tab"
          aria-selected={tab === 'logins'}
          onClick={() => setTab('logins')}
        >
          Login sessions
        </button>
        <button
          type="button"
          style={tab === 'sts' ? tabActive : tabIdle}
          role="tab"
          aria-selected={tab === 'sts'}
          onClick={() => setTab('sts')}
        >
          STS sessions
        </button>
      </div>
      {tab === 'logins' ? <LoginSessions /> : <StsSessions />}
    </div>
  );
}

const tabActive = {
  ...primaryButton,
  borderBottom: '2px solid var(--accent-primary)',
  borderRadius: 'var(--radius-md) var(--radius-md) 0 0',
} as const;

const tabIdle = {
  ...secondaryButton,
  borderBottom: '2px solid transparent',
  borderRadius: 'var(--radius-md) var(--radius-md) 0 0',
} as const;

function LoginSessions() {
  const list = useResourceList<RefreshTokenSession>(
    () => client.refreshTokens.list({ limit: 200 }),
    'refresh-tokens',
    (row, query) =>
      row.sub.includes(query) || row.client_id.includes(query) || row.id.includes(query),
  );
  const toast = useToast();

  return (
    <ResourceList
      title="Login sessions"
      subtitle="Refresh-token sessions; revoking forces a fresh login at the next refresh"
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
    />
  );
}

function StsSessions() {
  const list = useResourceList<StsSession>(
    () => client.stsSessions.list({ limit: 200 }),
    'sts-sessions',
    (row, query) =>
      row.access_key_id.includes(query) ||
      row.subject.includes(query) ||
      (row.role_id ?? '').includes(query),
  );
  const toast = useToast();

  return (
    <ResourceList
      title="STS sessions"
      subtitle="Provider-issued temporary AK/SK credentials (AssumeRoleWithOIDC)"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Access key', cell: (row) => <span className="cim-table__id">{row.access_key_id}</span> },
        { header: 'Subject', cell: (row) => row.subject },
        { header: 'Provider', cell: (row) => <span className="cim-table__id">{row.provider_id ?? '—'}</span> },
        {
          header: 'Role',
          cell: (row) =>
            row.role_id !== undefined ? (
              <Link to={`/roles/${row.role_id}`} className="cim-table__id cim-table__id-link">
                {row.role_id}
              </Link>
            ) : (
              '—'
            ),
        },
        {
          header: 'Expires',
          cell: (row) =>
            row.expiry * 1000 <= Date.now() ? (
              <span className="cim-pill cim-pill--gray">expired</span>
            ) : (
              new Date(row.expiry * 1000).toISOString().replace('T', ' ').slice(0, 19)
            ),
        },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Revoke STS session ${row.access_key_id}?`)) return;
                  try {
                    await withAuth(() => client.stsSessions.remove(row.id));
                    toast.push('success', 'STS session revoked.');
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
      toolbar={<SearchBox label="STS sessions" value={list.query} onChange={list.setQuery} />}
      emptyTitle="No STS sessions"
      emptyDescription="jwt-bearer exchanges mint temporary credentials that show up here."
      onRetry={list.refresh}
    />
  );
}
