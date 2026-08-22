import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { PageHeader } from '../components/AppShell';

interface Counters {
  accounts: number;
  users: number;
  groups: number;
  serviceAccounts: number;
  roles: number;
  policies: number;
}

const COUNTERS: { key: keyof Counters; label: string; to: string }[] = [
  { key: 'accounts', label: 'Accounts', to: '/accounts' },
  { key: 'users', label: 'Users', to: '/users' },
  { key: 'groups', label: 'Groups', to: '/groups' },
  { key: 'serviceAccounts', label: 'Service Accounts', to: '/service-accounts' },
  { key: 'roles', label: 'Roles', to: '/roles' },
  { key: 'policies', label: 'Policies', to: '/policies' },
];

const EMPTY: Counters = {
  accounts: 0,
  users: 0,
  groups: 0,
  serviceAccounts: 0,
  roles: 0,
  policies: 0,
};

export function OverviewPage() {
  const [counters, setCounters] = useState<Counters>(EMPTY);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    // One count per collection; IAM datasets are small so a single
    // limit=1 page per resource carries the total.
    const counts = withAuth(async () =>
      Promise.all([
        client.accounts.list({ limit: 1 }),
        client.users.list({ limit: 1 }),
        client.groups.list({ limit: 1 }),
        client.serviceAccounts.list({ limit: 1 }),
        client.roles.list({ limit: 1 }),
        client.policies.list({ limit: 1 }),
      ]),
    );
    counts
      .then((results) => {
        if (cancelled) return;
        setCounters({
          accounts: results[0]?.total ?? results[0]?.data.length ?? 0,
          users: results[1]?.total ?? results[1]?.data.length ?? 0,
          groups: results[2]?.total ?? results[2]?.data.length ?? 0,
          serviceAccounts: results[3]?.total ?? results[3]?.data.length ?? 0,
          roles: results[4]?.total ?? results[4]?.data.length ?? 0,
          policies: results[5]?.total ?? results[5]?.data.length ?? 0,
        });
        setLoaded(true);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setError(cause instanceof Error ? cause.message : String(cause));
        setLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div>
      <PageHeader title="Overview" subtitle="Platform at a glance" />
      {error !== undefined && <div className="cim-error">{error}</div>}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))', gap: 'var(--spacing-md)' }}>
        {COUNTERS.map((counter) => (
          <Link
            key={counter.key}
            to={counter.to}
            style={{
              display: 'block',
              background: 'var(--bg-secondary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-lg)',
              boxShadow: 'var(--shadow-sm)',
              padding: 'var(--spacing-md) var(--spacing-lg)',
              color: 'inherit',
              textDecoration: 'none',
            }}
          >
            <div style={{ fontSize: 'var(--fs-2xl, 28px)', fontWeight: 600 }}>
              {loaded ? counters[counter.key] : '…'}
            </div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 'var(--fs-sm)' }}>
              {counter.label}
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
