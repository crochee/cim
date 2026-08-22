import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import type { ReactNode } from 'react';

interface NavEntry {
  to: string;
  label: string;
}

const SECTIONS: { title: string; entries: NavEntry[] }[] = [
  {
    title: '',
    entries: [{ to: '/overview', label: 'Overview' }],
  },
  {
    title: 'Identity',
    entries: [
      { to: '/accounts', label: 'Accounts' },
      { to: '/users', label: 'Users' },
      { to: '/groups', label: 'Groups' },
      { to: '/service-accounts', label: 'Service Accounts' },
    ],
  },
  {
    title: 'Access',
    entries: [
      { to: '/roles', label: 'Roles' },
      { to: '/policies', label: 'Policies' },
      { to: '/assignments', label: 'Assignments' },
    ],
  },
  {
    title: 'Security',
    entries: [
      { to: '/audit', label: 'Audit' },
      { to: '/revocations', label: 'Revocations' },
      { to: '/federation', label: 'Federation' },
    ],
  },
];

const PAGE_TITLES: Record<string, string> = {
  overview: 'Overview',
  accounts: 'Accounts',
  users: 'Users',
  groups: 'Groups',
  'service-accounts': 'Service Accounts',
  roles: 'Roles',
  policies: 'Policies',
  assignments: 'Assignments',
  audit: 'Audit',
  revocations: 'Revocations',
  federation: 'Federation',
};

export function AppShell() {
  const { state, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const segments = location.pathname.split('/').filter(Boolean);
  const section = segments[0] ?? 'overview';
  const detailId = segments[1];

  return (
    <div className="cim-app">
      <aside className="cim-sidebar">
        <div className="cim-sidebar__brand">
          <span className="cim-sidebar__brand-name">cim</span>
          <span className="cim-sidebar__brand-tag">console</span>
        </div>
        <nav className="cim-sidebar__nav" aria-label="Primary">
          {SECTIONS.map((group) => (
            <div key={group.title || 'root'}>
              {group.title !== '' && <div className="cim-sidebar__section">{group.title}</div>}
              {group.entries.map((entry) => (
                <NavLink
                  key={entry.to}
                  to={entry.to}
                  className={({ isActive }) =>
                    `cim-sidebar__link${isActive ? ' cim-sidebar__link--active' : ''}`
                  }
                >
                  <span className="cim-sidebar__link-label">{entry.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="cim-sidebar__footer">cim v0.1</div>
      </aside>

      <div className="cim-main">
        <header className="cim-header">
          <nav className="cim-header__crumbs" aria-label="Breadcrumb">
            <span>{PAGE_TITLES[section] ?? section}</span>
            {detailId !== undefined && <span className="cim-header__crumb-id">{detailId}</span>}
          </nav>
          <div className="cim-header__user">
            <span>{state?.subject ?? '—'}</span>
            <button
              type="button"
              className="cim-header__logout"
              onClick={async () => {
                await logout();
                navigate('/signin');
              }}
              style={{
                border: '1px solid var(--border-strong)',
                background: 'var(--bg-secondary)',
                color: 'var(--text-secondary)',
                borderRadius: 'var(--radius-md)',
                padding: '4px 12px',
                font: 'inherit',
                fontSize: 'var(--fs-sm)',
                cursor: 'pointer',
              }}
            >
              Sign out
            </button>
          </div>
        </header>
        <main className="cim-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="cim-page__header">
      <div>
        <h1 className="cim-page__title">{title}</h1>
        {subtitle !== undefined && <p className="cim-page__subtitle">{subtitle}</p>}
      </div>
      {actions}
    </div>
  );
}
