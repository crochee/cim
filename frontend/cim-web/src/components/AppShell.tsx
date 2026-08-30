import { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { useCurrentUser } from '../hooks/useCurrentUser';
import { redirectToLogin } from '../auth/oidc';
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
      { to: '/providers', label: 'Providers' },
      { to: '/sessions', label: 'Sessions' },
    ],
  },
];

const PAGE_TITLES: Record<string, string> = {
  overview: 'Overview',
  users: 'Users',
  groups: 'Groups',
  'service-accounts': 'Service Accounts',
  roles: 'Roles',
  policies: 'Policies',
  assignments: 'Assignments',
  audit: 'Audit',
  providers: 'Providers',
  sessions: 'Sessions',
};

/** Avatar letters: word initials, or the first two digits for numeric ids. */
function avatarText(name: string): string {
  if (/^\d+$/.test(name)) return name.slice(0, 2);
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0] ?? '')
    .join('')
    .toUpperCase();
}

export function AppShell() {
  const { state, logout } = useAuth();
  const current = useCurrentUser();
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  const segments = location.pathname.split('/').filter(Boolean);
  const section = segments[0] ?? 'overview';
  const detailId = segments[1];

  const displayName =
    current?.info.preferred_username ??
    current?.info.name ??
    current?.info.sub ??
    state?.subject ??
    '—';

  // Close the menu on Escape; clicks outside hit the backdrop.
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [menuOpen]);

  return (
    <div className="cim-app">
      <a className="cim-skip-link" href="#cim-main">
        Skip to content
      </a>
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
            {current !== undefined ? (
              <div className="cim-user-menu">
                <button
                  type="button"
                  className="cim-user-menu__trigger"
                  onClick={() => setMenuOpen((open) => !open)}
                  aria-haspopup="menu"
                  aria-expanded={menuOpen}
                  aria-label="Account menu"
                >
                  <span className="cim-avatar">{avatarText(displayName)}</span>
                  <span className="cim-user-menu__trigger-name">{displayName}</span>
                </button>
                {menuOpen && (
                  <>
                    <div className="cim-user-menu__backdrop" onClick={() => setMenuOpen(false)} />
                    <div className="cim-user-menu__panel" role="menu" aria-label="Account">
                      <div className="cim-user-menu__header">
                        <span className="cim-avatar cim-avatar--lg">{avatarText(displayName)}</span>
                        <div className="cim-user-menu__meta">
                          <span className="cim-user-menu__name">{displayName}</span>
                          {current.info.email !== undefined && (
                            <span className="cim-user-menu__email">{current.info.email}</span>
                          )}
                          <span className="cim-user-menu__id">
                            {current.info.sub}
                            {current.accountId !== undefined && ` · account ${current.accountId}`}
                          </span>
                        </div>
                      </div>
                      <div className="cim-user-menu__divider" />
                      <Link
                        to={`/users/${current.info.sub}`}
                        className="cim-user-menu__item"
                        onClick={() => setMenuOpen(false)}
                      >
                        View profile
                      </Link>
                      <button
                        type="button"
                        className="cim-user-menu__item cim-user-menu__item--danger"
                        onClick={async () => {
                          setMenuOpen(false);
                          await logout();
                          redirectToLogin();
                        }}
                      >
                        Sign out
                      </button>
                    </div>
                  </>
                )}
              </div>
            ) : (
              <>
                <span className={/^\d+$/.test(state?.subject ?? '') ? 'cim-header__user-id' : undefined}>
                  {state?.subject ?? '—'}
                </span>
                <button
                  type="button"
                  className="cim-header__logout"
                  onClick={async () => {
                    await logout();
                    redirectToLogin();
                  }}
                >
                  Sign out
                </button>
              </>
            )}
          </div>
        </header>
        <main id="cim-main" className="cim-content" tabIndex={-1}>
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
