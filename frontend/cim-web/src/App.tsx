import { Suspense, lazy, useEffect } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import type { ReactNode } from 'react';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { ToastProvider } from './components/Toast';
import { AppShell } from './components/AppShell';
import { AuthSplash } from './components/AuthSplash';
import { CallbackPage } from './pages/CallbackPage';
import { redirectToLogin } from './auth/oidc';
const SessionsPage = lazy(() => import('./pages/SessionsPage').then((m) => ({ default: m.SessionsPage })));

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const AccountsPage = lazy(() => import('./pages/AccountsPage').then((m) => ({ default: m.AccountsPage })));
const UsersPage = lazy(() => import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })));
const UserDetailPage = lazy(() => import('./pages/UsersPage').then((m) => ({ default: m.UserDetailPage })));
const GroupsPage = lazy(() => import('./pages/GroupsPage').then((m) => ({ default: m.GroupsPage })));
const GroupDetailPage = lazy(() => import('./pages/GroupsPage').then((m) => ({ default: m.GroupDetailPage })));
const ServiceAccountsPage = lazy(() =>
  import('./pages/ServiceAccountsPage').then((m) => ({ default: m.ServiceAccountsPage })),
);
const RolesPage = lazy(() => import('./pages/RolesPage').then((m) => ({ default: m.RolesPage })));
const AuditPage = lazy(() => import('./pages/SecurityPages').then((m) => ({ default: m.AuditPage })));
const FederationPage = lazy(() =>
  import('./pages/SecurityPages').then((m) => ({ default: m.FederationPage })),
);

function RouteFallback(): ReactNode {
  return (
    <div className="cim-table-wrap">
      {[0, 1, 2].map((index) => (
        <div key={index} className="cim-skeleton-row">
          <div className="cim-skeleton-bar" style={{ width: '120px' }} />
          <div className="cim-skeleton-bar" style={{ flex: 1 }} />
          <div className="cim-skeleton-bar" style={{ width: '90px' }} />
        </div>
      ))}
    </div>
  );
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { state, ready } = useAuth();
  // No login page lives in the console: an unauthenticated visit
  // bounces to the server's /authorize → end-user login page
  // (rendered from the oidc_provider table).
  useEffect(() => {
    if (ready && state === undefined) {
      redirectToLogin();
    }
  }, [ready, state]);
  if (!ready) {
    return <AuthSplash message="Restoring your session…" />;
  }
  if (state === undefined) {
    return <AuthSplash message="Redirecting to sign-in…" />;
  }
  return children;
}

export default function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            <Route path="/console/callback" element={<CallbackPage />} />
            <Route
              element={
                <RequireAuth>
                  <AppShell />
                </RequireAuth>
              }
            >
              <Route path="/overview" element={<OverviewPage />} />
              <Route path="/accounts" element={<AccountsPage />} />
              <Route path="/users" element={<UsersPage />} />
              <Route path="/users/:id" element={<UserDetailPage />} />
              <Route path="/groups" element={<GroupsPage />} />
              <Route path="/groups/:id" element={<GroupDetailPage />} />
              <Route path="/service-accounts" element={<ServiceAccountsPage />} />
              <Route path="/roles" element={<RolesPage />} />
              <Route path="/audit" element={<AuditPage />} />
              <Route path="/federation" element={<FederationPage />} />
              <Route path="/sessions" element={<SessionsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/overview" replace />} />
          </Routes>
        </Suspense>
      </ToastProvider>
    </AuthProvider>
  );
}
