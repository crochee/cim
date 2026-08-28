import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { redirectToLogin } from '../auth/oidc';

/**
 * OIDC authorization-code callback: the OP redirects here after the
 * end-user login page authenticates the user. Exchanges the code
 * (PKCE) for the session, then lands on the overview. A missing or
 * stale flow (bad state, no code) restarts the login round-trip.
 */
export function CallbackPage() {
  const { completeLogin } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const params = new URLSearchParams(window.location.search);
      const code = params.get('code');
      const state = params.get('state');
      if (code !== null && state !== null) {
        try {
          const ok = await completeLogin(code, state);
          if (!cancelled && ok) {
            navigate('/overview', { replace: true });
            return;
          }
        } catch {
          // Exchange failed (revoked code, network): restart login.
        }
      }
      if (!cancelled) {
        redirectToLogin();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [completeLogin, navigate]);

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
