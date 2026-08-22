import { useState, type FormEvent } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { clientCredentials } from '../sdk';

/**
 * Password-grant login. The OAuth client fields default to the last
 * used pair (remembered in localStorage) and collapse away when the
 * deployment runs an open token endpoint.
 */
export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const remembered = clientCredentials.load();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [clientId, setClientId] = useState(remembered.clientId);
  const [clientSecret, setClientSecret] = useState(remembered.clientSecret);
  const [showClient, setShowClient] = useState(
    remembered.clientId === '' && remembered.clientSecret === '',
  );
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await login(username, password, clientId, clientSecret);
      const destination = (location.state as { from?: string } | null)?.from ?? '/overview';
      navigate(destination, { replace: true });
    } catch (cause) {
      const detail =
        cause instanceof Error && cause.message.length > 0 ? cause.message : 'login failed';
      setError(detail);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="cim-login">
      <div className="cim-login__card">
        <div className="cim-login__brand">
          <h1 className="cim-login__title">cim console</h1>
          <p className="cim-login__sub">Cloud identity &amp; access management</p>
        </div>
        <form className="cim-form" onSubmit={submit}>
          <label className="cim-form__label">
            User id
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
              placeholder="the numeric id from bootstrap"
              autoFocus
              required
            />
            <span className="cim-form__hint">
              The local connector authenticates by user id + password.
            </span>
          </label>
          <label className="cim-form__label">
            Password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
          {showClient ? (
            <>
              <div className="cim-form__row">
                <label className="cim-form__label">
                  OAuth client id
                  <input
                    value={clientId}
                    onChange={(event) => setClientId(event.target.value)}
                    placeholder="optional"
                  />
                </label>
                <label className="cim-form__label">
                  OAuth client secret
                  <input
                    type="password"
                    value={clientSecret}
                    onChange={(event) => setClientSecret(event.target.value)}
                    placeholder="optional"
                  />
                </label>
              </div>
              <span className="cim-form__hint">
                Leave empty when the token endpoint accepts unauthenticated password grants.
              </span>
            </>
          ) : (
            <button
              type="button"
              className="cim-link-button"
              onClick={() => setShowClient(true)}
              style={{
                border: 'none',
                background: 'none',
                color: 'var(--accent-primary)',
                cursor: 'pointer',
                font: 'inherit',
                fontSize: 'var(--fs-sm)',
                padding: 0,
                alignSelf: 'flex-start',
              }}
            >
              OAuth client settings
            </button>
          )}
          {error !== undefined && (
            <p className="cim-form__error" role="alert">
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={busy || username.length === 0 || password.length === 0}
            style={{
              border: 'none',
              background:
                busy || username.length === 0 || password.length === 0
                  ? 'var(--bg-tertiary)'
                  : 'var(--accent-primary)',
              color: busy || username.length === 0 || password.length === 0 ? 'var(--text-muted)' : '#fff',
              borderRadius: 'var(--radius-md)',
              padding: '9px 16px',
              font: 'inherit',
              fontWeight: 500,
              cursor: busy ? 'wait' : 'pointer',
            }}
          >
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}
