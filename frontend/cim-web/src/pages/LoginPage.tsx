import { useState, type FormEvent } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

/**
 * Password-grant login. The console identifies itself to cim with a
 * bootstrap-issued OAuth client pair (RFC 6749 §2.3); both halves are
 * required — the password grant is confidential-client-only and the
 * audit trail loses the "which client" column without them. Client
 * credentials are intentionally NOT remembered between logins so the
 * operator keeps physical possession of the secret.
 */
export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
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

  const canSubmit =
    !busy &&
    username.length > 0 &&
    password.length > 0 &&
    clientId.length > 0 &&
    clientSecret.length > 0;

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
          <div className="cim-form__row">
            <label className="cim-form__label">
              Console client id
              <input
                value={clientId}
                onChange={(event) => setClientId(event.target.value)}
                placeholder="from bootstrap response"
                autoComplete="off"
                required
              />
            </label>
            <label className="cim-form__label">
              Console client secret
              <input
                type="password"
                value={clientSecret}
                onChange={(event) => setClientSecret(event.target.value)}
                placeholder="from bootstrap response"
                autoComplete="off"
                required
              />
            </label>
          </div>
          <span className="cim-form__hint">
            Both halves are required and NOT remembered between logins.
            They're issued once on platform bootstrap (the
            <code>client_id</code>/<code>client_secret</code> fields of
            the first <code>POST /apis/v1/users</code> response); every
            login lands in the audit trail under the same client.
          </span>
          {error !== undefined && (
            <p className="cim-form__error" role="alert">
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={!canSubmit}
            style={{
              border: 'none',
              background: canSubmit ? 'var(--accent-primary)' : 'var(--bg-tertiary)',
              color: canSubmit ? '#fff' : 'var(--text-muted)',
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