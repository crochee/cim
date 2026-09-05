import { useEffect, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import { StatusPill } from '../components/StatusPill';
import { QrCode } from '../components/QrCode';
import type { MfaEnrollment, User } from '@cim/sdk';

const PASSWORD_HINT = 'Starts with a letter; ≥14 chars of [A-Za-z0-9_#@$]';

export function UsersPage() {
  const list = useResourceList<User>(
    (params) => client.users.list(params),
    'users',
    (row, query) =>
      row.id.includes(query) ||
      (row.email ?? '').toLowerCase().includes(query) ||
      (row.name ?? '').toLowerCase().includes(query) ||
      row.desc.toLowerCase().includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ desc: '', email: '', password: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [pending, setPending] = useState<Record<string, boolean>>({});

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.users.create({
          desc: form.desc.trim(),
          ...(form.email.trim() !== '' ? { email: form.email.trim() } : {}),
          password: form.password,
        }),
      );
      toast.push('success', `User ${created.id} created.`);
      setOpen(false);
      setForm({ desc: '', email: '', password: '' });
      list.refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
    <ResourceList
      title="Users"
      subtitle="Human identities — argon2 passwords, ABAC subject attributes"
      columns={[
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/users/${row.id}`} className="cim-table__id cim-table__id-link">
              {row.id}
            </Link>
          ),
        },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Name', cell: (row) => row.name ?? '—' },
        { header: 'Email', cell: (row) => row.email ?? '—' },
        { header: 'Account', cell: (row) => <span className="cim-table__id">{row.account_id}</span> },
        { header: 'Status', cell: (row) => <StatusPill enabled={row.status === 1} /> },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                disabled={pending[row.id] === true}
                onClick={async () => {
                  if (!window.confirm(`Delete user ${row.id} (${row.desc})?`)) return;
                  setPending((current) => ({ ...current, [row.id]: true }));
                  try {
                    await withAuth(() => client.users.remove(row.id));
                    toast.push('success', `User ${row.id} deleted.`);
                    list.refresh();
                  } catch (cause) {
                    toast.push('error', cause instanceof Error ? cause.message : String(cause));
                  } finally {
                    setPending((current) => ({ ...current, [row.id]: false }));
                  }
                }}
              >
                {pending[row.id] === true ? 'Deleting…' : 'Delete'}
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
        <>
          <SearchBox label="Users" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create user
          </button>
        </>
      }
      emptyTitle="No users"
      emptyDescription="Create a user, or bootstrap the platform by creating the first one without signing in."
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

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Create user"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-user"
            style={primaryButton}
            disabled={busy || form.desc.length === 0 || form.password.length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-user" className="cim-form" onSubmit={submit}>
        <label className="cim-form__label">
          Description
          <input
            value={form.desc}
            onChange={(event) => setForm({ ...form, desc: event.target.value })}
            placeholder="e.g. alice (engineering)"
            required
          />
        </label>
        <label className="cim-form__label">
          Email
          <input
            type="email"
            value={form.email}
            onChange={(event) => setForm({ ...form, email: event.target.value })}
            placeholder="optional"
          />
        </label>
        <label className="cim-form__label">
          Password
          <input
            type="password"
            value={form.password}
            onChange={(event) => setForm({ ...form, password: event.target.value })}
            required
          />
          <span className="cim-form__hint">{PASSWORD_HINT}</span>
        </label>
        {error !== undefined && (
          <p className="cim-form__error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Modal>
    </>
  );
}

export function UserDetailPage() {
  const { id = '' } = useParams();
  const [user, setUser] = useState<User | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [desc, setDesc] = useState('');
  const [password, setPassword] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [attrs, setAttrs] = useState('{}');
  const [busy, setBusy] = useState(false);
  const [mfaEnrollment, setMfaEnrollment] = useState<MfaEnrollment | undefined>(undefined);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [resetToken, setResetToken] = useState<string | undefined>(undefined);
  const toast = useToast();

  useEffect(() => {
    withAuth(() => client.users.get(id))
      .then((entity) => {
        setUser(entity);
        setDesc(entity.desc);
        setAttrs(JSON.stringify(entity.attrs ?? {}, null, 2));
      })
      .catch((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)));
  }, [id]);

  const enrollMfa = async (): Promise<void> => {
    if (user === undefined) return;
    setMfaBusy(true);
    try {
      const enrollment = await withAuth(() => client.users.mfaEnroll(user.id));
      setMfaEnrollment(enrollment);
      setMfaCode('');
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setMfaBusy(false);
    }
  };

  const refreshUser = async (): Promise<void> => {
    const entity = await withAuth(() => client.users.get(user!.id));
    setUser(entity);
  };

  const verifyMfa = async (): Promise<void> => {
    if (user === undefined) return;
    setMfaBusy(true);
    try {
      await withAuth(() => client.users.mfaVerify(user.id, mfaCode.trim()));
      toast.push('success', 'MFA enabled.');
      setMfaEnrollment(undefined);
      setMfaCode('');
      await refreshUser();
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setMfaBusy(false);
    }
  };

  const disableMfa = async (): Promise<void> => {
    if (user === undefined) return;
    setMfaBusy(true);
    try {
      await withAuth(() => client.users.mfaDisable(user.id, mfaCode.trim()));
      toast.push('success', 'MFA disabled.');
      setMfaCode('');
      await refreshUser();
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setMfaBusy(false);
    }
  };

  const resetPassword = async (): Promise<void> => {
    if (user === undefined) return;
    setResetBusy(true);
    try {
      const result = await withAuth(() => client.users.adminResetPassword(user.id));
      if (result.delivered) {
        toast.push('success', `Reset code emailed to ${user.email ?? '(no address)'}.`);
      } else {
        setResetToken(result.token ?? '');
        toast.push('info', 'SMTP not configured — delivery is dev-mode; the code is shown below.');
      }
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setResetBusy(false);
    }
  };

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (user === undefined) return;
    setBusy(true);
    try {
      let parsedAttrs: Record<string, unknown> | undefined;
      try {
        parsedAttrs = attrs.trim() === '' ? undefined : (JSON.parse(attrs) as Record<string, unknown>);
      } catch {
        throw new Error('attrs must be valid JSON');
      }
      if (password.length === 0) {
        throw new Error('a new password is required — updates always reset it');
      }
      await withAuth(() =>
        client.users.update(user.id, {
          desc,
          password,
          ...(user.email !== undefined ? { email: user.email } : {}),
          ...(user.name !== undefined ? { name: user.name } : {}),
          ...(parsedAttrs !== undefined ? { attrs: parsedAttrs } : {}),
          ...(currentPassword.length > 0 ? { current_password: currentPassword } : {}),
        }),
      );
      toast.push('success', 'User updated.');
      setPassword('');
      setCurrentPassword('');
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;
  if (user === undefined) return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Profile</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{user.id}</dd>
          <dt>Account</dt>
          <dd className="cim-table__id">{user.account_id}</dd>
          <dt>Email</dt>
          <dd>{user.email ?? '—'}</dd>
          <dt>Status</dt>
          <dd>
            <StatusPill enabled={user.status === 1} />
          </dd>
          <dt>Created</dt>
          <dd className="cim-table__time">{user.created_at}</dd>
          <dt>Updated</dt>
          <dd className="cim-table__time">{user.updated_at}</dd>
        </dl>
      </div>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Password reset</h2>
        <div className="cim-form">
          <p className="cim-form__hint">
            Mint a one-time reset code for this user. With SMTP configured it is
            emailed to the user; otherwise the code is shown below.
          </p>
          <div>
            <button
              type="button"
              style={primaryButton}
              disabled={resetBusy}
              onClick={resetPassword}
            >
              {resetBusy ? 'Resetting…' : 'Reset password'}
            </button>
          </div>
          {resetToken !== undefined && resetToken.length > 0 && (
            <div>
              <p className="cim-form__hint">
                SMTP not configured — delivery is dev-mode. One-time code:
              </p>
              <div className="cim-table__id" style={{ wordBreak: 'break-all' }}>
                {resetToken}
              </div>
              <button
                type="button"
                style={secondaryButton}
                onClick={() => {
                  void navigator.clipboard?.writeText(resetToken);
                  toast.push('success', 'Code copied.');
                }}
              >
                Copy code
              </button>
            </div>
          )}
        </div>
      </div>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Two-factor authentication (TOTP)</h2>
        {user.mfa_enabled === true ? (
          <div className="cim-form">
            <p className="cim-form__hint">
              MFA is enabled — this user must enter a TOTP code after their password at sign-in.
            </p>
            <label className="cim-form__label">
              Current code
              <input
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="123456"
                maxLength={8}
              />
            </label>
            <div>
              <button
                type="button"
                style={dangerButton}
                disabled={mfaBusy || mfaCode.trim().length < 6}
                onClick={disableMfa}
              >
                {mfaBusy ? 'Disabling…' : 'Disable MFA'}
              </button>
            </div>
          </div>
        ) : mfaEnrollment === undefined ? (
          <div className="cim-form">
            <p className="cim-form__hint">
              Require a TOTP code from an authenticator app at sign-in.
            </p>
            <div>
              <button type="button" style={primaryButton} disabled={mfaBusy} onClick={enrollMfa}>
                {mfaBusy ? 'Enrolling…' : 'Enroll in MFA'}
              </button>
            </div>
          </div>
        ) : (
          <div className="cim-form">
            <div className="cim-mfa-enroll">
              <div className="cim-mfa-enroll__qr">
                <QrCode value={mfaEnrollment.otpauth_uri} alt="TOTP enrollment QR code" />
              </div>
              <ol className="cim-mfa-enroll__steps">
                <li>
                  <span className="cim-mfa-enroll__step-title">Scan the QR code</span>
                  <p className="cim-form__hint">
                    Scan with your authenticator app (FreeOTP, Google Authenticator,
                    1Password&nbsp;…). The secret is shown only once.
                  </p>
                </li>
                <li>
                  <span className="cim-mfa-enroll__step-title">
                    Can't scan? Enter the secret manually
                  </span>
                  <div className="cim-mfa-enroll__secret">
                    <span className="cim-table__id">{mfaEnrollment.secret}</span>
                    <button
                      type="button"
                      style={secondaryButton}
                      onClick={() => {
                        void navigator.clipboard?.writeText(mfaEnrollment.secret);
                        toast.push('success', 'Secret copied.');
                      }}
                    >
                      Copy
                    </button>
                  </div>
                </li>
              </ol>
            </div>
            <label className="cim-form__label">
              Verification code
              <input
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="6-digit code from the app"
                maxLength={8}
              />
              <span className="cim-form__hint">
                Enter the code the app shows for this account to finish enabling MFA.
              </span>
            </label>
            <div>
              <button
                type="button"
                style={primaryButton}
                disabled={mfaBusy || mfaCode.trim().length < 6}
                onClick={verifyMfa}
              >
                {mfaBusy ? 'Verifying…' : 'Verify & Enable'}
              </button>
            </div>
          </div>
        )}
      </div>

      <form className="cim-detail__section" onSubmit={save}>
        <h2 className="cim-detail__section-title">Edit</h2>
        <div className="cim-form">
          <label className="cim-form__label">
            Description
            <input value={desc} onChange={(event) => setDesc(event.target.value)} required />
          </label>
          <label className="cim-form__label">
            New password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
            <span className="cim-form__hint">
              Full-content PUT: every save sets a fresh password ({PASSWORD_HINT.toLowerCase()}).
            </span>
          </label>
          <label className="cim-form__label">
            Current password
            <input
              type="password"
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
              autoComplete="current-password"
            />
            <span className="cim-form__hint">required when changing your own user</span>
          </label>
          <label className="cim-form__label">
            ABAC attributes (JSON)
            <textarea value={attrs} onChange={(event) => setAttrs(event.target.value)} />
            <span className="cim-form__hint">
              Exposed to policy conditions as `user.&lt;key&gt;`, e.g. department.
            </span>
          </label>
          <div>
            <button type="submit" style={primaryButton} disabled={busy}>
              {busy ? 'Saving…' : 'Save changes'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
