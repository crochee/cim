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
import type { Account, User } from '@cim/sdk';

export function AccountsPage() {
  const list = useResourceList<Account>(
    () => client.accounts.list({ limit: 200 }),
    'accounts',
    (row, query) =>
      row.name.toLowerCase().includes(query) ||
      row.desc.toLowerCase().includes(query) ||
      row.id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [withAdmin, setWithAdmin] = useState(false);
  const [adminDesc, setAdminDesc] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [pending, setPending] = useState<Record<string, boolean>>({});
  const [provisioned, setProvisioned] = useState<
    { accountId: string; adminId: string; adminPassword: string } | undefined
  >(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.accounts.create({
          name: name.trim(),
          desc: desc.trim() || name.trim(),
          ...(withAdmin
            ? {
                admin: {
                  desc: adminDesc.trim() || `${name} admin`,
                  password: adminPassword,
                },
              }
            : {}),
        }),
      );
      // The server always returns the admin user id + a one-time
      // password; the UI must surface it before the operator closes
      // the modal or the credential is lost (server stores argon2 hash
      // only).
      if (created.admin_id !== undefined && created.admin_password !== undefined) {
        setProvisioned({
          accountId: created.id,
          adminId: created.admin_id,
          adminPassword: created.admin_password,
        });
      } else {
        toast.push(
          'success',
          `Account ${created.id} created${created.admin_id !== undefined ? ` with admin ${created.admin_id}` : ''}.`,
        );
      }
      setOpen(false);
      setName('');
      setDesc('');
      setWithAdmin(false);
      setAdminDesc('');
      setAdminPassword('');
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
      title="Accounts"
      subtitle="Tenant containers — isolation boundary"
      columns={[
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/accounts/${row.id}`} className="cim-table__id cim-table__id-link">
              {row.id}
            </Link>
          ),
        },
        { header: 'Name', cell: (row) => <span className="cim-table__name">{row.name}</span> },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Created', cell: (row) => <span className="cim-table__time">{row.created_at}</span> },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                disabled={pending[row.id] === true}
                onClick={async () => {
                  if (
                    !window.confirm(
                      `Delete account ${row.name}? Deletion is refused while the account still contains users or other resources.`,
                    )
                  ) {
                    return;
                  }
                  setPending((current) => ({ ...current, [row.id]: true }));
                  try {
                    await withAuth(() => client.accounts.remove(row.id));
                    toast.push('success', `Account ${row.id} deleted.`);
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
          <SearchBox label="Accounts" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create account
          </button>
        </>
      }
      emptyTitle="No accounts"
      emptyDescription="Create the first tenant account to start provisioning users."
      onRetry={list.refresh}
    />

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Create account"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-account"
            style={primaryButton}
            disabled={busy || name.trim().length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-account" className="cim-form" onSubmit={submit}>
        <div className="cim-form__row">
          <label className="cim-form__label">
            Name
            <input
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="e.g. acme"
              required
            />
          </label>
          <label className="cim-form__label">
            Description
            <input
              value={desc}
              onChange={(event) => setDesc(event.target.value)}
              placeholder="optional"
            />
          </label>
        </div>
        <label className="cim-form__label">
          <input
            type="checkbox"
            checked={withAdmin}
            onChange={(event) => setWithAdmin(event.target.checked)}
          />
          Provision the account's first admin
        </label>
        {withAdmin && (
          <div className="cim-form__row">
            <label className="cim-form__label">
              Admin description
              <input
                value={adminDesc}
                onChange={(event) => setAdminDesc(event.target.value)}
                placeholder="e.g. acme admin"
              />
            </label>
            <label className="cim-form__label">
              Admin password
              <input
                type="password"
                value={adminPassword}
                onChange={(event) => setAdminPassword(event.target.value)}
                required={withAdmin}
              />
            </label>
          </div>
        )}
        {error !== undefined && (
          <p className="cim-form__error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Modal>

    {provisioned !== undefined && (
      <Modal
        open
        onClose={() => setProvisioned(undefined)}
        title="Account admin credentials"
        footer={
          <button
            type="button"
            style={primaryButton}
            onClick={() => setProvisioned(undefined)}
          >
            I saved the credentials
          </button>
        }
      >
        <div className="cim-form">
          <p className="cim-empty__desc">
            Copy these now — the server stores only an argon2 hash and
            will never return them again.
          </p>
          <label className="cim-form__label">
            Account id
            <input
              readOnly
              value={provisioned.accountId}
              onFocus={(event) => event.target.select()}
            />
          </label>
          <label className="cim-form__label">
            Admin user id
            <input
              readOnly
              value={provisioned.adminId}
              onFocus={(event) => event.target.select()}
            />
          </label>
          <label className="cim-form__label">
            Admin password
            <textarea
              readOnly
              value={provisioned.adminPassword}
              onFocus={(event) => event.target.select()}
              style={{ minHeight: 70 }}
            />
          </label>
          <span className="cim-form__hint">
            Log in at POST /token (grant_type=password) with
            username = admin user id, password = the value above.
          </span>
        </div>
      </Modal>
    )}
    </>
  );
}

export function AccountDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [account, setAccount] = useState<Account | undefined>(undefined);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [users, setUsers] = useState<User[]>([]);

  useEffect(() => {
    withAuth(async () => {
      const [entity, userList] = await Promise.all([
        client.accounts.get(id),
        client.users.list({ account_id: id, limit: 50 }),
      ]);
      setAccount(entity);
      setName(entity.name);
      setDesc(entity.desc);
      setUsers(userList.data);
      return entity;
    }).catch((cause: unknown) =>
      setError(cause instanceof Error ? cause.message : String(cause)),
    );
  }, [id]);

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (account === undefined) return;
    setBusy(true);
    try {
      await withAuth(() =>
        client.accounts.update(account.id, { name: name.trim(), desc: desc.trim() || name.trim() }),
      );
      toast.push('success', 'Account updated.');
      setAccount({ ...account, name: name.trim(), desc: desc.trim() || name.trim() });
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;
  if (account === undefined) return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Account</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{account.id}</dd>
          <dt>Name</dt>
          <dd>{account.name}</dd>
          <dt>Description</dt>
          <dd>{account.desc}</dd>
          <dt>Created</dt>
          <dd className="cim-table__time">{account.created_at}</dd>
          <dt>Updated</dt>
          <dd className="cim-table__time">{account.updated_at}</dd>
        </dl>
      </div>

      <form className="cim-detail__section" onSubmit={save}>
        <h2 className="cim-detail__section-title">Edit</h2>
        <div className="cim-form">
          <div className="cim-form__row">
            <label className="cim-form__label">
              Name
              <input value={name} onChange={(event) => setName(event.target.value)} required />
            </label>
            <label className="cim-form__label">
              Description
              <input value={desc} onChange={(event) => setDesc(event.target.value)} />
            </label>
          </div>
          <div>
            <button type="submit" style={primaryButton} disabled={busy || name.trim().length === 0}>
              {busy ? 'Saving…' : 'Save changes'}
            </button>
          </div>
        </div>
      </form>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Users in this account ({users.length})</h2>
        {users.length === 0 ? (
          <p className="cim-empty__desc">No users yet.</p>
        ) : (
          <table className="cim-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Description</th>
                <th>Email</th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td className="cim-table__id">{user.id}</td>
                  <td>
                    <Link to={`/users/${user.id}`}>{user.desc}</Link>
                  </td>
                  <td>{user.email ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}