import { useEffect, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { client } from '../sdk';

import { withAuth } from '../auth/AuthContext';
import { useCurrentUser } from '../hooks/useCurrentUser';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import { StatusPill } from '../components/StatusPill';
import type { ServiceAccount } from '@cim/sdk';

/** One-time credential reveal shown right after create/rotate. */
function CredentialPanel({
  title,
  clientId,
  clientSecret,
  onDone,
}: {
  title: string;
  clientId: string;
  clientSecret: string;
  onDone: () => void;
}) {
  return (
    <Modal
      open
      onClose={onDone}
      title={title}
      footer={
        <button type="button" style={primaryButton} onClick={onDone}>
          I saved the secret
        </button>
      }
    >
      <div className="cim-form">
        <p className="cim-empty__desc">
          Copy it now — the server stores only an argon2 hash and will never return it again.
        </p>
        <label className="cim-form__label">
          Client id
          <input readOnly value={clientId} onFocus={(event) => event.target.select()} />
        </label>
        <label className="cim-form__label">
          Client secret
          <textarea
            readOnly
            value={clientSecret}
            onFocus={(event) => event.target.select()}
            style={{ minHeight: 70 }}
          />
        </label>
        <span className="cim-form__hint">
          Exchange it at POST /token (grant_type=client_credentials) for a
          short-lived service token.
        </span>
      </div>
    </Modal>
  );
}

export function ServiceAccountsPage() {
  const current = useCurrentUser();
  const list = useResourceList<ServiceAccount>(
    (params) => client.serviceAccounts.list(params),
    'service-accounts',
    (row, query) =>
      row.name.toLowerCase().includes(query) ||
      row.desc.toLowerCase().includes(query) ||
      row.id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: '', desc: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [issued, setIssued] = useState<{ id: string; secret: string } | undefined>(undefined);
  const [rotating, setRotating] = useState<Record<string, boolean>>({});

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.serviceAccounts.create({
          name: form.name.trim(),
          desc: form.desc.trim() || form.name.trim(),
          // The console is account-isolated: machine identities are
          // created inside the signed-in user's own account.
          account_id: current?.accountId ?? '',
        }),
      );
      // client_secret appears exactly once, on this response.
      setIssued({ id: created.client_id ?? created.id, secret: created.client_secret ?? '' });
      setOpen(false);
      setForm({ name: '', desc: '' });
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
      title="Service Accounts"
      subtitle="Machine identities — secrets rotate via update, shown once"
      columns={[
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/service-accounts/${row.id}`} className="cim-table__id cim-table__id-link">
              {row.id}
            </Link>
          ),
        },
        { header: 'Name', cell: (row) => <span className="cim-table__name">{row.name}</span> },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Credential', cell: (row) => <span className="cim-pill cim-pill--gray">v{row.credential_version}</span> },
        { header: 'Status', cell: (row) => <StatusPill enabled={row.status === 1} /> },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={secondaryButton}
                disabled={rotating[row.id] === true}
                onClick={async () => {
                  if (!window.confirm(`Rotate the secret for ${row.name}? The old one dies immediately.`)) return;
                  setRotating((current) => ({ ...current, [row.id]: true }));
                  try {
                    const rotation = await withAuth(() =>
                      client.serviceAccounts.rotate(row.id, {
                        name: row.name,
                        desc: row.desc,
                        account_id: row.account_id,
                      }),
                    );
                    setIssued({ id: rotation.client_id, secret: rotation.client_secret });
                    list.refresh();
                  } catch (cause) {
                    toast.push('error', cause instanceof Error ? cause.message : String(cause));
                  } finally {
                    setRotating((current) => ({ ...current, [row.id]: false }));
                  }
                }}
              >
                {rotating[row.id] === true ? 'Rotating…' : 'Rotate secret'}
              </button>
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Delete service account ${row.name}?`)) return;
                  try {
                    await withAuth(() => client.serviceAccounts.remove(row.id));
                    toast.push('success', 'Service account deleted.');
                    list.refresh();
                  } catch (cause) {
                    toast.push('error', cause instanceof Error ? cause.message : String(cause));
                  }
                }}
              >
                Delete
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
          <SearchBox label="Service accounts" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create service account
          </button>
        </>
      }
      emptyTitle="No service accounts"
      emptyDescription="Give CI/CD pipelines and internal services a machine identity."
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
      title="Create service account"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-sa"
            style={primaryButton}
            disabled={
              busy || form.name.trim().length === 0 || current?.accountId === undefined
            }
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-sa" className="cim-form" onSubmit={submit}>
        <label className="cim-form__label">
          Name
          <input
            value={form.name}
            onChange={(event) => setForm({ ...form, name: event.target.value })}
            placeholder="e.g. ci-runner"
            required
          />
        </label>
        <label className="cim-form__label">
          Description
          <input
            value={form.desc}
            onChange={(event) => setForm({ ...form, desc: event.target.value })}
            placeholder="optional"
          />
        </label>
        <span className="cim-form__hint">
          Created inside the signed-in user's account ({current?.accountId ?? '…'}).
        </span>
        {error !== undefined && (
          <p className="cim-form__error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Modal>

    {issued !== undefined && (
      <CredentialPanel
        title="Credentials issued"
        clientId={issued.id}
        clientSecret={issued.secret}
        onDone={() => setIssued(undefined)}
      />
    )}
    </>
  );
}

export function ServiceAccountDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [account, setAccount] = useState<ServiceAccount | undefined>(undefined);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<{ id: string; secret: string } | undefined>(undefined);
  const [rotating, setRotating] = useState(false);

  useEffect(() => {
    withAuth(() => client.serviceAccounts.get(id))
      .then((entity) => {
        setAccount(entity);
        setName(entity.name);
        setDesc(entity.desc);
        setEnabled(entity.status === 1);
      })
      .catch((cause: unknown) =>
        setError(cause instanceof Error ? cause.message : String(cause)),
      );
  }, [id]);

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (account === undefined) return;
    setBusy(true);
    try {
      await withAuth(() =>
        client.serviceAccounts.update(account.id, {
          name: name.trim(),
          desc: desc.trim() || name.trim(),
          account_id: account.account_id,
        }),
      );
      toast.push('success', 'Service account updated.');
      setAccount({
        ...account,
        name: name.trim(),
        desc: desc.trim() || name.trim(),
      });
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const rotate = async (): Promise<void> => {
    if (account === undefined) return;
    if (
      !window.confirm(
        `Rotate the secret for ${account.name}? The old credential dies immediately.`,
      )
    ) {
      return;
    }
    setRotating(true);
    try {
      const rotation = await withAuth(() =>
        client.serviceAccounts.rotate(account.id, {
          name: name.trim(),
          desc: desc.trim() || name.trim(),
          account_id: account.account_id,
        }),
      );
      setIssued({ id: rotation.client_id, secret: rotation.client_secret });
      // refresh account to bump credential_version
      withAuth(() => client.serviceAccounts.get(account.id)).then(setAccount).catch(() => undefined);
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setRotating(false);
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;

  if (account === undefined) return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Service account</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{account.id}</dd>
          <dt>Name</dt>
          <dd>{account.name}</dd>
          <dt>Description</dt>
          <dd>{account.desc}</dd>
          <dt>Account</dt>
          <dd className="cim-table__id">{account.account_id}</dd>
          <dt>Credential version</dt>
          <dd>
            <span className="cim-pill cim-pill--gray">v{account.credential_version}</span>
          </dd>
          <dt>Status</dt>
          <dd>
            <StatusPill enabled={account.status === 1} />
          </dd>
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
          <label className="cim-form__label">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(event) => setEnabled(event.target.checked)}
            />
            Enabled (disabled accounts cannot authenticate)
          </label>
          <div className="cim-detail__row" style={{ display: 'flex', gap: 'var(--spacing-sm)' }}>
            <button
              type="submit"
              style={primaryButton}
              disabled={busy || name.trim().length === 0}
            >
              {busy ? 'Saving…' : 'Save changes'}
            </button>
            <button
              type="button"
              style={secondaryButton}
              disabled={rotating}
              onClick={() => {
                void rotate();
              }}
            >
              {rotating ? 'Rotating…' : 'Rotate secret'}
            </button>
          </div>
        </div>
      </form>

      {issued !== undefined && (
        <CredentialPanel
          title="Credentials issued"
          clientId={issued.id}
          clientSecret={issued.secret}
          onDone={() => setIssued(undefined)}
        />
      )}
    </div>
  );
}