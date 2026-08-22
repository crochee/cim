import { useState, type FormEvent } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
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
          Exchange it at POST /v1/internal/token (grant_type=client_credentials) for a
          short-lived service token.
        </span>
      </div>
    </Modal>
  );
}

export function ServiceAccountsPage() {
  const list = useResourceList<ServiceAccount>(
    () => client.serviceAccounts.list({ limit: 200 }),
    'service-accounts',
    (row, query) =>
      row.name.toLowerCase().includes(query) ||
      row.desc.toLowerCase().includes(query) ||
      row.id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: '', desc: '', accountId: '' });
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
          account_id: form.accountId.trim(),
        }),
      );
      // client_secret appears exactly once, on this response.
      setIssued({ id: created.client_id ?? created.id, secret: created.client_secret ?? '' });
      setOpen(false);
      setForm({ name: '', desc: '', accountId: '' });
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
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Name', cell: (row) => row.name },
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
            disabled={busy || form.name.trim().length === 0 || form.accountId.trim().length === 0}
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
        <label className="cim-form__label">
          Account id
          <input
            value={form.accountId}
            onChange={(event) => setForm({ ...form, accountId: event.target.value })}
            placeholder="tenant account"
            required
          />
        </label>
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
