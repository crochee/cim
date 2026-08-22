import { useState, type FormEvent } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { primaryButton, secondaryButton } from '../components/buttons';
import type { Account } from '@cim/sdk';

export function AccountsPage() {
  const list = useResourceList<Account>(
    () => client.accounts.list({ limit: 200 }),
    'accounts',
    (row, query) =>
      row.name.toLowerCase().includes(query) || row.id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [parentId, setParentId] = useState('');
  const [withAdmin, setWithAdmin] = useState(false);
  const [adminDesc, setAdminDesc] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.accounts.create({
          name: name.trim(),
          desc: desc.trim() || name.trim(),
          ...(parentId.trim() !== '' ? { parent_id: parentId.trim() } : {}),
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
      toast.push('success', `Account ${created.id} created${created.admin_id !== undefined ? ` with admin ${created.admin_id}` : ''}.`);
      setOpen(false);
      setName('');
      setDesc('');
      setParentId('');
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
      subtitle="Tenant containers — hierarchical, isolation boundary"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Name', cell: (row) => row.name },
        { header: 'Parent', cell: (row) => row.parent_id ?? <span className="cim-pill cim-pill--blue">root</span> },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Created', cell: (row) => <span className="cim-table__time">{row.created_at}</span> },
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
            Parent account id
            <input
              value={parentId}
              onChange={(event) => setParentId(event.target.value)}
              placeholder="empty for a root account"
            />
          </label>
        </div>
        <label className="cim-form__label">
          Description
          <input
            value={desc}
            onChange={(event) => setDesc(event.target.value)}
            placeholder="optional"
          />
        </label>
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
    </>
  );
}
