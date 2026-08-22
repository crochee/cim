import { useState, type FormEvent } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import type { Role } from '@cim/sdk';

export function RolesPage() {
  const list = useResourceList<Role>(
    () => client.roles.list({ limit: 200 }),
    'roles',
    (row, query) => row.name.toLowerCase().includes(query) || row.desc.toLowerCase().includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.roles.create({ name: name.trim(), desc: desc.trim() || name.trim() }),
      );
      toast.push('success', `Role ${created.id} created.`);
      setOpen(false);
      setName('');
      setDesc('');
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
      title="Roles"
      subtitle="The unit principals are assigned — permissions attach via policies"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Name', cell: (row) => row.name },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Account', cell: (row) => <span className="cim-table__id">{row.account_id}</span> },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Delete role ${row.name}?`)) return;
                  try {
                    await withAuth(() => client.roles.remove(row.id));
                    toast.push('success', 'Role deleted.');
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
          <SearchBox label="Roles" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create role
          </button>
        </>
      }
      emptyTitle="No roles"
      emptyDescription="Create roles like reader or deployer, then attach policies to them."
      onRetry={list.refresh}
    />

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Create role"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-role"
            style={primaryButton}
            disabled={busy || name.trim().length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-role" className="cim-form" onSubmit={submit}>
        <label className="cim-form__label">
          Name
          <input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="e.g. reader"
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
