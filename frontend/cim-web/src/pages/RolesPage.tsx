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
import type { Role, RoleAssignment, RolePolicyBinding } from '@cim/sdk';
import { ScopePill } from '../components/ScopePill';

export function RolesPage() {
  const list = useResourceList<Role>(
    (params) => client.roles.list(params),
    'roles',
    (row, query) =>
      row.name.toLowerCase().includes(query) ||
      row.desc.toLowerCase().includes(query) ||
      row.id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [pending, setPending] = useState<Record<string, boolean>>({});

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
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/roles/${row.id}`} className="cim-table__id cim-table__id-link">
              {row.id}
            </Link>
          ),
        },
        { header: 'Name', cell: (row) => <span className="cim-table__name">{row.name}</span> },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Scope', cell: (row) => <ScopePill accountId={row.account_id} /> },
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
                      `Delete role ${row.name}? Bindings and assignments using it are also detached.`,
                    )
                  ) {
                    return;
                  }
                  setPending((current) => ({ ...current, [row.id]: true }));
                  try {
                    await withAuth(() => client.roles.remove(row.id));
                    toast.push('success', 'Role deleted.');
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
          <SearchBox label="Roles" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create role
          </button>
        </>
      }
      emptyTitle="No roles"
      emptyDescription="Create roles like reader or deployer, then attach policies to them."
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

export function RoleDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [role, setRole] = useState<Role | undefined>(undefined);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [bindings, setBindings] = useState<RolePolicyBinding[]>([]);
  const [assignments, setAssignments] = useState<RoleAssignment[]>([]);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    withAuth(async () => {
      const [entity, bindingsResult, assignmentsResult] = await Promise.all([
        client.roles.get(id),
        client.rolePolicyBindings.list({ role_id: id, limit: 200 }),
        client.roleAssignments.list({ role_id: id, limit: 200 }),
      ]);
      setRole(entity);
      setName(entity.name);
      setDesc(entity.desc);
      setBindings(bindingsResult.data);
      setAssignments(assignmentsResult.data);
      return entity;
    }).catch((cause: unknown) =>
      setError(cause instanceof Error ? cause.message : String(cause)),
    );
  }, [id]);

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (role === undefined) return;
    setBusy(true);
    try {
      await withAuth(() =>
        client.roles.update(role.id, { name: name.trim(), desc: desc.trim() || name.trim() }),
      );
      toast.push('success', 'Role updated.');
      setRole({ ...role, name: name.trim(), desc: desc.trim() || name.trim() });
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;
  if (role === undefined) return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Role</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{role.id}</dd>
          <dt>Name</dt>
          <dd>{role.name}</dd>
          <dt>Description</dt>
          <dd>{role.desc}</dd>
          <dt>Scope</dt>
          <dd>
            <ScopePill accountId={role.account_id} />
          </dd>
          <dt>Created</dt>
          <dd className="cim-table__time">{role.created_at}</dd>
          <dt>Updated</dt>
          <dd className="cim-table__time">{role.updated_at}</dd>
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
        <h2 className="cim-detail__section-title">Bound policies ({bindings.length})</h2>
        {bindings.length === 0 ? (
          <p className="cim-empty__desc">No policies bound to this role yet.</p>
        ) : (
          <table className="cim-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Policy</th>
              </tr>
            </thead>
            <tbody>
              {bindings.map((binding) => (
                <tr key={binding.id}>
                  <td className="cim-table__id">{binding.id}</td>
                  <td>
                    <Link to={`/policies/${binding.policy_id}`}>{binding.policy_id}</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Assignments ({assignments.length})</h2>
        {assignments.length === 0 ? (
          <p className="cim-empty__desc">No principals assigned to this role yet.</p>
        ) : (
          <table className="cim-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Principal type</th>
                <th>Principal</th>
              </tr>
            </thead>
            <tbody>
              {assignments.map((assignment) => (
                <tr key={assignment.id}>
                  <td className="cim-table__id">{assignment.id}</td>
                  <td>
                    <span className="cim-pill cim-pill--blue">{assignment.principal_type}</span>
                  </td>
                  <td className="cim-table__id">{assignment.principal_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}