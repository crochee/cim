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
import type { Group, GroupUser, User } from '@cim/sdk';

export function GroupsPage() {
  const list = useResourceList<Group>(
    (params) => client.groups.list(params),
    'groups',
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

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.groups.create({ name: name.trim(), desc: desc.trim() || name.trim() }),
      );
      toast.push('success', `Group ${created.id} created.`);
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
      title="Groups"
      subtitle="Batch role assignment for users"
      columns={[
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/groups/${row.id}`} className="cim-table__id cim-table__id-link">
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
                onClick={async () => {
                  if (!window.confirm(`Delete group ${row.name}? Members lose batch role inheritance.`)) return;
                  try {
                    await withAuth(() => client.groups.remove(row.id));
                    toast.push('success', 'Group deleted.');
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
          <SearchBox label="Groups" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create group
          </button>
        </>
      }
      emptyTitle="No groups"
      emptyDescription="Groups let you assign a role to many users at once."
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
      title="Create group"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-group"
            style={primaryButton}
            disabled={busy || name.trim().length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-group" className="cim-form" onSubmit={submit}>
        <label className="cim-form__label">
          Name
          <input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="e.g. engineering"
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

export function GroupDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [group, setGroup] = useState<Group | undefined>(undefined);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [members, setMembers] = useState<GroupUser[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [userId, setUserId] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    withAuth(async () => {
      const [entity, membership] = await Promise.all([
        client.groups.get(id),
        client.groupUsers.list({ group_id: id, limit: 500 }),
      ]);
      setGroup(entity);
      setName(entity.name);
      setDesc(entity.desc);
      setMembers(membership.data);
      return membership.data;
    })
      .then(async (membership) => {
        // Resolve member users for display names; falls back to raw ids
        // when a lookup fails.
        const resolved = await Promise.all(
          membership.map(async (edge) => {
            try {
              return await withAuth(() => client.users.get(edge.user_id));
            } catch {
              return undefined;
            }
          }),
        );
        setUsers(resolved.filter((user): user is User => user !== undefined));
      })
      .catch((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)));
  }, [id]);

  const addMember = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    try {
      await withAuth(() => client.groupUsers.create({ group_id: id, user_id: userId.trim() }));
      toast.push('success', 'Member added.');
      setUserId('');
      const membership = await withAuth(() => client.groupUsers.list({ group_id: id, limit: 500 }));
      setMembers(membership.data);
      const added = await withAuth(() => client.users.get(userId.trim())).catch(() => undefined);
      if (added !== undefined) setUsers((current) => [...current, added]);
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (group === undefined) return;
    setBusy(true);
    try {
      await withAuth(() =>
        client.groups.update(group.id, { name: name.trim(), desc: desc.trim() || name.trim() }),
      );
      toast.push('success', 'Group updated.');
      setGroup({ ...group, name: name.trim(), desc: desc.trim() || name.trim() });
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const removeMember = async (edge: GroupUser): Promise<void> => {
    try {
      await withAuth(() => client.groupUsers.remove(edge.id));
      toast.push('success', 'Member removed.');
      setMembers((current) => current.filter((item) => item.id !== edge.id));
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;
  if (group === undefined) return <div className="cim-empty">Loading…</div>;

  const nameFor = (uid: string): string =>
    users.find((user) => user.id === uid)?.desc ?? uid;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Group</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{group.id}</dd>
          <dt>Name</dt>
          <dd>{group.name}</dd>
          <dt>Description</dt>
          <dd>{group.desc}</dd>
          <dt>Account</dt>
          <dd className="cim-table__id">{group.account_id}</dd>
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
        <h2 className="cim-detail__section-title">Members ({members.length})</h2>
        {members.length > 0 ? (
          <table className="cim-table">
            <thead>
              <tr>
                <th>User</th>
                <th>User id</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {members.map((edge) => (
                <tr key={edge.id}>
                  <td>
                    <Link to={`/users/${edge.user_id}`}>{nameFor(edge.user_id)}</Link>
                  </td>
                  <td className="cim-table__id">{edge.user_id}</td>
                  <td className="cim-table__actions">
                    <button type="button" style={dangerButton} onClick={() => removeMember(edge)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="cim-empty__desc">No members yet.</p>
        )}
        <form className="cim-form" onSubmit={addMember} style={{ marginTop: 12 }}>
          <div className="cim-form__row" style={{ gridTemplateColumns: '1fr auto', alignItems: 'end' }}>
            <label className="cim-form__label">
              Add user by id
              <input
                value={userId}
                onChange={(event) => setUserId(event.target.value)}
                placeholder="user id"
                required
              />
            </label>
            <button type="submit" style={primaryButton} disabled={busy || userId.trim().length === 0}>
              {busy ? 'Adding…' : 'Add'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
