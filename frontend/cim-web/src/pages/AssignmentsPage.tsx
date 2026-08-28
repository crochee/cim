import type { JSX } from 'react';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { client } from '../sdk';

import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import type { PrincipalType, RoleAssignment, RolePolicyBinding } from '@cim/sdk';

const PRINCIPAL_TYPES: PrincipalType[] = ['User', 'Group', 'ServiceAccount', 'OidcProvider'];

/**
 * Map a principal type onto its scope:
 *  - OidcProvider ↦ global (federated IdPs bind globally)
 *  - User / Group / ServiceAccount ↦ per-account (their account_id comes from the principal)
 */
function scopeForPrincipal(type: PrincipalType): 'global' | 'account' {
  return type === 'OidcProvider' ? 'global' : 'account';
}

function PrincipalTypePill({ type }: { type: PrincipalType }): JSX.Element {
  return (
    <span className={`cim-pill cim-pill--${scopeForPrincipal(type) === 'global' ? 'yellow' : 'blue'}`}>
      {type}
    </span>
  );
}

function ScopePill({ scope }: { scope: 'global' | 'account' }): JSX.Element {
  return scope === 'global' ? (
    <span className="cim-pill cim-pill--yellow">global</span>
  ) : (
    <span className="cim-pill cim-pill--gray">account</span>
  );
}

export function AssignmentsPage() {
  const [tab, setTab] = useState<'roles' | 'policies'>('roles');

  return (
    <div>
      <div className="cim-page__header">
        <div>
          <h1 className="cim-page__title">Assignments</h1>
          <p className="cim-page__subtitle">
            Who gets which role, and which policy backs each role — global federation vs. own-account principals
          </p>
        </div>
      </div>
      <div className="cim-toolbar" role="tablist" aria-label="Assignment kind">
        <button
          type="button"
          aria-selected={tab === 'roles'}
          role="tab"
          style={tab === 'roles' ? tabActive : tabIdle}
          onClick={() => setTab('roles')}
        >
          Role assignments
        </button>
        <button
          type="button"
          aria-selected={tab === 'policies'}
          role="tab"
          style={tab === 'policies' ? tabActive : tabIdle}
          onClick={() => setTab('policies')}
        >
          Policy bindings
        </button>
      </div>
      {tab === 'roles' ? <RoleAssignments /> : <PolicyBindings />}
    </div>
  );
}

const tabActive = {
  ...primaryButton,
  borderBottom: '2px solid var(--accent-primary)',
  borderRadius: 'var(--radius-md) var(--radius-md) 0 0',
} as const;

const tabIdle = {
  ...secondaryButton,
  borderBottom: '2px solid transparent',
  borderRadius: 'var(--radius-md) var(--radius-md) 0 0',
} as const;

function RoleAssignments() {
  const list = useResourceList<RoleAssignment>(
    () => client.roleAssignments.list({ limit: 500 }),
    'role-assignments',
    (row, query) =>
      row.role_id.includes(query) ||
      row.principal_id.includes(query) ||
      row.principal_type.toLowerCase().includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<{ roleId: string; principalId: string; type: PrincipalType }>({
    roleId: '',
    principalId: '',
    type: 'User',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.roleAssignments.assign(form.roleId, form.type, form.principalId),
      );
      toast.push('success', `Assignment ${created.id} created.`);
      setOpen(false);
      setForm({ roleId: '', principalId: '', type: 'User' });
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
        title=""
        subtitle="Role → principal; OidcProvider bindings are global, User/Group/ServiceAccount are account-scoped."
        columns={[
          { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
          { header: 'Scope', cell: (row) => <ScopePill scope={scopeForPrincipal(row.principal_type)} /> },
          {
            header: 'Role',
            cell: (row) => (
              <Link to={`/roles/${row.role_id}`} className="cim-table__id cim-table__id-link">
                {row.role_id}
              </Link>
            ),
          },
          {
            header: 'Principal type',
            cell: (row) => <PrincipalTypePill type={row.principal_type} />,
          },
          { header: 'Principal', cell: (row) => <span className="cim-table__id">{row.principal_id}</span> },
          {
            header: '',
            cell: (row) => (
              <div className="cim-table__actions">
                <button
                  type="button"
                  style={dangerButton}
                  onClick={async () => {
                    if (!window.confirm(`Remove assignment ${row.id}?`)) return;
                    try {
                      await withAuth(() => client.roleAssignments.remove(row.id));
                      toast.push('success', 'Assignment removed.');
                      list.refresh();
                    } catch (cause) {
                      toast.push('error', cause instanceof Error ? cause.message : String(cause));
                    }
                  }}
                >
                  Remove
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
            <SearchBox label="Assignments" value={list.query} onChange={list.setQuery} />
            <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
              + Assign role
            </button>
          </>
        }
        emptyTitle="No role assignments"
        emptyDescription="Assign roles to users, groups, service accounts or OIDC providers."
        onRetry={list.refresh}
      />

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Assign role"
        footer={
          <>
            <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
              Cancel
            </button>
            <button
              type="submit"
              form="assign-role"
              style={primaryButton}
              disabled={busy || form.roleId.length === 0 || form.principalId.length === 0}
            >
              {busy ? 'Assigning…' : 'Assign'}
            </button>
          </>
        }
      >
        <form id="assign-role" className="cim-form" onSubmit={submit}>
          <label className="cim-form__label">
            Role id
            <input
              value={form.roleId}
              onChange={(event) => setForm({ ...form, roleId: event.target.value })}
              required
            />
          </label>
          <div className="cim-form__row">
            <label className="cim-form__label">
              Principal type
              <select
                value={form.type}
                onChange={(event) => setForm({ ...form, type: event.target.value as PrincipalType })}
              >
                {PRINCIPAL_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {type} ({scopeForPrincipal(type)})
                  </option>
                ))}
              </select>
            </label>
            <label className="cim-form__label">
              Principal id
              <input
                value={form.principalId}
                onChange={(event) => setForm({ ...form, principalId: event.target.value })}
                required
              />
            </label>
          </div>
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

function PolicyBindings() {
  const list = useResourceList<RolePolicyBinding>(
    () => client.rolePolicyBindings.list({ limit: 500 }),
    'role-policy-bindings',
    (row, query) =>
      row.policy_id.includes(query) ||
      row.role_id.includes(query) ||
      row.account_id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [policyId, setPolicyId] = useState('');
  const [roleId, setRoleId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() => client.rolePolicyBindings.bind(roleId, policyId));
      toast.push('success', `Binding ${created.id} created.`);
      setOpen(false);
      setPolicyId('');
      setRoleId('');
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
        title=""
        subtitle="Role ↔ policy; the binding's account_id is where it lives."
        columns={[
          { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
          {
            header: 'Account (scope)',
            cell: (row) => <span className="cim-table__id">{row.account_id}</span>,
          },
          {
            header: 'Role',
            cell: (row) => (
              <Link to={`/roles/${row.role_id}`} className="cim-table__id cim-table__id-link">
                {row.role_id}
              </Link>
            ),
          },
          {
            header: 'Policy',
            cell: (row) => (
              <Link to={`/policies/${row.policy_id}`} className="cim-table__id cim-table__id-link">
                {row.policy_id}
              </Link>
            ),
          },
          {
            header: 'Condition',
            cell: (row) =>
              row.condition === undefined ? (
                <span className="cim-table__time">—</span>
              ) : (
                <span className="cim-table__desc">{JSON.stringify(row.condition)}</span>
              ),
          },
          {
            header: '',
            cell: (row) => (
              <div className="cim-table__actions">
                <button
                  type="button"
                  style={dangerButton}
                  onClick={async () => {
                    if (!window.confirm(`Detach binding ${row.id}?`)) return;
                    try {
                      await withAuth(() => client.rolePolicyBindings.remove(row.id));
                      toast.push('success', 'Binding removed.');
                      list.refresh();
                    } catch (cause) {
                      toast.push('error', cause instanceof Error ? cause.message : String(cause));
                    }
                  }}
                >
                  Detach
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
            <SearchBox label="Bindings" value={list.query} onChange={list.setQuery} />
            <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
              + Attach policy
            </button>
          </>
        }
        emptyTitle="No policy bindings"
        emptyDescription="Bind policies to roles so assigned principals inherit their statements."
        onRetry={list.refresh}
      />

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Attach policy to role"
        footer={
          <>
            <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
              Cancel
            </button>
            <button
              type="submit"
              form="attach-policy"
              style={primaryButton}
              disabled={busy || policyId.length === 0 || roleId.length === 0}
            >
              {busy ? 'Attaching…' : 'Attach'}
            </button>
          </>
        }
      >
        <form id="attach-policy" className="cim-form" onSubmit={submit}>
          <div className="cim-form__row">
            <label className="cim-form__label">
              Policy id
              <input value={policyId} onChange={(event) => setPolicyId(event.target.value)} required />
            </label>
            <label className="cim-form__label">
              Role id
              <input value={roleId} onChange={(event) => setRoleId(event.target.value)} required />
            </label>
          </div>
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