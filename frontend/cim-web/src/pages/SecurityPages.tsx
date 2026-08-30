import { useState, type FormEvent } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import type { AuditEvent, OidcProvider, Statement } from '@cim/sdk';

export function AuditPage() {
  const [category, setCategory] = useState('');
  const list = useResourceList<AuditEvent>(
    (params) =>
      client.auditEvents.list({
        ...params,
        ...(category !== '' ? { category } : {}),
      }),
    `audit-${category}`,
    (row, query) =>
      row.subject.includes(query) ||
      row.action.toLowerCase().includes(query) ||
      (row.ip ?? '').includes(query),
  );

  return (
    <>
    <ResourceList
      title="Audit"
      subtitle="Append-only trail — authn, token issuance and every authorization denial"
      columns={[
        { header: 'Time', cell: (row) => <span className="cim-table__time">{row.created_at}</span> },
        { header: 'Category', cell: (row) => <span className="cim-pill cim-pill--blue">{row.category}</span> },
        { header: 'Action', cell: (row) => <span className="cim-table__id">{row.action}</span> },
        { header: 'Subject', cell: (row) => <span className="cim-table__id">{row.subject}</span> },
        { header: 'IP', cell: (row) => row.ip ?? '—' },
        {
          header: 'Detail',
          cell: (row) =>
            row.detail === undefined ? (
              '—'
            ) : (
              <span className="cim-table__desc" title={JSON.stringify(row.detail)}>
                {JSON.stringify(row.detail)}
              </span>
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
          <SearchBox label="Events" value={list.query} onChange={list.setQuery} />
          <select
            aria-label="Category filter"
            value={category}
            onChange={(event) => setCategory(event.target.value)}
            style={{
              font: 'inherit',
              padding: '7px 10px',
              border: '1px solid var(--border-strong)',
              borderRadius: 'var(--radius-md)',
              background: 'var(--bg-secondary)',
            }}
          >
            <option value="">All categories</option>
            <option value="authn">authn</option>
            <option value="token">token</option>
            <option value="authz">authz</option>
            <option value="admin">admin</option>
          </select>
        </>
      }
      emptyTitle="No audit events"
      emptyDescription="Authentication and authorization events will appear here."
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
    </>
  );
}

export function ProvidersPage() {
  const list = useResourceList<OidcProvider>(
    (params) => client.oidcProviders.list(params),
    'oidc-providers',
    (row, query) => row.name.toLowerCase().includes(query) || row.issuer.toLowerCase().includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({
    name: '',
    issuer: '',
    roleId: '',
    statement: '[{"effect":"Allow","subjects":["<.+>"],"actions":["federate"],"resources":["<.+>"]}]',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const created = await withAuth(() =>
        client.oidcProviders.create({
          name: form.name.trim(),
          issuer: form.issuer.trim(),
          role_id: form.roleId.trim(),
          statement: JSON.parse(form.statement) as Statement[],
        }),
      );
      toast.push('success', `Provider ${created.id} created.`);
      setOpen(false);
      setForm({ name: '', issuer: '', roleId: '', statement: '[{"effect":"Allow","subjects":["<.+>"],"actions":["federate"],"resources":["<.+>"]}]' });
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
      title="Providers"
      subtitle="Trust external OIDC IdPs so external workloads can exchange their JWTs for cim sessions."
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Name', cell: (row) => row.name },
        { header: 'Issuer', cell: (row) => <span className="cim-table__desc">{row.issuer}</span> },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Delete provider ${row.name}? Federated sessions stop at next refresh.`)) return;
                  try {
                    await withAuth(() => client.oidcProviders.remove(row.id));
                    toast.push('success', 'Provider deleted.');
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
          <SearchBox label="Providers" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Add provider
          </button>
        </>
      }
      emptyTitle="No providers"
      emptyDescription="Trust an external OIDC IdP so external workloads can exchange its JWTs for cim sessions."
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
      title="Add provider"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-provider"
            style={primaryButton}
            disabled={busy || form.name.length === 0 || form.issuer.length === 0 || form.roleId.length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-provider" className="cim-form" onSubmit={submit}>
        <div className="cim-form__row">
          <label className="cim-form__label">
            Name
            <input
              value={form.name}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              required
            />
          </label>
          <label className="cim-form__label">
            Mapped role id
            <input
              value={form.roleId}
              onChange={(event) => setForm({ ...form, roleId: event.target.value })}
              required
            />
          </label>
        </div>
        <label className="cim-form__label">
          Issuer
          <input
            value={form.issuer}
            onChange={(event) => setForm({ ...form, issuer: event.target.value })}
            placeholder="https://token.actions.githubusercontent.com"
            required
          />
        </label>
        <label className="cim-form__label">
          Policy (JSON)
          <textarea
            value={form.statement}
            onChange={(event) => setForm({ ...form, statement: event.target.value })}
            rows={6}
          />
          <span className="cim-form__hint">
            Statements evaluated over the assertion claims; persisted as a regular policy row bound to the mapped role.
          </span>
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
