import { useState, type FormEvent } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import { useResourceList } from '../hooks/useResourceList';
import { ResourceList } from '../components/ResourceList';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';
import { SearchBox } from '../components/SearchBox';
import { dangerButton, primaryButton, secondaryButton } from '../components/buttons';
import type { AuditEvent, OidcProvider, Revocation } from '@cim/sdk';

export function AuditPage() {
  const [category, setCategory] = useState('');
  const list = useResourceList<AuditEvent>(
    () =>
      client.auditEvents.list({
        limit: 200,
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
    />
    </>
  );
}

export function RevocationsPage() {
  const list = useResourceList<Revocation>(
    () => client.revocations.list({ limit: 200 }),
    'revocations',
    (row, query) => row.token_id.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [tokenId, setTokenId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      // expiration <= now makes the server default to now + 24h.
      const created = await withAuth(() =>
        client.revocations.create({ token_id: tokenId.trim(), expiration: 0 }),
      );
      toast.push('success', `Token ${created.id.slice(0, 12)}… revoked for 24h.`);
      setOpen(false);
      setTokenId('');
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
      title="Revocations"
      subtitle="Token kill switch — add a jti to invalidate it everywhere"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Token (jti)', cell: (row) => <span className="cim-table__id">{row.token_id}</span> },
        {
          header: 'Expires',
          cell: (row) => (
            <span className="cim-table__time">
              {new Date(row.expiration * 1000).toISOString().replace('T', ' ').slice(0, 19)}
            </span>
          ),
        },
        { header: 'Note', cell: (row) => row.desc ?? '—' },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Remove revocation ${row.id}? The token becomes valid again (if unexpired).`)) return;
                  try {
                    await withAuth(() => client.revocations.remove(row.id));
                    toast.push('success', 'Revocation removed.');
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
          <SearchBox label="Revocations" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Revoke token
          </button>
        </>
      }
      emptyTitle="No revocations"
      emptyDescription="Revoke a compromised token by its jti claim."
      onRetry={list.refresh}
    />

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Revoke token"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="revoke-token"
            style={primaryButton}
            disabled={busy || tokenId.trim().length === 0}
          >
            {busy ? 'Revoking…' : 'Revoke'}
          </button>
        </>
      }
    >
      <form id="revoke-token" className="cim-form" onSubmit={submit}>
        <label className="cim-form__label">
          Token id (jti)
          <input
            value={tokenId}
            onChange={(event) => setTokenId(event.target.value)}
            placeholder="the jti claim of the token"
            required
          />
          <span className="cim-form__hint">Default duration: 24 hours.</span>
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

export function FederationPage() {
  const list = useResourceList<OidcProvider>(
    () => client.oidcProviders.list({ limit: 200 }),
    'oidc-providers',
    (row, query) => row.name.toLowerCase().includes(query) || row.issuer.toLowerCase().includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({
    name: '',
    issuer: '',
    roleId: '',
    trustPolicy: '[{"effect":"Allow","subjects":["<.+>"],"actions":["federate"],"resources":["<.+>"]}]',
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
          trust_policy: JSON.parse(form.trustPolicy) as OidcProvider['trust_policy'],
        }),
      );
      toast.push('success', `Provider ${created.id} created.`);
      setOpen(false);
      setForm({ name: '', issuer: '', roleId: '', trustPolicy: '[{"effect":"Allow","subjects":["<.+>"],"actions":["federate"],"resources":["<.+>"]}]' });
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
      title="Federation"
      subtitle="External OIDC providers trusted for jwt-bearer exchange"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        { header: 'Name', cell: (row) => row.name },
        { header: 'Issuer', cell: (row) => <span className="cim-table__desc">{row.issuer}</span> },
        { header: 'Role', cell: (row) => <span className="cim-table__id">{row.role_id}</span> },
        { header: 'Rules', cell: (row) => row.trust_policy.length },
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
      emptyTitle="No federated providers"
      emptyDescription="Trust an external OIDC IdP so CI pipelines can exchange its JWTs for cim sessions."
      onRetry={list.refresh}
    />

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Add OIDC provider"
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
          Trust policy (JSON)
          <textarea
            value={form.trustPolicy}
            onChange={(event) => setForm({ ...form, trustPolicy: event.target.value })}
            rows={6}
          />
          <span className="cim-form__hint">
            Statements evaluated over the assertion claims; issuer match selects the provider.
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
