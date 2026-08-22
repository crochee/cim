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
import type { Policy, Statement } from '@cim/sdk';

const DEFAULT_STATEMENTS: Statement[] = [
  {
    effect: 'Allow',
    subjects: ['<.+>'],
    actions: ['get', 'list'],
    resources: ['<crn:iam:user.*>'],
  },
];

const STATEMENTS_HINT = `JSON array. Entries wrapped as <...> are regex; effect is Allow or Deny.`;

export function PoliciesPage() {
  const list = useResourceList<Policy>(
    () => client.policies.list({ limit: 200 }),
    'policies',
    (row, query) => row.desc.toLowerCase().includes(query) || row.version.includes(query),
  );
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [desc, setDesc] = useState('');
  const [version, setVersion] = useState('v1');
  const [statements, setStatements] = useState(JSON.stringify(DEFAULT_STATEMENTS, null, 2));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const parsed = JSON.parse(statements) as Statement[];
      if (!Array.isArray(parsed)) throw new Error('statements must be a JSON array');
      const created = await withAuth(() =>
        client.policies.create({ desc: desc.trim(), version: version.trim(), statement: parsed }),
      );
      toast.push('success', `Policy ${created.id} created.`);
      setOpen(false);
      setDesc('');
      setVersion('v1');
      setStatements(JSON.stringify(DEFAULT_STATEMENTS, null, 2));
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
      title="Policies"
      subtitle="Ordered statements — RBAC skeleton, ABAC soul"
      columns={[
        { header: 'ID', cell: (row) => <span className="cim-table__id">{row.id}</span> },
        {
          header: 'Description',
          cell: (row) => (
            <Link to={`/policies/${row.id}`} style={{ color: 'inherit', fontWeight: 500 }}>
              {row.desc}
            </Link>
          ),
        },
        { header: 'Version', cell: (row) => <span className="cim-pill cim-pill--blue">{row.version}</span> },
        { header: 'Scope', cell: (row) => (row.account_id === null ? <span className="cim-pill cim-pill--yellow">global</span> : <span className="cim-table__id">{row.account_id}</span>) },
        { header: 'Statements', cell: (row) => row.statement.length },
        {
          header: '',
          cell: (row) => (
            <div className="cim-table__actions">
              <button
                type="button"
                style={dangerButton}
                onClick={async () => {
                  if (!window.confirm(`Delete policy ${row.desc}?`)) return;
                  try {
                    await withAuth(() => client.policies.remove(row.id));
                    toast.push('success', 'Policy deleted.');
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
          <SearchBox label="Policies" value={list.query} onChange={list.setQuery} />
          <button type="button" style={primaryButton} onClick={() => setOpen(true)}>
            + Create policy
          </button>
        </>
      }
      emptyTitle="No policies"
      emptyDescription="Policies hold Allow/Deny statements and attach to roles."
      onRetry={list.refresh}
    />

    <Modal
      open={open}
      onClose={() => setOpen(false)}
      title="Create policy"
      footer={
        <>
          <button type="button" style={secondaryButton} onClick={() => setOpen(false)}>
            Cancel
          </button>
          <button
            type="submit"
            form="create-policy"
            style={primaryButton}
            disabled={busy || desc.trim().length === 0}
          >
            {busy ? 'Creating…' : 'Create'}
          </button>
        </>
      }
    >
      <form id="create-policy" className="cim-form" onSubmit={submit}>
        <div className="cim-form__row">
          <label className="cim-form__label">
            Description
            <input
              value={desc}
              onChange={(event) => setDesc(event.target.value)}
              placeholder="e.g. read-only access"
              required
            />
          </label>
          <label className="cim-form__label">
            Version
            <input value={version} onChange={(event) => setVersion(event.target.value)} required />
          </label>
        </div>
        <label className="cim-form__label">
          Statements (JSON)
          <textarea
            value={statements}
            onChange={(event) => setStatements(event.target.value)}
            rows={10}
            required
          />
          <span className="cim-form__hint">{STATEMENTS_HINT}</span>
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

export function PolicyDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [policy, setPolicy] = useState<Policy | undefined>(undefined);
  const [desc, setDesc] = useState('');
  const [version, setVersion] = useState('');
  const [statements, setStatements] = useState('');
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    withAuth(() => client.policies.get(id))
      .then((entity) => {
        setPolicy(entity);
        setDesc(entity.desc);
        setVersion(entity.version);
        setStatements(JSON.stringify(entity.statement, null, 2));
      })
      .catch((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)));
  }, [id]);

  const save = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (policy === undefined) return;
    setBusy(true);
    try {
      const parsed = JSON.parse(statements) as Statement[];
      await withAuth(() =>
        client.policies.update(policy.id, { desc, version, statement: parsed }),
      );
      toast.push('success', 'Policy updated.');
    } catch (cause) {
      toast.push('error', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  if (error !== undefined) return <div className="cim-error">{error}</div>;
  if (policy === undefined) return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Policy</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{policy.id}</dd>
          <dt>Scope</dt>
          <dd>{policy.account_id === null ? 'global' : policy.account_id}</dd>
          <dt>Created</dt>
          <dd className="cim-table__time">{policy.created_at}</dd>
        </dl>
      </div>
      <form className="cim-detail__section" onSubmit={save}>
        <h2 className="cim-detail__section-title">Edit</h2>
        <div className="cim-form">
          <div className="cim-form__row">
            <label className="cim-form__label">
              Description
              <input value={desc} onChange={(event) => setDesc(event.target.value)} required />
            </label>
            <label className="cim-form__label">
              Version
              <input value={version} onChange={(event) => setVersion(event.target.value)} required />
            </label>
          </div>
          <label className="cim-form__label">
            Statements (JSON)
            <textarea
              value={statements}
              onChange={(event) => setStatements(event.target.value)}
              rows={12}
            />
            <span className="cim-form__hint">{STATEMENTS_HINT}</span>
          </label>
          <div>
            <button type="submit" style={primaryButton} disabled={busy}>
              {busy ? 'Saving…' : 'Save changes'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
