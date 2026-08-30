import type { JSX } from 'react';
import { useEffect, useMemo, useState, type FormEvent } from 'react';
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
import { ScopePill } from '../components/ScopePill';

const DEFAULT_STATEMENTS: Statement[] = [
  {
    effect: 'Allow',
    subjects: ['<.+>'],
    actions: ['get', 'list'],
    resources: ['<crn:iam:user.*>'],
  },
];

const STATEMENTS_HINT = `JSON array. Entries wrapped as <...> are regex; effect is Allow or Deny.`;

/** Aggregate the policy's resource surface into one chip list. */
function summarizeStatements(statements: Statement[]): {
  effects: string[];
  resources: string[];
  actions: string[];
  subjects: string[];
} {
  const effects = new Set<string>();
  const resources = new Set<string>();
  const actions = new Set<string>();
  const subjects = new Set<string>();
  for (const stmt of statements) {
    effects.add(stmt.effect);
    for (const r of stmt.resources) resources.add(r);
    for (const a of stmt.actions) actions.add(a);
    for (const s of stmt.subjects) subjects.add(s);
  }
  return {
    effects: Array.from(effects),
    resources: Array.from(resources),
    actions: Array.from(actions),
    subjects: Array.from(subjects),
  };
}

/** Render a short chip list with overflow "+N more". */
function ChipList({
  values,
  variant,
  limit = 3,
}: {
  values: string[];
  variant: 'blue' | 'gray' | 'green' | 'red' | 'yellow';
  limit?: number;
}): JSX.Element {
  if (values.length === 0) return <span className="cim-table__time">—</span>;
  const shown = values.slice(0, limit);
  const overflow = values.length - shown.length;
  return (
    <span className="cim-chip-list">
      {shown.map((value, index) => (
        <span key={`${value}-${index}`} className={`cim-pill cim-pill--${variant}`}>
          {value}
        </span>
      ))}
      {overflow > 0 && <span className="cim-pill cim-pill--gray">+{overflow} more</span>}
    </span>
  );
}

/** Full statement card: effect + subjects/actions/resources as chips. */
function StatementCard({ statement, index }: { statement: Statement; index: number }): JSX.Element {
  const variant = statement.effect === 'Allow' ? 'green' : 'red';
  return (
    <div className="cim-statement">
      <div className="cim-statement__head">
        <span className="cim-statement__index">#{index + 1}</span>
        <span className={`cim-pill cim-pill--${variant}`}>{statement.effect}</span>
      </div>
      <dl className="cim-kv cim-kv--inline">
        <dt>Subjects</dt>
        <dd>
          <ChipList values={statement.subjects} variant="gray" limit={6} />
        </dd>
        <dt>Actions</dt>
        <dd>
          <ChipList values={statement.actions} variant="blue" limit={6} />
        </dd>
        <dt>Resources</dt>
        <dd>
          <ChipList values={statement.resources} variant="yellow" limit={6} />
        </dd>
      </dl>
    </div>
  );
}

export function PoliciesPage() {
  const list = useResourceList<Policy>(
    (params) => client.policies.list(params),
    'policies',
    (row, query) => {
      const summary = summarizeStatements(row.statement);
      const haystack = [
        row.desc,
        row.version,
        ...summary.subjects,
        ...summary.actions,
        ...summary.resources,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    },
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
      subtitle="Allow/Deny statements — see which subjects act on which resources across every account"
      columns={[
        {
          header: 'ID',
          cell: (row) => (
            <Link to={`/policies/${row.id}`} className="cim-table__id cim-table__id-link">
              {row.id}
            </Link>
          ),
        },
        { header: 'Description', cell: (row) => <span className="cim-table__desc">{row.desc}</span> },
        { header: 'Version', cell: (row) => <span className="cim-pill cim-pill--blue">{row.version}</span> },
        { header: 'Scope', cell: (row) => <ScopePill accountId={row.account_id} /> },
        {
          header: 'Effect',
          cell: (row) => (
            <ChipList values={summarizeStatements(row.statement).effects} variant="gray" />
          ),
        },
        {
          header: 'Resources',
          cell: (row) => (
            <ChipList
              values={summarizeStatements(row.statement).resources}
              variant="yellow"
              limit={2}
            />
          ),
        },
        {
          header: 'Actions',
          cell: (row) => (
            <ChipList values={summarizeStatements(row.statement).actions} variant="blue" limit={3} />
          ),
        },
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

  const summary = useMemo(
    () => (policy === undefined ? undefined : summarizeStatements(policy.statement)),
    [policy],
  );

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
  if (policy === undefined || summary === undefined)
    return <div className="cim-empty">Loading…</div>;

  return (
    <div className="cim-detail">
      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Policy</h2>
        <dl className="cim-kv">
          <dt>ID</dt>
          <dd className="cim-table__id">{policy.id}</dd>
          <dt>Scope</dt>
          <dd>
            <ScopePill accountId={policy.account_id} />
          </dd>
          <dt>Version</dt>
          <dd>{policy.version}</dd>
          <dt>Created</dt>
          <dd className="cim-table__time">{policy.created_at}</dd>
        </dl>
      </div>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Resource surface</h2>
        <p className="cim-detail__hint">
          Aggregated subjects, actions and resources across every statement in this policy.
        </p>
        <dl className="cim-kv cim-kv--inline">
          <dt>Subjects</dt>
          <dd>
            <ChipList values={summary.subjects} variant="gray" />
          </dd>
          <dt>Actions</dt>
          <dd>
            <ChipList values={summary.actions} variant="blue" />
          </dd>
          <dt>Resources</dt>
          <dd>
            <ChipList values={summary.resources} variant="yellow" />
          </dd>
        </dl>
      </div>

      <div className="cim-detail__section">
        <h2 className="cim-detail__section-title">Statements ({policy.statement.length})</h2>
        <div className="cim-statement-list">
          {policy.statement.map((statement, index) => (
            <StatementCard key={index} statement={statement} index={index} />
          ))}
        </div>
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