import type { ReactNode } from 'react';

export interface Column<T> {
  header: string;
  /** Cell renderer; defaults to a plain text cell. */
  cell: (row: T) => ReactNode;
}

export interface ResourceListProps<T> {
  title: string;
  subtitle?: string;
  columns: Column<T>[];
  rows: T[];
  rowId: (row: T) => string;
  loading: boolean;
  error: string | undefined;
  /** Search query already applied by the caller. */
  filtering: boolean;
  /** Toolbar slot: search box lives here. */
  toolbar?: ReactNode;
  emptyTitle: string;
  emptyDescription: string;
  onRetry?: () => void;
}

/** Shared list scaffold: toolbar, table, skeleton, empty and error states. */
export function ResourceList<T>(props: ResourceListProps<T>) {
  const {
    title,
    subtitle,
    columns,
    rows,
    rowId,
    loading,
    error,
    filtering,
    toolbar,
    emptyTitle,
    emptyDescription,
    onRetry,
  } = props;

  return (
    <div>
      <div className="cim-page__header">
        <div>
          <h1 className="cim-page__title">{title}</h1>
          {subtitle !== undefined && <p className="cim-page__subtitle">{subtitle}</p>}
        </div>
      </div>

      {toolbar !== undefined && <div className="cim-toolbar">{toolbar}</div>}

      {error !== undefined && (
        <div className="cim-error" role="alert">
          {error}
          {onRetry !== undefined && (
            <>
              {' '}
              <button
                type="button"
                className="cim-link-button"
                onClick={onRetry}
                style={{
                  border: 'none',
                  background: 'none',
                  color: 'var(--accent-red)',
                  textDecoration: 'underline',
                  cursor: 'pointer',
                  font: 'inherit',
                  padding: 0,
                }}
              >
                Retry
              </button>
            </>
          )}
        </div>
      )}

      {loading && rows.length === 0 ? (
        <div className="cim-table-wrap">
          {[0, 1, 2].map((index) => (
            <div key={index} className="cim-skeleton-row">
              <div className="cim-skeleton-bar" style={{ width: '120px' }} />
              <div className="cim-skeleton-bar" style={{ flex: 1 }} />
              <div className="cim-skeleton-bar" style={{ width: '90px' }} />
            </div>
          ))}
        </div>
      ) : rows.length === 0 && error === undefined ? (
        <div className="cim-empty">
          <p className="cim-empty__title">
            {filtering ? 'Nothing matches your search' : emptyTitle}
          </p>
          <p className="cim-empty__desc">
            {filtering ? 'Try a different query or clear the search.' : emptyDescription}
          </p>
        </div>
      ) : rows.length > 0 ? (
        <div className="cim-table-wrap">
          <table className="cim-table">
            <thead>
              <tr>
                {columns.map((column) => (
                  <th key={column.header}>{column.header}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={rowId(row)}>
                  {columns.map((column) => (
                    <td key={column.header}>{column.cell(row)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
