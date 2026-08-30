import type { ReactNode } from 'react';
import { PAGE_SIZE_OPTIONS } from '../hooks/useResourceList';

export interface Column<T> {
  header: string;
  /** Cell renderer; defaults to a plain text cell. */
  cell: (row: T) => ReactNode;
}

/** Cursor-pagination state, wired from `useResourceList`. */
export interface PaginationProps {
  total: number | undefined;
  /** 1-based index of the currently loaded page. */
  page: number;
  pageSize: number;
  order: 'asc' | 'desc';
  hasPrev: boolean;
  hasNext: boolean;
  onPrev: () => void;
  onNext: () => void;
  onPageSizeChange: (size: number) => void;
  onOrderChange: () => void;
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
  /** Shows the pager when the server reports a non-empty collection. */
  pagination?: PaginationProps;
}

/** Shared list scaffold: toolbar, table, pager, skeleton, empty and error states. */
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
    pagination,
  } = props;

  return (
    <div className="cim-resource-list">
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

      {pagination !== undefined &&
        pagination.total !== undefined &&
        pagination.total > 0 && (
          <div className="cim-pagination">
            <span className="cim-pagination__info">
              {(() => {
                // Cursor pages have no page count; the range is
                // inferred from the visited-page index and total.
                const first =
                  (pagination.page - 1) * pagination.pageSize + 1;
                const clampedFirst =
                  first > pagination.total ? pagination.total : first;
                const last = Math.min(
                  pagination.page * pagination.pageSize,
                  pagination.total,
                );
                return `${clampedFirst}–${last} of ${pagination.total}`;
              })()}
            </span>
            <div className="cim-pagination__controls">
              <button
                type="button"
                className="cim-pagination__button"
                disabled={!pagination.hasPrev}
                onClick={pagination.onPrev}
                aria-label="Previous page"
              >
                ‹
              </button>
              <button
                type="button"
                className="cim-pagination__button"
                disabled={!pagination.hasNext}
                onClick={pagination.onNext}
                aria-label="Next page"
              >
                ›
              </button>
              <button
                type="button"
                className="cim-pagination__button"
                onClick={pagination.onOrderChange}
                aria-pressed={pagination.order === 'asc'}
                title={`Sorted by id ${pagination.order === 'desc' ? 'descending' : 'ascending'}`}
              >
                {pagination.order === 'desc' ? 'Newest first ↓' : 'Oldest first ↑'}
              </button>
              <label className="cim-pagination__size">
                <span className="cim-pagination__size-label">Rows per page</span>
                <select
                  aria-label="Rows per page"
                  value={pagination.pageSize}
                  onChange={(event) => pagination.onPageSizeChange(Number(event.target.value))}
                >
                  {PAGE_SIZE_OPTIONS.map((size) => (
                    <option key={size} value={size}>
                      {size}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </div>
        )}
    </div>
  );
}
