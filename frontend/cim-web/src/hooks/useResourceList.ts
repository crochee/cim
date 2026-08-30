import { useCallback, useEffect, useMemo, useState } from 'react';
import { withAuth } from '../auth/AuthContext';
import { CimError } from '@cim/sdk';
import type { ListResult } from '@cim/sdk';

/** Page slice sent to the server: keyset cursor + limit + direction. */
export interface PageParams {
  limit: number;
  /** Opaque cursor from the previous page's `next_cursor`. */
  cursor?: string;
  /** Sort direction; stable for the whole pagination walk. */
  order: 'asc' | 'desc';
}

/** Selectable page sizes (rows per page). */
export const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const;

export const DEFAULT_PAGE_SIZE = 20;

interface ResourceListState<T> {
  rows: T[];
  /** Server-reported total across all pages; undefined while unknown. */
  total: number | undefined;
  /** 1-based index of the currently loaded page. */
  page: number;
  pageSize: number;
  order: 'asc' | 'desc';
  /** A previous page exists (stack non-empty). */
  hasPrev: boolean;
  /** The server returned a next_cursor. */
  hasNext: boolean;
  loading: boolean;
  error: string | undefined;
  query: string;
  setQuery: (query: string) => void;
  goPrev: () => void;
  goNext: () => void;
  setPageSize: (size: number) => void;
  toggleOrder: () => void;
  refresh: () => void;
  setRows: (updater: (previous: T[]) => T[]) => void;
}

/**
 * Cursor-based (keyset) pagination: one server page per collection GET
 * via `limit` + `cursor` + `order`. Forward navigation walks the
 * server's `next_cursor`; backward navigation replays the cursor stack,
 * so no offset arithmetic ever crosses the wire. The local search
 * filter applies to the loaded page only.
 */
export function useResourceList<T>(
  fetcher: (params: PageParams) => Promise<ListResult<T>>,
  /** Unique key per page so the effect refetches on navigation. */
  key: string,
  matches: (row: T, query: string) => boolean,
): ResourceListState<T> {
  const [rows, setRows] = useState<T[]>([]);
  const [total, setTotal] = useState<number | undefined>(undefined);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [order, setOrder] = useState<'asc' | 'desc'>('desc');
  /** Cursor used to fetch each visited page, oldest first. */
  const [stack, setStack] = useState<{ cursor?: string }[]>([]);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | undefined>(undefined);
  const [query, setQuery] = useState('');
  const [tick, setTick] = useState(0);

  const refresh = useCallback(() => {
    setTick((value) => value + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(undefined);
    const cursor = stack.length > 0 ? stack[stack.length - 1].cursor : undefined;
    withAuth(() => fetcher({ limit: pageSize, cursor, order }))
      .then((result) => {
        if (cancelled) return;
        setRows(result.data);
        setTotal(result.total);
        setNextCursor(result.next_cursor);
        setLoading(false);
        // Rows were deleted off the last page since the last fetch:
        // step back instead of sitting on an empty page.
        if (result.data.length === 0 && stack.length > 0) {
          setStack((current) => current.slice(0, -1));
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setError(cause instanceof CimError ? cause.message : String(cause));
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // `key` participates so navigating between pages refetches; the
    // fetcher itself is recreated each render by design.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick, pageSize, order, stack]);

  const setRowsUpdater = useCallback((updater: (previous: T[]) => T[]) => {
    setRows(updater);
  }, []);

  const goNext = useCallback(() => {
    // `loading` guard: two fast clicks would push the same cursor
    // twice and replay the same page.
    if (nextCursor === undefined || loading) return;
    setStack((current) => [...current, { cursor: nextCursor }]);
  }, [nextCursor, loading]);

  const goPrev = useCallback(() => {
    setStack((current) => (current.length > 0 ? current.slice(0, -1) : current));
  }, []);

  const changePageSize = useCallback((size: number) => {
    setPageSize(size);
    setStack([]);
    setNextCursor(undefined);
  }, []);

  const toggleOrder = useCallback(() => {
    setOrder((current) => (current === 'desc' ? 'asc' : 'desc'));
    setStack([]);
    setNextCursor(undefined);
  }, []);

  const filtering = query.trim().length > 0;
  const visibleRows = useMemo(
    () => (filtering ? rows.filter((row) => matches(row, query.trim().toLowerCase())) : rows),
    [rows, filtering, query, matches],
  );

  return {
    rows: visibleRows,
    total,
    page: stack.length + 1,
    pageSize,
    order,
    hasPrev: stack.length > 0,
    hasNext: nextCursor !== undefined,
    loading,
    error,
    query,
    setQuery,
    goPrev,
    goNext,
    setPageSize: changePageSize,
    toggleOrder,
    refresh,
    setRows: setRowsUpdater,
  };
}
