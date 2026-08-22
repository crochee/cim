import { useCallback, useEffect, useMemo, useState } from 'react';
import { withAuth } from '../auth/AuthContext';
import { CimError } from '@cim/sdk';
import type { ListResult } from '@cim/sdk';

interface ResourceListState<T> {
  rows: T[];
  total: number | undefined;
  loading: boolean;
  error: string | undefined;
  query: string;
  setQuery: (query: string) => void;
  refresh: () => void;
  setRows: (updater: (previous: T[]) => T[]) => void;
}

/**
 * Fetch + client-side search for one collection. Server-side pagination
 * stays simple (one page, generous limit) because IAM collections are
 * small; the query filter is local so typing feels instant.
 */
export function useResourceList<T>(
  fetcher: () => Promise<ListResult<T>>,
  /** Unique key per page so the effect refetches on navigation. */
  key: string,
  matches: (row: T, query: string) => boolean,
): ResourceListState<T> {
  const [rows, setRows] = useState<T[]>([]);
  const [total, setTotal] = useState<number | undefined>(undefined);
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
    withAuth(fetcher)
      .then((result) => {
        if (cancelled) return;
        setRows(result.data);
        setTotal(result.total);
        setLoading(false);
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
  }, [key, tick]);

  const setRowsUpdater = useCallback((updater: (previous: T[]) => T[]) => {
    setRows(updater);
  }, []);

  const filtering = query.trim().length > 0;
  const visibleRows = useMemo(
    () => (filtering ? rows.filter((row) => matches(row, query.trim().toLowerCase())) : rows),
    [rows, filtering, query, matches],
  );

  return {
    rows: visibleRows,
    total,
    loading,
    error,
    query,
    setQuery,
    refresh,
    setRows: setRowsUpdater,
  };
}
