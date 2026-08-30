import {
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent,
  type JSX,
} from 'react';
import { withAuth } from '../auth/AuthContext';

/** One selectable resource: the id is what gets submitted, the name is what is shown. */
export interface PickerOption {
  id: string;
  name: string;
}

/** At most one picker dropdown may be open at a time: opening one
 * dismisses whichever was open before (moving to another input hides
 * the previous list). Module scope because pickers live in separate
 * components (modals, forms) with no shared ancestor. */
let dismissOpenPicker: (() => void) | null = null;

export interface ResourcePickerProps {
  value: string;
  onChange: (value: string) => void;
  options: PickerOption[];
  loading?: boolean;
  placeholder?: string;
  ariaLabel: string;
}

/**
 * Combobox over a resource collection: focus/click opens a dropdown
 * that shows only names, typing filters by name (or id), picking
 * commits the id into `value` while the input keeps showing the name.
 * Free text is passed through untouched, so pasting a raw id still
 * works.
 */
export function ResourcePicker({
  value,
  onChange,
  options,
  loading = false,
  placeholder,
  ariaLabel,
}: ResourcePickerProps): JSX.Element {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  /** The picked option: the input shows its name while the id is committed. */
  const [picked, setPicked] = useState<PickerOption | undefined>(undefined);
  const [highlight, setHighlight] = useState(-1);
  const inputRef = useRef<HTMLInputElement | null>(null);
  /** Pointer inside the wrapper (input or open list): the modal blurs
   * the input on mouseout, which would close the list before the user
   * can move onto an option — suppress that while the pointer is here. */
  const mouseInsideRef = useRef(false);
  const listId = useId();

  // The parent may reset `value` (modal close/reset): drop the stale
  // displayed name so the input stops pretending a pick still stands.
  useEffect(() => {
    if (picked !== undefined && value !== picked.id) setPicked(undefined);
  }, [value, picked]);

  const normalized = query.trim().toLowerCase();
  const filtered = options.filter(
    (option) =>
      normalized.length === 0 ||
      option.name.toLowerCase().includes(normalized) ||
      option.id.includes(normalized),
  );

  const shownText = picked?.name ?? query;

  const close = (): void => {
    setOpen(false);
    setHighlight(-1);
  };

  const closeRef = useRef(close);
  closeRef.current = close;

  // Register this picker as the single open dropdown; dismiss the
  // previous one first. Cleanup releases the slot when this picker
  // closes or unmounts.
  useEffect(() => {
    if (!open) return;
    dismissOpenPicker?.();
    const dismiss = (): void => closeRef.current();
    dismissOpenPicker = dismiss;
    return () => {
      if (dismissOpenPicker === dismiss) dismissOpenPicker = null;
    };
  }, [open]);

  const pick = (option: PickerOption): void => {
    onChange(option.id);
    setPicked(option);
    setQuery('');
    close();
    // No refocus here: a programmatic focus() would fire onFocus and
    // reopen the list. The input keeps focus via the option's
    // mousedown-preventDefault, or the user clicks/hovers it again.
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (event.key === 'Escape') {
      if (open) {
        event.stopPropagation(); // close the list, not the modal
        close();
      }
      return;
    }
    if (!open) {
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setOpen(true);
        setHighlight(0);
      }
      return; // Enter falls through to the form's default submit
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setHighlight((current) => Math.min(current + 1, filtered.length - 1));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setHighlight((current) => Math.max(current - 1, 0));
    } else if (event.key === 'Enter') {
      event.preventDefault();
      const target = filtered[highlight >= 0 ? highlight : 0];
      if (target !== undefined) pick(target);
    } else if (event.key === 'Tab') {
      close();
    }
  };

  return (
    <div
      className={`cim-resource-picker${open ? ' cim-resource-picker--open' : ''}`}
      onMouseEnter={() => {
        mouseInsideRef.current = true;
      }}
      onMouseLeave={() => {
        mouseInsideRef.current = false;
      }}
    >
      <input
        ref={inputRef}
        type="text"
        role="combobox"
        aria-label={ariaLabel}
        aria-expanded={open}
        aria-controls={listId}
        aria-autocomplete="list"
        placeholder={placeholder}
        value={shownText}
        onFocus={() => {
          // Keep any typed query (free text survives a blur/refocus);
          // after a pick, `query` is already '' and the name shows.
          setOpen(true);
          setHighlight(-1);
        }}
        onClick={() => {
          // Clicking an already-focused input reopens the list.
          if (!open) {
            setOpen(true);
            setHighlight(-1);
          }
        }}
        onChange={(event) => {
          setPicked(undefined);
          setQuery(event.target.value);
          onChange(event.target.value);
          setOpen(true);
          setHighlight(-1);
        }}
        onKeyDown={onKeyDown}
        onBlur={() => {
          if (!mouseInsideRef.current) close();
        }}
      />
      {open && (
        <ul id={listId} className="cim-resource-picker__list" role="listbox" aria-label={ariaLabel}>
          {loading ? (
            <li className="cim-resource-picker__empty">Loading…</li>
          ) : filtered.length === 0 ? (
            <li className="cim-resource-picker__empty">No matches</li>
          ) : (
            filtered.map((option, index) => (
              <li
                key={option.id}
                role="option"
                aria-selected={index === highlight}
                className={`cim-resource-picker__option${
                  index === highlight ? ' cim-resource-picker__option--active' : ''
                }`}
                onMouseDown={(event) => event.preventDefault() /* keep input focus */}
                onClick={() => pick(option)}
                onMouseEnter={() => setHighlight(index)}
              >
                {option.name}
              </li>
            ))
          )}
        </ul>
      )}
    </div>
  );
}

/**
 * Fetch picker options for a modal: refetches whenever the modal opens
 * (or a dependency such as the principal type changes).
 */
export function usePickerOptions(
  fetcher: () => Promise<PickerOption[]>,
  enabled: boolean,
  deps: unknown[],
): { options: PickerOption[]; loading: boolean } {
  const [options, setOptions] = useState<PickerOption[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    setLoading(true);
    withAuth(fetcher)
      .then((opts) => {
        if (alive) setOptions(opts);
      })
      .catch(() => {
        if (alive) setOptions([]);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, ...deps]);

  return { options, loading };
}
