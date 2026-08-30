import { useEffect, useRef, type ReactNode } from 'react';

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  /** Right-side action row. */
  footer?: ReactNode;
}

/** Lightweight modal: Escape/backdrop close, focus trap-in, scroll lock. */
export function Modal({ open, onClose, title, children, footer }: ModalProps) {
  const panelRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  // onClose is typically an inline arrow — a new identity every render.
  // Reading it through a ref keeps the effect keyed on `open` alone, so
  // typing in a form input (which re-renders the parent) never tears
  // down the focus trap and yanks focus back to the trigger button.
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement as HTMLElement | null;
    panelRef.current?.focus();
    const bodyOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') onCloseRef.current();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = bodyOverflow;
      previousFocusRef.current?.focus();
    };
  }, [open]);

  if (!open) return null;

  // Pointer-driven input focus: hovering an editable field focuses it
  // (start typing immediately), leaving blurs it. Keyboard Tab focus is
  // untouched — these handlers only run on pointer events.
  const focusHovered = (event: React.MouseEvent<HTMLDivElement>): void => {
    const field = (event.target as HTMLElement).closest('input, select, textarea');
    if (field instanceof HTMLElement) field.focus();
  };
  const blurLeft = (event: React.MouseEvent<HTMLDivElement>): void => {
    const field = (event.target as HTMLElement).closest('input, select, textarea');
    if (!(field instanceof HTMLElement)) return;
    const next = event.relatedTarget as Node | null;
    if (!field.contains(next)) field.blur();
  };

  return (
    <div
      className="cim-modal__backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        className="cim-modal__panel"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
      >
        <header className="cim-modal__header">
          <h2 className="cim-modal__title">{title}</h2>
          <button type="button" className="cim-modal__close" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </header>
        <div className="cim-modal__body" onMouseOver={focusHovered} onMouseOut={blurLeft}>
          {children}
        </div>
        {footer !== undefined && <footer className="cim-modal__footer">{footer}</footer>}
      </div>
    </div>
  );
}
