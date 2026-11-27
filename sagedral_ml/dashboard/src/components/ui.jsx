import React, { useEffect, useId, useRef } from 'react';
import clsx from 'clsx';
import { AlertCircle, ChevronLeft, ChevronRight, Info, Loader2, X } from 'lucide-react';
import { useTranslation } from '../i18n/hook';

export function Button({ variant = 'secondary', size, icon: Icon, loading, className, children, ...props }) {
  return (
    <button
      type="button"
      className={clsx('btn', `btn-${variant}`, size === 'sm' && 'btn-sm', !children && 'btn-icon', className)}
      disabled={loading || props.disabled}
      {...props}
    >
      {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : Icon ? <Icon className="w-4 h-4" aria-hidden /> : null}
      {children}
    </button>
  );
}

export function Spinner({ className }) {
  return <Loader2 className={clsx('w-4 h-4 animate-spin text-muted', className)} aria-hidden />;
}

export function Field({ label, help, error, required, children, className, aside }) {
  const id = useId();
  const child = React.isValidElement(children)
    ? React.cloneElement(children, {
        id: children.props.id || id,
        'aria-invalid': error ? true : undefined,
        'aria-describedby': help || error ? `${id}-desc` : undefined,
        className: clsx(children.props.className, error && 'input-invalid'),
      })
    : children;
  return (
    <div className={className}>
      {label && (
        <div className="flex items-center justify-between gap-2">
          <label htmlFor={children?.props?.id || id} className="label">
            {label}
            {required && <span className="text-bad"> *</span>}
          </label>
          {aside}
        </div>
      )}
      {child}
      {error ? (
        <p id={`${id}-desc`} className="error-text">{error}</p>
      ) : help ? (
        <p id={`${id}-desc`} className="help">{help}</p>
      ) : null}
    </div>
  );
}

export const Input = React.forwardRef(function Input({ className, ...props }, ref) {
  return <input ref={ref} className={clsx('input', className)} {...props} />;
});

export function Select({ className, children, ...props }) {
  return (
    <select className={clsx('input pr-8', className)} {...props}>
      {children}
    </select>
  );
}

export function Textarea({ className, ...props }) {
  return <textarea className={clsx('input', className)} {...props} />;
}

export function Toggle({ checked, onChange, label, help, disabled, aside }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <label htmlFor={id} className="text-sm font-medium text-ink flex items-center gap-2">
          {label}
          {aside}
        </label>
        {help && <p className="help mt-0.5">{help}</p>}
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={clsx(
          'relative inline-flex h-5 w-9 shrink-0 rounded-full border transition-colors mt-0.5',
          checked ? 'bg-accent border-accent' : 'bg-[#d4d3de] border-[#d4d3de]',
          disabled && 'opacity-50'
        )}
      >
        <span
          className={clsx(
            'absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white transition-transform',
            checked ? 'translate-x-[18px]' : 'translate-x-0.5'
          )}
        />
      </button>
    </div>
  );
}

const BADGE_TONES = {
  neutral: 'bg-raised text-muted border-line',
  accent: 'bg-accent-soft text-accent border-accent/30',
  ok: 'bg-ok/10 text-ok border-ok/30',
  warn: 'bg-warn/10 text-warn border-warn/30',
  bad: 'bg-bad/10 text-bad border-bad/30',
  critical: 'bg-sev-critical/10 text-sev-critical border-sev-critical/30',
  high: 'bg-sev-high/10 text-sev-high border-sev-high/30',
  medium: 'bg-sev-medium/10 text-sev-medium border-sev-medium/30',
  low: 'bg-sev-low/10 text-sev-low border-sev-low/30',
};

export function Badge({ tone = 'neutral', dot, className, children }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 h-6 px-2 rounded border text-xs font-medium whitespace-nowrap',
        BADGE_TONES[tone] || BADGE_TONES.neutral,
        className
      )}
    >
      {dot && <span className="w-1.5 h-1.5 rounded-full bg-current" aria-hidden />}
      {children}
    </span>
  );
}

export function Card({ title, actions, children, className, bodyClassName, flush }) {
  return (
    <section className={clsx('card', className)}>
      {(title || actions) && (
        <header className="card-header">
          {typeof title === 'string' ? <h2 className="card-title">{title}</h2> : title}
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={clsx(!flush && 'p-4', bodyClassName)}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions, meta }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
      <div className="min-w-0">
        <h1 className="text-[19px] font-semibold uppercase tracking-wide text-ink">{title}</h1>
        {subtitle && <p className="text-sm text-muted mt-1">{subtitle}</p>}
        {meta && <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted mt-2">{meta}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Banner({ tone = 'warn', title, children, action }) {
  const tones = {
    warn: 'border-warn/30 bg-warn/5 text-ink',
    bad: 'border-bad/30 bg-bad/5 text-ink',
    info: 'border-accent/30 bg-accent-soft text-ink',
  };
  const iconTone = { warn: 'text-warn', bad: 'text-bad', info: 'text-accent' };
  const Icon = tone === 'info' ? Info : AlertCircle;
  return (
    <div className={clsx('flex items-start gap-3 rounded-lg border px-4 py-3 mb-6', tones[tone])} role="status">
      <Icon className={clsx('w-4 h-4 mt-0.5 shrink-0', iconTone[tone])} aria-hidden />
      <div className="flex-1 text-sm">
        {title && <p className="font-medium mb-0.5">{title}</p>}
        <div className="text-muted">{children}</div>
      </div>
      {action}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-4">
      {Icon && <Icon className="w-6 h-6 text-muted mb-3" aria-hidden />}
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <p className="text-sm text-muted mt-1 max-w-md">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  const { T } = useTranslation();
  return (
    <EmptyState icon={AlertCircle} title={message || T.load_error}>
      {onRetry && (
        <span className="block mt-3">
          <Button size="sm" onClick={onRetry}>{T.retry}</Button>
        </span>
      )}
    </EmptyState>
  );
}

/**
 * columns: [{ key, header, render?(row), className?, headerClassName? }]
 */
export function DataTable({ columns, rows, rowKey, loading, error, onRetry, empty, onRowClick, dense, className }) {
  const { T } = useTranslation();
  if (error) return <ErrorState message={error} onRetry={onRetry} />;
  return (
    <div className={clsx('overflow-x-auto relative', className)}>
      <table className={clsx('table', dense && '[&_td]:py-2')}>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} className={column.headerClassName} scope="col">
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr
              key={rowKey ? rowKey(row) : index}
              className={clsx(onRowClick && 'table-row-click')}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              onKeyDown={onRowClick ? (event) => event.key === 'Enter' && onRowClick(row) : undefined}
              tabIndex={onRowClick ? 0 : undefined}
            >
              {columns.map((column) => (
                <td key={column.key} className={column.className}>
                  {column.render ? column.render(row) : row[column.key] ?? T.empty_dash}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {loading && rows.length === 0 && (
        <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted">
          <Spinner /> {T.loading}
        </div>
      )}
      {!loading && rows.length === 0 && (empty || <EmptyState title={T.load_error} />)}
    </div>
  );
}

export function Pagination({ page, limit, total, onPage }) {
  const { t, T } = useTranslation();
  const pages = Math.max(1, Math.ceil((total || 0) / limit));
  return (
    <div className="flex items-center justify-between gap-3 px-4 py-3 border-t border-line text-sm text-muted">
      <span>{t('page_info', { page, pages, total: total || 0 })}</span>
      <div className="flex gap-2">
        <Button size="sm" icon={ChevronLeft} disabled={page <= 1} onClick={() => onPage(page - 1)}>
          {T.prev}
        </Button>
        <Button size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          {T.next}
          <ChevronRight className="w-4 h-4" aria-hidden />
        </Button>
      </div>
    </div>
  );
}

function useEscape(open, onClose) {
  useEffect(() => {
    if (!open) return undefined;
    const handler = (event) => event.key === 'Escape' && onClose?.();
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [open, onClose]);
}

function useFocusOnOpen(open) {
  const ref = useRef(null);
  useEffect(() => {
    if (!open || !ref.current) return;
    const target = ref.current.querySelector('[data-autofocus], input, select, textarea, button');
    target?.focus();
  }, [open]);
  return ref;
}

export function Modal({ open, title, onClose, children, footer, size = 'md' }) {
  const { T } = useTranslation();
  useEscape(open, onClose);
  const ref = useFocusOnOpen(open);
  if (!open) return null;
  const widths = { sm: 'max-w-sm', md: 'max-w-md', lg: 'max-w-lg' };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div ref={ref} className={clsx('relative w-full card shadow-overlay', widths[size])}>
        <header className="card-header">
          <h2 className="card-title">{title}</h2>
          <Button variant="ghost" icon={X} onClick={onClose} aria-label={T.close} />
        </header>
        <div className="p-4">{children}</div>
        {footer && <footer className="flex justify-end gap-2 px-4 py-3 border-t border-line">{footer}</footer>}
      </div>
    </div>
  );
}

export function Drawer({ open, title, subtitle, onClose, children, footer, width = 'max-w-xl' }) {
  const { T } = useTranslation();
  useEscape(open, onClose);
  const ref = useFocusOnOpen(open);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <aside ref={ref} className={clsx('absolute right-0 top-0 h-full w-full bg-surface border-l border-line shadow-overlay flex flex-col', width)}>
        <header className="flex items-start justify-between gap-3 px-5 py-4 border-b border-line">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-ink truncate">{title}</h2>
            {subtitle && <div className="text-sm text-muted mt-0.5">{subtitle}</div>}
          </div>
          <Button variant="ghost" icon={X} onClick={onClose} aria-label={T.close} />
        </header>
        <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && <footer className="flex flex-wrap justify-end gap-2 px-5 py-3 border-t border-line">{footer}</footer>}
      </aside>
    </div>
  );
}

export function ConfirmDialog({ open, title, body, confirmLabel, danger = true, loading, onConfirm, onCancel }) {
  const { T } = useTranslation();
  return (
    <Modal
      open={open}
      title={title}
      onClose={onCancel}
      size="sm"
      footer={
        <>
          <Button onClick={onCancel}>{T.cancel}</Button>
          <Button variant={danger ? 'danger' : 'primary'} loading={loading} onClick={onConfirm} data-autofocus>
            {confirmLabel || T.yes}
          </Button>
        </>
      }
    >
      <p className="text-sm text-muted leading-relaxed">{body}</p>
    </Modal>
  );
}

/** KPI card: title top-left, one large number centred. */
export function Stat({ label, value, hint, tone }) {
  const toneClass = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad' }[tone] || 'text-ink';
  return (
    <div className="card p-4 flex flex-col min-h-[156px]">
      <p className="text-[15px] font-semibold text-ink">{label}</p>
      <p className={clsx('flex-1 flex items-center justify-center text-[56px] leading-none font-normal tabular-nums tracking-tight', toneClass)}>
        {value}
      </p>
      {hint && <p className="text-xs text-muted text-center">{hint}</p>}
    </div>
  );
}

export function KeyValue({ items }) {
  return (
    <dl className="divide-y divide-line">
      {items.map(([key, value]) => (
        <div key={key} className="flex items-start justify-between gap-4 py-2.5">
          <dt className="text-sm text-muted">{key}</dt>
          <dd className="text-sm text-ink text-right break-all">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="flex gap-1 border-b border-line mb-4" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.value}
          type="button"
          role="tab"
          aria-selected={value === tab.value}
          onClick={() => onChange(tab.value)}
          className={clsx(
            'px-3 h-9 text-sm font-medium border-b-2 -mb-px transition-colors',
            value === tab.value ? 'border-accent text-accent' : 'border-transparent text-ink hover:text-accent'
          )}
        >
          {tab.label}
          {typeof tab.count === 'number' && <span className="ml-2 text-xs text-muted tabular-nums">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}
