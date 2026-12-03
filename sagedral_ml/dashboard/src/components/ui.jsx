import React, { useEffect, useId, useRef } from 'react';
import clsx from 'clsx';
import { AlertCircle, AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Info, Loader2, X, XCircle } from 'lucide-react';
import { useTranslation } from '../i18n/hook';

// sec17.F console primitives. Every colour is a theme token class (see
// tailwind.config.js) so each primitive reads correctly in light and dark.

export function Button({ variant = 'secondary', size, icon: Icon, loading, className, children, ...props }) {
  return (
    <button
      type="button"
      className={clsx('btn', `btn-${variant}`, size === 'sm' && 'btn-sm', !children && 'btn-icon', !children && size === 'sm' && 'w-8', className)}
      disabled={loading || props.disabled}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading ? <Loader2 className="w-4 h-4 animate-spin" aria-hidden /> : Icon ? <Icon className="w-4 h-4" aria-hidden /> : null}
      {children}
    </button>
  );
}

export function Spinner({ className }) {
  return <Loader2 className={clsx('w-4 h-4 animate-spin text-muted', className)} aria-hidden />;
}

/** Centred loading line for a whole page or card body. */
export function LoadingState({ label, className }) {
  const { T } = useTranslation();
  return (
    <div className={clsx('flex items-center justify-center gap-2 py-12 text-sm text-muted', className)} role="status">
      <Spinner /> {label || T.loading}
    </div>
  );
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
            {required && <span className="text-bad" aria-hidden> *</span>}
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

/** Native checkbox styled with the accent token. */
export function Checkbox({ className, label, ...props }) {
  const box = <input type="checkbox" className={clsx('h-4 w-4 rounded border-line accent-accent cursor-pointer disabled:cursor-not-allowed', className)} {...props} />;
  if (!label) return box;
  return (
    <label className="inline-flex items-center gap-2 text-sm text-ink cursor-pointer">
      {box}
      {label}
    </label>
  );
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
          checked ? 'bg-accent border-accent' : 'bg-muted/30 border-transparent',
          disabled && 'opacity-50 cursor-not-allowed'
        )}
      >
        <span
          className={clsx(
            'absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white shadow-card transition-transform',
            checked ? 'translate-x-[18px]' : 'translate-x-0.5'
          )}
        />
      </button>
    </div>
  );
}

// Tinted fill + readable ink. Severity tones keep body text in ink and carry
// the hue on the border and dot (yellow text is unreadable on white).
const BADGE_TONES = {
  neutral: 'bg-raised text-muted border-line',
  accent: 'bg-accent-soft text-accent-ink border-accent/30',
  ok: 'bg-ok/10 text-ok border-ok/30',
  warn: 'bg-warn/10 text-warn border-warn/30',
  bad: 'bg-bad/10 text-bad border-bad/30',
  critical: 'bg-sev-critical/10 text-ink border-sev-critical/40',
  high: 'bg-sev-high/10 text-ink border-sev-high/40',
  medium: 'bg-sev-medium/10 text-ink border-sev-medium/50',
  low: 'bg-sev-low/10 text-ink border-sev-low/40',
};
const BADGE_DOTS = {
  critical: 'bg-sev-critical',
  high: 'bg-sev-high',
  medium: 'bg-sev-medium',
  low: 'bg-sev-low',
};

export function Badge({ tone = 'neutral', dot, className, children, title }) {
  return (
    <span
      title={title}
      className={clsx(
        'inline-flex items-center gap-1.5 h-[22px] px-2 rounded border text-xs font-medium whitespace-nowrap',
        BADGE_TONES[tone] || BADGE_TONES.neutral,
        className
      )}
    >
      {(dot || BADGE_DOTS[tone]) && <span className={clsx('w-1.5 h-1.5 rounded-full shrink-0', BADGE_DOTS[tone] || 'bg-current')} aria-hidden />}
      {children}
    </span>
  );
}

export function Card({ title, subtitle, actions, children, className, bodyClassName, flush, footer }) {
  return (
    <section className={clsx('card', className)}>
      {(title || actions) && (
        <header className="card-header">
          <div className="min-w-0">
            {typeof title === 'string' ? <h2 className="card-title">{title}</h2> : title}
            {subtitle && <p className="text-xs text-muted mt-0.5">{subtitle}</p>}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={clsx(!flush && 'p-4', !flush && (title || actions) && 'pt-1', bodyClassName)}>{children}</div>
      {footer && <footer className="px-4 py-3 border-t border-line">{footer}</footer>}
    </section>
  );
}

/** Filter/search strip at the top of a flush card. */
export function Toolbar({ children, className, aside }) {
  return (
    <div className={clsx('flex flex-wrap items-center gap-3 px-4 py-3 border-b border-line', className)}>
      <div className="flex flex-1 flex-wrap items-center gap-3 min-w-0">{children}</div>
      {aside && <div className="flex items-center gap-2 text-xs text-muted">{aside}</div>}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions, meta }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle && <p className="text-sm text-muted mt-0.5">{subtitle}</p>}
        {meta && <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted mt-2">{meta}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const BANNER = {
  warn: { box: 'border-warn/30 bg-warn/10', icon: 'text-warn', Icon: AlertTriangle },
  bad: { box: 'border-bad/30 bg-bad/10', icon: 'text-bad', Icon: XCircle },
  info: { box: 'border-accent/30 bg-accent-soft', icon: 'text-accent-ink', Icon: Info },
  ok: { box: 'border-ok/30 bg-ok/10', icon: 'text-ok', Icon: CheckCircle2 },
};

export function Banner({ tone = 'warn', title, children, action, className }) {
  const style = BANNER[tone] || BANNER.warn;
  const Icon = style.Icon;
  return (
    <div
      className={clsx('flex items-start gap-3 rounded-lg border px-4 py-3 mb-4 text-ink', style.box, className)}
      role={tone === 'bad' ? 'alert' : 'status'}
    >
      <Icon className={clsx('w-4 h-4 mt-0.5 shrink-0', style.icon)} aria-hidden />
      <div className="flex-1 min-w-0 text-sm">
        {title && <p className="font-medium text-ink">{title}</p>}
        {children && <div className={clsx('text-muted', title && 'mt-0.5')}>{children}</div>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action, className }) {
  return (
    <div className={clsx('flex flex-col items-center justify-center text-center py-12 px-4', className)}>
      {Icon && (
        <span className="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-raised border border-line">
          <Icon className="w-5 h-5 text-muted" aria-hidden />
        </span>
      )}
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <div className="text-sm text-muted mt-1 max-w-md">{children}</div>}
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
export function DataTable({ columns, rows, rowKey, loading, error, onRetry, empty, onRowClick, dense, className, rowClassName }) {
  const { T } = useTranslation();
  if (error) return <ErrorState message={error} onRetry={onRetry} />;
  return (
    <div className={clsx('overflow-x-auto relative', loading && rows.length > 0 && 'opacity-70 transition-opacity', className)}>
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
              className={clsx(onRowClick && 'table-row-click', rowClassName?.(row))}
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
      {loading && rows.length === 0 && <LoadingState />}
      {!loading && rows.length === 0 && (empty || <EmptyState title={T.table_empty} />)}
    </div>
  );
}

export function Pagination({ page, limit, total, onPage }) {
  const { t, T } = useTranslation();
  const pages = Math.max(1, Math.ceil((total || 0) / limit));
  return (
    <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-t border-line text-xs text-muted">
      <span className="tabular-nums">{t('page_info', { page, pages, total: total || 0 })}</span>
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
  const widths = { sm: 'max-w-sm', md: 'max-w-md', lg: 'max-w-lg', xl: 'max-w-2xl' };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div ref={ref} className={clsx('relative w-full max-h-[90vh] flex flex-col bg-surface border border-line rounded-lg shadow-overlay', widths[size] || widths.md)}>
        <header className="flex items-center justify-between gap-3 pl-4 pr-2 py-2 border-b border-line">
          <h2 className="card-title truncate">{title}</h2>
          <Button variant="ghost" size="sm" icon={X} onClick={onClose} aria-label={T.close} />
        </header>
        <div className="p-4 overflow-y-auto">{children}</div>
        {footer && <footer className="flex justify-end gap-2 px-4 py-3 border-t border-line bg-raised rounded-b-lg">{footer}</footer>}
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
        {footer && <footer className="flex flex-wrap justify-end gap-2 px-5 py-3 border-t border-line bg-raised">{footer}</footer>}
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
      <p className="text-sm text-muted leading-relaxed break-words">{body}</p>
    </Modal>
  );
}

const STAT_TONES = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad', accent: 'text-accent-ink' };

/**
 * KPI tile: small label on top, one figure, optional hint below.
 * Proportional figures on purpose (tabular digits look loose at display size).
 */
export function Stat({ label, value, hint, tone, icon: Icon, className, children }) {
  return (
    <div className={clsx('card px-4 py-3.5 flex flex-col min-h-[112px]', className)}>
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium uppercase tracking-wide text-muted truncate">{label}</p>
        {Icon && <Icon className="w-4 h-4 text-muted shrink-0" aria-hidden />}
      </div>
      <p className={clsx('mt-2 text-[32px] leading-none font-semibold tracking-tight', STAT_TONES[tone] || 'text-ink')}>{value}</p>
      {children}
      {hint && <p className="mt-auto pt-2 text-xs text-muted truncate">{hint}</p>}
    </div>
  );
}

/**
 * Horizontal meter: value on a 0..max track with an optional marker (e.g. a
 * threshold). Tone is the status token for the fill.
 */
export function Meter({ value, max = 1, marker, tone = 'accent', label, className }) {
  const fills = { accent: 'bg-accent', ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-muted' };
  const scale = Math.max(Number(max) || 1, 1e-9);
  const pct = Math.min(100, Math.max(0, (Number(value) / scale) * 100));
  const markerPct = marker != null ? Math.min(100, Math.max(0, (Number(marker) / scale) * 100)) : null;
  return (
    <div className={clsx('relative h-2 rounded-full bg-raised border border-line', className)} role="meter" aria-valuemin={0} aria-valuemax={scale} aria-valuenow={Number(value) || 0} aria-label={label}>
      <div className={clsx('absolute inset-y-0 left-0 rounded-full', fills[tone] || fills.accent)} style={{ width: `${pct}%` }} />
      {markerPct != null && <span className="absolute -top-1 -bottom-1 w-0.5 bg-ink rounded" style={{ left: `calc(${markerPct}% - 1px)` }} aria-hidden />}
    </div>
  );
}

/** Two- or three-way pill switch, e.g. chart / table view. */
export function Segmented({ options, value, onChange, size = 'sm', label }) {
  return (
    <div className="inline-flex rounded-md border border-line bg-raised p-0.5" role="radiogroup" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          role="radio"
          aria-checked={value === option.value}
          onClick={() => onChange(option.value)}
          className={clsx(
            'px-2.5 rounded text-xs font-medium transition-colors',
            size === 'sm' ? 'h-6' : 'h-8',
            value === option.value ? 'bg-surface text-ink shadow-card' : 'text-muted hover:text-ink'
          )}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function KeyValue({ items, className }) {
  return (
    <dl className={clsx('divide-y divide-line', className)}>
      {items.filter(Boolean).map(([key, value]) => (
        <div key={key} className="flex items-start justify-between gap-4 py-2">
          <dt className="text-sm text-muted shrink-0">{key}</dt>
          <dd className="text-sm text-ink text-right break-all min-w-0">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="flex gap-1 border-b border-line mb-4 overflow-x-auto" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.value}
          type="button"
          role="tab"
          aria-selected={value === tab.value}
          onClick={() => onChange(tab.value)}
          className={clsx(
            'inline-flex items-center px-3 h-9 text-sm font-medium border-b-2 -mb-px transition-colors whitespace-nowrap',
            value === tab.value ? 'border-accent text-ink' : 'border-transparent text-muted hover:text-ink'
          )}
        >
          {tab.label}
          {typeof tab.count === 'number' && (
            <span
              className={clsx(
                'ml-2 min-w-[20px] h-5 px-1.5 rounded text-[11px] leading-5 text-center tabular-nums',
                value === tab.value ? 'bg-accent-soft text-accent-ink' : 'bg-raised text-muted'
              )}
            >
              {tab.count}
            </span>
          )}
        </button>
      ))}
    </div>
  );
}
