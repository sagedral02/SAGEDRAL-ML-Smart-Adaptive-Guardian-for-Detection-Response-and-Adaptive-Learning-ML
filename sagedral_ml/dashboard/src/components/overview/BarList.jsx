import React from 'react';
import { Link } from 'react-router-dom';
import { formatNumber } from '../../lib/format';

/**
 * Horizontal bar list (dataviz: magnitude by category, sorted, value at the
 * bar tip). Each row: label, a thin bar scaled to the largest value, the count.
 * rows: [{ key, label, value, color, to?, muted? }]; colours come from
 * useChartTheme() so the list follows the light/dark theme.
 */
export function BarList({ rows, total, formatTitle, labelWidth = 'w-32' }) {
  const max = Math.max(1, ...rows.map((row) => row.value));
  const sum = total || rows.reduce((acc, row) => acc + row.value, 0) || 1;
  return (
    <ul className="space-y-1">
      {rows.map((row) => {
        const pct = Math.round((row.value / sum) * 100);
        const title = formatTitle ? formatTitle(row, pct) : `${row.name ?? ''}: ${formatNumber(row.value)} (${pct}%)`;
        const content = (
          <>
            <span className={`${labelWidth} shrink-0 truncate text-sm text-ink`}>{row.label}</span>
            <span className="flex-1 h-2 min-w-0" aria-hidden>
              <span
                className="block h-2 rounded-r"
                style={{
                  width: `${Math.max(row.value > 0 ? 2 : 0, (row.value / max) * 100)}%`,
                  backgroundColor: row.color,
                }}
              />
            </span>
            <span className="w-12 shrink-0 text-right text-sm tabular-nums text-ink">{formatNumber(row.value)}</span>
            <span className="w-10 shrink-0 text-right text-xs tabular-nums text-muted">{pct}%</span>
          </>
        );
        const className = 'flex items-center gap-3 rounded px-2 py-1.5 -mx-2';
        return (
          <li key={row.key} title={title}>
            {row.to ? (
              <Link to={row.to} className={`${className} hover:bg-raised focus-visible:outline-none focus-visible:bg-raised`}>
                {content}
              </Link>
            ) : (
              <div className={`${className} hover:bg-raised`}>{content}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export default BarList;
