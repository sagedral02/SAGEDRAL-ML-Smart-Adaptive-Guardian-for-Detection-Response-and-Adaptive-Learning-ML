import React from 'react';
import clsx from 'clsx';
import { useTranslation } from '../../i18n/hook';
import { formatDateTime, formatPercent, formatRelative } from '../../lib/format';
import { Badge } from '../ui';
import { ActionBadge, SeverityBadge } from '../SeverityBadge';
import { hasL7 } from './rules';

const endpoint = (ip, port) => (port ? `${ip}:${port}` : ip);

function SkeletonRows({ columns, count = 8 }) {
  return Array.from({ length: count }, (_, i) => (
    <tr key={`sk-${i}`} aria-hidden>
      {Array.from({ length: columns }, (__, j) => (
        <td key={j}>
          <span className="block h-3 rounded bg-raised animate-pulse" style={{ width: `${50 + ((i + j) % 4) * 12}%` }} />
        </td>
      ))}
    </tr>
  ));
}

/** Dense alert table; rows open the storyline drawer. `fresh` = ids that just arrived live. */
export function AlertsTable({ rows, loading, fresh, selectedId, now, onOpen }) {
  const { T } = useTranslation();
  const headers = [T.col_severity, T.col_time, T.col_attack, T.al_col_flow, T.col_score, T.col_action, T.col_status];
  return (
    <div className="overflow-x-auto">
      <table className="table [&_td]:py-2 [&_td]:align-middle">
        <thead>
          <tr>
            {headers.map((h, i) => (
              <th key={h} scope="col" className={i === 4 ? 'text-right' : undefined}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody aria-busy={loading || undefined}>
          {loading && rows.length === 0 && <SkeletonRows columns={headers.length} />}
          {rows.map((a) => {
            const isFresh = fresh.has(a.alert_id);
            const rules = Array.isArray(a.signature_matched) ? a.signature_matched : [];
            return (
              <tr
                key={a.alert_id}
                tabIndex={0}
                className={clsx('table-row-click', (isFresh || selectedId === a.alert_id) && 'bg-accent-soft')}
                onClick={() => onOpen(a)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    onOpen(a);
                  }
                }}
              >
                <td className="whitespace-nowrap">
                  <SeverityBadge severity={a.severity} />
                </td>
                <td className="whitespace-nowrap">
                  <span className="block text-ink" title={formatDateTime(a.timestamp)}>
                    {formatRelative(a.timestamp, now)}
                    {isFresh && <span className="ml-2 text-xs font-medium text-accent">{T.al_new}</span>}
                  </span>
                  <span className="block mono text-xs text-muted">{formatDateTime(a.timestamp)}</span>
                </td>
                <td>
                  <span className="flex items-center gap-2">
                    <span className="link">{a.attack_type || T.empty_dash}</span>
                    {hasL7(rules) && <Badge tone="accent" className="mono">L7</Badge>}
                  </span>
                  {rules.length > 0 && (
                    <span className="block mono text-xs text-muted truncate max-w-[16rem]" title={rules.join(', ')}>
                      {rules.slice(0, 3).join(' · ')}
                      {rules.length > 3 && ` +${rules.length - 3}`}
                    </span>
                  )}
                </td>
                <td className="whitespace-nowrap">
                  <span className="mono text-ink">{a.src_ip}</span>
                  <span className="text-muted mx-1.5" aria-hidden>→</span>
                  <span className="mono text-muted">{endpoint(a.dst_ip, a.dst_port)}</span>
                  {a.protocol && <span className="ml-2 text-xs text-muted">{a.protocol}</span>}
                </td>
                <td className="text-right tabular-nums whitespace-nowrap">{formatPercent(a.final_score, T.empty_dash, 0)}</td>
                <td><ActionBadge action={a.action_taken} /></td>
                <td>
                  {a.status === 'closed' ? <Badge>{T.status_closed}</Badge> : <span className="text-muted">{T.status_open}</span>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default AlertsTable;
