import React, { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ActionBadge, SeverityBadge } from '../SeverityBadge';
import { EmptyState, Spinner } from '../ui';
import { useTranslation } from '../../i18n/hook';
import { formatDateTime, formatRelative } from '../../lib/format';

/** Re-render every `ms` so relative times ("minutu 2 liu") stay current. */
function useNow(ms = 30000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now() / 1000), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

/**
 * Live threat feed: one compact row per alert, newest first.
 * Row: severity, attack type, relative time / src -> dst:port, action.
 */
export function ThreatFeed({ alerts, loading, onSelect }) {
  const { T } = useTranslation();
  const now = useNow();

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 h-full text-sm text-muted">
        <Spinner /> {T.loading}
      </div>
    );
  }
  if (!alerts.length) {
    return <EmptyState icon={ShieldCheck} title={T.ov_feed_empty}>{T.ov_feed_empty_hint}</EmptyState>;
  }

  return (
    <ul className="divide-y divide-line">
      {alerts.map((alert) => (
        <li key={alert.alert_id}>
          <button
            type="button"
            onClick={() => onSelect(alert)}
            className="w-full text-left px-4 py-2.5 hover:bg-raised focus-visible:outline-none focus-visible:bg-raised"
          >
            <div className="flex items-center gap-3 min-w-0">
              <span className="w-[92px] shrink-0"><SeverityBadge severity={alert.severity} /></span>
              <span className="flex-1 min-w-0 truncate text-sm font-medium text-ink">{alert.attack_type}</span>
              <span className="shrink-0 text-xs text-muted whitespace-nowrap" title={formatDateTime(alert.timestamp)}>
                {formatRelative(alert.timestamp, Math.max(now, alert.timestamp || 0))}
              </span>
            </div>
            <div className="flex items-center gap-3 mt-1 min-w-0">
              <span className="w-[92px] shrink-0" aria-hidden />
              <span className="flex-1 min-w-0 truncate mono text-xs text-muted">
                {alert.src_ip} → {alert.dst_ip}{alert.dst_port ? `:${alert.dst_port}` : ''}
                {alert.protocol ? ` · ${alert.protocol}` : ''}
              </span>
              <span className="shrink-0"><ActionBadge action={alert.action_taken} /></span>
            </div>
          </button>
        </li>
      ))}
    </ul>
  );
}

export default ThreatFeed;
