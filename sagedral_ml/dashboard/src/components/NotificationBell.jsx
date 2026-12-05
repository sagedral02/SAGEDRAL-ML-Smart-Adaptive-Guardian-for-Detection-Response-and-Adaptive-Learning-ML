import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bell } from 'lucide-react';
import { getAlerts } from '../api/client';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { formatDateTime, formatRelative } from '../lib/format';
import { getLastSeen, getReadIds, markAllReadUpTo, subscribeRead } from '../lib/notifRead';
import { ActionBadge, SeverityBadge } from './SeverityBadge';

const MAX_ITEMS = 30;

function merge(current, incoming) {
  const byId = new Map(current.map((a) => [a.alert_id, a]));
  incoming.forEach((a) => a?.alert_id && byId.set(a.alert_id, a));
  return [...byId.values()].sort((a, b) => b.timestamp - a.timestamp).slice(0, MAX_ITEMS);
}

/**
 * Persistent alert notification center (peskiza.md sec17.A).
 * Unlike the transient toast, alerts stay listed until seen, and alerts raised
 * while the tab was closed are picked up from the REST API on load and after
 * every WebSocket reconnect. "Seen" is shared (lib/notifRead): opening this
 * panel, opening an alert's drawer or viewing it on the Alerts page clears it
 * from the badge.
 */
export function NotificationBell() {
  const { t, T } = useTranslation();
  const navigate = useNavigate();
  const { connected } = useRealtime();
  const [items, setItems] = useState([]);
  const [lastSeen, setLastSeen] = useState(getLastSeen);
  const [readIds, setReadIds] = useState(getReadIds);
  // Unread state as it was when the panel opened, so the dots still show
  // which alerts were new even though opening already marked them seen.
  const [openSnapshot, setOpenSnapshot] = useState(null);
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  const sync = useCallback(() => {
    getAlerts({ page: 1, limit: MAX_ITEMS })
      .then((res) => setItems((cur) => merge(cur, res.data || [])))
      .catch(() => {});
  }, []);

  useEffect(() => {
    sync();
  }, [sync, connected]);

  useRealtimeEvent('new_alert', (alert) => setItems((cur) => merge(cur, [alert])));

  useEffect(
    () => subscribeRead(() => {
      setLastSeen(getLastSeen());
      setReadIds(getReadIds());
    }),
    []
  );

  const isUnread = useCallback(
    (a) => a.timestamp > lastSeen && !readIds.has(a.alert_id),
    [lastSeen, readIds]
  );
  const unread = useMemo(() => items.filter(isUnread).length, [items, isUnread]);

  useEffect(() => {
    const base = document.title.replace(/^\(\d+\+?\)\s*/, '');
    document.title = unread ? `(${unread > 99 ? '99+' : unread}) ${base}` : base;
  }, [unread]);

  useEffect(() => {
    if (!open) return undefined;
    const close = (event) => ref.current && !ref.current.contains(event.target) && setOpen(false);
    const escape = (event) => event.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', escape);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', escape);
    };
  }, [open]);

  const markRead = useCallback(() => {
    // Use the newest alert time (server clock), not the browser clock.
    const newest = items.reduce((max, a) => Math.max(max, a.timestamp || 0), lastSeen);
    markAllReadUpTo(newest);
  }, [items, lastSeen]);

  const toggle = () => {
    if (!open) {
      setOpenSnapshot(new Set(items.filter(isUnread).map((a) => a.alert_id)));
      markRead();
    }
    setOpen(!open);
  };

  // Alerts arriving while the panel is open are seen immediately too.
  useEffect(() => {
    if (open && unread > 0) markRead();
  }, [open, unread, markRead]);

  const go = (path) => {
    setOpen(false);
    navigate(path);
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label={unread ? `${T.notif_bell}: ${t('notif_unread', { count: unread })}` : T.notif_bell}
        className="relative h-9 w-9 flex items-center justify-center rounded-md text-muted hover:text-ink hover:bg-raised"
      >
        <Bell className="w-[18px] h-[18px]" strokeWidth={1.7} aria-hidden />
        {unread > 0 && (
          <span className="absolute top-1 right-1 min-w-[1.1rem] h-[1.1rem] px-1 rounded-full bg-bad text-white text-[10px] font-semibold leading-[1.1rem] text-center">
            {unread > 99 ? '99+' : unread}
          </span>
        )}
      </button>
      {open && (
        <div role="dialog" aria-label={T.notif_title} className="absolute right-0 mt-1 w-[24rem] max-w-[calc(100vw-1rem)] card shadow-overlay z-40 text-ink">
          <div className="flex items-center justify-between px-3 h-11 border-b border-line">
            <div>
              <p className="text-sm font-medium">{T.notif_title}</p>
              {openSnapshot?.size > 0 && <p className="text-xs text-muted">{t('notif_unread', { count: openSnapshot.size })}</p>}
            </div>
          </div>
          <ul className="max-h-[60vh] overflow-y-auto divide-y divide-line">
            {items.length === 0 && <li className="px-3 py-6 text-sm text-muted text-center">{T.notif_empty}</li>}
            {items.map((a) => {
              const isNew = openSnapshot?.has(a.alert_id);
              return (
                <li key={a.alert_id}>
                  <button
                    type="button"
                    onClick={() => go(`/alerts?src_ip=${encodeURIComponent(a.src_ip)}`)}
                    className="w-full text-left px-3 py-2.5 hover:bg-raised flex gap-2.5"
                  >
                    <span className={`mt-1.5 w-2 h-2 rounded-full shrink-0 ${isNew ? 'bg-accent' : 'bg-transparent'}`} aria-hidden />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2">
                        <span className={`text-sm truncate ${isNew ? 'font-medium' : ''}`}>{a.attack_type || 'Anomaly'}</span>
                        <span className="text-xs text-muted whitespace-nowrap" title={formatDateTime(a.timestamp)}>{formatRelative(a.timestamp)}</span>
                      </span>
                      <span className="block mono text-xs text-muted truncate">{a.src_ip} → {a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}</span>
                      <span className="mt-1 flex items-center gap-2">
                        <SeverityBadge severity={a.severity} />
                        <ActionBadge action={a.action_taken} />
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          <div className="border-t border-line px-3 h-10 flex items-center">
            <button type="button" className="text-sm text-accent hover:underline" onClick={() => go('/alerts')}>
              {T.notif_view_all}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default NotificationBell;
