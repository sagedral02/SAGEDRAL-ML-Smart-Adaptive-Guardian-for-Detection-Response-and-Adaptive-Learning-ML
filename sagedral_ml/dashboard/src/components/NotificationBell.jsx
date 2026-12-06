import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bell } from 'lucide-react';
import { getAlertNotifications } from '../api/client';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { formatDateTime, formatRelative } from '../lib/format';
import {
  getLastSeenId,
  getReadIds,
  markAllReadUpToId,
  subscribeRead,
  syncSeenWatermark,
} from '../lib/notifRead';
import { ActionBadge, SeverityBadge } from './SeverityBadge';

const MAX_ITEMS = 30;

function sortNewest(list) {
  return [...list].sort((a, b) => {
    if (a.id != null && b.id != null && a.id !== b.id) return b.id - a.id;
    return (b.timestamp || 0) - (a.timestamp || 0);
  });
}

/**
 * Persistent alert notification center synced with the real alerts DB + WebSocket.
 * Uses monotonic DB row IDs (immune to sensor/browser clock skew), reflects closed
 * or deleted alerts immediately, and reports exact unread counts above MAX_ITEMS.
 */
export function NotificationBell() {
  const { t, T } = useTranslation();
  const navigate = useNavigate();
  const { connected } = useRealtime();
  const [items, setItems] = useState([]);
  const [maxId, setMaxId] = useState(0);
  const [serverAfterId, setServerAfterId] = useState(0);
  const [serverUnreadCount, setServerUnreadCount] = useState(0);
  const [serverUnreadIds, setServerUnreadIds] = useState([]);
  const [liveMap, setLiveMap] = useState(() => new Map());
  const [lastSeenId, setLastSeenId] = useState(getLastSeenId);
  const [readIds, setReadIds] = useState(getReadIds);
  const [openSnapshot, setOpenSnapshot] = useState(null);
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  const sync = useCallback(() => {
    const seen = getLastSeenId();
    getAlertNotifications({
      after_id: seen === null ? undefined : seen,
      limit: MAX_ITEMS,
    })
      .then((res) => {
        syncSeenWatermark(res.after_id, res.max_id);
        const authoritative = sortNewest(res.data || []).slice(0, MAX_ITEMS);
        const knownIds = new Set(authoritative.map((a) => a.alert_id));
        setItems(authoritative);
        setMaxId(Number(res.max_id || 0));
        setServerAfterId(Number(res.after_id || 0));
        setServerUnreadCount(Number(res.unread_count || 0));
        setServerUnreadIds(Array.isArray(res.unread_ids) ? res.unread_ids : []);
        setLiveMap((prev) => {
          if (prev.size === 0) return prev;
          const next = new Map();
          prev.forEach((alert, id) => {
            if (!knownIds.has(id) && (alert.id == null || alert.id > Number(res.max_id || 0))) {
              next.set(id, alert);
            }
          });
          return next;
        });
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    sync();
    const interval = setInterval(sync, connected ? 30000 : 10000);
    return () => clearInterval(interval);
  }, [sync, connected]);

  // Re-sync when watermark advances locally (e.g. from /alerts page or bell click).
  useEffect(
    () =>
      subscribeRead(() => {
        const nextSeen = getLastSeenId();
        setLastSeenId(nextSeen);
        setReadIds(getReadIds());
      }),
    []
  );

  useEffect(() => {
    if (lastSeenId !== null && lastSeenId !== serverAfterId) {
      sync();
    }
  }, [lastSeenId, serverAfterId, sync]);

  useRealtimeEvent('new_alert', (alert) => {
    if (!alert?.alert_id) return;
    setItems((cur) => {
      const filtered = cur.filter((a) => a.alert_id !== alert.alert_id);
      return sortNewest([{ status: 'open', ...alert }, ...filtered]).slice(0, MAX_ITEMS);
    });
    if (typeof alert.id === 'number') {
      setMaxId((prev) => Math.max(prev, alert.id));
    }
    setLiveMap((prev) => {
      const next = new Map(prev);
      next.set(alert.alert_id, { status: 'open', ...alert });
      return next;
    });
  });

  useRealtimeEvent('alerts_changed', () => {
    sync();
  });

  const effectiveWatermark = lastSeenId ?? serverAfterId;

  const isUnreadItem = useCallback(
    (a) => {
      if (!a?.alert_id || a.status === 'closed') return false;
      if (readIds.has(a.alert_id)) return false;
      if (typeof a.id === 'number') return a.id > effectiveWatermark;
      return liveMap.has(a.alert_id);
    },
    [effectiveWatermark, readIds, liveMap]
  );

  const unread = useMemo(() => {
    let base = 0;
    if (effectiveWatermark > serverAfterId) {
      // Watermark moved ahead locally before sync() returned: count from known items + liveMap.
      base = items.filter(isUnreadItem).length;
    } else {
      const locallyReadFromServer = serverUnreadIds.reduce(
        (acc, id) => acc + (readIds.has(id) ? 1 : 0),
        0
      );
      base = Math.max(0, serverUnreadCount - locallyReadFromServer);
    }
    const serverKnown = new Set(serverUnreadIds);
    let liveExtra = 0;
    liveMap.forEach((a) => {
      if (!serverKnown.has(a.alert_id) && isUnreadItem(a)) liveExtra += 1;
    });
    return base + liveExtra;
  }, [effectiveWatermark, serverAfterId, serverUnreadCount, serverUnreadIds, readIds, items, liveMap, isUnreadItem]);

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
    const highestItemId = items.reduce((m, a) => Math.max(m, a.id || 0), maxId);
    markAllReadUpToId(highestItemId);
  }, [items, maxId]);

  const toggle = () => {
    if (!open) {
      setOpenSnapshot(new Set(items.filter(isUnreadItem).map((a) => a.alert_id)));
      markRead();
    }
    setOpen(!open);
  };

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
            {openSnapshot?.size > 0 && (
              <button
                type="button"
                className="text-xs text-accent hover:underline"
                onClick={() => {
                  markRead();
                  setOpenSnapshot(new Set());
                }}
              >
                {T.notif_mark_read}
              </button>
            )}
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
