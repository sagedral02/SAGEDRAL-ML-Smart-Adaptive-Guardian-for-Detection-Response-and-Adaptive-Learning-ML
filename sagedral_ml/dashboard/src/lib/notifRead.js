// Shared "already seen" state for alert notifications. The header bell, the
// Alerts page and the alert drawer all write here, so viewing or closing an
// alert anywhere clears it from the bell badge (and other open tabs follow
// via the storage event).

const SEEN_KEY = 'sagedral.notif.lastSeen';
const IDS_KEY = 'sagedral.notif.readIds';
const EVENT = 'sagedral:notif-read';
const MAX_IDS = 500;

function safeGet(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSet(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* private mode / quota: state still updates in memory via the event */
  }
}

export function getLastSeen() {
  const stored = Number(safeGet(SEEN_KEY));
  // First use: only the last 24h count as unread.
  return Number.isFinite(stored) && stored > 0 ? stored : Date.now() / 1000 - 86400;
}

export function getReadIds() {
  try {
    const parsed = JSON.parse(safeGet(IDS_KEY) || '[]');
    return new Set(Array.isArray(parsed) ? parsed : []);
  } catch {
    return new Set();
  }
}

function notify() {
  window.dispatchEvent(new Event(EVENT));
}

/** Mark specific alerts as seen (opened in the drawer, listed on a page). */
export function markAlertsRead(alerts) {
  const ids = getReadIds();
  const watermark = getLastSeen();
  let changed = false;
  (alerts || []).forEach((a) => {
    if (a?.alert_id && a.timestamp > watermark && !ids.has(a.alert_id)) {
      ids.add(a.alert_id);
      changed = true;
    }
  });
  if (!changed) return;
  safeSet(IDS_KEY, JSON.stringify([...ids].slice(-MAX_IDS)));
  notify();
}

/** Everything up to `timestamp` (server clock) counts as seen. */
export function markAllReadUpTo(timestamp) {
  const next = Math.max(getLastSeen(), Number(timestamp) || 0);
  safeSet(SEEN_KEY, String(next));
  safeSet(IDS_KEY, '[]');
  notify();
}

/** Subscribe to changes from this tab or other tabs; returns unsubscribe. */
export function subscribeRead(callback) {
  const onStorage = (event) => {
    if (!event.key || event.key === SEEN_KEY || event.key === IDS_KEY) callback();
  };
  window.addEventListener(EVENT, callback);
  window.addEventListener('storage', onStorage);
  return () => {
    window.removeEventListener(EVENT, callback);
    window.removeEventListener('storage', onStorage);
  };
}
