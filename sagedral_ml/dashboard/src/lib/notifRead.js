// Shared "already seen" state for alert notifications, keyed by monotonic DB
// alert `id` (immune to sensor/browser wall-clock skew) plus per-alert UUIDs.
// The header bell, the Alerts page and the alert drawer all write here, so
// viewing or closing an alert anywhere clears it from the bell badge (and
// other open tabs follow via the storage event).

const SEEN_ID_KEY = 'sagedral.notif.lastSeenId';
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

/** Monotonic DB row id watermark, or null when not yet initialized from server. */
export function getLastSeenId() {
  const raw = safeGet(SEEN_ID_KEY);
  if (raw === null || raw === '') return null;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : null;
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

/** Initialize or clamp watermark from server response (handles first visit & DB resets). */
export function syncSeenWatermark(afterId, maxServerId) {
  const current = getLastSeenId();
  if (current === null) {
    safeSet(SEEN_ID_KEY, String(Math.max(0, Number(afterId) || 0)));
    notify();
    return;
  }
  if (typeof maxServerId === 'number' && maxServerId < current) {
    safeSet(SEEN_ID_KEY, String(Math.max(0, maxServerId)));
    safeSet(IDS_KEY, '[]');
    notify();
  }
}

/** Mark specific alerts as seen (opened in the drawer, listed on a filtered page). */
export function markAlertsRead(alerts) {
  const ids = getReadIds();
  const watermark = getLastSeenId() ?? 0;
  let changed = false;
  (alerts || []).forEach((a) => {
    if (!a?.alert_id) return;
    if ((a.id == null || a.id > watermark) && !ids.has(a.alert_id)) {
      ids.add(a.alert_id);
      changed = true;
    }
  });
  if (!changed) return;
  safeSet(IDS_KEY, JSON.stringify([...ids].slice(-MAX_IDS)));
  notify();
}

/** Everything up to monotonic DB `id` counts as seen. */
export function markAllReadUpToId(maxId) {
  const target = Math.max(0, Math.floor(Number(maxId) || 0));
  const current = getLastSeenId() ?? 0;
  const next = Math.max(current, target);
  if (next === current && getReadIds().size === 0) return;
  safeSet(SEEN_ID_KEY, String(next));
  safeSet(IDS_KEY, '[]');
  notify();
}

/** Subscribe to changes from this tab or other tabs; returns unsubscribe. */
export function subscribeRead(callback) {
  const onStorage = (event) => {
    if (!event.key || event.key === SEEN_ID_KEY || event.key === IDS_KEY) callback();
  };
  window.addEventListener(EVENT, callback);
  window.addEventListener('storage', onStorage);
  return () => {
    window.removeEventListener(EVENT, callback);
    window.removeEventListener('storage', onStorage);
  };
}
