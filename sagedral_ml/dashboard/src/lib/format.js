// Display formatters shared by every page. Restored from the shipped bundle
// (this folder was never committed: the repo .gitignore "lib/" rule hid it).

const pad = (value) => String(value).padStart(2, '0');

/** Epoch seconds -> "YYYY-MM-DD HH:MM:SS" (local time). */
export function formatDateTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Epoch seconds -> "HH:MM:SS". */
export function formatTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Epoch seconds -> "HH:00" (hourly chart buckets). */
export function formatHour(ts) {
  const d = new Date(ts * 1000);
  return `${pad(d.getHours())}:00`;
}

/** Relative age in Tetum ("minutu 5 liu"); older than 30 days -> date. */
export function formatRelative(ts, now = Date.now() / 1000) {
  if (!ts) return '—';
  const diff = Math.max(0, Math.round(now - ts));
  if (diff < 60) return 'agora daudaun';
  if (diff < 3600) return `minutu ${Math.floor(diff / 60)} liu`;
  if (diff < 86400) return `oras ${Math.floor(diff / 3600)} liu`;
  if (diff < 86400 * 30) return `loron ${Math.floor(diff / 86400)} liu`;
  return formatDateTime(ts).slice(0, 10);
}

/** Seconds ago for live charts: 0 -> "agora", 75 -> "-1m15s". */
export function formatAgo(seconds) {
  const s = Math.max(0, Math.round(seconds || 0));
  if (s === 0) return 'agora';
  if (s < 60) return `-${s}s`;
  const m = Math.floor(s / 60);
  const rest = s % 60;
  return rest ? `-${m}m${rest}s` : `-${m}m`;
}

/** Duration in seconds -> "2d 3h" / "4h 5m" / "6m 7s" / "8s". */
export function formatDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${s % 60}s`;
  return `${s}s`;
}

export function formatNumber(value, digits = 0) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  return value.toLocaleString('en-US', { maximumFractionDigits: digits, minimumFractionDigits: digits });
}

/** 1234 -> "1.2k", 5e6 -> "5.0M". */
export function formatCompact(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  const abs = Math.abs(value);
  if (abs >= 1e9) return `${(value / 1e9).toFixed(1)}G`;
  if (abs >= 1e6) return `${(value / 1e6).toFixed(1)}M`;
  if (abs >= 1e3) return `${(value / 1e3).toFixed(1)}k`;
  return value.toFixed(abs < 10 && abs > 0 ? 1 : 0);
}

export function formatBytes(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = value;
  let i = 0;
  while (Math.abs(n) >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

/** Ratio 0..1 -> "12.3%"; anything else -> fallback. */
export function formatPercent(value, fallback = '—', digits = 1) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1
    ? `${(value * 100).toFixed(digits)}%`
    : fallback;
}

/** "jane.doe" -> "JD", "admin" -> "AD". */
export function initials(name) {
  const parts = String(name || '?').trim().split(/[\s._-]+/).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : (parts[0] || '?').slice(0, 2)).toUpperCase();
}

/**
 * Compact model version for narrow KPI cards ("1.0.1733503219-adaptive" -> "v1.0-adapt").
 * Full version stays available via tooltip and on the Model Info page.
 */
export function formatModelShort(version, fallback = '—') {
  const raw = String(version || '').trim();
  if (!raw || ['none', 'unattached', 'unknown'].includes(raw.toLowerCase())) return fallback;
  const clean = raw.replace(/^v/i, '');
  const epochMatch = /^(\d+\.\d+)\.(\d{6,})(?:-(.+))?$/i.exec(clean);
  if (epochMatch) {
    const [, majMin, epoch, suffix] = epochMatch;
    if (suffix) {
      const tag = suffix.toLowerCase();
      if (tag.startsWith('adapt')) return `v${majMin}-adapt`;
      if (tag.startsWith('feedback')) return `v${majMin}-fb`;
      if (tag.startsWith('drift')) return `v${majMin}-drift`;
      return `v${majMin}-${suffix.slice(0, 5)}`;
    }
    return `v${majMin}.${epoch.slice(-4)}`;
  }
  const fallbackMatch = /^(\d+\.\d+)(?:\.\d+)?-(rulebased|synthetic|fallback|production)/i.exec(clean);
  if (fallbackMatch) {
    const [, majMin, kind] = fallbackMatch;
    return kind.toLowerCase() === 'rulebased' ? `v${majMin}-rule` : `v${majMin}-synth`;
  }
  if (/^\d+\.\d+(\.\d+)?$/.test(clean)) return `v${clean}`;
  return raw.length <= 12 ? raw : `${raw.slice(0, 11)}…`;
}
