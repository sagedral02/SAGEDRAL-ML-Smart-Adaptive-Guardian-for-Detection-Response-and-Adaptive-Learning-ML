// Map API errors to translated, user-facing messages. Restored from the
// shipped bundle; whitelist pattern narrowed (2026-12-05) so server failures
// such as "Failed to persist whitelist changes" are no longer shown as
// "address is whitelisted".
import TET from '../i18n';

const PATTERNS = [
  [/invalid username or password/i, 'err_invalid_credentials'],
  [/temporarily locked/i, 'err_locked'],
  [/account is disabled/i, 'err_disabled'],
  [/could not validate credentials/i, 'err_session'],
  [/access denied/i, 'err_forbidden'],
  [/rate limit|too many requests/i, 'err_rate_limited'],
  [/current password is incorrect/i, 'err_current_password'],
  [/must differ from the current/i, 'err_password_same'],
  [/^password must/i, 'err_password_policy'],
  [/username already exists/i, 'err_username_exists'],
  [/username hanya|letters, numbers/i, 'err_username_format'],
  [/cannot (disable|change) own/i, 'err_self_change'],
  [/cannot delete own/i, 'err_self_delete'],
  [/last active administrator/i, 'err_last_admin'],
  [/overlaps whitelist|is whitelisted|whitelisted ip|protected/i, 'err_whitelisted'],
  [/firewall/i, 'err_firewall'],
  [/not found/i, 'err_not_found'],
  [/invalid ip|invalid ip\/cidr|ip address format/i, 'err_invalid_ip'],
];

function fill(template, params) {
  return Object.keys(params).reduce((str, key) => str.replaceAll(`{${key}}`, params[key]), template);
}

export function apiErrorMessage(error, fallbackKey = 'generic_error') {
  const response = error?.response;
  if (!response) return TET[fallbackKey];
  const status = response.status;
  let detail = response.data?.detail;
  if (detail && typeof detail === 'object' && !Array.isArray(detail)) detail = detail.message || JSON.stringify(detail);
  if (Array.isArray(detail)) detail = detail.map((item) => item.msg || item.message).join(' ');
  if (!detail && Array.isArray(response.data?.errors)) return TET.err_validation;
  const text = String(detail || '');
  for (const [pattern, key] of PATTERNS) {
    if (pattern.test(text)) {
      if (key === 'err_locked') {
        const retryAfter = Number(response.headers?.['retry-after'] || 0);
        return fill(TET.err_locked, { minutes: Math.max(1, Math.ceil(retryAfter / 60)) });
      }
      return TET[key];
    }
  }
  if (status === 401) return TET.err_session;
  if (status === 403) return TET.err_forbidden;
  if (status === 404) return TET.err_not_found;
  if (status === 422) return text || TET.err_validation;
  if (status === 429) return TET.err_rate_limited;
  return text || TET[fallbackKey];
}

export default apiErrorMessage;
