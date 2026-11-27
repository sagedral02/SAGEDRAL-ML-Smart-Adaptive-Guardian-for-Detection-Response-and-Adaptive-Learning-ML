// Session storage plus a tiny event bus so the API client, WebSocket and React
// tree all agree on whether the user is signed in.
const TOKEN_KEY = 'sagedral_token';
const USER_KEY = 'sagedral_user';
const listeners = new Set();

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser() {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY) || 'null');
  } catch {
    return null;
  }
}

export function setSession(token, user) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  if (user) localStorage.setItem(USER_KEY, JSON.stringify(user));
  listeners.forEach((fn) => fn({ token: getToken(), user: getStoredUser(), reason: null }));
}

export function clearSession(reason = 'logout') {
  const hadToken = Boolean(getToken());
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
  if (hadToken) listeners.forEach((fn) => fn({ token: null, user: null, reason }));
}

export function onSessionChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

// Keep tabs in sync.
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key === TOKEN_KEY || event.key === USER_KEY) {
      listeners.forEach((fn) => fn({ token: getToken(), user: getStoredUser(), reason: event.newValue ? null : 'logout' }));
    }
  });
}
