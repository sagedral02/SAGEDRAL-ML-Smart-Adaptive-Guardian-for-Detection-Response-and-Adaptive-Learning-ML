import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

// sec17.F: light / dark / follow-the-OS. The choice is a per-browser convenience
// (localStorage, best effort); the resolved theme is stamped on <html data-theme>
// so index.css swaps the token values in one place.
const STORAGE_KEY = 'sagedral_theme';
const MODES = ['system', 'light', 'dark'];

function readMode() {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return MODES.includes(value) ? value : 'system';
  } catch {
    return 'system';
  }
}

function systemPrefersDark() {
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches;
}

const ThemeContext = createContext({ mode: 'system', resolved: 'light', setMode: () => {}, cycle: () => {} });

export function ThemeProvider({ children }) {
  const [mode, setModeState] = useState(readMode);
  const [osDark, setOsDark] = useState(systemPrefersDark);

  useEffect(() => {
    const query = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!query) return undefined;
    const onChange = (event) => setOsDark(event.matches);
    query.addEventListener('change', onChange);
    return () => query.removeEventListener('change', onChange);
  }, []);

  const resolved = mode === 'system' ? (osDark ? 'dark' : 'light') : mode;

  useEffect(() => {
    document.documentElement.dataset.theme = resolved;
  }, [resolved]);

  const setMode = useCallback((next) => {
    setModeState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* storage unavailable: theme still applies for this page view */
    }
  }, []);

  const cycle = useCallback(() => setMode(MODES[(MODES.indexOf(mode) + 1) % MODES.length]), [mode, setMode]);

  const value = useMemo(() => ({ mode, resolved, setMode, cycle }), [mode, resolved, setMode, cycle]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  return useContext(ThemeContext);
}

export default ThemeContext;
