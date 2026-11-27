import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { getMe, logout as apiLogout } from '../api/client';
import { clearSession, getStoredUser, getToken, onSessionChange, setSession } from './session';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(getToken());
  const [user, setUser] = useState(getStoredUser());
  const [endedReason, setEndedReason] = useState(null);

  useEffect(
    () =>
      onSessionChange(({ token: nextToken, user: nextUser, reason }) => {
        setToken(nextToken);
        setUser(nextUser);
        if (!nextToken && reason) setEndedReason(reason);
      }),
    []
  );

  // The stored profile can be stale (role changed by an admin); refresh it.
  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    getMe()
      .then((profile) => {
        if (!cancelled) setSession(null, profile);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [token]);

  const signIn = useCallback((accessToken, profile) => {
    setEndedReason(null);
    setSession(accessToken, profile);
  }, []);

  const signOut = useCallback(async () => {
    try {
      await apiLogout();
    } catch {
      // Local sign-out must work even when the API is unreachable.
    }
    clearSession('logout');
  }, []);

  const updateUser = useCallback((profile) => setSession(null, profile), []);

  const value = useMemo(
    () => ({
      token,
      user,
      role: user?.role || 'viewer',
      isAdmin: user?.role === 'admin',
      canRespond: user?.role === 'admin' || user?.role === 'analyst',
      endedReason,
      signIn,
      signOut,
      updateUser,
    }),
    [token, user, endedReason, signIn, signOut, updateUser]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider');
  return context;
}
