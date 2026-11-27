import React, { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useAuth } from '../auth/AuthContext';

const RealtimeContext = createContext({ connected: false, subscribe: () => () => {} });

const MIN_DELAY = 1000;
const MAX_DELAY = 30000;

/** One authenticated WebSocket for the whole app, with capped backoff. */
export function RealtimeProvider({ children }) {
  const { token } = useAuth();
  const [connected, setConnected] = useState(false);
  const listeners = useRef(new Set());

  useEffect(() => {
    if (!token) {
      setConnected(false);
      return undefined;
    }
    let socket = null;
    let timer = null;
    let delay = MIN_DELAY;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      socket = new WebSocket(`${protocol}//${window.location.host}/ws/alerts?token=${encodeURIComponent(token)}`);
      socket.onopen = () => {
        delay = MIN_DELAY;
        setConnected(true);
        socket.send(JSON.stringify({ action: 'subscribe', topic: '*' }));
      };
      socket.onmessage = (event) => {
        let message;
        try {
          message = JSON.parse(event.data);
        } catch {
          return;
        }
        if (message.event === 'ping') {
          socket.send(JSON.stringify({ action: 'ping' }));
          return;
        }
        listeners.current.forEach((fn) => fn(message.event, message.data));
      };
      socket.onclose = (event) => {
        setConnected(false);
        if (stopped) return;
        // 1008 = policy violation (token rejected): do not hammer the server.
        const wait = event.code === 1008 ? MAX_DELAY : delay;
        delay = Math.min(delay * 2, MAX_DELAY);
        timer = setTimeout(connect, wait);
      };
      socket.onerror = () => {
        // onclose follows and schedules the retry.
      };
    };

    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      if (socket && socket.readyState <= 1) socket.close();
      setConnected(false);
    };
  }, [token]);

  const value = useMemo(
    () => ({
      connected,
      subscribe: (fn) => {
        listeners.current.add(fn);
        return () => listeners.current.delete(fn);
      },
    }),
    [connected]
  );

  return <RealtimeContext.Provider value={value}>{children}</RealtimeContext.Provider>;
}

export function useRealtime() {
  return useContext(RealtimeContext);
}

/** Call ``handler(data)`` for every event named ``eventName``. */
export function useRealtimeEvent(eventName, handler) {
  const { subscribe } = useRealtime();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(
    () =>
      subscribe((event, data) => {
        if (event === eventName) ref.current(data);
      }),
    [subscribe, eventName]
  );
}
