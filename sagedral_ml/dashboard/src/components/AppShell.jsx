import React, { useEffect, useRef, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import clsx from 'clsx';
import toast from 'react-hot-toast';
import {
  Activity,
  AlertTriangle,
  Ban,
  BrainCircuit,
  ChevronDown,
  Database,
  KeyRound,
  Layers,
  LayoutGrid,
  LogOut,
  Menu,
  ScrollText,
  Settings,
  UserCircle,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { initials } from '../lib/format';
import { LogoMark } from './Logo';
import { NotificationBell } from './NotificationBell';

function navGroups(T, isAdmin) {
  return [
    {
      label: T.nav_group_monitor,
      items: [
        { to: '/', label: T.menu_overview, icon: LayoutGrid, end: true },
        { to: '/alerts', label: T.menu_alerts, icon: AlertTriangle },
        { to: '/traffic', label: T.menu_traffic, icon: Activity },
        { to: '/model', label: T.menu_model_info, icon: BrainCircuit },
      ],
    },
    {
      label: T.nav_group_respond,
      items: [{ to: '/blocked-ips', label: T.menu_blocked_ips, icon: Ban }],
    },
    ...(isAdmin
      ? [
          {
            label: T.nav_group_admin,
            items: [
              { to: '/training', label: T.menu_training, icon: Database },
              { to: '/users', label: T.menu_users, icon: Users },
              { to: '/audit', label: T.menu_audit, icon: ScrollText },
              { to: '/settings', label: T.menu_settings, icon: Settings },
            ],
          },
        ]
      : []),
  ];
}

/** Narrow icon rail with hover labels. */
function Rail({ groups }) {
  return (
    <nav className="flex flex-col items-center gap-1 py-3" aria-label="Menu">
      {groups.map((group, index) => (
        <React.Fragment key={group.label}>
          {index > 0 && <span className="w-7 border-t border-line my-2" aria-hidden />}
          {group.items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              aria-label={item.label}
              className={({ isActive }) =>
                clsx(
                  'group relative w-10 h-10 flex items-center justify-center rounded-md transition-colors',
                  isActive ? 'bg-accent-soft text-accent' : 'text-[#4b4860] hover:bg-raised hover:text-ink'
                )
              }
            >
              <item.icon className="w-5 h-5" strokeWidth={1.6} aria-hidden />
              <span className="pointer-events-none absolute left-12 top-1/2 -translate-y-1/2 hidden group-hover:block group-focus-visible:block whitespace-nowrap rounded bg-chrome px-2 py-1 text-xs text-white shadow-overlay z-50">
                {item.label}
              </span>
            </NavLink>
          ))}
        </React.Fragment>
      ))}
    </nav>
  );
}

function MobileNav({ groups, onClose }) {
  return (
    <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
      {groups.map((group) => (
        <div key={group.label}>
          <p className="px-2 mb-1.5 text-xs font-medium uppercase tracking-wide text-muted">{group.label}</p>
          {group.items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={onClose}
              className={({ isActive }) =>
                clsx(
                  'flex items-center gap-2.5 h-9 px-2 rounded-md text-sm',
                  isActive ? 'bg-accent-soft text-accent font-medium' : 'text-ink hover:bg-raised'
                )
              }
            >
              <item.icon className="w-4 h-4" aria-hidden />
              {item.label}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  );
}

function UserMenu() {
  const { T } = useTranslation();
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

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

  const go = (path) => {
    setOpen(false);
    navigate(path);
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-haspopup="menu"
        className="flex items-center gap-2 h-9 pl-1 pr-2 rounded-md text-white/90 hover:bg-chrome-hover"
      >
        <span className="w-7 h-7 rounded-full bg-white/15 flex items-center justify-center text-xs font-semibold">
          {initials(user?.full_name || user?.username)}
        </span>
        <span className="hidden sm:block text-sm max-w-[10rem] truncate">{user?.username}</span>
        <ChevronDown className="w-4 h-4 opacity-70" aria-hidden />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 mt-1 w-56 card shadow-overlay py-1 z-40">
          <div className="px-3 py-2 border-b border-line">
            <p className="text-xs text-muted">{T.signed_in_as}</p>
            <p className="text-sm font-medium truncate">{user?.full_name || user?.username}</p>
            <p className="text-xs text-muted">{T[`role_${user?.role}`] || user?.role}</p>
          </div>
          <button role="menuitem" type="button" className="w-full flex items-center gap-2 px-3 h-9 text-sm hover:bg-raised" onClick={() => go('/profile')}>
            <UserCircle className="w-4 h-4 text-muted" /> {T.menu_profile}
          </button>
          <button role="menuitem" type="button" className="w-full flex items-center gap-2 px-3 h-9 text-sm hover:bg-raised" onClick={() => go('/profile#password')}>
            <KeyRound className="w-4 h-4 text-muted" /> {T.menu_change_password}
          </button>
          <div className="border-t border-line my-1" />
          <button
            role="menuitem"
            type="button"
            className="w-full flex items-center gap-2 px-3 h-9 text-sm text-bad hover:bg-raised"
            onClick={async () => {
              setOpen(false);
              await signOut();
            }}
          >
            <LogOut className="w-4 h-4" /> {T.menu_logout}
          </button>
        </div>
      )}
    </div>
  );
}

function ConnectionStatus() {
  const { T } = useTranslation();
  const { connected } = useRealtime();
  return (
    <span className="flex items-center gap-2 text-xs text-white/70" title={connected ? T.ws_connected_hint : T.ws_disconnected_hint}>
      <span className={clsx('w-2 h-2 rounded-full', connected ? 'bg-[#4ade80]' : 'bg-[#fbbf24]')} aria-hidden />
      <span className="hidden md:inline">{connected ? T.ws_connected : T.ws_disconnected}</span>
    </span>
  );
}

/** Live alert notifications, grouped so a burst does not flood the screen. */
function AlertNotifier() {
  const { t } = useTranslation();
  const pending = useRef([]);
  const timer = useRef(null);
  useRealtimeEvent('new_alert', (alert) => {
    pending.current.push(alert);
    if (timer.current) return;
    timer.current = setTimeout(() => {
      const batch = pending.current;
      pending.current = [];
      timer.current = null;
      if (batch.length > 1) {
        toast(t('toast_alert_many', { count: batch.length }), { id: 'alerts-burst' });
        return;
      }
      const a = batch[0];
      const params = { ip: a.src_ip, attack: a.attack_type, severity: a.severity };
      if (a.action_taken === 'BLOCKED') toast.error(t('toast_alert_blocked', params));
      else toast(t('toast_alert_alerted', params));
    }, 1500);
  });
  useEffect(() => () => clearTimeout(timer.current), []);
  return null;
}

export function AppShell({ children }) {
  const { T } = useTranslation();
  const { isAdmin } = useAuth();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const groups = navGroups(T, isAdmin);
  const items = [...groups.flatMap((g) => g.items), { to: '/profile', label: T.menu_profile }];
  const current = items.find((item) => (item.to === '/' ? location.pathname === '/' : location.pathname.startsWith(item.to)));

  return (
    <div className="min-h-screen flex flex-col">
      <header className="h-12 bg-chrome text-white flex items-center sticky top-0 z-30">
        <div className="hidden lg:flex w-16 h-full items-center justify-center border-r border-white/10">
          <LogoMark className="w-7 h-7" fill="#ffffff" stroke="#241a34" />
        </div>
        <button
          type="button"
          className="lg:hidden h-12 w-12 flex items-center justify-center hover:bg-chrome-hover"
          onClick={() => setMobileOpen(true)}
          aria-label="Menu"
        >
          <Menu className="w-5 h-5" />
        </button>
        <div className="flex items-center gap-3 px-4 text-sm min-w-0">
          <Layers className="w-4 h-4 text-white/80 hidden sm:block" aria-hidden />
          <span className="hidden sm:inline">{T.scope_global}</span>
          <span className="hidden sm:inline text-white/30">|</span>
          <span className="font-medium whitespace-nowrap">{T.app_brand}</span>
          {current && (
            <>
              <span className="text-white/30">|</span>
              <span className="underline underline-offset-4 decoration-white/40 truncate">{current.label}</span>
            </>
          )}
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-4 pr-3">
          <ConnectionStatus />
          <NotificationBell />
          <UserMenu />
        </div>
      </header>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/40" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-64 bg-surface border-r border-line flex flex-col">
            <div className="h-12 bg-chrome text-white flex items-center justify-between px-3">
              <span className="flex items-center gap-2 font-semibold">
                <LogoMark className="w-6 h-6" fill="#ffffff" stroke="#241a34" /> {T.app_brand}
              </span>
              <button type="button" className="h-9 w-9 flex items-center justify-center rounded hover:bg-chrome-hover" onClick={() => setMobileOpen(false)} aria-label={T.close}>
                <X className="w-4 h-4" />
              </button>
            </div>
            <MobileNav groups={groups} onClose={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex flex-1 min-h-0">
        <aside className="hidden lg:block w-16 shrink-0 bg-surface border-r border-line sticky top-12 h-[calc(100vh-3rem)]">
          <Rail groups={groups} />
        </aside>
        <main className="flex-1 min-w-0 px-4 lg:px-6 py-5">
          <div className="max-w-[1500px] mx-auto">{children}</div>
        </main>
      </div>
      <AlertNotifier />
    </div>
  );
}

export default AppShell;
