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
  LayoutGrid,
  LogOut,
  Menu,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Settings,
  Sun,
  UserCircle,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { useTheme } from '../theme/ThemeContext';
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

const COLLAPSE_KEY = 'sagedral_nav_collapsed';

function readCollapsed() {
  try {
    return localStorage.getItem(COLLAPSE_KEY) === '1';
  } catch {
    return false;
  }
}

/** sec17.F: dense dark navigation; collapses to an icon rail with hover labels. */
function Sidebar({ groups, collapsed, onToggle }) {
  const { T } = useTranslation();
  return (
    <aside
      className={clsx(
        'hidden lg:flex flex-col shrink-0 bg-chrome text-chrome-ink sticky top-0 h-screen border-r border-chrome-line transition-[width] duration-150',
        collapsed ? 'w-16' : 'w-56'
      )}
    >
      <div className={clsx('h-12 flex items-center gap-2.5 border-b border-chrome-line shrink-0', collapsed ? 'justify-center' : 'px-4')}>
        <LogoMark className="w-7 h-7 shrink-0 text-white" fill="currentColor" stroke="rgb(var(--chrome))" />
        {!collapsed && (
          <span className="min-w-0">
            <span className="block text-sm font-semibold text-white leading-tight truncate">{T.app_brand}</span>
            <span className="block text-[11px] text-chrome-ink/70 leading-tight">{T.app_product}</span>
          </span>
        )}
      </div>
      <nav className={clsx('flex-1 overflow-y-auto py-3', collapsed ? 'px-3' : 'px-2.5')} aria-label="Menu">
        {groups.map((group, index) => (
          <div key={group.label} className={index > 0 ? 'mt-4' : undefined}>
            {collapsed ? (
              index > 0 && <span className="block mx-auto w-7 border-t border-chrome-line mb-3" aria-hidden />
            ) : (
              <p className="px-2 mb-1 text-[11px] font-medium uppercase tracking-wider text-chrome-ink/55">{group.label}</p>
            )}
            {group.items.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                aria-label={collapsed ? item.label : undefined}
                className={({ isActive }) =>
                  clsx(
                    'group relative flex items-center gap-2.5 h-9 rounded-md text-[13px] transition-colors mb-0.5',
                    collapsed ? 'w-10 justify-center' : 'px-2.5',
                    isActive
                      ? 'bg-chrome-hover text-white font-medium before:absolute before:left-0 before:top-2 before:bottom-2 before:w-[3px] before:rounded-r before:bg-accent'
                      : 'hover:bg-chrome-hover hover:text-white'
                  )
                }
              >
                <item.icon className="w-[18px] h-[18px] shrink-0" strokeWidth={1.7} aria-hidden />
                {collapsed ? (
                  <span className="pointer-events-none absolute left-12 top-1/2 -translate-y-1/2 hidden group-hover:block group-focus-visible:block whitespace-nowrap rounded bg-chrome border border-chrome-line px-2 py-1 text-xs text-white shadow-overlay z-50">
                    {item.label}
                  </span>
                ) : (
                  <span className="truncate">{item.label}</span>
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <button
        type="button"
        onClick={onToggle}
        className={clsx(
          'h-10 flex items-center gap-2.5 border-t border-chrome-line text-xs hover:bg-chrome-hover hover:text-white shrink-0',
          collapsed ? 'justify-center' : 'px-5'
        )}
        aria-label={collapsed ? T.nav_expand : T.nav_collapse}
        title={collapsed ? T.nav_expand : T.nav_collapse}
      >
        {collapsed ? <PanelLeftOpen className="w-4 h-4" aria-hidden /> : <PanelLeftClose className="w-4 h-4" aria-hidden />}
        {!collapsed && T.nav_collapse}
      </button>
    </aside>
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
        className="flex items-center gap-2 h-9 pl-1 pr-2 rounded-md text-ink hover:bg-raised"
      >
        <span className="w-7 h-7 rounded-full bg-accent-soft text-accent-ink flex items-center justify-center text-xs font-semibold">
          {initials(user?.full_name || user?.username)}
        </span>
        <span className="hidden sm:block text-sm max-w-[10rem] truncate">{user?.username}</span>
        <ChevronDown className="w-4 h-4 text-muted" aria-hidden />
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
    <span
      className="flex items-center gap-2 h-7 px-2.5 rounded-full border border-line text-xs text-muted"
      title={connected ? T.ws_connected_hint : T.ws_disconnected_hint}
    >
      <span className="relative flex w-2 h-2" aria-hidden>
        {connected && <span className="absolute inset-0 rounded-full bg-ok opacity-60 animate-ping" />}
        <span className={clsx('relative w-2 h-2 rounded-full', connected ? 'bg-ok' : 'bg-warn')} />
      </span>
      <span className="hidden md:inline">{connected ? T.ws_connected : T.ws_disconnected}</span>
    </span>
  );
}

const THEME_ICON = { system: Monitor, light: Sun, dark: Moon };

/** Cycles follow-OS -> light -> dark. */
function ThemeSwitch() {
  const { T } = useTranslation();
  const { mode, cycle } = useTheme();
  const Icon = THEME_ICON[mode];
  const label = `${T.theme_label}: ${T[`theme_${mode}`]}`;
  return (
    <button
      type="button"
      onClick={cycle}
      className="h-9 w-9 flex items-center justify-center rounded-md text-muted hover:text-ink hover:bg-raised"
      aria-label={label}
      title={label}
    >
      <Icon className="w-[18px] h-[18px]" strokeWidth={1.7} aria-hidden />
    </button>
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
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const groups = navGroups(T, isAdmin);
  const items = [
    ...groups.flatMap((g) => g.items.map((item) => ({ ...item, group: g.label }))),
    { to: '/profile', label: T.menu_profile },
  ];
  const current = items.find((item) => (item.to === '/' ? location.pathname === '/' : location.pathname.startsWith(item.to)));

  const toggleCollapsed = () =>
    setCollapsed((value) => {
      try {
        localStorage.setItem(COLLAPSE_KEY, value ? '0' : '1');
      } catch {
        /* per-browser convenience only */
      }
      return !value;
    });

  return (
    <div className="min-h-screen flex">
      <Sidebar groups={groups} collapsed={collapsed} onToggle={toggleCollapsed} />

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-64 bg-surface border-r border-line flex flex-col">
            <div className="h-12 bg-chrome text-white flex items-center justify-between px-3">
              <span className="flex items-center gap-2 font-semibold">
                <LogoMark className="w-6 h-6" fill="currentColor" stroke="rgb(var(--chrome))" /> {T.app_brand}
              </span>
              <button
                type="button"
                className="h-9 w-9 flex items-center justify-center rounded hover:bg-chrome-hover"
                onClick={() => setMobileOpen(false)}
                aria-label={T.close}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <MobileNav groups={groups} onClose={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-12 bg-surface border-b border-line flex items-center gap-2 sticky top-0 z-30 px-2 lg:px-5">
          <button
            type="button"
            className="lg:hidden h-9 w-9 flex items-center justify-center rounded-md text-ink hover:bg-raised"
            onClick={() => setMobileOpen(true)}
            aria-label="Menu"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="flex items-center gap-2 text-sm min-w-0">
            {current?.group && <span className="hidden sm:inline text-muted whitespace-nowrap">{current.group}</span>}
            {current?.group && (
              <span className="hidden sm:inline text-muted/50" aria-hidden>
                /
              </span>
            )}
            <span className="font-medium text-ink truncate">{current?.label || T.app_brand}</span>
          </div>
          <div className="flex-1" />
          <div className="flex items-center gap-1.5 sm:gap-2">
            <ConnectionStatus />
            <ThemeSwitch />
            <NotificationBell />
            <span className="w-px h-6 bg-line mx-1" aria-hidden />
            <UserMenu />
          </div>
        </header>
        <main className="flex-1 min-w-0 px-4 lg:px-6 py-5">
          <div className="max-w-[1600px] mx-auto">{children}</div>
        </main>
      </div>
      <AlertNotifier />
    </div>
  );
}

export default AppShell;
