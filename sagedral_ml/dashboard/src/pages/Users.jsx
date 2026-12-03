import React, { useCallback, useEffect, useRef, useState } from 'react';
import clsx from 'clsx';
import toast from 'react-hot-toast';
import { KeyRound, Lock, MoreHorizontal, Search, Pencil, Power, Trash2, Unlock, UserPlus, Users as UsersIcon } from 'lucide-react';
import { createUser, deleteUser, getUsers, resetUserPassword, unlockUser, updateUser } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { NewPasswordFields, passwordProblems } from '../components/PasswordFields';
import { RoleBadge } from '../components/SeverityBadge';
import {
  Badge, Button, Card, Checkbox, ConfirmDialog, DataTable, Drawer, EmptyState, Field, Input, Modal, PageHeader, Pagination, Select, Toolbar,
} from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatRelative, initials } from '../lib/format';

const LIMIT = 25;
const ROLES = ['viewer', 'analyst', 'admin'];
const USERNAME_PATTERN = /^[A-Za-z0-9_-]{3,50}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function StatusBadge({ user }) {
  const { T } = useTranslation();
  if (!user.is_active) return <Badge tone="neutral">{T.status_disabled}</Badge>;
  if (user.locked) return <Badge tone="warn">{T.status_locked}</Badge>;
  if (user.must_change_password) return <Badge tone="accent">{T.status_must_change}</Badge>;
  return <Badge tone="ok" dot>{T.status_active}</Badge>;
}

function RolePicker({ value, onChange, disabled }) {
  const { T } = useTranslation();
  return (
    <div className="space-y-2" role="radiogroup">
      {ROLES.map((role) => (
        <label
          key={role}
          className={clsx(
            'flex items-start gap-3 rounded-md border p-3 cursor-pointer transition-colors',
            value === role ? 'border-accent bg-accent-soft' : 'border-line hover:bg-raised',
            disabled && 'opacity-60 cursor-not-allowed'
          )}
        >
          <input
            type="radio"
            name="role"
            value={role}
            checked={value === role}
            onChange={() => onChange(role)}
            disabled={disabled}
            className="mt-0.5 accent-accent"
          />
          <span>
            <span className="block text-sm font-medium text-ink">{T[`role_${role}`]}</span>
            <span className="block text-xs text-muted mt-0.5">{T[`role_${role}_desc`]}</span>
          </span>
        </label>
      ))}
    </div>
  );
}

function UserDrawer({ open, user, isSelf, onClose, onSaved }) {
  const { t, T } = useTranslation();
  const creating = !user;
  const [form, setForm] = useState({});
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [confirmRole, setConfirmRole] = useState(false);

  useEffect(() => {
    if (!open) return;
    setForm({
      username: user?.username || '',
      full_name: user?.full_name || '',
      email: user?.email || '',
      role: user?.role || 'viewer',
    });
    setPassword('');
    setConfirm('');
    setSubmitted(false);
  }, [open, user]);

  const errors = {
    username: creating && !USERNAME_PATTERN.test(form.username || '') ? T.err_username_format : null,
    email: form.email && !EMAIL_PATTERN.test(form.email) ? T.field_email_invalid : null,
    password: creating && (passwordProblems(password, form.username).length || password !== confirm) ? true : null,
  };
  const valid = !errors.username && !errors.email && !errors.password;
  const roleChanged = !creating && form.role !== user.role;

  const persist = async () => {
    setSaving(true);
    try {
      if (creating) {
        await createUser({
          username: form.username.trim(),
          password,
          role: form.role,
          full_name: form.full_name.trim() || null,
          email: form.email.trim() || null,
        });
        toast.success(t('user_created', { username: form.username.trim() }));
      } else {
        const payload = { full_name: form.full_name.trim(), email: form.email.trim() };
        if (roleChanged) payload.role = form.role;
        await updateUser(user.id, payload);
        toast.success(t('user_updated', { username: user.username }));
      }
      setConfirmRole(false);
      onSaved();
      onClose();
    } catch (err) {
      toast.error(apiErrorMessage(err));
      setConfirmRole(false);
    } finally {
      setSaving(false);
    }
  };

  const submit = (event) => {
    event?.preventDefault();
    setSubmitted(true);
    if (!valid) return;
    if (roleChanged) setConfirmRole(true);
    else persist();
  };

  return (
    <>
      <Drawer
        open={open}
        onClose={onClose}
        title={creating ? T.user_form_create : t('user_form_edit', { username: user?.username })}
        footer={
          <>
            <Button onClick={onClose}>{T.cancel}</Button>
            <Button variant="primary" loading={saving} onClick={submit}>{creating ? T.user_form_create : T.save}</Button>
          </>
        }
      >
        <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label={T.field_username} required={creating} help={creating ? T.field_username_help : null} error={submitted ? errors.username : null}>
            <Input
              value={form.username || ''}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
              disabled={!creating}
              autoComplete="off"
              maxLength={50}
              className="font-mono"
            />
          </Field>
          <Field label={T.field_full_name}>
            <Input value={form.full_name || ''} onChange={(e) => setForm({ ...form, full_name: e.target.value })} maxLength={150} />
          </Field>
          <Field label={T.field_email} error={submitted ? errors.email : null}>
            <Input type="email" value={form.email || ''} onChange={(e) => setForm({ ...form, email: e.target.value })} maxLength={255} />
          </Field>
          <div>
            <p className="label">{T.field_role}</p>
            <RolePicker value={form.role} onChange={(role) => setForm({ ...form, role })} disabled={isSelf} />
            {isSelf && <p className="help">{T.self_row_hint}</p>}
          </div>
          {creating && (
            <div className="pt-2 border-t border-line">
              <NewPasswordFields
                value={password}
                confirm={confirm}
                onChange={setPassword}
                onConfirmChange={setConfirm}
                username={form.username}
                showErrors={submitted}
              />
            </div>
          )}
        </form>
      </Drawer>
      <ConfirmDialog
        open={confirmRole}
        title={t('confirm_role_title', { username: user?.username || '' })}
        body={t('confirm_role_body', { from: T[`role_${user?.role}`] || '', to: T[`role_${form.role}`] || '' })}
        confirmLabel={T.save}
        danger={user?.role === 'admin'}
        loading={saving}
        onCancel={() => setConfirmRole(false)}
        onConfirm={persist}
      />
    </>
  );
}

function ResetPasswordModal({ user, onClose, onDone }) {
  const { t, T } = useTranslation();
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [requireChange, setRequireChange] = useState(true);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setPassword('');
    setConfirm('');
    setRequireChange(true);
    setSubmitted(false);
  }, [user]);

  const submit = async () => {
    setSubmitted(true);
    if (passwordProblems(password, user.username).length || password !== confirm) return;
    setBusy(true);
    try {
      await resetUserPassword(user.id, { new_password: password, require_change: requireChange });
      toast.success(t('user_password_reset_done', { username: user.username }));
      onDone();
      onClose();
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(user)}
      title={`${T.user_reset_password} · ${user?.username || ''}`}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{T.cancel}</Button>
          <Button variant="primary" icon={KeyRound} loading={busy} onClick={submit}>{T.user_reset_password}</Button>
        </>
      }
    >
      {user && (
        <div>
          <NewPasswordFields
            value={password}
            confirm={confirm}
            onChange={setPassword}
            onConfirmChange={setConfirm}
            username={user.username}
            showErrors={submitted}
            newLabel={T.password_new}
          />
          <div className="mt-4">
            <Checkbox checked={requireChange} onChange={(e) => setRequireChange(e.target.checked)} label={T.reset_require_change} />
          </div>
        </div>
      )}
    </Modal>
  );
}

function RowMenu({ user, isSelf, onAction }) {
  const { T } = useTranslation();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const close = (event) => ref.current && !ref.current.contains(event.target) && setOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);

  const items = [
    { key: 'edit', label: T.edit, icon: Pencil },
    !isSelf && { key: 'reset', label: T.user_reset_password, icon: KeyRound },
    !isSelf && user.locked && { key: 'unlock', label: T.user_unlock, icon: Unlock },
    !isSelf && { key: 'toggle', label: user.is_active ? T.user_disable : T.user_enable, icon: Power },
    !isSelf && { key: 'delete', label: T.delete, icon: Trash2, danger: true },
  ].filter(Boolean);

  return (
    <div className="relative inline-block" ref={ref} onClick={(e) => e.stopPropagation()}>
      <Button size="sm" variant="ghost" icon={MoreHorizontal} onClick={() => setOpen((v) => !v)} aria-label={T.actions} aria-haspopup="menu" aria-expanded={open} />
      {open && (
        <div role="menu" className="absolute right-0 mt-1 w-48 card shadow-overlay py-1 z-30 text-left">
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              className={clsx('w-full flex items-center gap-2 px-3 h-9 text-sm hover:bg-raised', item.danger ? 'text-bad' : 'text-ink')}
              onClick={() => {
                setOpen(false);
                onAction(item.key, user);
              }}
            >
              <item.icon className="w-4 h-4" aria-hidden />
              {item.label}
            </button>
          ))}
          {isSelf && <p className="px-3 py-2 text-xs text-muted border-t border-line">{T.self_row_hint}</p>}
        </div>
      )}
    </div>
  );
}

export function Users() {
  const { t, T } = useTranslation();
  const { user: me } = useAuth();
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState('');
  const [debounced, setDebounced] = useState('');
  const [role, setRole] = useState('');
  const [status, setStatus] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [drawer, setDrawer] = useState({ open: false, user: null });
  const [resetTarget, setResetTarget] = useState(null);
  const [pending, setPending] = useState(null); // { kind, user }
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setDebounced(query.trim()), 300);
    return () => clearTimeout(timer);
  }, [query]);
  useEffect(() => setPage(1), [debounced, role, status]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await getUsers({ page, limit: LIMIT, q: debounced || undefined, role: role || undefined, status: status || undefined });
      setRows(result.data || []);
      setTotal(result.total ?? (result.data || []).length);
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, [page, debounced, role, status]);

  useEffect(() => {
    load();
  }, [load]);

  const onAction = async (kind, user) => {
    if (kind === 'edit') return setDrawer({ open: true, user });
    if (kind === 'reset') return setResetTarget(user);
    if (kind === 'unlock') {
      try {
        await unlockUser(user.id);
        toast.success(t('user_unlocked', { username: user.username }));
        load();
      } catch (err) {
        toast.error(apiErrorMessage(err));
      }
      return undefined;
    }
    return setPending({ kind, user });
  };

  const confirmPending = async () => {
    const { kind, user } = pending;
    setBusy(true);
    try {
      if (kind === 'delete') {
        await deleteUser(user.id);
        toast.success(t('user_deleted', { username: user.username }));
      } else {
        await updateUser(user.id, { is_active: !user.is_active });
        toast.success(t('user_updated', { username: user.username }));
      }
      setPending(null);
      load();
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const pendingText = (() => {
    if (!pending) return {};
    const username = pending.user.username;
    if (pending.kind === 'delete') return { title: t('confirm_delete_title', { username }), body: T.confirm_delete_body, label: T.delete, danger: true };
    if (pending.user.is_active) return { title: t('confirm_disable_title', { username }), body: T.confirm_disable_body, label: T.user_disable, danger: true };
    return { title: t('confirm_enable_title', { username }), body: T.confirm_enable_body, label: T.user_enable, danger: false };
  })();

  const columns = [
    {
      key: 'user',
      header: T.col_user,
      render: (u) => (
        <div className="flex items-center gap-3 min-w-0">
          <span className="w-8 h-8 shrink-0 rounded-full bg-accent-soft text-accent-ink flex items-center justify-center text-xs font-semibold" aria-hidden>
            {initials(u.full_name || u.username)}
          </span>
          <div className="min-w-0">
            <p className="font-medium text-ink truncate">
              {u.full_name || u.username}
              {u.id === me?.id && <span className="ml-2 text-xs text-muted font-normal">({T.you})</span>}
            </p>
            <p className="text-xs text-muted truncate"><span className="mono">{u.username}</span>{u.email ? ` · ${u.email}` : ''}</p>
          </div>
        </div>
      ),
    },
    { key: 'role', header: T.col_role, render: (u) => <RoleBadge role={u.role} /> },
    { key: 'status', header: T.col_status, render: (u) => <StatusBadge user={u} /> },
    {
      key: 'last',
      header: T.col_last_login,
      render: (u) => <span className="text-muted whitespace-nowrap" title={u.last_login ? formatDateTime(u.last_login) : ''}>{u.last_login ? formatRelative(u.last_login) : T.never}</span>,
    },
    { key: 'actions', header: '', className: 'text-right w-12', render: (u) => <RowMenu user={u} isSelf={u.id === me?.id} onAction={onAction} /> },
  ];

  return (
    <>
      <PageHeader
        title={T.users_title}
        subtitle={T.users_subtitle}
        actions={<Button variant="primary" icon={UserPlus} onClick={() => setDrawer({ open: true, user: null })}>{T.users_add}</Button>}
      />
      <Card flush>
        <Toolbar aside={<span className="tabular-nums">{t('users_total', { total })}</span>}>
          <div className="relative flex-1 min-w-[14rem] max-w-md">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-4 h-4 text-muted pointer-events-none" aria-hidden />
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.users_search} aria-label={T.search} className="pl-8" />
          </div>
          <Select value={role} onChange={(e) => setRole(e.target.value)} className="w-40" aria-label={T.users_filter_role}>
            <option value="">{T.users_filter_role}: {T.filter_all}</option>
            {ROLES.map((r) => <option key={r} value={r}>{T[`role_${r}`]}</option>)}
          </Select>
          <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-44" aria-label={T.users_filter_status}>
            <option value="">{T.users_filter_status}: {T.filter_all}</option>
            <option value="active">{T.status_active}</option>
            <option value="disabled">{T.status_disabled}</option>
            <option value="locked">{T.status_locked}</option>
          </Select>
        </Toolbar>
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(u) => u.id}
          loading={loading}
          error={error}
          onRetry={load}
          onRowClick={(u) => setDrawer({ open: true, user: u })}
          empty={<EmptyState icon={UsersIcon} title={T.users_empty} />}
        />
        {total > LIMIT && <Pagination page={page} limit={LIMIT} total={total} onPage={setPage} />}
      </Card>

      <UserDrawer
        open={drawer.open}
        user={drawer.user}
        isSelf={drawer.user?.id === me?.id}
        onClose={() => setDrawer({ open: false, user: null })}
        onSaved={load}
      />
      <ResetPasswordModal user={resetTarget} onClose={() => setResetTarget(null)} onDone={load} />
      <ConfirmDialog
        open={Boolean(pending)}
        title={pendingText.title}
        body={pendingText.body}
        confirmLabel={pendingText.label}
        danger={pendingText.danger}
        loading={busy}
        onCancel={() => setPending(null)}
        onConfirm={confirmPending}
      />
    </>
  );
}

export default Users;
