import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import { Ban, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { addWhitelist, blockIP, getBlockedIPs, getConfig, getWhitelist, removeWhitelist, unblockIP } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import {
  Badge, Button, Card, ConfirmDialog, DataTable, EmptyState, Field, Input, Modal, PageHeader, Select, Tabs,
} from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatRelative } from '../lib/format';

const IP_PATTERN = /^[0-9a-fA-F:.]+(\/\d{1,3})?$/;
const DURATIONS = [
  [900, 'duration_15m'],
  [3600, 'duration_1h'],
  [86400, 'duration_24h'],
  [604800, 'duration_7d'],
  [0, 'duration_perm'],
];

function BlockModal({ open, onClose, onDone }) {
  const { t, T } = useTranslation();
  const [ip, setIp] = useState('');
  const [reason, setReason] = useState('');
  const [duration, setDuration] = useState(3600);
  const [submitted, setSubmitted] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const invalid = !IP_PATTERN.test(ip.trim()) || ip.includes('/');

  useEffect(() => {
    if (open) {
      setIp('');
      setReason('');
      setDuration(3600);
      setSubmitted(false);
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    try {
      await blockIP({ ip: ip.trim(), reason: reason.trim() || 'Manual block from dashboard', duration_seconds: Number(duration) });
      toast.success(t('block_success', { ip: ip.trim() }));
      setConfirming(false);
      onDone();
      onClose();
    } catch (err) {
      toast.error(apiErrorMessage(err));
      setConfirming(false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Modal
        open={open && !confirming}
        title={T.blocked_add}
        onClose={onClose}
        footer={
          <>
            <Button onClick={onClose}>{T.cancel}</Button>
            <Button
              variant="danger"
              icon={Ban}
              onClick={() => {
                setSubmitted(true);
                if (!invalid) setConfirming(true);
              }}
            >
              {T.blocked_add}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label={T.block_form_ip} required error={submitted && invalid ? T.err_invalid_ip : null}>
            <Input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.88.66" className="font-mono" />
          </Field>
          <Field label={T.block_form_reason}>
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder={T.block_form_reason_ph} maxLength={1000} />
          </Field>
          <Field label={T.block_form_duration}>
            <Select value={duration} onChange={(e) => setDuration(e.target.value)}>
              {DURATIONS.map(([value, key]) => (
                <option key={value} value={value}>{T[key]}</option>
              ))}
            </Select>
          </Field>
        </div>
      </Modal>
      <ConfirmDialog
        open={confirming}
        title={t('confirm_block_title', { ip: ip.trim() })}
        body={t('confirm_block_body', { ip: ip.trim() })}
        confirmLabel={T.blocked_add}
        loading={busy}
        onCancel={() => setConfirming(false)}
        onConfirm={submit}
      />
    </>
  );
}

function WhitelistModal({ open, onClose, onDone }) {
  const { t, T } = useTranslation();
  const [entry, setEntry] = useState('');
  const [note, setNote] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const invalid = !IP_PATTERN.test(entry.trim());

  useEffect(() => {
    if (open) {
      setEntry('');
      setNote('');
      setSubmitted(false);
    }
  }, [open]);

  const submit = async (event) => {
    event?.preventDefault();
    setSubmitted(true);
    if (invalid) return;
    setBusy(true);
    try {
      await addWhitelist({ ip: entry.trim(), note: note.trim() });
      toast.success(t('whitelist_added', { ip: entry.trim() }));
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
      open={open}
      title={T.whitelist_add}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{T.cancel}</Button>
          <Button variant="primary" icon={Plus} loading={busy} onClick={submit}>{T.whitelist_add}</Button>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4">
        <Field label={T.whitelist_entry} required error={submitted && invalid ? T.err_invalid_ip : null}>
          <Input value={entry} onChange={(e) => setEntry(e.target.value)} placeholder={T.whitelist_entry_ph} className="font-mono" />
        </Field>
        <Field label={T.whitelist_note}>
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder={T.whitelist_note_ph} maxLength={500} />
        </Field>
      </form>
    </Modal>
  );
}

export function BlockedIPs() {
  const { t, T } = useTranslation();
  const { canRespond, isAdmin } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab = ['whitelist', 'history'].includes(params.get('tab')) ? params.get('tab') : 'blocked';
  const [blocked, setBlocked] = useState([]);
  const [history, setHistory] = useState([]);
  const [whitelist, setWhitelist] = useState([]);
  const [protectedNets, setProtectedNets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [query, setQuery] = useState('');
  const [blockOpen, setBlockOpen] = useState(false);
  const [whitelistOpen, setWhitelistOpen] = useState(false);
  const [pendingUnblock, setPendingUnblock] = useState(null);
  const [pendingRemove, setPendingRemove] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [b, w] = await Promise.all([getBlockedIPs({ include_inactive: true }), getWhitelist()]);
      const all = b.data || [];
      setBlocked(all.filter((row) => row.is_active !== false));
      setHistory(all.filter((row) => row.is_active === false));
      setWhitelist(w.data || []);
      setError(null);
      getConfig()
        .then((config) => setProtectedNets(config?.ips?.protected_networks || []))
        .catch(() => setProtectedNets([]));
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const filteredBlocked = useMemo(
    () => blocked.filter((row) => !query || row.ip.includes(query.trim()) || (row.reason || '').toLowerCase().includes(query.toLowerCase())),
    [blocked, query]
  );

  const whitelistRows = useMemo(
    () => [
      ...whitelist.map((row) => ({ ...row, kind: 'whitelist' })),
      ...protectedNets.map((ip) => ({ ip, note: T.protected_from_config, kind: 'protected' })),
    ],
    [whitelist, protectedNets, T]
  );

  const act = async (fn, message, reset) => {
    setBusy(true);
    try {
      await fn();
      toast.success(message);
      reset();
      load();
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const blockedColumns = [
    { key: 'ip', header: T.col_ip, render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'at', header: T.col_blocked_at, render: (r) => <span className="text-muted whitespace-nowrap" title={formatDateTime(r.blocked_at)}>{formatRelative(r.blocked_at)}</span> },
    {
      key: 'exp',
      header: T.col_expires,
      render: (r) => (r.auto_unblock_at ? <span className="mono text-muted">{formatDateTime(r.auto_unblock_at)}</span> : <Badge>{T.blocked_permanent}</Badge>),
    },
    { key: 'reason', header: T.col_reason, className: 'max-w-xs truncate', render: (r) => <span title={r.reason}>{r.reason || T.empty_dash}</span> },
    { key: 'by', header: T.col_by, render: (r) => (r.blocked_by === 'system' ? <Badge tone="accent">{T.blocked_by_system}</Badge> : <Badge>{r.blocked_by}</Badge>) },
    ...(canRespond
      ? [{
          key: 'actions',
          header: '',
          className: 'text-right',
          render: (r) => (
            <Button size="sm" icon={ShieldCheck} onClick={(e) => { e.stopPropagation(); setPendingUnblock(r.ip); }}>
              {T.unblock}
            </Button>
          ),
        }]
      : []),
  ];

  const filteredHistory = useMemo(
    () => history.filter((row) => !query || row.ip.includes(query.trim()) || (row.reason || '').toLowerCase().includes(query.toLowerCase())),
    [history, query]
  );

  const historyColumns = [
    { key: 'ip', header: T.col_ip, render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'at', header: T.col_blocked_at, render: (r) => <span className="mono text-muted whitespace-nowrap">{formatDateTime(r.blocked_at)}</span> },
    {
      key: 'end',
      header: T.col_expires, // DB keeps the scheduled auto-unblock time, not the actual release time
      render: (r) => (r.auto_unblock_at ? <span className="mono text-muted whitespace-nowrap">{formatDateTime(r.auto_unblock_at)}</span> : <span className="text-muted">{T.empty_dash}</span>),
    },
    { key: 'reason', header: T.col_reason, className: 'max-w-xs truncate', render: (r) => <span title={r.reason}>{r.reason || T.empty_dash}</span> },
    { key: 'by', header: T.col_by, render: (r) => (r.blocked_by === 'system' ? <Badge tone="accent">{T.blocked_by_system}</Badge> : <Badge>{r.blocked_by}</Badge>) },
    { key: 'status', header: T.col_status, render: () => <Badge tone="ok">{T.status_released}</Badge> },
  ];

  const whitelistColumns = [
    { key: 'ip', header: T.whitelist_entry, render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'note', header: T.whitelist_note, render: (r) => <span className="text-muted">{r.note || T.empty_dash}</span> },
    ...(isAdmin
      ? [{
          key: 'actions',
          header: '',
          className: 'text-right',
          render: (r) =>
            r.kind === 'whitelist' ? (
              <Button size="sm" variant="ghost" icon={Trash2} onClick={() => setPendingRemove(r.ip)} aria-label={T.delete} />
            ) : null,
        }]
      : []),
  ];

  return (
    <>
      <PageHeader
        title={T.blocked_title}
        subtitle={T.blocked_subtitle}
        actions={
          <>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />
            {tab === 'blocked' && canRespond && <Button variant="primary" icon={Ban} onClick={() => setBlockOpen(true)}>{T.blocked_add}</Button>}
            {tab === 'whitelist' && isAdmin && <Button variant="primary" icon={Plus} onClick={() => setWhitelistOpen(true)}>{T.whitelist_add}</Button>}
          </>
        }
      />

      <Tabs
        value={tab}
        onChange={(value) => setParams(value === 'blocked' ? {} : { tab: value })}
        tabs={[
          { value: 'blocked', label: T.tab_blocked, count: blocked.length },
          { value: 'history', label: T.tab_history, count: history.length },
          { value: 'whitelist', label: T.tab_whitelist, count: whitelistRows.length },
        ]}
      />

      {tab === 'history' ? (
        <Card flush>
          <div className="p-4 border-b border-line flex flex-wrap items-center justify-between gap-3">
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.blocked_search} className="max-w-xs" />
            <span className="text-sm text-muted">{T.history_hint}</span>
          </div>
          <DataTable
            columns={historyColumns}
            rows={filteredHistory}
            rowKey={(r) => `h:${r.ip}:${r.blocked_at}`}
            loading={loading}
            error={error}
            onRetry={load}
            empty={<EmptyState title={T.history_empty} />}
          />
        </Card>
      ) : tab === 'blocked' ? (
        <Card flush>
          <div className="p-4 border-b border-line flex flex-wrap items-center justify-between gap-3">
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.blocked_search} className="max-w-xs" />
            {!canRespond && <span className="text-sm text-muted">{T.readonly_hint}</span>}
          </div>
          <DataTable
            columns={blockedColumns}
            rows={filteredBlocked}
            rowKey={(r) => r.ip}
            loading={loading}
            error={error}
            onRetry={load}
            empty={<EmptyState icon={ShieldCheck} title={T.blocked_empty} />}
          />
        </Card>
      ) : (
        <Card flush>
          <p className="p-4 border-b border-line text-sm text-muted">{T.whitelist_hint}</p>
          <DataTable
            columns={whitelistColumns}
            rows={whitelistRows}
            rowKey={(r) => `${r.kind}:${r.ip}`}
            loading={loading}
            error={error}
            onRetry={load}
            empty={<EmptyState title={T.whitelist_empty} />}
          />
        </Card>
      )}

      <BlockModal open={blockOpen} onClose={() => setBlockOpen(false)} onDone={load} />
      <WhitelistModal open={whitelistOpen} onClose={() => setWhitelistOpen(false)} onDone={load} />

      <ConfirmDialog
        open={Boolean(pendingUnblock)}
        title={t('confirm_unblock_title', { ip: pendingUnblock || '' })}
        body={t('confirm_unblock_body', { ip: pendingUnblock || '' })}
        confirmLabel={T.unblock}
        danger={false}
        loading={busy}
        onCancel={() => setPendingUnblock(null)}
        onConfirm={() => act(() => unblockIP(pendingUnblock), t('unblock_success', { ip: pendingUnblock }), () => setPendingUnblock(null))}
      />
      <ConfirmDialog
        open={Boolean(pendingRemove)}
        title={t('confirm_whitelist_remove_title', { ip: pendingRemove || '' })}
        body={T.confirm_whitelist_remove_body}
        confirmLabel={T.delete}
        loading={busy}
        onCancel={() => setPendingRemove(null)}
        onConfirm={() => act(() => removeWhitelist(pendingRemove), t('whitelist_removed', { ip: pendingRemove }), () => setPendingRemove(null))}
      />
    </>
  );
}

export default BlockedIPs;
