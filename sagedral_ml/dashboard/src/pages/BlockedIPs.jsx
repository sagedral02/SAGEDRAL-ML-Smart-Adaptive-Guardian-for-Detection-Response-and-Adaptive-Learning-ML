import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import { Ban, Clock, History, Plus, RefreshCw, Router, Search, ShieldCheck, Trash2, UserRound, Zap } from 'lucide-react';
import {
  addIgnoredAddress,
  addWhitelist,
  blockIP,
  getBlockedIPs,
  getConfig,
  getIgnoredAddresses,
  getWhitelist,
  removeIgnoredAddress,
  removeWhitelist,
  unblockIP,
} from '../api/client';
import { useAuth } from '../auth/AuthContext';
import {
  Badge, Button, Card, ConfirmDialog, DataTable, EmptyState, Field, Input, Modal, PageHeader, Select, Stat, Tabs, Toolbar,
} from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatDuration, formatNumber, formatRelative } from '../lib/format';

const IP_PATTERN = /^[0-9a-fA-F:.]+(\/\d{1,3})?$/;
const DURATIONS = [
  [900, 'duration_15m'],
  [3600, 'duration_1h'],
  [86400, 'duration_24h'],
  [604800, 'duration_7d'],
  [0, 'duration_perm'],
];
const AUTO_REASON = /^Auto-blocked:\s*(.+)$/i;
const EXPIRING_SOON = 3600;

/** Attack class of a system block ("Auto-blocked: PortScan"); null for manual reasons. */
function attackOf(row) {
  const match = AUTO_REASON.exec(row.reason || '');
  return match ? match[1].trim() : null;
}

function matches(row, query) {
  if (!query) return true;
  const q = query.trim().toLowerCase();
  return row.ip.includes(q) || (row.reason || '').toLowerCase().includes(q) || (row.blocked_by || '').toLowerCase().includes(q);
}

/** Re-render every 30 s so remaining-time cells stay current. */
function useNow(intervalMs = 30000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now() / 1000), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

function SourceBadge({ row }) {
  const { T } = useTranslation();
  if (row.blocked_by === 'system') {
    return (
      <Badge tone="accent" title={T.block_source_auto_hint}>
        <Zap className="w-3 h-3" aria-hidden />
        {T.block_source_auto}
      </Badge>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <Badge>
        <UserRound className="w-3 h-3" aria-hidden />
        {T.block_source_manual}
      </Badge>
      {row.blocked_by && row.blocked_by !== 'manual' && <span className="text-xs text-muted">{row.blocked_by}</span>}
    </span>
  );
}

function AttackCell({ row }) {
  const { T } = useTranslation();
  const attack = attackOf(row);
  return attack ? <Badge className="mono">{attack}</Badge> : <span className="text-muted">{T.empty_dash}</span>;
}

function ReasonCell({ row }) {
  const { T } = useTranslation();
  const text = attackOf(row) ? T.reason_auto_detected : row.reason;
  return (
    <span className="block max-w-[18rem] truncate text-muted" title={row.reason || ''}>
      {text || T.empty_dash}
    </span>
  );
}

function TimeCell({ value }) {
  return (
    <span className="block whitespace-nowrap">
      <span className="mono text-ink">{formatDateTime(value)}</span>
      <span className="block text-xs text-muted">{formatRelative(value)}</span>
    </span>
  );
}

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

function AddressEntryModal({ open, title, submitLabel, entryPlaceholder, notePlaceholder, onSave, successKey, onClose, onDone }) {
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
      await onSave({ ip: entry.trim(), note: note.trim() });
      toast.success(t(successKey, { ip: entry.trim() }));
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
      title={title}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{T.cancel}</Button>
          <Button variant="primary" icon={Plus} loading={busy} onClick={submit}>{submitLabel}</Button>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4">
        <Field label={T.whitelist_entry} required error={submitted && invalid ? T.err_invalid_ip : null}>
          <Input value={entry} onChange={(e) => setEntry(e.target.value)} placeholder={entryPlaceholder} className="font-mono" />
        </Field>
        <Field label={T.whitelist_note}>
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder={notePlaceholder} maxLength={500} />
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
  const now = useNow();
  const [blocked, setBlocked] = useState([]);
  const [history, setHistory] = useState([]);
  const [whitelist, setWhitelist] = useState([]);
  const [ignored, setIgnored] = useState([]);
  const [protectedNets, setProtectedNets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [query, setQuery] = useState('');
  const [blockOpen, setBlockOpen] = useState(false);
  const [whitelistOpen, setWhitelistOpen] = useState(false);
  const [ignoredOpen, setIgnoredOpen] = useState(false);
  const [pendingUnblock, setPendingUnblock] = useState(null);
  const [pendingRemove, setPendingRemove] = useState(null);
  const [pendingRemoveIgnored, setPendingRemoveIgnored] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [b, w, ig] = await Promise.all([
        getBlockedIPs({ include_inactive: true }),
        getWhitelist(),
        getIgnoredAddresses().catch(() => ({ data: [] })),
      ]);
      const all = b.data || [];
      setBlocked(all.filter((row) => row.is_active !== false));
      setHistory(all.filter((row) => row.is_active === false).sort((x, y) => (y.blocked_at || 0) - (x.blocked_at || 0)));
      setWhitelist(w.data || []);
      setIgnored(ig.data || []);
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

  const filteredBlocked = useMemo(() => blocked.filter((row) => matches(row, query)), [blocked, query]);
  const filteredHistory = useMemo(() => history.filter((row) => matches(row, query)), [history, query]);

  const kpis = useMemo(() => {
    const auto = blocked.filter((row) => row.blocked_by === 'system').length;
    const expiring = blocked.filter((row) => row.auto_unblock_at && row.auto_unblock_at - now <= EXPIRING_SOON).length;
    return { active: blocked.length, auto, manual: blocked.length - auto, expiring };
  }, [blocked, now]);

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

  const ipColumn = {
    key: 'ip',
    header: T.col_ip,
    render: (r) => (
      <Link to={`/alerts?src_ip=${encodeURIComponent(r.ip)}`} className="mono link" title={T.blocked_view_alerts}>
        {r.ip}
      </Link>
    ),
  };

  const blockedColumns = [
    ipColumn,
    { key: 'attack', header: T.col_attack, render: (r) => <AttackCell row={r} /> },
    { key: 'reason', header: T.col_reason, render: (r) => <ReasonCell row={r} /> },
    { key: 'source', header: T.col_block_source, render: (r) => <SourceBadge row={r} /> },
    { key: 'at', header: T.col_blocked_at, render: (r) => <TimeCell value={r.blocked_at} /> },
    {
      key: 'exp',
      header: T.col_expires,
      render: (r) => (r.auto_unblock_at ? <span className="mono text-muted whitespace-nowrap">{formatDateTime(r.auto_unblock_at)}</span> : <Badge>{T.blocked_permanent}</Badge>),
    },
    {
      key: 'remaining',
      header: T.col_block_remaining,
      render: (r) => {
        if (!r.auto_unblock_at) return <span className="text-muted">{T.empty_dash}</span>;
        const left = r.auto_unblock_at - now;
        if (left <= 0) return <span className="text-muted">{T.remaining_due}</span>;
        const soon = left <= EXPIRING_SOON;
        return (
          <span className={soon ? 'inline-flex items-center gap-1.5 tabular-nums text-warn whitespace-nowrap' : 'tabular-nums text-ink whitespace-nowrap'}>
            {soon && <Clock className="w-3.5 h-3.5" aria-hidden />}
            {formatDuration(left)}
          </span>
        );
      },
    },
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

  // The DB keeps the scheduled release, not the actual one: a block that went
  // inactive before its schedule (or had none) was released by an operator.
  const releaseOf = (r) => (r.auto_unblock_at && r.auto_unblock_at <= now ? { manual: false, at: r.auto_unblock_at } : { manual: true, at: null });

  const historyColumns = [
    ipColumn,
    { key: 'attack', header: T.col_attack, render: (r) => <AttackCell row={r} /> },
    { key: 'reason', header: T.col_reason, render: (r) => <ReasonCell row={r} /> },
    { key: 'source', header: T.col_block_source, render: (r) => <SourceBadge row={r} /> },
    { key: 'at', header: T.col_blocked_at, render: (r) => <TimeCell value={r.blocked_at} /> },
    {
      key: 'end',
      header: T.col_released,
      render: (r) => {
        const release = releaseOf(r);
        return release.at ? <TimeCell value={release.at} /> : <span className="text-muted" title={T.history_manual_time_hint}>{T.history_time_unknown}</span>;
      },
    },
    {
      key: 'duration',
      header: T.col_block_duration,
      render: (r) => {
        const release = releaseOf(r);
        return release.at ? <span className="tabular-nums">{formatDuration(release.at - r.blocked_at)}</span> : <span className="text-muted">{T.empty_dash}</span>;
      },
    },
    {
      key: 'status',
      header: T.col_status,
      render: (r) => (releaseOf(r).manual
        ? <Badge dot>{T.history_released_manual}</Badge>
        : <Badge tone="ok" dot>{T.history_released_auto}</Badge>),
    },
  ];

  const whitelistColumns = [
    { key: 'ip', header: T.whitelist_entry, render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'note', header: T.whitelist_note, render: (r) => <span className="text-muted">{r.note || T.empty_dash}</span> },
    {
      key: 'kind',
      header: T.col_block_source,
      render: (r) => (r.kind === 'protected' ? <Badge tone="accent">{T.whitelist_kind_config}</Badge> : <Badge>{T.whitelist_kind_manual}</Badge>),
    },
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

  const ignoredColumns = [
    { key: 'ip', header: T.whitelist_entry, render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'note', header: T.whitelist_note, render: (r) => <span className="text-muted">{r.note || T.empty_dash}</span> },
    {
      key: 'kind',
      header: T.col_block_source,
      render: () => <Badge tone="ok">{T.whitelist_kind_infra}</Badge>,
    },
    ...(isAdmin
      ? [{
          key: 'actions',
          header: '',
          className: 'text-right',
          render: (r) => (
            <Button size="sm" variant="ghost" icon={Trash2} onClick={() => setPendingRemoveIgnored(r.ip)} aria-label={T.delete} />
          ),
        }]
      : []),
  ];

  const search = (
    <div className="relative w-full max-w-xs">
      <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-4 h-4 text-muted pointer-events-none" aria-hidden />
      <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.blocked_search} className="pl-8" aria-label={T.blocked_search} />
    </div>
  );

  return (
    <>
      <PageHeader
        title={T.blocked_title}
        subtitle={T.blocked_subtitle}
        actions={
          <>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />
            {tab === 'blocked' && canRespond && <Button variant="primary" icon={Ban} onClick={() => setBlockOpen(true)}>{T.blocked_add}</Button>}
          </>
        }
      />

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4 mb-4">
        <Stat label={T.blocked_kpi_active} value={formatNumber(kpis.active)} hint={T.stat_blocked_hint} icon={Ban} />
        <Stat label={T.blocked_kpi_auto} value={formatNumber(kpis.auto)} hint={T.blocked_kpi_auto_hint} icon={Zap} />
        <Stat label={T.blocked_kpi_manual} value={formatNumber(kpis.manual)} hint={T.blocked_kpi_manual_hint} icon={UserRound} />
        <Stat
          label={T.blocked_kpi_expiring}
          value={formatNumber(kpis.expiring)}
          tone={kpis.expiring ? 'warn' : undefined}
          hint={t('blocked_kpi_history', { count: history.length })}
          icon={Clock}
        />
      </div>

      <Tabs
        value={tab}
        onChange={(value) => setParams(value === 'blocked' ? {} : { tab: value })}
        tabs={[
          { value: 'blocked', label: T.tab_blocked, count: blocked.length },
          { value: 'history', label: T.tab_history, count: history.length },
          { value: 'whitelist', label: T.tab_whitelist, count: whitelistRows.length + ignored.length },
        ]}
      />

      {tab === 'history' ? (
        <Card flush>
          <Toolbar aside={<span className="max-w-md">{T.history_hint}</span>}>{search}</Toolbar>
          <DataTable
            columns={historyColumns}
            rows={filteredHistory}
            rowKey={(r) => `h:${r.id ?? r.ip}:${r.blocked_at}`}
            loading={loading}
            error={error}
            onRetry={load}
            empty={<EmptyState icon={History} title={query ? T.blocked_no_match : T.history_empty} />}
          />
        </Card>
      ) : tab === 'blocked' ? (
        <Card flush>
          <Toolbar aside={canRespond ? t('blocked_showing', { shown: filteredBlocked.length, total: blocked.length }) : T.readonly_hint}>{search}</Toolbar>
          <DataTable
            columns={blockedColumns}
            rows={filteredBlocked}
            rowKey={(r) => r.ip}
            loading={loading}
            error={error}
            onRetry={load}
            empty={
              <EmptyState icon={ShieldCheck} title={query ? T.blocked_no_match : T.blocked_empty}>
                {!query && history.length > 0 && (
                  <button type="button" className="link" onClick={() => setParams({ tab: 'history' })}>
                    {t('blocked_empty_history', { count: history.length })}
                  </button>
                )}
              </EmptyState>
            }
          />
        </Card>
      ) : (
        <div className="space-y-4">
          <Card
            flush
            title={T.whitelist_section_block_title}
            subtitle={T.whitelist_section_block_hint}
            actions={isAdmin && <Button size="sm" variant="primary" icon={Plus} onClick={() => setWhitelistOpen(true)}>{T.whitelist_add}</Button>}
          >
            <DataTable
              columns={whitelistColumns}
              rows={whitelistRows}
              rowKey={(r) => `${r.kind}:${r.ip}`}
              loading={loading}
              error={error}
              onRetry={load}
              empty={<EmptyState icon={ShieldCheck} title={T.whitelist_empty} />}
            />
          </Card>

          <Card
            flush
            title={T.ignored_section_title}
            subtitle={T.ignored_section_hint}
            actions={
              <>
                <Badge tone="ok">{T.applies_live}</Badge>
                {isAdmin && <Button size="sm" variant="primary" icon={Plus} onClick={() => setIgnoredOpen(true)}>{T.ignored_add}</Button>}
              </>
            }
          >
            <DataTable
              columns={ignoredColumns}
              rows={ignored}
              rowKey={(r) => `ig:${r.ip}`}
              loading={loading}
              error={error}
              onRetry={load}
              empty={<EmptyState icon={Router} title={T.ignored_empty} />}
            />
          </Card>
        </div>
      )}

      <BlockModal open={blockOpen} onClose={() => setBlockOpen(false)} onDone={load} />
      <AddressEntryModal
        open={whitelistOpen}
        title={T.whitelist_add}
        submitLabel={T.whitelist_add}
        entryPlaceholder={T.whitelist_entry_ph}
        notePlaceholder={T.whitelist_note_ph}
        onSave={addWhitelist}
        successKey="whitelist_added"
        onClose={() => setWhitelistOpen(false)}
        onDone={load}
      />
      <AddressEntryModal
        open={ignoredOpen}
        title={T.ignored_add}
        submitLabel={T.ignored_add}
        entryPlaceholder={T.ignored_entry_ph}
        notePlaceholder={T.ignored_note_ph}
        onSave={addIgnoredAddress}
        successKey="ignored_added"
        onClose={() => setIgnoredOpen(false)}
        onDone={load}
      />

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
      <ConfirmDialog
        open={Boolean(pendingRemoveIgnored)}
        title={t('confirm_ignored_remove_title', { ip: pendingRemoveIgnored || '' })}
        body={T.confirm_ignored_remove_body}
        confirmLabel={T.delete}
        loading={busy}
        onCancel={() => setPendingRemoveIgnored(null)}
        onConfirm={() => act(() => removeIgnoredAddress(pendingRemoveIgnored), t('ignored_removed', { ip: pendingRemoveIgnored }), () => setPendingRemoveIgnored(null))}
      />
    </>
  );
}

export default BlockedIPs;
