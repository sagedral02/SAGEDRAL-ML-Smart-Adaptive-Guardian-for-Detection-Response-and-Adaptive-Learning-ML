import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ScrollText, Search } from 'lucide-react';
import { getAuditLogs } from '../api/client';
import { Badge, Button, Card, DataTable, EmptyState, Field, Input, PageHeader, Pagination } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime } from '../lib/format';

const LIMIT = 50;
const DANGER_ACTIONS = /DELETE|BLOCK|RESET|FAILED|LOCKED|login_failed|account_locked/i;

export function Audit() {
  const { t, T } = useTranslation();
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [username, setUsername] = useState('');
  const [action, setAction] = useState('');
  const [applied, setApplied] = useState({ username: '', action: '' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await getAuditLogs({
        page,
        limit: LIMIT,
        username: applied.username || undefined,
        action_type: applied.action || undefined,
      });
      setRows(result.data || []);
      setTotal(result.total || 0);
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, [page, applied]);

  useEffect(() => {
    load();
  }, [load]);

  const columns = [
    { key: 'time', header: T.col_time, render: (r) => <span className="mono text-muted whitespace-nowrap">{formatDateTime(r.timestamp)}</span> },
    { key: 'user', header: T.col_audit_user, render: (r) => (r.username ? <span className="text-ink">{r.username}</span> : <span className="text-muted">{T.audit_system}</span>) },
    { key: 'action', header: T.col_audit_action, render: (r) => <Badge tone={DANGER_ACTIONS.test(r.action_type) ? 'warn' : 'neutral'} className="mono">{r.action_type}</Badge> },
    {
      key: 'target',
      header: T.col_audit_target,
      render: (r) => (r.target_entity ? <span className="mono text-muted">{r.target_entity}{r.target_id ? `:${r.target_id}` : ''}</span> : T.empty_dash),
    },
    { key: 'ip', header: T.col_audit_ip, render: (r) => <span className="mono text-muted">{r.ip_address || T.empty_dash}</span> },
  ];

  return (
    <>
      <PageHeader
        title={T.audit_title}
        subtitle={T.audit_subtitle}
        actions={<Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />}
      />
      <Card flush>
        <form
          className="flex flex-wrap items-end gap-3 px-4 py-3 border-b border-line"
          onSubmit={(event) => {
            event.preventDefault();
            setPage(1);
            setApplied({ username: username.trim(), action: action.trim() });
          }}
        >
          <Field label={T.audit_filter_user} className="w-48">
            <Input value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <Field label={T.audit_filter_action} className="w-56">
            <Input value={action} onChange={(e) => setAction(e.target.value)} placeholder="BLOCK_IP" className="font-mono" />
          </Field>
          <Button type="submit" icon={Search}>{T.search}</Button>
          {(applied.username || applied.action) && (
            <Button
              variant="ghost"
              onClick={() => {
                setUsername('');
                setAction('');
                setPage(1);
                setApplied({ username: '', action: '' });
              }}
            >
              {T.filter_clear}
            </Button>
          )}
          <span className="ml-auto text-xs text-muted tabular-nums self-center">{t('audit_total', { total })}</span>
        </form>
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.id}
          loading={loading}
          error={error}
          onRetry={load}
          empty={<EmptyState icon={ScrollText} title={T.audit_empty} />}
        />
        {total > LIMIT && <Pagination page={page} limit={LIMIT} total={total} onPage={setPage} />}
      </Card>
    </>
  );
}

export default Audit;
