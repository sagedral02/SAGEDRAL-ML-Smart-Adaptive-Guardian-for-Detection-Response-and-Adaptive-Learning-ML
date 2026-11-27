import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import { AlertTriangle, Download, RefreshCw, Search } from 'lucide-react';
import { downloadAlertsCSV, getAlerts } from '../api/client';
import { AlertDetail } from '../components/AlertDetail';
import { ActionBadge, SeverityBadge } from '../components/SeverityBadge';
import { Badge, Button, Card, DataTable, EmptyState, Input, PageHeader, Pagination, Select } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatPercent } from '../lib/format';

const LIMIT = 25;

export function Alerts() {
  const { T } = useTranslation();
  const [params, setParams] = useSearchParams();
  const page = Number(params.get('page') || 1);
  const severity = params.get('severity') || '';
  const attackType = params.get('attack_type') || '';
  const srcIp = params.get('src_ip') || '';
  const [draftIp, setDraftIp] = useState(srcIp);
  const [draftAttack, setDraftAttack] = useState(attackType);
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [exporting, setExporting] = useState(false);

  const filters = { severity: severity || undefined, attack_type: attackType || undefined, src_ip: srcIp || undefined };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await getAlerts({ page, limit: LIMIT, ...filters });
      setRows(result.data || []);
      setTotal(result.total || 0);
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, severity, attackType, srcIp]);

  useEffect(() => {
    load();
  }, [load]);

  const update = (changes) => {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([key, value]) => (value ? next.set(key, value) : next.delete(key)));
    if (!('page' in changes)) next.delete('page');
    setParams(next);
  };

  const exportCsv = async () => {
    setExporting(true);
    try {
      await downloadAlertsCSV(filters);
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const columns = [
    { key: 'time', header: T.col_time, render: (a) => <span className="mono text-muted whitespace-nowrap">{formatDateTime(a.timestamp)}</span> },
    { key: 'src', header: T.col_src, render: (a) => <span className="mono">{a.src_ip}</span> },
    { key: 'dst', header: T.col_dst, render: (a) => <span className="mono text-muted">{a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}</span> },
    { key: 'attack', header: T.col_attack, render: (a) => <span className="link">{a.attack_type}</span> },
    { key: 'sev', header: T.col_severity, render: (a) => <SeverityBadge severity={a.severity} /> },
    { key: 'score', header: T.col_score, className: 'tabular-nums', render: (a) => formatPercent(a.final_score, '—', 0) },
    { key: 'action', header: T.col_action, render: (a) => <ActionBadge action={a.action_taken} /> },
    {
      key: 'status',
      header: T.col_status,
      render: (a) => (a.status === 'closed' ? <Badge>{T.status_closed}</Badge> : <span className="text-muted">{T.status_open}</span>),
    },
  ];

  return (
    <>
      <PageHeader
        title={T.alerts_title}
        subtitle={T.alerts_subtitle}
        actions={
          <>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />
            <Button icon={Download} onClick={exportCsv} loading={exporting}>{T.alerts_export_csv}</Button>
          </>
        }
      />

      <Card flush>
        <form
          className="flex flex-wrap items-end gap-3 p-4 border-b border-line"
          onSubmit={(event) => {
            event.preventDefault();
            update({ src_ip: draftIp.trim(), attack_type: draftAttack.trim() });
          }}
        >
          <div className="w-40">
            <label className="label">{T.alerts_filter_severity}</label>
            <Select value={severity} onChange={(event) => update({ severity: event.target.value })}>
              <option value="">{T.filter_all}</option>
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => (
                <option key={s} value={s}>{T[`severity_${s}`]}</option>
              ))}
            </Select>
          </div>
          <div className="w-48">
            <label className="label">{T.alerts_filter_attack}</label>
            <Input value={draftAttack} onChange={(event) => setDraftAttack(event.target.value)} placeholder="PortScan" />
          </div>
          <div className="w-48">
            <label className="label">{T.alerts_filter_ip}</label>
            <Input value={draftIp} onChange={(event) => setDraftIp(event.target.value)} placeholder="192.168.88.66" className="font-mono" />
          </div>
          <Button type="submit" icon={Search}>{T.search}</Button>
        </form>

        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(a) => a.alert_id}
          loading={loading}
          error={error}
          onRetry={load}
          onRowClick={setSelected}
          empty={<EmptyState icon={AlertTriangle} title={T.alerts_empty} />}
        />
        {total > 0 && <Pagination page={page} limit={LIMIT} total={total} onPage={(p) => update({ page: String(p) })} />}
      </Card>

      <AlertDetail
        alert={selected}
        onClose={() => setSelected(null)}
        onChanged={() => {
          load();
        }}
      />
    </>
  );
}

export default Alerts;
