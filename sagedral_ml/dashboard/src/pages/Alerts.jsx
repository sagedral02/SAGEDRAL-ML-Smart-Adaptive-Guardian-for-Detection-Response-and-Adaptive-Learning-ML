import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import toast from 'react-hot-toast';
import { AlertTriangle, Download, RefreshCw, Search, ShieldCheck, X } from 'lucide-react';
import { downloadAlertsCSV, getAlerts } from '../api/client';
import { AlertDetail } from '../components/AlertDetail';
import { markAlertsRead, markAllReadUpToId } from '../lib/notifRead';
import { AlertsTable } from '../components/alerts/AlertsTable';
import { Button, Card, EmptyState, ErrorState, Input, PageHeader, Pagination, Select } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';

const LIMIT = 25;
const FRESH_MS = 8000;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
// ml_engine.ATTACK_CLASSES plus the names the decision engine / pipeline add.
const ATTACK_TYPES = [
  'DDoS', 'PortScan', 'BruteForce', 'DoS_Slowloris', 'WebAttack', 'Botnet', 'Infiltration', 'Exfiltration',
  'ConnectionRateLimit', 'Anomaly_Traffic',
];

export function Alerts() {
  const { t, T } = useTranslation();
  const { connected } = useRealtime();
  const [params, setParams] = useSearchParams();
  const page = Number(params.get('page') || 1);
  const severity = params.get('severity') || '';
  const attackType = params.get('attack_type') || '';
  const srcIp = params.get('src_ip') || '';
  const status = params.get('status') || '';
  const action = params.get('action') || '';
  const [draftIp, setDraftIp] = useState(srcIp);
  const [draftAttack, setDraftAttack] = useState(attackType);
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [exporting, setExporting] = useState(false);
  const [fresh, setFresh] = useState(() => new Set());
  const [pendingNew, setPendingNew] = useState(0);
  const [now, setNow] = useState(() => Date.now() / 1000);
  const timers = useRef([]);
  const rowsRef = useRef(rows);
  rowsRef.current = rows;

  // Keep the inputs in step with the URL (e.g. /alerts?src_ip=... from the bell or Overview).
  useEffect(() => setDraftIp(srcIp), [srcIp]);
  useEffect(() => setDraftAttack(attackType), [attackType]);

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now() / 1000), 30000);
    return () => {
      clearInterval(id);
      timers.current.forEach(clearTimeout);
    };
  }, []);

  const filters = {
    severity: severity || undefined,
    attack_type: attackType || undefined,
    src_ip: srcIp || undefined,
    status: status || undefined,
    action: action || undefined,
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await getAlerts({ page, limit: LIMIT, ...filters });
      const data = result.data || [];
      setRows(data);
      const unfiltered = !severity && !attackType && !srcIp && !status && !action;
      if (unfiltered && page === 1 && data.length > 0) {
        const topId = data.reduce((m, a) => Math.max(m, a.id || 0), 0);
        if (topId > 0) markAllReadUpToId(topId);
        else markAlertsRead(data);
      } else {
        markAlertsRead(data);
      }
      setTotal(result.total || 0);
      setError(null);
      setNow(Date.now() / 1000);
      if (page === 1) setPendingNew(0);
      // Refresh the open drawer with persisted fields (status, feedback) but keep
      // live-only ones such as feature_vector.
      setSelected((cur) => {
        if (!cur) return cur;
        const updated = data.find((row) => row.alert_id === cur.alert_id);
        return updated ? { ...cur, ...updated } : cur;
      });
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, severity, attackType, srcIp, status, action]);

  useEffect(() => {
    load();
  }, [load]);

  const matchesFilters = (alert) => {
    if (severity && String(alert.severity || '').toUpperCase() !== severity.toUpperCase()) return false;
    if (attackType && !String(alert.attack_type || '').toLowerCase().includes(attackType.toLowerCase())) return false;
    if (srcIp && alert.src_ip !== srcIp) return false;
    return true;
  };

  useRealtimeEvent('new_alert', (alert) => {
    if (!alert?.alert_id || !matchesFilters(alert)) return;
    if (page !== 1) {
      setPendingNew((n) => n + 1);
      setTotal((n) => n + 1);
      return;
    }
    // rowsRef, not the state updater, decides: updaters run later under batching.
    if (rowsRef.current.some((row) => row.alert_id === alert.alert_id)) return;
    const next = [{ status: 'open', ...alert }, ...rowsRef.current].slice(0, LIMIT);
    rowsRef.current = next;
    setRows(next);
    setTotal((n) => n + 1);
    setNow(Date.now() / 1000);
    setFresh((cur) => new Set(cur).add(alert.alert_id));
    if (document.visibilityState === 'visible') {
      const unfiltered = !severity && !attackType && !srcIp && !status && !action;
      if (unfiltered && typeof alert.id === 'number') markAllReadUpToId(alert.id);
      else markAlertsRead([alert]);
    }
    timers.current.push(
      setTimeout(() => {
        setFresh((cur) => {
          const next = new Set(cur);
          next.delete(alert.alert_id);
          return next;
        });
      }, FRESH_MS)
    );
  });

  const update = (changes) => {
    const next = new URLSearchParams(params);
    Object.entries(changes).forEach(([key, value]) => (value ? next.set(key, value) : next.delete(key)));
    if (!('page' in changes)) next.delete('page');
    setParams(next);
  };

  const anyFilter = Boolean(severity || attackType || srcIp || status || action);
  const clearFilters = () => {
    setDraftIp('');
    setDraftAttack('');
    update({ severity: '', attack_type: '', src_ip: '', status: '', action: '' });
  };

  const visible = useMemo(
    () =>
      rows.filter(
        (a) => (!status || (a.status || 'open') === status) && (!action || a.action_taken === action)
      ),
    [rows, status, action]
  );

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

  let body;
  if (error) {
    body = <ErrorState message={error} onRetry={load} />;
  } else if (!loading && visible.length === 0) {
    body = anyFilter ? (
      <EmptyState
        icon={AlertTriangle}
        title={T.al_empty_filtered}
        action={<Button size="sm" icon={X} onClick={clearFilters}>{T.al_filter_clear}</Button>}
      />
    ) : (
      <EmptyState icon={ShieldCheck} title={T.al_empty_none}>{T.al_empty_none_hint}</EmptyState>
    );
  } else {
    body = (
      <AlertsTable
        rows={visible}
        loading={loading}
        fresh={fresh}
        selectedId={selected?.alert_id}
        now={now}
        onOpen={setSelected}
      />
    );
  }

  return (
    <>
      <PageHeader
        title={T.alerts_title}
        subtitle={T.alerts_subtitle}
        meta={
          <span className="inline-flex items-center gap-1.5">
            <span className={connected ? 'w-1.5 h-1.5 rounded-full bg-ok' : 'w-1.5 h-1.5 rounded-full bg-muted'} aria-hidden />
            {connected ? T.al_live : T.al_live_off}
          </span>
        }
        actions={
          <>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} title={T.refresh} />
            <Button icon={Download} onClick={exportCsv} loading={exporting}>{T.alerts_export_csv}</Button>
          </>
        }
      />

      <Card flush>
        <form
          className="flex flex-wrap items-end gap-2 px-4 py-3 border-b border-line"
          onSubmit={(event) => {
            event.preventDefault();
            update({ src_ip: draftIp.trim(), attack_type: draftAttack.trim() });
          }}
        >
          <div className="w-36">
            <label className="label" htmlFor="al-f-sev">{T.alerts_filter_severity}</label>
            <Select id="al-f-sev" value={severity} onChange={(event) => update({ severity: event.target.value })}>
              <option value="">{T.filter_all}</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{T[`severity_${s}`]}</option>
              ))}
            </Select>
          </div>
          <div className="w-32">
            <label className="label" htmlFor="al-f-status">{T.al_filter_status}</label>
            <Select id="al-f-status" value={status} onChange={(event) => update({ status: event.target.value })}>
              <option value="">{T.filter_all}</option>
              <option value="open">{T.status_open}</option>
              <option value="closed">{T.status_closed}</option>
            </Select>
          </div>
          <div className="w-32">
            <label className="label" htmlFor="al-f-action">{T.al_filter_action}</label>
            <Select id="al-f-action" value={action} onChange={(event) => update({ action: event.target.value })}>
              <option value="">{T.filter_all}</option>
              <option value="BLOCKED">{T.action_BLOCKED}</option>
              <option value="ALERTED">{T.action_ALERTED}</option>
            </Select>
          </div>
          <div className="w-44">
            <label className="label" htmlFor="al-f-attack">{T.alerts_filter_attack}</label>
            <Input
              id="al-f-attack"
              list="al-attack-types"
              value={draftAttack}
              onChange={(event) => setDraftAttack(event.target.value)}
              placeholder="PortScan"
            />
            <datalist id="al-attack-types">
              {ATTACK_TYPES.map((a) => <option key={a} value={a} />)}
            </datalist>
          </div>
          <div className="w-44">
            <label className="label" htmlFor="al-f-ip">{T.alerts_filter_ip}</label>
            <Input
              id="al-f-ip"
              value={draftIp}
              onChange={(event) => setDraftIp(event.target.value)}
              placeholder="192.168.88.66"
              className="font-mono"
              spellCheck={false}
            />
          </div>
          <Button type="submit" icon={Search}>{T.search}</Button>
          {anyFilter && (
            <Button variant="ghost" icon={X} onClick={clearFilters}>{T.al_filter_clear}</Button>
          )}
        </form>

        {pendingNew > 0 && (
          <button
            type="button"
            className="w-full px-4 py-2 text-left text-sm text-accent bg-accent-soft border-b border-line hover:underline"
            onClick={() => update({ page: '' })}
          >
            {t('al_new_arrivals', { count: pendingNew })}
          </button>
        )}

        {body}

        {!error && total > 0 && (
          <Pagination page={page} limit={LIMIT} total={total} onPage={(p) => update({ page: String(p) })} />
        )}
        <span className="sr-only" aria-live="polite">
          {fresh.size > 0 ? `${T.al_new}: ${fresh.size}` : ''}
        </span>
      </Card>

      <AlertDetail alert={selected} onClose={() => setSelected(null)} onChanged={load} />
    </>
  );
}

export default Alerts;
