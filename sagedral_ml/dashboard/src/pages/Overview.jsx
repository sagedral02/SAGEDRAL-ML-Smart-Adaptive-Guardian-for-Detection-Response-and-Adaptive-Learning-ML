import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { getAlerts, getCaptureStats, getModelDrift, getStatus, getSummary, getTrafficStats } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AlertDetail } from '../components/AlertDetail';
import { SeverityBadge } from '../components/SeverityBadge';
import { Badge, Banner, Card, EmptyState, ErrorState, PageHeader } from '../components/ui';
import { BarList } from '../components/overview/BarList';
import { KpiTile } from '../components/overview/KpiTile';
import { ThreatFeed } from '../components/overview/ThreatFeed';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { useChartTheme } from '../lib/chartTheme';
import { formatAgo, formatCompact, formatDuration, formatHour, formatModelShort, formatNumber, formatRelative, formatTime } from '../lib/format';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const FEED_SIZE = 30;
const MAX_CATEGORIES = 7; // dataviz: <= 7 rows, the tail folds into "Other"
// sec17.D: live traffic is plotted by sample order, one point per STATS_INTERVAL s.
const STATS_INTERVAL = 5;
const TRAFFIC_POINTS = 60;

/** PSI bands, same as the Model page: < 0.10 stable, < threshold minor, >= threshold major. */
function driftLevel(psi, threshold) {
  const value = Number(psi || 0);
  const limit = Number(threshold || 0.25);
  if (value < Math.min(0.1, limit)) return { key: 'drift_level_stable', tone: 'ok' };
  if (value < limit) return { key: 'drift_level_moderate', tone: 'neutral' };
  return { key: 'drift_level_significant', tone: 'warn' };
}

function byNewest(a, b) {
  return (b.timestamp || 0) - (a.timestamp || 0);
}

export function Overview() {
  const { t, T } = useTranslation();
  const { isAdmin } = useAuth();
  const { connected } = useRealtime();
  const chart = useChartTheme();
  const [status, setStatus] = useState(null);
  const [summary, setSummary] = useState(null);
  const [capture, setCapture] = useState(null);
  const [drift, setDrift] = useState(null);
  const [traffic, setTraffic] = useState([]);
  const [alerts, setAlerts] = useState(null);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const summaryTimer = useRef(null);

  const load = useCallback(async () => {
    try {
      const [s, sum, tr, al] = await Promise.all([
        getStatus(),
        getSummary({ hours: 24 }),
        getTrafficStats({ limit: TRAFFIC_POINTS }),
        getAlerts({ limit: FEED_SIZE, page: 1 }),
      ]);
      setStatus(s);
      setSummary(sum);
      setTraffic(tr.data || []);
      setAlerts([...(al.data || [])].sort(byNewest));
      setError(null);
    } catch (err) {
      setError(err);
    }
    getCaptureStats().then(setCapture).catch(() => setCapture(null));
    getModelDrift().then(setDrift).catch(() => setDrift(null));
  }, []);

  useEffect(() => {
    load();
    const interval = setInterval(load, connected ? 30000 : 10000);
    return () => clearInterval(interval);
  }, [load, connected]);

  useRealtimeEvent('traffic_stats', (point) => setTraffic((prev) => [...prev.slice(-(TRAFFIC_POINTS - 1)), point]));
  useRealtimeEvent('new_alert', (alert) => {
    // Feed keeps arrival order: a live alert always goes on top, even if the sensor clock stepped.
    setAlerts((prev) => [alert, ...(prev || []).filter((a) => a.alert_id !== alert.alert_id)].slice(0, FEED_SIZE));
    clearTimeout(summaryTimer.current);
    summaryTimer.current = setTimeout(() => getSummary({ hours: 24 }).then(setSummary).catch(() => {}), 2000);
  });
  useRealtimeEvent('alerts_changed', () => load());
  useEffect(() => () => clearTimeout(summaryTimer.current), []);

  const sev = summary?.by_severity || {};
  const sevTotal = SEVERITIES.reduce((acc, key) => acc + (sev[key] || 0), 0);

  const categories = useMemo(() => {
    const rows = [...(summary?.by_category || [])].sort((a, b) => b.count - a.count);
    const overflow = rows.length > MAX_CATEGORIES;
    const head = (overflow ? rows.slice(0, MAX_CATEGORIES - 1) : rows).map((row) => ({
      key: row.attack_type,
      name: row.attack_type,
      label: row.attack_type,
      value: row.count,
      color: chart.palette[0],
      to: `/alerts?attack_type=${encodeURIComponent(row.attack_type)}`,
    }));
    if (!overflow) return head;
    const rest = rows.slice(MAX_CATEGORIES - 1).reduce((acc, row) => acc + row.count, 0);
    return [...head, { key: '__other', name: T.other, label: T.other, value: rest, color: chart.muted }];
  }, [summary, chart, T]);

  const severityRows = useMemo(
    () =>
      SEVERITIES.map((key) => ({
        key,
        name: T[`severity_${key}`] || key,
        label: <SeverityBadge severity={key} />,
        value: sev[key] || 0,
        color: chart.severity[key],
        to: `/alerts?severity=${key}`,
      })),
    [sev, chart, T]
  );

  const series = useMemo(() => traffic.map((row, seq) => ({ ...row, seq })), [traffic]);

  if (error && !status) {
    return (
      <>
        <PageHeader title={T.overview_title} subtitle={T.overview_subtitle} />
        <Card><ErrorState onRetry={load} /></Card>
      </>
    );
  }

  // KPI: model
  const modelLoaded = status?.ml_model_loaded;
  const modelBadge = !status ? null : !modelLoaded ? (
    <Badge tone="bad">{T.ov_model_missing}</Badge>
  ) : status.ml_model_synthetic ? (
    <Badge tone="warn">{T.ov_model_synthetic}</Badge>
  ) : (
    <Badge tone="ok">{T.ov_model_loaded}</Badge>
  );

  // KPI: drift
  const driftReady = drift && drift.available !== false && drift.profile_loaded && typeof drift.psi === 'number';
  const level = driftReady ? driftLevel(drift.psi, drift.threshold) : null;
  const driftFooter = driftReady ? (
    <>
      <Badge tone={level.tone}>{T[level.key]}</Badge>
      <span className="truncate">{t('ov_drift_limit', { limit: Number(drift.threshold || 0.25).toFixed(2) })}</span>
    </>
  ) : drift?.available === false ? (
    <span className="truncate">{T.stat_capture_api_only}</span>
  ) : drift?.sample_count != null ? (
    <span className="truncate">{t('model_drift_waiting', { count: Math.max(0, 100 - drift.sample_count) })}</span>
  ) : (
    <span>{T.not_available}</span>
  );
  const driftLink = driftReady && drift.detected && isAdmin ? '/training' : '/model';

  // KPI: capture
  const dropRate = capture?.drop_rate_pct;
  const hasDrop = typeof dropRate === 'number';

  const lastPps = traffic.length ? Number(traffic[traffic.length - 1].packets_per_sec) : null;
  const lastSeq = series.length - 1;
  const ago = (seq) => formatAgo((lastSeq - seq) * STATS_INTERVAL);
  const timeline = summary?.timeline || [];
  const bucket = summary?.timeline_bucket_seconds || 3600;

  return (
    <>
      <PageHeader
        title={T.overview_title}
        meta={
          status && (
            <>
              <span>{T.overview_interface}: <span className="mono text-ink">{status.interface || T.not_available}</span></span>
              <span>{T.overview_uptime}: <span className="text-ink">{formatDuration(status.uptime_seconds)}</span></span>
            </>
          )
        }
      />

      {status?.ml_model_synthetic && <Banner tone="warn">{T.model_synthetic_banner}</Banner>}

      <div className="grid grid-cols-2 md:grid-cols-3 2xl:grid-cols-6 gap-4 mb-4">
        <KpiTile
          to="/alerts"
          label={T.kpi_critical_high}
          value={summary ? formatNumber((sev.CRITICAL || 0) + (sev.HIGH || 0)) : '—'}
          tone={(sev.CRITICAL || 0) > 0 ? 'bad' : undefined}
          footer={summary && <span className="truncate">{t('ov_crit_high_split', { critical: formatNumber(sev.CRITICAL || 0), high: formatNumber(sev.HIGH || 0) })}</span>}
        />
        <KpiTile
          to="/alerts"
          label={T.kpi_open}
          value={summary ? formatNumber(summary.alerts_open) : '—'}
          footer={<span>{T.kpi_24h}</span>}
        />
        <KpiTile
          to="/blocked-ips"
          label={T.stat_blocked_active}
          value={summary ? formatNumber(summary.blocked_active) : '—'}
          footer={<span className="truncate">{T.stat_blocked_hint}</span>}
        />
        <KpiTile
          to="/model"
          label={T.ov_kpi_model}
          mono
          value={status ? formatModelShort(status.ml_model_version, T.not_available) : '—'}
          title={status?.ml_model_version}
          footer={modelBadge}
        />
        <KpiTile
          to={driftLink}
          label={T.ov_kpi_drift}
          value={driftReady ? Number(drift.psi).toFixed(3) : '—'}
          footer={driftFooter}
        />
        <KpiTile
          label={T.stat_drop_rate}
          value={hasDrop ? `${dropRate.toFixed(1)}%` : '—'}
          tone={hasDrop && dropRate > 1 ? 'warn' : undefined}
          footer={
            <span className="truncate">
              {capture?.status === 'unavailable' ? T.stat_capture_api_only : hasDrop ? (dropRate > 1 ? T.stat_drop_warn : T.stat_drop_ok) : T.not_available}
            </span>
          }
        />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] gap-4 mb-4">
        <Card
          title={T.ov_feed_title}
          flush
          actions={
            <>
              {connected && <Badge tone="ok" dot>{T.ov_live}</Badge>}
              <Link to="/alerts" className="link text-xs">{T.view_all}</Link>
            </>
          }
        >
          <div className="h-[340px] overflow-y-auto border-t border-line">
            <ThreatFeed alerts={alerts || []} loading={alerts === null} onSelect={setSelected} />
          </div>
        </Card>

        <Card
          title={T.chart_traffic}
          actions={
            lastPps != null && (
              <span className="text-xs text-muted">
                {T.ov_now} <span className="text-ink font-medium tabular-nums">{formatNumber(lastPps, 1)}</span>
              </span>
            )
          }
        >
          <div className="h-[308px]">
            {series.length ? (
              <ResponsiveContainer width="100%" height="100%">
                {/* sec17.D: plot by sample order (5 s per point) so a clock step on the sensor cannot reorder the live line. */}
                <LineChart data={series} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
                  <CartesianGrid stroke={chart.grid} vertical={false} />
                  <XAxis dataKey="seq" type="number" domain={[0, Math.max(lastSeq, 1)]} tickFormatter={ago} minTickGap={40} {...chart.axis} />
                  <YAxis tickFormatter={formatCompact} width={48} {...chart.axis} />
                  <Tooltip
                    labelFormatter={(seq) => `${ago(seq)} · ${formatTime(series[seq]?.timestamp)}`}
                    formatter={(v) => [formatNumber(v, 1), T.traffic_pps]}
                    cursor={{ stroke: chart.axisInk, strokeWidth: 1 }}
                    {...chart.tooltip}
                  />
                  <Line
                    type="monotone"
                    dataKey="packets_per_sec"
                    stroke={chart.palette[0]}
                    strokeWidth={2}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    dot={false}
                    activeDot={{ r: 4, fill: chart.palette[0], stroke: chart.surface, strokeWidth: 2 }}
                    isAnimationActive={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title={T.traffic_empty} />
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mb-4">
        <Card
          title={T.chart_alerts}
          className="xl:col-span-2"
          actions={<span className="text-xs text-muted">{T.kpi_24h}</span>}
        >
          <div className="h-56">
            {timeline.some((row) => row.count > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timeline} margin={{ top: 4, right: 4, bottom: 0, left: -12 }}>
                  <CartesianGrid stroke={chart.grid} vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={formatHour} minTickGap={30} {...chart.axis} />
                  <YAxis allowDecimals={false} tickFormatter={formatCompact} width={48} {...chart.axis} />
                  <Tooltip
                    labelFormatter={(ts) => `${formatHour(ts)}–${formatHour(Number(ts) + bucket)}`}
                    formatter={(v) => [formatNumber(v), T.menu_alerts]}
                    cursor={{ fill: chart.cursor }}
                    {...chart.tooltip}
                  />
                  <Bar dataKey="count" fill={chart.palette[0]} maxBarSize={24} radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title={summary ? T.no_alerts_window : T.loading} />
            )}
          </div>
        </Card>

        <Card
          title={T.sev_table_title}
          actions={summary && <span className="text-xs text-muted">{t('ov_total', { count: formatNumber(sevTotal) })}</span>}
        >
          <BarList
            rows={severityRows}
            labelWidth="w-24"
            formatTitle={(row, pct) => `${row.name}: ${formatNumber(row.value)} (${pct}%)`}
          />
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card
          title={T.classification_title}
          actions={<span className="text-xs text-muted">{T.kpi_24h}</span>}
        >
          {categories.length ? (
            <BarList
              rows={categories}
              labelWidth="w-36"
              formatTitle={(row, pct) => `${row.name}: ${formatNumber(row.value)} (${pct}%)`}
            />
          ) : (
            <EmptyState title={summary ? T.no_alerts_window : T.loading} />
          )}
        </Card>

        <Card title={T.top_sources_title} bodyClassName="px-4 pb-4">
          <div className="border border-line rounded-md overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>{T.col_src}</th>
                  <th className="text-right">{T.col_count}</th>
                  <th>{T.ov_col_last_seen}</th>
                </tr>
              </thead>
              <tbody>
                {(summary?.top_sources || []).map((row) => (
                  <tr key={row.src_ip}>
                    <td><Link className="link mono" to={`/alerts?src_ip=${encodeURIComponent(row.src_ip)}`}>{row.src_ip}</Link></td>
                    <td className="text-right tabular-nums">{formatNumber(row.count)}</td>
                    <td className="text-muted whitespace-nowrap">{formatRelative(row.last_seen)}</td>
                  </tr>
                ))}
                {!summary?.top_sources?.length && (
                  <tr><td colSpan={3} className="text-center text-muted py-8">{summary ? T.no_alerts_window : T.loading}</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <AlertDetail alert={selected} onClose={() => setSelected(null)} onChanged={load} />
    </>
  );
}

export default Overview;
