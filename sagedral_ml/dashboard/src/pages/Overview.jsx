import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import {
  Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { getAlerts, getCaptureStats, getStatus, getSummary, getTrafficStats } from '../api/client';
import { AlertDetail } from '../components/AlertDetail';
import { ActionBadge, SeverityBadge } from '../components/SeverityBadge';
import { Banner, Card, DataTable, EmptyState, ErrorState, PageHeader, Stat } from '../components/ui';
import { useRealtime, useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { chartTheme } from '../lib/chartTheme';
import { formatAgo, formatCompact, formatDateTime, formatDuration, formatHour, formatNumber, formatRelative, formatTime } from '../lib/format';

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const RADIAN = Math.PI / 180;

function DonutLabel({ cx, cy, midAngle, outerRadius, percent, name }) {
  if (percent < 0.03) return null;
  const radius = outerRadius + 24;
  const x = cx + radius * Math.cos(-midAngle * RADIAN);
  const y = cy + radius * Math.sin(-midAngle * RADIAN);
  return (
    <text x={x} y={y} textAnchor={x > cx ? 'start' : 'end'} dominantBaseline="central" fontSize={11}>
      <tspan fill="#1f1d2b" fontWeight={700}>{String(name).toUpperCase()}</tspan>
      <tspan fill="#6e6b82"> {Math.round(percent * 100)}%</tspan>
    </text>
  );
}

export function Overview() {
  const { T } = useTranslation();
  const { connected } = useRealtime();
  const [status, setStatus] = useState(null);
  const [summary, setSummary] = useState(null);
  const [capture, setCapture] = useState(null);
  const [traffic, setTraffic] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const summaryTimer = useRef(null);

  const load = useCallback(async () => {
    try {
      const [s, sum, tr, al] = await Promise.all([
        getStatus(),
        getSummary({ hours: 24 }),
        getTrafficStats({ limit: 60 }),
        getAlerts({ limit: 100, page: 1 }),
      ]);
      setStatus(s);
      setSummary(sum);
      setTraffic(tr.data || []);
      setAlerts(al.data || []);
      setError(null);
      getCaptureStats().then(setCapture).catch(() => setCapture(null));
    } catch (err) {
      setError(err);
    }
  }, []);

  useEffect(() => {
    load();
    const interval = setInterval(load, connected ? 30000 : 10000);
    return () => clearInterval(interval);
  }, [load, connected]);

  useRealtimeEvent('traffic_stats', (point) => setTraffic((prev) => [...prev.slice(-59), point]));
  useRealtimeEvent('new_alert', (alert) => {
    setAlerts((prev) => [alert, ...prev.filter((a) => a.alert_id !== alert.alert_id)].slice(0, 100));
    clearTimeout(summaryTimer.current);
    summaryTimer.current = setTimeout(() => getSummary({ hours: 24 }).then(setSummary).catch(() => {}), 2000);
  });
  useEffect(() => () => clearTimeout(summaryTimer.current), []);

  const top5 = useMemo(
    () =>
      [...alerts]
        .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || b.timestamp - a.timestamp)
        .slice(0, 5),
    [alerts]
  );

  const categories = useMemo(() => {
    const rows = summary?.by_category || [];
    const head = rows.slice(0, 6).map((row) => ({ name: row.attack_type, value: row.count }));
    const rest = rows.slice(6).reduce((sum, row) => sum + row.count, 0);
    return rest ? [...head, { name: T.other, value: rest }] : head;
  }, [summary, T]);

  if (error && !status) {
    return (
      <>
        <PageHeader title={T.overview_title} subtitle={T.overview_subtitle} />
        <Card><ErrorState onRetry={load} /></Card>
      </>
    );
  }

  const sev = summary?.by_severity || {};
  const dropRate = capture?.drop_rate_pct;
  const top5Columns = [
    { key: 'sev', header: T.col_severity, render: (a) => <SeverityBadge severity={a.severity} /> },
    {
      key: 'name',
      header: T.col_alert_name,
      render: (a) => (
        <button type="button" className="link text-left" onClick={() => setSelected(a)}>
          {a.attack_type}
        </button>
      ),
    },
    { key: 'src', header: T.col_src, render: (a) => <Link className="link mono" to={`/alerts?src_ip=${encodeURIComponent(a.src_ip)}`}>{a.src_ip}</Link> },
    { key: 'dst', header: T.col_dst, render: (a) => <span className="mono text-muted">{a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}</span> },
    { key: 'action', header: T.col_action, render: (a) => <ActionBadge action={a.action_taken} /> },
    { key: 'time', header: T.col_reported, render: (a) => <span className="text-muted whitespace-nowrap">{formatDateTime(a.timestamp)}</span> },
  ];

  return (
    <>
      <PageHeader
        title={T.overview_title}
        meta={
          status && (
            <>
              <span>{T.overview_interface}: <span className="mono text-ink">{status.interface || T.not_available}</span></span>
              <span>{T.overview_uptime}: <span className="text-ink">{formatDuration(status.uptime_seconds)}</span></span>
              <span>{T.model_version}: <span className="mono text-ink">{status.ml_model_version}</span></span>
            </>
          )
        }
      />

      {status?.ml_model_synthetic && <Banner tone="warn">{T.model_synthetic_banner}</Banner>}

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-4">
        <Stat label={T.kpi_critical_high} value={summary ? formatNumber((sev.CRITICAL || 0) + (sev.HIGH || 0)) : '—'} hint={T.kpi_24h} />
        <Stat label={T.kpi_open} value={summary ? formatNumber(summary.alerts_open) : '—'} hint={T.kpi_24h} />
        <Stat label={T.stat_blocked_active} value={summary ? formatNumber(summary.blocked_active) : '—'} hint={T.stat_blocked_hint} />
        <Stat
          label={T.stat_drop_rate}
          value={typeof dropRate === 'number' ? `${dropRate.toFixed(1)}%` : '—'}
          tone={typeof dropRate === 'number' && dropRate > 1 ? 'warn' : undefined}
          hint={capture?.status === 'unavailable' ? T.stat_capture_api_only : typeof dropRate === 'number' ? (dropRate > 1 ? T.stat_drop_warn : T.stat_drop_ok) : null}
        />
      </div>

      <Card title={T.top5_title} className="mb-4" bodyClassName="px-4 pb-4">
        <DataTable
          className="border border-line rounded-md"
          columns={top5Columns}
          rows={top5}
          rowKey={(a) => a.alert_id}
          loading={!summary}
          empty={<EmptyState icon={AlertTriangle} title={T.no_alerts_window} />}
        />
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-[1fr_1.5fr_1.4fr] gap-4 mb-4">
        <Card title={T.sev_table_title} bodyClassName="px-4 pb-4">
          <div className="border border-line rounded-md overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>{T.col_severity}</th>
                  <th>{T.col_count}</th>
                </tr>
              </thead>
              <tbody>
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((key) => (
                  <tr key={key}>
                    <td><SeverityBadge severity={key} /></td>
                    <td>
                      <Link className="link tabular-nums" to={`/alerts?severity=${key}`}>{formatNumber(sev[key] || 0)}</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title={T.classification_title}>
          <div className="h-72">
            {categories.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart margin={{ top: 16, right: 40, bottom: 16, left: 40 }}>
                  <Pie
                    data={categories}
                    dataKey="value"
                    nameKey="name"
                    innerRadius="52%"
                    outerRadius="72%"
                    paddingAngle={1}
                    stroke="#ffffff"
                    strokeWidth={2}
                    label={DonutLabel}
                    labelLine={{ stroke: '#c9c7d4' }}
                    isAnimationActive={false}
                  >
                    {categories.map((entry, index) => (
                      <Cell key={entry.name} fill={chartTheme.palette[index % chartTheme.palette.length]} />
                    ))}
                  </Pie>
                  <Tooltip formatter={(v, n) => [formatNumber(v), n]} {...chartTheme.tooltip} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title={T.no_alerts_window} />
            )}
          </div>
        </Card>

        <Card title={T.chart_traffic}>
          <div className="h-72">
            {traffic.length ? (
              <ResponsiveContainer width="100%" height="100%">
                {/* sec17.D: plot by sample order (5 s per point) so a clock step on the sensor cannot reorder the live line. */}
                <LineChart data={traffic.map((row, seq) => ({ ...row, seq }))} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
                  <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                  <XAxis dataKey="seq" type="number" domain={[0, Math.max(traffic.length - 1, 1)]} tickFormatter={(seq) => formatAgo((traffic.length - 1 - seq) * 5)} minTickGap={40} {...chartTheme.axis} />
                  <YAxis tickFormatter={formatCompact} width={48} {...chartTheme.axis} />
                  <Tooltip
                    labelFormatter={(seq) => `${formatAgo((traffic.length - 1 - seq) * 5)} · ${formatTime(traffic[seq]?.timestamp)}`}
                    formatter={(v) => [formatNumber(v, 1), T.traffic_pps]}
                    {...chartTheme.tooltip}
                  />
                  <Line type="monotone" dataKey="packets_per_sec" stroke={chartTheme.primary} strokeWidth={2} dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState title={T.traffic_empty} />
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1fr_1.4fr] gap-4">
        <Card title={T.top_sources_title} bodyClassName="px-4 pb-4">
          <div className="border border-line rounded-md overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>{T.col_src}</th>
                  <th>{T.col_count}</th>
                  <th>{T.col_reported}</th>
                </tr>
              </thead>
              <tbody>
                {(summary?.top_sources || []).map((row) => (
                  <tr key={row.src_ip}>
                    <td><Link className="link mono" to={`/alerts?src_ip=${encodeURIComponent(row.src_ip)}`}>{row.src_ip}</Link></td>
                    <td className="tabular-nums">{formatNumber(row.count)}</td>
                    <td className="text-muted">{formatRelative(row.last_seen)}</td>
                  </tr>
                ))}
                {!summary?.top_sources?.length && (
                  <tr><td colSpan={3} className="text-center text-muted py-8">{T.no_alerts_window}</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title={T.chart_alerts}>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary?.timeline || []} margin={{ top: 4, right: 4, bottom: 0, left: -12 }}>
                <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                <XAxis dataKey="timestamp" tickFormatter={formatHour} minTickGap={30} {...chartTheme.axis} />
                <YAxis allowDecimals={false} width={48} {...chartTheme.axis} />
                <Tooltip labelFormatter={formatHour} formatter={(v) => [formatNumber(v), T.menu_alerts]} cursor={{ fill: '#f3f0fd' }} {...chartTheme.tooltip} />
                <Bar dataKey="count" fill={chartTheme.primary} radius={[2, 2, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <AlertDetail alert={selected} onClose={() => setSelected(null)} onChanged={load} />
    </>
  );
}

export default Overview;
