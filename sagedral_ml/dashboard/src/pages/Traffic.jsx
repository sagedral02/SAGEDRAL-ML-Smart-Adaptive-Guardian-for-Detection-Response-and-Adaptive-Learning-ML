import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { getTrafficStats } from '../api/client';
import { Button, Card, EmptyState, ErrorState, PageHeader, Select } from '../components/ui';
import { useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatAgo, formatBytes, formatCompact, formatNumber, formatTime } from '../lib/format';
import { useChartTheme } from '../lib/chartTheme';

// Stats are recorded every 5 seconds.
const RANGES = [
  [60, 'traffic_range_5m'],
  [180, 'traffic_range_15m'],
  [480, 'traffic_range_40m'],
];

// sec17.D: the X axis is the sample order (one point per STATS_INTERVAL s), not
// the server wall clock, so a clock step on the sensor cannot make the live
// chart jump back and forth. Absolute time stays available in the tooltip.
const STATS_INTERVAL = 5;

function Chart({ data, dataKey, color, format, label }) {
  const chart = useChartTheme();
  const last = data.length - 1;
  const ago = (seq) => formatAgo((last - seq) * STATS_INTERVAL);
  return (
    <div className="h-64">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -8 }}>
          <CartesianGrid stroke={chart.grid} vertical={false} />
          <XAxis dataKey="seq" type="number" domain={[0, Math.max(last, 1)]} tickFormatter={ago} minTickGap={50} {...chart.axis} />
          <YAxis tickFormatter={format} width={64} {...chart.axis} />
          <Tooltip
            labelFormatter={(seq) => `${ago(seq)} · ${formatTime(data[seq]?.timestamp)}`}
            formatter={(v) => [format(v), label]}
            cursor={{ stroke: chart.axisInk, strokeWidth: 1 }}
            {...chart.tooltip}
          />
          <Area
            type="monotone"
            dataKey={dataKey}
            stroke={color}
            fill={color}
            fillOpacity={0.1}
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            activeDot={{ r: 4, fill: color, stroke: chart.surface, strokeWidth: 2 }}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function summarize(rows, key) {
  if (!rows.length) return { avg: null, peak: null, now: null };
  const values = rows.map((row) => Number(row[key]) || 0);
  return { avg: values.reduce((a, b) => a + b, 0) / values.length, peak: Math.max(...values), now: values[values.length - 1] };
}

export function Traffic() {
  const { T } = useTranslation();
  const chart = useChartTheme();
  const [limit, setLimit] = useState(60);
  const [rows, setRows] = useState([]);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await getTrafficStats({ limit });
      setRows(result.data || []);
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, [limit]);

  useEffect(() => {
    load();
  }, [load]);
  useRealtimeEvent('traffic_stats', (point) => setRows((prev) => [...prev, point].slice(-limit)));

  const series = useMemo(() => rows.map((row, seq) => ({ ...row, seq })), [rows]);
  const pps = useMemo(() => summarize(rows, 'packets_per_sec'), [rows]);
  const bps = useMemo(() => summarize(rows, 'bytes_per_sec'), [rows]);
  const bytesPerSecond = (v) => `${formatBytes(v)}/s`;

  return (
    <>
      <PageHeader
        title={T.traffic_title}
        subtitle={T.traffic_subtitle}
        actions={
          <>
            <Select value={limit} onChange={(e) => setLimit(Number(e.target.value))} aria-label={T.traffic_range} className="w-36">
              {RANGES.map(([value, key]) => (
                <option key={value} value={value}>{T[key]}</option>
              ))}
            </Select>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />
          </>
        }
      />
      {error ? (
        <Card><ErrorState message={error} onRetry={load} /></Card>
      ) : !rows.length && !loading ? (
        <Card><EmptyState title={T.traffic_empty} /></Card>
      ) : (
        <div className="space-y-4">
          <Card
            title={T.traffic_pps}
            actions={<span className="text-xs text-muted">{T.ov_now} <span className="text-ink font-medium">{formatNumber(pps.now, 1)}</span> · {T.traffic_avg} {formatNumber(pps.avg, 1)} · {T.traffic_peak} {formatNumber(pps.peak, 1)}</span>}
          >
            <Chart data={series} dataKey="packets_per_sec" color={chart.palette[0]} format={formatCompact} label={T.traffic_pps} />
          </Card>
          <Card
            title={T.traffic_bps}
            actions={<span className="text-xs text-muted">{T.ov_now} <span className="text-ink font-medium">{bytesPerSecond(bps.now)}</span> · {T.traffic_avg} {bytesPerSecond(bps.avg)} · {T.traffic_peak} {bytesPerSecond(bps.peak)}</span>}
          >
            <Chart data={series} dataKey="bytes_per_sec" color={chart.palette[2]} format={bytesPerSecond} label={T.traffic_bps} />
          </Card>
        </div>
      )}
    </>
  );
}

export default Traffic;
