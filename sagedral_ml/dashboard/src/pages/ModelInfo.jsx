import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { BrainCircuit, Database, History, RotateCw } from 'lucide-react';
import { getModelDrift, getModelInfo, getTrainingStatus, reloadModel } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import {
  Badge, Banner, Button, Card, ConfirmDialog, EmptyState, ErrorState, KeyValue, LoadingState, Meter, PageHeader, Segmented,
} from '../components/ui';
import { useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { useChartTheme } from '../lib/chartTheme';
import { apiErrorMessage } from '../lib/errors';
import { formatCompact, formatDateTime, formatNumber, formatPercent, formatRelative } from '../lib/format';

/** PSI bands (common practice): <0.10 stable, <threshold moderate, >= threshold significant. */
function driftLevel(psi, threshold) {
  const value = Number(psi || 0);
  const limit = Number(threshold || 0.25);
  if (value < Math.min(0.1, limit)) return { key: 'drift_level_stable', tone: 'ok' };
  if (value < limit) return { key: 'drift_level_moderate', tone: 'neutral' };
  return { key: 'drift_level_significant', tone: 'warn' };
}

const TRAIN_TONES = { running: 'accent', done: 'ok', failed: 'bad' };

/** Metrics as one table: stage, metric, value. */
function MetricsTable({ info }) {
  const { T } = useTranslation();
  const unavailable = T.not_available;
  const rows = [
    [T.model_stage1, T.metric_anomaly_accuracy, formatPercent(info.anomaly_model?.accuracy, unavailable)],
    [T.model_stage1, T.metric_anomaly_f1, formatPercent(info.anomaly_model?.f1_score, unavailable)],
    [T.model_stage1, T.metric_fpr, formatPercent(info.false_positive_rate, unavailable, 2)],
    [T.model_stage2, T.metric_classifier_accuracy, formatPercent(info.classifier_model?.accuracy, unavailable)],
  ];
  return (
    <table className="table">
      <thead>
        <tr>
          <th scope="col">{T.model_col_stage}</th>
          <th scope="col">{T.model_col_metric}</th>
          <th scope="col" className="text-right">{T.model_col_value}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(([stage, metric, value], index) => (
          <tr key={metric}>
            <td className="text-muted text-xs">{index === 0 || rows[index - 1][0] !== stage ? stage : ''}</td>
            <td>{metric}</td>
            <td className="text-right tabular-nums font-medium">{value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function DriftPanel({ drift }) {
  const { t, T } = useTranslation();
  const ready = drift && drift.available !== false && drift.profile_loaded;
  if (!ready) {
    return (
      <p className="text-sm text-muted">
        {drift?.sample_count != null ? t('model_drift_waiting', { count: Math.max(0, 100 - drift.sample_count) }) : T.not_available}
      </p>
    );
  }
  const psi = Number(drift.psi || 0);
  const threshold = Number(drift.threshold || 0.25);
  const level = driftLevel(psi, threshold);
  // Keep the threshold visible: the track spans at least twice the limit.
  const scale = Math.max(threshold * 2, psi * 1.1);
  return (
    <div className="space-y-4">
      <div className="flex items-end justify-between gap-3">
        <div>
          <p className="text-xs text-muted">{T.model_drift_psi}</p>
          <p className="text-[28px] leading-none font-semibold tracking-tight text-ink mt-1">{psi.toFixed(3)}</p>
        </div>
        <Badge tone={level.tone} dot>{T[level.key]}</Badge>
      </div>
      <div>
        <Meter value={psi} max={scale} marker={threshold} tone={level.tone === 'warn' ? 'warn' : level.tone === 'ok' ? 'ok' : 'muted'} label={T.model_drift_psi} />
        <div className="flex justify-between text-[11px] text-muted mt-1.5 tabular-nums">
          <span>0</span>
          <span>{t('model_drift_limit_marker', { limit: threshold.toFixed(2) })}</span>
        </div>
      </div>
      <KeyValue
        items={[
          [T.model_drift_threshold, <span className="tabular-nums">{threshold.toFixed(2)}</span>],
          [T.model_drift_samples, <span className="tabular-nums">{formatNumber(drift.sample_count)}</span>],
          drift.checked_at && [T.model_drift_checked, <span title={formatDateTime(drift.checked_at)}>{formatRelative(drift.checked_at)}</span>],
        ]}
      />
      <p className="help">{drift.detected ? T.model_drift_panel_detected : T.model_drift_ok}</p>
    </div>
  );
}

function DistributionPanel({ distribution }) {
  const { T } = useTranslation();
  const chart = useChartTheme();
  const [view, setView] = useState('chart');
  const total = distribution.reduce((sum, row) => sum + row.count, 0) || 1;
  if (!distribution.length) return <EmptyState title={T.not_available} />;
  return (
    <>
      <div className="flex items-center justify-between gap-3 mb-3">
        <p className="text-xs text-muted">{T.model_rows_total}: <span className="text-ink tabular-nums">{formatNumber(total)}</span></p>
        <Segmented
          label={T.model_distribution}
          value={view}
          onChange={setView}
          options={[{ value: 'chart', label: T.view_chart }, { value: 'table', label: T.view_table }]}
        />
      </div>
      {view === 'chart' ? (
        <div style={{ height: distribution.length * 30 + 32 }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={distribution} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 0 }} barCategoryGap={6}>
              <CartesianGrid stroke={chart.grid} horizontal={false} />
              <XAxis type="number" {...chart.axis} tickFormatter={formatCompact} />
              <YAxis type="category" dataKey="label" width={128} {...chart.axis} tick={{ fill: chart.axisInk, fontSize: 11 }} interval={0} />
              <Tooltip
                {...chart.tooltip}
                cursor={{ fill: chart.cursor }}
                formatter={(value) => [`${formatNumber(value)} (${((value / total) * 100).toFixed(1)}%)`, T.model_col_rows]}
              />
              <Bar dataKey="count" fill={chart.primary} radius={[0, 4, 4, 0]} maxBarSize={18} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th scope="col">{T.model_col_class}</th>
              <th scope="col" className="text-right">{T.model_col_rows}</th>
              <th scope="col" className="text-right">%</th>
            </tr>
          </thead>
          <tbody>
            {distribution.map((row) => (
              <tr key={row.label}>
                <td className="mono">{row.label}</td>
                <td className="text-right tabular-nums">{formatNumber(row.count)}</td>
                <td className="text-right tabular-nums text-muted">{((row.count / total) * 100).toFixed(1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function TrainingHistory({ status, onOpen }) {
  const { T } = useTranslation();
  if (!status || !status.state || status.state === 'idle') {
    return (
      <EmptyState icon={History} title={T.model_history_empty}>
        <Button size="sm" className="mt-3" icon={Database} onClick={onOpen}>{T.model_drift_retrain}</Button>
      </EmptyState>
    );
  }
  const isCampaign = status.mode === 'campaign';
  const datasetSummary = isCampaign
    ? [T.model_history_campaign_source, ...(status.datasets || [])].join(' + ')
    : (status.datasets || []).length
      ? status.datasets.join(', ')
      : T.model_history_base_only;

  return (
    <>
      {status.description && (
        <p className="text-xs text-ink bg-raised border border-line rounded px-2.5 py-2 mb-2 break-words">
          {status.description}
        </p>
      )}
      <KeyValue
        items={[
          [T.col_status, <Badge tone={TRAIN_TONES[status.state] || 'neutral'} dot>{T[`model_train_${status.state}`] || status.state}</Badge>],
          status.started_at && [T.model_history_started, formatDateTime(status.started_at)],
          status.finished_at && [T.model_history_finished, formatDateTime(status.finished_at)],
          status.duration_s != null && [T.model_history_duration, <span className="tabular-nums">{status.duration_s}s</span>],
          [T.model_history_datasets, <span className="mono">{datasetSummary}</span>],
          status.lab_rows != null && [T.campaign_rows_label, <span className="tabular-nums">{formatNumber(status.lab_rows)}</span>],
          status.max_rows_per_class && [T.training_per_class, <span className="tabular-nums">{formatNumber(status.max_rows_per_class)}</span>],
          status.state === 'done' && [T.model_history_reloaded, status.reloaded ? T.yes : T.no],
          status.result?.version && [T.model_version, <span className="mono">{status.result.version}</span>],
        ]}
      />
      {status.state === 'failed' && status.error && <p className="error-text break-words">{status.error}</p>}
      <div className="mt-3">
        <Button size="sm" variant="ghost" icon={Database} onClick={onOpen}>{T.model_history_open}</Button>
      </div>
    </>
  );
}

export function ModelInfo() {
  const { t, T } = useTranslation();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [info, setInfo] = useState(null);
  const [drift, setDrift] = useState(null);
  const [training, setTraining] = useState(null);
  const [error, setError] = useState(null);
  const [confirmReload, setConfirmReload] = useState(false);
  const [reloading, setReloading] = useState(false);

  const load = useCallback(async () => {
    try {
      setInfo(await getModelInfo());
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    }
    getModelDrift().then(setDrift).catch(() => setDrift(null));
    if (isAdmin) getTrainingStatus().then(setTraining).catch(() => setTraining(null));
  }, [isAdmin]);

  useEffect(() => {
    load();
  }, [load]);

  useRealtimeEvent('model_retrained', () => load());

  const distribution = useMemo(
    () => Object.entries(info?.class_distribution || {})
      .map(([label, count]) => ({ label, count: Number(count) || 0 }))
      .sort((a, b) => b.count - a.count),
    [info]
  );

  if (error) return (<><PageHeader title={T.model_title} subtitle={T.model_subtitle} /><Card><ErrorState message={error} onRetry={load} /></Card></>);
  if (!info) return <LoadingState />;

  const unavailable = T.not_available;
  const split = info.split_strategy === 'cross_day_holdout'
    ? t('model_split_cross_day', { day: info.holdout_day })
    : info.split_strategy === 'stratified_random'
      ? T.model_split_random
      : unavailable;
  const rows = distribution.reduce((sum, row) => sum + row.count, 0);
  const loaded = info.loaded !== false;
  const classes = info.classifier_model?.classes || [];

  return (
    <>
      <PageHeader
        title={T.model_title}
        subtitle={T.model_subtitle}
        actions={isAdmin && (
          <>
            <Button icon={Database} onClick={() => navigate('/training')}>{T.model_drift_retrain}</Button>
            <Button icon={RotateCw} onClick={() => setConfirmReload(true)}>{T.model_reload}</Button>
          </>
        )}
      />
      {info.is_synthetic && <Banner tone="warn" title={T.model_synthetic_title}>{T.model_synthetic_banner}</Banner>}
      {drift?.detected && (
        <Banner
          tone="warn"
          title={t('model_drift_detected', { psi: Number(drift.psi || 0).toFixed(3) })}
          action={isAdmin && <Button size="sm" icon={Database} onClick={() => navigate('/training')}>{T.model_drift_retrain}</Button>}
        >
          {T.model_drift_explain}
        </Banner>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mb-4">
        <Card
          title={T.model_status}
          actions={<Badge tone={!loaded ? 'bad' : info.is_synthetic ? 'warn' : 'ok'} dot>{!loaded ? T.model_not_loaded : info.is_synthetic ? T.model_loaded_synthetic : T.model_loaded}</Badge>}
        >
          <div className="flex items-center gap-3 mb-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md bg-accent-soft text-accent-ink">
              <BrainCircuit className="w-5 h-5" aria-hidden />
            </span>
            <div className="min-w-0">
              <p className="mono text-ink truncate" title={info.model_version}>{info.model_version || unavailable}</p>
              <p className="text-xs text-muted">LightGBM · {T.model_two_stage}</p>
            </div>
          </div>
          <KeyValue
            items={[
              [T.model_source, <Badge tone={info.is_synthetic ? 'warn' : 'neutral'}>{T[`source_${info.source}`] || info.source || unavailable}</Badge>],
              [T.model_trained_at, info.trained_at ? <span title={formatDateTime(info.trained_at)}>{formatDateTime(info.trained_at)}</span> : unavailable],
              [T.model_rows_total, rows ? <span className="tabular-nums">{formatNumber(rows)}</span> : unavailable],
              [T.model_validation, split],
              [T.model_features, <span className="tabular-nums">{info.anomaly_model?.n_features ?? unavailable}</span>],
            ]}
          />
          {info.validation_caveat && <p className="help mt-3">{T.model_caveat}: {info.validation_caveat}</p>}
        </Card>

        <Card title={T.model_metrics} flush>
          <MetricsTable info={info} />
          <p className="help px-4 pb-3">{T.model_metrics_hint}</p>
        </Card>

        <Card title={T.model_drift}>
          <DriftPanel drift={drift} />
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Card title={T.model_distribution} className="xl:col-span-2">
          <DistributionPanel distribution={distribution} />
        </Card>
        <div className="space-y-4">
          <Card title={T.model_classes} actions={<span className="text-xs text-muted tabular-nums">{classes.length}</span>}>
            {classes.length ? (
              <div className="flex flex-wrap gap-1.5">
                {classes.map((cls) => (
                  <Badge key={cls} className="mono">{cls}</Badge>
                ))}
              </div>
            ) : (
              <p className="text-sm text-muted">{unavailable}</p>
            )}
          </Card>
          {isAdmin && (
            <Card title={T.model_history}>
              <TrainingHistory status={training} onOpen={() => navigate('/training')} />
            </Card>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmReload}
        title={T.confirm_reload_title}
        body={T.confirm_reload_body}
        confirmLabel={T.model_reload}
        danger={false}
        loading={reloading}
        onCancel={() => setConfirmReload(false)}
        onConfirm={async () => {
          setReloading(true);
          try {
            const result = await reloadModel();
            toast.success(t('model_reloaded', { version: result.version }));
            setConfirmReload(false);
            load();
          } catch (err) {
            toast.error(apiErrorMessage(err));
          } finally {
            setReloading(false);
          }
        }}
      />
    </>
  );
}

export default ModelInfo;
