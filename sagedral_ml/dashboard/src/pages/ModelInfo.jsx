import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import { Database, RotateCw } from 'lucide-react';
import { getModelDrift, getModelInfo, reloadModel } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Badge, Banner, Button, Card, ConfirmDialog, ErrorState, KeyValue, PageHeader, Spinner } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatNumber, formatPercent } from '../lib/format';

/** PSI bands (common practice): <0.10 stable, <threshold moderate, >= threshold significant. */
function driftLevel(psi, threshold) {
  const value = Number(psi || 0);
  const limit = Number(threshold || 0.25);
  if (value < Math.min(0.1, limit)) return { key: 'drift_level_stable', tone: 'ok' };
  if (value < limit) return { key: 'drift_level_moderate', tone: 'neutral' };
  return { key: 'drift_level_significant', tone: 'warn' };
}

export function ModelInfo() {
  const { t, T } = useTranslation();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [info, setInfo] = useState(null);
  const [drift, setDrift] = useState(null);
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
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  if (error) return (<><PageHeader title={T.model_title} subtitle={T.model_subtitle} /><Card><ErrorState message={error} onRetry={load} /></Card></>);
  if (!info) return <div className="flex items-center gap-2 text-sm text-muted"><Spinner /> {T.loading}</div>;

  const unavailable = T.not_available;
  const split = info.split_strategy === 'cross_day_holdout'
    ? t('model_split_cross_day', { day: info.holdout_day })
    : info.split_strategy === 'stratified_random'
      ? T.model_split_random
      : unavailable;
  const distribution = Object.entries(info.class_distribution || {}).sort((a, b) => b[1] - a[1]);
  const total = distribution.reduce((sum, [, count]) => sum + count, 0) || 1;
  const driftReady = drift?.available !== false && drift?.profile_loaded;

  return (
    <>
      <PageHeader
        title={T.model_title}
        subtitle={T.model_subtitle}
        actions={isAdmin && <Button icon={RotateCw} onClick={() => setConfirmReload(true)}>{T.model_reload}</Button>}
      />
      {info.is_synthetic && <Banner tone="warn">{T.model_synthetic_banner}</Banner>}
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
        <Card title={T.model_version} className="xl:col-span-1">
          <KeyValue
            items={[
              [T.model_version, <span className="mono">{info.model_version}</span>],
              [T.model_source, <Badge tone={info.is_synthetic ? 'warn' : 'ok'}>{T[`source_${info.source}`] || info.source}</Badge>],
              [T.model_trained_at, info.trained_at ? formatDateTime(info.trained_at) : unavailable],
              [T.model_validation, split],
            ]}
          />
          {info.validation_caveat && <p className="help mt-3">{T.model_caveat}: {info.validation_caveat}</p>}
        </Card>

        <Card title={T.model_metrics} className="xl:col-span-1">
          <p className="text-xs text-muted mb-1">{T.model_stage1}</p>
          <KeyValue
            items={[
              [T.metric_anomaly_accuracy, formatPercent(info.anomaly_model?.accuracy, unavailable)],
              [T.metric_anomaly_f1, formatPercent(info.anomaly_model?.f1_score, unavailable)],
              [T.metric_fpr, formatPercent(info.false_positive_rate, unavailable, 2)],
            ]}
          />
          <p className="text-xs text-muted mt-4 mb-1">{T.model_stage2}</p>
          <KeyValue items={[[T.metric_classifier_accuracy, formatPercent(info.classifier_model?.accuracy, unavailable)]]} />
        </Card>

        <Card title={T.model_drift} className="xl:col-span-1">
          {drift && driftReady ? (
            <>
              <KeyValue
                items={[
                  [T.model_drift_psi, (
                    <span className="inline-flex items-center gap-2">
                      <span className="tabular-nums">{Number(drift.psi || 0).toFixed(3)}</span>
                      <Badge tone={driftLevel(drift.psi, drift.threshold).tone}>{T[driftLevel(drift.psi, drift.threshold).key]}</Badge>
                    </span>
                  )],
                  [T.model_drift_threshold, Number(drift.threshold || 0.25).toFixed(2)],
                  [T.model_drift_samples, formatNumber(drift.sample_count)],
                ]}
              />
              <p className="help mt-3">{drift.detected ? T.model_drift_detected.replace('{psi}', Number(drift.psi).toFixed(3)) : T.model_drift_ok}</p>
            </>
          ) : (
            <p className="text-sm text-muted">{drift?.sample_count != null ? t('model_drift_waiting', { count: Math.max(0, 100 - drift.sample_count) }) : unavailable}</p>
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card title={T.model_classes}>
          <div className="flex flex-wrap gap-1.5">
            {(info.classifier_model?.classes || []).map((cls) => (
              <Badge key={cls} className="mono">{cls}</Badge>
            ))}
          </div>
        </Card>
        <Card title={T.model_distribution}>
          {distribution.length ? (
            <ul className="space-y-2.5">
              {distribution.map(([label, count]) => (
                <li key={label}>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="mono">{label}</span>
                    <span className="text-muted tabular-nums">{formatNumber(count)}</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-raised overflow-hidden">
                    <div className="h-full bg-accent rounded-full" style={{ width: `${(count / total) * 100}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">{unavailable}</p>
          )}
        </Card>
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
