import React, { useCallback, useEffect, useRef, useState } from 'react';
import clsx from 'clsx';
import toast from 'react-hot-toast';
import { Activity, CheckCircle2, Database, FileArchive, Play, RefreshCw, Trash2, Upload, XCircle } from 'lucide-react';
import {
  deleteDataset,
  getCampaignStatus,
  getDatasets,
  getModelInfo,
  getTrainingStatus,
  startCampaignRetrain,
  startTraining,
  uploadDataset,
} from '../api/client';
import {
  Badge, Banner, Button, Card, Checkbox, ConfirmDialog, DataTable, EmptyState, Field, Input, KeyValue, Meter, PageHeader, Segmented, Toggle,
} from '../components/ui';
import { useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatBytes, formatCompact, formatDateTime, formatDuration, formatNumber, formatPercent, formatRelative } from '../lib/format';

const isZip = (file) => /\.zip$/i.test(file?.name || '') || file?.type === 'application/zip' || file?.type === 'application/x-zip-compressed';

/** Drag-and-drop (or click) ZIP upload zone with inline progress. */
function UploadZone({ progress, onFile }) {
  const { t, T } = useTranslation();
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);
  const uploading = progress !== null;

  const pick = (file) => {
    if (!file || uploading) return;
    if (!isZip(file)) {
      toast.error(T.training_zip_only);
      return;
    }
    onFile(file);
  };

  return (
    <div
      role="button"
      tabIndex={0}
      aria-label={T.training_upload}
      aria-disabled={uploading}
      onClick={() => !uploading && inputRef.current?.click()}
      onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && !uploading && inputRef.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        if (!uploading) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        pick(e.dataTransfer.files?.[0]);
      }}
      className={clsx(
        'flex flex-col items-center justify-center text-center gap-2 rounded-lg border border-dashed px-6 py-8 transition-colors',
        dragging ? 'border-accent bg-accent-soft' : 'border-line bg-raised hover:border-accent/60',
        uploading ? 'cursor-progress' : 'cursor-pointer'
      )}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".zip,application/zip"
        className="hidden"
        onChange={(event) => {
          const file = event.target.files?.[0];
          event.target.value = '';
          pick(file);
        }}
      />
      <span className="flex h-10 w-10 items-center justify-center rounded-full bg-surface border border-line">
        {uploading ? <FileArchive className="w-5 h-5 text-accent-ink" aria-hidden /> : <Upload className="w-5 h-5 text-muted" aria-hidden />}
      </span>
      {uploading ? (
        <div className="w-full max-w-xs">
          <p className="text-sm font-medium text-ink mb-2">{t('training_uploading', { pct: progress })}</p>
          <Meter value={progress} max={100} label={T.training_upload} />
        </div>
      ) : (
        <>
          <p className="text-sm font-medium text-ink">
            {T.training_drop_title} <span className="text-accent-ink">{T.training_drop_browse}</span>
          </p>
          <p className="text-xs text-muted max-w-sm">{T.training_upload_hint}</p>
        </>
      )}
    </div>
  );
}

/** Per-class row counts when the server reports them (object or [[name, n]]). */
function ClassCounts({ counts }) {
  const { T } = useTranslation();
  const entries = Array.isArray(counts) ? counts : Object.entries(counts || {});
  if (!entries.length) return <span className="text-muted">{T.empty_dash}</span>;
  const sorted = [...entries].sort((a, b) => b[1] - a[1]);
  const shown = sorted.slice(0, 4);
  return (
    <span className="flex flex-wrap gap-1" title={sorted.map(([name, n]) => `${name}: ${formatNumber(n)}`).join('\n')}>
      {shown.map(([name, n]) => (
        <Badge key={name} className="mono">{name} <span className="text-muted tabular-nums">{formatCompact(n)}</span></Badge>
      ))}
      {sorted.length > shown.length && <Badge>+{sorted.length - shown.length}</Badge>}
    </span>
  );
}

function JobStatus({ status }) {
  const { t, T } = useTranslation();
  const [now, setNow] = useState(() => Date.now() / 1000);
  const running = status.state === 'running';
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, [running]);

  if (!status.state || status.state === 'idle') {
    return <p className="text-sm text-muted">{T.training_state_idle}</p>;
  }
  const result = status.result || {};
  const tone = { running: 'accent', done: 'ok', failed: 'bad' }[status.state] || 'neutral';
  const Icon = status.state === 'done' ? CheckCircle2 : status.state === 'failed' ? XCircle : null;
  const isCampaign = status.mode === 'campaign';
  const datasetSummary = isCampaign
    ? [T.model_history_campaign_source, ...(status.datasets || [])].join(' + ')
    : (status.datasets || []).length
      ? status.datasets.join(', ')
      : T.model_history_base_only;

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <Badge tone={tone} dot={!Icon}>
          {Icon && <Icon className="w-3.5 h-3.5" aria-hidden />}
          {T[`training_job_${status.state}`] || status.state}
        </Badge>
        {running && status.started_at && <span className="text-xs text-muted tabular-nums">{formatDuration(now - status.started_at)}</span>}
      </div>
      {running && (
        <div className="relative h-1.5 rounded-full bg-raised border border-line overflow-hidden" role="progressbar" aria-label={T.training_state_running}>
          <div className="absolute inset-y-0 left-0 w-1/3 rounded-full bg-accent animate-pulse" />
        </div>
      )}
      {status.description && (
        <p className="text-xs text-ink bg-raised border border-line rounded px-2.5 py-2 break-words">
          {status.description}
        </p>
      )}
      <KeyValue
        items={[
          [T.model_history_datasets, <span className="mono">{datasetSummary}</span>],
          status.lab_rows != null && [T.campaign_rows_label, <span className="tabular-nums">{formatNumber(status.lab_rows)}</span>],
          status.max_rows_per_class && [T.training_per_class, <span className="tabular-nums">{formatNumber(status.max_rows_per_class)}</span>],
          status.started_at && [T.model_history_started, formatDateTime(status.started_at)],
          status.finished_at && [T.model_history_finished, formatDateTime(status.finished_at)],
          status.duration_s != null && [T.model_history_duration, <span className="tabular-nums">{formatDuration(status.duration_s)}</span>],
          status.state === 'done' && [T.model_history_reloaded, status.reloaded ? T.yes : T.no],
          result.version && [T.model_version, <span className="mono">{result.version}</span>],
          result.anomaly_accuracy != null && [T.metric_anomaly_accuracy, formatPercent(result.anomaly_accuracy)],
          result.anomaly_f1 != null && [T.metric_anomaly_f1, formatPercent(result.anomaly_f1)],
          result.anomaly_false_positive_rate != null && [T.metric_fpr, formatPercent(result.anomaly_false_positive_rate, '—', 2)],
          result.classifier_accuracy != null && [T.metric_classifier_accuracy, formatPercent(result.classifier_accuracy)],
        ]}
      />
      {status.state === 'failed' && <p className="error-text break-words">{t('training_state_failed', { error: status.error || '' })}</p>}
    </div>
  );
}

/** Upload ZIP datasets and retrain the ML model (peskiza.md sec17.J). Admin only. */
export function TrainingData() {
  const { t, T } = useTranslation();
  const [rows, setRows] = useState([]);
  const [modelInfo, setModelInfo] = useState(null);
  const [campaign, setCampaign] = useState(null);
  const [retrainMode, setRetrainMode] = useState('campaign');
  const [modeInitialized, setModeInitialized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(() => new Set());
  const [includeBase, setIncludeBase] = useState(true);
  const [includeLab, setIncludeLab] = useState(true);
  const [perClass, setPerClass] = useState(100000);
  const [description, setDescription] = useState('');
  const [progress, setProgress] = useState(null);
  const [status, setStatus] = useState({ state: 'idle' });
  const [pendingDelete, setPendingDelete] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, st, info, camp] = await Promise.all([
        getDatasets(),
        getTrainingStatus(),
        getModelInfo().catch(() => null),
        getCampaignStatus().catch(() => null),
      ]);
      setRows(list.datasets || []);
      setStatus(st || { state: 'idle' });
      setModelInfo(info);
      setCampaign(camp);
      if (!modeInitialized && info && info.loaded && !info.is_synthetic) {
        setRetrainMode((camp?.lab_rows || 0) > 0 ? 'campaign' : 'dataset');
        setModeInitialized(true);
      }
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, [modeInitialized]);

  useEffect(() => {
    load();
  }, [load]);

  // Poll while a job runs; the WS event below ends it early.
  useEffect(() => {
    if (status.state !== 'running') return undefined;
    const timer = setInterval(() => {
      getTrainingStatus()
        .then((next) => {
          setStatus(next || { state: 'idle' });
          if (next?.state && next.state !== 'running') {
            getModelInfo().then(setModelInfo).catch(() => {});
            getCampaignStatus().then(setCampaign).catch(() => {});
          }
        })
        .catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [status.state]);

  useRealtimeEvent('model_retrained', () => {
    getTrainingStatus().then(setStatus).catch(() => {});
    getModelInfo().then(setModelInfo).catch(() => {});
    getCampaignStatus().then(setCampaign).catch(() => {});
  });

  const onFile = async (file) => {
    setProgress(0);
    try {
      const res = await uploadDataset(file, setProgress);
      toast.success(t('training_uploaded', { name: res.name, files: res.file_count }));
      load();
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setProgress(null);
    }
  };

  const toggle = (name) =>
    setSelected((cur) => {
      const next = new Set(cur);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  const modelTrained = Boolean(modelInfo && modelInfo.loaded && !modelInfo.is_synthetic);
  const labRows = Number(campaign?.lab_rows || 0);
  const labFiles = Number(campaign?.lab_files || 0);
  const useCampaignEndpoint = modelTrained && retrainMode === 'campaign';

  const train = async () => {
    setBusy(true);
    try {
      const cleanDesc = description.trim();
      if (useCampaignEndpoint) {
        const res = await startCampaignRetrain({
          description: cleanDesc || T.retrain_desc_campaign_ph.replace(/^Ez\.:\s*/i, ''),
        });
        setStatus(res);
      } else {
        const defaultDesc = modelTrained
          ? T.retrain_desc_dataset_ph.replace(/^Ez\.:\s*/i, '')
          : T.training_description_ph.replace(/^Ez\.:\s*/i, '');
        const res = await startTraining({
          datasets: [...selected],
          include_base: includeBase,
          include_lab: modelTrained ? includeLab : true,
          max_rows_per_class: Number(perClass),
          description: cleanDesc || defaultDesc,
        });
        setStatus(res);
      }
      setDescription('');
      toast.success(T.training_started);
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    try {
      await deleteDataset(pendingDelete);
      toast.success(t('dataset_deleted', { name: pendingDelete }));
      setSelected((cur) => {
        const next = new Set(cur);
        next.delete(pendingDelete);
        return next;
      });
      setPendingDelete(null);
      load();
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const running = status.state === 'running';
  const perClassValid = Number(perClass) >= 1000 && Number(perClass) <= 1000000;
  const canTrainDataset = !running && (selected.size > 0 || includeBase || (modelTrained && includeLab && labRows > 0)) && perClassValid;
  const canTrainCampaign = !running && labRows > 0;
  const canTrain = useCampaignEndpoint ? canTrainCampaign : canTrainDataset;
  const allSelected = rows.length > 0 && rows.every((r) => selected.has(r.name));

  const columns = [
    {
      key: 'pick',
      header: (
        <Checkbox
          aria-label={T.training_select_all}
          checked={allSelected}
          disabled={running || !rows.length}
          onChange={() => setSelected(allSelected ? new Set() : new Set(rows.map((r) => r.name)))}
        />
      ),
      headerClassName: 'w-10',
      className: 'w-10',
      render: (r) => <Checkbox aria-label={r.name} checked={selected.has(r.name)} onChange={() => toggle(r.name)} disabled={running} />,
    },
    { key: 'name', header: T.col_dataset, render: (r) => <span className="mono text-ink">{r.name}</span> },
    { key: 'classes', header: T.training_col_classes, render: (r) => <ClassCounts counts={r.class_counts || r.classes} /> },
    { key: 'files', header: T.col_files, className: 'tabular-nums', render: (r) => <span title={(r.files || []).join('\n')}>{r.file_count}</span> },
    { key: 'size', header: T.col_size, className: 'tabular-nums whitespace-nowrap', render: (r) => formatBytes(r.size_bytes) },
    { key: 'at', header: T.col_uploaded, render: (r) => <span className="text-muted whitespace-nowrap" title={formatDateTime(r.uploaded_at)}>{formatRelative(r.uploaded_at)}</span> },
    {
      key: 'actions',
      header: '',
      className: 'text-right',
      render: (r) => <Button size="sm" variant="ghost" icon={Trash2} aria-label={T.delete} disabled={running} onClick={() => setPendingDelete(r.name)} />,
    },
  ];

  const statusSummary = status.mode === 'campaign'
    ? T.model_history_campaign_source
    : (status.datasets || []).join(', ') || T.model_history_base_only;

  const statusBanner = {
    running: <Banner tone="info" title={T.training_state_running}>{status.description || statusSummary}</Banner>,
    done: (
      <Banner tone="ok" title={t('training_state_done', { reloaded: status.reloaded ? T.yes : T.no })}>
        {[status.description, status.duration_s ? formatDuration(status.duration_s) : null].filter(Boolean).join(' · ')}
      </Banner>
    ),
    failed: <Banner tone="bad" title={t('training_state_failed', { error: status.error || '' })}>{status.description || null}</Banner>,
  }[status.state];

  const campaignCounts = campaign?.campaign?.counts || campaign?.history?.[campaign.history.length - 1]?.counts;

  return (
    <>
      <PageHeader
        title={modelTrained ? T.retrain_title : T.training_title}
        subtitle={modelTrained ? T.retrain_subtitle : T.training_subtitle}
        actions={<Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />}
      />
      {statusBanner}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px] items-start">
        <div className="space-y-4 min-w-0">
          {modelTrained && (
            <Card
              title={
                <span className="card-title flex items-center gap-2">
                  <Activity className="w-4 h-4 text-muted" aria-hidden />
                  {T.campaign_card_title}
                </span>
              }
              subtitle={T.campaign_card_subtitle}
              actions={
                <Badge tone={campaign?.active ? 'ok' : 'neutral'} dot={Boolean(campaign?.active)}>
                  {campaign?.active ? T.campaign_active_badge : T.campaign_idle_badge}
                </Badge>
              }
            >
              {labRows > 0 ? (
                <div className="space-y-3">
                  <KeyValue
                    items={[
                      [T.campaign_rows_label, <span className="tabular-nums font-medium">{formatNumber(labRows)}</span>],
                      [T.campaign_files_label, <span className="tabular-nums">{formatNumber(labFiles)}</span>],
                      campaignCounts && [T.training_col_classes, <ClassCounts counts={campaignCounts} />],
                    ]}
                  />
                  <p className="help">{T.campaign_retrain_hint}</p>
                </div>
              ) : (
                <p className="text-sm text-muted">{T.campaign_empty_hint}</p>
              )}
            </Card>
          )}
          <UploadZone progress={progress} onFile={onFile} />
          <Card
            flush
            title={T.training_datasets}
            actions={<span className="text-xs text-muted tabular-nums">{t('training_selected_count', { count: selected.size, total: rows.length })}</span>}
          >
            <DataTable
              columns={columns}
              rows={rows}
              rowKey={(r) => r.name}
              loading={loading}
              error={error}
              onRetry={load}
              rowClassName={(r) => selected.has(r.name) && 'bg-accent-soft'}
              empty={<EmptyState icon={Database} title={T.training_empty}>{T.training_empty_hint}</EmptyState>}
            />
          </Card>
        </div>

        <div className="space-y-4">
          <Card title={modelTrained ? T.retrain_card_title : T.training_start}>
            <div className="space-y-4">
              {modelTrained && (
                <div>
                  <p className="label mb-1.5">{T.retrain_mode_label}</p>
                  <Segmented
                    label={T.retrain_mode_label}
                    value={retrainMode}
                    onChange={setRetrainMode}
                    options={[
                      { value: 'campaign', label: T.retrain_mode_campaign },
                      { value: 'dataset', label: T.retrain_mode_dataset },
                    ]}
                  />
                </div>
              )}

              {useCampaignEndpoint ? (
                <>
                  <div>
                    <p className="label">{T.training_sources}</p>
                    <div className="flex flex-wrap gap-1">
                      <Badge tone="accent">{T.model_history_campaign_source} ({formatNumber(labRows)})</Badge>
                      <Badge>CICIDS + Dataset upload</Badge>
                    </div>
                  </div>
                  <p className="help">{labRows > 0 ? T.campaign_retrain_hint : T.campaign_empty_hint}</p>
                </>
              ) : (
                <>
                  <Toggle checked={includeBase} onChange={setIncludeBase} label={T.training_include_base} disabled={running} />
                  {modelTrained && labRows > 0 && (
                    <Toggle
                      checked={includeLab}
                      onChange={setIncludeLab}
                      label={t('retrain_include_lab', { rows: formatNumber(labRows) })}
                      disabled={running}
                    />
                  )}
                  <Field label={T.training_per_class} help={T.training_per_class_help} error={perClassValid ? null : T.training_per_class_help}>
                    <Input type="number" min={1000} max={1000000} step={1000} value={perClass} onChange={(e) => setPerClass(e.target.value)} disabled={running} className="tabular-nums" />
                  </Field>
                  <div>
                    <p className="label">{T.training_sources}</p>
                    <div className="flex flex-wrap gap-1">
                      {includeBase && <Badge tone="accent">CICIDS2017</Badge>}
                      {modelTrained && includeLab && labRows > 0 && <Badge tone="accent">{T.retrain_mode_campaign}</Badge>}
                      {[...selected].map((name) => <Badge key={name} tone="accent" className="mono">{name}</Badge>)}
                      {!includeBase && (!modelTrained || !includeLab || labRows === 0) && selected.size === 0 && (
                        <span className="text-sm text-muted">{T.empty_dash}</span>
                      )}
                    </div>
                  </div>
                  {!canTrain && !running && <p className="help">{T.training_select_hint}</p>}
                </>
              )}

              <Field label={T.training_description}>
                <Input
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  disabled={running}
                  maxLength={280}
                  placeholder={
                    useCampaignEndpoint
                      ? T.retrain_desc_campaign_ph
                      : modelTrained
                        ? T.retrain_desc_dataset_ph
                        : T.training_description_ph
                  }
                />
              </Field>

              <Button variant="primary" icon={Play} className="w-full" loading={busy || running} disabled={!canTrain} onClick={train}>
                {running ? T.training_state_running : modelTrained ? T.retrain_action : T.training_start}
              </Button>
            </div>
          </Card>
          <Card title={T.training_job}>
            <JobStatus status={status} />
          </Card>
        </div>
      </div>
      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title={t('confirm_dataset_delete_title', { name: pendingDelete || '' })}
        body={T.confirm_dataset_delete_body}
        confirmLabel={T.delete}
        loading={busy}
        onCancel={() => setPendingDelete(null)}
        onConfirm={remove}
      />
    </>
  );
}

export default TrainingData;
