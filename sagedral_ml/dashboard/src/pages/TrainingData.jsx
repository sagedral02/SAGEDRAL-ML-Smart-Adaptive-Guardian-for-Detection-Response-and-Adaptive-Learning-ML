import React, { useCallback, useEffect, useRef, useState } from 'react';
import toast from 'react-hot-toast';
import { Database, Play, RefreshCw, Trash2, Upload } from 'lucide-react';
import { deleteDataset, getDatasets, getTrainingStatus, startTraining, uploadDataset } from '../api/client';
import { Badge, Banner, Button, Card, ConfirmDialog, DataTable, EmptyState, Field, Input, PageHeader, Toggle } from '../components/ui';
import { useRealtimeEvent } from '../realtime/RealtimeContext';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatBytes, formatDateTime, formatRelative } from '../lib/format';

/** Upload ZIP datasets and retrain the ML model (peskiza.md sec17.J). Admin only. */
export function TrainingData() {
  const { t, T } = useTranslation();
  const fileRef = useRef(null);
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(() => new Set());
  const [includeBase, setIncludeBase] = useState(true);
  const [perClass, setPerClass] = useState(100000);
  const [progress, setProgress] = useState(null);
  const [status, setStatus] = useState({ state: 'idle' });
  const [pendingDelete, setPendingDelete] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, st] = await Promise.all([getDatasets(), getTrainingStatus()]);
      setRows(list.datasets || []);
      setStatus(st || { state: 'idle' });
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Poll while a job runs; the WS event below ends it early.
  useEffect(() => {
    if (status.state !== 'running') return undefined;
    const timer = setInterval(() => getTrainingStatus().then(setStatus).catch(() => {}), 5000);
    return () => clearInterval(timer);
  }, [status.state]);

  useRealtimeEvent('model_retrained', () => getTrainingStatus().then(setStatus).catch(() => {}));

  const onFile = async (event) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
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

  const train = async () => {
    setBusy(true);
    try {
      const res = await startTraining({ datasets: [...selected], include_base: includeBase, max_rows_per_class: Number(perClass) });
      setStatus(res);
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
  const canTrain = !running && (selected.size > 0 || includeBase) && Number(perClass) >= 1000;

  const columns = [
    {
      key: 'pick',
      header: '',
      className: 'w-10',
      render: (r) => (
        <input type="checkbox" aria-label={r.name} checked={selected.has(r.name)} onChange={() => toggle(r.name)} disabled={running} />
      ),
    },
    { key: 'name', header: T.col_dataset, render: (r) => <span className="mono">{r.name}</span> },
    { key: 'files', header: T.col_files, render: (r) => <span title={(r.files || []).join('\n')}>{r.file_count}</span> },
    { key: 'size', header: T.col_size, render: (r) => formatBytes(r.size_bytes) },
    { key: 'at', header: T.col_uploaded, render: (r) => <span className="text-muted" title={formatDateTime(r.uploaded_at)}>{formatRelative(r.uploaded_at)}</span> },
    {
      key: 'actions',
      header: '',
      className: 'text-right',
      render: (r) => <Button size="sm" variant="ghost" icon={Trash2} aria-label={T.delete} disabled={running} onClick={() => setPendingDelete(r.name)} />,
    },
  ];

  const statusBanner = {
    running: <Banner tone="info" title={T.training_state_running}>{(status.datasets || []).join(', ') || '—'}</Banner>,
    done: <Banner tone="info" title={t('training_state_done', { reloaded: status.reloaded ? T.yes : T.no })}>{status.duration_s ? `${status.duration_s}s` : null}</Banner>,
    failed: <Banner tone="bad" title={t('training_state_failed', { error: status.error || '' })} />,
  }[status.state];

  return (
    <>
      <PageHeader
        title={T.training_title}
        subtitle={T.training_subtitle}
        actions={
          <>
            <Button icon={RefreshCw} onClick={load} loading={loading} aria-label={T.refresh} />
            <input ref={fileRef} type="file" accept=".zip,application/zip" className="hidden" onChange={onFile} />
            <Button variant="primary" icon={Upload} loading={progress !== null} onClick={() => fileRef.current?.click()}>
              {progress !== null ? t('training_uploading', { pct: progress }) : T.training_upload}
            </Button>
          </>
        }
      />
      {statusBanner}
      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <Card flush>
          <p className="p-4 border-b border-line text-sm text-muted">{T.training_upload_hint}</p>
          <DataTable
            columns={columns}
            rows={rows}
            rowKey={(r) => r.name}
            loading={loading}
            error={error}
            onRetry={load}
            empty={<EmptyState icon={Database} title={T.training_empty} />}
          />
        </Card>
        <Card title={T.training_start}>
          <div className="space-y-4">
            <Toggle checked={includeBase} onChange={setIncludeBase} label={T.training_include_base} disabled={running} />
            <Field label={T.training_per_class}>
              <Input type="number" min={1000} max={1000000} step={1000} value={perClass} onChange={(e) => setPerClass(e.target.value)} disabled={running} />
            </Field>
            <div className="flex flex-wrap gap-1">
              {[...selected].map((name) => <Badge key={name} tone="accent">{name}</Badge>)}
            </div>
            {!canTrain && !running && <p className="help">{T.training_select_hint}</p>}
            <Button variant="primary" icon={Play} className="w-full justify-center" loading={busy || running} disabled={!canTrain} onClick={train}>
              {running ? T.training_state_running : T.training_start}
            </Button>
          </div>
        </Card>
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
