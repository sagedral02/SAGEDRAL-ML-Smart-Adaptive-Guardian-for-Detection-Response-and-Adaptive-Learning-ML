import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import toast from 'react-hot-toast';
import { Cpu, Radar, Save, ShieldBan } from 'lucide-react';
import { getConfig, getConfigSchema, updateConfig } from '../api/client';
import { Badge, Banner, Button, Card, ConfirmDialog, ErrorState, Field, Input, LoadingState, PageHeader, Select, Textarea, Toggle } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';

// Fields edited on this page: [section, key].
const FIELDS = [
  ['capture', 'interface'],
  ['capture', 'bpf_filter'],
  ['capture', 'exclude_api_traffic'],
  ['decision', 'alert_threshold'],
  ['decision', 'block_threshold'],
  ['decision', 'require_corroboration'],
  ['ml', 'anomaly_threshold'],
  ['ml', 'min_packets'],
  ['ips', 'preferred_backend'],
  ['ips', 'auto_unblock_after'],
  ['ips', 'rate_limit_enabled'],
  ['ips', 'protected_networks'],
];

function pick(config) {
  const values = {};
  FIELDS.forEach(([section, key]) => {
    values[`${section}.${key}`] = config?.[section]?.[key];
  });
  values['ips.protected_networks'] = (values['ips.protected_networks'] || []).join('\n');
  return values;
}

function toPayload(values, original) {
  const payload = {};
  FIELDS.forEach(([section, key]) => {
    const dotted = `${section}.${key}`;
    let value = values[dotted];
    if (dotted === 'ips.protected_networks') {
      value = String(value || '').split(/[\n,]/).map((v) => v.trim()).filter(Boolean);
    }
    const before = dotted === 'ips.protected_networks'
      ? String(original[dotted] || '').split(/[\n,]/).map((v) => v.trim()).filter(Boolean)
      : original[dotted];
    if (JSON.stringify(value) !== JSON.stringify(before)) {
      payload[section] = { ...(payload[section] || {}), [key]: value };
    }
  });
  return payload;
}

export function Settings() {
  const { t, T } = useTranslation();
  const [original, setOriginal] = useState(null);
  const [values, setValues] = useState(null);
  const [schema, setSchema] = useState({ requires_restart: [], runtime: [] });
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [serverErrors, setServerErrors] = useState([]);

  const load = useCallback(async () => {
    try {
      const [config, meta] = await Promise.all([getConfig(), getConfigSchema().catch(() => null)]);
      const picked = pick(config);
      setOriginal(picked);
      setValues(picked);
      if (meta) setSchema(meta);
      setError(null);
    } catch (err) {
      setError(apiErrorMessage(err, 'load_error'));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const payload = useMemo(() => (values && original ? toPayload(values, original) : {}), [values, original]);
  const dirty = Object.keys(payload).length > 0;
  const set = (key) => (value) => setValues((prev) => ({ ...prev, [key]: value }));
  const restartBadge = (key) =>
    schema.requires_restart.includes(key) ? <Badge tone="warn">{T.requires_restart}</Badge> : schema.runtime.includes(key) ? <Badge tone="ok">{T.applies_live}</Badge> : null;

  const rawAlert = values?.['decision.alert_threshold'];
  const rawBlock = values?.['decision.block_threshold'];
  const rawMl = values?.['ml.anomaly_threshold'];
  const alertTh = Number(rawAlert);
  const blockTh = Number(rawBlock);
  const invalidRange = (v) => v === '' || v === null || v === undefined || Number.isNaN(Number(v)) || Number(v) < 0 || Number(v) > 1;
  const thresholdError = values && (invalidRange(rawAlert) || invalidRange(rawBlock) || alertTh > blockTh)
    ? T.settings_threshold_help
    : null;
  const mlThresholdError = values && invalidRange(rawMl) ? '0.00 – 1.00' : null;

  const save = async () => {
    setSaving(true);
    setServerErrors([]);
    try {
      const result = await updateConfig(payload);
      if (result.requires_restart?.length) {
        toast(t('settings_saved_restart', { keys: result.requires_restart.join(', ') }), { duration: 8000 });
      } else {
        toast.success(T.settings_saved);
      }
      setConfirmOpen(false);
      await load();
    } catch (err) {
      const errors = err.response?.data?.detail?.errors;
      if (Array.isArray(errors)) setServerErrors(errors);
      toast.error(apiErrorMessage(err));
      setConfirmOpen(false);
    } finally {
      setSaving(false);
    }
  };

  if (error) return (<><PageHeader title={T.settings_title} subtitle={T.settings_subtitle} /><Card><ErrorState message={error} onRetry={load} /></Card></>);
  if (!values) return <LoadingState />;

  const number = (key, step = 0.05, min = 0, max = 1) => (
    <Input type="number" step={step} min={min} max={max} value={values[key] ?? ''} onChange={(e) => set(key)(e.target.value === '' ? '' : Number(e.target.value))} className="tabular-nums" />
  );

  const thresholdSlider = (key) => {
    const current = values[key];
    const sliderVal = current === '' || Number.isNaN(Number(current)) ? 0 : Math.min(1, Math.max(0, Number(current)));
    return (
      <div className="flex items-center gap-3">
        <input
          type="range"
          min={0}
          max={1}
          step={0.01}
          value={sliderVal}
          aria-label={key}
          onChange={(e) => set(key)(Number(e.target.value))}
          className="flex-1 h-2 rounded-lg bg-raised accent-accent cursor-pointer"
        />
        <Input
          type="number"
          step={0.01}
          min={0}
          max={1}
          value={current ?? ''}
          onChange={(e) => set(key)(e.target.value === '' ? '' : Number(e.target.value))}
          className="w-24 tabular-nums font-mono text-right shrink-0"
        />
      </div>
    );
  };

  const clampPct = (v) => Math.min(100, Math.max(0, (Number(v) || 0) * 100));
  const alertPct = clampPct(alertTh);
  const blockPct = Math.max(alertPct, clampPct(blockTh));

  return (
    <>
      <PageHeader
        title={T.settings_title}
        subtitle={T.settings_subtitle}
        actions={
          <>
            {dirty && <Button onClick={() => setValues(original)}>{T.settings_discard}</Button>}
            <Button variant="primary" icon={Save} disabled={!dirty || Boolean(thresholdError) || Boolean(mlThresholdError)} onClick={() => setConfirmOpen(true)}>
              {T.save}
            </Button>
          </>
        }
      />
      {dirty && <Banner tone="info">{T.settings_unsaved}</Banner>}
      {serverErrors.length > 0 && (
        <Banner tone="bad" title={T.settings_invalid}>
          <ul className="list-disc pl-4">{serverErrors.map((e) => <li key={e}>{e}</li>)}</ul>
        </Banner>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card title={<h2 className="card-title flex items-center gap-2"><Radar className="w-4 h-4 text-muted" aria-hidden />{T.settings_section_detection}</h2>} subtitle={T.settings_section_detection_hint}>
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label={T.settings_alert_threshold} aside={restartBadge('decision.alert_threshold')} error={thresholdError}>
                {thresholdSlider('decision.alert_threshold')}
              </Field>
              <Field label={T.settings_block_threshold} aside={restartBadge('decision.block_threshold')}>
                {thresholdSlider('decision.block_threshold')}
              </Field>
            </div>
            <div>
              <div className="h-2 w-full rounded-full overflow-hidden flex border border-line bg-raised" aria-hidden>
                <div className="bg-ok/50 transition-all" style={{ width: `${alertPct}%` }} />
                <div className="bg-warn/70 transition-all" style={{ width: `${Math.max(0, blockPct - alertPct)}%` }} />
                <div className="bg-bad/75 transition-all flex-1" />
              </div>
              <div className="flex justify-between text-[11px] text-muted mt-1 tabular-nums font-mono">
                <span>0.00 ALLOW</span>
                <span>{Number.isFinite(alertTh) ? alertTh.toFixed(2) : '—'} {T.al_threshold_alert}</span>
                <span>{Number.isFinite(blockTh) ? blockTh.toFixed(2) : '—'} {T.al_threshold_block}</span>
                <span>1.00</span>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
              <Field label={T.settings_ml_threshold} aside={restartBadge('ml.anomaly_threshold')} error={mlThresholdError}>
                {thresholdSlider('ml.anomaly_threshold')}
              </Field>
              <Field label={T.settings_min_packets} help={T.settings_min_packets_help} aside={restartBadge('ml.min_packets')}>
                {number('ml.min_packets', 1, 0, 1000)}
              </Field>
            </div>
          </div>
          <p className="help mt-3 mb-4 pb-4 border-b border-line">{T.settings_threshold_help}</p>
          <Toggle
            label={T.settings_corroboration}
            help={T.settings_corroboration_help}
            checked={Boolean(values['decision.require_corroboration'])}
            onChange={set('decision.require_corroboration')}
            aside={restartBadge('decision.require_corroboration')}
          />
        </Card>

        <Card title={<h2 className="card-title flex items-center gap-2"><ShieldBan className="w-4 h-4 text-muted" aria-hidden />{T.settings_section_ips}</h2>} subtitle={T.settings_section_ips_hint}>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-4">
            <Field label={T.settings_backend} aside={restartBadge('ips.preferred_backend')}>
              <Select value={values['ips.preferred_backend'] || 'nftables'} onChange={(e) => set('ips.preferred_backend')(e.target.value)}>
                <option value="nftables">nftables</option>
                <option value="iptables">iptables</option>
              </Select>
            </Field>
            <Field label={T.settings_auto_unblock} help={T.settings_auto_unblock_help} aside={restartBadge('ips.auto_unblock_after')}>
              {number('ips.auto_unblock_after', 60, 0, 31536000)}
            </Field>
          </div>
          <Field
            label={T.settings_protected}
            help={T.settings_protected_help}
            aside={restartBadge('ips.protected_networks')}
            className="mb-4"
          >
            <Textarea
              rows={4}
              value={values['ips.protected_networks']}
              onChange={(e) => set('ips.protected_networks')(e.target.value)}
              placeholder={'192.168.88.1\n192.168.88.20\n10.10.10.0/24'}
              className="font-mono"
            />
          </Field>
          <Toggle
            label={T.settings_rate_limit}
            checked={Boolean(values['ips.rate_limit_enabled'])}
            onChange={set('ips.rate_limit_enabled')}
            aside={restartBadge('ips.rate_limit_enabled')}
          />
          <p className="text-sm mt-4">
            <Link to="/blocked-ips?tab=whitelist" className="link">{T.settings_whitelist_link}</Link>
          </p>
        </Card>

        <Card title={<h2 className="card-title flex items-center gap-2"><Cpu className="w-4 h-4 text-muted" aria-hidden />{T.settings_section_capture}</h2>} subtitle={T.settings_section_capture_hint}>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-4">
            <Field label={T.settings_capture_iface} help={T.settings_capture_iface_help} aside={restartBadge('capture.interface')}>
              <Input value={values['capture.interface'] || ''} onChange={(e) => set('capture.interface')(e.target.value)} className="font-mono" placeholder="enxc8..." />
            </Field>
            <Field label={T.settings_bpf} help={T.settings_bpf_help} aside={restartBadge('capture.bpf_filter')}>
              <Input value={values['capture.bpf_filter'] || ''} onChange={(e) => set('capture.bpf_filter')(e.target.value)} className="font-mono" />
            </Field>
          </div>
          <Toggle
            label={T.settings_exclude_api}
            help={T.settings_exclude_api_help}
            checked={values['capture.exclude_api_traffic'] !== false}
            onChange={set('capture.exclude_api_traffic')}
            aside={restartBadge('capture.exclude_api_traffic')}
          />
        </Card>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title={T.save}
        body={Object.entries(payload).flatMap(([section, keys]) => Object.keys(keys).map((k) => `${section}.${k}`)).join(', ')}
        confirmLabel={T.save}
        danger={false}
        loading={saving}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={save}
      />
    </>
  );
}

export default Settings;
