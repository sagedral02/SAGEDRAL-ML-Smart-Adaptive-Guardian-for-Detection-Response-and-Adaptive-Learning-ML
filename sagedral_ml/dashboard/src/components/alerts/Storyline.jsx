import React from 'react';
import clsx from 'clsx';
import { Ban, Bell, Cpu, Network, Radar, Scale } from 'lucide-react';
import { useTranslation } from '../../i18n/hook';
import { formatBytes, formatCompact, formatDateTime, formatDuration, formatPercent } from '../../lib/format';
import { Badge } from '../ui';
import { ActionBadge, SeverityBadge } from '../SeverityBadge';
import { ScoreBar } from './ScoreBar';
import { groupRules, ruleLabel } from './rules';

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const endpoint = (ip, port) => (port ? `${ip}:${port}` : ip);

/** One step of the vertical storyline: numbered node on a rail, title, body. */
function Step({ index, icon: Icon, title, tone, last, children }) {
  const toneClass = { bad: 'text-bad border-bad/40', accent: 'text-accent border-accent/40' }[tone] || 'text-muted border-line';
  return (
    <li className="relative pl-10 pb-6 last:pb-0">
      {!last && <span className="absolute left-[13px] top-8 bottom-0 w-px bg-line" aria-hidden />}
      <span
        className={clsx('absolute left-0 top-0 w-7 h-7 rounded-full border bg-surface flex items-center justify-center', toneClass)}
        aria-hidden
      >
        <Icon className="w-3.5 h-3.5" />
      </span>
      <h4 className="flex items-center gap-2 h-7 text-sm font-semibold text-ink">
        <span className="text-xs font-normal text-muted tabular-nums">{index}</span>
        {title}
      </h4>
      <div className="mt-2">{children}</div>
    </li>
  );
}

function Facts({ items }) {
  const rows = items.filter(Boolean);
  if (!rows.length) return null;
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([key, value]) => (
        <React.Fragment key={key}>
          <dt className="text-muted">{key}</dt>
          <dd className="text-ink text-right break-all">{value}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

const LAYER_TAG = { sig: 'SIG', l7: 'L7', beh: 'BEH', other: 'RULE' };

function RuleList({ layer, rules }) {
  const { T } = useTranslation();
  if (!rules.length) return null;
  return (
    <div className="rounded-md border border-line">
      <div className="flex items-center gap-2 px-3 py-2 border-b border-line bg-raised rounded-t-md">
        <Badge tone={layer === 'l7' ? 'accent' : 'neutral'} className="mono">{LAYER_TAG[layer]}</Badge>
        <span className="text-xs font-medium text-ink">{T[`al_layer_${layer}`]}</span>
      </div>
      <ul className="divide-y divide-line">
        {rules.map((id) => (
          <li key={id} className="flex items-baseline justify-between gap-3 px-3 py-2 text-sm">
            <span className="text-ink">{ruleLabel(T, id) || id}</span>
            <span className="mono text-xs text-muted shrink-0">{id}</span>
          </li>
        ))}
      </ul>
      {layer === 'l7' && <p className="px-3 pb-2 text-xs text-muted">{T.al_l7_note}</p>}
    </div>
  );
}

function FlowStep({ alert }) {
  const { t, T } = useTranslation();
  const fv = alert.feature_vector && typeof alert.feature_vector === 'object' ? alert.feature_vector : null;
  const fwdPk = isNum(fv?.total_fwd_packets) ? fv.total_fwd_packets : null;
  const bwdPk = isNum(fv?.total_bwd_packets) ? fv.total_bwd_packets : null;
  const flags = fv
    ? ['syn', 'ack', 'fin', 'rst', 'psh']
        .filter((f) => isNum(fv[`${f}_flag_count`]) && fv[`${f}_flag_count`] > 0)
        .map((f) => `${f.toUpperCase()} ${fv[`${f}_flag_count`]}`)
    : [];
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 mb-3 text-sm">
        <span className="mono px-2 py-1 rounded border border-line bg-raised text-ink">{endpoint(alert.src_ip, alert.src_port)}</span>
        <span className="text-muted" aria-hidden>→</span>
        <span className="mono px-2 py-1 rounded border border-line bg-raised text-ink">{endpoint(alert.dst_ip, alert.dst_port)}</span>
        {alert.protocol && <Badge className="mono">{alert.protocol}</Badge>}
      </div>
      <Facts
        items={[
          alert.src_country && [T.detail_country, alert.src_country],
          isNum(alert.flow_duration) && [T.detail_duration, formatDuration(alert.flow_duration)],
          fwdPk !== null && bwdPk !== null && [
            T.al_flow_packets,
            <span className="tabular-nums">{fwdPk + bwdPk} <span className="text-muted">({t('al_flow_packets_split', { fwd: fwdPk, bwd: bwdPk })})</span></span>,
          ],
          isNum(fv?.total_fwd_bytes) && isNum(fv?.total_bwd_bytes)
            ? [
                T.detail_bytes,
                <span className="tabular-nums">
                  {formatBytes(fv.total_fwd_bytes + fv.total_bwd_bytes)}{' '}
                  <span className="text-muted">({t('al_flow_bytes_split', { fwd: formatBytes(fv.total_fwd_bytes), bwd: formatBytes(fv.total_bwd_bytes) })})</span>
                </span>,
              ]
            : isNum(alert.total_bytes) && [T.detail_bytes, <span className="tabular-nums">{formatBytes(alert.total_bytes)}</span>],
          isNum(fv?.flow_packets_per_sec) && [
            T.al_flow_rate,
            <span className="tabular-nums">{formatCompact(fv.flow_packets_per_sec)} pps · {formatBytes(fv.flow_bytes_per_sec)}/s</span>,
          ],
          flags.length > 0 && [T.al_flow_flags, <span className="mono text-xs">{flags.join(' · ')}</span>],
        ]}
      />
      {!fv && <p className="text-xs text-muted mt-2">{T.al_flow_vector_missing}</p>}
    </>
  );
}

function DetectionStep({ alert, config }) {
  const { T } = useTranslation();
  const groups = groupRules(alert.signature_matched);
  const anyRule = groups.sig.length + groups.l7.length + groups.beh.length + groups.other.length > 0;
  const ml = isNum(alert.ml_anomaly_score) ? alert.ml_anomaly_score : null;
  const skipped = alert.ml_model_version === 'skipped';
  return (
    <div className="space-y-3">
      {/* L7 first: content evidence is the most specific finding (payload_inspector.merge_payload). */}
      <RuleList layer="l7" rules={groups.l7} />
      <RuleList layer="sig" rules={groups.sig} />
      <RuleList layer="beh" rules={groups.beh} />
      <RuleList layer="other" rules={groups.other} />
      {!anyRule && (
        <p className="text-sm text-muted">
          {T.al_layer_none} {T.al_layer_none_hint}
        </p>
      )}

      <div className="rounded-md border border-line p-3">
        <div className="flex items-center gap-2 mb-3">
          <Badge className="mono">ML</Badge>
          <span className="text-xs font-medium text-ink">{T.al_layer_ml}</span>
          {ml !== null && !skipped && (
            <span className="ml-auto text-xs text-muted">{ml >= config.anomalyThreshold ? T.al_ml_above : T.al_ml_below}</span>
          )}
        </div>
        {skipped ? (
          <p className="text-sm text-muted">{T.al_ml_skipped}</p>
        ) : (
          <ScoreBar
            value={ml}
            label={T.al_ml_score}
            valueText={formatPercent(ml, T.not_available)}
            ticks={[{ value: config.anomalyThreshold, label: T.al_ml_threshold, tone: 'warn' }]}
          />
        )}
        <div className="mt-2">
          <Facts
            items={[
              alert.ml_attack_class && [T.al_ml_class, <span className="mono">{alert.ml_attack_class}</span>],
              isNum(alert.ml_confidence) && [T.al_ml_confidence, formatPercent(alert.ml_confidence)],
              alert.ml_model_version && !skipped && [T.al_ml_model, <span className="mono text-xs">{alert.ml_model_version}</span>],
            ]}
          />
        </div>
      </div>
    </div>
  );
}

function DecisionStep({ alert, config }) {
  const { t, T } = useTranslation();
  const score = isNum(alert.final_score) ? alert.final_score : null;
  let verdict = T.al_decision_below;
  if (score !== null && score >= config.blockThreshold) {
    verdict = alert.action_taken === 'BLOCKED' ? T.al_decision_block_zone : T.al_decision_not_blocked;
  } else if (score !== null && score >= config.alertThreshold) {
    verdict = T.al_decision_alert_zone;
  }
  return (
    <>
      <ScoreBar
        value={score}
        label={T.detail_final_score}
        valueText={formatPercent(score, T.not_available)}
        ticks={[
          { value: config.alertThreshold, label: T.al_threshold_alert, tone: 'warn' },
          { value: config.blockThreshold, label: T.al_threshold_block, tone: 'bad' },
        ]}
      />
      <p className="text-xs text-muted mt-1 mono">
        {t('al_decision_formula', { ws: config.weightSignature.toFixed(1), wm: config.weightMl.toFixed(1) })}
      </p>
      <div className="mt-3">
        <Facts
          items={[
            isNum(alert.signature_score) && [
              T.al_decision_sig_score,
              <span className="mono">
                {formatPercent(alert.signature_score)} × {config.weightSignature.toFixed(1)}
              </span>,
            ],
            isNum(alert.ml_anomaly_score) && [
              T.al_decision_ml_score,
              <span className="mono">
                {formatPercent(alert.ml_anomaly_score)} × {config.weightMl.toFixed(1)}
              </span>,
            ],
            typeof alert.behavioral === 'boolean' && [T.al_decision_behavioral, alert.behavioral ? T.yes : T.no],
            [T.al_decision_class, <span className="mono">{alert.attack_type || T.empty_dash}</span>],
            [T.col_severity, <SeverityBadge severity={alert.severity} />],
          ]}
        />
      </div>
      <p className="text-sm text-muted mt-3">{verdict}</p>
    </>
  );
}

function BlockRecord({ record }) {
  const { T } = useTranslation();
  if (!record) return null;
  const active = record.is_active !== false;
  return (
    <div className="rounded-md border border-line p-3 mt-3">
      <div className="flex items-center justify-between gap-2 mb-2">
        <span className="text-xs font-medium text-ink">{T.al_block_record}</span>
        <Badge tone={active ? 'bad' : 'neutral'} dot>{active ? T.al_block_active : T.al_block_released}</Badge>
      </div>
      <Facts
        items={[
          [T.al_block_since, <span className="mono text-xs">{formatDateTime(record.blocked_at)}</span>],
          [
            T.al_block_until,
            record.auto_unblock_at ? <span className="mono text-xs">{formatDateTime(record.auto_unblock_at)}</span> : T.al_block_permanent,
          ],
          record.blocked_by && [T.al_block_by, record.blocked_by],
          record.reason && [T.al_block_reason, record.reason],
        ]}
      />
    </div>
  );
}

function ResponseStep({ alert, blockRecord, children }) {
  const { t, T } = useTranslation();
  const blocked = alert.action_taken === 'BLOCKED';
  return (
    <>
      <div className="flex items-center gap-2 text-sm">
        <ActionBadge action={alert.action_taken} />
        <span className="text-ink">{blocked ? t('al_resp_blocked', { ip: alert.src_ip }) : T.al_resp_alerted}</span>
      </div>
      <BlockRecord record={blockRecord} />
      {alert.status === 'closed' && (
        <div className="mt-3">
          <Facts
            items={[
              [T.col_status, <Badge>{T.status_closed}</Badge>],
              alert.closed_at && [T.al_closed_at, <span className="mono text-xs">{formatDateTime(alert.closed_at)}</span>],
            ]}
          />
        </div>
      )}
      {children}
    </>
  );
}

/** flow -> detection -> decision -> response, as a vertical step timeline. */
export function Storyline({ alert, config, blockRecord, children }) {
  const { T } = useTranslation();
  const blocked = alert.action_taken === 'BLOCKED';
  const hasRules = Array.isArray(alert.signature_matched) && alert.signature_matched.length > 0;
  return (
    <section aria-label={T.al_story_title}>
      <ol>
        <Step index={1} icon={Network} title={T.al_step_flow}>
          <FlowStep alert={alert} />
        </Step>
        <Step index={2} icon={hasRules ? Radar : Cpu} title={T.al_step_detection} tone="accent">
          <DetectionStep alert={alert} config={config} />
        </Step>
        <Step index={3} icon={Scale} title={T.al_step_decision}>
          <DecisionStep alert={alert} config={config} />
        </Step>
        <Step index={4} icon={blocked ? Ban : Bell} title={T.al_step_response} tone={blocked ? 'bad' : undefined} last>
          <ResponseStep alert={alert} blockRecord={blockRecord}>{children}</ResponseStep>
        </Step>
      </ol>
    </section>
  );
}

export default Storyline;
