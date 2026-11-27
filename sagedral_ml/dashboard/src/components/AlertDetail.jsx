import React, { useState } from 'react';
import toast from 'react-hot-toast';
import { Ban, CheckCircle2, ThumbsDown, ThumbsUp } from 'lucide-react';
import { blockIP, closeAlert, submitAlertFeedback } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatBytes, formatDateTime, formatDuration, formatPercent } from '../lib/format';
import { ActionBadge, SeverityBadge } from './SeverityBadge';
import { Badge, Button, ConfirmDialog, Drawer, KeyValue } from './ui';

export function AlertDetail({ alert, onClose, onChanged }) {
  const { t, T } = useTranslation();
  const { canRespond } = useAuth();
  const [busy, setBusy] = useState(null);
  const [confirmBlock, setConfirmBlock] = useState(false);
  const [feedback, setFeedback] = useState(null);

  if (!alert) return null;
  const currentFeedback = feedback || alert.feedback_label;

  const run = async (key, action, success) => {
    setBusy(key);
    try {
      await action();
      toast.success(success);
      onChanged?.();
      return true;
    } catch (error) {
      toast.error(apiErrorMessage(error));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const sendFeedback = (label) =>
    run(label, () => submitAlertFeedback(alert.alert_id, { label, notes: '' }), T.detail_feedback_saved).then(
      (ok) => ok && setFeedback(label)
    );

  return (
    <>
      <Drawer
        open={Boolean(alert)}
        onClose={onClose}
        title={`${alert.attack_type} · ${alert.src_ip}`}
        subtitle={
          <span className="flex items-center gap-2 mt-1">
            <SeverityBadge severity={alert.severity} />
            <ActionBadge action={alert.action_taken} />
            {alert.status === 'closed' && <Badge>{T.status_closed}</Badge>}
          </span>
        }
        footer={
          canRespond && (
            <>
              {alert.status !== 'closed' && (
                <Button
                  icon={CheckCircle2}
                  loading={busy === 'close'}
                  onClick={() => run('close', () => closeAlert(alert.alert_id), T.detail_alert_closed)}
                >
                  {T.detail_close_alert}
                </Button>
              )}
              {alert.action_taken !== 'BLOCKED' && (
                <Button variant="danger" icon={Ban} onClick={() => setConfirmBlock(true)}>
                  {T.detail_block_ip}
                </Button>
              )}
            </>
          )
        }
      >
        <section className="mb-6">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted mb-1">{T.detail_flow}</h3>
          <KeyValue
            items={[
              [T.col_time, formatDateTime(alert.timestamp)],
              [T.col_src, <span className="mono">{alert.src_ip}{alert.src_port ? `:${alert.src_port}` : ''}</span>],
              [T.col_dst, <span className="mono">{alert.dst_ip}{alert.dst_port ? `:${alert.dst_port}` : ''}</span>],
              [T.detail_protocol, alert.protocol || T.empty_dash],
              [T.detail_duration, typeof alert.flow_duration === 'number' ? formatDuration(alert.flow_duration) : T.empty_dash],
              [T.detail_bytes, formatBytes(alert.total_bytes)],
              ...(alert.src_country ? [[T.detail_country, alert.src_country]] : []),
            ]}
          />
        </section>

        <section className="mb-6">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted mb-1">{T.detail_scores}</h3>
          <KeyValue
            items={[
              [T.detail_final_score, formatPercent(alert.final_score)],
              [T.detail_ml_score, formatPercent(alert.ml_anomaly_score, T.not_available)],
            ]}
          />
          {alert.signature_matched?.length > 0 && (
            <div className="mt-3">
              <p className="text-sm text-muted mb-2">{T.detail_signatures}</p>
              <div className="flex flex-wrap gap-1.5">
                {alert.signature_matched.map((rule) => (
                  <Badge key={rule} className="mono">{rule}</Badge>
                ))}
              </div>
            </div>
          )}
        </section>

        {canRespond && (
          <section className="mb-6">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted mb-1">{T.detail_feedback}</h3>
            <p className="text-sm text-muted mb-3">{T.detail_feedback_hint}</p>
            {currentFeedback && (
              <p className="text-sm mb-3">{t('detail_feedback_current', { label: T[`feedback_${currentFeedback}`] || currentFeedback })}</p>
            )}
            <div className="flex gap-2">
              <Button icon={ThumbsUp} loading={busy === 'TRUE_POSITIVE'} onClick={() => sendFeedback('TRUE_POSITIVE')}>
                {T.detail_true_positive}
              </Button>
              <Button icon={ThumbsDown} loading={busy === 'FALSE_POSITIVE'} onClick={() => sendFeedback('FALSE_POSITIVE')}>
                {T.detail_false_positive}
              </Button>
            </div>
          </section>
        )}

        <p className="text-xs text-muted mono break-all">{T.detail_id}: {alert.alert_id}</p>
      </Drawer>

      <ConfirmDialog
        open={confirmBlock}
        title={t('confirm_block_title', { ip: alert.src_ip })}
        body={t('confirm_block_body', { ip: alert.src_ip })}
        confirmLabel={T.blocked_add}
        loading={busy === 'block'}
        onCancel={() => setConfirmBlock(false)}
        onConfirm={async () => {
          const ok = await run(
            'block',
            () => blockIP({ ip: alert.src_ip, reason: `Manual block from alert ${alert.attack_type}`, duration_seconds: 3600 }),
            t('block_success', { ip: alert.src_ip })
          );
          if (ok) {
            setConfirmBlock(false);
            onClose();
          }
        }}
      />
    </>
  );
}

export default AlertDetail;
