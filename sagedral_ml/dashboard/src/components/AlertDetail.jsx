import React, { useEffect, useRef, useState } from 'react';
import toast from 'react-hot-toast';
import { Ban, CheckCircle2, ThumbsDown, ThumbsUp, Unlock } from 'lucide-react';
import { blockIP, closeAlert, getBlockedIPs, submitAlertFeedback, unblockIP } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, formatRelative } from '../lib/format';
import { ActionBadge, SeverityBadge } from './SeverityBadge';
import { Badge, Button, ConfirmDialog, Drawer } from './ui';
import { Storyline } from './alerts/Storyline';
import { useDecisionConfig } from './alerts/useDecisionConfig';
import { markAlertsRead } from '../lib/notifRead';

/** Block record for this alert: the one it created, else the latest for its source IP. */
function findBlockRecord(rows, alert) {
  const list = Array.isArray(rows) ? rows : [];
  return (
    list.find((row) => row.alert_id && row.alert_id === alert.alert_id) ||
    list
      .filter((row) => row.ip === alert.src_ip)
      .sort((a, b) => (b.blocked_at || 0) - (a.blocked_at || 0))[0] ||
    null
  );
}

/**
 * Right-side alert drawer with a SentinelOne-style storyline:
 * flow observed -> detection layers -> decision -> response.
 */
export function AlertDetail({ alert, onClose, onChanged }) {
  const { t, T } = useTranslation();
  const { canRespond } = useAuth();
  const [busy, setBusy] = useState(null);
  const [confirmBlock, setConfirmBlock] = useState(false);
  const [confirmUnblock, setConfirmUnblock] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [closedLocally, setClosedLocally] = useState(false);
  const [blockRecord, setBlockRecord] = useState(undefined); // undefined = unknown, null = none
  const [blockTick, setBlockTick] = useState(0);
  const config = useDecisionConfig(Boolean(alert));
  const returnFocus = useRef(null);
  const alertId = alert?.alert_id;
  const srcIp = alert?.src_ip;

  // Opening an alert counts as seeing it (clears it from the header bell).
  useEffect(() => {
    if (alert?.alert_id) markAlertsRead([alert]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alertId]);

  // Per-alert local state resets when another alert is opened.
  useEffect(() => {
    setFeedback(null);
    setClosedLocally(false);
    setConfirmBlock(false);
    setConfirmUnblock(false);
  }, [alertId]);

  // Return focus to whatever opened the drawer (table row, bell item...).
  useEffect(() => {
    if (!alertId) return undefined;
    returnFocus.current = document.activeElement;
    return () => {
      const el = returnFocus.current;
      if (el && typeof el.focus === 'function' && document.contains(el)) el.focus();
    };
  }, [alertId]);

  useEffect(() => {
    if (!alertId) return undefined;
    let alive = true;
    setBlockRecord(undefined);
    getBlockedIPs({ include_inactive: true })
      .then((res) => alive && setBlockRecord(findBlockRecord(res?.data, { alert_id: alertId, src_ip: srcIp })))
      .catch(() => alive && setBlockRecord(undefined));
    return () => {
      alive = false;
    };
  }, [alertId, srcIp, blockTick]);

  if (!alert) return null;
  const view = closedLocally ? { ...alert, status: 'closed', closed_at: alert.closed_at || Date.now() / 1000 } : alert;
  const currentFeedback = feedback || view.feedback_label;
  const activeBlock = blockRecord && blockRecord.is_active !== false;
  // Without the block list (lookup failed), fall back to the alert's own action.
  const canBlock = blockRecord === undefined ? view.action_taken !== 'BLOCKED' : !activeBlock;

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
    run(label, () => submitAlertFeedback(view.alert_id, { label, notes: '' }), T.detail_feedback_saved).then(
      (ok) => ok && setFeedback(label)
    );

  const title = `${view.attack_type || T.empty_dash} · ${view.src_ip}`;

  return (
    <>
      <Drawer
        open={Boolean(alert)}
        onClose={onClose}
        title={title}
        width="max-w-2xl"
        subtitle={
          <span className="block">
            <span className="flex flex-wrap items-center gap-2 mt-1.5">
              <SeverityBadge severity={view.severity} />
              <ActionBadge action={view.action_taken} />
              <Badge>{view.status === 'closed' ? T.status_closed : T.status_open}</Badge>
            </span>
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 text-xs text-muted">
              <span>
                {T.al_detected_at}{' '}
                <span className="mono text-ink">{formatDateTime(view.timestamp)}</span> · {formatRelative(view.timestamp)}
              </span>
              <span className="mono break-all" title={T.detail_id}>{view.alert_id}</span>
            </span>
          </span>
        }
        footer={
          canRespond && (
            <>
              {view.status !== 'closed' && (
                <Button
                  icon={CheckCircle2}
                  loading={busy === 'close'}
                  onClick={() =>
                    run('close', () => closeAlert(view.alert_id), T.detail_alert_closed).then((ok) => ok && setClosedLocally(true))
                  }
                >
                  {T.detail_close_alert}
                </Button>
              )}
              {activeBlock && (
                <Button icon={Unlock} onClick={() => setConfirmUnblock(true)}>
                  {T.al_unblock_ip}
                </Button>
              )}
              {canBlock && (
                <Button variant="danger" icon={Ban} onClick={() => setConfirmBlock(true)}>
                  {T.detail_block_ip}
                </Button>
              )}
            </>
          )
        }
      >
        <Storyline alert={view} config={config} blockRecord={blockRecord || null}>
          {canRespond && (
            <div className="mt-4 pt-4 border-t border-line">
              <p className="text-xs font-medium text-ink">{T.detail_feedback}</p>
              <p className="text-xs text-muted mt-0.5 mb-3">{T.detail_feedback_hint}</p>
              {currentFeedback && (
                <p className="text-sm mb-3">
                  {t('detail_feedback_current', { label: T[`feedback_${currentFeedback}`] || currentFeedback })}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  icon={ThumbsUp}
                  loading={busy === 'TRUE_POSITIVE'}
                  aria-pressed={currentFeedback === 'TRUE_POSITIVE'}
                  onClick={() => sendFeedback('TRUE_POSITIVE')}
                >
                  {T.detail_true_positive}
                </Button>
                <Button
                  size="sm"
                  icon={ThumbsDown}
                  loading={busy === 'FALSE_POSITIVE'}
                  aria-pressed={currentFeedback === 'FALSE_POSITIVE'}
                  onClick={() => sendFeedback('FALSE_POSITIVE')}
                >
                  {T.detail_false_positive}
                </Button>
              </div>
            </div>
          )}
        </Storyline>
      </Drawer>

      <ConfirmDialog
        open={confirmBlock}
        title={t('confirm_block_title', { ip: view.src_ip })}
        body={t('confirm_block_body', { ip: view.src_ip })}
        confirmLabel={T.blocked_add}
        loading={busy === 'block'}
        onCancel={() => setConfirmBlock(false)}
        onConfirm={async () => {
          const ok = await run(
            'block',
            () => blockIP({ ip: view.src_ip, reason: `Manual block from alert ${view.attack_type}`, duration_seconds: 3600 }),
            t('block_success', { ip: view.src_ip })
          );
          if (ok) {
            setConfirmBlock(false);
            onClose();
          }
        }}
      />

      <ConfirmDialog
        open={confirmUnblock}
        title={t('confirm_unblock_title', { ip: view.src_ip })}
        body={t('confirm_unblock_body', { ip: view.src_ip })}
        confirmLabel={T.unblock}
        danger={false}
        loading={busy === 'unblock'}
        onCancel={() => setConfirmUnblock(false)}
        onConfirm={async () => {
          const ok = await run('unblock', () => unblockIP(view.src_ip), t('unblock_success', { ip: view.src_ip }));
          if (ok) {
            setConfirmUnblock(false);
            setBlockTick((n) => n + 1);
          }
        }}
      />
    </>
  );
}

export default AlertDetail;
