"""
Drift-triggered adaptive retraining (peskiza.md sec14.5).

What the owner asked for: when live traffic *drifts* away from the model's
training distribution, the system should automatically retrain itself using
its OWN network's traffic, without a human kicking off a manual retrain.

Before this module, `drift_monitor_background_task` (api/main.py) only
logged a "retraining recommended" system event when PSI crossed the
threshold — nothing retrained automatically. `AdaptiveLearningManager`
(adaptive.py) already does the hard part (train a candidate against a
quality gate, publish atomically, hot-swap, keep old versions for
rollback) but it only trains from analyst *feedback* labels, not from
live NORMAL traffic collected because of drift.

This module is the piece that connects "drift detected" to "collect our
own NORMAL traffic safely, then hand it to AdaptiveLearningManager".

Anti-poisoning is the central safety property: a self-training IDS/IPS
that labels whatever it just saw as NORMAL is one bad window away from
teaching itself to ignore a real attack. The collector here:
  - only samples brand-new flows collected *after* the drift trigger (it
    never reaches into attack-labelled training data),
  - skips collection entirely while there is recent alert activity on the
    sensor (so an ongoing attack is never captured as a NORMAL sample),
  - re-scores every candidate flow using the CURRENTLY ACTIVE model/
    signature stack and drops anything with a non-trivial anomaly score or
    a behavioural match (so even a quiet-looking attack flow caught
    without triggering a full alert cannot sneak into the training set),
  - caps how much of the final training set this freshly collected data
    may represent, so a single compromised collection window can't
    dominate the candidate model.
"""

import asyncio
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from sagedral_ml.config import get_config
from sagedral_ml.core.container import global_container

logger = logging.getLogger("sagedral_ml.adaptive_drift")

# Per-class row cap passed to train_models for drift-triggered candidates.
DRIFT_TRAIN_ROWS_PER_CLASS = 100000


class DriftRetrainState:
    """Tracks consecutive-drift persistence and retrain cooldown.

    Kept separate from AdaptiveLearningManager because it has its own
    independent trigger condition (drift, not a feedback-count threshold)
    and its own notion of "don't fire again too soon".
    """

    def __init__(self) -> None:
        self.consecutive_drift_checks: int = 0
        self.last_retrain_at: float = 0.0
        self.last_result: Dict[str, Any] = {}

    def reset_consecutive(self) -> None:
        self.consecutive_drift_checks = 0


drift_retrain_state = DriftRetrainState()


def _cfg(config, key: str, default: Any) -> Any:
    return config.get("adaptive", key, default)


def observe_drift_and_maybe_schedule(
    config, detected: bool, psi: float
) -> Dict[str, Any]:
    """Update persistence counters for one drift check.

    Returns a dict describing whether a retrain should be scheduled now.
    Pure/no I/O so it's trivial to unit test the persistence+cooldown
    logic without a running event loop, database, or ML engine.
    """
    state = drift_retrain_state
    enabled = bool(_cfg(config, "auto_retrain_on_drift", False))
    persistence_required = max(1, int(_cfg(config, "drift_persistence_checks", 3)))
    cooldown_seconds = max(0, int(_cfg(config, "retrain_cooldown_seconds", 6 * 3600)))

    if not detected:
        state.reset_consecutive()
        return {"scheduled": False, "reason": "no_drift"}

    state.consecutive_drift_checks += 1

    if not enabled:
        return {"scheduled": False, "reason": "disabled"}

    if state.consecutive_drift_checks < persistence_required:
        return {
            "scheduled": False,
            "reason": "not_persistent_yet",
            "consecutive": state.consecutive_drift_checks,
            "required": persistence_required,
        }

    since_last = time.time() - state.last_retrain_at
    if state.last_retrain_at > 0 and since_last < cooldown_seconds:
        return {
            "scheduled": False,
            "reason": "cooldown",
            "seconds_remaining": max(0, cooldown_seconds - since_last),
        }

    return {"scheduled": True, "reason": "persistent_drift", "psi": psi}


async def _recent_alert_count(window_seconds: float) -> int:
    """How many alerts fired on the sensor in the last `window_seconds`.

    Used purely as an anti-poisoning gate: if the sensor has been busy
    alerting recently, this is not a safe moment to collect "NORMAL"
    traffic — some of it is plausibly attack traffic that just didn't
    cross the alert threshold.
    """
    try:
        import sagedral_ml.database.connection as db_connection
        from sagedral_ml.database import crud

        now = time.time()
        async with db_connection.AsyncSessionLocal() as db:
            _alerts, total = await crud.get_alerts(
                db, page=1, limit=1, start_time=now - window_seconds, end_time=now
            )
        return int(total)
    except Exception as exc:
        logger.warning("Could not check recent alert count (failing safe): %s", exc)
        # Fail safe: if we can't prove the network is quiet, don't collect.
        return 1


def _score_flow_is_suspicious(vector: Dict[str, Any]) -> bool:
    """Re-score one candidate NORMAL flow with the currently active
    signature + behaviour + ML stack and flag it if anything disagrees
    with "this looks benign" — the core anti-poisoning check.
    """
    try:
        signature_engine = global_container.signature_engine
        ml_engine = global_container.ml_engine
    except Exception:
        signature_engine, ml_engine = None, None

    if signature_engine is not None:
        try:
            sig_result = signature_engine.evaluate(vector)
            if getattr(sig_result, "matched", False):
                return True
        except Exception as exc:
            logger.debug("Signature re-score failed, treating as suspicious: %s", exc)
            return True

    if ml_engine is not None and getattr(ml_engine, "model_loaded", False):
        try:
            ml_result = ml_engine.predict(vector)
            anomaly_score = float(getattr(ml_result, "anomaly_score", 0.0) or 0.0)
            classifier_label = getattr(ml_result, "attack_class", None)
            if anomaly_score >= 0.5:
                return True
            if classifier_label and classifier_label not in ("NORMAL", "none", None):
                return True
        except Exception as exc:
            logger.debug("ML re-score failed, treating as suspicious: %s", exc)
            return True

    return False


async def collect_safe_normal_sample(
    config,
    duration_seconds: int,
    max_rows: int,
) -> List[Dict[str, Any]]:
    """Collect up to `max_rows` NORMAL-labelled flows from live traffic.

    Returns an empty list (never raises) if collection isn't safe or isn't
    possible right now — callers should treat an empty result as "skip
    this cycle", not as an error.
    """
    quiet_window = float(_cfg(config, "poisoning_guard_quiet_seconds", 300))
    recent_alerts = await _recent_alert_count(quiet_window)
    if recent_alerts > 0:
        logger.info(
            "Skipping drift-triggered NORMAL collection: %d alert(s) in the "
            "last %.0fs (anti-poisoning guard).",
            recent_alerts,
            quiet_window,
        )
        return []

    aggregator = global_container.aggregator
    if aggregator is None:
        logger.warning("No flow aggregator available; cannot collect live NORMAL sample.")
        return []

    import queue as _queue
    from sagedral_ml.features.models import FlowRecord  # noqa: F401 (typing aid)

    collected: List[Dict[str, Any]] = []
    deadline = time.time() + max(1, int(duration_seconds))
    # Drain the SAME completed-flow queue the detection pipeline reads, by
    # peeking at flows as they are produced rather than intercepting the
    # pipeline's own queue destructively. We snapshot active_flows'
    # completions via the aggregator's flow_queue only if it is otherwise
    # idle is NOT safe (would steal flows from detection) — instead we
    # listen on a dedicated tap queue the aggregator also feeds, set up by
    # the caller via `tap_queue` when available. If no tap is wired, we
    # collect nothing rather than risk starving live detection.
    tap_queue = getattr(aggregator, "sample_tap_queue", None)
    if tap_queue is None:
        logger.info(
            "Flow aggregator has no sample_tap_queue wired; skipping live "
            "NORMAL collection this cycle (safe no-op)."
        )
        return []

    def _drain() -> None:
        # Blocking queue reads + model re-scoring run in a worker thread so
        # the API event loop stays responsive for the whole collection window.
        while time.time() < deadline and len(collected) < max_rows:
            try:
                flow = tap_queue.get(timeout=0.5)
            except _queue.Empty:
                continue
            try:
                vector = flow.to_feature_vector()
            except Exception:
                continue
            if _score_flow_is_suspicious(vector):
                continue
            row = dict(vector)
            row["label"] = "NORMAL"
            collected.append(row)

    await asyncio.get_running_loop().run_in_executor(None, _drain)

    logger.info(
        "Drift-triggered NORMAL collection finished: %d row(s) in up to %ds "
        "(quiet window checked: %d alerts in last %.0fs).",
        len(collected), duration_seconds, recent_alerts, quiet_window,
    )
    return collected


def _write_rows_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    from sagedral_ml.data.baseline import write_rows

    write_rows(path, rows, append=False)


async def run_drift_triggered_retrain(config=None) -> Dict[str, Any]:
    """Collect a safe NORMAL sample and hand it to AdaptiveLearningManager
    alongside the base dataset, honoring the quality gate / canary /
    rollback machinery `train_models` + `AdaptiveLearningManager` already
    implement. Returns the same shape as `AdaptiveLearningManager.run_once`.
    """
    cfg = config or get_config()
    state = drift_retrain_state

    duration = int(_cfg(cfg, "drift_collection_duration_seconds", 300))
    max_rows = int(_cfg(cfg, "drift_collection_max_rows", 20000))
    max_fraction = float(_cfg(cfg, "drift_collection_max_fraction", 0.3))
    # train_models keeps at most DRIFT_TRAIN_ROWS_PER_CLASS NORMAL rows, so
    # capping the collected (all-NORMAL) rows at max_fraction of that bounds
    # how much of the NORMAL class one collection window can ever supply.
    fraction_cap = int(DRIFT_TRAIN_ROWS_PER_CLASS * min(max(max_fraction, 0.0), 1.0))
    max_rows = max(0, min(max_rows, fraction_cap))
    if max_rows == 0:
        result = {"trained": False, "reason": "collection_cap_zero"}
        state.last_result = result
        return result

    from sagedral_ml.adaptive import adaptive_learning_manager as _alm

    if not _alm._base_dataset():
        result = {"trained": False, "reason": "no_real_base_dataset"}
        state.last_result = result
        return result

    rows = await collect_safe_normal_sample(cfg, duration, max_rows)
    if not rows:
        result = {"trained": False, "reason": "no_safe_sample_collected"}
        state.last_result = result
        return result

    from sagedral_ml.adaptive import adaptive_learning_manager

    model_dir = Path(cfg.get("ml", "model_dir", "/var/lib/sagedral-ml/models"))
    model_dir.mkdir(parents=True, exist_ok=True)
    work_dir = tempfile.mkdtemp(prefix=".sagedral-drift-", dir=str(model_dir.parent))
    dataset_path = os.path.join(work_dir, "drift-normal.csv")
    try:
        _write_rows_csv(dataset_path, rows)

        base_datasets = adaptive_learning_manager._base_dataset()
        quality_gate = {
            "anomaly_accuracy": float(cfg.get("ml", "adaptive_min_accuracy", 0.70) or 0.70),
            "anomaly_f1": float(cfg.get("ml", "adaptive_min_f1", 0.65) or 0.65),
            "classifier_accuracy": float(
                cfg.get("ml", "adaptive_min_classifier_accuracy", 0.65) or 0.65
            ),
            "anomaly_false_positive_rate": float(
                cfg.get("ml", "adaptive_max_false_positive_rate", 0.05) or 0.05
            ),
        }

        from sagedral_ml.scripts.train_model import train_models

        loop = asyncio.get_running_loop()
        train_result = await loop.run_in_executor(
            None,
            lambda: train_models(
                base_datasets + [dataset_path],
                str(model_dir),
                max_rows_per_class=DRIFT_TRAIN_ROWS_PER_CLASS,
                version="1.0.%d-driftadapt" % int(time.time()),
                source="drift_adapt",
                quality_gate=quality_gate,
            ),
        )

        engine = global_container.ml_engine
        if engine is not None:
            engine.load_models()
        version = getattr(engine, "version", None) or train_result.get("version", "drift_adapt")

        try:
            import sagedral_ml.database.connection as db_connection
            from sagedral_ml.database import crud

            async with db_connection.AsyncSessionLocal() as db:
                await crud.create_system_event(
                    db,
                    "MODEL_RETRAINED",
                    "INFO",
                    "adaptive_drift",
                    "Drift-triggered adaptive retrain completed and candidate deployed.",
                    {
                        "collected_rows": len(rows),
                        "version": version,
                        "max_fraction_config": max_fraction,
                    },
                )
        except Exception as exc:
            logger.warning("Could not record MODEL_RETRAINED system event: %s", exc)

        result = {
            "trained": True,
            "collected_rows": len(rows),
            "version": version,
        }
    except Exception as exc:
        logger.exception("Drift-triggered retrain failed: %s", exc)
        try:
            import sagedral_ml.database.connection as db_connection
            from sagedral_ml.database import crud

            async with db_connection.AsyncSessionLocal() as db:
                await crud.create_system_event(
                    db,
                    "MODEL_RETRAIN_FAILED",
                    "ERROR",
                    "adaptive_drift",
                    str(exc),
                )
        except Exception:
            pass
        result = {"trained": False, "reason": "training_failed", "error": str(exc)}
    finally:
        import shutil

        shutil.rmtree(work_dir, ignore_errors=True)

    state.last_retrain_at = time.time()
    state.reset_consecutive()
    state.last_result = result
    return result
