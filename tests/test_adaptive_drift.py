"""
Tests for sec14.5 (adaptive_drift.py): drift-triggered auto-retrain.

These focus on the two safety-critical pieces that must be correct even
without a live sensor/database: (1) the persistence+cooldown decision
logic that gates WHEN a retrain is allowed to fire, and (2) the
anti-poisoning re-scoring that decides WHICH collected flows are safe to
label NORMAL.
"""

import queue
import time

import pytest

from sagedral_ml.adaptive_drift import (
    DriftRetrainState,
    _score_flow_is_suspicious,
    collect_safe_normal_sample,
    observe_drift_and_maybe_schedule,
)
from sagedral_ml.config import Config, get_config
from sagedral_ml.core.container import global_container


class _FakeAdaptiveConfig:
    """Minimal config stub exposing only what observe_drift_and_maybe_schedule reads."""

    def __init__(self, **overrides):
        self._values = {
            "auto_retrain_on_drift": True,
            "drift_persistence_checks": 3,
            "retrain_cooldown_seconds": 3600,
        }
        self._values.update(overrides)

    def get(self, section, key, default=None):
        assert section == "adaptive"
        return self._values.get(key, default)


@pytest.fixture(autouse=True)
def _fresh_state(monkeypatch):
    """Each test gets an isolated DriftRetrainState (the real module keeps a
    module-level singleton that must not leak between tests).
    """
    import sagedral_ml.adaptive_drift as mod

    fresh = DriftRetrainState()
    monkeypatch.setattr(mod, "drift_retrain_state", fresh)
    yield fresh


def test_no_drift_resets_consecutive_counter():
    cfg = _FakeAdaptiveConfig()
    decision = observe_drift_and_maybe_schedule(cfg, detected=False, psi=0.1)
    assert decision == {"scheduled": False, "reason": "no_drift"}


def test_disabled_never_schedules_even_if_persistent():
    cfg = _FakeAdaptiveConfig(auto_retrain_on_drift=False)
    for _ in range(5):
        decision = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert decision == {"scheduled": False, "reason": "disabled"}


def test_single_drift_check_is_not_enough_to_schedule():
    """A single noisy PSI spike must not trigger a retrain — this is the
    core anti-flapping guarantee the owner's spec (sec14.5 #1) asked for.
    """
    cfg = _FakeAdaptiveConfig(drift_persistence_checks=3)
    decision = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert decision["scheduled"] is False
    assert decision["reason"] == "not_persistent_yet"
    assert decision["consecutive"] == 1


def test_persistent_drift_schedules_once_threshold_reached():
    cfg = _FakeAdaptiveConfig(drift_persistence_checks=3)
    decisions = [
        observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
        for _ in range(3)
    ]
    assert decisions[0]["scheduled"] is False
    assert decisions[1]["scheduled"] is False
    assert decisions[2]["scheduled"] is True
    assert decisions[2]["reason"] == "persistent_drift"


def test_cooldown_blocks_immediate_retry_after_a_retrain(_fresh_state):
    cfg = _FakeAdaptiveConfig(drift_persistence_checks=3, retrain_cooldown_seconds=3600)
    for _ in range(3):
        first = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert first["scheduled"] is True

    # Simulate run_drift_triggered_retrain() having just finished.
    _fresh_state.last_retrain_at = time.time()
    _fresh_state.reset_consecutive()

    # Persistence resets after a retrain, so the very next check alone
    # isn't enough yet — regardless of cooldown.
    second = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert second["scheduled"] is False
    assert second["reason"] == "not_persistent_yet"

    # Even once persistence is satisfied again, cooldown still blocks it.
    for _ in range(2):
        third = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert third["scheduled"] is False
    assert third["reason"] == "cooldown"


def test_cooldown_expires_and_allows_retrain_again(_fresh_state):
    cfg = _FakeAdaptiveConfig(drift_persistence_checks=1, retrain_cooldown_seconds=0)
    _fresh_state.last_retrain_at = time.time() - 1  # "cooldown" already over
    decision = observe_drift_and_maybe_schedule(cfg, detected=True, psi=1.0)
    assert decision["scheduled"] is True


# --- Anti-poisoning: _score_flow_is_suspicious -----------------------------


class _FakeSignatureResult:
    def __init__(self, matched: bool) -> None:
        self.matched = matched


class _FakeSignatureEngine:
    def __init__(self, matched: bool) -> None:
        self._matched = matched

    def evaluate(self, vector):
        return _FakeSignatureResult(self._matched)


class _FakeMLResult:
    def __init__(self, anomaly_score: float, attack_class: str) -> None:
        self.anomaly_score = anomaly_score
        self.attack_class = attack_class


class _FakeMLEngine:
    model_loaded = True

    def __init__(self, anomaly_score: float, attack_class: str = "NORMAL") -> None:
        self._score = anomaly_score
        self._class = attack_class

    def predict(self, vector):
        return _FakeMLResult(self._score, self._class)


@pytest.fixture
def _clear_container(monkeypatch):
    monkeypatch.setattr(global_container, "signature_engine", None, raising=False)
    monkeypatch.setattr(global_container, "ml_engine", None, raising=False)
    yield


def test_benign_flow_is_not_suspicious(_clear_container, monkeypatch):
    monkeypatch.setattr(global_container, "signature_engine", _FakeSignatureEngine(False))
    monkeypatch.setattr(global_container, "ml_engine", _FakeMLEngine(0.05, "NORMAL"))
    assert _score_flow_is_suspicious({"dst_port": 443}) is False


def test_signature_match_marks_flow_suspicious(_clear_container, monkeypatch):
    monkeypatch.setattr(global_container, "signature_engine", _FakeSignatureEngine(True))
    monkeypatch.setattr(global_container, "ml_engine", _FakeMLEngine(0.0, "NORMAL"))
    assert _score_flow_is_suspicious({"dst_port": 22}) is True


def test_high_anomaly_score_marks_flow_suspicious(_clear_container, monkeypatch):
    monkeypatch.setattr(global_container, "signature_engine", _FakeSignatureEngine(False))
    monkeypatch.setattr(global_container, "ml_engine", _FakeMLEngine(0.9, "NORMAL"))
    assert _score_flow_is_suspicious({"dst_port": 80}) is True


def test_non_normal_classifier_label_marks_flow_suspicious(_clear_container, monkeypatch):
    monkeypatch.setattr(global_container, "signature_engine", _FakeSignatureEngine(False))
    monkeypatch.setattr(global_container, "ml_engine", _FakeMLEngine(0.1, "PortScan"))
    assert _score_flow_is_suspicious({"dst_port": 80}) is True


# --- collect_safe_normal_sample: anti-poisoning guards ---------------------


@pytest.mark.asyncio
async def test_collection_skips_when_recent_alerts_present(monkeypatch):
    async def fake_recent_alert_count(window_seconds):
        return 3

    monkeypatch.setattr(
        "sagedral_ml.adaptive_drift._recent_alert_count", fake_recent_alert_count
    )
    cfg = Config(get_config().to_dict())
    rows = await collect_safe_normal_sample(cfg, duration_seconds=1, max_rows=10)
    assert rows == []


@pytest.mark.asyncio
async def test_collection_is_noop_without_tap_queue_wired(monkeypatch):
    async def fake_recent_alert_count(window_seconds):
        return 0

    monkeypatch.setattr(
        "sagedral_ml.adaptive_drift._recent_alert_count", fake_recent_alert_count
    )
    monkeypatch.setattr(global_container, "aggregator", object(), raising=False)
    cfg = Config(get_config().to_dict())
    rows = await collect_safe_normal_sample(cfg, duration_seconds=1, max_rows=10)
    assert rows == []


class _FakeFlow:
    def __init__(self, vector):
        self._vector = vector

    def to_feature_vector(self):
        return self._vector


class _FakeAggregatorWithTap:
    def __init__(self, tap_queue):
        self.sample_tap_queue = tap_queue


@pytest.mark.asyncio
async def test_collection_filters_out_suspicious_flows(monkeypatch):
    async def fake_recent_alert_count(window_seconds):
        return 0

    monkeypatch.setattr(
        "sagedral_ml.adaptive_drift._recent_alert_count", fake_recent_alert_count
    )

    tap = queue.Queue()
    tap.put(_FakeFlow({"dst_port": 443, "tag": "benign"}))
    tap.put(_FakeFlow({"dst_port": 4444, "tag": "suspicious"}))

    monkeypatch.setattr(
        global_container, "aggregator", _FakeAggregatorWithTap(tap), raising=False
    )

    def fake_is_suspicious(vector):
        return vector.get("tag") == "suspicious"

    monkeypatch.setattr(
        "sagedral_ml.adaptive_drift._score_flow_is_suspicious", fake_is_suspicious
    )

    cfg = Config(get_config().to_dict())
    rows = await collect_safe_normal_sample(cfg, duration_seconds=1, max_rows=10)
    assert len(rows) == 1
    assert rows[0]["tag"] == "benign"
    assert rows[0]["label"] == "NORMAL"
