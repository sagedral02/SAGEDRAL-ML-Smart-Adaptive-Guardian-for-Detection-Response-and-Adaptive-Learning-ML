import csv
import json

import numpy as np
import pytest

from sagedral_ml.data import campaign as campaign_mod
from sagedral_ml.data.campaign import CampaignManager
from sagedral_ml.detection.ml_engine import ATTACK_CLASSES, FEATURE_NAMES, MLEngine
from sagedral_ml.scripts import train_model as trainer


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class FakeFlow:
    def __init__(self, src, dst, ts, value=1.0):
        self.src_ip, self.dst_ip, self.start_time = src, dst, ts
        self.value = value

    def to_feature_vector(self):
        return {name: float(self.value + i) for i, name in enumerate(FEATURE_NAMES)}


ATTACKER = "192.168.88.10"
VICTIM = "192.168.20.50"


@pytest.fixture
def mgr(tmp_path):
    return CampaignManager(str(tmp_path / "campaign"), clock=Clock())


def test_labels_normal_attack_spoofed_and_ambiguous(mgr):
    clock = mgr._clock
    t0 = clock.t
    assert mgr.label_for(ATTACKER, VICTIM, t0) is None  # no campaign yet
    mgr.start("lab", 3600)
    assert mgr.label_for(ATTACKER, VICTIM, t0 + 1) == "NORMAL"
    assert mgr.label_for("8.8.4.4", "192.168.88.10", t0 + 1) is None  # not lab-originated
    clock.t = t0 + 100
    w = mgr.open_window("WebAttack", [ATTACKER], VICTIM, max_seconds=60)
    assert mgr.label_for(ATTACKER, VICTIM, t0 + 110) == "WebAttack"
    assert mgr.label_for(VICTIM, ATTACKER, t0 + 110) == "WebAttack"  # reverse direction
    assert mgr.label_for("192.168.88.77", VICTIM, t0 + 110) is None  # other lab host during window: ambiguous
    clock.t = t0 + 130
    mgr.close_window(w["id"])
    # still inside the after-grace (flows finish late) -> attack, not NORMAL
    assert mgr.label_for(ATTACKER, VICTIM, t0 + 125) == "WebAttack"
    clock.t = t0 + 400
    spoof = mgr.open_window("DDoS", [], VICTIM, spoofed=True, max_seconds=30)
    assert mgr.label_for("45.1.2.3", VICTIM, t0 + 405) == "DDoS"
    assert mgr.label_for("45.1.2.3", "192.168.20.99", t0 + 405) is None
    mgr.close_window(spoof["id"])
    assert mgr.label_for(ATTACKER, VICTIM, t0 + 1000) == "NORMAL"


def test_window_validation(mgr):
    with pytest.raises(RuntimeError):
        mgr.open_window("DDoS", [ATTACKER])  # no active campaign
    mgr.start("x", 600)
    with pytest.raises(ValueError):
        mgr.open_window("NORMAL", [ATTACKER])
    with pytest.raises(ValueError):
        mgr.open_window("NotAClass", [ATTACKER])
    with pytest.raises(ValueError):
        mgr.open_window("DDoS", [])  # needs src or spoofed+target
    with pytest.raises(ValueError):
        mgr.open_window("DDoS", ["not-an-ip"])
    with pytest.raises(RuntimeError):
        mgr.start("again", 600)
    with pytest.raises(ValueError):
        CampaignManager(str(mgr.root) + "2").start("too-short", 10)


def test_campaign_expires_and_records_csv_with_daily_cap(tmp_path):
    clock = Clock()
    mgr = CampaignManager(str(tmp_path / "c"), clock=clock, max_rows_per_class_per_day=3)
    mgr.start("cap", 120)
    t = clock.t
    flows = [FakeFlow(ATTACKER, VICTIM, t + i) for i in range(5)]
    assert mgr.record_flows(flows) == 3  # capped at 3 NORMAL/day
    status = mgr.status()["campaign"]
    assert status["counts"]["NORMAL"] == 3 and status["skipped"]["capped"] == 2
    files = mgr.dataset_files()
    assert len(files) == 1
    with open(files[0], newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["label"] for r in rows] == ["NORMAL"] * 3
    assert list(rows[0].keys()) == FEATURE_NAMES + ["label"]
    clock.t = t + 121
    assert mgr.is_active() is False
    assert mgr.status()["campaign"]["stop_reason"] == "duration_reached"
    clock.t = t + 121 + campaign_mod.WINDOW_GRACE_AFTER + 1
    assert mgr.record_flows([FakeFlow(ATTACKER, VICTIM, clock.t)]) == 0


def test_state_survives_restart_and_token(tmp_path):
    clock = Clock()
    root = str(tmp_path / "c")
    first = CampaignManager(root, clock=clock)
    first.start("persist", 3600)
    first.open_window("PortScan", [ATTACKER], VICTIM, max_seconds=60)
    token = first.token()
    second = CampaignManager(root, clock=clock)
    assert second.is_active() and second.status()["campaign"]["window_count"] == 1
    assert second.check_token(token) and not second.check_token("wrong") and not second.check_token(None)
    assert (tmp_path / "c" / "token").stat().st_mode & 0o777 == 0o600
    assert CampaignManager(root, token="fixed").check_token("fixed")


def _write_public(path, n=8):
    cols = {name: [] for name in FEATURE_NAMES}
    labels = []
    for label in ("NORMAL", "DDoS"):
        for i in range(n):
            for j, name in enumerate(FEATURE_NAMES):
                cols[name].append(float((j + 1) * (i + 1) * (5 if label == "DDoS" else 1)))
            labels.append(label)
    import pandas as pd
    frame = pd.DataFrame(cols)
    frame["label"] = labels
    frame.to_csv(path, index=False)


class FakeClassifier:
    def __init__(self, **kwargs):
        pass

    def fit(self, x, y, sample_weight=None):
        self.value = list(y)[0]
        self.sample_weight = sample_weight
        return self

    def predict(self, x):
        return np.array([self.value] * len(x))


def test_adaptive_retrain_uses_lab_priority_and_lab_drift_reference(tmp_path, monkeypatch):
    monkeypatch.setattr(trainer, "DRIFT_MIN_LAB_NORMAL", 5)
    monkeypatch.setattr(trainer, "LGBMClassifier", FakeClassifier)
    clock = Clock()
    mgr = CampaignManager(str(tmp_path / "data" / "campaign"), clock=clock)
    mgr.start("retrain", 3600)
    t = clock.t
    flows = [FakeFlow(ATTACKER, VICTIM, t + i, value=0.5 + i) for i in range(12)]
    w = mgr.open_window("BruteForce", [ATTACKER], VICTIM, max_seconds=30)
    flows_attack = [FakeFlow(ATTACKER, VICTIM, t + 1 + i, value=900 + i) for i in range(10)]
    assert mgr.record_flows(flows_attack) == 10
    mgr.close_window(w["id"])
    clock.t = t + 1000
    assert mgr.record_flows([FakeFlow(ATTACKER, VICTIM, t + 500 + i, value=0.5 + i) for i in range(12)]) == 12
    del flows
    datasets = tmp_path / "data" / "datasets" / "uploads" / "public"
    datasets.mkdir(parents=True)
    _write_public(datasets / "pub.csv")

    class Cfg(dict):
        def get(self, section, key=None, default=None):
            return dict.get(self, (section, key), default)

    cfg = Cfg({("general", "data_dir"): str(tmp_path / "data"),
               ("ml", "model_dir"): str(tmp_path / "models"),
               ("campaign", "retrain_min_new_rows"): 5,
               ("ml", "adaptive_min_accuracy"): 0, ("ml", "adaptive_min_f1"): 0,
               ("ml", "adaptive_min_classifier_accuracy"): 0,
               ("ml", "adaptive_max_false_positive_rate"): 1.0})
    result = campaign_mod.run_adaptive_retrain(cfg, manager=mgr)
    assert result["trained"], result
    assert result["source"] == "lab"  # canonical public CSV has no CICIDS family -> lab only tag
    from sagedral_ml.detection.ml_engine import resolve_model_artifact_dir
    art = trainer.Path(resolve_model_artifact_dir(str(tmp_path / "models")))
    profile = json.loads((art / "model_profile.json").read_text())
    meta = json.loads((art / "model_metadata.json").read_text())
    assert profile["drift_reference"] == "lab" and "protocol" in profile["feature_bins"]
    assert meta["priority_class_counts"] == {"NORMAL": 12, "BruteForce": 10}
    assert MLEngine(model_dir=str(tmp_path / "models"), enabled=True).model_loaded
    # nothing new -> not due
    again = campaign_mod.run_adaptive_retrain(cfg, manager=mgr)
    assert again == {"trained": False, "reason": "not_enough_new_rows", "new_rows": 0, "required": 5}


def test_priority_rows_survive_tiny_cap(tmp_path):
    """Lab rows keep their own per-class cap instead of being sampled out."""
    pub = tmp_path / "pub.csv"
    _write_public(pub, n=50)
    lab = tmp_path / "lab.csv"
    _write_public(lab, n=4)
    x, y, report = trainer.ingest_dataset([str(pub), str(lab)], max_rows_per_class=10, priority_files=[str(lab)])
    assert report["priority_rows"] == 8 and report["priority_start"] == 20
    assert len(x) == 28


def test_all_nine_classes_are_campaign_labels(mgr):
    mgr.start("classes", 600)
    for label in ATTACK_CLASSES[1:]:
        assert mgr.open_window(label, [ATTACKER], VICTIM)["label"] == label
    assert len(ATTACK_CLASSES) == 9


def test_root_created_files_are_handed_to_data_dir_owner(tmp_path, monkeypatch):
    """sudo sagedral-ml campaign token must not leave root-owned files the service can't read."""
    calls = []
    monkeypatch.setattr(campaign_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(campaign_mod.os, "chown", lambda path, uid, gid: calls.append(path))
    mgr = CampaignManager(str(tmp_path / "data" / "campaign"))
    (tmp_path / "data").mkdir(exist_ok=True)
    mgr.token()
    mgr.start("own", 600)
    names = {campaign_mod.Path(p).name for p in calls}
    assert {"campaign", "token", mgr.status()["campaign"]["id"]} <= names


def test_training_mode_protects_lab_hosts_only_while_active(tmp_path):
    clock = Clock()
    mgr = CampaignManager(str(tmp_path / "c"), clock=clock)
    assert not mgr.protects(ATTACKER)  # no campaign
    mgr.start("tm", 120)
    assert mgr.protects(ATTACKER) and mgr.protects(VICTIM)
    assert not mgr.protects("203.0.113.77")  # spoofed/public source still blockable
    clock.t += 121
    assert not mgr.protects(ATTACKER)  # campaign over -> normal IPS behaviour
    off = CampaignManager(str(tmp_path / "d"), clock=Clock(), suspend_lab_blocking=False)
    off.start("x", 600)
    assert not off.protects(ATTACKER)


def test_pipeline_does_not_block_lab_host_in_training_mode(monkeypatch):
    from sagedral_ml.core import pipeline as pipeline_mod

    class Mgr:
        def protects(self, ip):
            return ip == ATTACKER

    monkeypatch.setattr(campaign_mod, "get_campaign_manager", lambda config=None: Mgr())
    assert pipeline_mod._campaign_training_mode(ATTACKER) is True
    assert pipeline_mod._campaign_training_mode("203.0.113.77") is False


def test_orphan_campaign_auto_stops_without_client_heartbeat(tmp_path):
    clock = Clock()
    mgr = CampaignManager(str(tmp_path / "c"), clock=clock, orphan_timeout_seconds=600)
    mgr.start("orphan", 7 * 86400)
    clock.t += 500
    mgr.touch_client()          # GUI still polling
    clock.t += 500
    assert mgr.is_active()      # 500 s since last heartbeat < 600
    clock.t += 601
    assert not mgr.is_active()
    assert mgr.status()["campaign"]["stop_reason"] == "no_client"
    never = CampaignManager(str(tmp_path / "d"), clock=clock, orphan_timeout_seconds=0)
    never.start("x", 7 * 86400)
    clock.t += 86400
    assert never.is_active()


def test_retrain_cap_follows_active_model(tmp_path):
    class Cfg(dict):
        def get(self, section, key=None, default=None):
            return dict.get(self, (section, key), default)

    models = tmp_path / "models"
    version = models / "versions" / "v1"
    version.mkdir(parents=True)
    (version / "model_metadata.json").write_text(json.dumps({"max_rows_per_class": 400000}))
    (models / "active_model.json").write_text(json.dumps({"version": "v1", "artifact_dir": "versions/v1"}))
    cfg = Cfg({("ml", "model_dir"): str(models)})
    assert campaign_mod.retrain_rows_per_class(cfg) == 400000
    cfg[("campaign", "retrain_max_rows_per_class")] = 250000
    assert campaign_mod.retrain_rows_per_class(cfg) == 250000
    assert campaign_mod.retrain_rows_per_class(Cfg({("ml", "model_dir"): str(tmp_path / "none")})) == campaign_mod.DEFAULT_RETRAIN_ROWS_PER_CLASS



def test_priority_sample_weights_reach_target_share_and_clamp():
    labels = ["NORMAL"] * 1000 + ["NORMAL"] * 100 + ["DDoS"] * 50
    lab = [False] * 1000 + [True] * 100 + [False] * 50
    weights, info = trainer.priority_sample_weights(labels, lab, 0.3, max_weight=100)
    # w = 0.3*1000/(0.7*100) = 4.2857 -> lab share exactly 30%
    assert info["NORMAL"]["weight"] == pytest.approx(4.286, abs=1e-3)
    assert info["NORMAL"]["effective_share"] == pytest.approx(0.3, abs=1e-3)
    assert weights[:1000].max() == 1.0 and weights[1000:1100].min() > 4
    assert "DDoS" not in info  # no lab rows of that class
    tiny, info2 = trainer.priority_sample_weights(["NORMAL"] * 100000 + ["NORMAL"] * 10, [False] * 100000 + [True] * 10, 0.3, max_weight=50)
    assert info2["NORMAL"]["weight"] == 50  # clamped: never memorise 10 rows
    none, info3 = trainer.priority_sample_weights(labels, lab, None)
    assert info3 == {} and none.max() == 1.0


def test_management_network_is_normal_by_default(tmp_path):
    mgr = CampaignManager(str(tmp_path / "c"), clock=Clock())
    mgr.start("mgmt", 600)
    assert mgr.label_for("10.10.10.2", "10.10.10.1", mgr._clock.t + 1) == "NORMAL"


def test_day_counts_recounted_once_not_per_flow(tmp_path, monkeypatch):
    """Regression: setdefault(day, recount()) re-read the day's CSV for EVERY flow."""
    clock = Clock()
    mgr = CampaignManager(str(tmp_path / "c"), clock=clock)
    mgr.start("perf", 3600)
    calls = []
    original = mgr._existing_day_counts
    monkeypatch.setattr(mgr, "_existing_day_counts", lambda cid, day: calls.append(day) or original(cid, day))
    t = clock.t
    for batch in range(5):
        mgr.record_flows([FakeFlow(ATTACKER, VICTIM, t + batch * 10 + i) for i in range(50)])
    assert len(calls) == 1
