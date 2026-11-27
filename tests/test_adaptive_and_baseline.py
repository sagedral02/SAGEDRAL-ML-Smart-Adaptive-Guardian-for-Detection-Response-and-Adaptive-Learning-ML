"""Adaptive retraining with versioned publish, and lab baseline collection."""

import copy
import json
import time
import uuid

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap
from click.testing import CliRunner

from sagedral_ml.adaptive import AdaptiveLearningManager
from sagedral_ml.config import Config, get_config
from sagedral_ml.data import baseline
from sagedral_ml.data.production_dataset import write_production_dataset_csv
from sagedral_ml.database import crud
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection
from sagedral_ml.detection.ml_engine import FEATURE_NAMES, resolve_model_artifact_dir

MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _pkt(layer, t):
    pkt = Ether(bytes(Ether(**MACS) / layer))
    pkt.time = t
    return pkt


def _lab_packets():
    packets = []
    t = 1000.0
    for i in range(5):  # normal web sessions
        sport = 40000 + i
        packets += [
            _pkt(IP(src="192.168.88.30", dst="192.168.88.20") / TCP(sport=sport, dport=80, flags="S"), t),
            _pkt(IP(src="192.168.88.20", dst="192.168.88.30") / TCP(sport=80, dport=sport, flags="SA"), t + 0.01),
            _pkt(IP(src="192.168.88.30", dst="192.168.88.20") / TCP(sport=sport, dport=80, flags="PA") / Raw(b"GET /"), t + 0.02),
            _pkt(IP(src="192.168.88.30", dst="192.168.88.20") / TCP(sport=sport, dport=80, flags="FA"), t + 0.03),
        ]
        t += 1
    for port in range(1, 11):  # attacker scan
        packets.append(_pkt(IP(src="192.168.88.66", dst="192.168.88.20") / TCP(sport=50000 + port, dport=port, flags="S"), 2000.0 + port))
    packets.append(_pkt(IP(src="192.168.88.30", dst="192.168.88.1") / UDP(sport=5353, dport=53) / Raw(b"q" * 30), 3000.0))
    return packets


def test_attack_rule_parsing_and_windows():
    rule = baseline.AttackRule.parse("192.168.88.66=PortScan@100-200")
    assert rule.matches("192.168.88.66", 150)
    assert not rule.matches("192.168.88.66", 250)
    assert not rule.matches("192.168.88.30", 150)
    with pytest.raises(ValueError):
        baseline.AttackRule.parse("192.168.88.66=NotAClass")


def test_collect_from_pcap_labels_flows(tmp_path):
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), _lab_packets())
    rows = baseline.collect_from_pcap(str(pcap), [baseline.AttackRule.parse("192.168.88.66/32=PortScan")])
    counts = baseline.summarize(rows)
    assert counts == {"NORMAL": 6, "PortScan": 10}
    out = tmp_path / "baseline.csv"
    baseline.write_rows(str(out), rows)
    baseline.write_rows(str(out), rows[:2], append=True)
    lines = out.read_text().strip().splitlines()
    assert lines[0].split(",") == FEATURE_NAMES + ["label"]
    assert len(lines) == 1 + 16 + 2


def test_cli_baseline_collect(tmp_path):
    from sagedral_ml.cli import main

    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), _lab_packets())
    out = tmp_path / "b.csv"
    result = CliRunner().invoke(main, ["model", "baseline-collect", "--pcap", str(pcap), "--output", str(out), "--attack", "192.168.88.66=PortScan"])
    assert result.exit_code == 0, result.output
    assert '"PortScan": 10' in result.output
    bad = CliRunner().invoke(main, ["model", "baseline-collect", "--output", str(out)])
    assert bad.exit_code != 0


def test_cli_train_with_holdout_and_info(tmp_path):
    from sagedral_ml.cli import main

    data = tmp_path / "d"
    data.mkdir()
    write_production_dataset_csv(str(data / "Monday-a.csv"), samples_per_class=25, random_state=1)
    write_production_dataset_csv(str(data / "Friday-b.csv"), samples_per_class=25, random_state=2)
    out = tmp_path / "models"
    result = CliRunner().invoke(main, ["train", "--dataset", str(data), "--save-dir", str(out), "--holdout-day", "Friday", "--max-rows-per-class", "50"])
    assert result.exit_code == 0, result.output
    assert "cross_day_holdout" in result.output


@pytest.mark.asyncio
async def test_adaptive_retrain_publishes_new_version_and_keeps_old(tmp_path):
    await init_db()
    data = copy.deepcopy(get_config().to_dict())
    model_dir = tmp_path / "models"
    base = tmp_path / "base.csv"
    write_production_dataset_csv(str(base), samples_per_class=40, random_state=5)
    data["ml"]["model_dir"] = str(model_dir)
    data["ml"]["base_dataset_path"] = str(base)
    data["ml"]["feedback_retrain_minimum"] = 2
    data["ml"]["adaptive_min_accuracy"] = 0.0
    data["ml"]["adaptive_min_f1"] = 0.0
    data["ml"]["adaptive_min_classifier_accuracy"] = 0.0
    manager = AdaptiveLearningManager(Config(data))

    from sagedral_ml.scripts.train_model import train_models

    train_models(str(base), str(model_dir), version="1.0.0-old", source="synthetic")
    old_dir = resolve_model_artifact_dir(str(model_dir))

    vector = {name: 1.0 for name in FEATURE_NAMES}
    async with db_connection.AsyncSessionLocal() as db:
        for attack_type, label in (("PortScan", "TRUE_POSITIVE"), ("DDoS", "FALSE_POSITIVE"), ("Unknown_Anomaly", "TRUE_POSITIVE"), ("PortScan", "FALSE_POSITIVE")):
            alert_id = str(uuid.uuid4())
            await crud.create_alert(db, {
                "alert_id": alert_id, "timestamp": time.time(), "src_ip": "198.51.100.10",
                "dst_ip": "192.168.88.20", "final_score": 0.9, "action_taken": "ALERTED",
                "attack_type": attack_type, "severity": "HIGH", "feature_vector": vector,
            })
            await crud.create_alert_feedback(db, {"alert_id": alert_id, "label": label, "created_by": "pytest"})

    result = await manager.run_once()
    assert result["trained"] is True, result
    # The session DB is shared; other tests may leave pending feedback too.
    assert result["feedback_rows"] >= 3
    assert len(manager.skipped_feedback_ids) >= 1
    new_dir = resolve_model_artifact_dir(str(model_dir))
    assert new_dir != old_dir
    assert (model_dir / "versions").is_dir()
    from pathlib import Path

    assert Path(old_dir).is_dir()
    metadata = json.loads((Path(new_dir) / "model_metadata.json").read_text())
    assert metadata["source"] == "feedback"
    again = await manager.run_once()
    assert again["trained"] is False and again["reason"] == "insufficient_feedback"


@pytest.mark.asyncio
async def test_adaptive_quality_gate_failure_keeps_active_model(tmp_path):
    await init_db()
    data = copy.deepcopy(get_config().to_dict())
    model_dir = tmp_path / "models"
    base = tmp_path / "base.csv"
    write_production_dataset_csv(str(base), samples_per_class=30, random_state=6)
    data["ml"].update({
        "model_dir": str(model_dir), "base_dataset_path": str(base), "feedback_retrain_minimum": 2,
        "adaptive_min_accuracy": 1.5, "adaptive_min_f1": 0.0, "adaptive_min_classifier_accuracy": 0.0,
    })
    from sagedral_ml.scripts.train_model import train_models

    train_models(str(base), str(model_dir), version="1.0.0-keep", source="synthetic")
    before = resolve_model_artifact_dir(str(model_dir))
    vector = {name: 2.0 for name in FEATURE_NAMES}
    async with db_connection.AsyncSessionLocal() as db:
        for _ in range(3):
            alert_id = str(uuid.uuid4())
            await crud.create_alert(db, {
                "alert_id": alert_id, "timestamp": time.time(), "src_ip": "198.51.100.11",
                "dst_ip": "192.168.88.20", "final_score": 0.9, "action_taken": "ALERTED",
                "attack_type": "PortScan", "severity": "HIGH", "feature_vector": vector,
            })
            await crud.create_alert_feedback(db, {"alert_id": alert_id, "label": "FALSE_POSITIVE", "created_by": "pytest"})
    result = await AdaptiveLearningManager(Config(data)).run_once()
    assert result["trained"] is False and result["reason"] == "training_failed"
    assert "quality gate" in result["error"]
    assert resolve_model_artifact_dir(str(model_dir)) == before
