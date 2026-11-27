"""Synthetic bootstrap dataset, turnkey model training, and its labelling."""

import json
import os

import numpy as np
import pandas as pd
import pytest

from sagedral_ml.data.production_dataset import (
    generate_canonical_dataset,
    write_production_dataset_csv,
)
from sagedral_ml.detection.ml_engine import ATTACK_CLASSES, FEATURE_NAMES, MLEngine
from sagedral_ml.core.container import global_container
from sagedral_ml.api.routers import model as model_router
from sagedral_ml.scripts import train_model as trainer


def test_production_dataset_structure_and_classes():
    df = generate_canonical_dataset(samples_per_class=30, random_state=42)
    assert len(df) == 30 * len(ATTACK_CLASSES)
    assert set(df["label"].unique()) == set(ATTACK_CLASSES)
    for feat in FEATURE_NAMES:
        assert feat in df.columns
        assert not df[feat].isna().any()


def test_synthetic_normal_contains_small_flows_with_runtime_semantics():
    df = generate_canonical_dataset(samples_per_class=400, random_state=7)
    normal = df[df["label"] == "NORMAL"]
    packets = normal["total_fwd_packets"] + normal["total_bwd_packets"]
    assert (packets <= 2).mean() > 0.2  # DNS/NTP/discovery/residue flows exist
    single = normal[packets <= 1]
    assert (single["duration"] == 0).all()
    assert (single["flow_packets_per_sec"] == 0).all()
    assert set(normal["protocol"].unique()) >= {1.0, 6.0, 17.0}
    ratio = normal["total_bwd_packets"] / normal["total_fwd_packets"].clip(lower=1)
    assert np.allclose(ratio, normal["down_up_ratio"], atol=1e-4)


def test_production_dataset_csv_creation(tmp_path):
    csv_file = str(tmp_path / "test_production.csv")
    out = write_production_dataset_csv(csv_file, samples_per_class=20, random_state=42)
    assert os.path.exists(out)
    assert os.path.getsize(out) > 0


def test_ml_engine_turnkey_model_is_labelled_synthetic(tmp_path):
    model_dir = str(tmp_path / "prod_models")
    engine = MLEngine(model_dir=model_dir, enabled=True)
    assert engine.model_loaded is True
    assert engine.version == "1.0.0-synthetic"
    assert engine.model_source == "synthetic"
    assert engine.is_synthetic is True
    assert engine.anomaly_model is not None
    assert engine.classifier_model is not None
    assert "feature_bins" in engine.model_profile


@pytest.mark.asyncio
async def test_model_info_api_flags_synthetic_model(tmp_path):
    engine = MLEngine(model_dir=str(tmp_path / "api_models"), enabled=True)
    previous = global_container.ml_engine
    global_container.ml_engine = engine
    try:
        info = await model_router.get_model_info(_user={"sub": "admin", "role": "Admin"})
    finally:
        global_container.ml_engine = previous
    assert info["loaded"] is True
    assert info["model_version"] == "1.0.0-synthetic"
    assert info["source"] == "synthetic"
    assert info["is_synthetic"] is True
    assert info["anomaly_model"]["note"]
    assert info["split_strategy"] == "stratified_random"


def test_legacy_production_suffix_is_treated_as_synthetic():
    engine = MLEngine(enabled=False)
    engine.version = "1.0.0-production"
    engine.model_metadata = {}
    assert engine.is_synthetic is True


def test_benign_runtime_flows_scored_normal_by_synthetic_model(tmp_path):
    engine = MLEngine(model_dir=str(tmp_path / "m"), enabled=True)
    browsing = {name: 0.0 for name in FEATURE_NAMES}
    browsing.update({
        "duration": 2.5, "total_fwd_packets": 12, "total_bwd_packets": 14,
        "total_fwd_bytes": 1800, "total_bwd_bytes": 15000,
        "fwd_packet_len_mean": 150, "bwd_packet_len_mean": 1070,
        "flow_bytes_per_sec": 6720, "flow_packets_per_sec": 10.4,
        "syn_flag_count": 2, "fin_flag_count": 2, "ack_flag_count": 25, "psh_flag_count": 8,
        "avg_fwd_segment_size": 150, "avg_bwd_segment_size": 1070,
        "fwd_header_len": 240, "bwd_header_len": 280, "down_up_ratio": 14 / 12,
        "protocol": 6, "dst_port": 443,
    })
    dashboard = dict(browsing, dst_port=8000, duration=0.4, flow_packets_per_sec=65.0)
    results = engine.predict_batch([browsing, dashboard])
    assert all(result.attack_class == "NORMAL" for result in results), results


def _canonical_rows(label, count, seed, day_shift=0.0):
    rng = np.random.default_rng(seed)
    rows = pd.DataFrame({name: rng.random(count) + day_shift for name in FEATURE_NAMES})
    if label != "NORMAL":
        rows["flow_packets_per_sec"] += 50.0
        rows["syn_flag_count"] += 20.0
    rows["label"] = label
    return rows


def test_holdout_day_trains_and_reports_cross_day(tmp_path):
    data = tmp_path / "cicids"
    data.mkdir()
    pd.concat([_canonical_rows("NORMAL", 40, 1), _canonical_rows("DDoS", 40, 2)]).to_csv(data / "Monday-WorkingHours.csv", index=False)
    pd.concat([_canonical_rows("NORMAL", 40, 3), _canonical_rows("BruteForce", 40, 4)]).to_csv(data / "Tuesday-WorkingHours.csv", index=False)
    pd.concat([_canonical_rows("NORMAL", 30, 5), _canonical_rows("PortScan", 30, 6)]).to_csv(data / "Friday-Afternoon-PortScan.csv", index=False)
    result = trainer.train_models(str(data), str(tmp_path / "out"), holdout_day="Friday", source="cicids2017")
    assert result["split_strategy"] == "cross_day_holdout"
    assert result["holdout_unseen_classes"] == ["PortScan"]
    assert result["source"] == "cicids2017"
    pointer = json.loads((tmp_path / "out" / "active_model.json").read_text())
    metadata = json.loads((tmp_path / "out" / pointer["artifact_dir"] / "model_metadata.json").read_text())
    assert metadata["holdout_files"] == ["Friday-Afternoon-PortScan.csv"]
    assert metadata["training_rows"] == 160
    assert metadata["anomaly_false_positive_rate"] is not None


def test_holdout_day_must_match_files(tmp_path):
    pd.concat([_canonical_rows("NORMAL", 10, 1), _canonical_rows("DDoS", 10, 2)]).to_csv(tmp_path / "Monday.csv", index=False)
    with pytest.raises(ValueError, match="holdout-day"):
        trainer.train_models(str(tmp_path), str(tmp_path / "out"), holdout_day="Friday")


def test_quality_gate_blocks_publication(tmp_path):
    pd.concat([_canonical_rows("NORMAL", 30, 1), _canonical_rows("DDoS", 30, 2)]).to_csv(tmp_path / "d.csv", index=False)
    with pytest.raises(ValueError, match="quality gate"):
        trainer.train_models(str(tmp_path / "d.csv"), str(tmp_path / "out"), quality_gate={"anomaly_accuracy": 1.01})
    assert not (tmp_path / "out" / "active_model.json").exists()


def test_multiple_dataset_paths_are_combined(tmp_path):
    pd.concat([_canonical_rows("NORMAL", 20, 1), _canonical_rows("DDoS", 20, 2)]).to_csv(tmp_path / "a.csv", index=False)
    _canonical_rows("NORMAL", 20, 9).to_csv(tmp_path / "baseline.csv", index=False)
    result = trainer.train_models([str(tmp_path / "a.csv"), str(tmp_path / "baseline.csv")], str(tmp_path / "out"), source="baseline")
    assert result["source"] == "baseline"


def test_quantile_drift_profile_detects_shift(tmp_path):
    engine = MLEngine(model_dir=str(tmp_path / "m"), enabled=True)
    engine.configure_drift(50)
    normal_like = generate_canonical_dataset(samples_per_class=60, random_state=3)
    normal_like = normal_like[normal_like["label"] == "NORMAL"]
    for _, row in normal_like.head(50).iterrows():
        engine._track_drift_row([float(row[name]) for name in FEATURE_NAMES])
    calm = engine.get_drift_status()["psi"]
    for _ in range(50):
        engine._track_drift_row([1e9] * len(FEATURE_NAMES))
    shifted = engine.get_drift_status()
    assert shifted["psi"] > calm
    assert shifted["detected"] is True
