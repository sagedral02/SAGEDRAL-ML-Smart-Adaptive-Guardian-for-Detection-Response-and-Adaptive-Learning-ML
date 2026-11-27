"""
API Router for Machine Learning Model metadata endpoints.
"""

import math

from fastapi import APIRouter, Depends
from sagedral_ml.config import get_config

from sagedral_ml.core.container import global_container
from sagedral_ml.api.auth import get_current_user
from sagedral_ml.detection.ml_engine import SYNTHETIC_SOURCES


router = APIRouter(prefix="/api/v1/model", tags=["ML Model"])


def _get_ml_engine():
    return global_container.ml_engine


def _metric(metadata, key):
    """Return only finite metrics in the normalized [0, 1] range."""
    value = metadata.get(key) if isinstance(metadata, dict) else None
    if isinstance(value, bool):
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) and 0.0 <= value <= 1.0 else None


@router.get("/info", dependencies=[Depends(get_current_user)])
async def get_model_info(_user=Depends(get_current_user)):
    config = get_config()
    ml_enabled = config.get("ml", "enabled", True)
    model_dir = config.get("ml", "model_dir", "/var/lib/sagedral-ml/models")

    global_ml_engine = _get_ml_engine()
    loaded = global_ml_engine.model_loaded if global_ml_engine else False
    model_version = global_ml_engine.version if global_ml_engine else "none"
    metadata = (
        global_ml_engine.model_metadata
        if global_ml_engine is not None
        else {}
    )
    source = (
        getattr(global_ml_engine, "model_source", "unknown")
        if global_ml_engine is not None
        else "unattached"
    )
    is_fallback = source in SYNTHETIC_SOURCES or source == "unattached" or any(
        marker in model_version.lower()
        for marker in ("fallback", "rulebased", "synthetic", "none", "unattached")
    )
    note = (
        "Synthetic or fallback model active. Train with CICIDS2017 and a lab baseline before relying on ML accuracy."
        if is_fallback
        else None
    )

    return {
        "enabled": ml_enabled,
        "loaded": loaded,
        "model_dir": model_dir,
        "model_version": model_version,
        "source": source,
        "is_synthetic": is_fallback,
        "split_strategy": metadata.get("split_strategy") if isinstance(metadata, dict) else None,
        "holdout_day": metadata.get("holdout_day") if isinstance(metadata, dict) else None,
        "validation_caveat": metadata.get("validation_caveat") if isinstance(metadata, dict) else None,
        "false_positive_rate": _metric(metadata, "anomaly_false_positive_rate"),
        "trained_at": metadata.get("trained_at") if isinstance(metadata, dict) else None,
        "class_distribution": metadata.get("class_distribution") if isinstance(metadata, dict) else None,
        "anomaly_model": {
            "version": model_version,
            "type": "LightGBM Binary Anomaly Classifier",
            "n_features": 28,
            "accuracy": _metric(metadata, "anomaly_accuracy"),
            "f1_score": _metric(metadata, "anomaly_f1"),
            "note": note,
        },
        "classifier_model": {
            "version": model_version,
            "type": "LightGBM Multiclass Attack Classifier",
            "classes": [
                "NORMAL",
                "DDoS",
                "PortScan",
                "BruteForce",
                "DoS_Slowloris",
                "WebAttack",
                "Botnet",
                "Infiltration",
                "Exfiltration",
            ],
            "accuracy": _metric(metadata, "classifier_accuracy"),
            "note": note,
        },
    }
