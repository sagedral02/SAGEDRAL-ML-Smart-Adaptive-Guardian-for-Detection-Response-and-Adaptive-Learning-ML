"""
API Router for Machine Learning Model metadata endpoints.
"""

import asyncio
import logging
import math
import os
import re
import shutil
import tempfile
import threading
import time
import zipfile
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sagedral_ml.config import get_config

from sagedral_ml.core.container import global_container
from sagedral_ml.api.auth import get_current_user, require_roles, ROLE_ADMIN
from sagedral_ml.detection.ml_engine import SYNTHETIC_SOURCES

logger = logging.getLogger(__name__)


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
    if source == "none" or model_version == "none":
        note = "No trained model: ML detection is OFF (signature + behaviour detection active). Train on CICIDS2017/2018 and campaign data to enable it."
    elif is_fallback:
        note = "Synthetic or fallback model active. Train with CICIDS2017 and a lab baseline before relying on ML accuracy."
    else:
        note = None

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


# --------------------------------------------------------------------------
# Training datasets (upload ZIP -> train). Admin only. peskiza.md sec17.J(c)
# --------------------------------------------------------------------------
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CHUNK = 1024 * 1024
_train_lock = threading.Lock()
_train_state = {"state": "idle"}


def _datasets_root() -> str:
    root = get_config().get("ml", "dataset_upload_dir", "/var/lib/sagedral-ml/datasets/uploads")
    return os.path.abspath(str(root))


def _limit_mb(key: str, default: int) -> int:
    try:
        return max(1, int(get_config().get("ml", key, default)))
    except (TypeError, ValueError):
        return default


def _safe_dataset_name(raw: str) -> str:
    stem = os.path.basename(str(raw or "")).rsplit(".", 1)[0]
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")[:64]
    if not name or not _NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Invalid dataset name")
    return name


def _dataset_dir(name: str) -> str:
    if not _NAME_RE.match(name or ""):
        raise HTTPException(status_code=400, detail="Invalid dataset name")
    path = os.path.join(_datasets_root(), name)
    if os.path.commonpath([_datasets_root(), os.path.abspath(path)]) != _datasets_root():
        raise HTTPException(status_code=400, detail="Invalid dataset name")
    return path


def _dataset_summary(name: str, path: str) -> dict:
    files = [f for f in os.listdir(path) if f.lower().endswith(".csv")]
    size = sum(os.path.getsize(os.path.join(path, f)) for f in files)
    return {"name": name, "files": sorted(files), "file_count": len(files), "size_bytes": size,
            "uploaded_at": os.path.getmtime(path)}


def extract_dataset_zip(zip_path: str, dest: str, max_extract_bytes: int) -> List[str]:
    """Safely extract only CSV members (flat, no path traversal, size capped)."""
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="File is not a valid ZIP archive")
    written, total = [], 0
    with zf:
        members = [m for m in zf.infolist() if not m.is_dir() and m.filename.lower().endswith(".csv")]
        if not members:
            raise HTTPException(status_code=400, detail="ZIP contains no .csv files")
        if sum(m.file_size for m in members) > max_extract_bytes:
            raise HTTPException(status_code=413, detail="Extracted size exceeds limit")
        os.makedirs(dest, exist_ok=True)
        for m in members:
            base = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(m.filename.replace("\\", "/"))) or "data.csv"
            target, n = os.path.join(dest, base), 1
            while os.path.exists(target):
                n += 1
                target = os.path.join(dest, f"{n}_{base}")
            with zf.open(m) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_extract_bytes:  # guards against forged headers
                        raise HTTPException(status_code=413, detail="Extracted size exceeds limit")
                    out.write(chunk)
            written.append(os.path.basename(target))
    return written


@router.post("/datasets/upload", dependencies=[Depends(require_roles(ROLE_ADMIN))])
async def upload_dataset(file: UploadFile = File(...), _user=Depends(require_roles(ROLE_ADMIN))):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are accepted")
    name = _safe_dataset_name(file.filename)
    dest = _dataset_dir(name)
    if os.path.exists(dest):
        raise HTTPException(status_code=409, detail=f"Dataset '{name}' already exists")
    os.makedirs(_datasets_root(), exist_ok=True)
    max_upload = _limit_mb("max_upload_mb", 4096) * 1024 * 1024
    max_extract = _limit_mb("max_extract_mb", 20480) * 1024 * 1024
    fd, tmp = tempfile.mkstemp(suffix=".zip", dir=_datasets_root())
    try:
        size = 0
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = await file.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_upload:
                    raise HTTPException(status_code=413, detail="Upload exceeds size limit")
                out.write(chunk)
        staging = dest + ".partial"
        shutil.rmtree(staging, ignore_errors=True)
        try:
            extract_dataset_zip(tmp, staging, max_extract)
            os.replace(staging, dest)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    return {"success": True, **_dataset_summary(name, dest)}


@router.get("/datasets", dependencies=[Depends(require_roles(ROLE_ADMIN))])
async def list_datasets(_user=Depends(require_roles(ROLE_ADMIN))):
    root = _datasets_root()
    items = []
    if os.path.isdir(root):
        for entry in sorted(os.listdir(root)):
            path = os.path.join(root, entry)
            if os.path.isdir(path) and _NAME_RE.match(entry) and not entry.endswith(".partial"):
                items.append(_dataset_summary(entry, path))
    return {"datasets": items}


@router.delete("/datasets/{name}", dependencies=[Depends(require_roles(ROLE_ADMIN))])
async def delete_dataset(name: str, _user=Depends(require_roles(ROLE_ADMIN))):
    path = _dataset_dir(name)
    if not os.path.isdir(path):
        raise HTTPException(status_code=404, detail="Dataset not found")
    if _train_state.get("state") == "running" and name in (_train_state.get("datasets") or []):
        raise HTTPException(status_code=409, detail="Dataset is in use by a running training job")
    shutil.rmtree(path)
    return {"success": True, "name": name}


class TrainRequest(BaseModel):
    datasets: List[str] = Field(default_factory=list, max_length=20)
    include_base: bool = True
    include_lab: bool = True  # own-network campaign data (data/campaign.py)
    max_rows_per_class: int = Field(default=100000, ge=1000, le=1000000)
    description: str = Field(default="", max_length=280)


def _lab_weight_fraction() -> float:
    from sagedral_ml.data.campaign import lab_weight_fraction

    return lab_weight_fraction(get_config())


def _train_job(paths: List[str], names: List[str], max_rows: int, loop, broadcast, lab_paths: Optional[List[str]] = None) -> None:
    started = time.time()
    try:
        from sagedral_ml.scripts.train_model import train_models

        model_dir = os.path.abspath(str(get_config().get("ml", "model_dir", "/var/lib/sagedral-ml/models")))
        result = train_models(
            dataset_path=paths[0] if len(paths) == 1 else paths,
            output_dir=model_dir,
            max_rows_per_class=max_rows,
            priority_paths=lab_paths or None,
            priority_weight_fraction=_lab_weight_fraction() if lab_paths else None,
        )
        engine = global_container.ml_engine
        loaded = bool(engine.load_models()) if engine is not None else False
        _train_state.update(state="done", finished_at=time.time(), duration_s=round(time.time() - started, 1),
                            reloaded=loaded, result=result if isinstance(result, dict) else None)
    except Exception as exc:  # noqa: BLE001 - job boundary, report to UI
        logger.exception("Dataset training job failed")
        _train_state.update(state="failed", finished_at=time.time(), error=str(exc)[:500])
    finally:
        _train_lock.release()
        if broadcast is not None and loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    broadcast("model_retrained", {"state": _train_state.get("state"), "datasets": names}), loop)
            except Exception:  # noqa: BLE001
                logger.debug("model_retrained broadcast failed", exc_info=True)


@router.post("/train", dependencies=[Depends(require_roles(ROLE_ADMIN))], status_code=202)
async def train_from_datasets(body: TrainRequest, _user=Depends(require_roles(ROLE_ADMIN))):
    paths, names = [], []
    for name in body.datasets:
        path = _dataset_dir(name)
        if not os.path.isdir(path):
            raise HTTPException(status_code=404, detail=f"Dataset '{name}' not found")
        paths.append(path)
        names.append(name)
    if body.include_base:
        base = str(get_config().get("ml", "base_dataset_dir", "/var/lib/sagedral-ml/datasets/MachineLearningCVE"))
        if os.path.isdir(base):
            paths.insert(0, base)
    lab_paths: List[str] = []
    if body.include_lab:
        try:
            from sagedral_ml.data.campaign import get_campaign_manager
            lab_paths = get_campaign_manager().dataset_files()
        except Exception:  # noqa: BLE001
            lab_paths = []
    if not paths and not lab_paths:
        raise HTTPException(status_code=400, detail="No dataset selected and no base dataset available")
    if not _train_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="A training job is already running")
    _train_state.clear()
    clean_desc = str(body.description or "").strip()
    _train_state.update(
        state="running",
        mode="dataset",
        started_at=time.time(),
        datasets=names,
        max_rows_per_class=body.max_rows_per_class,
        description=clean_desc,
    )
    try:
        from sagedral_ml.api.websocket import ws_manager
        broadcast = ws_manager.broadcast
    except Exception:  # noqa: BLE001
        broadcast = None
    _train_state.update(lab_files=len(lab_paths))
    threading.Thread(target=_train_job, args=(paths, names, body.max_rows_per_class, asyncio.get_running_loop(), broadcast, lab_paths),
                     name="sagedral-train", daemon=True).start()
    return {"accepted": True, **_train_state}


@router.get("/train/status", dependencies=[Depends(require_roles(ROLE_ADMIN))])
async def train_status(_user=Depends(require_roles(ROLE_ADMIN))):
    return dict(_train_state)

