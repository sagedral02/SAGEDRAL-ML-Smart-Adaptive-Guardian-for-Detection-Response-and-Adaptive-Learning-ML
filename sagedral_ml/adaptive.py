"""Active-learning retraining workflow built from analyst feedback labels."""

import asyncio
import csv
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from sagedral_ml.config import get_config
from sagedral_ml.core.container import global_container
from sagedral_ml.database import crud
from sagedral_ml.database.models import AlertFeedbackModel, AlertModel
from sagedral_ml.detection.ml_engine import ATTACK_CLASSES
import sagedral_ml.database.connection as db_connection

logger = logging.getLogger("sagedral_ml.adaptive")


class AdaptiveLearningManager:
    """Export feedback vectors, train a candidate, validate, and hot-swap."""

    def __init__(self, config=None) -> None:
        self._config = config
        # Created lazily: on Python < 3.10 asyncio.Lock() binds to
        # get_event_loop() at construction, which raises "There is no current
        # event loop" when the manager is built outside a running loop (e.g.
        # in a sync unit test). The lock is only ever used inside run_once(),
        # where a loop is running.
        self._lock: Optional[asyncio.Lock] = None
        self.skipped_feedback_ids: List[int] = []

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    @property
    def config(self):
        return self._config or get_config()

    def _base_dataset(self) -> List[str]:
        """Dataset the candidate is trained on together with the feedback."""
        configured = self.config.get("ml", "base_dataset_path", "") or ""
        paths = configured if isinstance(configured, list) else [configured]
        paths = [str(p) for p in paths if p and os.path.exists(str(p))]
        if paths:
            return paths
        # Real data only: the datasets uploaded for training (CICIDS2017/2018,
        # baselines) + ml.base_dataset_dir — never the synthetic bootstrap set.
        from sagedral_ml.data.campaign import base_dataset_paths

        paths = base_dataset_paths(self.config)
        if not paths:
            logger.warning("No real base dataset uploaded; adaptive retraining is skipped until one is.")
        return paths

    async def _training_rows(self, db) -> List[Dict[str, Any]]:
        statement = (
            select(AlertFeedbackModel, AlertModel)
            .join(
                AlertModel,
                AlertModel.alert_id == AlertFeedbackModel.alert_id,
            )
            .where(AlertFeedbackModel.processed_at.is_(None))
            .order_by(AlertFeedbackModel.created_at.asc())
        )
        result = await db.execute(statement)
        rows = []
        skipped = self.skipped_feedback_ids = []
        for feedback, alert in result.all():
            if feedback.label == "UNCERTAIN":
                continue
            vector = None
            if feedback.training_vector_json:
                try:
                    import json

                    vector = json.loads(feedback.training_vector_json)
                except Exception:
                    vector = None
            if not isinstance(vector, dict):
                continue
            label = (
                "NORMAL"
                if feedback.label == "FALSE_POSITIVE"
                else (alert.attack_type or "")
            )
            if label not in ATTACK_CLASSES:
                # e.g. Unknown_Anomaly, Anomaly_Traffic, ConnectionRateLimit:
                # not a trainable class in the runtime taxonomy.
                skipped.append(feedback.id)
                continue
            row = dict(vector)
            row["label"] = label
            row["_feedback_id"] = feedback.id
            rows.append(row)
        return rows

    @staticmethod
    def _write_dataset(path: str, rows: List[Dict[str, Any]]) -> None:
        from sagedral_ml.detection.ml_engine import FEATURE_NAMES

        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FEATURE_NAMES + ["label"])
            writer.writeheader()
            for source in rows:
                writer.writerow(
                    {
                        key: source.get(key, 0.0)
                        for key in FEATURE_NAMES + ["label"]
                    }
                )

    async def run_once(self) -> Dict[str, Any]:
        lock = self._get_lock()
        if lock.locked():
            return {"trained": False, "reason": "already_running"}
        async with lock:
            minimum = max(
                2,
                int(self.config.get("ml", "feedback_retrain_minimum", 20) or 20),
            )
            async with db_connection.AsyncSessionLocal() as db:
                rows = await self._training_rows(db)
            if len(rows) < minimum:
                return {
                    "trained": False,
                    "reason": "insufficient_feedback",
                    "pending": len(rows),
                    "minimum": minimum,
                }
            if not self._base_dataset():
                return {"trained": False, "reason": "no_real_base_dataset"}
            model_dir = Path(
                self.config.get("ml", "model_dir", "/var/lib/sagedral-ml/models")
            )
            model_dir.mkdir(parents=True, exist_ok=True)
            work_dir = tempfile.mkdtemp(prefix=".sagedral-feedback-", dir=str(model_dir.parent))
            dataset_path = os.path.join(work_dir, "feedback-training.csv")
            self._write_dataset(dataset_path, rows)
            quality_gate = {
                "anomaly_accuracy": float(self.config.get("ml", "adaptive_min_accuracy", 0.70) or 0.70),
                "anomaly_f1": float(self.config.get("ml", "adaptive_min_f1", 0.65) or 0.65),
                "classifier_accuracy": float(self.config.get("ml", "adaptive_min_classifier_accuracy", 0.65) or 0.65),
                "anomaly_false_positive_rate": float(self.config.get("ml", "adaptive_max_false_positive_rate", 0.05) or 0.05),
            }
            try:
                from sagedral_ml.scripts.train_model import train_models

                datasets = self._base_dataset() + [dataset_path]
                loop = asyncio.get_running_loop()
                # train_models validates the candidate against the quality gate
                # before publishing a new immutable version and atomically
                # moving active_model.json; earlier versions stay on disk.
                result = await loop.run_in_executor(
                    None,
                    lambda: train_models(
                        datasets,
                        str(model_dir),
                        version="1.0.%d-feedback" % int(time.time()),
                        source="feedback",
                        quality_gate=quality_gate,
                    ),
                )
                engine = global_container.ml_engine
                if engine is not None:
                    engine.load_models()
                version = getattr(engine, "version", None) or result.get("version", "feedback")
                feedback_ids = [int(row["_feedback_id"]) for row in rows]
                async with db_connection.AsyncSessionLocal() as db:
                    await crud.mark_feedback_processed(
                        db, feedback_ids + list(self.skipped_feedback_ids), version
                    )
                    await crud.create_system_event(
                        db,
                        "MODEL_RETRAINED",
                        "INFO",
                        "adaptive_learning",
                        "Adaptive retrain completed and candidate deployed.",
                        {
                            "feedback_rows": len(rows),
                            "skipped_non_taxonomy": len(self.skipped_feedback_ids),
                            "version": version,
                        },
                    )
                return {
                    "trained": True,
                    "feedback_rows": len(rows),
                    "version": version,
                }
            except Exception as exc:
                logger.exception("Adaptive retraining failed: %s", exc)
                async with db_connection.AsyncSessionLocal() as db:
                    await crud.create_system_event(
                        db,
                        "MODEL_RETRAIN_FAILED",
                        "ERROR",
                        "adaptive_learning",
                        str(exc),
                    )
                return {"trained": False, "reason": "training_failed", "error": str(exc)}
            finally:
                shutil.rmtree(work_dir, ignore_errors=True)


adaptive_learning_manager = AdaptiveLearningManager()
