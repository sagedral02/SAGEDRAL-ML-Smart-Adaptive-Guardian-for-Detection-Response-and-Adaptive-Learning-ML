"""Training campaign API (see sagedral_ml/data/campaign.py).

Callers authenticate either with a dashboard JWT (admin for writes, any role
for status) or with the shared campaign token in ``X-Campaign-Token`` — the
attacker console uses the token so it never needs dashboard credentials.
Read the token on the sensor with ``sudo sagedral-ml campaign token``.
"""

import logging
import threading
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from sagedral_ml.auth.security import ROLE_ADMIN, get_current_user, oauth2_scheme
from sagedral_ml.config import get_config
from sagedral_ml.core.container import global_container
from sagedral_ml.data.campaign import (
    MAX_CAMPAIGN_SECONDS,
    MAX_WINDOW_SECONDS,
    get_campaign_manager,
    run_adaptive_retrain,
)
from sagedral_ml.database.connection import get_db
from sagedral_ml.detection.ml_engine import ATTACK_CLASSES

logger = logging.getLogger("sagedral_ml.api.campaign")
router = APIRouter(prefix="/api/v1/campaign", tags=["Training Campaign"])


def _auth(admin: bool):
    async def _check(
        x_campaign_token: Optional[str] = Header(default=None),
        bearer: Optional[str] = Depends(oauth2_scheme),
        db: AsyncSession = Depends(get_db),
    ) -> Any:
        if x_campaign_token is not None:
            try:
                valid = get_campaign_manager().check_token(x_campaign_token)
            except PermissionError as exc:
                logger.error("Campaign token unreadable by the service: %s", exc)
                raise HTTPException(status_code=503, detail=(
                    "Campaign files are not readable by the service account; on the sensor run: "
                    "sudo chown -R sagedral:sagedral /var/lib/sagedral-ml/campaign"))
            if valid:
                get_campaign_manager().touch_client()
                return "campaign-token"
            raise HTTPException(status_code=401, detail="Invalid campaign token")
        user = await get_current_user(token=bearer, db=db)
        if admin and getattr(user, "role", "") != ROLE_ADMIN:
            raise HTTPException(status_code=403, detail="Admin role or campaign token required")
        return user

    return _check


class StartRequest(BaseModel):
    name: str = Field(default="", max_length=80)
    duration_seconds: float = Field(..., ge=60, le=MAX_CAMPAIGN_SECONDS)


class WindowRequest(BaseModel):
    label: str
    src_ips: List[str] = Field(default_factory=list, max_length=64)
    target: Optional[str] = None
    spoofed: bool = False
    max_seconds: float = Field(default=900, ge=5, le=MAX_WINDOW_SECONDS)
    scenario: str = Field(default="", max_length=40)


def _status() -> dict:
    status = get_campaign_manager().status()
    status["classes"] = list(ATTACK_CLASSES)
    status["retrain_running"] = _retrain_lock.locked()
    engine = global_container.ml_engine
    if engine is not None:
        status["model"] = {"version": getattr(engine, "version", None), "source": getattr(engine, "model_source", None)}
        try:
            status["drift"] = engine.get_drift_status(float(get_config().get("ml", "drift_psi_threshold", 0.25) or 0.25))
        except Exception:  # noqa: BLE001
            status["drift"] = None
    return status


@router.get("/status")
async def campaign_status(_auth_ok=Depends(_auth(admin=False))):
    return _status()


async def release_lab_blocks(db: AsyncSession) -> List[str]:
    """Lift active auto-blocks on lab hosts (firewall + DB) so the campaign's
    attacker/victim can reach the sensor; returns the released IPs."""
    manager = get_campaign_manager()
    if not manager.suspend_lab_blocking:
        return []
    from sagedral_ml.database import crud

    released: List[str] = []
    module = global_container.ips_module
    for row in await crud.get_active_blocked_ips(db):
        ip = str(row.ip)
        if "/" in ip or not manager.is_lab_host(ip):
            continue
        if module is not None:
            module.unblock_ip(ip)
        await crud.unblock_ip_db(db, ip)
        released.append(ip)
    if released:
        pipeline = global_container.pipeline
        if pipeline is not None and hasattr(pipeline, "refresh_blocked_cache"):
            pipeline.refresh_blocked_cache()
        logger.info("Training campaign: released auto-blocks on lab hosts %s", released)
    return released


@router.post("/start")
async def campaign_start(body: StartRequest, _auth_ok=Depends(_auth(admin=True)), db: AsyncSession = Depends(get_db)):
    try:
        get_campaign_manager().start(body.name, body.duration_seconds)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    status = _status()
    status["released_blocks"] = await release_lab_blocks(db)
    return status


@router.post("/stop")
async def campaign_stop(_auth_ok=Depends(_auth(admin=True))):
    get_campaign_manager().stop("stopped_by_user")
    return _status()


@router.post("/windows")
async def open_window(body: WindowRequest, _auth_ok=Depends(_auth(admin=True))):
    try:
        return get_campaign_manager().open_window(
            body.label, body.src_ips, body.target, body.spoofed, body.max_seconds, body.scenario
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/windows/{window_id}/close")
async def close_window(window_id: str, _auth_ok=Depends(_auth(admin=True))):
    try:
        return get_campaign_manager().close_window(window_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Window not found")


_retrain_lock = threading.Lock()


def retrain_in_background(force: bool) -> bool:
    """Start one adaptive retrain thread; False if training is already running."""
    try:
        from sagedral_ml.api.routers.model import _train_lock as dashboard_train_lock
    except Exception:  # noqa: BLE001
        dashboard_train_lock = None
    if not _retrain_lock.acquire(blocking=False):
        return False
    if dashboard_train_lock is not None and not dashboard_train_lock.acquire(blocking=False):
        _retrain_lock.release()
        return False

    def _job():
        try:
            config = get_config()
            result = run_adaptive_retrain(config, force=force)
            engine = global_container.ml_engine
            if result.get("trained") and engine is not None:
                engine.load_models()
            logger.info("Adaptive campaign retrain: %s", result)
        finally:
            if dashboard_train_lock is not None:
                dashboard_train_lock.release()
            _retrain_lock.release()

    threading.Thread(target=_job, name="sagedral-adaptive-retrain", daemon=True).start()
    return True


@router.post("/retrain", status_code=202)
async def campaign_retrain(_auth_ok=Depends(_auth(admin=True))):
    if not retrain_in_background(force=True):
        raise HTTPException(status_code=409, detail="A training job is already running")
    return {"accepted": True}
