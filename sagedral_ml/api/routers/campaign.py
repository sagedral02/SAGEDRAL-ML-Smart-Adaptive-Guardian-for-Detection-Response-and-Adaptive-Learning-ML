"""Training campaign API (see sagedral_ml/data/campaign.py).

Callers authenticate either with a dashboard JWT (admin for writes, any role
for status) or with the shared campaign token in ``X-Campaign-Token`` — the
attacker console uses the token so it never needs dashboard credentials.
Read the token on the sensor with ``sudo sagedral-ml campaign token``.
"""

import asyncio
import logging
import threading
import time
from typing import Any, List, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException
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


class CampaignRetrainRequest(BaseModel):
    description: str = Field(default="", max_length=280)


def _status() -> dict:
    manager = get_campaign_manager()
    status = manager.status()
    status["classes"] = list(ATTACK_CLASSES)
    status["retrain_running"] = _retrain_lock.locked()
    status["lab_rows"] = manager.total_rows()
    status["lab_files"] = len(manager.dataset_files())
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


def _retrain_error_message(result: dict) -> str:
    reason = result.get("reason") or "training_failed"
    if reason == "no_campaign_data":
        return "No collected campaign data found on sensor."
    if reason == "not_enough_new_rows":
        return "Not enough new campaign rows (%s/%s)." % (
            result.get("new_rows", 0),
            result.get("required", 0),
        )
    return str(result.get("error") or reason)[:500]


def retrain_in_background(force: bool, description: str = "") -> bool:
    """Start one adaptive retrain thread; False if training is already running."""
    try:
        from sagedral_ml.api.routers.model import (
            _train_lock as dashboard_train_lock,
            _train_state as dashboard_train_state,
        )
    except Exception:  # noqa: BLE001
        dashboard_train_lock = None
        dashboard_train_state = None
    if not _retrain_lock.acquire(blocking=False):
        return False
    if dashboard_train_lock is not None and not dashboard_train_lock.acquire(blocking=False):
        _retrain_lock.release()
        return False

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    try:
        from sagedral_ml.api.websocket import ws_manager

        broadcast = ws_manager.broadcast
    except Exception:  # noqa: BLE001
        broadcast = None

    started = time.time()
    clean_desc = str(description or "").strip() or "Treinu adaptivu ho dadus kampaña rede"
    previous_state = dict(dashboard_train_state) if dashboard_train_state is not None else None
    if dashboard_train_state is not None:
        dashboard_train_state.clear()
        dashboard_train_state.update(
            state="running",
            mode="campaign",
            started_at=started,
            datasets=[],
            description=clean_desc,
        )

    def _job():
        should_broadcast = False
        try:
            config = get_config()
            result = run_adaptive_retrain(config, force=force)
            engine = global_container.ml_engine
            reloaded = False
            if result.get("trained"):
                if engine is not None:
                    reloaded = bool(engine.load_models())
                if dashboard_train_state is not None:
                    metrics = result.get("metrics") or {}
                    dashboard_train_state.update(
                        state="done",
                        mode="campaign",
                        description=clean_desc,
                        finished_at=time.time(),
                        duration_s=result.get("duration_s", round(time.time() - started, 1)),
                        reloaded=reloaded,
                        datasets=list(result.get("base_datasets") or []),
                        lab_rows=result.get("lab_rows"),
                        new_rows=result.get("new_rows"),
                        max_rows_per_class=result.get("max_rows_per_class"),
                        result={
                            "version": result.get("version"),
                            "source": result.get("source"),
                            **metrics,
                        },
                    )
                should_broadcast = True
            elif not force and result.get("reason") in ("no_campaign_data", "not_enough_new_rows"):
                if dashboard_train_state is not None and previous_state is not None:
                    dashboard_train_state.clear()
                    dashboard_train_state.update(previous_state)
            else:
                if dashboard_train_state is not None:
                    dashboard_train_state.update(
                        state="failed",
                        mode="campaign",
                        description=clean_desc,
                        finished_at=time.time(),
                        duration_s=round(time.time() - started, 1),
                        lab_rows=result.get("lab_rows"),
                        max_rows_per_class=result.get("max_rows_per_class"),
                        error=_retrain_error_message(result),
                    )
                should_broadcast = True
            logger.info("Adaptive campaign retrain: %s", result)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Adaptive campaign retrain job crashed")
            if dashboard_train_state is not None:
                dashboard_train_state.update(
                    state="failed",
                    mode="campaign",
                    description=clean_desc,
                    finished_at=time.time(),
                    duration_s=round(time.time() - started, 1),
                    error=str(exc)[:500],
                )
            should_broadcast = True
        finally:
            if dashboard_train_lock is not None:
                dashboard_train_lock.release()
            _retrain_lock.release()
            if should_broadcast and broadcast is not None and loop is not None:
                try:
                    state_now = dashboard_train_state.get("state") if dashboard_train_state else "done"
                    asyncio.run_coroutine_threadsafe(
                        broadcast("model_retrained", {"state": state_now, "mode": "campaign"}),
                        loop,
                    )
                except Exception:  # noqa: BLE001
                    logger.debug("model_retrained broadcast failed", exc_info=True)

    threading.Thread(target=_job, name="sagedral-adaptive-retrain", daemon=True).start()
    return True


@router.post("/retrain", status_code=202)
async def campaign_retrain(
    body: Optional[CampaignRetrainRequest] = Body(default=None),
    _auth_ok=Depends(_auth(admin=True)),
):
    desc = body.description if body is not None else ""
    if not retrain_in_background(force=True, description=desc):
        raise HTTPException(status_code=409, detail="A training job is already running")
    from sagedral_ml.api.routers.model import _train_state

    return {"accepted": True, **dict(_train_state)}
