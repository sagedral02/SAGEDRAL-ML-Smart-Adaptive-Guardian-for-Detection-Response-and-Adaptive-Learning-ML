"""Aggregated dashboard statistics computed in the database."""

import time
from typing import Any, Dict

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sagedral_ml.api.auth import get_current_user
from sagedral_ml.database.connection import get_db
from sagedral_ml.database.models import AlertModel, BlockedIPModel

router = APIRouter(prefix="/api/v1/stats", tags=["Statistics"])


@router.get("/summary", dependencies=[Depends(get_current_user)])
async def get_summary(
    hours: int = Query(24, ge=1, le=720),
    top: int = Query(5, ge=1, le=20),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> Dict[str, Any]:
    now = time.time()
    since = now - hours * 3600
    window = AlertModel.timestamp >= since

    total = (await db.execute(select(func.count(AlertModel.id)).where(window))).scalar() or 0
    blocked_alerts = (
        await db.execute(
            select(func.count(AlertModel.id)).where(window, AlertModel.action_taken == "BLOCKED")
        )
    ).scalar() or 0
    open_alerts = (
        await db.execute(
            select(func.count(AlertModel.id)).where(window, AlertModel.status == "open")
        )
    ).scalar() or 0

    severity_rows = await db.execute(
        select(AlertModel.severity, func.count(AlertModel.id)).where(window).group_by(AlertModel.severity)
    )
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for severity, count in severity_rows.all():
        by_severity[str(severity or "LOW").upper()] = int(count)

    category_rows = await db.execute(
        select(AlertModel.attack_type, func.count(AlertModel.id))
        .where(window)
        .group_by(AlertModel.attack_type)
        .order_by(func.count(AlertModel.id).desc())
    )
    by_category = [
        {"attack_type": attack_type or "Unknown", "count": int(count)}
        for attack_type, count in category_rows.all()
    ]

    source_rows = await db.execute(
        select(AlertModel.src_ip, func.count(AlertModel.id), func.max(AlertModel.timestamp))
        .where(window)
        .group_by(AlertModel.src_ip)
        .order_by(func.count(AlertModel.id).desc())
        .limit(top)
    )
    top_sources = [
        {"src_ip": ip, "count": int(count), "last_seen": last}
        for ip, count, last in source_rows.all()
    ]

    bucket_seconds = 3600 if hours <= 48 else 86400
    bucket = func.cast(AlertModel.timestamp / bucket_seconds, AlertModel.id.type)
    timeline_rows = await db.execute(
        select(bucket, func.count(AlertModel.id)).where(window).group_by(bucket).order_by(bucket)
    )
    counts = {int(key): int(count) for key, count in timeline_rows.all()}
    first = int(since // bucket_seconds) + 1
    last = int(now // bucket_seconds)
    timeline = [
        {"timestamp": index * bucket_seconds, "count": counts.get(index, 0)}
        for index in range(first, last + 1)
    ]

    blocked_active = (
        await db.execute(select(func.count(BlockedIPModel.id)).where(BlockedIPModel.is_active == 1))
    ).scalar() or 0
    last_alert = (await db.execute(select(func.max(AlertModel.timestamp)))).scalar()

    return {
        "window_hours": hours,
        "generated_at": now,
        "alerts_total": int(total),
        "alerts_blocked": int(blocked_alerts),
        "alerts_open": int(open_alerts),
        "by_severity": by_severity,
        "by_category": by_category,
        "top_sources": top_sources,
        "timeline": timeline,
        "timeline_bucket_seconds": bucket_seconds,
        "blocked_active": int(blocked_active),
        "last_alert_at": last_alert,
    }
