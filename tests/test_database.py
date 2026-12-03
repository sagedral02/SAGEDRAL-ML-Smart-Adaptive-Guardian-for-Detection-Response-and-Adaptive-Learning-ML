"""
Unit tests for async database CRUD operations.
"""

import pytest
import pytest_asyncio
import time
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker

from sagedral_ml.database.connection import Base
from sagedral_ml.database import crud


@pytest_asyncio.fixture
async def async_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async_session_factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session_factory() as session:
        yield session

    await engine.dispose()


@pytest.mark.asyncio
async def test_create_and_get_alerts(async_session):
    alert_data = {
        "alert_id": "test-uuid-1",
        "timestamp": time.time(),
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "src_port": 12345,
        "dst_port": 80,
        "protocol": "TCP",
        "attack_type": "DDoS",
        "severity": "HIGH",
        "final_score": 0.85,
        "action_taken": "BLOCKED",
        "signature_matched": ["SIG-001"],
        "ml_anomaly_score": 0.9,
        "flow_duration": 1.5,
        "total_bytes": 3000,
    }

    created = await crud.create_alert(async_session, alert_data)
    assert created.alert_id == "test-uuid-1"

    alerts, total = await crud.get_alerts(async_session, page=1, limit=10)
    assert total == 1
    assert alerts[0].src_ip == "192.168.1.100"


@pytest.mark.asyncio
async def test_get_alerts_filters_status_and_action(async_session):
    base = {
        "timestamp": time.time(),
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "protocol": "TCP",
        "attack_type": "PortScan",
        "severity": "HIGH",
        "final_score": 0.8,
        "signature_matched": [],
    }
    await crud.create_alert(async_session, {**base, "alert_id": "f-1", "action_taken": "BLOCKED"})
    await crud.create_alert(async_session, {**base, "alert_id": "f-2", "action_taken": "ALERTED"})
    await crud.create_alert(async_session, {**base, "alert_id": "f-3", "action_taken": "ALERTED"})
    assert await crud.close_alert(async_session, "f-3")

    blocked, total = await crud.get_alerts(async_session, action_taken="blocked")
    assert total == 1 and blocked[0].alert_id == "f-1"

    open_alerted, total = await crud.get_alerts(async_session, status="open", action_taken="ALERTED")
    assert total == 1 and open_alerted[0].alert_id == "f-2"

    closed, total = await crud.get_alerts(async_session, status="closed")
    assert total == 1 and closed[0].alert_id == "f-3"


@pytest.mark.asyncio
async def test_alert_evidence_round_trip(async_session):
    """ML class/confidence, sub-scores and the feature vector survive a reload."""
    await crud.create_alert(async_session, {
        "alert_id": "ev-1", "timestamp": time.time(), "src_ip": "192.168.88.245",
        "dst_ip": "192.168.20.50", "dst_port": 80, "protocol": "TCP",
        "attack_type": "WebAttack", "severity": "HIGH", "final_score": 0.62,
        "action_taken": "ALERTED", "signature_matched": ["L7-SQLI-001"],
        "ml_anomaly_score": 0.41, "feature_vector": {"total_fwd_packets": 6, "syn_flag_count": 1},
        "ml_attack_class": "WebAttack", "ml_confidence": 0.88, "ml_model_version": "1.0.x",
        "signature_score": 0.75, "behavioral": False,
    })
    alerts, _ = await crud.get_alerts(async_session)
    row = alerts[0].to_dict()
    assert row["feature_vector"] == {"total_fwd_packets": 6, "syn_flag_count": 1}
    assert row["ml_attack_class"] == "WebAttack"
    assert row["ml_confidence"] == 0.88
    assert row["ml_model_version"] == "1.0.x"
    assert row["signature_score"] == 0.75
    assert row["behavioral"] is False

    # Rows written before the evidence columns existed stay readable.
    await crud.create_alert(async_session, {
        "alert_id": "ev-old", "src_ip": "10.0.0.9", "dst_ip": "10.0.0.1",
        "final_score": 0.5, "action_taken": "ALERTED",
    })
    old = (await crud.get_alert_by_alert_id(async_session, "ev-old")).to_dict()
    assert old["feature_vector"] is None and old["behavioral"] is None and old["ml_attack_class"] is None


@pytest.mark.asyncio
async def test_block_and_unblock_ip_db(async_session):
    blocked = await crud.block_ip_db(async_session, ip="10.0.0.55", reason="Test block", duration_seconds=60)
    assert blocked.ip == "10.0.0.55"
    assert blocked.is_active == 1

    is_blocked = await crud.is_ip_blocked_db(async_session, "10.0.0.55")
    assert is_blocked is True

    unblocked = await crud.unblock_ip_db(async_session, "10.0.0.55")
    assert unblocked is True

    is_blocked_after = await crud.is_ip_blocked_db(async_session, "10.0.0.55")
    assert is_blocked_after is False
