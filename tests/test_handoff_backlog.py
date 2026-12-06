"""Tests for HANDOFF §6 dashboard/API features:
1. Two-section whitelist + alert-immune ignored infrastructure addresses
2. Campaign retrain logging to training status/history with description
3. Alert notification sync endpoint (monotonic IDs, closed/deleted sync, reset handling)
"""

import copy
import time
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.api.routers import model as model_router
from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.config import Config, get_config
from sagedral_ml.core.container import global_container
from sagedral_ml.data import campaign as campaign_mod
from sagedral_ml.data.campaign import CampaignManager
from sagedral_ml.database import crud
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection
from sagedral_ml.detection.behavior import BehaviorTracker
from sagedral_ml.detection.decision_engine import DecisionEngine
from sagedral_ml.detection.ml_engine import MLResult
from sagedral_ml.detection.signature_engine import SignatureResult
from sagedral_ml.ips.response import IPSModule


def _reset_limits():
    getattr(limiter, "reset", lambda: None)()


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    manager = CampaignManager(str(tmp_path / "campaign"), token="lab-secret")
    monkeypatch.setattr(campaign_mod, "_manager", manager)
    monkeypatch.setattr(model_router, "_datasets_root", lambda: str(tmp_path / "uploads"))
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    _reset_limits()
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as http:
        yield http


@pytest_asyncio.fixture
async def admin(client):
    _reset_limits()
    r = await client.post("/api/v1/auth/login", data={"username": "admin", "password": "testadmin123"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_config_validates_ignored_addresses():
    base = copy.deepcopy(get_config().to_dict())
    bad = copy.deepcopy(base)
    bad["ips"]["ignored_addresses"] = ["10.10.10.2", "not-an-ip"]
    errors = Config(bad).validate()
    assert any("ips.ignored_addresses" in e for e in errors)

    bad_type = copy.deepcopy(base)
    bad_type["ips"]["ignored_addresses"] = "10.10.10.2"
    assert any("ips.ignored_addresses must be a list" in e for e in Config(bad_type).validate())


@pytest.mark.asyncio
async def test_ignored_addresses_crud_live_reload_and_unblock(client, admin):
    prev_dec = global_container.decision_engine
    prev_ips = global_container.ips_module
    prev_pipe = global_container.pipeline

    decision = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    decision._broadcast_ignored = {"192.168.88.255"}
    decision.set_ignored_addresses([])
    ips = IPSModule(enabled=True)
    ips.backend = "mock"
    behavior = BehaviorTracker(port_scan_distinct_ports=3)
    pipeline = SimpleNamespace(apply_config=lambda cfg: None, behavior=behavior, refresh_blocked_cache=lambda: None)

    global_container.decision_engine = decision
    global_container.ips_module = ips
    global_container.pipeline = pipeline

    router_ip = "10.10.10.2"
    cidr_net = "10.77.0.0/24"
    try:
        async with db_connection.AsyncSessionLocal() as db:
            await crud.block_ip_db(db, router_ip, reason="false positive")

        _reset_limits()
        add_res = await client.post(
            "/api/v1/ignored-addresses",
            json={"ip": router_ip, "note": "Router MikroTik"},
            headers=admin,
        )
        assert add_res.status_code == 200, add_res.text
        assert "Unblocked" in add_res.json()["message"]

        # Duplicate & invalid rejected
        assert (await client.post("/api/v1/ignored-addresses", json={"ip": router_ip}, headers=admin)).status_code == 409
        assert (await client.post("/api/v1/ignored-addresses", json={"ip": "invalid-ip"}, headers=admin)).status_code == 400

        # CIDR support
        assert (await client.post("/api/v1/ignored-addresses", json={"ip": cidr_net, "note": "Mgmt subnet"}, headers=admin)).status_code == 200

        listed = (await client.get("/api/v1/ignored-addresses", headers=admin)).json()
        assert {"ip": router_ip, "note": "Router MikroTik"} in listed["data"]
        assert {"ip": cidr_net, "note": "Mgmt subnet"} in listed["data"]

        # Live engines suppress alerts and blocks for both exact IP and CIDR
        sig = SignatureResult(matched=True, matched_rules=["SIG-001"], max_severity="HIGH", signature_score=0.9)
        ml = MLResult(anomaly_score=0.95, is_anomaly=True, attack_class="DDoS")
        assert decision.decide(sig, ml, src_ip=router_ip).action == "ALLOW"
        assert decision.decide(sig, ml, src_ip="203.0.113.5", dst_ip=router_ip).action == "ALLOW"
        assert decision.decide(sig, ml, src_ip="10.77.0.42").action == "ALLOW"
        assert behavior._is_ignored_source(router_ip) is True
        assert behavior._is_ignored_source("10.77.0.42") is True
        assert ips.is_whitelisted(router_ip) is True

        # Removing an entry updates live engines immediately while keeping broadcast ignores
        assert (await client.delete(f"/api/v1/ignored-addresses/{router_ip}", headers=admin)).status_code == 200
        assert (await client.delete(f"/api/v1/ignored-addresses/{cidr_net}", headers=admin)).status_code == 200
        assert (await client.delete(f"/api/v1/ignored-addresses/{router_ip}", headers=admin)).status_code == 404

        assert decision.is_ignored(router_ip) is False
        assert decision.is_ignored("192.168.88.255") is True
        assert behavior._is_ignored_source(router_ip) is False
    finally:
        cfg = get_config()
        cfg._data.get("ips", {})["ignored_addresses"] = []
        cfg._data.get("ips", {})["ignored_notes"] = {}
        cfg.save()
        global_container.decision_engine = prev_dec
        global_container.ips_module = prev_ips
        global_container.pipeline = prev_pipe


@pytest.mark.asyncio
async def test_campaign_retrain_logs_description_and_status(client, admin, monkeypatch):
    status_before = (await client.get("/api/v1/campaign/status", headers=admin)).json()
    assert "lab_rows" in status_before and "lab_files" in status_before

    # Scheduler no-op (force=False with no campaign data) must not overwrite training history
    model_router._train_state.clear()
    model_router._train_state.update(state="done", description="Previous run")
    from sagedral_ml.api.routers import campaign as campaign_router

    assert campaign_router.retrain_in_background(force=False) is True
    for _ in range(50):
        if not campaign_router._retrain_lock.locked():
            break
        time.sleep(0.02)
    assert model_router._train_state.get("description") == "Previous run"

    # Manual retrain via API logs description + metrics into /model/train/status
    def fake_adaptive_retrain(_cfg, force=False):
        return {
            "trained": True,
            "version": "1.0.1733509999-adaptive",
            "source": "cicids2017",
            "metrics": {
                "anomaly_accuracy": 0.96,
                "anomaly_f1": 0.94,
                "anomaly_false_positive_rate": 0.02,
                "classifier_accuracy": 0.91,
            },
            "lab_rows": 2400,
            "new_rows": 2400,
            "base_datasets": ["MachineLearningCVE"],
            "max_rows_per_class": 100000,
            "duration_s": 4.2,
        }

    monkeypatch.setattr(campaign_router, "run_adaptive_retrain", fake_adaptive_retrain)
    prev_engine = global_container.ml_engine
    global_container.ml_engine = SimpleNamespace(load_models=lambda: True, version="1.0.1733509999-adaptive", model_source="cicids2017")
    try:
        res = await client.post(
            "/api/v1/campaign/retrain",
            json={"description": "Retrain adaptif kampanye minggu 1"},
            headers=admin,
        )
        assert res.status_code == 202
        for _ in range(100):
            st = (await client.get("/api/v1/model/train/status", headers=admin)).json()
            if st["state"] != "running":
                break
            time.sleep(0.02)
        assert st["state"] == "done"
        assert st["mode"] == "campaign"
        assert st["description"] == "Retrain adaptif kampanye minggu 1"
        assert st["reloaded"] is True
        assert st["lab_rows"] == 2400
        assert st["result"]["version"] == "1.0.1733509999-adaptive"
        assert st["result"]["anomaly_false_positive_rate"] == 0.02
    finally:
        global_container.ml_engine = prev_engine


@pytest.mark.asyncio
async def test_alert_notifications_syncs_unread_closed_and_reset(client, admin):
    now = time.time()
    old_id = str(uuid.uuid4())
    open_1 = str(uuid.uuid4())
    open_2 = str(uuid.uuid4())
    async with db_connection.AsyncSessionLocal() as db:
        # Older than 24h -> excluded on initial seed
        await crud.create_alert(db, {
            "alert_id": old_id, "timestamp": now - 3 * 86400, "src_ip": "203.0.113.10",
            "dst_ip": "192.168.20.50", "final_score": 0.8, "action_taken": "ALERTED",
            "attack_type": "PortScan", "severity": "MEDIUM",
        })
        a1 = await crud.create_alert(db, {
            "alert_id": open_1, "timestamp": now - 60, "src_ip": "203.0.113.11",
            "dst_ip": "192.168.20.50", "final_score": 0.85, "action_taken": "ALERTED",
            "attack_type": "PortScan", "severity": "HIGH",
        })
        a2 = await crud.create_alert(db, {
            "alert_id": open_2, "timestamp": now - 30, "src_ip": "203.0.113.12",
            "dst_ip": "192.168.20.50", "final_score": 0.9, "action_taken": "BLOCKED",
            "attack_type": "DDoS", "severity": "CRITICAL",
        })

    # Initial sync (no after_id): counts open alerts within 24h on server clock
    init_sync = (await client.get("/api/v1/alerts/notifications", headers=admin)).json()
    assert init_sync["max_id"] >= a2.id
    assert open_1 in init_sync["unread_ids"] and open_2 in init_sync["unread_ids"]
    assert old_id not in init_sync["unread_ids"]

    # Sync from just before a1: exact count is 2
    baseline = a1.id - 1
    mid = (await client.get("/api/v1/alerts/notifications", params={"after_id": baseline}, headers=admin)).json()
    assert mid["unread_count"] == 2

    # Closing one alert immediately drops unread_count to 1
    assert (await client.post(f"/api/v1/alerts/{open_1}/close", headers=admin)).status_code == 200
    after_close = (await client.get("/api/v1/alerts/notifications", params={"after_id": baseline}, headers=admin)).json()
    assert after_close["unread_count"] == 1
    assert open_1 not in after_close["unread_ids"]

    # Marking up to max_id drops unread_count to 0
    seen_all = (await client.get("/api/v1/alerts/notifications", params={"after_id": init_sync["max_id"]}, headers=admin)).json()
    assert seen_all["unread_count"] == 0

    # Stale after_id higher than DB max_id (e.g. after DB reset) clamps to 0
    clamped = (await client.get("/api/v1/alerts/notifications", params={"after_id": init_sync["max_id"] + 99999}, headers=admin)).json()
    assert clamped["after_id"] == 0
