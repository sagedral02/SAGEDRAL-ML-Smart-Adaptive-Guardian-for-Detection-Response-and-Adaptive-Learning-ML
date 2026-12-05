"""Route-level tests for alerts, blocking/whitelist, rules, enterprise extras,
system endpoints, WebSocket auth and API background tasks."""

import asyncio
import time
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api import main as api_main
from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.core.container import global_container
from sagedral_ml.database import crud
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection
from sagedral_ml.ips.response import IPSModule


def _reset_limits():
    getattr(limiter, "reset", lambda: None)()


@pytest_asyncio.fixture
async def client():
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    _reset_limits()
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as http:
        yield http


@pytest_asyncio.fixture
async def admin(client):
    _reset_limits()
    response = await client.post("/api/v1/auth/login", data={"username": "admin", "password": "testadmin123"})
    return {"Authorization": "Bearer " + response.json()["access_token"]}


@pytest.fixture
def mock_ips():
    previous = global_container.ips_module
    module = IPSModule(enabled=True, protected_networks=["192.168.88.20"])
    module.backend = "mock"
    global_container.ips_module = module
    yield module
    global_container.ips_module = previous


async def _alert(**overrides):
    data = {
        "alert_id": str(uuid.uuid4()), "timestamp": time.time(), "src_ip": "203.0.113.7",
        "dst_ip": "192.168.88.20", "final_score": 0.8, "action_taken": "ALERTED",
        "attack_type": "PortScan", "severity": "HIGH", "feature_vector": {"duration": 1.0},
    }
    data.update(overrides)
    async with db_connection.AsyncSessionLocal() as db:
        await crud.create_alert(db, data)
    return data["alert_id"]


@pytest.mark.asyncio
async def test_alert_lifecycle(client, admin):
    alert_id = await _alert()
    listed = await client.get("/api/v1/alerts", params={"severity": "HIGH", "src_ip": "203.0.113.7", "attack_type": "Port"}, headers=admin)
    assert any(row["alert_id"] == alert_id for row in listed.json()["data"])
    csv = await client.get("/api/v1/alerts/export.csv", params={"src_ip": "203.0.113.7"}, headers=admin)
    assert csv.status_code == 200 and "alert_id" in csv.text.splitlines()[0]
    feedback = await client.post(f"/api/v1/alerts/{alert_id}/feedback", json={"label": "FALSE_POSITIVE"}, headers=admin)
    assert feedback.status_code == 200
    assert (await client.post("/api/v1/alerts/nope/feedback", json={"label": "UNCERTAIN"}, headers=admin)).status_code == 404
    assert (await client.post(f"/api/v1/alerts/{alert_id}/close", headers=admin)).json()["status"] == "closed"
    assert (await client.post("/api/v1/alerts/nope/close", headers=admin)).status_code == 404
    assert (await client.delete(f"/api/v1/alerts/{alert_id}", headers=admin)).status_code == 200
    assert (await client.delete(f"/api/v1/alerts/{alert_id}", headers=admin)).status_code == 404
    ids = [await _alert(), await _alert()]
    bulk = await client.post("/api/v1/alerts/bulk-delete", json={"alert_ids": ids}, headers=admin)
    assert bulk.json()["deleted"] == 2
    assert (await client.post("/api/v1/alerts/bulk-delete", json={"alert_ids": []}, headers=admin)).status_code == 422


@pytest.mark.asyncio
async def test_block_unblock_bulk_and_networks(client, admin, mock_ips):
    ip = "198.51.100.%d" % (int(time.time()) % 200 + 10)
    assert (await client.post("/api/v1/blocked-ips", json={"ip": ip, "duration_seconds": 60}, headers=admin)).status_code == 200
    blocked = (await client.get("/api/v1/blocked-ips", headers=admin)).json()["data"]
    assert any(row["ip"] == ip for row in blocked)
    assert (await client.post("/api/v1/blocked-ips", json={"ip": "192.168.88.20"}, headers=admin)).status_code == 403
    assert (await client.post("/api/v1/blocked-ips", json={"ip": "bad"}, headers=admin)).status_code == 400
    assert (await client.delete(f"/api/v1/blocked-ips/{ip}", headers=admin)).status_code == 200
    assert (await client.delete(f"/api/v1/blocked-ips/{ip}", headers=admin)).status_code == 404
    assert (await client.delete("/api/v1/blocked-ips/bad", headers=admin)).status_code == 400
    # sec17.C: released blocks disappear from the active list but stay in history
    active = (await client.get("/api/v1/blocked-ips", headers=admin)).json()["data"]
    assert not any(row["ip"] == ip for row in active)
    history = (await client.get("/api/v1/blocked-ips", params={"include_inactive": "true"}, headers=admin)).json()["data"]
    assert any(row["ip"] == ip and row["is_active"] is False for row in history)

    _reset_limits()
    bulk = await client.post("/api/v1/blocked-ips/bulk", json={"ips": ["203.0.113.50", "192.168.88.20", "x"]}, headers=admin)
    results = {row["ip"]: row["success"] for row in bulk.json()["results"]}
    assert results == {"203.0.113.50": True, "192.168.88.20": False, "x": False}
    assert (await client.post("/api/v1/blocked-ips/bulk", json={"ips": []}, headers=admin)).status_code == 422

    _reset_limits()
    net = await client.post("/api/v1/blocked-ips/networks", json={"network": "203.0.113.0/28"}, headers=admin)
    assert net.status_code == 200
    assert (await client.post("/api/v1/blocked-ips/networks", json={"network": "192.168.88.0/24"}, headers=admin)).status_code == 403
    assert (await client.post("/api/v1/blocked-ips/networks", json={"network": "203.0.113.9"}, headers=admin)).status_code == 422
    assert (await client.delete("/api/v1/blocked-ips/networks/203.0.113.0/28", headers=admin)).status_code == 200
    assert (await client.delete("/api/v1/blocked-ips/networks/203.0.113.0/28", headers=admin)).status_code == 404


@pytest.mark.asyncio
async def test_whitelist_add_list_remove(client, admin, mock_ips):
    entry = "10.%d.0.0/16" % (int(time.time()) % 200 + 20)
    _reset_limits()
    added = await client.post("/api/v1/whitelist", json={"ip": entry, "note": "lab"}, headers=admin)
    assert added.status_code == 200, added.text
    assert (await client.post("/api/v1/whitelist", json={"ip": entry}, headers=admin)).status_code == 409
    assert (await client.post("/api/v1/whitelist", json={"ip": "nonsense"}, headers=admin)).status_code == 400
    listed = (await client.get("/api/v1/whitelist", headers=admin)).json()["data"]
    assert {"ip": entry, "note": "lab"} in listed
    assert mock_ips.is_whitelisted(entry.split("/")[0])
    assert (await client.delete(f"/api/v1/whitelist/{entry}", headers=admin)).status_code == 200
    assert (await client.delete(f"/api/v1/whitelist/{entry}", headers=admin)).status_code == 404


@pytest.mark.asyncio
async def test_rules_crud(client, admin):
    rule_id = "LAB-%s" % uuid.uuid4().hex[:6]
    payload = {"rule_id": rule_id, "name": "Lab rule", "severity": "LOW", "condition_expr": "dst_port == 4444", "attack_type": "Botnet"}
    _reset_limits()
    created = await client.post("/api/v1/rules", json=payload, headers=admin)
    assert created.status_code == 201, created.text
    assert (await client.post("/api/v1/rules", json=dict(payload, rule_id="BAD-" + rule_id[4:], condition_expr="__import__('os')"), headers=admin)).status_code == 422
    assert (await client.post("/api/v1/rules", json=dict(payload, rule_id="bad id!"), headers=admin)).status_code == 422
    assert any(row["rule_id"] == rule_id for row in (await client.get("/api/v1/rules", headers=admin)).json()["data"])
    updated = await client.put(f"/api/v1/rules/{rule_id}", json={"severity": "MEDIUM", "condition_expr": "dst_port == 4445"}, headers=admin)
    assert updated.status_code == 200
    assert (await client.put("/api/v1/rules/NOPE-1", json={"severity": "LOW"}, headers=admin)).status_code == 404
    assert (await client.delete(f"/api/v1/rules/{rule_id}", headers=admin)).status_code == 200
    assert (await client.delete(f"/api/v1/rules/{rule_id}", headers=admin)).status_code == 404


@pytest.mark.asyncio
async def test_enterprise_extras(client, admin, monkeypatch):
    async with db_connection.AsyncSessionLocal() as db:
        await crud.create_system_event(db, "MODEL_DRIFT", "WARNING", "pytest", "drift", {"psi": 0.3})
    events = await client.get("/api/v1/system/events", params={"event_type": "MODEL_DRIFT"}, headers=admin)
    assert events.json()["data"]
    status = (await client.get("/api/v1/feedback/status", headers=admin)).json()
    assert set(status) == {"pending", "eligible_for_training", "total"}
    audit = await client.get("/api/v1/audit-logs", params={"action_type": "login_success"}, headers=admin)
    assert audit.json()["total"] >= 1
    previous = global_container.ml_engine
    global_container.ml_engine = None
    assert (await client.get("/api/v1/model/drift", headers=admin)).json()["available"] is False
    assert (await client.post("/api/v1/model/reload", headers=admin)).status_code == 503
    global_container.ml_engine = SimpleNamespace(load_models=lambda: True, version="9.9", get_drift_status=lambda: {"psi": 0.1})
    assert (await client.post("/api/v1/model/reload", headers=admin)).json() == {"success": True, "version": "9.9"}
    assert (await client.get("/api/v1/model/drift", headers=admin)).json()["available"] is True
    global_container.ml_engine = previous

    from sagedral_ml.adaptive import adaptive_learning_manager

    async def fake_run():
        return {"trained": False, "reason": "insufficient_feedback"}

    monkeypatch.setattr(adaptive_learning_manager, "run_once", fake_run)
    assert (await client.post("/api/v1/feedback/retrain", headers=admin)).json()["reason"] == "insufficient_feedback"
    assert (await client.post("/api/v1/ha/blocklist", json={"source_node": "x", "blocked_ips": []})).status_code == 403


@pytest.mark.asyncio
async def test_ha_blocklist_receive(client, monkeypatch, mock_ips):
    from sagedral_ml.ha import ha_sync_manager

    monkeypatch.setattr(ha_sync_manager, "enabled", lambda: True)
    monkeypatch.setattr(ha_sync_manager, "valid_secret", lambda key: key == "k" * 30)
    body = {"source_node": "peer", "blocked_ips": [
        {"ip": "203.0.113.77", "auto_unblock_at": time.time() + 60},
        {"ip": "203.0.113.64/28"},
        {"ip": "192.168.88.20"},
        {"ip": "not-ip"},
    ]}
    response = await client.post("/api/v1/ha/blocklist", json=body, headers={"X-Sagedral-HA-Key": "k" * 30})
    assert response.json() == {"success": True, "applied": 2}


@pytest.mark.asyncio
async def test_system_endpoints(client, admin):
    previous_capture, previous_engine = global_container.capture_module, global_container.ml_engine
    global_container.capture_module = SimpleNamespace(
        is_running=True,
        get_stats=lambda: {"interface": "eth1", "backend": "scapy", "is_running": True, "packets_received": 5, "packets_dropped_queue_full": 0, "kernel_drops": 0},
    )
    global_container.ml_engine = SimpleNamespace(model_loaded=True, version="1.0.0-synthetic", model_source="synthetic", is_synthetic=True)
    try:
        assert (await client.get("/api/v1/status")).json()["status"] == "running"
        details = (await client.get("/api/v1/status/details", headers=admin)).json()
        assert details["interface"] == "eth1" and details["ml_model_synthetic"] is True
        assert (await client.get("/api/v1/capture/stats", headers=admin)).json()["packets_received"] == 5
        assert (await client.get("/healthz")).status_code == 200
        assert (await client.get("/readyz")).json()["ml_model_loaded"] is True
        metrics = await client.get("/metrics")
        assert "sagedral_capture_packets_total" in metrics.text
        schema = (await client.get("/api/v1/config/schema", headers=admin)).json()
        assert "ml.anomaly_threshold" in schema["runtime"]
        global_container.capture_module.is_running = False
        assert (await client.get("/healthz")).status_code == 503
        bad = await client.get("/api/v1/alerts", params={"page": 0}, headers=admin)
        assert bad.status_code == 422 and bad.json()["errors"]
    finally:
        global_container.capture_module, global_container.ml_engine = previous_capture, previous_engine


@pytest.mark.asyncio
async def test_config_update_applies_runtime_and_rejects_invalid(client, admin):
    _reset_limits()
    bad = await client.put("/api/v1/config", json={"config": {"decision": {"alert_threshold": 0.9, "block_threshold": 0.5}}}, headers=admin)
    assert bad.status_code == 422
    _reset_limits()
    ok = await client.put("/api/v1/config", json={"config": {"ml": {"min_packets": 4}}}, headers=admin)
    assert ok.status_code == 200 and ok.json()["requires_restart"] == []
    _reset_limits()
    await client.put("/api/v1/config", json={"config": {"ml": {"min_packets": 3}}}, headers=admin)


class FakeWebSocket:
    """Minimal stand-in for starlette's WebSocket used by the endpoint."""

    def __init__(self, token=None, incoming=()):
        self.query_params = {"token": token} if token else {}
        self.incoming = list(incoming)
        self.sent = []
        self.closed = None
        self.accepted = False

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000):
        self.closed = code

    async def receive_text(self):
        from starlette.websockets import WebSocketDisconnect

        if not self.incoming:
            raise WebSocketDisconnect(1000)
        return self.incoming.pop(0)

    async def send_text(self, text):
        self.sent.append(text)

    async def send_json(self, data):
        import json

        self.sent.append(json.dumps(data))


@pytest.mark.asyncio
async def test_websocket_auth_and_messages():
    import json
    from sagedral_ml.auth.security import create_access_token

    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
        user = await crud.get_user_by_username(db, "admin")
    endpoint = next(route.endpoint for route in create_app().routes if getattr(route, "path", "") == "/ws/alerts")

    anonymous = FakeWebSocket()
    await endpoint(anonymous)
    assert anonymous.closed == 1008 and not anonymous.accepted

    stale = FakeWebSocket(create_access_token(user.id, user.username, user.role, token_version=int(user.token_version or 0) + 5))
    await endpoint(stale)
    assert stale.closed == 1008

    good = FakeWebSocket(
        create_access_token(user.id, user.username, user.role, token_version=int(user.token_version or 0)),
        incoming=[
            '{"action": "ping"}',
            json.dumps({"action": "subscribe", "topic": "alerts:high"}),
            json.dumps({"action": "unsubscribe", "topic": "alerts:high"}),
            "not json",
        ],
    )
    await endpoint(good)
    assert good.accepted and good.closed is None
    replies = [json.loads(text) for text in good.sent if text.startswith("{")]
    events = [reply["event"] for reply in replies]
    assert "pong" in events
    subscribed = [reply["data"]["topics"] for reply in replies if reply["event"] == "subscribed"]
    assert subscribed[-2:] == [["alerts:high"], ["*"]]


def _single_iteration_sleep(monkeypatch):
    """Let a background loop run its body once, then cancel it."""
    calls = {"n": 0}
    real_sleep = asyncio.sleep

    async def fake_sleep(seconds):
        calls["n"] += 1
        if calls["n"] > 1:
            raise asyncio.CancelledError()
        await real_sleep(0)

    monkeypatch.setattr(api_main.asyncio, "sleep", fake_sleep)
    return calls


@pytest.mark.asyncio
async def test_auto_unblock_task_releases_expired(monkeypatch, mock_ips):
    await init_db()
    ip = "203.0.113.%d" % (int(time.time()) % 50 + 150)
    async with db_connection.AsyncSessionLocal() as db:
        await crud.block_ip_db(db, ip, duration_seconds=1)
        row = await crud.get_expired_blocked_ips(db, now=time.time() + 10)
    assert any(r.ip == ip for r in row)
    monkeypatch.setattr(crud.time, "time", lambda: 9e12)
    _single_iteration_sleep(monkeypatch)
    await api_main.auto_unblock_background_task()
    monkeypatch.undo()
    async with db_connection.AsyncSessionLocal() as db:
        assert not await crud.is_ip_blocked_db(db, ip)


@pytest.mark.asyncio
async def test_maintenance_tasks_run_once(monkeypatch):
    await init_db()
    _single_iteration_sleep(monkeypatch)
    await api_main.retention_cleanup_background_task()

    from sagedral_ml.database import backup as backup_mod

    monkeypatch.setattr(backup_mod.DatabaseBackupManager, "run_full_backup", lambda self: "/tmp/x.db.gz")
    _single_iteration_sleep(monkeypatch)
    await api_main.backup_background_task()

    previous = global_container.ml_engine
    global_container.ml_engine = SimpleNamespace(get_drift_status=lambda threshold: {"detected": True, "psi": 0.5})
    try:
        _single_iteration_sleep(monkeypatch)
        await api_main.drift_monitor_background_task()
    finally:
        global_container.ml_engine = previous

    from sagedral_ml.adaptive import adaptive_learning_manager

    async def trained():
        return {"trained": True}

    monkeypatch.setattr(adaptive_learning_manager, "run_once", trained)
    _single_iteration_sleep(monkeypatch)
    await api_main.adaptive_learning_background_task()

    from sagedral_ml.ha import ha_sync_manager

    async def synced():
        return {"succeeded": 1}

    monkeypatch.setattr(ha_sync_manager, "enabled", lambda: True)
    monkeypatch.setattr(ha_sync_manager, "sync_once", synced)
    _single_iteration_sleep(monkeypatch)
    await api_main.ha_sync_background_task()


@pytest.mark.asyncio
async def test_whitelist_add_releases_existing_block(client, admin, mock_ips):
    ip = "192.168.%d.220" % (int(time.time()) % 50 + 150)
    async with db_connection.AsyncSessionLocal() as db:
        await crud.block_ip_db(db, ip, reason="false positive")
    _reset_limits()
    added = await client.post("/api/v1/whitelist", json={"ip": ip, "note": "attacker lab"}, headers=admin)
    assert added.status_code == 200, added.text
    assert "Unblocked: " + ip in added.json()["message"]
    async with db_connection.AsyncSessionLocal() as db:
        assert ip not in {row.ip for row in await crud.get_active_blocked_ips(db)}
    await client.delete(f"/api/v1/whitelist/{ip}", headers=admin)
