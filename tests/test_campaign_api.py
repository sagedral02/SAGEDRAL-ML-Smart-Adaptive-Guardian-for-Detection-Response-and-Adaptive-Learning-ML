"""Training campaign API: token / admin auth, lifecycle, label windows."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.data import campaign as campaign_mod
from sagedral_ml.data.campaign import CampaignManager
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    manager = CampaignManager(str(tmp_path / "campaign"), token="lab-secret")
    monkeypatch.setattr(campaign_mod, "_manager", manager)
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    getattr(limiter, "reset", lambda: None)()
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as http:
        yield http


TOKEN = {"X-Campaign-Token": "lab-secret"}


@pytest.mark.asyncio
async def test_auth_required_and_bad_token(client):
    assert (await client.get("/api/v1/campaign/status")).status_code == 401
    assert (await client.post("/api/v1/campaign/start", json={"duration_seconds": 600},
                              headers={"X-Campaign-Token": "nope"})).status_code == 401


@pytest.mark.asyncio
async def test_lifecycle_with_token(client):
    r = await client.post("/api/v1/campaign/start", json={"name": "1 minggu", "duration_seconds": 7 * 86400}, headers=TOKEN)
    assert r.status_code == 200 and r.json()["active"] is True
    assert len(r.json()["classes"]) == 9
    assert (await client.post("/api/v1/campaign/start", json={"duration_seconds": 600}, headers=TOKEN)).status_code == 409
    w = await client.post("/api/v1/campaign/windows", headers=TOKEN, json={
        "label": "Botnet", "src_ips": ["192.168.88.10"], "target": "192.168.20.50", "max_seconds": 120, "scenario": "S8"})
    assert w.status_code == 200 and w.json()["label"] == "Botnet"
    bad = await client.post("/api/v1/campaign/windows", headers=TOKEN, json={"label": "NORMAL", "src_ips": ["192.168.88.10"]})
    assert bad.status_code == 400
    status = (await client.get("/api/v1/campaign/status", headers=TOKEN)).json()
    assert status["campaign"]["open_windows"][0]["scenario"] == "S8"
    closed = await client.post(f"/api/v1/campaign/windows/{w.json()['id']}/close", headers=TOKEN)
    assert closed.status_code == 200 and closed.json()["closed_at"] is not None
    assert (await client.post("/api/v1/campaign/windows/nope/close", headers=TOKEN)).status_code == 404
    stopped = await client.post("/api/v1/campaign/stop", headers=TOKEN)
    assert stopped.json()["active"] is False


@pytest.mark.asyncio
async def test_admin_jwt_can_read_status(client):
    getattr(limiter, "reset", lambda: None)()
    login = await client.post("/api/v1/auth/login", data={"username": "admin", "password": "testadmin123"})
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    r = await client.get("/api/v1/campaign/status", headers=headers)
    assert r.status_code == 200 and r.json()["active"] is False


@pytest.mark.asyncio
async def test_start_releases_lab_blocks_but_keeps_public(client):
    from sagedral_ml.database import crud

    async with db_connection.AsyncSessionLocal() as db:
        await crud.block_ip_db(db, "192.168.88.220", reason="FP")
        await crud.block_ip_db(db, "203.0.113.77", reason="spoofed scan")
    r = await client.post("/api/v1/campaign/start", json={"duration_seconds": 600}, headers=TOKEN)
    assert r.status_code == 200
    assert r.json()["released_blocks"] == ["192.168.88.220"]
    async with db_connection.AsyncSessionLocal() as db:
        active = {row.ip for row in await crud.get_active_blocked_ips(db)}
    assert "192.168.88.220" not in active and "203.0.113.77" in active
