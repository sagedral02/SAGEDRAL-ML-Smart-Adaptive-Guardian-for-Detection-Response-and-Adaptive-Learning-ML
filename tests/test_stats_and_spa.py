"""Dashboard summary statistics and SPA deep-link serving."""

import time
import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.database import crud
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection


@pytest_asyncio.fixture
async def client():
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    getattr(limiter, "reset", lambda: None)()
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as http:
        yield http


@pytest.mark.asyncio
async def test_summary_counts_window_categories_and_sources(client):
    login = await client.post("/api/v1/auth/login", data={"username": "admin", "password": "testadmin123"})
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    before = (await client.get("/api/v1/stats/summary", headers=headers)).json()
    source = "203.0.113.%d" % (int(time.time()) % 200 + 20)
    async with db_connection.AsyncSessionLocal() as db:
        for index, (attack, action, severity) in enumerate(
            [("PortScan", "BLOCKED", "HIGH"), ("PortScan", "ALERTED", "MEDIUM"), ("DDoS", "BLOCKED", "CRITICAL")]
        ):
            await crud.create_alert(db, {
                "alert_id": str(uuid.uuid4()), "timestamp": time.time() - index, "src_ip": source,
                "dst_ip": "192.168.88.20", "final_score": 0.8, "action_taken": action,
                "attack_type": attack, "severity": severity,
            })
        await crud.create_alert(db, {
            "alert_id": str(uuid.uuid4()), "timestamp": time.time() - 3 * 86400, "src_ip": source,
            "dst_ip": "192.168.88.20", "final_score": 0.8, "action_taken": "ALERTED",
            "attack_type": "Botnet", "severity": "LOW",
        })
    response = await client.get("/api/v1/stats/summary", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["alerts_total"] - before["alerts_total"] == 3
    assert data["alerts_blocked"] - before["alerts_blocked"] == 2
    assert data["by_severity"]["CRITICAL"] - before["by_severity"]["CRITICAL"] == 1
    categories = {row["attack_type"]: row["count"] for row in data["by_category"]}
    assert categories.get("PortScan", 0) >= 2
    assert any(row["src_ip"] == source for row in data["top_sources"])
    assert len(data["timeline"]) >= 23
    assert sum(point["count"] for point in data["timeline"]) == data["alerts_total"]
    assert (await client.get("/api/v1/stats/summary")).status_code == 401


@pytest.mark.asyncio
async def test_spa_deep_links_return_index(client, tmp_path, monkeypatch):
    import os
    from sagedral_ml.api import main as api_main

    static = os.path.join(os.path.dirname(api_main.__file__), "..", "static")
    if not os.path.exists(os.path.join(static, "index.html")):
        pytest.skip("dashboard bundle not built")
    deep = await client.get("/users")
    assert deep.status_code == 200 and "<div id=\"root\">" in deep.text
    missing_asset = await client.get("/assets/does-not-exist.js")
    assert missing_asset.status_code == 404
    api_missing = await client.get("/api/v1/nope")
    assert api_missing.status_code == 404
