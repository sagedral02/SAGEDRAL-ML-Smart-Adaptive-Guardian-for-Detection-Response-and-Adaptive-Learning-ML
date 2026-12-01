"""Tests for the training-dataset upload / list / delete / train endpoints (peskiza.md sec17.J)."""

import io
import time
import zipfile
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.api.routers import model as model_router
from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.core.container import global_container
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest_asyncio.fixture
async def client(tmp_path, monkeypatch):
    monkeypatch.setattr(model_router, "_datasets_root", lambda: str(tmp_path / "uploads"))
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    getattr(limiter, "reset", lambda: None)()
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as http:
        yield http


@pytest_asyncio.fixture
async def admin(client):
    getattr(limiter, "reset", lambda: None)()
    r = await client.post("/api/v1/auth/login", data={"username": "admin", "password": "testadmin123"})
    return {"Authorization": "Bearer " + r.json()["access_token"]}


async def _upload(client, admin, name, payload):
    return await client.post("/api/v1/model/datasets/upload", headers=admin,
                             files={"file": (name, payload, "application/zip")})


@pytest.mark.asyncio
async def test_requires_auth(client):
    assert (await client.get("/api/v1/model/datasets")).status_code == 401
    assert (await client.post("/api/v1/model/train", json={})).status_code == 401


@pytest.mark.asyncio
async def test_upload_list_delete_roundtrip(client, admin):
    payload = _zip({"day/a.csv": "Label\nBENIGN\n", "readme.txt": "ignored"})
    r = await _upload(client, admin, "topup 2018.zip", payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "topup_2018" and body["files"] == ["a.csv"]

    assert (await _upload(client, admin, "topup 2018.zip", payload)).status_code == 409
    listed = (await client.get("/api/v1/model/datasets", headers=admin)).json()["datasets"]
    assert [d["name"] for d in listed] == ["topup_2018"]

    assert (await client.delete("/api/v1/model/datasets/topup_2018", headers=admin)).status_code == 200
    assert (await client.delete("/api/v1/model/datasets/topup_2018", headers=admin)).status_code == 404
    assert (await client.get("/api/v1/model/datasets", headers=admin)).json()["datasets"] == []


@pytest.mark.asyncio
async def test_upload_rejects_bad_input(client, admin):
    assert (await _upload(client, admin, "x.txt", b"hi")).status_code == 400
    assert (await _upload(client, admin, "x.zip", b"not a zip")).status_code == 400
    assert (await _upload(client, admin, "x.zip", _zip({"a.txt": "no csv"}))).status_code == 400
    assert (await client.get("/api/v1/model/datasets", headers=admin)).json()["datasets"] == []


@pytest.mark.asyncio
async def test_zip_slip_is_flattened(client, admin, tmp_path):
    r = await _upload(client, admin, "evil.zip", _zip({"../../escape.csv": "Label\nBENIGN\n"}))
    assert r.status_code == 200
    assert r.json()["files"] == ["escape.csv"]
    assert not (tmp_path / "escape.csv").exists()


@pytest.mark.asyncio
async def test_extract_size_limit(client, admin, monkeypatch):
    monkeypatch.setattr(model_router, "_limit_mb", lambda key, default: 1 if key == "max_extract_mb" else default)
    big = _zip({"big.csv": "a" * (2 * 1024 * 1024)})
    assert (await _upload(client, admin, "big.zip", big)).status_code == 413
    assert (await client.get("/api/v1/model/datasets", headers=admin)).json()["datasets"] == []


@pytest.mark.asyncio
async def test_invalid_dataset_name_rejected(client, admin):
    assert (await client.delete("/api/v1/model/datasets/bad%20name", headers=admin)).status_code == 400
    r = await client.post("/api/v1/model/train", headers=admin, json={"datasets": ["../x"]})
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_train_runs_in_background_and_reloads(client, admin, monkeypatch):
    await _upload(client, admin, "d1.zip", _zip({"a.csv": "Label\nBENIGN\n"}))
    calls = {}

    def fake_train(dataset_path, output_dir, max_rows_per_class=100000, **kw):
        calls.update(path=dataset_path, rows=max_rows_per_class)
        return {"version": "t-1"}

    monkeypatch.setattr("sagedral_ml.scripts.train_model.train_models", fake_train)
    previous = global_container.ml_engine
    global_container.ml_engine = SimpleNamespace(load_models=lambda: True, version="t-1")
    try:
        r = await client.post("/api/v1/model/train", headers=admin,
                              json={"datasets": ["d1"], "include_base": False, "max_rows_per_class": 5000})
        assert r.status_code == 202
        for _ in range(100):
            status = (await client.get("/api/v1/model/train/status", headers=admin)).json()
            if status["state"] != "running":
                break
            time.sleep(0.05)
        assert status["state"] == "done" and status["reloaded"] is True
        assert calls["rows"] == 5000 and calls["path"].endswith("d1")
    finally:
        global_container.ml_engine = previous


@pytest.mark.asyncio
async def test_train_without_dataset_is_400(client, admin):
    r = await client.post("/api/v1/model/train", headers=admin, json={"datasets": [], "include_base": False})
    assert r.status_code == 400
