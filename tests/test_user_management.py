"""Authentication hardening and user administration API."""

import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from sagedral_ml.api.main import create_app
from sagedral_ml.api.rate_limit import limiter
from sagedral_ml.auth.security import password_policy_errors, seed_default_admin
from sagedral_ml.database.connection import init_db
import sagedral_ml.database.connection as db_connection

STRONG = "Str0ng-passphrase-9"


def _reset_limits():
    reset = getattr(limiter, "reset", None)
    if callable(reset):
        try:
            reset()
        except Exception:
            pass


@pytest_asyncio.fixture
async def client():
    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        await seed_default_admin(db)
    _reset_limits()
    transport = ASGITransport(app=create_app())
    async with AsyncClient(transport=transport, base_url="http://test") as http:
        yield http
    _reset_limits()


async def _login(client, username, password):
    _reset_limits()
    return await client.post("/api/v1/auth/login", data={"username": username, "password": password})


async def _headers(client, username="admin", password="testadmin123"):
    response = await _login(client, username, password)
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


async def _create(client, admin, role="analyst", password=STRONG):
    username = "u%s" % uuid.uuid4().hex[:10]
    response = await client.post(
        "/api/v1/users",
        json={"username": username, "password": password, "role": role, "full_name": "Test User"},
        headers=admin,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_password_policy():
    assert password_policy_errors("short1", "bob")
    assert password_policy_errors("onlyletterslong", "bob")
    assert password_policy_errors("bob-is-123456789", "bob")
    assert password_policy_errors(STRONG, "alice") == []


@pytest.mark.asyncio
async def test_create_user_enforces_policy(client):
    admin = await _headers(client)
    weak = await client.post(
        "/api/v1/users",
        json={"username": "weakling", "password": "aaaaaaaaaaaaaaaa", "role": "viewer"},
        headers=admin,
    )
    assert weak.status_code == 422


@pytest.mark.asyncio
async def test_change_password_revokes_old_tokens(client):
    admin = await _headers(client)
    user = await _create(client, admin)
    old = await _headers(client, user["username"], STRONG)
    wrong = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "nope-nope-123", "new_password": "An0ther-passphrase"},
        headers=old,
    )
    assert wrong.status_code == 400
    changed = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": STRONG, "new_password": "An0ther-passphrase"},
        headers=old,
    )
    assert changed.status_code == 200, changed.text
    fresh = {"Authorization": "Bearer " + changed.json()["access_token"]}
    assert (await client.get("/api/v1/auth/me", headers=old)).status_code == 401
    me = await client.get("/api/v1/auth/me", headers=fresh)
    assert me.status_code == 200 and me.json()["password_changed_at"]
    assert (await _login(client, user["username"], "An0ther-passphrase")).status_code == 200


@pytest.mark.asyncio
async def test_profile_update(client):
    admin = await _headers(client)
    user = await _create(client, admin, role="viewer")
    headers = await _headers(client, user["username"], STRONG)
    response = await client.put("/api/v1/auth/me", json={"full_name": "Renamed", "email": "r@example.org"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["full_name"] == "Renamed"


@pytest.mark.asyncio
async def test_lockout_after_repeated_failures(client):
    admin = await _headers(client)
    user = await _create(client, admin)
    for _ in range(5):
        assert (await _login(client, user["username"], "wrong-password-1")).status_code == 401
    locked = await _login(client, user["username"], STRONG)
    assert locked.status_code == 423
    assert "Retry-After" in locked.headers
    listing = await client.get("/api/v1/users", params={"status": "locked"}, headers=admin)
    assert any(row["id"] == user["id"] for row in listing.json()["data"])
    unlocked = await client.post("/api/v1/users/%d/unlock" % user["id"], headers=admin)
    assert unlocked.status_code == 200 and unlocked.json()["locked"] is False
    assert (await _login(client, user["username"], STRONG)).status_code == 200


@pytest.mark.asyncio
async def test_admin_reset_password_requires_change_and_revokes(client):
    admin = await _headers(client)
    user = await _create(client, admin)
    old = await _headers(client, user["username"], STRONG)
    reset = await client.post(
        "/api/v1/users/%d/reset-password" % user["id"],
        json={"new_password": "Reset-passphrase-42", "require_change": True},
        headers=admin,
    )
    assert reset.status_code == 200, reset.text
    assert reset.json()["must_change_password"] is True
    assert (await client.get("/api/v1/auth/me", headers=old)).status_code == 401
    login = await _login(client, user["username"], "Reset-passphrase-42")
    assert login.json()["user"]["must_change_password"] is True


@pytest.mark.asyncio
async def test_role_change_and_disable_revoke_tokens(client):
    admin = await _headers(client)
    user = await _create(client, admin, role="analyst")
    token = await _headers(client, user["username"], STRONG)
    demoted = await client.put("/api/v1/users/%d" % user["id"], json={"role": "viewer"}, headers=admin)
    assert demoted.status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=token)).status_code == 401
    token = await _headers(client, user["username"], STRONG)
    disabled = await client.put("/api/v1/users/%d" % user["id"], json={"is_active": False}, headers=admin)
    assert disabled.status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=token)).status_code == 401
    assert (await _login(client, user["username"], STRONG)).status_code == 403


@pytest.mark.asyncio
async def test_last_admin_and_self_protection(client):
    admin = await _headers(client)
    me = (await client.get("/api/v1/auth/me", headers=admin)).json()
    self_demote = await client.put("/api/v1/users/%d" % me["id"], json={"role": "viewer"}, headers=admin)
    assert self_demote.status_code == 409
    self_disable = await client.put("/api/v1/users/%d" % me["id"], json={"is_active": False}, headers=admin)
    assert self_disable.status_code == 409

    second = await _create(client, admin, role="admin")
    second_headers = await _headers(client, second["username"], STRONG)
    listing = (await client.get("/api/v1/users", params={"role": "admin", "status": "active", "limit": 200}, headers=admin)).json()
    other_admins = [row for row in listing["data"] if row["id"] not in (me["id"], second["id"])]
    for row in other_admins:  # isolate: leave exactly two active admins
        await client.put("/api/v1/users/%d" % row["id"], json={"is_active": False}, headers=admin)
    first = await client.put("/api/v1/users/%d" % me["id"], json={"role": "analyst"}, headers=second_headers)
    assert first.status_code == 200
    last = await client.put("/api/v1/users/%d" % second["id"], json={"is_active": False}, headers=admin)
    assert last.status_code in (401, 403)  # admin token revoked by demotion
    second_headers = await _headers(client, second["username"], STRONG)
    restore = await client.put("/api/v1/users/%d" % me["id"], json={"role": "admin"}, headers=second_headers)
    assert restore.status_code == 200
    admin = await _headers(client)
    blocked = await client.put("/api/v1/users/%d" % second["id"], json={"role": "viewer"}, headers=admin)
    assert blocked.status_code == 200
    final = await client.put("/api/v1/users/%d" % me["id"], json={"role": "viewer"}, headers=await _headers(client))
    assert final.status_code == 409


@pytest.mark.asyncio
async def test_user_list_pagination_and_search(client):
    admin = await _headers(client)
    created = [await _create(client, admin, role="viewer") for _ in range(3)]
    page = await client.get("/api/v1/users", params={"limit": 2, "page": 1}, headers=admin)
    body = page.json()
    assert body["limit"] == 2 and len(body["data"]) <= 2 and body["total"] >= 3
    found = await client.get("/api/v1/users", params={"q": created[0]["username"]}, headers=admin)
    assert [row["username"] for row in found.json()["data"]] == [created[0]["username"]]
    assert "last_login" in found.json()["data"][0]
