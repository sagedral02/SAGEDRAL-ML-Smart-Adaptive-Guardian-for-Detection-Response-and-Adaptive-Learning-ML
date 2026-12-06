"""Fresh-start reset keeps user accounts and wipes everything else."""

import asyncio
import os

from sqlalchemy import text

from sagedral_ml.auth.security import seed_default_admin
from sagedral_ml.database import crud
from sagedral_ml.database.connection import init_db
from sagedral_ml.scripts import reset_data
import sagedral_ml.database.connection as db_connection


def _count(table):
    async def go():
        async with db_connection.AsyncSessionLocal() as db:
            return (await db.execute(text("SELECT COUNT(*) FROM %s" % table))).scalar()
    return asyncio.run(go())


def test_wipe_keeps_users(tmp_path):
    async def seed():
        await init_db()
        async with db_connection.AsyncSessionLocal() as db:
            await seed_default_admin(db)
            await crud.create_system_event(db, "TEST", "INFO", "pytest", "x")
    asyncio.run(seed())
    assert _count("system_events") >= 1
    users_before = _count("users")
    preview = asyncio.run(reset_data.wipe_database(dry_run=True))
    assert "users" not in preview and preview["system_events"] >= 1
    assert _count("system_events") >= 1  # dry run deletes nothing
    asyncio.run(reset_data.wipe_database(dry_run=False))
    assert _count("system_events") == 0
    assert _count("users") == users_before >= 1


def test_clear_dir_removes_contents_only(tmp_path):
    root = tmp_path / "models"
    (root / "versions" / "v1").mkdir(parents=True)
    (root / "active_model.json").write_text("{}")
    assert len(reset_data._clear_dir(str(root), dry_run=True)) == 2
    assert (root / "active_model.json").exists()
    reset_data._clear_dir(str(root), dry_run=False)
    assert root.is_dir() and not os.listdir(root)


def test_alerts_only_keeps_other_tables(tmp_path):
    async def seed():
        await init_db()
        async with db_connection.AsyncSessionLocal() as db:
            await seed_default_admin(db)
            await crud.create_system_event(db, "KEEP", "INFO", "pytest", "x")
    asyncio.run(seed())
    events_before = _count("system_events")
    deleted = asyncio.run(reset_data.wipe_database(dry_run=False, only=reset_data.ALERT_TABLES))
    assert set(deleted) <= set(reset_data.ALERT_TABLES)
    assert _count("alerts") == 0
    assert _count("system_events") == events_before >= 1
