"""Fresh start: wipe detection data, models, datasets and campaign data.

Keeps: user accounts (``users`` table), schema/migration version, and the
config files under /etc/sagedral. Used by ``scripts/reset_data.sh`` (which
stops the service first and flushes the nftables blocklist).

    python -m sagedral_ml.scripts.reset_data --yes [--dry-run]
"""

import argparse
import asyncio
import os
import shutil
import sys
from pathlib import Path
from typing import Dict, List

from sqlalchemy import text

from sagedral_ml.config import get_config

KEEP_TABLES = {"users", "alembic_version"}
ALERT_TABLES = ("alert_feedback", "alerts")  # --alerts-only (children first)


async def wipe_database(dry_run: bool = False, only: tuple = ()) -> Dict[str, int]:
    import sagedral_ml.database.models  # noqa: F401 - register every table on Base
    from sagedral_ml.database.connection import Base, create_session_factory

    engine, _ = create_session_factory()
    deleted: Dict[str, int] = {}
    try:
        async with engine.begin() as conn:
            existing = set(await conn.run_sync(lambda sync: __import__("sqlalchemy").inspect(sync).get_table_names()))
            # Children before parents (FKs), and only tables that exist.
            for table in reversed(Base.metadata.sorted_tables):
                if table.name in KEEP_TABLES or table.name not in existing:
                    continue
                if only and table.name not in only:
                    continue
                count = (await conn.execute(text("SELECT COUNT(*) FROM %s" % table.name))).scalar() or 0
                deleted[table.name] = int(count)
                if not dry_run:
                    await conn.execute(table.delete())
    finally:
        await engine.dispose()
    return deleted


def _clear_dir(path: str, dry_run: bool) -> List[str]:
    """Remove the CONTENTS of ``path`` (the directory itself stays, same owner)."""
    removed: List[str] = []
    root = Path(path)
    if not root.is_dir():
        return removed
    for child in sorted(root.iterdir()):
        removed.append(str(child))
        if dry_run:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    return removed


def data_paths(config) -> Dict[str, str]:
    data_dir = str(config.get("general", "data_dir", "/var/lib/sagedral-ml") or "/var/lib/sagedral-ml")
    return {
        "models": str(config.get("ml", "model_dir", os.path.join(data_dir, "models"))),
        "datasets": os.path.join(data_dir, "datasets"),  # uploads/, MachineLearningCVE/, baseline CSVs
        "uploads": str(config.get("ml", "dataset_upload_dir", os.path.join(data_dir, "datasets", "uploads"))),
        "campaign": os.path.join(data_dir, "campaign"),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="really delete (otherwise only a dry run)")
    parser.add_argument("--dry-run", action="store_true", help="show what would be deleted")
    parser.add_argument("--alerts-only", action="store_true",
                        help="delete only alerts (+ their feedback); keep models, datasets, campaign data, blocks")
    args = parser.parse_args(argv)
    dry = args.dry_run or not args.yes
    config = get_config()

    if args.alerts_only:
        print("== Database: HANYA alert + feedback alert ==")
        for table, count in sorted(asyncio.run(wipe_database(dry, only=ALERT_TABLES)).items()):
            print("  %-22s %8d baris %s" % (table, count, "(akan dihapus)" if dry else "dihapus"))
        if dry:
            print("\nDRY RUN — tidak ada yang dihapus. Ulangi dengan --yes untuk benar-benar menghapus.")
        return 0

    print("== Database (akun login di tabel 'users' DIPERTAHANKAN) ==")
    for table, count in sorted(asyncio.run(wipe_database(dry)).items()):
        print("  %-22s %8d baris %s" % (table, count, "(akan dihapus)" if dry else "dihapus"))

    print("== Berkas ==")
    paths = data_paths(config)
    seen = set()
    for label, path in paths.items():
        real = os.path.realpath(path)
        if real in seen or any(real.startswith(s + os.sep) for s in seen):
            continue
        seen.add(real)
        removed = _clear_dir(path, dry)
        print("  %-9s %s : %d entri %s" % (label, path, len(removed), "(akan dihapus)" if dry else "dihapus"))
    if not dry:
        # Recreate the upload dir owned like its parent (the service account),
        # otherwise a root-run reset leaves it unwritable for dashboard uploads.
        os.makedirs(paths["uploads"], exist_ok=True)
        try:
            st = os.stat(os.path.dirname(os.path.abspath(paths["uploads"])))
            os.chown(paths["uploads"], st.st_uid, st.st_gid)
        except OSError:
            pass
    if dry:
        print("\nDRY RUN — tidak ada yang dihapus. Ulangi dengan --yes untuk benar-benar menghapus.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
