"""
Shared pytest fixtures for SAGEDRAL-ML test suite.

The isolated test config is installed at *import time* of this conftest, i.e.
before pytest collects (imports) any test module. Several modules call
get_config() at import; without this they read the host's real
/etc/sagedral/config.toml, which on an installed machine is 0640 root:sagedral
and makes collection fail with ConfigError (peskiza.md: "6 test API ConfigError").
"""

import copy
import os
import shutil
import sys
import tempfile

import pytest

from sagedral_ml.config import DEFAULT_CONFIG_DICT

# Private per-session directory: fixed names in a shared /tmp break when a file
# with that name belongs to another user (fs.protected_regular -> EACCES) and
# let parallel runs (autotest daemon + manual pytest) clobber each other's DB.
_TMP = tempfile.mkdtemp(prefix="sagedral-pytest-", dir=os.environ.get("TEMP") or None)
_TEST_CFG_PATH = os.path.join(_TMP, "config.toml")
_TEST_DB_PATH = os.path.join(_TMP, "sagedral.db")


def _remove_db():
    for suffix in ("", "-wal", "-shm"):
        try:
            os.remove(_TEST_DB_PATH + suffix)
        except OSError:
            pass


def _install_test_config():
    test_cfg = copy.deepcopy(DEFAULT_CONFIG_DICT)
    test_cfg["auth"]["secret_key"] = "pytest-secret-key-minimum-32-characters-long"
    test_cfg["auth"]["default_admin_password"] = "testadmin123"
    test_cfg["auth"]["default_admin_username"] = "admin"
    test_cfg["database"]["path"] = _TEST_DB_PATH
    test_cfg["database"]["backup_dir"] = os.path.join(_TMP, "backups")
    test_cfg["general"]["data_dir"] = os.path.join(_TMP, "data")
    # Always SQLite, even on a host whose real config uses PostgreSQL.
    test_cfg["database"]["backend"] = "sqlite"
    test_cfg["database"]["connection_string"] = ""
    # Unit tests exercise the synthetic/rule-based bootstrap paths explicitly;
    # production keeps the default (False = no synthetic models, ever).
    test_cfg["ml"]["allow_synthetic_models"] = True
    try:
        os.remove(_TEST_CFG_PATH)
    except OSError:
        pass
    # Start from an empty DB: a previously killed run (e.g. the background
    # autotest runner) can leave stale rows that make count-based tests flaky.
    _remove_db()

    sys._sagedral_base_config = test_cfg
    import sagedral_ml.config as config_mod
    import tomli_w

    config_mod._config_instance = None
    with open(_TEST_CFG_PATH, "wb") as f:
        tomli_w.dump(test_cfg, f)
    # Explicit path: never fall back to ~/.config or /etc/sagedral on the host.
    os.environ["SAGEDRAL_CONFIG_PATH"] = _TEST_CFG_PATH
    cfg = config_mod.load_config(_TEST_CFG_PATH)
    cfg.last_loaded_path = _TEST_CFG_PATH
    config_mod._config_instance = cfg


_install_test_config()


@pytest.fixture(scope="session", autouse=True)
def configure_test_environment():
    """Keep the isolated config for the session and clean up afterwards."""
    yield
    import sagedral_ml.config as config_mod

    config_mod._config_instance = None
    if hasattr(sys, "_sagedral_base_config"):
        delattr(sys, "_sagedral_base_config")
    os.environ.pop("SAGEDRAL_CONFIG_PATH", None)
    shutil.rmtree(_TMP, ignore_errors=True)
