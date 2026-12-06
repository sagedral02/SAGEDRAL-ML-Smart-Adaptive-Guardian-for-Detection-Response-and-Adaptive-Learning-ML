"""CLI commands exercised with CliRunner and a fake HTTP layer."""

import copy
import json
import os
import tarfile

import pytest
from click.testing import CliRunner

import sagedral_ml.cli as cli
from sagedral_ml.config import Config, get_config


class FakeResponse:
    def __init__(self, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.text = text or json.dumps(self._payload)

    def json(self):
        return self._payload


class FakeHTTP:
    def __init__(self):
        self.routes = {}
        self.calls = []

    def route(self, method, suffix, response):
        self.routes[(method, suffix)] = response

    def _answer(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        for (m, suffix), response in self.routes.items():
            if m == method and url.endswith(suffix):
                if isinstance(response, Exception):
                    raise response
                return response
        return FakeResponse(404, {"detail": "not routed"})

    def get(self, url, **kwargs):
        return self._answer("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self._answer("POST", url, **kwargs)

    def delete(self, url, **kwargs):
        return self._answer("DELETE", url, **kwargs)


@pytest.fixture
def http(monkeypatch, tmp_path):
    fake = FakeHTTP()
    monkeypatch.setattr(cli.requests, "get", fake.get)
    monkeypatch.setattr(cli.requests, "post", fake.post)
    monkeypatch.setattr(cli.requests, "delete", fake.delete)
    monkeypatch.setattr(cli, "TOKEN_PATH", tmp_path / "token")
    monkeypatch.delenv("SAGEDRAL_API_TOKEN", raising=False)
    return fake


def run(*args, **kwargs):
    return CliRunner().invoke(cli.main, list(args), catch_exceptions=False, **kwargs)


def test_login_stores_token_and_logout_removes(http, tmp_path):
    http.route("POST", "/auth/login", FakeResponse(200, {"access_token": "tok-123"}))
    result = run("login", "--username", "admin", "--password", "x")
    assert result.exit_code == 0, result.output
    assert (tmp_path / "token").read_text() == "tok-123"
    assert cli._api_headers() == {"Authorization": "Bearer tok-123"}
    http.route("POST", "/auth/logout", FakeResponse(200, {"success": True}))
    assert run("logout").exit_code == 0
    assert not (tmp_path / "token").exists()


def test_login_failure(http):
    http.route("POST", "/auth/login", FakeResponse(401, {"detail": "Invalid username or password."}))
    result = run("login", "--username", "admin", "--password", "bad")
    assert result.exit_code == 1
    assert "Invalid username" in result.output


def test_health_ok_and_failing(http):
    http.route("GET", "/healthz", FakeResponse(200, {"ok": True}))
    assert run("health").exit_code == 0
    http.route("GET", "/healthz", FakeResponse(503, {"ok": False}))
    assert run("health").exit_code == 1


def test_status_variants(http, monkeypatch):
    http.route("GET", "/status", FakeResponse(200, {"version": "1.0.0", "uptime_seconds": 5}))
    result = run("status")
    assert "RUNNING" in result.output and "login required" in result.output
    monkeypatch.setenv("SAGEDRAL_API_TOKEN", "t")
    http.route("GET", "/status/details", FakeResponse(200, {"interface": "eth1", "uptime_seconds": 9}))
    assert "eth1" in run("status").output
    http.route("GET", "/status/details", FakeResponse(401, {}))
    assert "token rejected" in run("status").output
    http.route("GET", "/status/details", FakeResponse(500, {}))
    assert "temporarily unavailable" in run("status").output
    http.route("GET", "/status", FakeResponse(503, {}))
    http.route("GET", "/status/details", FakeResponse(401, {}))
    assert run("status").exit_code == 1
    import requests

    http.route("GET", "/status", requests.ConnectionError("down"))
    result = run("status")
    assert result.exit_code == 1 and "UNREACHABLE" in result.output


def test_block_unblock_require_token_and_validate(http, monkeypatch):
    assert run("block", "10.0.0.1").exit_code == 1  # no token
    assert run("block", "not-an-ip").exit_code == 1
    monkeypatch.setenv("SAGEDRAL_API_TOKEN", "t")
    http.route("POST", "/blocked-ips", FakeResponse(200, {"success": True}))
    assert "Successfully blocked" in run("block", "10.0.0.1").output
    http.route("POST", "/blocked-ips", FakeResponse(403, {"detail": "whitelisted"}))
    assert run("block", "10.0.0.1").exit_code == 1
    http.route("DELETE", "/blocked-ips/10.0.0.1", FakeResponse(200, {}))
    assert "Successfully unblocked" in run("unblock", "10.0.0.1").output
    http.route("DELETE", "/blocked-ips/10.0.0.1", FakeResponse(404, {"detail": "missing"}))
    assert run("unblock", "10.0.0.1").exit_code == 1
    assert run("unblock", "bad").exit_code == 1


def test_whitelist_commands(http, monkeypatch):
    monkeypatch.setenv("SAGEDRAL_API_TOKEN", "t")
    http.route("GET", "/blocked-ips/whitelist", FakeResponse(200, {"data": [{"ip": "192.168.88.1", "note": "gw"}]}))
    assert "192.168.88.1" in run("whitelist", "list").output
    http.route("POST", "/blocked-ips/whitelist", FakeResponse(200, {}))
    assert run("whitelist", "add", "10.10.10.0/24", "--note", "lab").exit_code == 0
    http.route("DELETE", "/blocked-ips/whitelist/10.10.10.0/24", FakeResponse(200, {}))
    assert run("whitelist", "remove", "10.10.10.0/24").exit_code == 0
    assert run("whitelist", "add", "garbage").exit_code == 1
    http.route("GET", "/blocked-ips/whitelist", FakeResponse(500, {}, text="boom"))
    assert run("whitelist", "list").exit_code == 1


def test_alerts_list(http, monkeypatch):
    monkeypatch.setenv("SAGEDRAL_API_TOKEN", "t")
    http.route("GET", "/alerts?limit=5", FakeResponse(200, {"data": []}))
    assert "No alerts" in run("alerts", "list", "--limit", "5").output
    row = {"timestamp": 1700000000, "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "attack_type": "PortScan", "severity": "HIGH", "action_taken": "BLOCKED"}
    http.route("GET", "/alerts?limit=5", FakeResponse(200, {"data": [row]}))
    assert "PortScan" in run("alerts", "list", "--limit", "5").output
    http.route("GET", "/alerts?limit=5", FakeResponse(500, {}))
    assert run("alerts", "list", "--limit", "5").exit_code == 1


def test_config_commands(monkeypatch):
    assert "auth" in run("config", "show").output
    assert "[general]" in run("config", "template").output
    assert run("config", "validate").exit_code == 0
    broken = copy.deepcopy(get_config().to_dict())
    broken["ml"]["anomaly_threshold"] = 5
    monkeypatch.setattr(cli, "get_config", lambda: Config(broken))
    result = run("config", "validate")
    assert result.exit_code == 1 and "anomaly_threshold" in result.output


def test_config_set_writes_typed_values(tmp_path, monkeypatch):
    # Build an isolated Config (no load_config, so the global singleton other
    # tests rely on is never replaced) whose save() targets a tmp file.
    from sagedral_ml.config import generate_default_toml_string
    p = tmp_path / "config.toml"
    p.write_text(generate_default_toml_string(), encoding="utf-8")
    cfg = Config(copy.deepcopy(get_config().to_dict()))
    cfg._last_loaded_path = str(p)
    monkeypatch.setattr(cli, "get_config", lambda: cfg)

    result = run("config", "set", "capture.interface=eth9",
                 "ips.ignored_addresses=10.0.0.1,10.0.0.2",
                 "ips.whitelist=127.0.0.1,::1",
                 "decision.alert_threshold=0.42")
    assert result.exit_code == 0, result.output
    assert cfg.get("capture", "interface") == "eth9"
    assert cfg.get("ips", "ignored_addresses") == ["10.0.0.1", "10.0.0.2"]
    assert cfg.get("ips", "whitelist") == ["127.0.0.1", "::1"]
    assert cfg.get("decision", "alert_threshold") == 0.42
    text = p.read_text(encoding="utf-8")
    assert "eth9" in text and "10.0.0.1" in text  # persisted to disk

    # An invalid value is refused (validation fails) and not saved.
    bad = run("config", "set", "ml.anomaly_threshold=5")
    assert bad.exit_code == 1


def test_config_set_value_coercion():
    c = cli._coerce_config_value
    assert c("ips.ignored_addresses", "10.0.0.1") == ["10.0.0.1"]  # list key
    assert c("x.y", "a,b,c") == ["a", "b", "c"]                    # comma -> list
    assert c("decision.alert_threshold", "0.5") == 0.5            # float
    assert c("api.port", "8000") == 8000                          # int
    assert c("ips.rate_limit_enabled", "true") is True            # bool
    assert c("capture.interface", "eth1") == "eth1"              # str


def test_model_info_offline(http, tmp_path, monkeypatch):
    data = copy.deepcopy(get_config().to_dict())
    data["ml"]["model_dir"] = str(tmp_path / "models")
    monkeypatch.setattr(cli, "get_config", lambda: Config(data))
    result = run("model", "info")
    assert result.exit_code == 0
    info = json.loads(result.output)
    assert info["local"] is True and info["is_synthetic"] is True


def test_model_init_fallback(tmp_path, monkeypatch):
    data = copy.deepcopy(get_config().to_dict())
    monkeypatch.setattr(cli, "get_config", lambda: Config(data))
    result = run("model", "init", "--model-dir", str(tmp_path / "m"), "--fallback-only", "--force")
    assert result.exit_code == 0, result.output
    assert "SYNTHETIC" in result.output or "fallback" in result.output.lower()


def test_backup_create_list_and_restore(tmp_path, monkeypatch):
    import sqlite3

    db = tmp_path / "live.db"
    sqlite3.connect(str(db)).execute("create table t(x)").connection.commit()
    data = copy.deepcopy(get_config().to_dict())
    data["database"]["path"] = str(db)
    data["database"]["backup_dir"] = str(tmp_path / "backups")
    data["general"]["data_dir"] = str(tmp_path / "data")
    data["ml"]["model_dir"] = str(tmp_path / "models")
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "a.json").write_text("{}")
    monkeypatch.setattr(cli, "get_config", lambda: Config(data))
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATH", tmp_path / "etc" / "config.toml")
    archive = tmp_path / "out.tar.gz"
    result = run("backup", "create", "--output", str(archive))
    assert result.exit_code == 0, result.output
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    assert "manifest.json" in names and any(n.startswith("database/") for n in names)
    assert "sagedral-" in run("backup", "list").output
    assert run("backup", "restore", "--source", str(archive)).exit_code == 2
    restored = run("backup", "restore", "--source", str(archive), "--confirm")
    assert restored.exit_code == 0, restored.output
    assert "Restored models" in restored.output


def test_backup_restore_postgresql_dump_invokes_psql(tmp_path, monkeypatch):
    """Item #9 (uninstall/backup PostgreSQL branch): an archive containing a
    database/*.sql.gz entry (produced by DatabaseBackupManager under
    backend=postgresql) must be restored via `psql`, not silently ignored
    like before this fix.
    """
    import gzip

    data = copy.deepcopy(get_config().to_dict())
    data["database"]["backend"] = "postgresql"
    data["database"]["connection_string"] = "postgresql://sagedral:pw@127.0.0.1:5432/sagedral"
    data["general"]["data_dir"] = str(tmp_path / "data")
    monkeypatch.setattr(cli, "get_config", lambda: Config(data))
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATH", tmp_path / "etc" / "config.toml")

    archive = tmp_path / "pg_backup.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        dump_path = tmp_path / "sagedral-20261128.sql.gz"
        with gzip.open(dump_path, "wb") as gz:
            gz.write(b"-- fake pg_dump output\n")
        tar.add(str(dump_path), arcname="database/sagedral-20261128.sql.gz")

    calls = []

    class FakeCompleted:
        returncode = 0
        stderr = b""

    def fake_run(cmd, stdin=None, capture_output=None, timeout=None):
        calls.append(cmd)
        return FakeCompleted()

    # cli.py imports subprocess lazily inside the restore helper; patch the
    # module attribute it actually resolves at call time.
    import subprocess as real_subprocess
    monkeypatch.setattr(real_subprocess, "run", fake_run)

    result = run("backup", "restore", "--source", str(archive), "--confirm")
    assert result.exit_code == 0, result.output
    assert "Restored PostgreSQL database" in result.output
    assert calls and calls[0][0] == "psql"
    assert data["database"]["connection_string"] in calls[0]


def test_backup_restore_rejects_traversal(tmp_path, monkeypatch):
    data = copy.deepcopy(get_config().to_dict())
    data["general"]["data_dir"] = str(tmp_path / "data")
    monkeypatch.setattr(cli, "get_config", lambda: Config(data))
    evil = tmp_path / "evil.tar.gz"
    payload = tmp_path / "payload.txt"
    payload.write_text("x")
    with tarfile.open(evil, "w:gz") as tar:
        tar.add(str(payload), arcname="../../escape.txt")
    result = run("backup", "restore", "--source", str(evil), "--confirm")
    assert result.exit_code == 1 and "Unsafe archive path" in result.output


def test_database_migrate(monkeypatch):
    import sagedral_ml.database.connection as connection

    monkeypatch.setattr(connection, "run_alembic_migrations", lambda: True)
    assert run("database", "migrate").exit_code == 0
    monkeypatch.setattr(connection, "run_alembic_migrations", lambda: False)
    assert run("database", "migrate").exit_code == 1


def test_start_invokes_run_app(monkeypatch):
    import sagedral_ml.main as app_main

    calls = []
    monkeypatch.setattr(app_main, "run_app", lambda enable_capture=True: calls.append(enable_capture))
    assert run("start", "--no-capture").exit_code == 0
    assert calls == [False]
