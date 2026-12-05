"""Orchestrator wiring, security helpers, ML fallbacks, signature loading, IPS helpers."""

import copy
import json
import os
import subprocess
import threading
from types import SimpleNamespace

import numpy as np
import pytest

from sagedral_ml.config import Config, get_config


def _config_dict(tmp_path):
    data = copy.deepcopy(get_config().to_dict())
    data["general"]["log_file"] = str(tmp_path / "app.log")
    data["general"]["data_dir"] = str(tmp_path / "data")
    data["ml"]["model_dir"] = str(tmp_path / "models")
    data["signature"]["custom_rules_dir"] = str(tmp_path / "rules")
    return data


# ------------------------------------------------------------------ orchestrator


def test_run_app_wires_pipeline_and_shuts_down(tmp_path, monkeypatch):
    import sagedral_ml.main as app
    from sagedral_ml.core.container import global_container

    data = _config_dict(tmp_path)
    data["ips"]["protected_networks"] = ["192.168.88.1"]
    data["performance"]["detection_workers"] = 1
    config = Config(data)
    monkeypatch.setattr(app, "get_config", lambda: config)
    served = {}

    def fake_uvicorn_run(application, host, port, **kwargs):
        served["host"], served["port"] = host, port
        assert global_container.pipeline is not None
        assert global_container.decision_engine.is_protected("192.168.88.1")

    monkeypatch.setattr(app.uvicorn, "run", fake_uvicorn_run)
    monkeypatch.setattr(app.signal, "signal", lambda *args: None)
    preflight = []
    # Real bind would fail on a host where the service already owns :8000.
    monkeypatch.setattr(app, "_preflight_api_port", lambda host, port: preflight.append((host, port)))
    app.run_app(enable_capture=False)
    assert preflight == [("0.0.0.0", 8000)]
    assert served == {"host": "0.0.0.0", "port": 8000}
    assert app.stop_event.is_set()
    assert (tmp_path / "app.log").exists()
    app.stop_event.clear()


def test_run_app_starts_capture_thread(tmp_path, monkeypatch):
    import sagedral_ml.main as app

    config = Config(_config_dict(tmp_path))
    monkeypatch.setattr(app, "get_config", lambda: config)
    started = []

    def fake_capture(*args, **kwargs):
        started.append(args[0])

    monkeypatch.setattr(app, "capture_thread_worker", fake_capture)
    monkeypatch.setattr(app, "_auto_detect_capture_interface", lambda explicit, **kwargs: "lab0")
    monkeypatch.setattr(app.uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setattr(app.signal, "signal", lambda *args: None)
    monkeypatch.setattr(app, "_preflight_api_port", lambda host, port: None)
    app.run_app(enable_capture=True)
    assert started == ["lab0"]
    app.stop_event.clear()


def test_systemd_notify_with_socket(monkeypatch):
    import sagedral_ml.main as app

    sent = []

    class FakeSock:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def connect(self, address):
            sent.append(address)

        def sendall(self, data):
            sent.append(data)

    monkeypatch.setenv("NOTIFY_SOCKET", "@sd-notify")
    monkeypatch.setattr(app.socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(app.socket, "socket", FakeSock)
    assert app._systemd_notify("READY=1") is True
    assert sent[0].startswith("\0") and sent[1] == b"READY=1"


# ------------------------------------------------------------------ security


def test_jwt_secret_generated_persisted_and_reused(tmp_path, monkeypatch):
    from sagedral_ml.auth import security

    data = _config_dict(tmp_path)
    data["auth"]["secret_key"] = ""
    data["auth"]["jwt_secret_file"] = str(tmp_path / "secret" / "jwt")
    monkeypatch.setattr(security, "get_config", lambda: Config(data))
    monkeypatch.setattr(security, "_generated_secret_cache", None)
    first = security.get_jwt_secret_key()
    assert len(first) >= 32 and (tmp_path / "secret" / "jwt").read_text() == first
    monkeypatch.setattr(security, "_generated_secret_cache", None)
    assert security.get_jwt_secret_key() == first
    (tmp_path / "secret" / "jwt").write_text("short")
    monkeypatch.setattr(security, "_generated_secret_cache", None)
    replaced = security.get_jwt_secret_key()
    assert replaced != "short" and len(replaced) >= 32


def test_security_fallbacks_without_optional_libraries(monkeypatch):
    from sagedral_ml.auth import security

    monkeypatch.setattr(security, "_PASSLIB_AVAILABLE", False)
    monkeypatch.setattr(security, "_JOSE_AVAILABLE", False)
    hashed = security.hash_password("Str0ng-passphrase")
    assert hashed.startswith("pbkdf2_sha256$")
    assert security.verify_password("Str0ng-passphrase", hashed)
    assert not security.verify_password("wrong", hashed)
    assert not security.verify_password("x", "$2b$12$bcryptstyle")
    token = security.create_access_token(7, "bob", "viewer", token_version=3)
    claims = security.decode_access_token(token)
    assert claims["sub"] == "7" and claims["tv"] == 3
    with pytest.raises(Exception):
        security.decode_access_token(token[:-2] + "xx")
    from datetime import timedelta

    expired = security.create_access_token(7, "bob", "viewer", expires_delta=timedelta(seconds=-5))
    with pytest.raises(Exception):
        security.decode_access_token(expired)


def test_security_settings_validation(monkeypatch):
    from sagedral_ml.auth import security

    data = copy.deepcopy(get_config().to_dict())
    data["auth"].update({"algorithm": "none", "access_token_expire_minutes": -1, "lockout_threshold": "x", "lockout_minutes": "y"})
    monkeypatch.setattr(security, "get_config", lambda: Config(data))
    assert security.get_jwt_algorithm() == "HS256"
    assert security.get_access_token_expire_minutes() == 1440
    assert security.get_lockout_settings() == (5, 900)


@pytest.mark.asyncio
async def test_require_permission_and_seed_secret_file(tmp_path, monkeypatch):
    from fastapi import HTTPException
    from sagedral_ml.auth import security
    from sagedral_ml.database.connection import init_db
    import sagedral_ml.database.connection as db_connection
    from sagedral_ml.database.models import UserModel
    from sqlalchemy import delete

    checker = security.require_permission(security.PERMISSION_MANAGE_USERS)
    with pytest.raises(HTTPException):
        await checker(SimpleNamespace(role="viewer"))
    assert (await checker(SimpleNamespace(role="admin"))).role == "admin"

    await init_db()
    data = copy.deepcopy(get_config().to_dict())
    data["auth"].update({"default_admin_username": "seedcheck", "default_admin_password": "", "admin_secret_file": str(tmp_path / "admin-secret")})
    monkeypatch.setattr(security, "get_config", lambda: Config(data))
    async with db_connection.AsyncSessionLocal() as db:
        await db.execute(delete(UserModel).where(UserModel.username == "seedcheck"))
        await db.commit()
        assert await security.seed_default_admin(db) is True
        assert await security.seed_default_admin(db) is False
        await db.execute(delete(UserModel).where(UserModel.username == "seedcheck"))
        await db.commit()
    assert "username=seedcheck" in (tmp_path / "admin-secret").read_text()


# ------------------------------------------------------------------ ML engine


def test_rule_based_fallback_and_predict_paths(tmp_path, monkeypatch):
    from sagedral_ml.detection import ml_engine
    from sagedral_ml.detection.ml_engine import FEATURE_NAMES, MLEngine

    monkeypatch.setattr(ml_engine, "_LIGHTGBM_AVAILABLE", False)
    engine = MLEngine(model_dir=str(tmp_path / "rb"), enabled=True)
    assert engine.version == "1.0.0-rulebased" and engine.is_synthetic
    flood = {name: 0.0 for name in FEATURE_NAMES}
    flood.update({"flow_packets_per_sec": 50000, "flow_bytes_per_sec": 5e7, "syn_flag_count": 200, "duration": 0.5, "total_fwd_packets": 2000})
    single = engine.predict(flood)
    batch = engine.predict_batch([flood, {name: 0.0 for name in FEATURE_NAMES}])
    assert single.anomaly_score > 0.7 and batch[0].is_anomaly and not batch[1].is_anomaly
    assert engine.predict_batch([]) == []
    engine.enabled = False
    assert engine.predict(flood).model_version == "none"
    assert engine.predict_batch([flood])[0].model_version == "none"


def test_corrupt_artifacts_fall_back(tmp_path):
    from sagedral_ml.detection.ml_engine import MLEngine

    model_dir = tmp_path / "bad"
    model_dir.mkdir()
    (model_dir / "anomaly_detector.pkl").write_bytes(b"not a pickle")
    engine = MLEngine(model_dir=str(model_dir), enabled=True)
    assert engine.model_loaded and "fallback" in engine.version


def test_invalid_manifest_uses_legacy_root(tmp_path):
    from sagedral_ml.detection.ml_engine import resolve_model_artifact_dir

    (tmp_path / "active_model.json").write_text(json.dumps({"artifact_dir": "../escape"}))
    assert resolve_model_artifact_dir(str(tmp_path)) == os.path.realpath(str(tmp_path))


def test_predict_errors_return_error_results(tmp_path):
    from sagedral_ml.detection.ml_engine import FEATURE_NAMES, MLEngine

    engine = MLEngine(model_dir=str(tmp_path / "m"), enabled=True)

    class Broken:
        def predict_proba(self, rows):
            raise RuntimeError("boom")

    engine.anomaly_model = Broken()
    vector = {name: 1.0 for name in FEATURE_NAMES}
    assert engine.predict(vector).model_version == "error"
    assert engine.predict_batch([vector])[0].model_version == "error"


def test_multiprocess_engine_delegates(tmp_path, monkeypatch):
    from sagedral_ml.detection import parallel
    from sagedral_ml.detection.ml_engine import FEATURE_NAMES, MLEngine, MLResult

    coordinator = MLEngine(model_dir=str(tmp_path / "m"), enabled=True)

    class InlinePool:
        def __init__(self, max_workers, initializer, initargs):
            initializer(*initargs)

        def map(self, fn, chunks):
            return [fn(chunk) for chunk in chunks]

        def shutdown(self, wait=True):
            pass

    monkeypatch.setattr(parallel, "ProcessPoolExecutor", InlinePool)
    engine = parallel.MultiprocessMLEngine(coordinator, 2)
    vectors = [{name: 0.5 for name in FEATURE_NAMES} for _ in range(3)]
    results = engine.predict_batch(vectors)
    assert len(results) == 3 and all(isinstance(r, MLResult) for r in results)
    assert engine.feature_names == coordinator.feature_names and engine.version == coordinator.version
    assert engine.predict_batch([]) == []
    engine.close()


# ------------------------------------------------------------------ signature engine


def test_custom_rules_file_loading_and_safety(tmp_path, monkeypatch):
    from sagedral_ml.detection import signature_engine as sig

    data = _config_dict(tmp_path)
    data["signature"]["whitelist_overrides"] = {"SIG-LAB": ["10.0.0.0/8"], "192.168.0.0/16": "SIG-LAB"}
    monkeypatch.setattr(sig, "get_config", lambda: Config(data))
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "lab.json").write_text(json.dumps([{"rule_id": "SIG-LAB", "condition_expr": "dst_port == 4444 and total_fwd_packets > 2", "severity": "HIGH", "attack_type": "Botnet"}]))
    (rules_dir / "lab.toml").write_text('[[rules]]\nrule_id = "SIG-TOML"\ncondition = "flow.get(\\"dst_port\\", 0) == 31337"\n')
    (rules_dir / "lab.py").write_text("x = 1")
    engine = sig.SignatureEngine(custom_rules_file=str(rules_dir / "lab.json"))
    sig.SignatureEngine(custom_rules_file=str(rules_dir / "lab.py"))
    sig.SignatureEngine(custom_rules_file=str(tmp_path / "outside.json"))
    sig.SignatureEngine(custom_rules_file=str(rules_dir / "missing.json"))
    toml_engine = sig.SignatureEngine(custom_rules_file=str(rules_dir / "lab.toml"))
    flow = {"dst_port": 4444, "total_fwd_packets": 5, "src_ip": "203.0.113.1"}
    assert "SIG-LAB" in engine.evaluate(flow).matched_rules
    assert "SIG-LAB" not in engine.evaluate(dict(flow, src_ip="10.1.2.3")).matched_rules
    assert "SIG-LAB" not in engine.evaluate(dict(flow, src_ip="192.168.1.1")).matched_rules
    assert "SIG-TOML" in toml_engine.evaluate({"dst_port": 31337}).matched_rules
    for bad in ("__import__('os')", "open('x')", "[x for x in y]", "", "a" * 1001, "flow.items()"):
        with pytest.raises(Exception):
            engine._compile_safe_condition(bad)


@pytest.mark.asyncio
async def test_signature_rules_from_db_and_hot_reload():
    from sagedral_ml.database import crud
    from sagedral_ml.database.connection import init_db
    import sagedral_ml.database.connection as db_connection
    from sagedral_ml.detection.signature_engine import SignatureEngine

    await init_db()
    async with db_connection.AsyncSessionLocal() as db:
        for rule_id, expr in (("DB-OK-1", "dst_port == 6667"), ("DB-BAD-1", "__import__('os')")):
            if not any(r.rule_id == rule_id for r in await crud.get_all_signature_rules(db)):
                await crud.create_signature_rule(db, {"rule_id": rule_id, "name": rule_id, "severity": "MEDIUM", "condition_expr": expr, "attack_type": "Botnet"})
        engine = SignatureEngine()
        assert await engine.load_rules_from_db(db) >= 1
        assert "DB-OK-1" in engine.evaluate({"dst_port": 6667}).matched_rules
        assert await engine.hot_reload_rules(db) >= 1
        await crud.delete_signature_rule(db, "DB-OK-1")
        await crud.delete_signature_rule(db, "DB-BAD-1")


# ------------------------------------------------------------------ IPS helpers


def test_local_address_discovery_parsing(monkeypatch):
    from sagedral_ml.ips import response

    output = (
        "2: eth0    inet 192.168.0.170/24 brd 192.168.0.255 scope global eth0\n"
        "3: enx    inet 10.10.10.1/24 brd 10.10.10.255 scope global enx\n"
        "3: enx    inet6 fe80::1/64 scope link\n"
    )
    monkeypatch.setattr(response.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output, returncode=0))
    assert response.get_local_ip_addresses() == {"192.168.0.170", "10.10.10.1", "fe80::1"}
    assert response.get_local_broadcast_addresses() == {"192.168.0.255", "10.10.10.255"}
    monkeypatch.setattr(response.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="default via 192.168.0.1 dev eth0"))
    assert response.get_default_gateway() == "192.168.0.1"

    def boom(*a, **k):
        raise OSError("no ip binary")

    monkeypatch.setattr(response.subprocess, "run", boom)
    assert response.get_local_ip_addresses() == set()
    assert response.get_local_broadcast_addresses() == set()
    assert response.get_default_gateway() is None


def test_ips_whitelist_mutation_and_backend_selection(monkeypatch):
    from sagedral_ml.ips import response

    ips = response.IPSModule(enabled=False, whitelist=["10.0.0.0/8", {"ip": "192.168.1.5"}, "bad", 5])
    assert ips.is_whitelisted("10.1.1.1") and ips.is_whitelisted("192.168.1.5")
    assert ips.is_whitelisted("not-an-ip")
    assert ips.add_to_whitelist("203.0.113.0/24") and ips.add_to_whitelist("203.0.113.200")
    assert not ips.add_to_whitelist("") and not ips.add_to_whitelist("junk")
    assert ips.remove_from_whitelist("203.0.113.0/24") and ips.remove_from_whitelist("203.0.113.200")
    assert not ips.remove_from_whitelist("198.51.100.1") and not ips.remove_from_whitelist("")
    assert ips.block_ip("198.51.100.1") is False  # disabled
    assert ips.block_network("198.51.100.0/24") is False
    assert ips.block_network("garbage") is False
    assert ips.unblock_ip("garbage") is False and ips.unblock_network("garbage") is False

    monkeypatch.setattr(response.shutil, "which", lambda name: "/usr/sbin/" + name if name == "iptables" else None)
    assert response.IPSModule(enabled=False, preferred_backend="nftables").backend == "iptables"
    monkeypatch.setattr(response.shutil, "which", lambda name: None)
    assert response.IPSModule(enabled=False).backend == "none"  # never a silent fake


def test_nftables_setup_and_ipv6_paths(monkeypatch):
    from sagedral_ml.ips import response

    calls = []
    monkeypatch.setattr(response.subprocess, "run", lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    ips = response.IPSModule(enabled=True)
    ips.backend = "nftables"
    assert ips.setup_nftables_table() is True
    assert ips.block_ip("2001:db8::1") and ips.unblock_ip("2001:db8::1")
    assert ips.block_network("2001:db8::/64") and ips.unblock_network("2001:db8::/64")
    assert ips.block_network("198.51.100.7/32")  # single host via block_ip
    assert any("blocklist6" in " ".join(c) for c in calls)
    assert any("blocknets6" in " ".join(c) for c in calls)
    ips.backend = "iptables"
    assert ips.block_network("2001:db8::/64") and ips.unblock_network("2001:db8::/64")
    assert any(c[0] == "ip6tables" for c in calls)
    ips.backend = "mock"
    assert ips.setup_nftables_table() is False


def test_config_save_works_when_dir_not_writable_but_file_is(tmp_path):
    """/etc/sagedral is root:sagedral 0755 + config.toml 0660: no sibling .bak possible."""
    import os
    import stat
    from sagedral_ml.config import Config, DEFAULT_CONFIG_DICT
    import tomli_w

    cfg_dir = tmp_path / "etc"
    cfg_dir.mkdir()
    path = cfg_dir / "config.toml"
    path.write_bytes(tomli_w.dumps(DEFAULT_CONFIG_DICT).encode())
    os.chmod(path, 0o666)
    os.chmod(cfg_dir, stat.S_IRUSR | stat.S_IXUSR)  # 0500: cannot create files
    try:
        if os.access(cfg_dir, os.W_OK):  # running as root: permission bits not enforced
            return
        import copy
        config = Config(copy.deepcopy(DEFAULT_CONFIG_DICT))
        config._data.setdefault("ips", {})["whitelist"] = ["192.168.88.220"]
        assert config.save(str(path)) is True
        assert "192.168.88.220" in path.read_text()
        assert not (cfg_dir / "config.toml.bak").exists()
    finally:
        os.chmod(cfg_dir, 0o755)


def test_production_never_uses_synthetic_model(tmp_path, monkeypatch):
    """ml.allow_synthetic_models=false (production default): no model -> ML off, nothing invented."""
    from sagedral_ml.detection import ml_engine
    from sagedral_ml.detection.ml_engine import FEATURE_NAMES, MLEngine

    monkeypatch.setattr(ml_engine, "synthetic_models_allowed", lambda: False)
    engine = MLEngine(model_dir=str(tmp_path / "empty"), enabled=True)
    assert engine.model_loaded is False and engine.version == "none"
    assert not (tmp_path / "empty" / "active_model.json").exists()  # nothing persisted
    assert engine.predict({n: 0.0 for n in FEATURE_NAMES}).model_version == "none"
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "anomaly_detector.pkl").write_bytes(b"not a pickle")
    assert MLEngine(model_dir=str(bad), enabled=True).model_loaded is False


def test_ips_without_firewall_reports_failure_not_success(monkeypatch):
    from sagedral_ml.ips import response

    monkeypatch.setattr(response.shutil, "which", lambda name: None)
    ips = response.IPSModule(enabled=True)
    assert ips.backend == "none"
    assert ips.block_ip("198.51.100.7") is False
    assert ips.block_network("198.51.100.0/24") is False


def test_feedback_retrain_never_uses_synthetic_base(tmp_path, monkeypatch):
    from sagedral_ml.adaptive import AdaptiveLearningManager

    class Cfg(dict):
        def get(self, section, key=None, default=None):
            return dict.get(self, (section, key), default)

    cfg = Cfg({("general", "data_dir"): str(tmp_path / "data"), ("ml", "dataset_upload_dir"): str(tmp_path / "data" / "uploads"),
               ("ml", "base_dataset_dir"): str(tmp_path / "none")})
    assert AdaptiveLearningManager(cfg)._base_dataset() == []
    (tmp_path / "data" / "uploads" / "cicids2018").mkdir(parents=True)
    assert AdaptiveLearningManager(cfg)._base_dataset() == [str(tmp_path / "data" / "uploads" / "cicids2018")]
