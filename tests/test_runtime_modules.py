"""Integrations, HA, backup, observability, capture and orchestrator helpers."""

import copy
import gzip
import os
import queue
import sqlite3
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from sagedral_ml.config import Config, get_config
from sagedral_ml import integrations
from sagedral_ml.integrations import GeoIPResolver, NotificationManager, SIEMExporter, _severity_allowed
from sagedral_ml.observability import MetricsRegistry, process_memory_rss_bytes


def _config(**overrides):
    data = copy.deepcopy(get_config().to_dict())
    for dotted, value in overrides.items():
        section, key = dotted.split(".", 1)
        data[section][key] = value
    return Config(data)


ALERT = {
    "alert_id": "a|1", "src_ip": "198.51.100.1", "dst_ip": "192.168.88.20", "src_port": 1,
    "dst_port": 80, "attack_type": "Port=Scan", "severity": "HIGH", "final_score": 0.9,
    "action_taken": "BLOCKED",
}


# ------------------------------------------------------------------ integrations


def test_severity_gate():
    assert _severity_allowed("HIGH", "MEDIUM")
    assert not _severity_allowed("LOW", "HIGH")


def test_cef_escapes_separators():
    cef = SIEMExporter(_config())._cef(ALERT)
    assert cef.startswith("CEF:0|SAGEDRAL|ML-NIDPS|1.0|1001|Port\\=Scan|8|")
    assert "cs1=a\\|1" in cef


def test_siem_send_respects_enable_and_minimum(monkeypatch):
    exporter = SIEMExporter(_config(**{"siem.enabled": False}))
    submitted = []
    monkeypatch.setattr(exporter._executor, "submit", lambda fn, alert: submitted.append(alert))
    exporter.send(ALERT)
    exporter.config = _config(**{"siem.enabled": True, "siem.minimum_severity": "CRITICAL"})
    exporter.send(ALERT)
    exporter.config = _config(**{"siem.enabled": True, "siem.minimum_severity": "MEDIUM"})
    exporter.send(ALERT)
    assert len(submitted) == 1
    exporter.close()


def test_siem_syslog_and_webhooks(monkeypatch):
    sent = []

    class FakeSocket:
        def __init__(self, family, kind):
            self.kind = kind

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, value):
            pass

        def connect(self, address):
            sent.append(("connect", address))

        def sendall(self, data):
            sent.append(("tcp", data))

        def sendto(self, data, address):
            sent.append(("udp", address))

    posted = []

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def urlopen(req, timeout=5):
        posted.append(req.full_url)
        if "fail" in req.full_url:
            raise OSError("unreachable")
        return FakeResp()

    monkeypatch.setattr(integrations.socket, "socket", FakeSocket)
    monkeypatch.setattr(integrations.request, "urlopen", urlopen)
    urls = ["https://hooks.slack.com/x", "https://x.webhook.office.com/y", "https://siem.example/hook", "https://fail.example"]
    for protocol in ("udp", "tcp"):
        exporter = SIEMExporter(_config(**{"siem.syslog_host": "127.0.0.1", "siem.syslog_protocol": protocol, "siem.webhook_urls": urls}))
        exporter._send_sync(ALERT)
        exporter.close()
    kinds = [item[0] for item in sent]
    assert "udp" in kinds and "tcp" in kinds
    assert len(posted) == 8


def test_notifications_telegram_and_email(monkeypatch):
    opened = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(integrations.request, "urlopen", lambda req, timeout=8: opened.append(req.full_url) or FakeResp())
    mails = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            mails.append("tls")

        def login(self, user, password):
            mails.append("login")

        def send_message(self, message):
            mails.append(message["Subject"])

    monkeypatch.setattr(integrations.smtplib, "SMTP", FakeSMTP)
    manager = NotificationManager(_config(**{
        "notifications.enabled": True,
        "notifications.telegram_bot_token": "tok",
        "notifications.telegram_chat_id": "1",
        "notifications.smtp_host": "smtp.example",
        "notifications.email_sender": "a@example.org",
        "notifications.email_recipients": ["b@example.org"],
        "notifications.smtp_username": "u",
    }))
    assert "Port=Scan" in manager._message(ALERT)
    manager._deliver(ALERT)
    assert opened and "/bottok/sendMessage" in opened[0]
    assert mails == ["tls", "login", "[SAGEDRAL] HIGH - Port=Scan"]
    submitted = []
    monkeypatch.setattr(manager._executor, "submit", lambda fn, alert: submitted.append(alert))
    manager.submit(ALERT)
    manager.submit(dict(ALERT, severity="LOW"))
    assert len(submitted) == 1
    manager.close()


def test_geoip_disabled_and_missing_library():
    assert GeoIPResolver(_config()).country("8.8.8.8") == (None, None)
    resolver = GeoIPResolver(_config(**{"geolocation.enabled": True, "geolocation.db_path": "/nope.mmdb"}))
    assert resolver.country("8.8.8.8") == (None, None)
    resolver.close()


# ------------------------------------------------------------------ observability


def test_metrics_render_counters_gauges_and_labels():
    registry = MetricsRegistry()
    registry.inc("sagedral_flows_total")
    registry.inc("sagedral_alerts_total", labels={"severity": 'HI"GH'})
    registry.set("sagedral_health_status", 1)
    text = registry.render()
    assert "# TYPE sagedral_flows_total counter" in text
    assert 'severity="HI\\"GH"' in text
    assert "# TYPE sagedral_health_status gauge" in text
    assert registry.get("sagedral_flows_total") == 1.0
    assert registry.get("missing") == 0.0
    assert process_memory_rss_bytes() >= 0.0


# ------------------------------------------------------------------ HA


@pytest.mark.asyncio
async def test_ha_sync(monkeypatch):
    from sagedral_ml.database.connection import init_db
    from sagedral_ml.ha import HASyncManager

    await init_db()
    assert (await HASyncManager(_config()).sync_once()) == {"enabled": False, "peers": 0}
    missing = HASyncManager(_config(**{"ha.enabled": True, "ha.shared_secret": ""}))
    assert (await missing.sync_once())["error"] == "shared_secret_missing"
    manager = HASyncManager(_config(**{
        "ha.enabled": True, "ha.shared_secret": "x" * 30, "ha.peer_urls": ["https://a", "https://b"], "ha.node_id": "n1",
    }))
    calls = []

    def fake_post(url, payload, secret):
        calls.append(url)
        if url.endswith("b"):
            raise RuntimeError("peer down")

    monkeypatch.setattr(manager, "_post", fake_post)
    result = await manager.sync_once()
    assert result["succeeded"] == 1 and result["errors"][0]["peer"] == "https://b"
    assert manager.valid_secret("x" * 30) and not manager.valid_secret("nope")
    assert manager.node_id() == "n1"


# ------------------------------------------------------------------ backup


def test_sqlite_backup_and_retention(tmp_path):
    from sagedral_ml.database.backup import DatabaseBackupManager

    db = tmp_path / "x.db"
    sqlite3.connect(str(db)).execute("create table t(a)").connection.commit()
    manager = DatabaseBackupManager(_config(**{
        "database.path": str(db), "database.backup_dir": str(tmp_path / "b"), "database.backup_retention_days": 1,
    }))
    old = tmp_path / "b" / "sagedral-old.db.gz"
    old.parent.mkdir()
    with gzip.open(old, "wb") as handle:
        handle.write(b"x")
    os.utime(old, (time.time() - 5 * 86400, time.time() - 5 * 86400))
    created = manager.run_full_backup()
    assert created and created.endswith(".db.gz")
    assert not old.exists()
    with gzip.open(created, "rb") as handle:
        assert handle.read(16).startswith(b"SQLite format 3")
    missing = DatabaseBackupManager(_config(**{"database.path": str(tmp_path / "nope.db"), "database.backup_dir": str(tmp_path / "b")}))
    assert missing.run_full_backup() is None


def test_postgresql_backup_failure_paths(tmp_path, monkeypatch):
    from sagedral_ml.database.backup import DatabaseBackupManager

    no_dsn = DatabaseBackupManager(_config(**{"database.backend": "postgresql", "database.connection_string": "", "database.backup_dir": str(tmp_path)}))
    assert no_dsn.run_full_backup() is None

    def boom(*args, **kwargs):
        raise FileNotFoundError("pg_dump")

    monkeypatch.setattr(subprocess, "Popen", boom)
    manager = DatabaseBackupManager(_config(**{"database.backend": "postgresql", "database.connection_string": "postgresql+asyncpg://u@h/db", "database.backup_dir": str(tmp_path)}))
    assert manager.run_full_backup() is None


# ------------------------------------------------------------------ capture


class FakeSniffer:
    instances = []

    def __init__(self, iface=None, filter=None, prn=None, store=False):
        self.prn = prn
        self.started = False
        FakeSniffer.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.started = False


def test_packet_capture_lifecycle_and_stats(monkeypatch):
    from sagedral_ml.capture import sniffer

    monkeypatch.setattr(sniffer, "AsyncSniffer", FakeSniffer)
    q = queue.Queue(maxsize=1)
    capture = sniffer.create_packet_capture("scapy", "eth1", q)
    capture.start()
    capture.start()  # already running: no-op
    assert capture.is_running
    FakeSniffer.instances[-1].prn("p1")
    FakeSniffer.instances[-1].prn("p2")  # queue full -> counted drop
    stats = capture.get_stats()
    assert stats["packets_received"] == 1 and stats["packets_dropped_queue_full"] == 1
    assert stats["drop_rate_pct"] == 50.0
    capture.stop()
    assert not capture.is_running
    libpcap = sniffer.create_packet_capture("libpcap", "eth1", queue.Queue())
    libpcap.start()
    libpcap.stop()
    with pytest.raises(ValueError):
        sniffer.create_packet_capture("nope", "eth1", queue.Queue())
    with pytest.raises(ValueError):
        sniffer.PacketCapture("eth1", queue.Queue(), backend="nope")


def test_af_packet_requires_linux(monkeypatch):
    from sagedral_ml.capture import sniffer

    monkeypatch.setattr(sniffer.platform, "system", lambda: "Windows")
    capture = sniffer.AFPacketCapture(interface="eth1", packet_queue=queue.Queue())
    with pytest.raises(RuntimeError):
        capture.start()
    stats = capture.get_stats()
    assert stats["kernel_drops"] == 0
    capture.stop()


# ------------------------------------------------------------------ orchestrator


def test_systemd_notify_without_socket(monkeypatch):
    import sagedral_ml.main as app

    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert app._systemd_notify("READY=1") is False


def test_auto_detect_prefers_bridged_over_nat(monkeypatch):
    import sagedral_ml.main as app

    output = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"
        "3: docker0    inet 172.17.0.1/16 scope global docker0\n"
        "4: enp0s8    inet 192.168.88.50/24 brd 192.168.88.255 scope global enp0s8\n"
    )
    monkeypatch.setattr(app.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output))
    assert app._auto_detect_capture_interface(None) == "enp0s8"
    # F-006: an explicit interface that never shows up still falls back when
    # allow_fallback=True (default), but only after retrying — use a tiny
    # retry budget here so the test stays fast.
    assert app._auto_detect_capture_interface(
        "does-not-exist0", retries=1, initial_delay=0.0
    ) == "enp0s8"
    monkeypatch.setattr(app.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=""))
    assert app._auto_detect_capture_interface(None) == "eth0"


def test_explicit_interface_retried_before_any_fallback(monkeypatch):
    """F-006 regression: a transiently-missing explicit interface must be
    retried, and must NOT silently resolve to a different interface (e.g. a
    Docker bridge) while it is only temporarily gone.
    """
    import sagedral_ml.main as app

    states = iter(["down", "down", "up"])  # 2 failed attempts, then ready.
    monkeypatch.setattr(
        app, "_interface_operstate", lambda name: next(states, "up")
    )
    sleeps = []
    monkeypatch.setattr(app.time, "sleep", lambda s: sleeps.append(s))

    result = app._auto_detect_capture_interface(
        "enxc817f57cadc8", retries=5, initial_delay=0.01
    )
    assert result == "enxc817f57cadc8"
    assert len(sleeps) == 2  # retried twice before the interface came back


def test_explicit_interface_missing_refuses_fallback_when_disabled(monkeypatch):
    """F-006: when auto_fallback_interface=false, exhausting retries on a
    missing explicit interface must raise instead of guessing another one.
    """
    import sagedral_ml.main as app

    monkeypatch.setattr(app, "_interface_operstate", lambda name: None)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)

    import pytest

    with pytest.raises(RuntimeError):
        app._auto_detect_capture_interface(
            "enxc817f57cadc8",
            allow_fallback=False,
            retries=2,
            initial_delay=0.0,
        )


def test_capture_thread_restarts_after_crash(monkeypatch):
    import sagedral_ml.main as app

    stop = threading.Event()
    attempts = []

    class Flaky:
        is_running = False

        def start(self):
            attempts.append(1)
            if len(attempts) >= 2:
                stop.set()
            raise RuntimeError("no such device")

        def stop(self):
            pass

        def get_stats(self):
            return {}

    monkeypatch.setattr(app, "create_packet_capture", lambda **kwargs: Flaky())
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app.capture_thread_worker("eth9", queue.Queue(), "", True, stop)
    assert len(attempts) == 2


def test_capture_thread_watchdog_restarts_idle_sniffer(monkeypatch):
    import sagedral_ml.main as app

    stop = threading.Event()
    stopped = []

    class Idle:
        def __init__(self):
            self.is_running = False

        def start(self):
            self.is_running = True

        def stop(self):
            self.is_running = False
            stopped.append(1)
            stop.set()

        def get_stats(self):
            return {"packets_received": 10, "last_packet_seen_sec_ago": 999}

    monkeypatch.setattr(app, "create_packet_capture", lambda **kwargs: Idle())
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app.capture_thread_worker("eth9", queue.Queue(), "", True, stop, watchdog_idle_seconds=30)
    assert stopped


def test_evaluate_model_script(tmp_path):
    from sagedral_ml.data.production_dataset import write_production_dataset_csv
    from sagedral_ml.scripts.evaluate_model import evaluate_models
    from sagedral_ml.scripts.train_model import train_models

    csv_path = write_production_dataset_csv(str(tmp_path / "d.csv"), samples_per_class=20, random_state=3)
    train_models(csv_path, str(tmp_path / "m"))
    evaluate_models(csv_path, str(tmp_path / "m"))
    with pytest.raises(FileNotFoundError):
        evaluate_models(csv_path, str(tmp_path / "empty"))
