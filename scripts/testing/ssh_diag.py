#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAGEDRAL-ML — SSH Live Verifier & Root-Cause Diagnostician (Attacker -> Linux)
==============================================================================
Menghubungkan laptop Attacker (Windows, 192.168.88.10) langsung ke laptop Linux
SAGEDRAL-ML (192.168.88.1 / 10.10.10.1) lewat OpenSSH bawaan Windows.

Dipakai oleh:
  1. `scripts/testing/attacker_gui.py` (konfirmasi otomatis tiap skenario + tab
     Diagnostik SSH, untuk membedakan masalah KURANG TRAINING vs SOURCE CODE vs
     KONFIGURASI JARINGAN).
  2. CLI terminal / agent pengembang:
       python scripts/testing/ssh_diag.py test   --ssh gaio@192.168.88.1
       python scripts/testing/ssh_diag.py health --ssh gaio@192.168.88.1
       python scripts/testing/ssh_diag.py model  --ssh gaio@192.168.88.1
       python scripts/testing/ssh_diag.py alerts --ssh gaio@192.168.88.1 --limit 20
       python scripts/testing/ssh_diag.py token  --ssh gaio@192.168.88.1
       python scripts/testing/ssh_diag.py unblock --ssh gaio@192.168.88.1
       python scripts/testing/ssh_diag.py sync   --ssh gaio@192.168.88.1
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_SSH_TARGET = os.environ.get("SAGEDRAL_SSH", "gaio@192.168.88.1")

# Ekspektasi tiap skenario di attacker_gui.py (label kelas, butuh_ml, harap_aksi)
SCENARIO_EXPECT_META: Dict[str, Dict[str, Any]] = {
    "S1":  {"label": "NORMAL",        "flow_kind": "multi_pkt",  "expect_alert": False, "expect_block": False},
    "S2":  {"label": "PortScan",      "flow_kind": "spoof_1pkt", "expect_alert": True,  "expect_block": False,
            "note": "Scan terdistribusi src acak: menguji korelasi BEH-001b (per-dst >=15 src & >=15 port)."},
    "S2c": {"label": "PortScan",      "flow_kind": "spoof_1src", "expect_alert": True,  "expect_block": True,
            "fixed_src_param": "src_ip"},
    "S3":  {"label": "DDoS",          "flow_kind": "spoof_1pkt", "expect_alert": True,  "expect_block": False,
            "note": "SYN flood src palsu acak: BEH-005 sengaja ALERTED tanpa BLOCK (source_reliable=False)."},
    "S3i": {"label": "DDoS",          "flow_kind": "spoof_1src", "expect_alert": True,  "expect_block": True,
            "fixed_src_param": "src_ip"},
    "S4":  {"label": "DDoS",          "flow_kind": "spoof_1pkt", "expect_alert": True,  "expect_block": False,
            "note": "UDP flood src palsu acak: BEH-005b korelasi per-tujuan lintas-protokol (>=300 flow)."},
    "S5":  {"label": "BruteForce",    "flow_kind": "spoof_1pkt", "expect_alert": True,  "expect_block": False,
            "note": "Brute force terdistribusi src acak: menguji korelasi BEH-003b (>=60 percobaan, >=10 src ke port auth)."},
    "S5b": {"label": "BruteForce",    "flow_kind": "spoof_1src", "expect_alert": True,  "expect_block": True,
            "fixed_src_param": "src_ip"},
    "S6":  {"label": "DoS_Slowloris", "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False,
            "note": "Slowloris memakai koneksi tahan-lama; flow di-emit saat active_flow_timeout tercapai."},
    "S7":  {"label": "WebAttack",     "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False,
            "note": "SQLi/XSS/traversal HTTP nyata: dideteksi L7 payload_inspector.py + model ML."},
    "S8":  {"label": "Botnet",        "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
    "S9":  {"label": "Infiltration",  "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
    "S10": {"label": "Exfiltration",  "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
    "S11": {"label": "DDoS",          "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
    "S12": {"label": "PortScan",      "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
    "S13": {"label": "BruteForce",    "flow_kind": "multi_pkt",  "expect_alert": True,  "expect_block": False},
}


def _host_part(ssh_target: str) -> str:
    target = (ssh_target or "").strip()
    return target.split("@", 1)[-1] if "@" in target else target


def clean_stale_known_host(host: str) -> None:
    try:
        subprocess.run(["ssh-keygen", "-R", host], capture_output=True, text=True, timeout=5)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# KREDENSIAL SESI — supaya laptop attacker MANA PUN bisa konek "cuma pakai
# password" tanpa harus mendaftarkan SSH key dulu.
#
#   • password      : password login SSH user Linux (mis. password `gaio`).
#   • sudo_password : opsional, jika sudo di Linux BUKAN NOPASSWD. Default lab
#                     memakai passwordless sudo (dipasang start_lab.sh), jadi
#                     biasanya ini dibiarkan kosong.
#
# Diisi oleh attacker_gui.py (field password) atau env var untuk pemakaian CLI:
#   set SAGEDRAL_SSH_PASS=...   &  (opsional) set SAGEDRAL_SUDO_PASS=...
# Jika password kosong, koneksi otomatis jatuh ke SSH key / ssh-agent (perilaku
# lama tetap jalan untuk laptop yang key-nya sudah terdaftar).
# ---------------------------------------------------------------------------
_CREDS: Dict[str, Optional[str]] = {
    "password": os.environ.get("SAGEDRAL_SSH_PASS") or None,
    "sudo_password": os.environ.get("SAGEDRAL_SUDO_PASS") or None,
}


def set_credentials(password: Optional[str] = None, sudo_password: Optional[str] = None) -> None:
    """Simpan kredensial untuk seluruh panggilan SSH berikutnya di sesi ini.

    String kosong dianggap "tidak ada" (jatuh ke SSH key / passwordless sudo).
    """
    _CREDS["password"] = (password or "").strip() or None
    if sudo_password is not None:
        _CREDS["sudo_password"] = sudo_password.strip() or None


def get_sudo_password() -> Optional[str]:
    return _CREDS.get("sudo_password")


def _parse_target(ssh_target: str) -> Tuple[str, str, int]:
    """'user@host[:port]' -> (user, host, port). Default user = pengguna OS."""
    target = (ssh_target or DEFAULT_SSH_TARGET).strip()
    user = os.environ.get("USERNAME") or os.environ.get("USER") or "root"
    if "@" in target:
        user, target = target.split("@", 1)
    host, port = target, 22
    if ":" in target:
        host, port_s = target.rsplit(":", 1)
        if port_s.isdigit():
            port = int(port_s)
    return user, host, port


def _have_paramiko() -> bool:
    try:
        import paramiko  # noqa: F401
        return True
    except Exception:
        return False


def _paramiko_exec(
    ssh_target: str,
    remote_cmd: str,
    stdin_text: Optional[str],
    timeout: float,
) -> Tuple[int, str, str]:
    """Eksekusi via paramiko (pure-Python SSH). Mendukung login PASSWORD, lalu
    jatuh ke SSH key / ssh-agent bila password tidak diisi. Host key diterima
    otomatis (AutoAddPolicy) sehabis — sehingga tidak ada drama known_hosts."""
    import paramiko

    user, host, port = _parse_target(ssh_target)
    password = _CREDS.get("password")
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_timeout = min(timeout, 8.0)
    try:
        cli.connect(
            hostname=host,
            port=port,
            username=user,
            password=password,
            # Kalau password dipakai, jangan paksa cari key; tapi tetap izinkan
            # agent/key sebagai cadangan untuk laptop yang sudah terdaftar.
            look_for_keys=True,
            allow_agent=True,
            timeout=connect_timeout,
            auth_timeout=max(connect_timeout, 10.0),
            banner_timeout=max(connect_timeout, 10.0),
        )
    except paramiko.AuthenticationException:
        return 255, "", (
            f"Autentikasi SSH ke {user}@{host} DITOLAK. Isi password Linux yang benar "
            "di field 'Password' (atau daftarkan SSH key). "
        )
    except paramiko.SSHException as exc:
        return 255, "", f"Gagal membuka koneksi SSH ke {host}:{port}: {exc}"
    except OSError as exc:
        return 124, "", (
            f"Tidak bisa menjangkau {host}:{port} ({exc}). Pastikan kabel lab terpasang "
            "dan IP attacker tidak sedang diblokir IPS."
        )

    try:
        chan = cli.get_transport().open_session(timeout=connect_timeout)
        chan.settimeout(timeout)
        chan.exec_command(remote_cmd)
        if stdin_text is not None:
            chan.sendall(stdin_text.encode("utf-8"))
        chan.shutdown_write()

        out_parts: List[bytes] = []
        err_parts: List[bytes] = []
        deadline = time.monotonic() + timeout
        while True:
            while chan.recv_ready():
                out_parts.append(chan.recv(65536))
            while chan.recv_stderr_ready():
                err_parts.append(chan.recv_stderr(65536))
            if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                chan.close()
                return 124, "", f"SSH timeout ke {host} ({timeout:.0f}s)."
            time.sleep(0.02)
        # Kuras sisa buffer setelah proses selesai.
        while chan.recv_ready():
            out_parts.append(chan.recv(65536))
        while chan.recv_stderr_ready():
            err_parts.append(chan.recv_stderr(65536))

        rc = chan.recv_exit_status()
        out = b"".join(out_parts).decode("utf-8", "replace")
        err = b"".join(err_parts).decode("utf-8", "replace")
        return rc, out, err
    finally:
        try:
            cli.close()
        except Exception:
            pass


def _openssh_exec(
    ssh_target: str,
    remote_cmd: str,
    stdin_text: Optional[str],
    timeout: float,
) -> Tuple[int, str, str]:
    """Cadangan bila paramiko tidak tersedia: OpenSSH bawaan Windows. Hanya bisa
    key-based (BatchMode) karena jendela .exe tidak punya console untuk mengetik
    password — makanya paramiko jadi jalur utama untuk login via password."""
    target = (ssh_target or DEFAULT_SSH_TARGET).strip()
    base_cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5",
        target,
        remote_cmd,
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    for attempt in range(2):
        try:
            proc = subprocess.run(
                base_cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=creationflags,
            )
        except FileNotFoundError:
            return 127, "", "OpenSSH client (ssh.exe) tidak ditemukan dan paramiko tidak terpasang."
        except subprocess.TimeoutExpired:
            return 124, "", (
                f"SSH timeout ke {target} ({timeout:.0f}s). Pastikan kabel lab terpasang "
                "dan IP attacker tidak terblokir."
            )
        if attempt == 0 and "REMOTE HOST IDENTIFICATION HAS CHANGED" in (proc.stderr or ""):
            clean_stale_known_host(_host_part(target))
            continue
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    return 1, "", "SSH gagal setelah membersihkan known_hosts lama."


def ssh_exec(
    ssh_target: str,
    remote_cmd: str,
    stdin_text: Optional[str] = None,
    timeout: float = 18.0,
) -> Tuple[int, str, str]:
    """Jalankan perintah non-interaktif di Linux. Memakai paramiko (login via
    PASSWORD atau SSH key) bila tersedia, jika tidak jatuh ke OpenSSH bawaan."""
    if _have_paramiko():
        return _paramiko_exec(ssh_target, remote_cmd, stdin_text, timeout)
    return _openssh_exec(ssh_target, remote_cmd, stdin_text, timeout)


# Skrip Python yang dieksekusi di sisi Linux (kompatibel PostgreSQL maupun SQLite!)
_REMOTE_PROBE_PY = r'''
import asyncio, json, os, subprocess, sys, time, urllib.request
os.environ.setdefault("SAGEDRAL_CONFIG_PATH", "/etc/sagedral/config.toml")

out = {"ok": True, "ts": time.time(), "errors": []}
mode = os.environ.get("DIAG_MODE", "snapshot")
since_id = int(os.environ.get("DIAG_SINCE_ID", "0") or 0)
alert_limit = int(os.environ.get("DIAG_LIMIT", "30") or 30)
victim_ip = os.environ.get("DIAG_VICTIM", "192.168.20.50")

def sh(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return (r.stdout or "").strip()
    except Exception as e:
        return f"err: {e}"

out["hostname"] = sh("hostname")
out["service_active"] = (sh("systemctl is-active sagedral-ml") == "active")
out["ip_forward"] = sh("cat /proc/sys/net/ipv4/ip_forward")
out["ifaces"] = sh("ip -br -4 addr show | grep -E 'enx|vlan88|vlan20|enp' || true")
nft_raw = sh("nft list set inet sagedral blocklist 2>/dev/null || true")
import re
m = re.search(r"elements\s*=\s*\{([^}]*)\}", nft_raw, re.S)
out["nft_blocklist"] = [x.strip() for x in m.group(1).split(",") if x.strip()] if m else []

try:
    from sagedral_ml.config import get_config
    cfg = get_config()
    out["config"] = {
        "db_backend": cfg.get("database", "backend", "sqlite"),
        "capture_interface": cfg.get("capture", "interface", ""),
        "exclude_ssh_traffic": cfg.get("capture", "exclude_ssh_traffic", False),
        "min_packets": cfg.get("ml", "min_packets", 3),
        "anomaly_threshold": cfg.get("ml", "anomaly_threshold", 0.7),
        "classifier_threshold": cfg.get("ml", "classifier_threshold", 0.6),
        "alert_threshold": cfg.get("decision", "alert_threshold", 0.5),
        "block_threshold": cfg.get("decision", "block_threshold", 0.7),
        "active_flow_timeout": cfg.get("feature_extraction", "active_flow_timeout", 60),
        "flow_timeout": cfg.get("feature_extraction", "flow_timeout", 60),
        "l7_enabled": cfg.get("l7", "enabled", True),
        "whitelist": cfg.get("ips", "whitelist", []),
        "behavior": cfg.get("behavior") or {},
    }
    api_port = int(cfg.get("api", "port", 8000) or 8000)
except Exception as exc:
    out["errors"].append(f"config: {exc}")
    cfg = None
    api_port = 8000

# Query DB async (PostgreSQL maupun SQLite) + ambil user admin untuk status live
async def _query_db():
    from sqlalchemy import select, func
    from sagedral_ml.database import connection as db_conn
    from sagedral_ml.database.models import AlertModel, BlockedIPModel, UserModel
    if db_conn.AsyncSessionLocal is None:
        await db_conn.init_db()
    async with db_conn.AsyncSessionLocal() as db:
        max_id = int((await db.execute(select(func.max(AlertModel.id)))).scalar() or 0)
        q = select(AlertModel)
        if since_id > 0:
            q = q.where(AlertModel.id > since_id)
        q = q.order_by(AlertModel.id.desc()).limit(alert_limit)
        rows = (await db.execute(q)).scalars().all()
        alerts = []
        for r in rows:
            d = r.to_dict()
            d.pop("feature_vector", None)
            alerts.append(d)
        b_rows = (await db.execute(
            select(BlockedIPModel).where(BlockedIPModel.is_active == 1).order_by(BlockedIPModel.blocked_at.desc()).limit(30)
        )).scalars().all()
        u = (await db.execute(select(UserModel).order_by(UserModel.id.asc()).limit(1))).scalars().first()
        u_info = (u.id, u.username, u.role, int(getattr(u, "token_version", 0) or 0)) if u else None
        return max_id, alerts, [b.to_dict() for b in b_rows], u_info

if cfg is not None:
    u_info = None
    try:
        max_id, alerts, active_blocks, u_info = asyncio.run(_query_db())
        out["max_alert_id"] = max_id
        out["alerts"] = alerts
        out["active_blocks"] = active_blocks
    except Exception as exc:
        out["errors"].append(f"db: {exc}")
        out["max_alert_id"] = 0
        out["alerts"] = []
        out["active_blocks"] = []

    try:
        from sagedral_ml.auth.security import create_access_token
        if u_info:
            tok = create_access_token(u_info[0], u_info[1], u_info[2], token_version=u_info[3])
        else:
            tok = create_access_token(1, "admin", "admin", token_version=0)
        req = urllib.request.Request(
            f"http://127.0.0.1:{api_port}/api/v1/status/details",
            headers={"Authorization": f"Bearer {tok}"},
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            out["live"] = json.loads(resp.read().decode())
    except Exception as exc:
        out["errors"].append(f"live_api: {exc}")
        out["live"] = {}

    try:
        from sagedral_ml.data.campaign import get_campaign_manager, base_dataset_paths
        cm = get_campaign_manager(cfg)
        out["campaign_token"] = cm.token()
        out["campaign"] = cm.status()
        out["campaign_total_rows"] = cm.total_rows()
        out["base_datasets"] = base_dataset_paths(cfg)
    except Exception as exc:
        out["errors"].append(f"campaign: {exc}")

    try:
        from pathlib import Path
        from sagedral_ml.detection.ml_engine import resolve_model_artifact_dir
        mdir = Path(resolve_model_artifact_dir(str(cfg.get("ml", "model_dir", "/var/lib/sagedral-ml/models"))))
        meta_file = mdir / "model_metadata.json"
        if meta_file.exists():
            out["model_metadata"] = json.loads(meta_file.read_text(encoding="utf-8"))
    except Exception as exc:
        out["errors"].append(f"model_meta: {exc}")

if mode == "health":
    out["journal_tail"] = sh("journalctl -u sagedral-ml -n 15 --no-pager -o short-iso 2>/dev/null || true")
    repo_obs = "/home/" + (os.environ.get("SUDO_USER") or "") + "/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/testing-reports/observer/latest.md"
    if os.path.isfile(repo_obs):
        try:
            out["observer_md"] = open(repo_obs, encoding="utf-8", errors="replace").read()[-2500:]
        except Exception:
            pass

print(json.dumps(out, default=str))
'''


def probe_linux(
    ssh_target: str,
    mode: str = "snapshot",
    since_id: int = 0,
    limit: int = 30,
    victim_ip: str = "192.168.20.50",
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """Ambil snapshot lengkap dari sensor Linux lewat SSH (1 roundtrip)."""
    # Default lab: sudo NOPASSWD (dipasang start_lab.sh). Jika laptop ini butuh
    # password sudo, kita pakai `sudo -S` dan kirim password sebagai BARIS PERTAMA
    # stdin; sisa stdin (skrip probe) tetap diteruskan ke python.
    sudo_pw = get_sudo_password()
    if sudo_pw:
        sudo = "sudo -S -p ''"
        stdin_payload = sudo_pw + "\n" + _REMOTE_PROBE_PY
    else:
        sudo = "sudo"
        stdin_payload = _REMOTE_PROBE_PY
    remote_cmd = (
        f"{sudo} DIAG_MODE={mode} DIAG_SINCE_ID={int(since_id)} DIAG_LIMIT={int(limit)} "
        f"DIAG_VICTIM={victim_ip} SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml "
        "/opt/sagedral-ml/venv/bin/python -"
    )
    rc, out, err = ssh_exec(ssh_target, remote_cmd, stdin_text=stdin_payload, timeout=timeout)
    if rc != 0:
        hint = (
            "Tips koneksi:\n"
            "  • Isi field 'Password' dengan password login Linux (tanpa perlu daftar SSH key).\n"
            "  • Jika sudo butuh password, isi juga 'Password sudo'.\n"
            "  • Sekali di laptop Linux: git pull && bash scripts/start_lab.sh "
            "(memasang whitelist + sudo diagnostik NOPASSWD)."
        )
        raise RuntimeError(f"SSH gagal (rc={rc}): {(err or out).strip()}\n{hint}")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("{")]
    if not lines:
        raise RuntimeError(f"Output probe tidak valid: {(out or err)[:300]}")
    return json.loads(lines[-1])


def fetch_campaign_token(ssh_target: str) -> str:
    data = probe_linux(ssh_target, mode="snapshot", limit=1)
    tok = str(data.get("campaign_token") or "").strip()
    if not tok:
        raise RuntimeError("Token kampanye kosong di Linux (cek error: %s)" % data.get("errors"))
    return tok


def unblock_lab_hosts(ssh_target: str, attacker_ip: str = "192.168.88.10", victim_ip: str = "192.168.20.50") -> str:
    cmd = (
        "sudo bash -c '"
        f"SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml /usr/local/bin/sagedral-ml unblock {attacker_ip} 2>/dev/null || true; "
        f"SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml /usr/local/bin/sagedral-ml unblock {victim_ip} 2>/dev/null || true; "
        f"nft delete element inet sagedral blocklist \"{{ {attacker_ip} }}\" 2>/dev/null || true; "
        f"nft delete element inet sagedral blocklist \"{{ {victim_ip} }}\" 2>/dev/null || true; "
        "nft list set inet sagedral blocklist 2>/dev/null || true'"
    )
    rc, out, err = ssh_exec(ssh_target, cmd, timeout=15.0)
    if rc != 0:
        raise RuntimeError((err or out).strip())
    return (out or "Blocklist dibersihkan untuk host lab.").strip()


def sync_and_restart_linux(ssh_target: str) -> str:
    """Git pull + update.sh --no-backup di repo Linux lewat SSH."""
    cmd = (
        "bash -lc '"
        "REPO=$(find \"$HOME\" -maxdepth 2 -name peskiza.md -printf \"%h\\n\" 2>/dev/null | head -n1); "
        "if [ -z \"$REPO\" ] && [ -f /opt/sagedral-ml/src/.synced_from ]; then REPO=$(cat /opt/sagedral-ml/src/.synced_from); fi; "
        "[ -n \"$REPO\" ] || { echo \"Repo SAGEDRAL-ML tidak ditemukan di Linux\"; exit 1; }; "
        "echo \"Repo: $REPO\"; "
        "git -C \"$REPO\" pull --ff-only && sudo bash \"$REPO/scripts/update.sh\" --no-pull --no-backup"
        "'"
    )
    rc, out, err = ssh_exec(ssh_target, cmd, timeout=90.0)
    if rc != 0:
        raise RuntimeError(f"Update gagal (rc={rc}):\n{(out + chr(10) + err).strip()}")
    return out.strip()


def _class_sample_count(meta: Dict[str, Any], label: str) -> Optional[int]:
    for key in ("class_distribution", "rows_per_class", "train_distribution", "label_counts"):
        dist = meta.get(key)
        if isinstance(dist, dict) and label in dist:
            try:
                return int(dist[label])
            except (TypeError, ValueError):
                pass
    return None


def diagnose_scenario(
    scn_key: str,
    target_ip: str,
    params: Dict[str, str],
    before: Optional[Dict[str, Any]],
    after: Dict[str, Any],
) -> str:
    """Bandingkan snapshot sebelum & sesudah skenario -> hasilkan verdict +
    diagnosis akar masalah: JARINGAN vs SOURCE CODE vs KURANG TRAINING DATA."""
    meta = SCENARIO_EXPECT_META.get(scn_key, {
        "label": "UNKNOWN", "flow_kind": "multi_pkt", "expect_alert": True, "expect_block": False
    })
    exp_label = meta["label"]
    flow_kind = meta["flow_kind"]
    expect_alert = meta["expect_alert"]
    expect_block = meta["expect_block"]

    live_b = (before or {}).get("live") or {}
    live_a = after.get("live") or {}
    cfg = after.get("config") or {}
    model_meta = after.get("model_metadata") or {}

    dpkt = int(live_a.get("packets_captured_total", 0)) - int(live_b.get("packets_captured_total", 0)) if before else int(live_a.get("packets_captured_total", 0))
    dflow = int(live_a.get("flows_processed_total", 0)) - int(live_b.get("flows_processed_total", 0)) if before else int(live_a.get("flows_processed_total", 0))
    active_flows = int(live_a.get("active_flows_count", 0))
    psi = live_a.get("drift_psi")
    psi_str = f"{psi:.3f}" if isinstance(psi, (int, float)) else "n/a"

    all_new = after.get("alerts") or []
    # Fokus ke alert yang terkait target (atau subnet victim 192.168.20.x utk S9)
    relevant: List[Dict[str, Any]] = []
    fixed_src = params.get(meta.get("fixed_src_param", ""), "").strip() if meta.get("fixed_src_param") else ""
    for a in all_new:
        dst = str(a.get("dst_ip") or "")
        src = str(a.get("src_ip") or "")
        if dst == target_ip or (scn_key == "S9" and dst.startswith("192.168.20.")) or (fixed_src and src == fixed_src):
            relevant.append(a)

    nft_before = set((before or {}).get("nft_blocklist") or [])
    nft_after = set(after.get("nft_blocklist") or [])
    new_blocks = sorted(nft_after - nft_before) if before else sorted(nft_after)
    whitelist = set(str(x) for x in (cfg.get("whitelist") or []))

    lines = [
        "",
        "=" * 72,
        f"🔍 KONFIRMASI SSH LINUX — Skenario {scn_key} (Harapan: {exp_label})",
        "=" * 72,
        f"  Sensor Linux   : {after.get('hostname')} · service={'AKTIF' if after.get('service_active') else 'MATI'} · iface={live_a.get('interface') or cfg.get('capture_interface')}",
        f"  Model Aktif    : {live_a.get('ml_model_version')} ({live_a.get('ml_model_source')}) · Drift PSI={psi_str}",
        f"  Delta Sensor   : +{dpkt} paket capture · +{dflow} flow selesai dievaluasi · {active_flows} flow masih aktif",
        f"  Alert Baru     : {len(relevant)} relevan ke target (total alert baru: {len(all_new)})",
        f"  Blocklist nft  : +{len(new_blocks)} IP baru ({', '.join(new_blocks[:5]) or 'tidak ada perubahan'})",
    ]
    if meta.get("note"):
        lines.append(f"  Catatan Desain : {meta['note']}")

    for a in relevant[:6]:
        sigs = ", ".join(a.get("signature_matched") or []) or "-"
        ml_cls = a.get("ml_attack_class") or "-"
        ml_sc = a.get("ml_anomaly_score")
        ml_cf = a.get("ml_confidence")
        ml_sc_s = f"{ml_sc:.2f}" if isinstance(ml_sc, (int, float)) else "-"
        ml_cf_s = f"{ml_cf:.2f}" if isinstance(ml_cf, (int, float)) else "-"
        lines.append(
            f"    • [{a.get('action_taken')}] {a.get('src_ip')} -> {a.get('dst_ip')}:{a.get('dst_port')} "
            f"| {a.get('attack_type')} ({a.get('severity')}) | final={a.get('final_score', 0):.2f} "
            f"| ML={ml_cls}(anom={ml_sc_s}, conf={ml_cf_s}) | rules=[{sigs}]"
        )
    if len(relevant) > 6:
        lines.append(f"    ... dan {len(relevant) - 6} alert lainnya.")

    lines.append("-" * 72)
    # ---------------- LOGIKA DIAGNOSIS AKAR MASALAH ----------------
    if not after.get("service_active"):
        lines.append("❌ VERDICT: GAGAL SISTEM — Service `sagedral-ml` di Linux TIDAK AKTIF.")
        lines.append("👉 TINDAKAN: Jalankan `sudo systemctl restart sagedral-ml` atau cek tab Diagnostik SSH.")
        lines.append("=" * 72)
        return "\n".join(lines)

    if before is not None and dpkt <= 0:
        lines.append("❌ VERDICT: GAGAL JARINGAN / CAPTURE (0 paket sampai sensor).")
        lines.append(
            f"👉 AKAR MASALAH: KONFIGURASI JARINGAN/CAPTURE (bukan ML/kode). Interface capture saat ini "
            f"'{live_a.get('interface')}'. Pastikan kabel attacker->ether2(VLAN88), victim->ether3(VLAN20), "
            "dan `bash scripts/start_lab.sh` sudah dijalankan di Linux."
        )
        lines.append("=" * 72)
        return "\n".join(lines)

    # Skenario S1: Traffic Normal (harus 0 alert)
    if not expect_alert:
        if not relevant:
            lines.append("✅ VERDICT: LULUS (0 False Positive pada trafik normal).")
            lines.append("👉 KESIMPULAN: Baseline sehat — trafik HTTP normal tidak salah dideteksi.")
        else:
            lines.append(f"❌ VERDICT: FALSE POSITIVE ({len(relevant)} alert muncul pada trafik NORMAL!).")
            ml_fp = any((a.get("ml_anomaly_score") or 0) >= float(cfg.get("anomaly_threshold", 0.7)) for a in relevant)
            rule_fp = [r for a in relevant for r in (a.get("signature_matched") or [])]
            if ml_fp and not rule_fp:
                lines.append(
                    f"👉 AKAR MASALAH: PERLU TAMBAH TRAINING DATA (Drift PSI={psi_str}). Model ML menganggap "
                    "pola jaringan lab ini asing/anomali. Jalankan tab 'Kampanye Training' agar trafik NORMAL "
                    "jaringan sendiri ikut dilatih, lalu klik Retrain."
                )
            elif rule_fp:
                lines.append(
                    f"👉 AKAR MASALAH: PERBAIKI SOURCE CODE RULE — Aturan {sorted(set(rule_fp))} memicu "
                    "false-positive pada trafik normal. Tinjau threshold di `signature_engine.py` / `behavior.py`."
                )
            else:
                lines.append("👉 AKAR MASALAH: Periksa kombinasi bobot `decision_engine.py` & threshold alert.")
        lines.append("=" * 72)
        return "\n".join(lines)

    # Skenario Serangan (S2..S13): bila 0 flow selesai dievaluasi
    if before is not None and dflow <= 0 and not relevant:
        if active_flows > 0:
            lines.append(
                f"⏳ VERDICT: BELUM DI-EMIT ({active_flows} flow masih aktif tertahan di FlowAggregator)."
            )
            lines.append(
                f"👉 AKAR MASALAH: PIPELINE TIMING (`features/extractor.py`). Koneksi panjang seperti {scn_key} "
                f"baru di-emit setelah `active_flow_timeout={cfg.get('active_flow_timeout')}s` atau saat socket "
                "ditutup. Klik tombol '🔍 Cek Ulang via SSH' setelah ~15-30 detik, atau kecilkan "
                "`active_flow_timeout` di config/source code."
            )
        else:
            lines.append("❌ VERDICT: GAGAL PIPELINE — Paket sampai sensor, tetapi 0 flow masuk DetectionPipeline.")
            lines.append("👉 AKAR MASALAH: PERBAIKI SOURCE CODE (`capture/sniffer.py` atau `features/extractor.py`).")
        lines.append("=" * 72)
        return "\n".join(lines)

    # Skenario Serangan: flow sudah dievaluasi tapi 0 alert!
    if not relevant:
        lines.append(f"❌ VERDICT: TIDAK TERDETEKSI (0 alert untuk harapan '{exp_label}').")
        if flow_kind in ("spoof_1pkt", "spoof_1src"):
            beh = cfg.get("behavior") or {}
            lines.append(
                f"👉 AKAR MASALAH: SOURCE CODE RULE / KORELASI (BUKAN kurang training ML!).\n"
                f"   Alasan pasti: skenario {scn_key} mengirim paket spoofed 1-paket/flow, sedangkan "
                f"`ml.min_packets={cfg.get('min_packets', 3)}` sengaja melewatkan flow <3 paket dari ML. "
                "Deteksi skenario ini 100% bergantung pada `detection/behavior.py` & `signature_engine.py`.\n"
                f"   Threshold aktif saat ini: port_scan={beh.get('port_scan_distinct_ports')}, "
                f"dist_scan_src={beh.get('distributed_scan_distinct_sources')}/ports={beh.get('distributed_scan_distinct_ports')}, "
                f"flood_syn={beh.get('target_flood_threshold')}, flood_any={beh.get('target_flood_any_protocol_threshold')}, "
                f"brute={beh.get('brute_force_attempts')}, dist_brute={beh.get('distributed_brute_force_attempts')}."
            )
        elif scn_key == "S7":
            lines.append(
                f"👉 AKAR MASALAH: CEK SOURCE CODE L7 (`detection/payload_inspector.py`, l7.enabled={cfg.get('l7_enabled')}) "
                f"& `decision_engine.py`! Request HTTP SQLi/XSS seharusnya ditangkap L7 rules walau ML berbasis flow."
            )
        else:
            n_samp = _class_sample_count(model_meta, exp_label)
            samp_info = f"hanya {n_samp} sampel" if n_samp is not None else "jumlah sampel terbatas/tidak seimbang"
            lines.append(
                f"👉 AKAR MASALAH: KURANG DATA TRAINING (+ cek fitur/rule kelas '{exp_label}').\n"
                f"   +{dflow} flow sudah dinilai pipeline, tetapi skor di bawah `alert_threshold={cfg.get('alert_threshold')}`.\n"
                f"   Kelas '{exp_label}' di model saat ini memiliki {samp_info} (Drift PSI={psi_str}).\n"
                f"   Solusi: (1) Jalankan Tab 'Kampanye Training' dengan mencentang '{exp_label}' lalu klik Retrain;\n"
                f"           (2) Jika pola real-world '{exp_label}' tetap sulit bagi 28 fitur flow, tambahkan rule "
                f"pendukung di `detection/behavior.py` / `signature_engine.py`."
            )
        lines.append("=" * 72)
        return "\n".join(lines)

    # Ada alert! Cek apakah kelas & aksi sesuai harapan
    matched_cls = [a for a in relevant if a.get("attack_type") == exp_label]
    got_types = sorted(set(str(a.get("attack_type")) for a in relevant))
    got_actions = sorted(set(str(a.get("action_taken")) for a in relevant))
    src_whitelisted = all(str(a.get("src_ip")) in whitelist for a in relevant)

    if matched_cls:
        if expect_block and "BLOCKED" not in got_actions and fixed_src not in nft_after:
            if src_whitelisted:
                lines.append(
                    f"✅ VERDICT: DETEKSI TEPAT ({exp_label}), BLOCK DITAHAN KARENA WHITELIST LAB."
                )
                lines.append(
                    "👉 INFO: IP sumber ada di `[ips].whitelist` agar laptop attacker tidak terkunci dari SSH/API."
                )
            else:
                lines.append(
                    f"⚠️ VERDICT: PARTIAL — Kelas '{exp_label}' TERDETEKSI, tetapi aksi {got_actions} (harapan BLOCKED)."
                )
                lines.append(
                    f"👉 AKAR MASALAH: SOURCE CODE (`decision_engine.py` / `block_threshold={cfg.get('block_threshold')}`). "
                    "Skor final belum mencapai ambang blokir atau `source_reliable=False`."
                )
        else:
            note_wl = ""
            if src_whitelisted and "BLOCKED" not in got_actions:
                note_wl = " (IP asli attacker di-whitelist lab -> ALERTED agar SSH aman)"
            lines.append(f"✅ VERDICT: LULUS — Terdeteksi tepat sebagai '{exp_label}', aksi={got_actions}{note_wl}.")
            # Cek apakah ML ikut mengenali atau hanya tertolong Signature/Behavior
            ml_helped = any(a.get("ml_attack_class") == exp_label and (a.get("ml_anomaly_score") or 0) >= 0.5 for a in matched_cls)
            if flow_kind == "multi_pkt" and not ml_helped:
                lines.append(
                    f"ℹ️ CATATAN ML: Alert ini tertangkap oleh Rule/Behavior, tetapi ML sendiri memprediksi "
                    f"'{matched_cls[0].get('ml_attack_class')}' (anom={matched_cls[0].get('ml_anomaly_score')}). "
                    f"Menambah data Kampanye Training untuk '{exp_label}' akan memperkuat deteksi ML."
                )
            else:
                lines.append("👉 KESIMPULAN: Deteksi & respons untuk skenario ini sudah bekerja baik.")
    else:
        lines.append(
            f"⚠️ VERDICT: SALAH KLASIFIKASI (Terdeteksi sebagai {got_types}, padahal skenario '{exp_label}')."
        )
        rule_triggered = [r for a in relevant for r in (a.get("signature_matched") or [])]
        ml_classes = sorted(set(str(a.get("ml_attack_class")) for a in relevant if a.get("ml_attack_class")))
        if rule_triggered and exp_label not in got_types:
            lines.append(
                f"👉 AKAR MASALAH: SOURCE CODE RULE OVERRIDE + TRAINING — Rule {sorted(set(rule_triggered))} "
                f"melabeli trafik sebagai {got_types} (ML sendiri menebak: {ml_classes}). "
                f"Periksa prioritas klasifikasi di `behavior.py`/`decision_engine.py` bila ingin spesifik '{exp_label}', "
                f"atau tambah data training '{exp_label}' jika ML ikut meleset."
            )
        else:
            lines.append(
                f"👉 AKAR MASALAH: PERLU TAMBAH DATA TRAINING '{exp_label}' — Classifier ML menebak {ml_classes}. "
                f"Jalankan Kampanye Training untuk kelas '{exp_label}' lalu Retrain."
            )

    lines.append("=" * 72)
    return "\n".join(lines)


def format_health_report(data: Dict[str, Any]) -> str:
    live = data.get("live") or {}
    cfg = data.get("config") or {}
    lines = [
        "=== KESEHATAN FULL-STACK LINUX (via SSH) ===",
        f"Host           : {data.get('hostname')}",
        f"Service        : {'ACTIVE ✔' if data.get('service_active') else 'INACTIVE ✖'} (uptime {live.get('uptime_seconds', 0)}s)",
        f"DB Backend     : {cfg.get('db_backend')} · Alerts total: {live.get('alerts_total_count', 0)} · Active blocks DB: {live.get('blocked_ips_count', 0)}",
        f"Capture        : iface={live.get('interface')} ({live.get('capture_backend')}) running={live.get('capture_running')}",
        f"Counters       : pkts={live.get('packets_captured_total', 0)} · flows={live.get('flows_processed_total', 0)} · skipped_self={live.get('flows_skipped_self', 0)} · active={live.get('active_flows_count', 0)}",
        f"IP Forward     : {data.get('ip_forward')} · Exclude SSH self: {cfg.get('exclude_ssh_traffic')}",
        f"Whitelist IPS  : {', '.join(str(x) for x in (cfg.get('whitelist') or []))}",
        f"nft blocklist  : {', '.join(data.get('nft_blocklist') or []) or '(kosong)'}",
        f"Campaign Token : {data.get('campaign_token', '-')}",
        "",
        "--- Interface IPv4 ---",
        data.get("ifaces") or "(kosong)",
    ]
    if data.get("errors"):
        lines += ["", "--- Peringatan Probe ---", "\n".join(data["errors"])]
    if data.get("journal_tail"):
        lines += ["", "--- 15 Baris Terakhir journalctl -u sagedral-ml ---", data["journal_tail"]]
    if data.get("observer_md"):
        lines += ["", "--- Snapshot sagedral-observer terbaru ---", data["observer_md"]]
    return "\n".join(lines)


def format_model_audit(data: Dict[str, Any]) -> str:
    live = data.get("live") or {}
    meta = data.get("model_metadata") or {}
    camp = (data.get("campaign") or {}).get("campaign") or {}
    retrain = (data.get("campaign") or {}).get("retrain") or {}
    psi = live.get("drift_psi")
    lines = [
        "=== AUDIT MODEL ML & KECUKUPAN DATA TRAINING ===",
        f"Model Aktif      : {live.get('ml_model_version')} (source: {live.get('ml_model_source')}, loaded={live.get('ml_model_loaded')})",
        f"Drift PSI Live   : {f'{psi:.3f}' if isinstance(psi, (int, float)) else 'n/a'} (ambang 0.25 -> >0.25 berarti distribusi lab beda dari dataset publik)",
        f"Base Datasets    : {', '.join(data.get('base_datasets') or []) or '(tidak ditemukan)'}",
        f"Total Row Lab    : {data.get('campaign_total_rows', 0)} baris CSV kampanye tersimpan",
        f"Metrik Validasi  : anomaly_acc={meta.get('anomaly_accuracy')} · anomaly_f1={meta.get('anomaly_f1')} · "
        f"FPR={meta.get('anomaly_false_positive_rate')} · lab_FPR={meta.get('lab_false_positive_rate')} · cls_acc={meta.get('classifier_accuracy')}",
        f"Max Rows/Class   : {meta.get('max_rows_per_class')}",
        "",
        "--- Distribusi Sampel di Model Aktif (model_metadata.json) ---",
    ]
    dist = (
        meta.get("class_distribution")
        or meta.get("rows_per_class")
        or meta.get("train_distribution")
        or meta.get("label_counts")
        or {}
    )
    if dist:
        for k, v in dist.items():
            flag = "  <-- ⚠️ SANGAT SEDIKIT (wajib tambah via Kampanye/Dataset!)" if isinstance(v, int) and v < 5000 else ""
            lines.append(f"  {k:<16}: {v}{flag}")
    else:
        lines.append(f"  (metadata kunci tersedia: {', '.join(sorted(meta.keys()))})")

    per_cls = meta.get("per_class_metrics") or meta.get("classification_report") or {}
    if isinstance(per_cls, dict) and per_cls:
        lines.append("\n--- Performa per Kelas (Offline Validation) ---")
        for k, v in per_cls.items():
            if isinstance(v, dict):
                rec = v.get("recall", v.get("f1-score"))
                lines.append(f"  {k:<16}: recall/f1={rec} (support={v.get('support')})")

    if camp:
        lines.append("\n--- Data Kampanye Jaringan Lab Saat Ini ---")
        for k, v in (camp.get("counts") or {}).items():
            lines.append(f"  {k:<16}: {v} flow")
    if retrain.get("last_result"):
        lines.append(f"\nRetrain Terakhir : {json.dumps(retrain['last_result'], ensure_ascii=False)}")
    return "\n".join(lines)


def format_recent_alerts(data: Dict[str, Any]) -> str:
    alerts = data.get("alerts") or []
    lines = [f"=== {len(alerts)} ALERT TERAKHIR DI DATABASE LINUX ==="]
    if not alerts:
        lines.append("(Belum ada alert di database)")
        return "\n".join(lines)
    for a in alerts:
        ts_str = time.strftime("%H:%M:%S", time.localtime(float(a.get("timestamp") or 0)))
        sigs = ",".join(a.get("signature_matched") or []) or "-"
        ml_sc = a.get("ml_anomaly_score")
        ml_sc_s = f"{ml_sc:.2f}" if isinstance(ml_sc, (int, float)) else "-"
        lines.append(
            f"#{a.get('id')} {ts_str} [{a.get('action_taken'):<7}] {a.get('src_ip'):<15} -> "
            f"{a.get('dst_ip')}:{a.get('dst_port')} ({a.get('protocol')}) | "
            f"{a.get('attack_type'):<14} {a.get('severity'):<8} final={a.get('final_score', 0):.2f} | "
            f"ML={a.get('ml_attack_class') or '-'}(anom={ml_sc_s}) | rules=[{sigs}]"
        )
    return "\n".join(lines)


def main() -> int:
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="SAGEDRAL-ML SSH Diagnostic Tool (Attacker -> Linux)")
    ap.add_argument("action", choices=["test", "health", "model", "alerts", "token", "unblock", "sync", "json"])
    ap.add_argument("--ssh", default=DEFAULT_SSH_TARGET, help="user@host Linux (default: %(default)s)")
    ap.add_argument("--limit", type=int, default=20, help="Jumlah alert (untuk 'alerts')")
    ap.add_argument("--password", "-p", nargs="?", const="__ASK__", default=None,
                    help="Password login SSH. '-p' tanpa nilai akan meminta ketik aman. "
                         "Tanpa opsi ini, dipakai SSH key / ssh-agent.")
    ap.add_argument("--sudo-password", nargs="?", const="__ASK__", default=None,
                    help="Password sudo bila bukan NOPASSWD (default lab: kosong).")
    args = ap.parse_args()

    import getpass
    pw = args.password
    if pw == "__ASK__":
        pw = getpass.getpass(f"Password SSH untuk {args.ssh}: ")
    sudo_pw = args.sudo_password
    if sudo_pw == "__ASK__":
        sudo_pw = getpass.getpass("Password sudo (kosongkan jika NOPASSWD): ")
    # Hanya timpa default (env var) bila opsi benar-benar diberikan di CLI.
    if pw is not None:
        set_credentials(password=pw, sudo_password=sudo_pw)
    elif sudo_pw is not None:
        _CREDS["sudo_password"] = sudo_pw.strip() or None

    try:
        if args.action == "test":
            if get_sudo_password():
                rc, out, err = ssh_exec(
                    args.ssh, "hostname && whoami && sudo -S -p '' true && echo SUDO_OK",
                    stdin_text=get_sudo_password() + "\n")
            else:
                rc, out, err = ssh_exec(args.ssh, "hostname && whoami && sudo -n true && echo SUDO_OK")
            if rc != 0:
                print(f"[FAIL] SSH ke {args.ssh} gagal (rc={rc}):\n{(err or out).strip()}")
                print("\nDi laptop Linux, jalankan:\n  git pull && bash scripts/start_lab.sh")
                return 1
            print(f"[OK] SSH & passwordless sudo siap ke {args.ssh}:\n{out.strip()}")
            return 0
        if args.action == "token":
            print(fetch_campaign_token(args.ssh))
            return 0
        if args.action == "unblock":
            print(unblock_lab_hosts(args.ssh))
            return 0
        if args.action == "sync":
            print(sync_and_restart_linux(args.ssh))
            return 0
        mode = "health" if args.action == "health" else "snapshot"
        data = probe_linux(args.ssh, mode=mode, limit=args.limit)
        if args.action == "json":
            print(json.dumps(data, indent=2, default=str))
        elif args.action == "health":
            print(format_health_report(data))
        elif args.action == "model":
            print(format_model_audit(data))
        elif args.action == "alerts":
            print(format_recent_alerts(data))
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
