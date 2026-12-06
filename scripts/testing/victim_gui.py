#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAGEDRAL-ML — VICTIM CONSOLE (GUI)
==================================
Satu aplikasi lengkap (Tkinter, stdlib) untuk laptop VICTIM (Windows) di
`ether3` MikroTik (VLAN victim 192.168.20.0/24, gateway Linux 192.168.20.1,
IP target serangan 192.168.20.50).

Membuat victim NYATA yang mengakomodir SEMUA serangan dari attacker_gui.py,
sehingga sisi defense (SAGEDRAL-ML) melihat flow sungguhan:

  • Web server terancang-thread (port 80, endpoint / dan /search?q=)
      -> melayani S1 (normal), S6 (Slowloris: tahan banyak koneksi half-open),
         S7 (Web Attack: pantulkan q, jadi sasaran SQLi/XSS).
  • Decoy listener TCP (22/3389/8080/21/23/5900 dll)
      -> SYN brute force / port scan dapat SYN-ACK (handshake realistis).
  • OS merespons ICMP & TCP RST utk port tertutup -> flood/scan jadi nyata.
  • Panel metrik LIVE: total hit, hit/dtk, koneksi aktif, hit per-path,
    deteksi payload web-attack (SQLi/XSS/traversal), indikator Slowloris.
  • Helper firewall Windows (buka ICMP + port, profil Private, cleanup).
  • Info jaringan: IP lokal, gateway (harus 192.168.20.1), tes reachability.

Semua stdlib (tanpa pip). Jalankan sebagai Administrator agar bisa bind :80 &
atur firewall. Biarkan jendela terbuka selama pengujian. Lihat peskiza.md §8.
"""
from __future__ import annotations

import html
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

APP_TITLE = "SAGEDRAL-ML — Victim Console"
DEFAULT_PORT = 80

# ---------------------------------------------------------------------------
# Jalankan perintah TANPA jendela console yang berkedip.
# Di .exe --windowed, tiap subprocess program console (netstat/ipconfig/netsh)
# memunculkan jendela cmd sekejap. Karena metrik di-refresh tiap 1 detik, itu
# tampak seperti command prompt "kedip-kedip buka tutup". CREATE_NO_WINDOW +
# STARTUPINFO(SW_HIDE) menekan jendela itu sepenuhnya.
# ---------------------------------------------------------------------------
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def _hidden_startupinfo():
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = subprocess.SW_HIDE
    return si


def run_hidden(cmd, **kwargs):
    """subprocess.run tanpa jendela console (Windows). Default capture+text."""
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    if os.name == "nt":
        kwargs.setdefault("creationflags", _CREATE_NO_WINDOW)
        kwargs.setdefault("startupinfo", _hidden_startupinfo())
    return subprocess.run(cmd, **kwargs)
DEFAULT_DECOY_PORTS = [21, 22, 23, 3389, 5900, 8080]

# Pola payload web-attack untuk menandai hit mencurigakan (hanya DETEKSI/log,
# victim tidak mengeksekusi apa pun — server statis lab).
ATTACK_PATTERNS = [
    ("SQLi", re.compile(r"(\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1|union\s+select|drop\s+table|"
                        r"information_schema|sleep\(|--|;--|'\s*or\s*')", re.I)),
    ("XSS", re.compile(r"(<script|onerror=|onload=|<svg|javascript:|<img\s)", re.I)),
    ("Traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|win\.ini|boot\.ini)", re.I)),
]

PAGE = ("<html><head><title>SAGEDRAL-ML Lab Victim</title></head><body>"
        "<h1>SAGEDRAL-ML Lab Victim</h1>"
        "<p>Target sah untuk pengujian deteksi.</p>"
        "<form action=/search><input name=q placeholder=cari><button>search</button></form>"
        "</body></html>")


# ---------------------------------------------------------------------------
# Status bersama antara server & GUI (thread-safe via lock + queue event).
# ---------------------------------------------------------------------------
class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.total = 0
        self.by_path = Counter()
        self.attacks = Counter()        # SQLi/XSS/Traversal
        self.recent_ts = deque(maxlen=4000)  # timestamp tiap hit (utk hit/dtk)
        self.src_ips = Counter()

    def record(self, path, src_ip, flags):
        with self.lock:
            self.total += 1
            self.by_path[path] += 1
            self.recent_ts.append(time.time())
            self.src_ips[src_ip] += 1
            for name in flags:
                self.attacks[name] += 1

    def snapshot(self):
        with self.lock:
            now = time.time()
            rps = sum(1 for t in self.recent_ts if now - t <= 1.0)
            rps5 = sum(1 for t in self.recent_ts if now - t <= 5.0) / 5.0
            return {
                "total": self.total,
                "rps": rps,
                "rps5": rps5,
                "by_path": dict(self.by_path.most_common(6)),
                "attacks": dict(self.attacks),
                "uniq_src": len(self.src_ips),
                "top_src": self.src_ips.most_common(5),
            }


class VictimHandler(BaseHTTPRequestHandler):
    server_version = "SAGEDRAL-LabVictim/2.0"
    protocol_version = "HTTP/1.1"
    stats: Stats = None          # diisi saat server dibuat
    log_q: "queue.Queue" = None

    def _send(self, body: str, code: int = 200):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _inspect(self):
        raw = self.path
        flags = [name for name, rx in ATTACK_PATTERNS if rx.search(raw)]
        src = self.client_address[0]
        parsed = urlparse(self.path)
        if type(self).stats:
            type(self).stats.record(parsed.path or "/", src, flags)
        if flags and type(self).log_q:
            type(self).log_q.put(("ATTACK", f"{src} {','.join(flags)}  {raw[:120]}"))
        elif type(self).log_q and type(self).stats and type(self).stats.total % 25 == 0:
            type(self).log_q.put(("HIT", f"{src}  {self.command} {raw[:80]}"))
        return parsed

    def do_GET(self):
        parsed = self._inspect()
        if parsed.path == "/search":
            q = parse_qs(parsed.query).get("q", [""])[0]
            self._send(f"<html><body>Results for: {html.escape(q)}</body></html>")
        else:
            self._send(PAGE)

    def do_POST(self):
        self._inspect()
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(min(length, 65536))
        except (ValueError, OSError):
            pass
        self._send(PAGE)

    def do_HEAD(self):
        self._inspect()
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        pass  # senyap; metrik & log GUI yang dipakai


# ---------------------------------------------------------------------------
# Decoy TCP listener: terima koneksi, kirim banner, tutup. Membuat SYN ke port
# auth mendapat SYN-ACK => handshake brute-force/scan jadi realistis.
# ---------------------------------------------------------------------------
class DecoyListener(threading.Thread):
    BANNERS = {
        21: b"220 SAGEDRAL-lab FTP ready\r\n",
        22: b"SSH-2.0-OpenSSH_8.9 SAGEDRAL-lab\r\n",
        23: b"\xff\xfd\x18 login: ",
        3389: b"",
        5900: b"RFB 003.008\n",
        8080: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    }

    def __init__(self, port, log_q):
        super().__init__(daemon=True)
        self.port = port
        self.log_q = log_q
        self._stop = threading.Event()
        self._srv = None

    def run(self):
        try:
            self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._srv.settimeout(1.0)
            self._srv.bind(("0.0.0.0", self.port))
            self._srv.listen(64)
        except OSError as exc:
            self.log_q.put(("WARN", f"decoy :{self.port} gagal bind ({exc})"))
            return
        banner = self.BANNERS.get(self.port, b"")
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if banner:
                    conn.sendall(banner)
                conn.settimeout(0.5)
                try:
                    conn.recv(256)
                except OSError:
                    pass
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
        try:
            self._srv.close()
        except OSError:
            pass

    def stop(self):
        self._stop.set()


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class VictimGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1000x680")
        self.minsize(880, 600)

        self.stats = Stats()
        self.log_q: "queue.Queue" = queue.Queue()
        self._httpd = None
        self._http_thread = None
        self._decoys: list[DecoyListener] = []

        self._build_style()
        self._build_header()
        self._build_body()
        self._poll_log()
        self._refresh_metrics()
        self._show_netinfo()

    def _build_style(self):
        self.configure(bg="#0f1420")
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TFrame", background="#0f1420")
        st.configure("Card.TFrame", background="#161c2c")
        st.configure("TLabel", background="#0f1420", foreground="#c9d4e3")
        st.configure("Card.TLabel", background="#161c2c", foreground="#c9d4e3")
        st.configure("H.TLabel", background="#0f1420", foreground="#e8eef7",
                     font=("Segoe UI", 15, "bold"))
        st.configure("Sub.TLabel", background="#0f1420", foreground="#7f8ca3",
                     font=("Segoe UI", 9))
        st.configure("KPI.TLabel", background="#161c2c", foreground="#6fb3ff",
                     font=("Segoe UI", 20, "bold"))
        st.configure("KPIc.TLabel", background="#161c2c", foreground="#7f8ca3",
                     font=("Segoe UI", 9))
        st.configure("Go.TButton", font=("Segoe UI", 11, "bold"))

    def _build_header(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=14, pady=(12, 4))
        ttk.Label(top, text="🎯  SAGEDRAL-ML · Victim Console", style="H.TLabel").pack(side="left")
        self.admin_lbl = ttk.Label(top, text="", style="Sub.TLabel")
        self.admin_lbl.pack(side="right")
        self.admin_lbl.config(text=("ADMIN ✔" if self._is_admin()
                                    else "BUKAN admin ✖ (bind :80 / firewall bisa gagal)"))

        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=14, pady=(0, 6))
        ttk.Label(bar, text="Port web:").pack(side="left")
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(bar, textvariable=self.port_var, width=7).pack(side="left", padx=(4, 12))
        self.decoy_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text=f"Decoy listener ({','.join(map(str, DEFAULT_DECOY_PORTS))})",
                        variable=self.decoy_var).pack(side="left")
        self.start_btn = ttk.Button(bar, text="▶  START VICTIM", style="Go.TButton",
                                    command=self._start)
        self.start_btn.pack(side="right")
        self.stop_btn = ttk.Button(bar, text="■ Stop", command=self._stop, state="disabled")
        self.stop_btn.pack(side="right", padx=8)

    def _build_body(self):
        body = ttk.Frame(self)
        body.pack(fill="both", expand=True, padx=14, pady=6)

        # KPI row
        kpis = ttk.Frame(body)
        kpis.pack(fill="x", pady=(0, 8))
        self.kpi_total = self._kpi(kpis, "Total hit")
        self.kpi_rps = self._kpi(kpis, "Hit / detik")
        self.kpi_conn = self._kpi(kpis, "Koneksi aktif")
        self.kpi_atk = self._kpi(kpis, "Web-attack ditandai")
        self.kpi_src = self._kpi(kpis, "Sumber unik")

        mid = ttk.Frame(body)
        mid.pack(fill="both", expand=True)

        # left: status / netinfo / firewall
        left = ttk.Frame(mid, style="Card.TFrame")
        left.pack(side="left", fill="y", padx=(0, 10))
        ttk.Label(left, text="Status Server", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 2))
        self.server_status = tk.StringVar(value="● berhenti")
        ttk.Label(left, textvariable=self.server_status, style="Card.TLabel").pack(anchor="w", padx=12)

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Jaringan", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12)
        self.net_lbl = tk.Message(left, width=260, text="", bg="#161c2c",
                                  fg="#c9d4e3", font=("Consolas", 9))
        self.net_lbl.pack(anchor="w", padx=12, pady=4, fill="x")
        ttk.Button(left, text="Refresh info jaringan",
                   command=self._show_netinfo).pack(anchor="w", padx=12)

        ttk.Separator(left).pack(fill="x", padx=10, pady=8)
        ttk.Label(left, text="Helper Firewall (Windows)", style="Card.TLabel",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12)
        ttk.Button(left, text="Buka ICMP + port web",
                   command=self._fw_open).pack(fill="x", padx=12, pady=(4, 2))
        ttk.Button(left, text="Set profil jaringan Private",
                   command=self._fw_private).pack(fill="x", padx=12, pady=2)
        ttk.Button(left, text="Cleanup rule firewall lab",
                   command=self._fw_cleanup).pack(fill="x", padx=12, pady=(2, 12))

        # right: per-path + attacks + log
        right = ttk.Frame(mid)
        right.pack(side="left", fill="both", expand=True)

        detail = ttk.Frame(right, style="Card.TFrame")
        detail.pack(fill="x", pady=(0, 8))
        ttk.Label(detail, text="Rincian Trafik", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(8, 2))
        self.detail_lbl = tk.Message(detail, width=640, text="(server belum jalan)",
                                     bg="#161c2c", fg="#c9d4e3", font=("Consolas", 9))
        self.detail_lbl.pack(anchor="w", padx=12, pady=(0, 10), fill="x")

        logwrap = ttk.Frame(right, style="Card.TFrame")
        logwrap.pack(fill="both", expand=True)
        head = ttk.Frame(logwrap, style="Card.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="Log Kejadian (hit & web-attack ditandai)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=12, pady=6)
        ttk.Button(head, text="Bersihkan", command=lambda: self.log.delete("1.0", "end")
                   ).pack(side="right", padx=10)
        self.log = scrolledtext.ScrolledText(
            logwrap, bg="#0b0f17", fg="#d6e2f0", insertbackground="#d6e2f0",
            font=("Consolas", 9), relief="flat", wrap="word")
        self.log.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.log.tag_config("ATTACK", foreground="#ff8a8a")
        self.log.tag_config("WARN", foreground="#ffd27f")
        self.log.tag_config("INFO", foreground="#8fd19e")
        self._log("INFO", "Siap. START VICTIM untuk melayani serangan dengan nyata.")

    def _kpi(self, parent, caption):
        card = ttk.Frame(parent, style="Card.TFrame")
        card.pack(side="left", fill="both", expand=True, padx=4)
        val = ttk.Label(card, text="0", style="KPI.TLabel")
        val.pack(anchor="w", padx=12, pady=(10, 0))
        ttk.Label(card, text=caption, style="KPIc.TLabel").pack(anchor="w", padx=12, pady=(0, 10))
        return val

    # ---- helpers ----
    @staticmethod
    def _is_admin():
        try:
            if os.name == "nt":
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            return os.geteuid() == 0
        except Exception:
            return False

    def _log(self, tag, msg):
        self.log.insert("end", time.strftime("%H:%M:%S ") + msg + "\n", tag)
        self.log.see("end")

    # ---- start / stop ----
    def _start(self):
        if self._httpd:
            return
        try:
            port = int(self.port_var.get())
        except ValueError:
            messagebox.showerror("Port salah", "Port harus angka.")
            return
        VictimHandler.stats = self.stats
        VictimHandler.log_q = self.log_q
        try:
            self._httpd = ThreadingHTTPServer(("0.0.0.0", port), VictimHandler)
            self._httpd.daemon_threads = True
        except OSError as exc:
            self._httpd = None
            messagebox.showerror("Gagal bind",
                                 f"Tidak bisa bind :{port}\n{exc}\n\n"
                                 "Jalankan sebagai Administrator, atau pakai port > 1024.")
            return
        self._http_thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._http_thread.start()
        self._log("INFO", f"Web server (threaded) aktif di http://0.0.0.0:{port}/  (/ dan /search?q=)")

        if self.decoy_var.get():
            for p in DEFAULT_DECOY_PORTS:
                if p == port:
                    continue
                d = DecoyListener(p, self.log_q)
                d.start()
                self._decoys.append(d)
            self._log("INFO", f"Decoy listener aktif: {','.join(str(p) for p in DEFAULT_DECOY_PORTS)}")

        self.server_status.set(f"● BERJALAN · web :{port}" +
                               (f" · decoy {len(self._decoys)}" if self._decoys else ""))
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

    def _stop(self):
        if self._httpd:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        for d in self._decoys:
            d.stop()
        self._decoys = []
        self.server_status.set("● berhenti")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._log("INFO", "Server dihentikan.")

    # ---- metrics loop ----
    def _refresh_metrics(self):
        snap = self.stats.snapshot()
        self.kpi_total.config(text=str(snap["total"]))
        self.kpi_rps.config(text=str(snap["rps"]))
        self.kpi_conn.config(text=str(self._active_conns()))
        self.kpi_atk.config(text=str(sum(snap["attacks"].values())))
        self.kpi_src.config(text=str(snap["uniq_src"]))

        lines = [f"Rata-rata 5s: {snap['rps5']:.1f} hit/dtk"]
        if snap["by_path"]:
            lines.append("Hit per-path:")
            for p, c in snap["by_path"].items():
                lines.append(f"   {p:<20} {c}")
        if snap["attacks"]:
            lines.append("Web-attack ditandai:")
            for k, v in snap["attacks"].items():
                lines.append(f"   {k:<12} {v}")
        if snap["top_src"]:
            lines.append("Top sumber:")
            for ip, c in snap["top_src"]:
                lines.append(f"   {ip:<18} {c}")
        self.detail_lbl.config(text="\n".join(lines) if snap["total"] else "(belum ada trafik)")
        self.after(1000, self._refresh_metrics)

    def _active_conns(self):
        """Hitung koneksi TCP ESTABLISHED ke port web (indikator beban/Slowloris)."""
        try:
            port = int(self.port_var.get())
        except ValueError:
            return 0
        try:
            if os.name == "nt":
                out = run_hidden(["netstat", "-an", "-p", "tcp"], timeout=5).stdout
            else:
                out = run_hidden(["ss", "-tan"], timeout=5).stdout
            cnt = 0
            for line in out.splitlines():
                if f":{port} " in line or f":{port}\t" in line or line.strip().endswith(f":{port}"):
                    if "ESTAB" in line.upper():
                        cnt += 1
            return cnt
        except Exception:
            return 0

    # ---- network info ----
    def _show_netinfo(self):
        def worker():
            info = []
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("192.168.20.1", 80))
                local_ip = s.getsockname()[0]
                s.close()
            except Exception:
                local_ip = socket.gethostbyname(socket.gethostname())
            info.append(f"IP lokal : {local_ip}")
            target_ok = local_ip.startswith("192.168.20.")
            info.append(f"Segmen   : {'VLAN victim ✔' if target_ok else 'BUKAN 192.168.20.x ✖'}")
            # gateway (harus 192.168.20.1 = Linux)
            try:
                if os.name == "nt":
                    out = run_hidden(["ipconfig"], timeout=6).stdout
                    gw = ""
                    for line in out.splitlines():
                        if "Gateway" in line and "." in line.split(":")[-1]:
                            gw = line.split(":")[-1].strip()
                    info.append(f"Gateway  : {gw or '?'}")
                else:
                    out = run_hidden(["ip", "route"], timeout=6).stdout
                    gw = next((l.split()[2] for l in out.splitlines() if l.startswith("default")), "?")
                    info.append(f"Gateway  : {gw}")
            except Exception:
                info.append("Gateway  : ?")
            self.log_q.put(("NET", "\n".join(info)))
        threading.Thread(target=worker, daemon=True).start()

    # ---- firewall helpers (Windows) ----
    def _run_admin_cmds(self, cmds, label):
        if os.name != "nt":
            messagebox.showinfo("Linux", "Helper firewall ini untuk Windows. Di Linux pakai ufw/iptables.")
            return

        def worker():
            self.log_q.put(("INFO", f"[firewall] {label}…"))
            for c in cmds:
                try:
                    r = run_hidden(c, timeout=15, shell=True)
                    tag = "INFO" if r.returncode == 0 else "WARN"
                    self.log_q.put((tag, f"  $ {c}  -> rc={r.returncode} {r.stdout.strip()[:60]}"))
                except Exception as exc:
                    self.log_q.put(("WARN", f"  gagal: {exc}"))
        threading.Thread(target=worker, daemon=True).start()

    def _fw_open(self):
        try:
            port = int(self.port_var.get())
        except ValueError:
            port = DEFAULT_PORT
        ports = ",".join(str(p) for p in sorted(set([port] + DEFAULT_DECOY_PORTS)))
        cmds = [
            'netsh advfirewall firewall add rule name="SAGEDRAL-Lab ICMP" '
            'protocol=icmpv4:8,any dir=in action=allow',
            f'netsh advfirewall firewall add rule name="SAGEDRAL-Lab Web" '
            f'dir=in action=allow protocol=TCP localport={ports}',
        ]
        self._run_admin_cmds(cmds, "buka ICMP + TCP " + ports)

    def _fw_private(self):
        cmd = ['powershell -Command "Get-NetConnectionProfile | '
               'Set-NetConnectionProfile -NetworkCategory Private"']
        self._run_admin_cmds(cmd, "set profil Private")

    def _fw_cleanup(self):
        cmds = [
            'netsh advfirewall firewall delete rule name="SAGEDRAL-Lab ICMP"',
            'netsh advfirewall firewall delete rule name="SAGEDRAL-Lab Web"',
        ]
        self._run_admin_cmds(cmds, "hapus rule lab")

    # ---- log pump ----
    def _poll_log(self):
        try:
            while True:
                tag, msg = self.log_q.get_nowait()
                if tag == "NET":
                    self.net_lbl.config(text=msg)
                else:
                    self._log(tag if tag in ("ATTACK", "WARN", "INFO") else "INFO", msg)
        except queue.Empty:
            pass
        self.after(120, self._poll_log)


def main():
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    VictimGUI().mainloop()


if __name__ == "__main__":
    main()
