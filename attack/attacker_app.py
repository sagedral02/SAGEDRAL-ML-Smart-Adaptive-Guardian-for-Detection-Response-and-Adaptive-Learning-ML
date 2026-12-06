#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAGEDRAL-ML — ATTACKER (titik masuk .exe portabel)
===================================================
Entry point yang dibungkus PyInstaller menjadi `SAGEDRAL-Attacker.exe`:

  • exe sudah Administrator saat dibuka (manifest UAC `--uac-admin`).
  • Saat dijalankan, otomatis SPAWN jendela PowerShell untuk konfigurasi lab
    (renew DHCP VLAN88, route ke victim/mgmt, cek Npcap) — `attacker_config.ps1`.
  • Lalu membuka Attacker Console (GUI Tkinter dari `attacker_gui.py`).

Semua dependensi Python (tkinter, scapy, ssh_diag) sudah dibundel ke dalam exe,
jadi exe ini bisa dipindah ke laptop Windows mana pun tanpa install Python.
Satu-satunya dependensi SISTEM adalah Npcap (driver capture) untuk skenario
spoofed — dicek & ditawarkan pemasangannya oleh attacker_config.ps1.
"""
from __future__ import annotations

import os
import subprocess
import sys


def _res_dir() -> str:
    """Folder sumber: payload exe beku (sys._MEIPASS) atau folder skrip ini."""
    return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def _spawn_config() -> None:
    """Buka jendela PowerShell konfigurasi otomatis (non-blocking)."""
    cfg = os.path.join(_res_dir(), "attacker_config.ps1")
    if not os.path.isfile(cfg):
        return
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", cfg],
            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
        )
    except Exception:
        # Mode windowed: tak ada stdout; cukup lanjut buka GUI.
        pass


def main() -> None:
    # Saat dijalankan sebagai .py (belum dibekukan), tambahkan folder sumber GUI
    # ke path agar `import attacker_gui` berhasil. Saat beku, modulnya sudah
    # ikut dibundel sebagai modul top-level.
    if not getattr(sys, "frozen", False):
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "scripts", "testing")
        sys.path.insert(0, os.path.abspath(src))

    _spawn_config()

    import attacker_gui
    attacker_gui.main()


if __name__ == "__main__":
    main()
