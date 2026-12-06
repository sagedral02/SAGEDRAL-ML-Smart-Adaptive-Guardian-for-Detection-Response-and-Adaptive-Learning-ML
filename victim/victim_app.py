#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SAGEDRAL-ML — VICTIM (titik masuk .exe portabel)
================================================
Entry point yang dibungkus PyInstaller menjadi `SAGEDRAL-Victim.exe`:

  • exe sudah Administrator saat dibuka (manifest UAC `--uac-admin`) — perlu
    untuk bind port :80 & mengatur firewall.
  • Saat dijalankan, otomatis SPAWN jendela PowerShell untuk konfigurasi lab
    (renew DHCP VLAN20, profil Private, buka firewall ICMP + port web/decoy) —
    `victim_config.ps1`.
  • Lalu membuka Victim Console (GUI Tkinter dari `victim_gui.py`).

Victim GUI murni stdlib, jadi exe ini bisa dipindah ke laptop Windows mana pun
tanpa install Python apa pun.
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
    cfg = os.path.join(_res_dir(), "victim_config.ps1")
    if not os.path.isfile(cfg):
        return
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", cfg],
            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
        )
    except Exception:
        pass


def main() -> None:
    if not getattr(sys, "frozen", False):
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "scripts", "testing")
        sys.path.insert(0, os.path.abspath(src))

    _spawn_config()

    import victim_gui
    victim_gui.main()


if __name__ == "__main__":
    main()
