#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mikrotik_setup.py — Konfigurasi MikroTik SEKALI JALAN ke desain VLAN trunk.
Dijalankan dari laptop ATTACKER (Windows/Linux). Idempoten.

Menerapkan topologi peskiza.md §5:
  • ether1  = TRUNK ke Linux (untagged mgmt 10.10.10.2/24, default route 10.10.10.1)
  • vlan88/vlan20 di atas ether1 (id 88 / 20)
  • br-v88 = {ether2, vlan88}   (attacker VLAN88)      <- bridge terpisah
  • br-v20 = {ether3, vlan20}   (victim  VLAN20)       <- bridge terpisah
  • wlan1  = Wi-Fi admin SAGEDRAL-ADMIN, 192.168.99.1/24 + DHCP + NAT + dashboard
  • NAT masquerade out ether1 ; dst-nat :8000 -> 10.10.10.1 (+hairpin)
  • MikroTik TIDAK diberi IP di VLAN88/20 (gateway = Linux) -> antar-VLAN wajib via sensor.

Kredensial default lab: user 'admin', password KOSONG (tak perlu diketik).
Override: --user / env MIKROTIK_PASSWORD / --prompt (minta interaktif).

Pemakaian (dari LINUX; konfigurasi LENGKAP sampai selesai):
  python3 scripts/testing/mikrotik_setup.py --admin-pass "<psk-wifi-admin>"
  python3 scripts/testing/mikrotik_setup.py --audit        # hanya tampilkan config saat ini
  python3 scripts/testing/mikrotik_setup.py --dry-run      # tampilkan rencana, tidak mengubah

PENTING (urutan):
  1) Siapkan Linux dulu: sudo bash scripts/testing/lab_prepare.sh up
  2) Baru jalankan script ini.
  Langkah terakhir memindahkan ether2/ether3 ke bridge VLAN & menghapus IP lama
  192.168.88.1 di MikroTik -> SESI API BISA TERPUTUS di sini (NORMAL). Setelah itu
  management pindah ke Wi-Fi 'SAGEDRAL-ADMIN' atau 10.10.10.2 lewat trunk.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from mikrotik_api import RouterOS
except Exception as exc:  # pragma: no cover
    sys.exit(f"[FATAL] tidak bisa mengimpor mikrotik_api.py: {exc}")


class Setup:
    def __init__(self, ros: RouterOS, dry: bool):
        self.ros = ros
        self.dry = dry
        self.changes = 0
        self._ifmap: dict[str, str] | None = None

    def ifn(self, default_name: str) -> str:
        """Nama interface sebenarnya untuk default-name (mis. 'ether2' ->
        'ether2-master-local' pada RB951 pabrik). Tanpa ini semua langkah yang
        menyebut 'ether2' diam-diam tak berefek di router yang port-nya di-rename."""
        if self._ifmap is None:
            self._ifmap = {}
            for a in self._re(self.ros.talk(["/interface/print"])):
                if a.get("default-name") and a.get("name"):
                    self._ifmap[a["default-name"]] = a["name"]
        return self._ifmap.get(default_name, default_name)

    def _re(self, replies):
        return [a for k, a in replies if k == "!re"]

    def find(self, base, **q):
        """Kembalikan list .id untuk entri yang cocok query (print ?attr=val)."""
        words = [base + "/print"]
        for k, v in q.items():
            words.append(f"?{k.replace('_', '-')}={v}")
        return [a.get(".id") for a in self._re(self.ros.talk(words)) if ".id" in a]

    def add(self, base, label, **attrs):
        words = [base + "/add"] + [f"={k.replace('_', '-')}={v}" for k, v in attrs.items()]
        if self.dry:
            print(f"  [DRY] add {label}: {attrs}")
            return
        r = self.ros.talk(words)
        trap = [a.get("message", str(a)) for k, a in r if k == "!trap"]
        if trap:
            print(f"  [!] add {label} -> {trap}")
        else:
            print(f"  [+] add {label}")
            self.changes += 1

    def set_id(self, base, _id, label, **attrs):
        words = [base + "/set", f"=.id={_id}"] + [f"={k.replace('_', '-')}={v}" for k, v in attrs.items()]
        if self.dry:
            print(f"  [DRY] set {label}: {attrs}")
            return
        r = self.ros.talk(words)
        trap = [a.get("message", str(a)) for k, a in r if k == "!trap"]
        print(f"  [~] set {label}" + (f" -> {trap}" if trap else ""))
        if not trap:
            self.changes += 1

    def remove(self, base, _id, label):
        if self.dry:
            print(f"  [DRY] remove {label} ({_id})")
            return
        self.ros.talk([base + "/remove", f"=.id={_id}"])
        print(f"  [-] remove {label}")
        self.changes += 1

    # ---- ensure helpers (idempoten) ----
    def ensure_addr(self, address, interface, comment):
        if self.find("/ip/address", address=address):
            print(f"  [=] address {address} sudah ada")
            return
        self.add("/ip/address", f"address {address} @ {interface}",
                 address=address, interface=interface, comment=comment)

    def ensure_vlan(self, name, vid):
        if self.find("/interface/vlan", name=name):
            print(f"  [=] vlan {name} sudah ada")
            return
        self.add("/interface/vlan", f"vlan {name} id {vid}",
                 name=name, vlan_id=vid, interface=self.ifn("ether1"))

    def ensure_bridge(self, name, comment):
        if self.find("/interface/bridge", name=name):
            print(f"  [=] bridge {name} sudah ada")
            return
        self.add("/interface/bridge", f"bridge {name}", name=name, comment=comment)

    def detach_switch(self, eth):
        """RB951: lepaskan port dari switch-group (master-port) agar bisa pindah bridge.
        Tanpa ini, chip switch memasukkan ether kembali -> 'already added as bridge port'."""
        for pid in self.find("/interface/ethernet", name=eth):
            self.set_id("/interface/ethernet", pid, f"{eth} master-port=none", master_port="none")

    def ensure_bridge_port(self, bridge, interface):
        # fetch-all lalu filter di Python (hindari ketidakpastian query API).
        ports = self._re(self.ros.talk(["/interface/bridge/port/print"]))
        existing = [p for p in ports if p.get("interface") == interface]
        if any(p.get("bridge") == bridge for p in existing):
            print(f"  [=] port {interface} sudah di {bridge}")
            return
        for p in existing:
            if ".id" in p:
                self.remove("/interface/bridge/port", p[".id"],
                            f"port {interface} dari bridge {p.get('bridge', '?')}")
        self.add("/interface/bridge/port", f"port {interface} -> {bridge}",
                 bridge=bridge, interface=interface)

    def ensure_route_default(self, gateway):
        for rid in self.find("/ip/route", dst_address="0.0.0.0/0"):
            self.set_id("/ip/route", rid, "default route", gateway=gateway)
            return
        self.add("/ip/route", "default route", dst_address="0.0.0.0/0", gateway=gateway,
                 comment="Default via SAGEDRAL-ML")


def connect_any(hosts, user, password):
    """Coba beberapa host, kembalikan (ros, host) yang berhasil login."""
    errs = []
    for h in hosts:
        try:
            ros = RouterOS(h)
            ros.login(user, password)
            return ros, h
        except Exception as exc:  # noqa: BLE001
            errs.append(f"  - {h}:8728 -> {exc}")
    raise ConnectionError("tidak bisa login ke MikroTik di host manapun:\n" + "\n".join(errs))


def run(hosts, user, password, admin_pass, dry, skip_wifi=False):
    ros, host = connect_any(hosts, user, password)
    print(f"[+] login OK ke {host} (user {user})")
    s = Setup(ros, dry)

    print("\n== 0. Bersihkan config bawaan yang konflik ==")
    # DHCP-client bawaan di ether1 (config pabrik RB951) menabrak IP mgmt statis
    # 10.10.10.2 -> hapus. Fetch-all + filter (hindari ketidakpastian query API).
    for c in s._re(s.ros.talk(["/ip/dhcp-client/print"])):
        if c.get("interface") == s.ifn("ether1") and ".id" in c:
            s.remove("/ip/dhcp-client", c[".id"], "dhcp-client bawaan ether1 (konflik mgmt statis)")

    print("\n== 1. Mgmt trunk ether1 (untagged) + default route ==")
    s.ensure_addr("10.10.10.2/24", s.ifn("ether1"), "WAN/mgmt trunk ke SAGEDRAL-ML")
    s.ensure_route_default("10.10.10.1")

    print("\n== 2. VLAN interface di atas ether1 ==")
    s.ensure_vlan("vlan88", 88)
    s.ensure_vlan("vlan20", 20)

    print("\n== 3. Bridge per-VLAN (terpisah!) ==")
    s.ensure_bridge("br-v88", "VLAN88 attacker ether2")
    s.ensure_bridge("br-v20", "VLAN20 victim ether3")

    print("\n== 4. Wi-Fi Admin wlan1 (SAGEDRAL-ADMIN 192.168.99.1/24) ==")
    if skip_wifi:
        # Jangan sentuh SSID/PSK/mode wlan1 agar PERANGKAT ADMIN yang terhubung ke
        # Wi-Fi SAGEDRAL-ADMIN tidak terputus. (Linux sendiri mengelola via trunk
        # 10.10.10.2, bukan via wlan1.)
        print("  [=] --skip-wifi: SSID/PSK/mode wlan1 TIDAK diubah (jaga perangkat admin di wlan1).")
    else:
        for sid in s.find("/interface/wireless/security-profiles", name="default"):
            s.set_id("/interface/wireless/security-profiles", sid, "security default (wpa2)",
                     mode="dynamic-keys", authentication_types="wpa2-psk",
                     wpa2_pre_shared_key=admin_pass)
        for wid in s.find("/interface/wireless", name="wlan1"):
            s.set_id("/interface/wireless", wid, "wlan1 AP",
                     disabled="no", mode="ap-bridge", band="2ghz-b/g/n", ssid="SAGEDRAL-ADMIN")
    s.ensure_addr("192.168.99.1/24", "wlan1", "Wi-Fi admin dashboard")
    if not s.find("/ip/pool", name="admin-pool"):
        s.add("/ip/pool", "pool admin", name="admin-pool", ranges="192.168.99.10-192.168.99.100")
    if not s.find("/ip/dhcp-server", name="admin"):
        s.add("/ip/dhcp-server", "dhcp admin", name="admin", interface="wlan1",
              address_pool="admin-pool", disabled="no")
    if not s.find("/ip/dhcp-server/network", address="192.168.99.0/24"):
        s.add("/ip/dhcp-server/network", "dhcp-net admin", address="192.168.99.0/24",
              gateway="192.168.99.1", dns_server="8.8.8.8,1.1.1.1")

    print("\n== 5. NAT internet + forward dashboard :8000 -> Linux ==")
    if not s.find("/ip/firewall/nat", chain="srcnat", out_interface=s.ifn("ether1"), action="masquerade"):
        s.add("/ip/firewall/nat", "masquerade WAN", chain="srcnat",
              out_interface=s.ifn("ether1"), action="masquerade", comment="NAT WAN")
    if not s.find("/ip/firewall/nat", chain="dstnat", dst_port="8000"):
        s.add("/ip/firewall/nat", "dst-nat dashboard", chain="dstnat", protocol="tcp",
              dst_port="8000", action="dst-nat", to_addresses="10.10.10.1", to_ports="8000",
              comment="Forward Dashboard")
    if not s.find("/ip/firewall/nat", chain="srcnat", dst_address="10.10.10.1", dst_port="8000"):
        s.add("/ip/firewall/nat", "hairpin dashboard", chain="srcnat",
              src_address="192.168.99.0/24", dst_address="10.10.10.1", protocol="tcp",
              dst_port="8000", action="masquerade", comment="Hairpin Dashboard")

    print("\n== 6. [DISRUPTIF] Pindahkan ether2/ether3 ke bridge VLAN + bersihkan IP lama ==")
    print("    (sesi API bisa putus di sini — itu NORMAL)")
    try:
        # RB951: lepas switch-group dulu, kalau tidak ether 'already added as bridge port'.
        s.detach_switch(s.ifn("ether2"))
        s.detach_switch(s.ifn("ether3"))
        s.ensure_bridge_port("br-v88", s.ifn("ether2"))
        s.ensure_bridge_port("br-v88", "vlan88")
        s.ensure_bridge_port("br-v20", s.ifn("ether3"))
        s.ensure_bridge_port("br-v20", "vlan20")
        # Hapus IP lama 192.168.88.1 (bridge-local) bila masih ada -> MikroTik tak L3 di VLAN88.
        for aid in s.find("/ip/address", address="192.168.88.1/24"):
            s.remove("/ip/address", aid, "IP lama 192.168.88.1/24 (bridge-local)")
        # Matikan DHCP server lama di segmen 88 (kini DHCP dilayani Linux).
        for did in s.find("/ip/dhcp-server", name="default"):
            s.set_id("/ip/dhcp-server", did, "dhcp-server lama 'default' -> disabled", disabled="yes")
    except (ConnectionError, OSError) as exc:
        print(f"  [i] sesi terputus saat langkah disruptif ({exc}) — kemungkinan config sudah diterapkan.")
        print("      Lanjut verifikasi via Wi-Fi SAGEDRAL-ADMIN atau 10.10.10.2.")
        return True

    print("\n== Verifikasi akhir (config MikroTik) ==")
    try:
        from mikrotik_api import show
        show("vlan", ros.talk(["/interface/vlan/print"]))
        show("bridge-port", ros.talk(["/interface/bridge/port/print"]))
        show("ip-address", ros.talk(["/ip/address/print"]))
        show("dhcp-server", ros.talk(["/ip/dhcp-server/print"]))
    except (ConnectionError, OSError):
        print("  (sesi tertutup; verifikasi dari 10.10.10.2 / Wi-Fi admin)")
    print(f"\n[OK] SELESAI. Perubahan diterapkan: {s.changes}")
    print("    Cek: ether2->br-v88(+vlan88), ether3->br-v20(+vlan20), tak ada IP di VLAN88/20.")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("MIKROTIK_HOST", "10.10.10.2"),
                    help="IP MikroTik (default 10.10.10.2 = mgmt; JALANKAN DARI LINUX). "
                         "Manajemen MikroTik lab dibatasi hanya dari IP Linux (10.10.10.1), "
                         "jadi script ini TIDAK bisa dari attacker. Fallback dicoba: 192.168.88.1.")
    ap.add_argument("--user", default=os.environ.get("MIKROTIK_USER", "admin"))
    ap.add_argument("--admin-pass", default=os.environ.get("MIKROTIK_ADMIN_WIFI", "GANTI_PASSWORD_ADMIN"),
                    help="Password Wi-Fi SAGEDRAL-ADMIN (wlan1)")
    ap.add_argument("--audit", action="store_true", help="hanya tampilkan config saat ini")
    ap.add_argument("--dry-run", action="store_true", help="tampilkan rencana tanpa mengubah")
    ap.add_argument("--prompt", action="store_true",
                    help="minta password interaktif (default: pakai env MIKROTIK_PASSWORD atau KOSONG)")
    ap.add_argument("--skip-wifi", action="store_true",
                    help="jangan ubah SSID/PSK/mode wlan1 (jaga perangkat admin yang terhubung di wlan1)")
    a = ap.parse_args()

    # Tanpa PSK eksplisit -> otomatis skip-wifi (agar tak mereset admin Wi-Fi aktif).
    skip_wifi = a.skip_wifi or (a.admin_pass == "GANTI_PASSWORD_ADMIN")

    # Default kredensial lab: user 'admin', password KOSONG (tanpa prompt).
    password = os.environ.get("MIKROTIK_PASSWORD")
    if password is None:
        if a.prompt:
            try:
                password = getpass.getpass(f"Password MikroTik {a.user}@{a.host}: ")
            except Exception:
                password = ""
        else:
            password = ""

    # Urutan host yang dicoba: --host dulu, lalu fallback 192.168.88.1.
    hosts = []
    for h in (a.host, "192.168.88.1"):
        if h not in hosts:
            hosts.append(h)

    def _pause_if_tty():
        # Hindari jendela langsung tertutup saat di-double-click di Windows.
        if os.name == "nt" and sys.stdin and sys.stdin.isatty():
            try:
                input("\nTekan Enter untuk menutup...")
            except Exception:
                pass

    try:
        if a.audit:
            from mikrotik_api import AUDIT, show
            ros, host = connect_any(hosts, a.user, password)
            print(f"[+] audit {host}")
            for title, words in AUDIT:
                show(title, ros.talk(words))
            return
        if skip_wifi and not a.dry_run:
            print("[i] Mode --skip-wifi (default tanpa --admin-pass): wlan1 tak diubah. "
                  "Beri --admin-pass '<psk>' hanya jika ingin set ulang Wi-Fi admin.")
        run(hosts, a.user, password, a.admin_pass, a.dry_run, skip_wifi)
    except PermissionError as exc:
        print(f"[FATAL] login gagal: {exc}", file=sys.stderr)
        _pause_if_tty(); sys.exit(1)
    except (ConnectionError, OSError) as exc:
        print(f"[FATAL] tidak bisa menghubungi MikroTik: {exc}\n"
              "  CATATAN: manajemen MikroTik lab dibatasi HANYA dari IP Linux (10.10.10.1).\n"
              "  => JALANKAN SCRIPT INI DARI LAPTOP LINUX:\n"
              "       MIKROTIK_PASSWORD=... python3 scripts/testing/mikrotik_setup.py --host 10.10.10.2 --admin-pass '<psk-wifi>'\n"
              "  Dari attacker API MikroTik memang diblokir firewall (by design §13.3).",
              file=sys.stderr)
        _pause_if_tty(); sys.exit(2)


if __name__ == "__main__":
    main()
