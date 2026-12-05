# ============================================================================
# SAGEDRAL-ML -- Konfigurasi MikroTik ke desain VLAN trunk (RB951Ui-2HnD, ROS 6.30.4)
# ----------------------------------------------------------------------------
# CARA PAKAI (dari sisi admin, bukan dari attacker):
#   Winbox -> connect ke MikroTik (user: admin/root, password kosong) ->
#   menu "New Terminal" -> PASTE seluruh isi file ini -> Enter.
#   (Atau upload file via Files lalu: /import file-name=mikrotik_setup.rsc)
#
# Alternatif dari LINUX (API diizinkan dari IP Linux):
#   sudo MIKROTIK_PASSWORD='' python3 scripts/testing/mikrotik_setup.py --host 10.10.10.2 --user admin --admin-pass '<psk-wifi>'
#
# PENTING:
#   * Ganti GANTI_PASSWORD_ADMIN dengan password Wi-Fi admin yang kuat.
#   * Jalankan SEKALI. Perintah /add tidak idempoten (run 2x = duplikat).
#   * Langkah 6 DISRUPTIF: memindah ether2/ether3 & menghapus IP lama 192.168.88.1.
#     Jika Anda terhubung Winbox lewat ether2/ether3, koneksi akan putus di sini
#     (NORMAL) -> sambung ulang via Wi-Fi SAGEDRAL-ADMIN atau MAC-Winbox.
#   * Tujuan: MikroTik TIDAK punya IP di VLAN88/VLAN20 (gateway = Linux) sehingga
#     lalu-lintas attacker<->victim WAJIB dirouting di Linux (melewati sensor).
# ============================================================================

# -- 1. Mgmt trunk ether1 (untagged) + default route ke Linux ----------------
/ip address add address=10.10.10.2/24 interface=ether1 comment="WAN/mgmt trunk ke SAGEDRAL-ML"
/ip route add dst-address=0.0.0.0/0 gateway=10.10.10.1 comment="Default via SAGEDRAL-ML"

# -- 2. VLAN interface di atas trunk ether1 ----------------------------------
/interface vlan add name=vlan88 vlan-id=88 interface=ether1 comment="Attacker VLAN"
/interface vlan add name=vlan20 vlan-id=20 interface=ether1 comment="Victim VLAN"

# -- 3. Bridge per-VLAN (TERPISAH -- jangan satukan!) ------------------------
/interface bridge add name=br-v88 comment="VLAN88 attacker ether2"
/interface bridge add name=br-v20 comment="VLAN20 victim ether3"

# -- 4. Wi-Fi Admin wlan1 (SAGEDRAL-ADMIN, 192.168.99.0/24) ------------------
/interface wireless security-profiles set [find default=yes] mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="GANTI_PASSWORD_ADMIN"
/interface wireless set wlan1 disabled=no mode=ap-bridge band=2ghz-b/g/n ssid=SAGEDRAL-ADMIN
/ip address add address=192.168.99.1/24 interface=wlan1 comment="Wi-Fi admin dashboard"
/ip pool add name=admin-pool ranges=192.168.99.10-192.168.99.100
/ip dhcp-server add name=admin interface=wlan1 address-pool=admin-pool disabled=no
/ip dhcp-server network add address=192.168.99.0/24 gateway=192.168.99.1 dns-server=8.8.8.8,1.1.1.1

# -- 5. NAT internet (admin Wi-Fi) + akses dashboard :8000 -> Linux ----------
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade comment="NAT WAN"
/ip firewall nat add chain=dstnat protocol=tcp dst-port=8000 action=dst-nat to-addresses=10.10.10.1 to-ports=8000 comment="Forward Dashboard"
/ip firewall nat add chain=srcnat src-address=192.168.99.0/24 dst-address=10.10.10.1 protocol=tcp dst-port=8000 action=masquerade comment="Hairpin Dashboard"

# -- 6. [DISRUPTIF] Lepas ether2/ether3 dari switch/bridge lama -> bridge VLAN -
# RB951 mengelompokkan ether2-5 di switch chip; lepaskan master-port agar bisa
# dipindah per-port. Abaikan error bila sudah tidak ada.
/interface ethernet set ether2 master-port=none
/interface ethernet set ether3 master-port=none
# Lepas dari bridge lama (nama bridge apa pun) lalu masukkan ke bridge VLAN.
/interface bridge port remove [find interface=ether2]
/interface bridge port remove [find interface=ether3]
/interface bridge port add bridge=br-v88 interface=ether2
/interface bridge port add bridge=br-v88 interface=vlan88
/interface bridge port add bridge=br-v20 interface=ether3
/interface bridge port add bridge=br-v20 interface=vlan20

# Hapus dhcp-client bawaan di ether1 (config pabrik) -> tak menabrak mgmt statis.
/ip dhcp-client remove [find interface=ether1]
# Hapus IP lama 192.168.88.1 (bridge-local) -> MikroTik tak lagi L3 di VLAN88.
/ip address remove [find where address~"192.168.88.1"]
# Nonaktifkan DHCP-server lama di segmen 88 (DHCP kini dilayani Linux vlan88/vlan20).
/ip dhcp-server disable [find where name="default"]

# -- Selesai. Verifikasi: ----------------------------------------------------
# /interface vlan print ; /interface bridge port print ; /ip address print
# Dari Linux: ping 10.10.10.2 ; dari attacker (ether2) harus dapat DHCP 192.168.88.x.
