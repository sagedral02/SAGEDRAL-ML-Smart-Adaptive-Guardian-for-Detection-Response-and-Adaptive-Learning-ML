# SAGEDRAL Observer — snapshot

- **Waktu:** 2026-12-05T11:59:48Z · host `gaio-Aspire-A515-56` · cycle 11
- **Verdict:** DEGRADED  (ok=16 fail=2 skip=0)
- **Topologi:** LAN=`enxc817f57cadc8` trunk · VIF88=`vlan88` · VIF20=`vlan20` · victim=`192.168.20.50` · router=`10.10.10.2`
- **Layer-fault:** `VICTIM:victim-http SAGEDRAL:infra-not-blocked `

| Status | Lapisan | Cek | Detail |
|---|---|---|---|
| ✅ OK | LINUX | wan-internet | enp1s0=192.168.0.170/24 internet=reachable |
| ✅ OK | LINUX | dongle-mgmt-ip | enxc817f57cadc8=10.10.10.1/24 |
| ✅ OK | LINUX | vlan88-attacker-gw | vlan88=192.168.88.1/24 |
| ✅ OK | LINUX | vlan20-victim-gw | vlan20=192.168.20.1/24 |
| ✅ OK | LINUX | ip-forward | net.ipv4.ip_forward=1 |
| ✅ OK | LINUX | nat-wan-masq | MASQUERADE -o enp1s0 ada |
| ✅ OK | LINUX | no-intervlan-nat | tidak ada NAT antar-VLAN (IP asli terjaga) |
| ✅ OK | ROUTER | mikrotik-link | ping 10.10.10.2 reply (trunk enxc817f57cadc8<->ether1 hidup) |
| ✅ OK | VICTIM | victim-ping | ping 192.168.20.50 reply |
| ❌ **FAIL** | VICTIM | victim-http | http 192.168.20.50:80 -> 000 — _jalankan victim_gui.py / victim_server.py, buka firewall TCP 80 di victim_ |
| ✅ OK | SAGEDRAL | service | sagedral-ml active |
| ✅ OK | SAGEDRAL | api-status | http://127.0.0.1:8000/api/v1/status -> 200 |
| ✅ OK | SAGEDRAL | capture-iface | config capture='enxc817f57cadc8' (ada di host) |
| ✅ OK | SAGEDRAL | nft-blocklist | tabel inet sagedral ada; blocklist=1 IP |
| ❌ **FAIL** | SAGEDRAL | infra-not-blocked | IP infrastruktur ADA di blocklist — _whitelist 10.10.10.2/192.168.88.1/192.168.20.1/10.10.10.1 di [ips].whitelist (F-003/F-008), lalu restart_ |
| ✅ OK | SAGEDRAL | database | db ok; alerts=281 active_blocked=1 |
| ✅ OK | SAGEDRAL | model | direktori model ada (2 berkas) |
| ✅ OK | ATTACKER | attacker-gw | 192.168.88.1 (gateway attacker) hidup di Linux |
