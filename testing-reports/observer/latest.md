# SAGEDRAL Observer — snapshot

- **Waktu:** 2026-12-06T00:59:13Z · host `gaio-Aspire-A515-56` · cycle 45
- **Verdict:** DEGRADED  (ok=18 fail=1 skip=0)
- **Topologi:** LAN=`enxc817f57cadc8` trunk · VIF88=`vlan88` · VIF20=`vlan20` · victim=`192.168.20.50` · router=`10.10.10.2`
- **Layer-fault:** `SAGEDRAL:api-status `

| Status | Lapisan | Cek | Detail |
|---|---|---|---|
| ✅ OK | LINUX | wan-internet | enp1s0=192.168.0.170/24 internet=reachable |
| ✅ OK | LINUX | dongle-mgmt-ip | enxc817f57cadc8=10.10.10.1/24 |
| ✅ OK | LINUX | vlan88-attacker-gw | vlan88=192.168.88.1/24 |
| ✅ OK | LINUX | vlan20-victim-gw | vlan20=192.168.20.1/24 |
| ✅ OK | LINUX | ip-forward | net.ipv4.ip_forward=1 |
| ✅ OK | LINUX | nat-wan-masq | MASQUERADE -o enp1s0 ada |
| ✅ OK | LINUX | mgmt-forward | forward enxc817f57cadc8->enp1s0 diizinkan (DNS/NTP MikroTik) |
| ✅ OK | LINUX | no-intervlan-nat | tidak ada NAT antar-VLAN (IP asli terjaga) |
| ✅ OK | ROUTER | mikrotik-link | ping 10.10.10.2 reply (trunk enxc817f57cadc8<->ether1 hidup) |
| ✅ OK | VICTIM | victim-ping | ping 192.168.20.50 reply |
| ✅ OK | VICTIM | victim-http | http 192.168.20.50:80 -> 200 |
| ✅ OK | SAGEDRAL | service | sagedral-ml active |
| ❌ **FAIL** | SAGEDRAL | api-status | API tak merespons (status=000 healthz=000) — _service mati / port 8000 / config [api].host=0.0.0.0 ; cek journalctl_ |
| ✅ OK | SAGEDRAL | capture-iface | config capture='enxc817f57cadc8' (ada di host) |
| ✅ OK | SAGEDRAL | nft-blocklist | tabel inet sagedral ada; blocklist=0 IP |
| ✅ OK | SAGEDRAL | infra-not-blocked | IP infrastruktur aman (tak terblok) |
| ✅ OK | SAGEDRAL | database | db ok; alerts=2340 active_blocked=0 |
| ✅ OK | SAGEDRAL | model | direktori model ada (2 berkas) |
| ✅ OK | ATTACKER | attacker-gw | 192.168.88.1 (gateway attacker) hidup di Linux |
