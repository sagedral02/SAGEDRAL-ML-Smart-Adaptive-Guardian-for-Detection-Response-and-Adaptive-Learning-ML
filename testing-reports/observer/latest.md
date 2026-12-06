# SAGEDRAL Observer — snapshot

- **Waktu:** 2026-12-06T01:20:28Z · host `gaio-Aspire-A515-56` · cycle 70
- **Verdict:** DEGRADED  (ok=17 fail=2 skip=0)
- **Topologi:** LAN=`enxc817f57cadc8` trunk · VIF88=`vlan88` · VIF20=`vlan20` · victim=`192.168.20.50` · router=`10.10.10.2`
- **Layer-fault:** `LINUX:nat-wan-masq LINUX:mgmt-forward `

| Status | Lapisan | Cek | Detail |
|---|---|---|---|
| ✅ OK | LINUX | wan-internet | wlp2s0=10.200.130.129/24 internet=reachable |
| ✅ OK | LINUX | dongle-mgmt-ip | enxc817f57cadc8=10.10.10.1/24 |
| ✅ OK | LINUX | vlan88-attacker-gw | vlan88=192.168.88.1/24 |
| ✅ OK | LINUX | vlan20-victim-gw | vlan20=192.168.20.1/24 |
| ✅ OK | LINUX | ip-forward | net.ipv4.ip_forward=1 |
| ❌ **FAIL** | LINUX | nat-wan-masq | MASQUERADE -o wlp2s0 tidak ditemukan — _iptables -t nat -A POSTROUTING -o wlp2s0 -j MASQUERADE (internet attacker/victim mati tanpa ini)_ |
| ❌ **FAIL** | LINUX | mgmt-forward | forward enxc817f57cadc8->wlp2s0 di-DROP — _sudo bash scripts/testing/lab_prepare.sh up (DNS MikroTik tanpa balasan -> retry -> alert DDoS palsu)_ |
| ✅ OK | LINUX | no-intervlan-nat | tidak ada NAT antar-VLAN (IP asli terjaga) |
| ✅ OK | ROUTER | mikrotik-link | ping 10.10.10.2 reply (trunk enxc817f57cadc8<->ether1 hidup) |
| ✅ OK | VICTIM | victim-ping | ping 192.168.20.50 reply |
| ✅ OK | VICTIM | victim-http | http 192.168.20.50:80 -> 200 |
| ✅ OK | SAGEDRAL | service | sagedral-ml active |
| ✅ OK | SAGEDRAL | api-status | http://127.0.0.1:8000/api/v1/status -> 200 |
| ✅ OK | SAGEDRAL | capture-iface | config capture='enxc817f57cadc8' (ada di host) |
| ✅ OK | SAGEDRAL | nft-blocklist | tabel inet sagedral ada; blocklist=0 IP |
| ✅ OK | SAGEDRAL | infra-not-blocked | IP infrastruktur aman (tak terblok) |
| ✅ OK | SAGEDRAL | database | db ok; alerts=2345 active_blocked=0 |
| ✅ OK | SAGEDRAL | model | direktori model ada (2 berkas) |
| ✅ OK | ATTACKER | attacker-gw | 192.168.88.1 (gateway attacker) hidup di Linux |
