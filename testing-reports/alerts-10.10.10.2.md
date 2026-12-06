# Alert report — 10.10.10.2 (last 24 h)

Generated 2026-12-06 09:41:35 · 60 alert(s) from 10.10.10.2

## Top sources overall (same window)

| src_ip | attack_type | alerts |
|---|---|---|
| 10.10.10.2 | DDoS | 51 |
| 192.168.88.10 | DDoS | 17 |
| 192.168.88.10 | WebAttack | 12 |
| 192.168.88.10 | DoS_Slowloris | 9 |
| 192.168.88.220 | DDoS | 9 |
| 192.168.88.10 | Unknown_Anomaly | 7 |
| 10.10.10.2 | Infiltration | 6 |
| 192.168.0.170 | Infiltration | 5 |
| 192.168.20.1 | Unknown_Anomaly | 5 |
| 192.168.88.220 | Unknown_Anomaly | 5 |
| 10.10.10.2 | Unknown_Anomaly | 3 |
| 192.168.20.1 | DDoS | 3 |
| 192.168.20.50 | DDoS | 2 |
| 192.168.88.220 | Infiltration | 2 |
| 192.168.88.220 | WebAttack | 2 |

## Attack type

| value | alerts |
|---|---|
| DDoS | 51 |
| Infiltration | 6 |
| Unknown_Anomaly | 3 |

## Action

| value | alerts |
|---|---|
| ALERTED | 60 |

## Detection layer

| value | alerts |
|---|---|
| behaviour | 26 |
| behaviour+ML | 23 |
| ML | 7 |
| signature+behaviour | 4 |

## Rules matched (signature SIG-* / behaviour BEH-*)

| value | alerts |
|---|---|
| BEH-004 | 44 |
| BEH-002 | 14 |
| SIG-002 | 4 |
| BEH-005b | 2 |

## Destination ip:port/proto

| value | alerts |
|---|---|
| 1.1.1.1:53/UDP | 20 |
| 8.8.8.8:53/UDP | 17 |
| 8.8.8.8:53/TCP | 9 |
| 1.1.1.1:53/TCP | 8 |
| 118.98.104.41:80/TCP | 3 |
| 100.51.122.200:443/TCP | 1 |
| 91.189.91.112:4460/TCP | 1 |
| 91.189.91.113:4460/TCP | 1 |

## ML class (model version)

| value | alerts |
|---|---|
| NORMAL (skipped) | 17 |
| NORMAL (1.0.1796489052) | 15 |
| NORMAL (1.0.1796481515) | 14 |
| Infiltration (1.0.1796479879) | 6 |
| NORMAL (1.0.1796479879) | 5 |
| Unknown_Anomaly (1.0.1796481515) | 3 |

ML anomaly score: min 0.000 · median 0.293 · max 0.960

## Flow features (median / max)

| feature | median | max |
|---|---|---|
| duration | 7.027 | 64.158 |
| total_fwd_packets | 3.000 | 38.000 |
| total_bwd_packets | 0.000 | 0.000 |
| total_fwd_bytes | 33.500 | 1064.000 |
| total_bwd_bytes | 0.000 | 0.000 |
| flow_packets_per_sec | 0.333 | 1.995 |
| flow_bytes_per_sec | 0.000 | 29.645 |
| syn_flag_count | 0.000 | 8.000 |
| fin_flag_count | 0.000 | 0.000 |
| rst_flag_count | 0.000 | 0.000 |
| ack_flag_count | 0.000 | 0.000 |
| psh_flag_count | 0.000 | 0.000 |
| protocol | 17.000 | 17.000 |
| dst_port | 53.000 | 4460.000 |

## Latest 25 alerts

| time | dst | type | sev | score | action | rules | ml score/class |
|---|---|---|---|---|---|---|---|
| 12-06 09:19:02 | 8.8.8.8:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
| 12-06 09:14:24 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.34 | ALERTED | BEH-002,BEH-004 | 0.06 NORMAL |
| 12-06 09:13:59 | 8.8.8.8:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
| 12-06 09:08:57 | 1.1.1.1:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
| 12-06 08:34:35 | 8.8.8.8:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
| 12-06 08:29:43 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.34 | ALERTED | BEH-002,BEH-004 | 0.06 NORMAL |
| 12-06 08:29:33 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.34 | ALERTED | BEH-004 | 0.06 NORMAL |
| 12-06 08:17:00 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002,BEH-004 | 0.08 NORMAL |
| 12-06 07:53:59 | 100.51.122.200:443/TCP | DDoS | HIGH | 0.31 | ALERTED | BEH-002,BEH-004 | 0.02 NORMAL |
| 12-06 07:47:33 | 8.8.8.8:53/UDP | DDoS | HIGH | 0.32 | ALERTED | BEH-004 | 0.04 NORMAL |
| 12-06 07:46:23 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002,BEH-004 | 0.08 NORMAL |
| 12-06 07:17:16 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 06:51:24 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.30 | ALERTED | SIG-002,BEH-002 | 0.00 NORMAL |
| 12-06 06:46:23 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 06:17:12 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 05:33:09 | 91.189.91.112:4460/TCP | DDoS | HIGH | 0.52 | ALERTED | BEH-004 | 0.54 NORMAL |
| 12-06 05:19:05 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 05:09:34 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.30 | ALERTED | SIG-002,BEH-004 | 0.00 NORMAL |
| 12-06 05:09:04 | 8.8.8.8:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
| 12-06 04:46:10 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 04:17:13 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.30 | ALERTED | SIG-002,BEH-002 | 0.00 NORMAL |
| 12-06 03:55:33 | 91.189.91.113:4460/TCP | DDoS | HIGH | 0.52 | ALERTED | BEH-004 | 0.54 NORMAL |
| 12-06 03:51:22 | 1.1.1.1:53/TCP | DDoS | HIGH | 0.35 | ALERTED | BEH-002 | 0.08 NORMAL |
| 12-06 03:46:11 | 8.8.8.8:53/TCP | DDoS | HIGH | 0.30 | ALERTED | SIG-002,BEH-002 | 0.00 NORMAL |
| 12-06 01:54:16 | 1.1.1.1:53/UDP | DDoS | HIGH | 0.30 | ALERTED | BEH-004 | 0.00 NORMAL |
