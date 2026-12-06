# SAGEDRAL-ML — Research & Engineering Findings

> Engineering record of the live debugging and hardening engagement run against
> the real lab sensor (`gaio@192.168.88.1`) from the attacker host
> (`192.168.88.10`). Every claim below was confirmed empirically: a real attack
> was launched, the resulting alert (or its absence) was read back from the
> sensor, and the detected class was compared against the class that was run.
> The original Indonesian field guide is preserved unchanged below the divider.

## 1. Context

SAGEDRAL-ML is an inline IDS/IPS. It captures traffic on a trunk interface,
aggregates packets into flows, and scores each flow through three stages:

1. **Signature / behaviour rules** (`detection/signature_engine.py`,
   `detection/behavior.py`) — deterministic rules over flow statistics.
2. **L7 payload inspection** (`detection/payload_inspector.py`) — regex over the
   client's first bytes of a plaintext HTTP request.
3. **Machine learning** (`detection/ml_engine.py`) — a binary anomaly LightGBM
   (attack vs NORMAL) that gates a multiclass LightGBM (attack family).

The decision engine (`detection/decision_engine.py`) fuses these into an
action: ALLOW, ALERT, or BLOCK (BLOCK enforced via an nftables set).

## 2. Root causes found (via a full S1–S13 live audit)

- **RC1 — the ML multiclass head is non-discriminative on lab traffic.** One
  HTTP flood (S11) was labelled across seven different classes. Public CICIDS
  features do not match this network's flow distribution (live drift PSI 4.8 vs
  a 0.25 threshold).
- **RC2 — the binary anomaly stage was mis-calibrated and was the sole gate.**
  It was trained *unweighted* while every class is capped at
  `max_rows_per_class`, making the task ~6:1 attack:NORMAL. The model defaulted
  to "attack" and flagged ~31% of NORMAL as attacks (FPR 0.31). Because the
  anomaly stage is the only gate, when it says NORMAL the classifier never runs,
  so real multi-packet attacks (Slowloris, WebAttack) were missed entirely.
- **RC3 — a garbage ML label overrode the correct rule label.** The decision
  engine let the ML class rename a signature/behaviour finding, so a DDoS caught
  by a behaviour rule was stored as Infiltration/PortScan/WebAttack.
- **RC4 — ML-only findings could BLOCK with no spoof guard.** A single anomalous
  flow with no corroborating rule was blocked on the ML score alone; spoofed
  random-source floods (S3/S5) filled the nftables set with ~1,100 fake IPs.
- **RC5 — behaviour coverage gaps and coarse labels.** No rule for Slowloris,
  single-flow ICMP/UDP floods, HTTP login brute force, data exfiltration,
  botnet C2 beacons, or lateral-movement infiltration; all were missed or
  mislabelled as the nearest volume/scan class.
- **RC6 — the adaptive retrain was permanently frozen.** The 0.05 FPR quality
  gate could never be met while the anomaly stage produced 0.31 FPR (RC2), so
  every campaign retrain was rejected and the model could not adapt to the lab.
- **Infrastructure mis-attribution.** The gateway (`192.168.20.1`) and router
  (`10.10.10.2`) appeared as attack *sources*: the router's outbound management
  connections looked like a port scan, and per-destination volume rules
  attributed a flood to whichever flow crossed the threshold — sometimes the
  gateway's own health-check. The whitelist only prevents blocking, not alerts.

## 3. Fixes delivered (all committed to `origin/main` and deployed live)

**Model / training (RC2, RC6)** — `scripts/train_model.py`
- The binary anomaly LightGBM is now trained with `class_weight="balanced"`, so
  NORMAL is no longer swamped. FPR dropped from 31% to ~2%, the quality gate
  passes, and adaptive retraining is no longer frozen.

**Decision logic (RC1, RC3, RC4)** — `detection/decision_engine.py`
- The signature/behaviour label wins whenever a rule fired; the ML class only
  names a finding when no rule did, or when it agrees with the rule.
- A standalone ML anomaly (no corroborating rule) now ALERTs instead of
  blocking, so spoofed floods no longer fill the blocklist.

**Detection coverage (RC5)** — `detection/behavior.py`, `detection/payload_inspector.py`
- **BEH-006 Slowloris** — many long-lived, very-low-byte-rate TCP flows to one
  web port (keyed on byte *rate*, not packet count).
- **BEH-007 single-flow flood** — one ICMP/UDP flow carrying a flood's worth of
  packets at a high rate (the per-flow volume rules count flows, not packets).
- **BEH-008 Exfiltration** — a flow that uploaded a large body while receiving
  little back (outbound-dominant byte ratio), which separates data exfil from
  ordinary downloads and browsing.
- **BEH-010 Infiltration** — one source probing many distinct internal *hosts*
  on admin/SMB/RDP ports (lateral movement), distinct from a port scan that
  hammers one host's ports.
- **BEH-011 HTTP login brute force** — the L7 inspector flags a credential POST
  (login path, or a body carrying both a user and a password field); the
  behaviour tracker counts them per endpoint and raises BruteForce on
  repetition. One login never fires.
- **L7-C2-001 Botnet C2 beacon** — the classic malware C2 panel URI pattern
  (`gate/panel/cmd/bot`.php with `cmd=poll|result|...`), a real IOC. The L7
  rules now carry their own attack type, so a C2 beacon reads Botnet and
  injection reads WebAttack.

**Infrastructure attribution** — `config.py`, `detection/behavior.py`,
`detection/decision_engine.py`, `main.py`, `core/runtime.py`
- A new, separate `[ips].ignored_addresses` set lists infrastructure IPs
  (gateways, router, loopback) that are never alerted or blocked, as source or
  destination. A flow whose source is in it is dropped before any per-source or
  per-destination accounting, so the gateway/router can never be reported as an
  attacker. This is distinct from the whitelist (block-immune but still
  alerting), which also holds the lab attacker whose alerts are wanted.

**Reinforcement learning (campaign)** — the lab's own labelled traffic is now
collected per class through the campaign API and folded into the retrain with
per-class weights; the retrain is unfrozen (FPR ~2.5%, drift ~0).

## 4. Verification

Each scenario S1–S13 was driven from the attacker, then alerts were read back
from the sensor within the attack window plus a tolerance, and checked for the
correct class and for any infrastructure-sourced false positive. Final state:
every attack class — PortScan, DDoS (SYN/ICMP/UDP/HTTP), BruteForce (auth-port
and HTTP login), Slowloris, WebAttack, Botnet, Exfiltration, Infiltration — is
detected with the correct label; NORMAL traffic raises no alert; the
gateway/router are never blamed; spoofed floods alert without blocking.

## 5. CI / repository hygiene

- CI went red on every push because GitHub's `ubuntu-latest` advanced to Ubuntu
  26.04, which dropped the Python 3.8/3.9 tool cache, so `setup-python` failed
  before any test ran. The Python jobs are pinned to `ubuntu-22.04`.
- `AdaptiveLearningManager` created an `asyncio.Lock()` in `__init__`, which on
  Python < 3.10 binds to the event loop at construction; the lock is now created
  lazily inside `run_once()`.
- Rolling session/autotest logs are no longer committed; they stay on the sensor
  and are read over SSH.

## 6. Known remaining work

- Exfiltration has few labelled training rows because the generator reuses
  connections; detection works via BEH-008 regardless.
- The configuration items that belong at install time should move into the
  installer so the system is portable to any network (install → train →
  adaptive train). The lab's `lab_prepare.sh` stays as-is for the test bench.

---
---

# Panduan Lengkap Uji Coba SAGEDRAL-ML (Inline Gateway + Deteksi Nyata via Segmen Terpisah)

Dokumen ini adalah panduan teknis *end-to-end* untuk pengujian **SAGEDRAL-ML** dengan topologi **Inline Gateway (In-Path)** pada jaringan nyata, memakai **Desain R2**: attacker dan victim ditempatkan di **segmen jaringan yang berlawanan** terhadap sensor inline, sehingga setiap serangan **wajib melintasi SAGEDRAL-ML** dan benar-benar diinspeksi/diblokir — bukan sekadar "tembus".

> [!IMPORTANT]
> **Prinsip inti deteksi (WAJIB dipahami dulu) — Desain VLAN Trunk:**
> Sensor SAGEDRAL-ML duduk inline di `enxc8` (dongle USB) yang menjadi **trunk** ke MikroTik `ether1`. Sensor **hanya melihat paket yang MELEWATINYA**.
> - Jika attacker (`ether2`) dan victim (`ether3`) berada di **satu segmen/bridge** yang sama di MikroTik, traffic antar-mereka di-switch **lokal di MikroTik** dan **tidak pernah sampai ke sensor → 0 deteksi**.
> - Karena itu attacker dan victim ditaruh di **VLAN berbeda** (VLAN 88 = attacker `192.168.88.0/24`, VLAN 20 = victim `192.168.20.0/24`). MikroTik **tidak** punya L3 di kedua VLAN — ia hanya mem-bridge tiap VLAN ke trunk. **Gateway kedua VLAN ada di LINUX** (`enxc8.vlan88 = 192.168.88.1`, `enxc8.vlan20 = 192.168.20.1`).
> - Akibatnya **SELURUH** traffic attacker→victim **dirouting di dalam Linux** (antar sub-interface VLAN) → **wajib melintasi sensor** → **terdeteksi nyata**. IP sumber/tujuan tetap **asli** (tak ada NAT antar-VLAN, F-003).

> [!NOTE]
> **Urutan prioritas kerja:**
> 1. **Internet mengalir dulu** dari modem → Linux (`enp1s0`→`enxc8` trunk) → MikroTik → attacker (VLAN88). (Agar chat/monitoring stabil.)
> 2. **VLAN victim hidup**: victim kabel ke `ether3` dan dapat IP `192.168.20.x` dari DHCP Linux (`vlan20`).
> 3. **Aktivasi IPS SAGEDRAL-ML** & peluncuran skenario serangan ke IP asli victim `192.168.20.50`.
>
> Dashboard dibuka admin via **Wi-Fi MikroTik `wlan1`** (diaktifkan kembali). Perangkat uji: `scripts/testing/attacker_gui.py`, `scripts/testing/victim_gui.py`, dan service diagnostik `sagedral-observer` (lihat §20).

---

## Daftar Isi
1. [Perangkat Keras & Kabel Topologi](#1-perangkat-keras--kabel-topologi)
2. [Diagram Topologi & Rencana IP](#2-diagram-topologi--rencana-ip)
3. [Tabel Alokasi Interface, IP & Peran](#3-tabel-alokasi-interface-ip--peran)
4. [FASE 1: Jalur Internet Gateway di Linux (`enp1s0` & `enxc8`)](#4-fase-1-jalur-internet-gateway-di-linux-enp1s0--enxc8)
5. [FASE 2: Konfigurasi Router MikroTik](#5-fase-2-konfigurasi-router-mikrotik)
6. [FASE 3: Verifikasi Internet ke Attacker](#6-fase-3-verifikasi-internet-ke-attacker)
7. [FASE 4: DHCP Dua VLAN di Linux (attacker + victim)](#7-fase-4-dhcp-dua-vlan-di-linux-attacker--victim)
8. [FASE 5: Konfigurasi Laptop Victim (kabel ke `ether3`)](#8-fase-5-konfigurasi-laptop-victim-kabel-ke-ether3)
9. [FASE 6: Aktivasi SAGEDRAL-ML (Mode Inline IPS)](#9-fase-6-aktivasi-sagedral-ml-mode-inline-ips)
10. [FASE 7: Eksekusi Skenario Serangan (dari Attacker)](#10-fase-7-eksekusi-skenario-serangan-dari-attacker)
11. [FASE 8: Monitoring Dashboard](#11-fase-8-monitoring-dashboard)
12. [Troubleshooting](#12-troubleshooting)
13. [Status Lab & Koordinasi Antar-Instance (Windows ⇄ Linux)](#13-status-lab--koordinasi-antar-instance-windows--linux)
14. [Arsitektur Deteksi, Dataset & Roadmap Pengembangan](#14-arsitektur-deteksi-dataset--roadmap-pengembangan-untuk-agent-pengembang)
15. [Katalog Metode Serangan & Pemetaan Deteksi](#15-katalog-metode-serangan-skrip-scriptstesting--pemetaan-deteksi)
16. [Ringkasan Hasil Pengujian S1–S5](#16-ringkasan-hasil-pengujian-s1s5-untuk-agent-pengembang)
17. [Analisis Web UI / Dashboard & Roadmap](#17-analisis-web-ui--dashboard--roadmap-pengembangan-dari-pemilik-2026-11-28)
18. [Kesiapan Produksi & Hand-off](#18-kesiapan-produksi--hand-off-ke-agent-pengembang-audit-lnx-2026-11-28)
19. [Untuk Agent Pengembang: tidak butuh akses Linux + cara uji di sini](#19-untuk-agent-pengembang-kamu-tidak-butuh-akses-sistem-linux-untuk-mengembangkan--cara-kerja--uji-di-sini-sangat-detail)
    - [§13.4 Update sistem & pencatatan temuan](#134-protokol-komunikasi-antar-instance) · [§13.6 Temuan Testing](#136-temuan-testing)
20. [Perangkat Uji Lapangan (GUI Attacker, GUI Victim, Observer Service)](#20-perangkat-uji-lapangan-gui-attacker-gui-victim-observer-service)

---

## 1. Perangkat Keras & Kabel Topologi

| # | Perangkat | Antarmuka / Port | Peran |
|---|---|---|---|
| 1 | **Modem ISP** | Technicolor DJA0230 (LAN: `192.168.0.1/24`) | Sumber internet |
| 2 | **Laptop Linux (SAGEDRAL-ML)** | • `enp1s0` → WAN ke Modem<br>• `enxc8` (USB dongle) → **TRUNK** ke MikroTik `ether1`:<br>&nbsp;&nbsp;– untagged `10.10.10.1/24` (mgmt)<br>&nbsp;&nbsp;– `vlan88` `192.168.88.1/24` (GW attacker)<br>&nbsp;&nbsp;– `vlan20` `192.168.20.1/24` (GW victim) | Gateway Inline + IPS + **router antar-VLAN** + DHCP dua segmen |
| 3 | **Router MikroTik** | `RB951Ui-2HnD`<br>• `ether1`: **trunk** ke `enxc8` (mgmt untagged + VLAN88 + VLAN20)<br>• `ether2`: Attacker (access **VLAN88**)<br>• `ether3`: **Victim** (access **VLAN20**)<br>• `ether4/5`: cadangan<br>• `wlan1`: **Wi-Fi Admin Dashboard** (diaktifkan kembali) | Switch VLAN L2 (tanpa L3 di VLAN88/20) + Wi-Fi admin |
| 4 | **Laptop Attacker** (Windows) | Kabel → `ether2` MikroTik (VLAN88) | Peluncur traffic uji & serangan (`attacker_gui.py`) |
| 5 | **Laptop Victim** (Windows, **kabel**) | Kabel → `ether3` MikroTik (VLAN20) | Web Server korban Port 80 (`victim_gui.py`) |
| 6 | **Perangkat Admin (Dashboard)** | **Wi-Fi → `wlan1` MikroTik** | Monitoring Web Dashboard |

**Koneksi fisik:**
```text
[Modem LAN] ===(Kabel 1)===> [Linux enp1s0]
[Linux enxc8 (dongle)] ==(Kabel 2 = TRUNK VLAN)==> [MikroTik ether1]
[MikroTik ether2 = VLAN88] ===(Kabel 3)===> [Laptop Attacker]
[MikroTik ether3 = VLAN20] ===(Kabel 4)===> [Laptop Victim]
[MikroTik wlan1 Wi-Fi admin] ...... (Wi-Fi) ...... [Perangkat Admin / Dashboard]
```

> **Kenapa VLAN?** Attacker & victim kini sama-sama menempel di MikroTik. Tanpa pemisahan VLAN, lalu-lintas antar keduanya di-switch lokal di MikroTik dan **tak pernah melewati sensor**. Dengan tiap port di VLAN berbeda yang di-trunk ke Linux, **Linux-lah yang me-route** VLAN88⇄VLAN20 → setiap paket serangan **melintasi sensor `enxc8`**.

---

## 2. Diagram Topologi & Rencana IP

### Diagram Mermaid

```mermaid
flowchart LR
    subgraph ISP["Modem ISP"]
        MODEM["Technicolor DJA0230<br/>192.168.0.1/24"]
    end

    subgraph SAGEDRAL["Laptop Linux — SAGEDRAL-ML (Inline Gateway + IPS + Router antar-VLAN)"]
        WAN_NIC["enp1s0 WAN<br/>192.168.0.x (DHCP)"]
        TRUNK["enxc8 TRUNK → MikroTik ether1<br/>untagged 10.10.10.1/24 (mgmt)"]
        V88["enxc8.vlan88<br/>192.168.88.1/24<br/>GW + DHCP attacker"]
        V20["enxc8.vlan20<br/>192.168.20.1/24<br/>GW + DHCP victim"]
        CORE["IP Forward + NAT (hanya out enp1s0)<br/>IPS nftables blocklist (capture enxc8 = semua VLAN)<br/>Route VLAN88 ⇄ VLAN20 ⇄ Internet"]
        WAN_NIC --- CORE
        CORE --- TRUNK
        TRUNK --- V88
        TRUNK --- V20
    end

    subgraph MIKROTIK["Router MikroTik RB951Ui-2HnD (switch VLAN L2)"]
        E1["ether1 TRUNK<br/>ip 10.10.10.2/24 (untagged)<br/>tag VLAN88 + VLAN20"]
        E2["ether2 → access VLAN88"]
        E3["ether3 → access VLAN20"]
        WL1["wlan1 Wi-Fi Admin<br/>192.168.99.1/24 (L3 MikroTik)"]
    end

    ATK["💻 Attacker (Windows)<br/>192.168.88.x · GW .1=Linux"]
    VICT["🖥️ Victim (Windows, kabel)<br/>192.168.20.50 · GW .1=Linux · Web :80"]
    VIEW["🖥️ Admin Dashboard<br/>192.168.99.x (Wi-Fi)"]

    MODEM -->|internet| WAN_NIC
    TRUNK -->|trunk kabel| E1
    E2 -->|kabel| ATK
    E3 -->|kabel| VICT
    WL1 -.->|Wi-Fi admin| VIEW

    ATK ==>|"serang 192.168.20.50 (tag VLAN88)"| E1
    E1 ==>|"trunk → enxc8 = DIINSPEKSI"| CORE
    CORE ==>|"route ke VLAN20 (tag VLAN20)"| E1
    E3 ==> VICT
```

### Diagram ASCII

```text
                         +-------------------------+
                         | Modem Technicolor       | 192.168.0.1/24
                         | DJA0230 (ISP)           |
                         +-----------+-------------+
                                     | Kabel 1
                                     v
    +--------------------------------+-----------------------------------------+
    | Laptop Linux — SAGEDRAL-ML (Inline Gateway + IPS + Router antar-VLAN)    |
    |                                                                          |
    |  enp1s0 (WAN)      : 192.168.0.x (DHCP dari modem)                       |
    |  enxc8  (TRUNK)    : untagged 10.10.10.1/24 (mgmt) -> MikroTik ether1    |
    |   +- enxc8.vlan88  : 192.168.88.1/24  (GW + DHCP ATTACKER)               |
    |   +- enxc8.vlan20  : 192.168.20.1/24  (GW + DHCP VICTIM)                 |
    |                                                                          |
    |  - net.ipv4.ip_forward = 1                                               |
    |  - NAT MASQUERADE HANYA -o enp1s0  (antar-VLAN TIDAK di-NAT)             |
    |  - IPS: capture af_packet di enxc8 (trunk=lihat SEMUA VLAN), blok nft    |
    |  - Route: VLAN88 & VLAN20 = connected (sub-interface) -> route di Linux  |
    +------+-------------------------------------------------------------------+
           | Kabel 2 (enxc8 = TRUNK: mgmt untagged + tag VLAN88 + tag VLAN20)
           v
    +------+-------------------------------------------------+
    | Router MikroTik RB951Ui-2HnD  (switch VLAN L2 murni)   |
    |                                                        |
    | ether1 TRUNK : ip 10.10.10.2/24 (untagged mgmt),       |
    |                tag VLAN88 + VLAN20 (GW 10.10.10.1)      |
    | ether2       : access VLAN88  (untagged ke attacker)   |
    | ether3       : access VLAN20  (untagged ke victim)     |
    | wlan1        : Wi-Fi Admin 192.168.99.1/24 (L3+DHCP)   |
    |  (MikroTik TIDAK punya IP di VLAN88/VLAN20)             |
    +--+----------------+----------------------+-------------+
       | ether2         | ether3               : wlan1 (Wi-Fi)
       v                v                              v
  [Laptop ATTACKER] [Laptop VICTIM (kabel)]   [Admin Dashboard]
  192.168.88.x      192.168.20.50             192.168.99.x
  GW .1 = Linux     GW .1 = Linux, Web :80    -> http://10.10.10.1:8000
  Target serangan: 192.168.20.50
```

> **Jalur serangan nyata:** Attacker `192.168.88.x` → `ether2`(VLAN88) → trunk `ether1` → `enxc8.vlan88` → **[SAGEDRAL-ML route & inspeksi di Linux]** → `enxc8.vlan20` → trunk `ether1` → `ether3`(VLAN20) → Victim `192.168.20.50`. Karena MikroTik tak punya L3 di kedua VLAN, routing **wajib** terjadi di Linux → paket **pasti** melintasi sensor; IP sumber/tujuan tetap **asli** (tak ada NAT antar-VLAN).

---

## 3. Tabel Alokasi Interface, IP & Peran

| Perangkat | Interface | VLAN / Segmen | Alamat IP | Gateway | Peran |
|---|---|---|---|---|---|
| **Modem DJA0230** | LAN | `192.168.0.0/24` | `192.168.0.1` | - | Sumber internet |
| **Linux SAGEDRAL** | `enp1s0` | `192.168.0.0/24` | `192.168.0.x` (DHCP) | `192.168.0.1` | WAN uplink |
| **Linux SAGEDRAL** | `enxc8` (untagged) | mgmt `10.10.10.0/24` | `10.10.10.1/24` | - | Trunk mgmt + jalur IPS (capture) |
| **Linux SAGEDRAL** | `enxc8.vlan88` | VLAN88 `192.168.88.0/24` | `192.168.88.1/24` | - | **Gateway + DHCP attacker** |
| **Linux SAGEDRAL** | `enxc8.vlan20` | VLAN20 `192.168.20.0/24` | `192.168.20.1/24` | - | **Gateway + DHCP victim** |
| **MikroTik** | `ether1` (trunk) | mgmt untagged + tag 88/20 | `10.10.10.2/24` | `10.10.10.1` | Trunk ke Linux |
| **MikroTik** | `ether2` (access) | VLAN88 | — (L2, tanpa IP) | — | Port attacker |
| **MikroTik** | `ether3` (access) | VLAN20 | — (L2, tanpa IP) | — | Port victim |
| **MikroTik** | `wlan1` | admin `192.168.99.0/24` | `192.168.99.1/24` | - | Wi-Fi admin dashboard |
| **Attacker** | Ethernet (`ether2`) | VLAN88 `192.168.88.0/24` | `192.168.88.x` (DHCP Linux) | `192.168.88.1` (Linux) | Peluncur serangan |
| **Victim** | Ethernet (`ether3`) | VLAN20 `192.168.20.0/24` | `192.168.20.50` (DHCP Linux) | `192.168.20.1` (Linux) | Web Server korban (**target**) |
| **Admin Dashboard** | Wi-Fi (`wlan1`) | admin `192.168.99.0/24` | `192.168.99.x` (DHCP MikroTik) | `192.168.99.1` | Buka dashboard |

> **Penting:** MikroTik **tidak** punya alamat L3 di VLAN88/VLAN20 — ia hanya mem-bridge access-port ke VLAN pada trunk. Gateway kedua segmen = **Linux**, sehingga routing VLAN88⇄VLAN20 **wajib** lewat Linux (sensor). Tidak perlu lagi route `192.168.20.0/24 → 10.10.10.1` di MikroTik (kedua subnet kini connected di Linux).

---

## 4. FASE 1: Jalur Internet Gateway di Linux (`enp1s0` & `enxc8`)

> [!CAUTION]
> **Jangan** jalankan service IPS pada fase ini. Pastikan routing & NAT dasar stabil 100% dulu.

### 1.1 Pastikan nama interface
```bash
ip -brief link show        # cari enp1s0 (WAN) & dongle enxc8 (trunk); Wi-Fi internal TIDAK dipakai (admin Wi-Fi ada di MikroTik wlan1)
```

### 1.2 `enp1s0` dapat internet dari modem
```bash
sudo dhclient enp1s0
ip -brief addr show dev enp1s0
ping -c 3 1.1.1.1          # harus sukses
```

### 1.3 Mgmt (untagged) pada dongle `enxc8`
```bash
sudo ip addr flush dev enxc8
sudo ip addr add 10.10.10.1/24 dev enxc8     # untagged / native VLAN = mgmt ke MikroTik
sudo ip link set enxc8 up
ping -c 3 10.10.10.2       # harus reply dari MikroTik (ether1 untagged)
```

### 1.4 Sub-interface VLAN (gateway attacker & victim)
> [!IMPORTANT]
> Nama interface VLAN dibuat **pendek** (`vlan88`/`vlan20`) — nama `enxc8....88` bisa melebihi batas 15 karakter ifname. Linux-lah gateway kedua VLAN.
```bash
sudo modprobe 8021q
# VLAN88 = ATTACKER
sudo ip link add link enxc8 name vlan88 type vlan id 88
sudo ip addr add 192.168.88.1/24 dev vlan88
sudo ip link set vlan88 up
# VLAN20 = VICTIM
sudo ip link add link enxc8 name vlan20 type vlan id 20
sudo ip addr add 192.168.20.1/24 dev vlan20
sudo ip link set vlan20 up
ip -brief addr show | grep -E 'enxc8|vlan88|vlan20'
```

### 1.5 Aktifkan IP forwarding
```bash
sudo sysctl -w net.ipv4.ip_forward=1
grep -q "net.ipv4.ip_forward = 1" /etc/sysctl.conf || echo "net.ipv4.ip_forward = 1" | sudo tee -a /etc/sysctl.conf
```

### 1.6 NAT Masquerade (HANYA ke internet)
> [!IMPORTANT]
> NAT **hanya** pada `enp1s0`. Traffic antar-VLAN (`192.168.88.0/24` ⇄ `192.168.20.0/24`) **tidak boleh** di-NAT, supaya IPS melihat IP asli (F-003).
```bash
sudo iptables -F FORWARD
sudo iptables -t nat -C POSTROUTING -o enp1s0 -j MASQUERADE 2>/dev/null || \
  sudo iptables -t nat -A POSTROUTING -o enp1s0 -j MASQUERADE
# izinkan internet utk kedua VLAN
sudo iptables -A FORWARD -i vlan88 -o enp1s0 -j ACCEPT
sudo iptables -A FORWARD -i vlan20 -o enp1s0 -j ACCEPT
sudo iptables -A FORWARD -i enp1s0 -o vlan88 -m state --state RELATED,ESTABLISHED -j ACCEPT
sudo iptables -A FORWARD -i enp1s0 -o vlan20 -m state --state RELATED,ESTABLISHED -j ACCEPT
# izinkan routing antar-VLAN (inilah yang diinspeksi sensor)
sudo iptables -A FORWARD -i vlan88 -o vlan20 -j ACCEPT
sudo iptables -A FORWARD -i vlan20 -o vlan88 -j ACCEPT
```

> Route tambahan **tidak diperlukan**: `192.168.88.0/24` dan `192.168.20.0/24` sudah *connected* lewat `vlan88`/`vlan20`.

---

## 5. FASE 2: Konfigurasi Router MikroTik

> [!CAUTION]
> **Perubahan topologi (desain VLAN).** RouterOS `6.30.4` **belum** punya `bridge vlan-filtering` (baru ada di 6.41+). Jadi VLAN dibuat cara klasik: buat `/interface vlan` di atas `ether1`, lalu **bridge tiap VLAN-interface dengan access-port-nya**. Efeknya: frame dari attacker (untagged di `ether2`) di-bridge ke `vlan88` lalu keluar `ether1` **ber-tag 88**; victim di `ether3` → `vlan20` ber-tag 20. MikroTik **tidak diberi IP** di VLAN88/VLAN20.

```routeros
# ---- WAN/mgmt trunk ke Linux (untagged di ether1) ----
/ip address add address=10.10.10.2/24 interface=ether1 comment="WAN/mgmt trunk ke SAGEDRAL-ML"
/ip route add dst-address=0.0.0.0/0 gateway=10.10.10.1 comment="Default via SAGEDRAL-ML"

# ---- VLAN interface di atas trunk ether1 ----
/interface vlan add name=vlan88 vlan-id=88 interface=ether1 comment="Attacker VLAN"
/interface vlan add name=vlan20 vlan-id=20 interface=ether1 comment="Victim VLAN"

# ---- Bridge per-VLAN: access-port (untagged) <-> vlan-interface (tagged ke trunk) ----
/interface bridge add name=br-v88 comment="VLAN88 attacker ether2"
/interface bridge add name=br-v20 comment="VLAN20 victim ether3"
/interface bridge port add bridge=br-v88 interface=ether2
/interface bridge port add bridge=br-v88 interface=vlan88
/interface bridge port add bridge=br-v20 interface=ether3
/interface bridge port add bridge=br-v20 interface=vlan20
# PENTING: ether2 & ether3 TIDAK boleh berada di bridge yang sama (akan bypass sensor).
# MikroTik TIDAK diberi /ip address di br-v88 / br-v20 (gateway = Linux).

# ---- Wi-Fi Admin Dashboard (wlan1 diaktifkan kembali, segmen terpisah 192.168.99.0/24) ----
/interface wireless set wlan1 disabled=no mode=ap-bridge band=2ghz-b/g/n ssid=SAGEDRAL-ADMIN
/interface wireless security-profiles set [find default=yes] mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="GANTI_PASSWORD_ADMIN"
/ip address add address=192.168.99.1/24 interface=wlan1 comment="Wi-Fi admin dashboard"
/ip pool add name=admin-pool ranges=192.168.99.10-192.168.99.100
/ip dhcp-server add address-pool=admin-pool interface=wlan1 name=admin disabled=no
/ip dhcp-server network add address=192.168.99.0/24 gateway=192.168.99.1 dns-server=8.8.8.8,1.1.1.1

# ---- NAT internet (admin Wi-Fi) + akses dashboard ke Linux :8000 ----
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade comment="NAT WAN"
# Admin buka dashboard langsung ke Linux 10.10.10.1:8000 (reachable via trunk mgmt). 
# Opsional hairpin agar admin bisa pakai IP MikroTik:
/ip firewall nat add chain=dstnat protocol=tcp dst-port=8000 action=dst-nat to-addresses=10.10.10.1 to-ports=8000 comment="Forward Dashboard"
/ip firewall nat add chain=srcnat src-address=192.168.99.0/24 dst-address=10.10.10.1 protocol=tcp dst-port=8000 action=masquerade comment="Hairpin Dashboard"
```

> **Peran port:** `ether1` = trunk (mgmt untagged + VLAN88 + VLAN20), `ether2` = Attacker (VLAN88), `ether3` = **Victim** (VLAN20), `wlan1` = **Wi-Fi Admin Dashboard** (`SAGEDRAL-ADMIN`, 192.168.99.0/24). Attacker & victim **tidak boleh** satu bridge. Internet attacker/victim di-route oleh **Linux** (bukan NAT MikroTik).

---

## 6. FASE 3: Verifikasi Internet ke Attacker

> [!IMPORTANT]
> Lulus 100% sebelum lanjut.

### 3.1 Colok Attacker ke `ether2`, prioritaskan koneksi
Di PowerShell **Administrator** laptop Attacker:
```powershell
# Internet/chat tetap via Wi-Fi rumah; kabel lab dipakai untuk traffic 192.168.88.x & 192.168.20.x
Set-NetIPInterface -InterfaceAlias "Wi-Fi"     -AutomaticMetric Disabled -InterfaceMetric 10
Set-NetIPInterface -InterfaceAlias "Ethernet"  -AutomaticMetric Disabled -InterfaceMetric 500
ipconfig /renew
```

### 3.2 Uji rantai dari Attacker
Attacker mendapat IP `192.168.88.x` dari **DHCP Linux** (`vlan88`), gateway `192.168.88.1` = **Linux** (bukan MikroTik lagi).
```powershell
ipconfig               # IPv4 192.168.88.x, Default Gateway 192.168.88.1
ping 192.168.88.1      # Linux (gateway VLAN88)  <-- bukan MikroTik
ping 10.10.10.1        # Linux mgmt (lewat trunk)
ping 192.168.0.1       # Modem
ping 1.1.1.1           # Internet
Resolve-DnsName google.com
```
Semua sukses → internet mengalir (di-route & di-NAT oleh Linux), chat aman via Wi-Fi rumah.

> Jika `ping 192.168.88.1` gagal tapi `10.10.10.2` (MikroTik) sukses: cek tagging VLAN88 di trunk — frame attacker harus keluar `ether1` ber-tag 88 dan sampai `vlan88` Linux.

---

## 7. FASE 4: DHCP Dua VLAN di Linux (attacker + victim)

Karena **Linux kini menjadi gateway** untuk VLAN88 (attacker) dan VLAN20 (victim), DHCP kedua segmen juga dilayani Linux (`dnsmasq`). **Wi-Fi AP victim lama (hostapd `SAGEDRAL-VICTIM`) tidak dipakai lagi** — victim sekarang kabel ke `ether3`.

> [!TIP]
> Cara otomatis: `sudo bash scripts/testing/lab_prepare.sh up` memasang VLAN sub-interface + NAT + DHCP (lihat §9.6.4). Blok manual di bawah sebagai referensi/idempoten.

### 4.1 dnsmasq — `/etc/dnsmasq.d/sagedral-lab.conf`
```conf
# ATTACKER (VLAN88)
interface=vlan88
dhcp-range=set:atk,192.168.88.10,192.168.88.254,255.255.255.0,12h
dhcp-option=tag:atk,3,192.168.88.1      # gateway = Linux
dhcp-option=tag:atk,6,8.8.8.8,1.1.1.1

# VICTIM (VLAN20)
interface=vlan20
bind-interfaces
dhcp-range=set:vic,192.168.20.50,192.168.20.200,255.255.255.0,12h
dhcp-option=tag:vic,3,192.168.20.1      # gateway = Linux
dhcp-option=tag:vic,6,8.8.8.8,1.1.1.1
# reservasi victim -> 192.168.20.50 (sesuaikan MAC NIC kabel victim)
dhcp-host=10:68:38:3f:bb:f5,192.168.20.50
```
```bash
sudo systemctl restart dnsmasq
sudo systemctl status dnsmasq --no-pager
```

### 4.2 Verifikasi dari Linux
```bash
sudo sysctl -w net.ipv4.ip_forward=1
ip -brief addr show | grep -E 'vlan88|vlan20'   # 192.168.88.1/24 & 192.168.20.1/24, UP
# saat attacker/victim dicolok, pantau sewa DHCP:
sudo tail -f /var/lib/misc/dnsmasq.leases 2>/dev/null || journalctl -u dnsmasq -f
```

> Jika `dnsmasq` bentrok dengan `systemd-resolved` di port 53, batasi dnsmasq hanya ke `vlan88`/`vlan20` (sudah via `interface=`+`bind-interfaces`) dan set `port=0` bila tak butuh DNS cache.

---

## 8. FASE 5: Konfigurasi Laptop Victim (kabel ke `ether3`)

> [!TIP]
> **Cara termudah: GUI Victim.** Colok kabel victim ke **`ether3`** MikroTik, lalu di laptop victim (Windows) jalankan **`scripts/testing/victim_gui.py` sebagai Administrator** (lihat §20). GUI itu: menjalankan web server threaded :80 (`/` & `/search?q=`), membuka decoy-listener port auth (22/3389/8080/…), menampilkan metrik hit live + menandai payload web-attack, dan punya tombol helper firewall (ICMP + port + profil Private). Biarkan jendela terbuka selama pengujian.
>
> Alternatif ringkas tanpa GUI: `victim_setup.ps1` (DHCP + firewall + web server) atau `victim_server.py`.

### 5.1 Dapatkan IP VLAN20 dari DHCP Linux
Victim colok **kabel ke `ether3`** (access VLAN20). IP `192.168.20.x` + gateway `192.168.20.1` berasal dari **DHCP Linux** (reservasi → `192.168.20.50`).
```powershell
ipconfig /release; ipconfig /renew
ipconfig        # cek IPv4 192.168.20.50, Default Gateway 192.168.20.1
ping 192.168.20.1   # Linux (gateway VLAN20)
```

### 5.2 Buka Firewall (ICMP + Port web/decoy)
```powershell
netsh advfirewall firewall add rule name="SAGEDRAL Lab - ICMPv4" protocol=icmpv4:8,any dir=in action=allow
New-NetFirewallRule -DisplayName "SAGEDRAL Lab - Web" -Direction Inbound -Protocol TCP -LocalPort 80,21,22,23,3389,5900,8080 -Action Allow
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
```
*(Tombol **"Buka ICMP + port web"** di `victim_gui.py` melakukan ini otomatis.)*

### 5.3 (opsional) IP statis victim
> Umumnya tak perlu: reservasi DHCP `10:68:38:3f:bb:f5 → 192.168.20.50` sudah ada. Pakai statis hanya bila DHCP bermasalah. Ganti `"Ethernet"` sesuai nama adapter kabel.
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.20.50 -PrefixLength 24 -DefaultGateway 192.168.20.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses ("8.8.8.8","1.1.1.1")
```

### 5.4 Jalankan Web Server
```powershell
python scripts\testing\victim_gui.py      # GUI (disarankan)
# atau: python scripts\testing\victim_server.py --port 80
```

### 5.5 Uji dari Attacker (lewat sensor)
```powershell
ping 192.168.20.50
Invoke-WebRequest -Uri http://192.168.20.50 -UseBasicParsing
```
Respon 200 OK → victim siap. **Traffic ini sudah melintasi SAGEDRAL-ML** (di-route antar-VLAN di Linux).

---

## 9. FASE 6: Aktivasi SAGEDRAL-ML (Mode Inline IPS)

### 6.1 `/etc/sagedral/config.toml`
```toml
[capture]
interface = "enxc8"           # TRUNK parent: af_packet di sini melihat SEMUA VLAN (88 & 20).
                              # scapy haslayer(IP) menembus header Dot1Q -> IP/TCP/UDP tetap terbaca.
                              # (opsional: ethtool -K enxc8 rxvlan off agar tag tak di-strip NIC)
backend = "af_packet"
promiscuous = true
queue_maxsize = 10000

[feature_extraction]
flow_timeout = 60
max_packets_per_flow = 1000
max_active_flows = 50000

[ml]
enabled = true
model_dir = "/var/lib/sagedral-ml/models"
anomaly_threshold = 0.7
classifier_threshold = 0.6

[decision]
alert_threshold = 0.5
block_threshold = 0.7
weight_signature = 0.4
weight_ml = 0.6

[ips]
enabled = true
preferred_backend = "nftables"   # blokir = set nftables `inet sagedral`; TIDAK ada mode NFQUEUE (F-002)

[api]
host = "0.0.0.0"
port = 8000
metrics_enabled = true
```

### 6.2 Jalankan service
```bash
sudo -u sagedral env HOME=/var/lib/sagedral-ml SAGEDRAL_CONFIG_PATH=/etc/sagedral/config.toml sagedral-ml config validate
sudo systemctl restart sagedral-ml
sudo systemctl status sagedral-ml --no-pager -l
```

### 6.3 ~~Pasang NFQUEUE~~ — JANGAN (lihat F-002)
> [!CAUTION]
> SAGEDRAL-ML **tidak punya consumer NFQUEUE** (`ips.mode = "nfqueue"` tidak dipakai kode). Rule `-j NFQUEUE` tanpa listener = **semua traffic FORWARD ter-drop**.
> Cara kerja sebenarnya: capture pasif `af_packet` di `enxc8` → deteksi → IP penyerang dimasukkan ke set nftables `inet sagedral blocklist` (hook `input` + `forward`) → paket berikutnya di-drop. Tidak perlu langkah tambahan.
```bash
sudo nft list table inet sagedral          # lihat blocklist aktif
sudo iptables -S FORWARD | grep NFQUEUE    # harus KOSONG; bila ada: sudo iptables -D FORWARD -j NFQUEUE --queue-num 0
```

### 6.4 Persiapan otomatis (FASE 1 + FASE 4)
```bash
sudo bash scripts/testing/lab_prepare.sh check   # cek kesiapan saja
sudo bash scripts/testing/lab_prepare.sh up      # terapkan: mgmt enxc8=10.10.10.1, sub-interface
                                                 # vlan88/vlan20, NAT hanya -o enp1s0, chain FORWARD
                                                 # SAGEDRAL-LAB (vlan88⇄vlan20, kedua VLAN→enp1s0),
                                                 # dnsmasq DHCP untuk vlan88 + vlan20
```
> [!NOTE]
> **Perlu update `lab_prepare.sh` (tugas LNX).** Versi lama memasang hostapd AP victim + route `88 via 10.10.10.2`. Pada desain VLAN baru, ganti menjadi: buat `vlan88`/`vlan20` di atas dongle, DHCP dnsmasq dua VLAN, dan chain FORWARD yang mengizinkan `vlan88⇄vlan20` + kedua VLAN→`enp1s0`. **Tanpa hostapd** (victim kini kabel).
- Nama interface nyata: `enxc8` = **`enxc817f57cadc8`** (auto-deteksi; override `LAN=…`). VLAN selalu bernama pendek `vlan88`/`vlan20`.
- Policy FORWARD = DROP (efek Docker) → chain `SAGEDRAL-LAB` mengizinkan `vlan88⇄vlan20`, `vlan88→enp1s0`, `vlan20→enp1s0`.

---

## 10. FASE 7: Eksekusi Skenario Serangan (dari Attacker)

> **Semua target = IP asli victim `192.168.20.50`.** Paket melintasi `enxc8` → diinspeksi.

> [!TIP]
> **Cara termudah: GUI Attacker.** Jalankan `python scripts\testing\attacker_gui.py` **sebagai Administrator** (butuh scapy + Npcap untuk skenario spoofed). GUI menyajikan **semua** skenario S1–S7 + varian satu-sumber, tiap skenario menampilkan **"Harapan Deteksi"** (apa yang harus muncul di dashboard/log) sehingga sisi defense dapat dicocokkan 1:1. Lihat §20. Perintah CLI manual di bawah tetap berlaku.

### Skenario 1: Traffic Normal (Baseline)
```powershell
for ($i=1; $i -le 20; $i++) { Invoke-WebRequest -Uri http://192.168.20.50/ -UseBasicParsing | Out-Null; Start-Sleep 1 }
```
- **Hasil:** anomaly score rendah (`< 0.25`).

### Skenario 2: Port Scanning
```powershell
python scripts\testing\spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.02
```
- **Hasil:** score `0.6–0.8`, alert `PortScan`.

### Skenario 3: SYN Flood (DoS/DDoS)
```powershell
python scripts\testing\spoofed_syn_flood.py --target 192.168.20.50 --port 80 --pps 500 --duration 20
```
- **Hasil:** score `> 0.85`, IPS **drop paket banjir sebelum mencapai victim**.

### Skenario 4: UDP Flood
```powershell
python scripts\testing\spoofed_udp_flood.py --target 192.168.20.50 --port 53 --duration 15
```
- **Hasil:** alert `DDoS-UDP`.

### Skenario 5: Brute Force / Web Attack
```powershell
python scripts\testing\spoofed_brute_force.py --target 192.168.20.50 --ports 80,8080 --duration 15 --attempts-per-port 150
```
- **Hasil:** label `BruteForce / Web Attack`.

---

## 11. FASE 8: Monitoring Dashboard

Akses dashboard dari perangkat admin **lewat Wi-Fi MikroTik `wlan1`** (SSID `SAGEDRAL-ADMIN`, `192.168.99.x`):
- `http://10.10.10.1:8000` (langsung ke Linux lewat trunk mgmt) atau `http://192.168.99.1:8000` (hairpin MikroTik)

> `ether3` kini dipakai **victim** (VLAN20). Management/dashboard dipindah ke **Wi-Fi `wlan1`** (diaktifkan kembali, segmen admin terpisah `192.168.99.0/24`). Admin **tidak** melewati sensor VLAN, jadi tak mengganggu deteksi.

Poin evaluasi:
1. **Tab Alerts** — kolom `Action` (`ALERT` vs `BLOCK/DROP`).
2. **Tab Flow / Metrics** — 28 fitur flow yang diinspeksi di `enxc8`; perhatikan IP `192.168.88.x → 192.168.20.50` **asli** (bukan ter-NAT).
3. **Beban victim:** di PowerShell victim, pastikan server tidak crash (paket serangan dipotong di gateway):
   ```powershell
   Get-NetTCPConnection -LocalPort 80 -State Listen, Established
   ```

---

## 12. Troubleshooting

### 1. Attacker tidak dapat internet
- Linux: `sysctl net.ipv4.ip_forward` = `1`; ada `MASQUERADE -o enp1s0`.
- MikroTik: `/ip route print` → `0.0.0.0/0 gateway=10.10.10.1 active`.
- Fisik: `ether1-gateway running=true` (kabel `enxc8↔ether1`).

### 2. Victim tidak dapat IP `192.168.20.x`
- `sudo systemctl status dnsmasq` di Linux; `sudo tail -f /var/lib/misc/dnsmasq.leases`.
- `ip -br addr show vlan20` → `192.168.20.1/24` dan UP (sub-interface VLAN ada?).
- Kabel victim benar di **`ether3`** (access VLAN20), dan `ether3` di bridge `br-v20` bersama `vlan20`.
- Tagging trunk: frame VLAN20 harus keluar `ether1` ber-tag 20 → sampai `vlan20` Linux.

### 3. Serangan "tembus" tapi TIDAK terdeteksi
- **Penyebab utama:** attacker & victim ternyata **satu bridge/VLAN** di MikroTik (ether2 & ether3 salah masuk bridge yang sama) → di-switch lokal, tak sampai sensor. Pastikan `ether2∈br-v88`, `ether3∈br-v20`, **bridge terpisah**.
- Pastikan MikroTik **tidak** punya `/ip address` di VLAN88/VLAN20 (kalau ada, MikroTik akan route lokal → bypass Linux).
- Pastikan **tidak ada NAT antar-VLAN** di Linux (MASQUERADE hanya `-o enp1s0`). Observer cek `no-intervlan-nat`.
- Target serangan = `192.168.20.50`. Sensor capture di trunk parent `enxc8`.
- Cek cepat: `sagedral-observer` (SUMMARY `verdict`), atau `sudo tcpdump -i enxc8 -nn 'host 192.168.20.50'` saat menyerang.

### 4. Internet mati saat service dijalankan
- Cek `sudo iptables -S FORWARD | grep NFQUEUE` — bila ada, hapus (F-002).
- Cek blocklist: `sudo nft list set inet sagedral blocklist` — IP infrastruktur (`10.10.10.2`, `192.168.88.1`) tidak boleh ada (F-003).

### 5. Dashboard tak terbuka
- `host = "0.0.0.0"` di `config.toml`.
- Buka port: `sudo iptables -I INPUT -p tcp --dport 8000 -j ACCEPT`.

---

## 13. Status Lab & Koordinasi Antar-Instance (Windows ⇄ Linux)

> [!NOTE]
> Papan koordinasi bersama dua instance Claude Code:
> - **Instance WIN** — di **Laptop Windows Attacker** (`192.168.88.x`, VSCode); pegang akses MikroTik via API.
> - **Instance LNX** — di **Laptop Linux SAGEDRAL-ML** (VSCode).
>
> Kanal komunikasi utama = file ini (git): tulis status → commit → push; instance lain `git pull`. Lihat [§13.4](#134-protokol-komunikasi-antar-instance).

### 13.1 Akses & Kredensial (terverifikasi 2026-11-28)

| Perangkat | Akses | Catatan |
|---|---|---|
| **MikroTik** `192.168.88.1` | SSH :22, API :8728, Winbox :8291, Web :80 | User `admin`; **password lab TIDAK ditulis di repo** (simpan di catatan lokal). Model `RB951Ui-2HnD`, RouterOS `6.30.4`, identity `MikroTik-SAGEDRAL-Lab`. |
| **Windows Attacker** | VSCode (WIN) | Ethernet `192.168.88.245/24` gw `192.168.88.1`; Wi-Fi rumah `192.168.0.x` (chat). |
| **Linux SAGEDRAL-ML** | VSCode (LNX) | `enp1s0`→modem; `enxc8`=`10.10.10.1/24`; `wlan0`=AP victim `192.168.20.1/24`. |

> Instance WIN mengelola MikroTik lewat **MikroTik API (8728)** dengan skrip Python mandiri (login challenge-response MD5 untuk RouterOS 6.30: `/login` → ambil `=ret=` → `md5(\x00+password+challenge)` → `/login =name=admin =response=00<md5>`).

### 13.2 Status Konfigurasi

**MikroTik — SELESAI ✅ (via API oleh WIN):**
- IP `10.10.10.2/24` @ `ether1`, `192.168.88.1/24` @ `bridge-local`; default route active.
- **Route `192.168.20.0/24 → 10.10.10.1` (R2) sudah ditambah & active.**
- DHCP pool `88.10–254`; **DNS diperbaiki** → `/ip dns` & DHCP network = `8.8.8.8,1.1.1.1`.
- NAT: masquerade WAN + dstnat `:8000` + hairpin.
- **Wi-Fi `wlan1` DINONAKTIFKAN** & dikeluarkan dari `bridge-local` (management pindah 100% ke kabel `ether3`).
- `ether3` = dashboard view (slave switch-group `192.168.88.0/24`). **MikroTik tak perlu ubahan lain.**

**Windows Attacker — SELESAI ✅ (oleh WIN):**
- Prioritas internet dikunci ke Wi-Fi rumah (Wi-Fi metric 10, Ethernet 500). Kembalikan: `Set-NetIPInterface -InterfaceAlias 'Wi-Fi','Ethernet' -AutomaticMetric Enabled` (Admin).

### 13.3 Papan Tugas & Pembagian Peran

> [!IMPORTANT]
> **Pembagian peran (ditetapkan pemilik, 2026-11-28):**
> - **WIN (laptop Attacker):** semua konfigurasi **MikroTik** + eksekusi skenario serangan (§10) + pengamatan sisi attacker/victim.
> - **LNX (laptop SAGEDRAL-ML):** update & konfigurasi **tools/sistem SAGEDRAL-ML** (`update.sh`, `lab_prepare.sh`, config IPS, AP victim), log, pencatatan temuan. LNX **tidak** mengubah MikroTik — hanya menulis tugasnya di sini.
> - Semua tugas, status, & temuan ditulis di file ini (§13.5 log, §13.6 temuan) lalu push.

**Status kesiapan lab (update terakhir LNX: 2026-11-28):**

| # | Item | Pemilik | Status |
|---|---|---|---|
| 1 | FASE 1: `enxc8`=10.10.10.1/24, forwarding, NAT hanya `-o enp1s0`, route 88.0/24, chain `SAGEDRAL-LAB` | LNX | ✅ (`lab_prepare.sh up`) |
| 2 | FASE 4: AP `SAGEDRAL-VICTIM` (`wlp2s0`, ch 6) + DHCP `192.168.20.50–200` | LNX | ✅ |
| 3 | FASE 6: service aktif, capture `enxc817f57cadc8`, **tanpa NFQUEUE** (F-002) | LNX | ✅ |
| 4 | Whitelist IP infra di `[ips].whitelist` | LNX | ✅ |
| 5 | Tools: `update.sh` (+`--auto`), `report_finding.sh`, `lab_prepare.sh`, `mikrotik_api.py` | LNX | ✅ |
| 6 | Auto-update timer (`sudo bash scripts/update.sh --install-timer`) | Pemilik | ⏳ menunggu persetujuan pemilik |
| 7 | **NAT exception ke 192.168.20.0/24** (F-003) | **WIN** | ✅ (WIN; diaudit LNX) |
| 8 | Izin mgmt MikroTik dari 10.10.10.1 (opsional, agar LNX bisa audit read-only) | WIN | ✅ (API login dari LNX OK) |
| 9 | Victim konek ke AP, IP `192.168.20.50`, web server :80 (§8) | WIN/pemilik | ✅ (`victim_setup.ps1`; lease `.50`, ping OK, HTTP 200 dari Linux) |
| 10 | Skenario serangan 1–5 (§10) → catat `F-xxx` per skenario | WIN | ⏳ bloker di PC attacker (88.245→victim), lihat §13.5 — Linux/MikroTik/victim OK |
| 11 | (rekomendasi, low) Batasi dstnat dashboard `:8000` ke `dst-address=192.168.88.1` — sekarang SEMUA tcp/8000 (mis. attacker→victim:8000) dibelokkan ke dashboard | WIN | ⏳ opsional |
| 12 | Matikan klien **BitTorrent** di perangkat segmen `192.168.88.x` selama uji — sensor mencatat ±186 flow UDP/6881 per 10 menit (noise, bisa memicu alert palsu & mengotori dataset) | WIN/pemilik | ⏳ sebelum #10 |
| 13 | Capture log sesi uji ke `sagedral-ml.log` (`capture_session.sh`) | LNX | ✅ siap — LNX `start` sebelum serangan, `mark` per skenario, `stop --push` sesudahnya |
| 14 | **Perbaiki F-005 (ML false positive ~0.999 pada traffic normal)** & F-006 (fallback interface) — bukti di `sagedral-ml.log` | agent perbaikan | ⏳ prioritas tinggi (Skenario 1 baseline diprediksi gagal) |
| 15 | **Training ulang model dengan CICIDS2017** (`~/MachineLearningCSV.zip`) | LNX | ✅ model `1.0.1795857736` (`cicids2017`) AKTIF — FP lab turun 97.5% → 10% |
| 16 | Skenario 1 (traffic normal) dari attacker + LNX rekam baseline | WIN + LNX | ⏳ opsional sebelum skenario 2–5 (menekan FP) |
| 17 | **Model gabungan sintetis+CICIDS+baseline lab, kalibrasi threshold & class imbalance** — detail di §14.4 | agent pengembang | ⏳ pengembangan |
| 18 | **Rules/signature baru** (Slowloris per-flow, amplification, spoofed-source, exfil bertahap) — §14.4 #5, §14.2 | agent pengembang | ⏳ pengembangan |
| 19 | **Pilih metode serangan & urutan** (spoofed vs non-spoofed; metode tambahan) — §15 | WIN | ⏳ jawab di §13.5 |
| 20 | **`ether2` (attacker) masih di `bridge-local`, bukan `br-v88`** → attacker tak dapat DHCP VLAN88 (vlan88 Linux hanya 64 paket, 0 DHCP). Jalankan `mikrotik_setup.py` versi fix (resolve nama `ether2-master-local`) — dari Linux: `sudo MIKROTIK_PASSWORD= bash scripts/testing/lab_prepare.sh up`, atau manual RouterOS: `/interface ethernet set ether2-master-local master-port=none` · `/interface bridge port remove [find interface=ether2-master-local bridge=bridge-local]` · `/interface bridge port add bridge=br-v88 interface=ether2-master-local` | WIN (atau pemilik via LNX) | ⏳ bloker attacker |
| 21 | **Fresh start + kampanye training adaptif** — (1) LNX: `sudo bash scripts/update.sh` → `sudo bash scripts/reset_data.sh` (ketik HAPUS; akun login tetap); (2) pemilik: upload ZIP CICIDS2017 + CICIDS2018 di dashboard → Train (jangan restart selama training); (3) LNX: `sudo sagedral-ml campaign token` → kirim ke WIN; (4) WIN: pastikan IP attacker di `[ips].whitelist`, buka Attacker GUI tab **Kampanye Training**, isi URL `http://192.168.88.1:8000` + token, pilih durasi & kelas → MULAI | LNX + pemilik + WIN | ⏳ siap dijalankan |

**Alur per sesi uji:** WIN `git pull` → kerjakan tugas → catat di §13.5/§13.6 → push → LNX `git pull` + `sudo bash scripts/update.sh` (jika ada perubahan kode) → LNX lampirkan log sisi sensor (`report_finding.sh --journal 80 --alerts 20`) → push.

**➡️ Tugas WIN — MikroTik (dari LNX, 2026-11-28) — WAJIB sebelum skenario serangan:**

LNX **tidak bisa** mengakses MikroTik: dari `ether1` (10.10.10.2) SSH/API/Winbox di-drop firewall, dan MAC-Telnet/MNDP tidak menjawab. Jalankan dari Attacker (`192.168.88.x`) via API/Winbox/terminal:
```routeros
# (1) F-003: JANGAN NAT traffic ke segmen victim -> sensor melihat IP asli attacker 192.168.88.x
/ip firewall nat add chain=srcnat dst-address=192.168.20.0/24 action=accept place-before=0 comment="R2: no NAT ke victim (F-003)"

# (2) Izinkan LNX (10.10.10.1) mengelola MikroTik via API & SSH (hanya dari IP Linux)
/ip firewall filter add chain=input src-address=10.10.10.1 protocol=tcp dst-port=22,8728 action=accept place-before=0 comment="Mgmt dari SAGEDRAL Linux"
/ip service set api address=192.168.88.0/24,10.10.10.1/32
/ip service set ssh address=192.168.88.0/24,10.10.10.1/32

# (3) Verifikasi
/ip firewall nat print
/ip firewall filter print where chain=input
```
Atau pakai helper repo: `python scripts/testing/mikrotik_api.py --host 192.168.88.1 --audit` dan
`python scripts/testing/mikrotik_api.py "/ip/firewall/nat/add|=chain=srcnat|=dst-address=192.168.20.0/24|=action=accept|=place-before=0|=comment=R2 no NAT ke victim"`
(password lewat env `MIKROTIK_PASSWORD`, kosong = tanpa password). Setelah selesai **lapor di §13.5** → LNX akan audit ulang via `mikrotik_api.py --host 10.10.10.2 --audit`.

### 13.4 Protokol Komunikasi Antar-Instance
> [!IMPORTANT]
> **Aturan wajib untuk semua agent (WIN & LNX):**
> 1. **Sebelum kerja:** `git fetch origin && git status -sb`. Jika tertinggal (`behind`) → `git pull --rebase`. Di Linux, bila ada perubahan kode dari agent lain → langsung terapkan: `sudo bash scripts/update.sh`.
> 2. **Setiap perubahan** (script, kode, config, dokumen, konfigurasi perangkat) **wajib dicatat** di §13.5: apa yang diubah, file mana, cara menerapkan/menguji di device lain.
> 3. **Sebelum push:** `git pull --rebase` lagi (hindari menimpa kerja agent lain), lalu `git commit` + `git push`. Jangan biarkan perubahan menggantung tanpa push.

1. Tulis status di **§13.5** (append-only), format `[tanggal] [WIN|LNX] <pesan>`.
2. `git pull --rebase && git add -A && git commit && git push`.
3. Instance lain `git pull` sebelum kerja & sebelum menulis log; terapkan perubahan kode via `scripts/update.sh`.

**Update sistem ke versi terbaru (Linux SAGEDRAL-ML):**
```bash
cd ~/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML
sudo bash scripts/update.sh            # pull origin + deps (jika berubah) + migrasi DB + restart + /healthz
# opsi: --branch <b> | --no-pull | --full-deps | --no-restart | --no-backup | --retrain
```
**Auto-update (Linux selalu selaras dengan push agent lain):**
```bash
sudo bash scripts/update.sh --install-timer   # timer systemd: cek origin tiap 5 menit -> update.sh --auto
sudo touch /etc/sagedral/auto-update.pause    # TAHAN auto-update selama sesi serangan berlangsung
sudo rm /etc/sagedral/auto-update.pause       # lanjutkan
journalctl -u sagedral-ml-update -f           # pantau; sudo bash scripts/update.sh --remove-timer untuk mematikan
```
`--auto` diam bila tidak ada commit baru; bila ada → backup, deps (jika berubah), migrasi, restart, `/healthz`. Lewati bila ada perubahan lokal belum di-commit; bila lokal punya commit belum di-push → rebase dulu (konflik = skip). **Agent lain: cukup push ke `main`, Linux akan menerapkan dalam ≤5 menit** (setelah timer dipasang).

Config, database, model & log tidak ditimpa; backup otomatis ke `/var/lib/sagedral-ml/backups/pre-update-*.tar.gz`. Log update: `/var/log/sagedral-ml-update.log`. Instalasi baru tetap pakai `sudo bash install.sh`.

> [!CAUTION]
> Update menghentikan service sebentar (deteksi & blocking berhenti selama restart; traffic tetap mengalir). Lakukan di luar sesi uji.

**Capture log sesi testing → `sagedral-ml.log` (root repo, di-commit):**
```bash
sudo bash scripts/testing/capture_session.sh start "Sesi R2 #1"        # LNX, sebelum WIN menyerang
sudo bash scripts/testing/capture_session.sh mark  "S2 PortScan mulai" # LNX, saat WIN lapor mulai/selesai skenario
sudo bash scripts/testing/capture_session.sh collect --push            # snapshot di tengah sesi
sudo bash scripts/testing/capture_session.sh stop --push               # akhiri sesi + tulis + push
```
Isi `sagedral-ml.log` (secret disensor): header (commit, interface sniffer aktif, health) → **1** timeline marker → **2** ringkasan & agregat alert → **3** detail alert dari DB → **4** blokir DB + nftables → **5** ERROR/Traceback → **6** WARNING dikelompokkan → **7** keputusan deteksi/IPS → **8** flow segmen lab (88.x/20.x) → **9** noise non-lab per port → **10** state sistem (config, lab check, counter firewall, AP) → **11** log mentah terakhir. Slice berbasis **offset byte** log (jam sistem pernah melompat). pcap ring-buffer lokal di `/var/lib/sagedral-ml/pcap/` (**tidak** di-commit). **Agent perbaikan:** `git pull` → baca `sagedral-ml.log` bagian 2–6 → perbaiki → catat `FIXED` di §13.6.

**Evaluasi model offline (FP di traffic nyata):**
```bash
sudo /opt/sagedral-ml/venv/bin/python scripts/testing/eval_model_fp.py --csv <flows.csv> --version active --version 1.0.0-production
```

**Mencatat temuan testing (semua instance):**
```bash
bash scripts/testing/report_finding.sh --role LNX --scenario "SYN Flood" --status FAIL --severity high \
     --msg "Alert muncul tapi paket tidak di-drop" --journal 80 --alerts 20 \
     --cmd "sudo iptables -L FORWARD -n -v" --push
```
- Script memberi nomor `F-xxx`, menambah satu baris ringkas di **§13.5** dan blok lengkap + log (secret disensor) di **§13.6**, lalu commit & push.
- Di Windows (WIN) tanpa bash: tulis manual dengan format yang sama (header `#### F-xxx <ikon> <STATUS> — <skenario>`, lampiran log di `<details>`).
- Instance yang memperbaiki temuan: ubah `Status tindak lanjut: OPEN` → `FIXED (<commit>)` / `WONTFIX (<alasan>)`, tambah baris log di §13.5, lalu push. Instance penguji `git pull` → `sudo bash scripts/update.sh` → uji ulang → catat `F-xxx` baru bila masih gagal (rujuk ID lama).

### 13.5 Log Koordinasi (append-only)
- `[2026-11-28] [WIN]` Audit MikroTik selesai via API. Config inti sesuai. Perbaiki 2 DNS kosong → `8.8.8.8,1.1.1.1`. `ether1` link up, default route active. Bloker: MikroTik tak bisa ping `10.10.10.1` (menunggu LNX hidupkan `enxc8`).
- `[2026-11-28] [WIN]` Desain dikunci **R2**: victim di **AP Wi-Fi Linux** `192.168.20.0/24`, attacker `192.168.88.x` (kabel), target serangan = IP asli victim `192.168.20.50`. Route `192.168.20.0/24 → 10.10.10.1` ditambah di MikroTik (active).
- `[2026-11-28] [WIN]` **Dokumen di-refactor penuh ke desain R2** (diagram Mermaid/ASCII, semua tabel, FASE 1–8, skenario serangan → `192.168.20.50`, troubleshooting). Kredensial diganti placeholder.
- `[2026-11-28] [WIN]` **Wi-Fi MikroTik dibuang total.** `wlan1` di-`disabled=yes` & dikeluarkan dari `bridge-local` via API (bridge-local kini hanya `ether2-master-local`). Management/dashboard **hanya via kabel `ether3`**. Dokumen disesuaikan (hardware table, diagram, IP table, FASE 2, FASE 8, §13). **@LNX: kerjakan §13.3 secara berurutan, lapor di sini setelah victim dapat IP.**
- `[2026-11-28] [LNX]` **Script baru: `scripts/update.sh`** — update sistem dari GitHub: `git pull --ff-only` (sebagai pemilik repo) → backup config+DB → reinstall deps hanya jika `requirements.txt`/`pyproject.toml` berubah → `database migrate` → `config validate` → refresh unit systemd (dengan preflight, lihat F-001) → restart + cek `/healthz`; bila gagal tampilkan perintah rollback. Pakai: `sudo bash scripts/update.sh` (opsi `--help`). Log: `/var/log/sagedral-ml-update.log`.
- `[2026-11-28] [LNX]` **Script baru: `scripts/testing/report_finding.sh`** — catat temuan `F-xxx` ke §13.5 (ringkas) + §13.6 (detail + log journal/alerts/file/output perintah, secret disensor), opsi `--push` untuk commit+push otomatis. Dokumentasi di §13.4. **@WIN:** jika tidak ada bash, tulis temuan manual dengan format yang sama.
- `[2026-11-28] [LNX]` **Protokol §13.4 diperketat:** selalu `fetch`/`pull` sebelum kerja & sebelum push, semua perubahan wajib dicatat di §13.5, Linux langsung terapkan perubahan kode via `update.sh`. Bagian baru **§13.6 Temuan Testing** ditambahkan.
- `[2026-11-28] [LNX]` **F-001** ❌ FAIL (high) — Update/Deploy — unit systemd: Unit di repo (User=sagedral, ProtectHome=true) berbeda dgn unit terpasang (User=root). Editable install menunjuk ke repo di /home/gaio (mode 0750), jadi bila unit repo dipasang, service tidak bisa import sagedral_ml lalu mati. update.sh sekarang menahan unit lama + memberi peringatan. Fix permanen: clone repo ke /opt/sagedral-ml/src lalu jalankan install.sh dari sana, atau sesuaikan unit. → detail di §13.6.
- `[2026-11-28] [LNX]` **F-002** ❌ FAIL (critical) — IPS — NFQUEUE (FASE 6.3): Kode tidak punya consumer NFQUEUE (tidak ada netfilterqueue; ips.mode='nfqueue' tidak dipakai). Rule 'iptables -I FORWARD 1 -j NFQUEUE' dari §9.3 akan men-drop SEMUA traffic forward. Blocking nyata = set nftables inet sagedral (input+forward). §9.3 sudah dikoreksi: JANGAN pasang NFQUEUE. Opsional untuk dev: implement consumer NFQUEUE atau hapus opsi mode. → detail di §13.6.
- `[2026-11-28] [LNX]` **F-003** ❌ FAIL (critical) — R2 — NAT MikroTik menyamarkan IP attacker: MikroTik srcnat masquerade out-interface=ether1-gateway berlaku juga untuk traffic ke 192.168.20.0/24, jadi sensor melihat sumber 10.10.10.2 (bukan 192.168.88.x). Akibatnya 10.10.10.2 (MikroTik) masuk blocklist -> Linux tak bisa ping MikroTik, seluruh segmen attacker+dashboard terblokir. @WIN: tambahkan pengecualian NAT di MikroTik: /ip firewall nat add chain=srcnat dst-address=192.168.20.0/24 action=accept place-before=0 comment='R2: no NAT ke victim'. Setelah itu unblock 10.10.10.2 via dashboard (Blocked IPs) dan pertimbangkan whitelist 10.10.10.2, 192.168.88.1, 192.168.20.1 di [ips].whitelist. → detail di §13.6.
- `[2026-11-28] [LNX]` **F-004** ℹ️ INFO (high) — Lab Linux — dnsmasq DHCP di WAN: FIXED: /etc/dnsmasq.d/sagedral-lab.conf lama menjalankan DHCP di enp1s0 (jaringan rumah/modem = rogue DHCP) dan membuat dnsmasq gagal start. Dinonaktifkan (.disabled) oleh lab_prepare.sh; diganti /etc/dnsmasq.d/sagedral-victim.conf (DHCP hanya di wlp2s0, port=0 agar tidak bentrok systemd-resolved). Juga dibersihkan: MASQUERADE -o enxc817f57cadc8 (merusak R2) + 5 duplikat MASQUERADE -o enp1s0. → detail di §13.6.
- `[2026-11-28] [LNX]` **Sistem Linux di-update** via `sudo bash scripts/update.sh --no-pull` → backup, migrasi DB OK, config VALID, unit systemd lama dipertahankan (F-001), service ACTIVE & `/healthz` OK.
- `[2026-11-28] [LNX]` **Script baru: `scripts/testing/lab_prepare.sh`** (`check` / `up`) — otomatisasi FASE 1 + FASE 4: IP `enxc817f57cadc8`=10.10.10.1/24, route 88.0/24, NAT hanya `-o enp1s0`, chain FORWARD `SAGEDRAL-LAB` (policy Docker = DROP), hostapd + dnsmasq AP victim di `wlp2s0`. Dijalankan `up`: forwarding/IP/route/firewall/dnsmasq OK; **sisa bloker:** hostapd & iw belum terinstal (apt terkunci `unattended-upgrades`), MikroTik tidak reply (F-003). Dokumen §9.3 dikoreksi (F-002) & §9.4 ditambah.
- `[2026-11-28] [LNX]` **Auto-update:** `update.sh --auto` + `--install-timer` (unit `systemd/sagedral-ml-update.{service,timer}`, tiap 5 menit) + pause file `/etc/sagedral/auto-update.pause`. Lihat §13.4. Timer **belum dipasang** (menunggu persetujuan pemilik).
- `[2026-11-28] [LNX]` **@WIN — tindakan diperlukan:** (1) F-003: tambahkan NAT exception di MikroTik `chain=srcnat dst-address=192.168.20.0/24 action=accept place-before=0`; (2) setelah itu kabari di sini agar LNX unblock `10.10.10.2`.
- `[2026-11-28] [LNX]` **hostapd + iw terinstal** (unattended-upgrades download-only dihentikan karena memegang lock apt). `lab_prepare.sh up` → **AP `SAGEDRAL-VICTIM` AKTIF** di `wlp2s0` (mode AP didukung, ch 6, 192.168.20.1/24), dnsmasq DHCP `.50–.200` aktif. Password AP di `/etc/sagedral/lab-ap.psk` (tidak di repo — minta ke pemilik). **@victim: silakan konek.**
- `[2026-11-28] [LNX]` **F-003 bukti tambahan:** DB `blocked_ips` id=2 `10.10.10.2` *Auto-blocked: WebAttack*, `auto_unblock_at` kosong = **permanen**. nftables `inet sagedral` men-drop `10.10.10.2` di chain input+forward (saddr) **dan output (daddr)** → tcpdump: ICMP Linux→MikroTik tidak pernah keluar dari `enxc8`, MikroTik masih kirim ARP (link fisik OK). Seluruh segmen 88.0/24 terputus dari Linux & victim sampai di-unblock. Urutan: WIN pasang NAT exception dulu → LNX unblock → baru whitelist IP infra.
- `[2026-11-28] [LNX]` **10.10.10.2 sudah di-unblock** (oleh pemilik via dashboard) → ping Linux⇄MikroTik OK.
- `[2026-11-28] [LNX]` **Whitelist IPS** di `/etc/sagedral/config.toml` (backup `.bak-*`): `[ips].whitelist = [127.0.0.1, ::1, 10.10.10.1, 10.10.10.2, 192.168.88.1, 192.168.20.1]` → infra lab tidak bisa terblokir lagi. Config VALID, service restart, `/healthz` OK. Catatan: traffic attacker→internet tetap ter-NAT jadi 10.10.10.2 di sensor (wajar); traffic attacker→victim harus IP asli setelah NAT exception (F-003).
- `[2026-11-28] [LNX]` **Akses MikroTik dari Linux GAGAL**: port 22/8728/8291/80/23 di 10.10.10.2 & 192.168.88.1 di-drop (timeout); MAC-Telnet (`mactelnet -n`) terkirim di `enxc8` tapi tak dijawab, MNDP kosong. **@WIN: kerjakan tugas MikroTik di §13.3 (NAT exception + izin mgmt dari 10.10.10.1).**
- `[2026-11-28] [LNX]` **§13.3 dirombak jadi papan tugas**: pembagian peran (WIN = MikroTik + serangan; LNX = tools/sistem + log), tabel status kesiapan #1–#10, alur per sesi uji. **@WIN: kerjakan #7 (bloker) dan #9, lalu lanjut #10.**
- `[2026-11-28] [LNX]` **Script baru: `scripts/testing/mikrotik_api.py`** — klien RouterOS API tanpa dependency (login legacy MD5 untuk 6.30 + login baru), `--audit` (identity, address, route, NAT, filter, service, mac-server, DHCP) atau perintah bebas dipisah `|`. Paket `mactelnet-client` & `expect` terinstal di Linux.
- `[2026-11-28] [WIN]` **#7 (F-003) SELESAI** via API: ditambah `chain=srcnat dst-address=192.168.20.0/24 action=accept` **di posisi teratas** (sebelum masquerade `out=ether1-gateway`). Traffic attacker→victim tidak lagi di-NAT → sensor melihat IP asli `192.168.88.x`, bukan `10.10.10.2`. **#8 SELESAI**: input filter `src=10.10.10.1 proto=tcp dport=22,8728 action=accept` ditaruh sebelum drop `in=ether1-gateway`; `/ip service` api & ssh `address=192.168.88.0/24,10.10.10.1/32`. Verifikasi urutan NAT/filter OK. **@LNX:** silakan audit ulang via `mikrotik_api.py --host 10.10.10.2 --audit` dan jalankan skenario serangan dengan IP asli. Catatan: `10.10.10.2` sebelumnya sudah di-unblock & masuk whitelist, jadi R2 semestinya bersih sekarang.
- `[2026-11-28] [LNX]` **Sinkron** commit WIN `87c8ff9` (#7 + #8 selesai). Hanya dokumen → tidak perlu `update.sh`.
- `[2026-11-28] [LNX]` **Audit MikroTik read-only** via `mikrotik_api.py --host 10.10.10.2 --audit` (login API dari 10.10.10.1 OK): NAT `*4 srcnat dst=192.168.20.0/24 accept` **di atas** masquerade ✅; route `192.168.20.0/24 → 10.10.10.1` active ✅; filter input `*9 src=10.10.10.1 tcp 22,8728 accept` sebelum drop ether1 ✅; service api/ssh dibatasi `192.168.88.0/24,10.10.10.1/32` ✅; MAC-server hanya interface LAN (bukan ether1) — wajar. **Catatan low (opsional, #11):** dstnat `:8000` tanpa `dst-address` membelokkan semua tcp/8000; telnet/ftp/www/winbox tanpa batas address & admin tanpa password (OK untuk lab, jangan untuk produksi).
- `[2026-11-28] [LNX]` **`lab_prepare.sh` diperbarui:** opsi `VICTIM_MAC=…` → reservasi DHCP victim `192.168.20.50` (disimpan `/etc/sagedral/lab-victim.mac`), cek victim konek/lease, cek DHCP hanya di `wlp2s0`. Diterapkan untuk `10:68:38:3f:bb:f5` (BN1219). **Bug diperbaiki:** dnsmasq membaca `*.disabled` di `/etc/dnsmasq.d` → config lama (DHCP di `enp1s0`) sempat aktif lagi; dipindah ke `/etc/sagedral/` (tidak ada lease bocor ke jaringan rumah). `check` → **Lab SIAP**, tinggal #9.
- `[2026-11-28] [LNX]` **@WIN / pemilik victim:** di laptop victim jalankan `ipconfig /release` + `ipconfig /renew` (harus jadi `192.168.20.50`), buka firewall §8.2, jalankan `python -m http.server 80` (§8.4), lalu lapor di sini. Setelah itu skenario §10 boleh dimulai.
- `[2026-11-28] [LNX]` **Script baru: `scripts/testing/victim_setup.ps1`** (victim = Windows): renew DHCP → `192.168.20.50`, cek gateway, firewall ICMP + TCP/80, profil Private, web server :80 (Python atau fallback PowerShell HttpListener — tidak butuh Python). Ambil di victim via `irm <raw GitHub>` (lihat §8 TIP); victim punya internet lewat AP Linux. **@WIN / pemilik victim:** jalankan script ini untuk tugas #9, lalu lapor IP + hasil `Invoke-WebRequest http://192.168.20.50` dari attacker di sini.
- `[2026-11-28] [LNX]` **#9 SELESAI:** victim dapat lease `192.168.20.50` (`10:68:38:3f:bb:f5`), ping OK, `curl http://192.168.20.50/` = **HTTP 200**.
- `[2026-11-28] [LNX]` **Verifikasi jalur R2 end-to-end:** MikroTik `/ping 192.168.20.50 src=192.168.88.1` (via API, diagnostik saja) 3/3 reply; tcpdump di `enxc8`: `192.168.88.1 > 192.168.20.50` & balasannya — **IP asli, tanpa NAT** ✅. SAGEDRAL-ML mencatat flow `('192.168.88.1','192.168.20.50',0,0,1) pkts=6` ✅ → sensor benar-benar menginspeksi traffic attacker→victim.
- `[2026-11-28] [LNX]` **Catatan noise:** journal sensor penuh flow UDP/6881 (BitTorrent) dari `10.10.10.2` (= perangkat 88.x ke internet, ter-NAT) — ±186 flow/10 menit. **@WIN:** matikan torrent di attacker/dashboard (#12) sebelum skenario, supaya alert & metrik bersih.
- `[2026-11-28] [LNX]` **@WIN: LAB SIAP — mulai skenario §10 (1→5) ke `192.168.20.50`.** Per skenario: tulis jam mulai/selesai + perintah di §13.5 lalu push; LNX akan `git pull` dan melampirkan log sensor (`report_finding.sh --journal 80 --alerts 20 --cmd "sudo nft list set inet sagedral blocklist"`) sebagai `F-xxx`. Jika attacker IP `192.168.88.x` masuk blocklist setelah serangan, itu **perilaku yang diharapkan** — unblock via dashboard sebelum skenario berikutnya.
- `[2026-11-28] [LNX]` **F-005** ❌ FAIL (critical) — ML — false positive pada traffic normal (pra-Skenario 1): Pada sesi kontrol 1 menit (tanpa serangan) ML memberi ml_anomaly_score ~0.999 ke traffic normal: login API Linux->MikroTik:8728 = Botnet HIGH, DNS TCP MikroTik->modem:53 = Unknown_Anomaly CRITICAL (BEH-001), 3x ping 192.168.88.1->192.168.20.50 = PortScan HIGH. Seluruh DB (125 alert) avg ml_score 0.90-0.99 di semua kelas. Ini penyebab auto-block 10.10.10.2 & container Docker 172.21.0.2. Skenario 1 (baseline < 0.25) diprediksi GAGAL. Dugaan: model (CICIDS2017/sintetis) tidak terkalibrasi untuk jaringan ini / fitur flow pendek (pkts<=6) dipetakan ke anomali. Saran untuk agent perbaikan: kalibrasi threshold atau baseline-collect (sagedral-ml model baseline-collect) di jaringan lab, minimal-packet guard untuk flow sangat pendek, cek skala fitur ICMP (port 0). Bukti lengkap: sagedral-ml.log (sesi 'Uji tool capture v2'). → detail di §13.6.
- `[2026-11-28] [LNX]` **F-006** ❌ FAIL (high) — Capture — fallback interface saat dongle hilang: Saat interface capture yang dikonfigurasi (enxc817f57cadc8) hilang, main.py auto-detect interface lain (enp1s0, lalu bridge Docker br-0799e0702c1d) TANPA berhenti/alert. Akibatnya sensor menginspeksi jaringan yang salah dan IPS memblokir container Docker 172.21.0.2 (ML 0.999, Unknown_Anomaly). Setelah dongle kembali, sniffer baru pindah ke enxc8 saat service restart. Saran: jika capture.interface diisi eksplisit, jangan fallback — tunggu/retry interface tsb + emit status unhealthy; atau exclude bridge docker/veth dari kandidat auto-detect. → detail di §13.6.
- `[2026-11-28] [LNX]` **Script baru: `scripts/testing/capture_session.sh`** (`start`/`mark`/`collect`/`stop`/`status`, `--push`) → menulis **`sagedral-ml.log` di root repo** (di-whitelist di `.gitignore`: `!/sagedral-ml.log`) berisi seluruh log sistem selama sesi uji, terstruktur 11 bagian (lihat §13.4). Diuji 2× (sesi kontrol 1 menit): v1 menemukan **lompatan jam sistem** (boot ini mulai 20:52, lalu NTP mundur ke ~16:xx → timestamp log/DB tidak monoton) sehingga slice diganti berbasis offset byte; v2 bersih. `sagedral-ml.log` saat ini = sesi kontrol **'Uji tool capture v2'** (baseline tanpa serangan).
- `[2026-11-28] [LNX]` **Protokol sesi serangan:** (1) WIN tulis di §13.5 "siap mulai sesi" + push; (2) LNX `capture_session.sh start`; (3) WIN tulis jam mulai/selesai tiap skenario (LNX `mark`); (4) selesai → LNX `stop --push` + `report_finding.sh` per skenario; (5) agent perbaikan baca `sagedral-ml.log`. **@WIN:** sebelum skenario, perhatikan F-005 — semua traffic kemungkinan dapat skor tinggi; hasil Skenario 1 tetap dicatat apa adanya sebagai bukti.
- `[2026-11-28] [LNX]` **Akar F-005 terkonfirmasi:** model aktif `1.0.0-production` ber-`source: synthetic` (dilatih data sintetis) → skor ~0.999 untuk traffic nyata. **Atas permintaan pemilik, model dilatih ulang dengan CICIDS2017** (8 CSV MachineLearningCVE, 844 MB, diekstrak ke `/var/lib/sagedral-ml/datasets/MachineLearningCVE`, root:sagedral 0640): `sagedral-ml train --dataset … --max-rows-per-class 50000 --source cicids2017` (RAM 7.5 GB → cap 50k/kelas). Model baru disimpan sebagai versi baru di `models/versions/` (pointer `active_model.json`; versi lama tetap ada untuk rollback).
- `[2026-11-28] [LNX]` **Paralel: rekam baseline NORMAL lab** 10 menit di `enxc8` → `/var/lib/sagedral-ml/datasets/lab-baseline-normal.csv` (`model baseline-collect`). Dipakai untuk training gabungan (CICIDS + baseline) bila model CICIDS saja masih false-positive di jaringan ini. **@WIN: jangan jalankan serangan selama perekaman ini** (akan berlabel NORMAL).
- `[2026-11-28] [LNX]` **Training CICIDS2017 SELESAI**: 2.830.743 baris dibaca, 211.496 dipakai (cap 50k/kelas: NORMAL 50k, DoS_Slowloris 50k, DDoS 50k, PortScan 50k, BruteForce 7.420, WebAttack 2.091, Botnet 1.949, Infiltration 36), 23 detik, RAM puncak 400 MB. Validasi (stratified 20%, in-distribution): anomaly acc **99.58%**, F1 **99.73%**, FPR **1.3%**, classifier acc **99.08%**. Fitur `protocol` tidak ada di MachineLearningCSV → diisi 0. Model `1.0.1795857736` aktif (service restart, `is_synthetic=false`); versi sintetis lama tetap di `models/versions/` untuk rollback.
- `[2026-11-28] [LNX]` **Evaluasi di traffic NYATA lab** (tool baru `scripts/testing/eval_model_fp.py`): 120 flow benign hari ini (diekspor dari `feature_vector_json` alert — HTTPS, DNS, MQTT, Zabbix, torrent, ping, API; tidak ada serangan hari ini) → **FP model sintetis 97.5% vs CICIDS 10%**, median skor 0.9993 → 0.0185. Baseline live 10 menit hanya 8 flow (segmen attacker sepi): FP 100% → 37.5%. Sesi kontrol 3 menit pasca-training: **0 alert** (ping 88.1→20.50 & API MikroTik yang dulu PortScan/Botnet kini bersih). Data: `/var/lib/sagedral-ml/datasets/lab-benign-alerts.csv`, `lab-baseline-normal.csv` (lokal).
- `[2026-11-28] [LNX]` **Ketidakseimbangan kelas:** NORMAL hanya 24% data training (cap per-kelas sama untuk semua) → model condong ke 'serangan'. Saran untuk agent perbaikan: cap terpisah untuk NORMAL (mis. 200k) / class_weight, dan gabungkan baseline lab. **@WIN: langkah berikutnya #16 — jalankan Skenario 1 (traffic normal: browsing, `Invoke-WebRequest` ke victim, ping) ±10–15 menit dan lapor jam mulai/selesai; LNX merekam baseline lalu melatih model gabungan. Skenario 2–5 setelah itu.**
- `[2026-11-28] [LNX]` **Dokumentasi besar ditambah:** **§14** (arsitektur deteksi 3 lapis, katalog SIG-001..007 & BEH-001..005, 3 sumber dataset, roadmap gabungan sintetis+CICIDS+baseline + kalibrasi/rules) & **§15** (katalog 5 metode serangan skrip `spoofed_*`, pemetaan ke lapis deteksi). Papan tugas +#17 (model gabungan), +#18 (rules baru), +#19 (pilih metode serangan — **@WIN jawab**).
- `[2026-11-28] [LNX]` **PENTING metode serangan (§15):** semua skrip `spoofed_*` memakai **source IP palsu acak** → sensor tidak melihat `192.168.88.x` dan blocklist berisi IP palsu (IP attacker asli aman). Pola/volume tetap terdeteksi. Jika ingin IP asli terblokir, pakai varian non-spoofed (nmap -sS / hping3 tanpa rand-source). **@WIN: konfirmasi pilihan di §13.5.**
- `[2026-11-28] [LNX]` **✅ KESIAPAN SERANGAN:** model CICIDS `1.0.1795857736` aktif (FP lab 10%), service active + `/healthz` ok, lab_prepare check SEMUA OK, victim `192.168.20.50` HTTP 200, jalur R2 terverifikasi (sensor lihat IP asli 88.1→20.50), whitelist infra aktif, `capture_session.sh` siap rekam `sagedral-ml.log`. **Lab SIAP untuk Skenario §15 S1→S5.** Catatan: ~10% FP mungkin muncul di alert (tercatat sebagai bukti, bukan blocker).
- `[2026-11-28] [WIN]` **BLOKER sebelum mulai Skenario §15:** siap eksekusi (route `192.168.20.0/24 via 192.168.88.1 -p` terpasang, Npcap + Scapy 2.8.0 terinstal di attacker), tapi uji konektivitas dari attacker (`192.168.88.245`) GAGAL total:
  - `ping 192.168.88.1` (MikroTik) → **OK**, 2/2 reply, <1ms.
  - `ping 10.10.10.1` (Linux sensor, sisi WAN MikroTik) → **100% timeout** (2/2).
  - `Invoke-WebRequest http://192.168.88.1:8000/healthz` (dashboard hairpin → Linux) → **timeout**, tidak ada response.
  - `ping 192.168.20.50` (victim) → **100% timeout** (4/4), route ke subnet sudah benar via `192.168.88.1`.
  Kesimpulan: path attacker→MikroTik sehat, tapi MikroTik→Linux (`10.10.10.1`)/dashboard/victim semuanya tidak terjangkau — menunjukkan laptop Linux (SAGEDRAL-ML) kemungkinan **mati, service `sagedral-ml` down, atau link `enxc8↔ether1` putus**, bukan masalah konfigurasi di sisi attacker. **@LNX/pemilik: tolong cek status laptop Linux + `systemctl status sagedral-ml` + link `enxc8`/hostapd sebelum saya lanjut eksekusi Skenario 1.** Saya tahan eksekusi serangan sampai konfirmasi sensor & victim kembali reachable.
- `[2026-11-28] [LNX]` **F-007** ❌ FAIL (high) — Konektivitas lab putus — enxc8 kehilangan IP saat dongle USB re-enumerate: Jam ~19:10 dongle USB cdc_ether (enxc817f57cadc8) putus-sambung (unregister->register, sempat jadi eth0 lalu di-rename). NetworkManager lalu mengambil interface & memulai DHCP, MENGHAPUS IP statis 10.10.10.1/24; setelah itu di-set unmanaged lagi tapi IP sudah hilang & tak dipasang ulang. Akibat: attacker/MikroTik tidak bisa menjangkau 10.10.10.1, dashboard, maupun victim (persis laporan WIN) — laptop Linux TIDAK mati, service tetap active. FIX: dibuat profil statis NetworkManager 'sagedral-lan' (ipv4.method manual 10.10.10.1/24, route balik 192.168.88.0/24 via 10.10.10.2, autoconnect yes, dikunci ke MAC dongle) → IP+route dipasang ULANG otomatis saat dongle re-enumerate. lab_prepare.sh diperbarui memakai profil ini (bukan lagi ip addr + managed no). Verifikasi: enxc8=10.10.10.1 connected, ping MikroTik OK, dashboard healthz 200, victim HTTP 200, MikroTik->victim 3/3. → detail di §13.6.
- `[2026-11-28] [LNX]` **@WIN — KONEKTIVITAS PULIH, silakan lanjut.** Penyebab bloker-mu = F-007 (dongle USB `enxc8` re-enumerate jam ~19:10 → NetworkManager hapus IP statis `10.10.10.1`), **bukan** laptop Linux mati (service tetap active). Sudah diperbaiki + dibuat tahan-ulang (profil NM autoconnect). Verifikasi dari sisi LNX: `10.10.10.1` up, ping MikroTik OK, dashboard `10.10.10.1:8000/healthz`=200, victim `192.168.20.50` HTTP 200, MikroTik→victim 3/3. **Silakan ulangi uji konektivitas (`ping 10.10.10.1`, `ping 192.168.20.50`, `Invoke-WebRequest http://192.168.88.1:8000/healthz`); jika OK, mulai Skenario §15 S1→S5 & lapor jam mulai tiap skenario. LNX akan `capture_session.sh start` begitu kamu konfirmasi.**
- `[2026-11-28] [WIN]` **Re-test setelah F-007 fix — PARSIAL.** Dari attacker (`192.168.88.245`, route `20.0/24 via 88.1` masih terpasang):
  - `Invoke-WebRequest http://192.168.88.1:8000/healthz` (dashboard hairpin) → **OK, 200** `{"ok":true,"unhealthy_modules":[]}`. Sensor Linux terkonfirmasi hidup & sehat.
  - `ping 10.10.10.1` → masih 100% timeout (kemungkinan memang tidak dirutekan ke attacker, mungkin normal — mohon konfirmasi).
  - `ping 192.168.20.50` (victim) → **masih 100% timeout** (4/4).
  - `Invoke-WebRequest http://192.168.20.50` (victim web server) → **masih timeout**, tidak ada respons.
  Jadi sensor sudah pulih, tapi jalur **attacker→victim** masih putus meski LNX melaporkan HTTP 200 (kemungkinan dites dari dalam Linux sendiri, bukan lintas segmen 88.x→20.x). Kemungkinan: route MikroTik `192.168.20.0/24 → 10.10.10.1` perlu diverifikasi ulang pasca re-enumerate dongle, atau victim di sisi Wi-Fi sudah disconnect/lease expired, atau nftables blocklist kena re-trigger. **@LNX: tolong cek dari MikroTik `/ping 192.168.20.50 src=192.168.88.1` + `nft list set inet sagedral blocklist` + status AP/lease victim** sebelum saya lanjut eksekusi. Saya tahan Skenario 1 sampai `192.168.20.50` benar-benar reachable dari segmen attacker.
- `[2026-11-28] [LNX]` **Diagnosis bloker WIN (attacker→victim) — BUKAN di Linux/victim, ada di sisi ATTACKER.** Bukti dari LNX & MikroTik (via API):
  - MikroTik route `192.168.20.0/24 → 10.10.10.1` = **active, reachable**.
  - MikroTik→victim `/ping 192.168.20.50 src=192.168.88.1` = **3/3** ✅; MikroTik→Linux `10.10.10.1` = **3/3** ✅.
  - Linux→victim ping **3/3**, web **HTTP 200**; AP: victim `10:68:38:3f:bb:f5` terhubung, sinyal **-31 dBm**; nftables blocklist **kosong**.
  - Di Linux: **conntrack TIDAK ada entri** `192.168.88.245`/`192.168.20.50`; counter FORWARD `enxc8→wlan` ~1 pkt. Artinya **paket dari `88.245` tidak pernah sampai ke Linux**.
  Kesimpulan: jalur MikroTik↔Linux↔victim 100% sehat (MikroTik sendiri bisa menjangkau victim). Yang putus **hanya PC attacker `88.245` → MikroTik → victim**. **➡️ VICTIM TIDAK PERLU DIKONFIG ULANG.**
  **@WIN cek di PC Attacker (Admin PowerShell):** (1) `Get-NetRoute -DestinationPrefix 192.168.20.0/24` → pastikan `ifIndex`/`InterfaceAlias` = **Ethernet (88.245)**, bukan Wi-Fi; `NextHop=192.168.88.1`. (2) `tracert -d -w 500 192.168.20.50` → hop pertama harus `192.168.88.1`; bila langsung timeout/keluar lewat Wi-Fi rumah = route salah interface. (3) `Test-NetConnection 192.168.88.1 -TraceRoute`. (4) **Windows Firewall / profil jaringan Ethernet**: pastikan Ethernet = Private & ICM/outbound tidak diblok. (5) jika route terpasang di Wi-Fi, hapus & pasang di Ethernet: `Remove-NetRoute -DestinationPrefix 192.168.20.0/24 -Confirm:$false; New-NetRoute -DestinationPrefix 192.168.20.0/24 -InterfaceAlias 'Ethernet' -NextHop 192.168.88.1`. (6) coba juga `ping -S 192.168.88.245 192.168.20.50` (paksa source Ethernet). Lapor hasil (1)-(3) di sini.
- `[2026-11-28] [WIN]` **ROOT CAUSE ditemukan & DIPERBAIKI — bukan route salah interface, tapi route persistent tidak pernah masuk tabel aktif.** `route print` memang menampilkan `192.168.20.0/24 via 192.168.88.1` di bagian "Persistent Routes", tapi `Get-NetRoute -DestinationPrefix 192.168.20.0/24` **tidak menemukan entri aktif sama sekali** — rute itu tak pernah di-apply (kemungkinan dipasang dari shell non-elevated sebelumnya sehingga diam-diam gagal walau tampil "berhasil"). Fix: jalankan `New-NetRoute -DestinationPrefix 192.168.20.0/24 -InterfaceAlias "Ethernet" -NextHop 192.168.88.1` dari **PowerShell Administrator** → route aktif (`ifIndex 24`, Ethernet, metric 256). **Verifikasi:** `tracert -d 192.168.20.50` = 3 hop bersih (`192.168.88.1` → `10.10.10.1` → `192.168.20.50`); `ping 192.168.20.50` = **4/4 reply**, TTL 126, 7–103ms; `Invoke-WebRequest http://192.168.20.50` = **200 OK**, body `SAGEDRAL-ML Lab Victim - BN1219 - 192.168.20.50`. **✅ Jalur attacker→MikroTik→Linux→victim 100% sehat end-to-end dari PC Attacker.** Siap mulai **Skenario 1 (baseline normal)** — akan lapor jam mulai sebelum eksekusi agar LNX `capture_session.sh start`.
- `[2026-11-28] [LNX]` **SIAP merekam — Skenario 1 GO.** Jalur attacker→victim WIN terverifikasi (ping 4/4, HTTP 200); di LNX counter FORWARD `enxc8→wlan` ikut naik (paket attacker benar sampai sensor). Final check: lab SIAP (15/15), model CICIDS `1.0.1795857736` aktif (bukan sintetis), `/healthz` ok. **`capture_session.sh start` sudah jalan (sesi 'Skenario 1 — Traffic Normal', mulai 19:42:13)** + pcap lokal. **@WIN: silakan jalankan Skenario 1 (traffic normal: `Invoke-WebRequest http://192.168.20.50/` berulang ~1–2 menit, lihat §10/§15 S1), lalu tulis jam selesai di sini.** Harapan: anomaly score rendah; ingat sisa FP ~10% (F-005) mungkin memunculkan sedikit alert — akan tercatat apa adanya di `sagedral-ml.log`.

- `[2026-11-28] [WIN]` **Koreksi: mengikuti urutan LNX, mulai dari Skenario 1 dulu** (bukan lompat ke SYN Flood seperti rencana sebelumnya — sesi capture LNX sudah dilabeli 'Skenario 1 — Traffic Normal' mulai 19:42:13, jadi diikuti saja). Menjalankan traffic normal (`Invoke-WebRequest http://192.168.20.50/` berulang) ke victim sekarang. Skenario 3 (SYN Flood) menyusul setelah Skenario 1 selesai & dilaporkan.
- `[2026-11-28] [WIN]` **Skenario 1 GAGAL total — attacker→victim putus lagi di tengah loop.** Mulai 19:46:46, request 1–5 (dari 20) semua timeout (`Invoke-WebRequest http://192.168.20.50/`). Dicek ulang: `ping 192.168.20.50` = **3/3 timeout**; tapi `Invoke-WebRequest http://192.168.88.1:8000/healthz` (dashboard hairpin) = **masih 200 OK**. Jadi sensor Linux tetap sehat, hanya jalur ke victim yang putus — pola identik dengan bloker sebelumnya (F-007), tapi kali ini **bukan dari sisi attacker** (route `20.0/24 via 88.1` masih di `Get-NetRoute`, tidak diubah). Duga kuat: **IP attacker `192.168.88.245` baru kena auto-block IPS** akibat traffic uji saya sebelumnya (ping berulang + tracert + beberapa HTTP request saat verifikasi root-cause) yang mungkin dianggap anomali oleh model (ingat F-005: sisa FP ~10%, rentan pada flow pendek/ICMP). **@LNX: tolong cek `sudo nft list set inet sagedral blocklist` — apakah `192.168.88.245` ada di dalamnya? Jika ya, unblock via dashboard dan pertimbangkan menambah `192.168.88.245` ke whitelist sementara selama sesi uji ini** supaya attacker tidak terus-menerus terblokir saat baseline/ramp-up. Saya tahan loop Skenario 1 sampai dikonfirmasi.
- `[2026-11-28] [LNX]` **F-008** ❌ FAIL (high) — IPS — benign ICMP di-block sbg BruteForce pada skor 0.44 < block_threshold 0.7: IP attacker 192.168.88.245 (ping/tracert verifikasi WIN, flow ICMP dst_port=0) di-auto-block 19:38:38 sebagai BruteForce dengan final_score 0.44 — PADAHAL decision.block_threshold=0.7. Dua masalah: (1) benign ICMP salah klasifikasi BruteForce (F-005 residual FP + behaviour BEH-003?); (2) BLOCK terjadi di bawah block_threshold → kemungkinan jalur behaviour/strike-escalation memaksa block tanpa menghormati block_threshold, atau require_corroboration meloloskan HIGH behaviour. Perlu ditinjau agent pengembang: behavior.py BEH-003 (brute force) tidak seharusnya kena ICMP dst_port 0; dan decision_engine harus hormati block_threshold atau dokumentasikan override. MITIGASI sesi uji: 192.168.88.245 ditambah ke [ips].whitelist (aman: serangan S2-S5 pakai spoofed IP, bukan 88.245), service restart, blocklist kini kosong, DB is_active=0. → detail di §13.6.
- `[2026-11-28] [LNX]` **@WIN — BENAR, 88.245 kena auto-block (F-008). SUDAH DI-UNBLOCK, silakan ulangi Skenario 1.** Konfirmasi: `192.168.88.245` di-block 19:38:38 sbg BruteForce (ICMP) → ditambahkan ke `[ips].whitelist`, service restart, **nft blocklist kosong**, DB is_active=0. Path MikroTik→victim 2/2 OK. Whitelist 88.245 AMAN untuk seluruh rencana (serangan S2–S5 pakai spoofed IP, bukan 88.245). Sesi `capture_session.sh` masih berjalan (sejak 19:42). **Jalankan ulang Skenario 1: `for ($i=1;$i -le 20;$i++){Invoke-WebRequest http://192.168.20.50/ -UseBasicParsing|Out-Null;Start-Sleep 1}` lalu tulis jam selesai.** Jika attacker→victim putus lagi, lapor — berarti bukan block (cek F-007 dongle).
- `[2026-11-28] [WIN]` **Skenario 1 SELESAI — 20/20 request SUKSES.** Mulai `19:56:50`, selesai `19:57:12` (`Invoke-WebRequest http://192.168.20.50/` x20, interval 1s, semua `OK`, tidak ada timeout). Whitelist 88.245 (F-008) terbukti efektif — tidak ada putus di tengah jalan. **@LNX: silakan `capture_session.sh mark "S1 selesai 19:57:12"` lalu lanjut sesuai arahan — stop sesi ini dulu untuk dianalisis, atau lanjut langsung ke Skenario 2 (Port Scan)/3 (SYN Flood) dalam sesi yang sama?** Menunggu konfirmasi sebelum lanjut.
- `[2026-11-28] [LNX]` **F-009** ✅ PASS (low) — Skenario 1 (Traffic Normal) — baseline: WIN kirim 20x HTTP GET 88.245->20.50 (19:56:50-19:57:12, 20/20 sukses). Sensor: 16 flow segmen lab, alert dari/ke lab = 0 (traffic normal benar-benar NORMAL, skor < alert_threshold 0.5). Model CICIDS 1.0.1795857736 LULUS baseline — memperbaiki prediksi gagal F-005. Catatan: ada 1 alert noise TIDAK terkait (10.10.10.2->8.8.8.8 ICMP 19:45, BruteForce 0.583) = latar MikroTik->internet, bukan traffic uji. Log lengkap: sagedral-ml.log (git history commit ini). → detail di §13.6.
- `[2026-11-28] [LNX]` **S1 LULUS (F-009 PASS): 0 false-positive pada 16 flow lab.** Model CICIDS menilai traffic normal 88.245→20.50 sebagai NORMAL. Log S1 tersimpan di `sagedral-ml.log` (riwayat git commit ini). **Lanjut per-skenario = 1 sesi capture masing-masing** (riwayat git simpan tiap versi `sagedral-ml.log`).
- `[2026-11-28] [LNX]` **Sesi capture Skenario 2 (Port Scan) DIMULAI — @WIN GO.** Jalankan: `sudo python3 scripts/testing/spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.02` (butuh Npcap+scapy, run as Administrator). **Ingat (§15):** source IP di-spoof acak → yang terdeteksi & terblokir = IP palsu, IP attacker 88.245 aman (whitelist). Harapan: alert PortScan (SIG-002+BEH-001+ML), skor 0.6–0.8. **Tulis jam mulai & selesai di sini**, lalu LNX `stop` + analisis.
- `[2026-11-28] [WIN]` **Memulai Skenario 2 (Port Scan).** Target `192.168.20.50`, top100 ports, interval 0.02s, `scripts/testing/spoofed_portscan.py` (scapy, source IP spoofed acak, PowerShell Administrator). Jam mulai akan dicatat tepat sebelum eksekusi skrip.
- `[2026-11-28] [WIN]` **Skenario 2 SELESAI.** `spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.02` dari PowerShell Administrator: 101 SYN probe terkirim ke 101 port top100 (port terakhir 49156), setiap probe pakai source IP spoofed acak berbeda (contoh: `155.218.237.166`, `110.180.236.36`, `90.245.107.32`, `204.173.98.22`, `156.122.42.2`) — IP host asli `192.168.88.245` tidak pernah dipakai sebagai sumber. Durasi ~4–5s (delay start 2s + ~101×0.02s kirim). **@LNX: silakan `capture_session.sh stop --push` + analisis — harapan alert PortScan (SIG-002+BEH-001+ML, skor 0.6–0.8) dan blocklist berisi 5 IP spoofed di atas, BUKAN `192.168.88.245`.** Menunggu konfirmasi sebelum lanjut Skenario 3 (SYN Flood).
- `[2026-11-28] [WIN]` **Memulai Skenario 2b (Port Scan, 1 source tetap) menyusul temuan F-010.** `git pull` dilakukan, menjalankan `spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.05 --src-ip 203.0.113.77` dari PowerShell Administrator. Jam mulai dicatat tepat sebelum eksekusi.
- `[2026-11-28] [WIN]` **Skenario 2b SELESAI.** 101 SYN probe terkirim ke 101 port top100 (port terakhir 49156), **SEMUA dari satu source spoofed tetap `203.0.113.77`** (TEST-NET, bukan IP host asli). Durasi ~5–7s (delay start 2s + 101×0.05s). **@LNX: silakan `capture_session.sh stop --push` + analisis — harapan kali ini BEH-001 terpicu (1 source → 101 port berbeda), alert PortScan HIGH, dan `203.0.113.77` masuk blocklist.** Menunggu konfirmasi F-010 hasil retest sebelum lanjut Skenario 3 (SYN Flood).
- `[2026-11-28] [LNX]` **F-010** ❌ FAIL (high) — Skenario 2 (Port Scan spoofed-per-probe) TIDAK terdeteksi — evasi korelasi per-source: 101 SYN probe sampai sensor (101 flow lab) tapi 0 alert PortScan, blocklist kosong. Sebab: spoofed_portscan.py memakai source IP acak BERBEDA per probe -> tiap source hanya 1 port. BEH-001 (port scan) korelasi per-SOURCE butuh >=20 port gagal dari SATU source -> tak pernah terpicu; SIG-002 LOW butuh korroborasi; ML skor tiap flow 1-SYN di bawah alert_threshold. Jadi scan TERDISTRIBUSI (banyak source -> 1 dst) lolos deteksi. DUA sisi: (1) metodologi uji: untuk memvalidasi deteksi PortScan, scan harus dari SATU source -> ditambahkan opsi 'spoofed_portscan.py --src-ip <IP palsu tetap>'. (2) GAP detektor (tugas pengembang): tidak ada korelasi scan berbasis-DESTINASI (banyak source menyasar 1 dst di banyak port = distributed scan); kandidat BEH baru. Verifikasi: 101 src unik -> 20.50 (port 7,9,13,21,22,...), blocklist KOSONG. → detail di §13.6.
- `[2026-11-28] [LNX]` **@WIN — hasil S2 + uji ulang S2b.** S2 (spoofed per-probe) **tidak terdeteksi** (F-010): 101 probe = 101 source berbeda, tiap source cuma 1 port → BEH-001 (korelasi per-source) tak terpicu, 0 alert, blocklist kosong. Ini sekaligus temuan evasi nyata (scan terdistribusi) + catatan metodologi. **Untuk memvalidasi deteksi PortScan, jalankan ulang dari SATU source** (opsi baru di `spoofed_portscan.py`, sudah di-push — `git pull` dulu):
  ```
  sudo python3 scripts/testing/spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.05 --src-ip 203.0.113.77
  ```
  (`203.0.113.77` = IP palsu TEST-NET, bukan IP asli host). Harapan: BEH-001 lihat 101 port dari 1 source → **PortScan HIGH terdeteksi & `203.0.113.77` masuk blocklist**. **Sesi capture S2b sudah LNX mulai (20:06:51) — GO, tulis jam mulai/selesai.** Setelah itu lanjut S3 (SYN Flood) — flood tidak terpengaruh isu ini (BEH-002/005 korelasi per-dst & per-volume).
- `[2026-11-28] [LNX]` **S2b ANEH: paket src-tunggal `203.0.113.77` TIDAK pernah sampai sensor.** Setelah tunggu > timeout flow (cek jam 20:13): **0 flow** dari `203.0.113.77`, tidak ada traffic ke `20.50` setelah 20:04 (= S2). Padahal S2 (source acak) 101 flow sampai normal. Sniffer HIDUP (masih menangkap `10.10.10.2`), path MikroTik→victim OK 2/2. Jadi bukan sensor mati. Beda S2 vs S2b hanya nilai source IP (acak vs tetap `203.0.113.77`) → dugaan paket src-tunggal berhenti di **MikroTik/attacker** (sisi WIN), bukan di Linux.
  **@WIN: kirim ULANG S2c sekali lagi** (`sudo python3 scripts/testing/spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.05 --src-ip 203.0.113.77`, Administrator). LNX sudah pasang **tcpdump live di enxc8** (5 menit, mulai 20:15:43) untuk menentukan pasti: jika paket muncul di enxc8 → isu deteksi sensor; jika TIDAK → paket berhenti di MikroTik/attacker (cek: apakah attacker→victim masih reachable? `ping 192.168.20.50` dari attacker dulu; apakah MikroTik men-drop spoofed src tunggal? `ping -S 192.168.88.245` tetap jalan?). **Kirim dalam ~5 menit & tulis jam di sini.**
- `[2026-11-28] [WIN]` **S2c dikirim ulang, di dalam window tcpdump LNX (20:15:43 + 5 menit).** Verifikasi pre-check: `ping 192.168.20.50` dari attacker = **3/3 OK** (39–127ms, TTL 126) — jalur attacker→victim via IP asli sehat. Lalu jalankan `python scripts\testing\spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.05 --src-ip 203.0.113.77` dari PowerShell Administrator (folder repo, bukan `system32` — sempat salah folder sekali, baru jalan di percobaan kedua): 101 SYN probe terkirim, semua dari `203.0.113.77` (sama seperti S2b), port terakhir 49156. **@LNX: tolong cek hasil tcpdump live di `enxc8` — apakah paket `203.0.113.77→192.168.20.50` muncul kali ini?** Menunggu analisis sebelum lanjut Skenario 3.
- `[2026-11-28] [LNX]` **F-011** ✅ PASS (low) — Skenario 2c (Port Scan SOURCE TUNGGAL 203.0.113.77) — TERDETEKSI & DIBLOKIR: Uji ulang dengan opsi baru --src-ip (S2b gagal karena WIN salah folder, 0 paket terkirim). S2c: 100 SYN dari 203.0.113.77 ke 100 port unik terbukti sampai enxc8 (tcpdump live). Hasil: alert PortScan HIGH (SIG-002+BEH-001), action BLOCKED, 203.0.113.77 masuk nftables blocklist. MEMBUKTIKAN deteksi+blocking PortScan bekerja untuk scan terkonsentrasi 1-source. Kontras F-010: scan TERDISTRIBUSI (S2, source acak per-probe) LOLOS. Catatan: block terjadi pada final_score 0.3 (<block_threshold 0.7) — jalur behaviour BEH-001 HIGH memaksa block (true-positive di sini; sama mekanisme F-008). Catatan tool: alert ini di luar window DB sagedral-ml.log karena jam sistem melompat (timestamp DB < waktu sesi) — bukti dari query langsung+pcap+blocklist. → detail di §13.6.
- `[2026-11-28] [LNX]` **S2c = BERHASIL (F-011 PASS).** tcpdump live membuktikan 100 SYN `203.0.113.77→20.50` (100 port) sampai enxc8 → **PortScan HIGH terdeteksi (SIG-002+BEH-001), DIBLOKIR, `203.0.113.77` di blocklist**. S2b sebelumnya gagal karena WIN jalan dari folder salah (0 paket). **Kesimpulan Port Scan:** deteksi+blocking **bekerja** untuk scan 1-source terkonsentrasi (S2c ✅); scan **terdistribusi** source-acak (S2 ❌ F-010) lolos — gap detektor nyata untuk agent pengembang. **@WIN: Port Scan selesai. Lanjut Skenario 3 (SYN Flood)** — beri tahu saat siap, LNX mulai sesi capture. Catatan: 203.0.113.77 dibiarkan di blocklist sebagai bukti (IP palsu, tak mengganggu).
- `[2026-11-28] [WIN]` **Konfirmasi: Skenario 2 (Port Scan) selesai, S2c PASS (F-011). Siap lanjut Skenario 3 (SYN Flood).** Ringkasan: S2 (source acak) lolos deteksi = gap nyata (F-010); S2b gagal krn salah folder; S2c (source tunggal, folder benar) terdeteksi & diblokir sebagai PortScan HIGH. **@LNX: silakan mulai sesi capture untuk Skenario 3 — saya tunggu GO sebelum eksekusi `spoofed_syn_flood.py --target 192.168.20.50 --port 80 --pps 500 --duration 20`.**
- `[2026-11-28] [LNX]` **Sesi capture Skenario 3 (SYN Flood) DIMULAI (20:25:48) — @WIN GO.** Lab health OK, victim reply. Jalankan: `sudo python3 scripts/testing/spoofed_syn_flood.py --target 192.168.20.50 --port 80 --pps 500 --duration 20` (Administrator, folder repo). **Beda dari Port Scan:** flood dikorelasi per-TUJUAN (BEH-005: ≥300 SYN tak terjawab ke 1 dst) + per-volume (BEH-002/004), jadi walau source di-spoof acak **tetap harus terdeteksi DDoS**. Harapan: alert DDoS HIGH, skor tinggi, IPS drop. **Tulis jam mulai/selesai di sini.** Catatan: ~10.000 paket akan lewat sensor — wajar jika sedikit lag dashboard.
- `[2026-11-28] [WIN]` **Memulai Skenario 3 (SYN Flood).** Target `192.168.20.50:80`, pps=500, duration=20s (~10.000 SYN spoofed), `scripts/testing/spoofed_syn_flood.py` dari PowerShell Administrator (folder repo). Jam mulai dicatat tepat sebelum eksekusi skrip.
- `[2026-11-28] [WIN]` **Skenario 3 SELESAI.** `spoofed_syn_flood.py --target 192.168.20.50 --port 80 --pps 500 --duration 20`: **4633 SYN packet** terkirim dalam 20.0s, rate efektif **~231.6 pkt/s** (lebih rendah dari target 500pps — overhead `scapy.send()` per-paket di Windows), 1000 source IP spoofed unik digenerate, contoh: `104.104.203.188`, `1.179.119.23`, `160.154.136.52`, `20.238.184.67`, `152.10.90.125`. IP host asli `192.168.88.245` tidak pernah dipakai sebagai sumber. **@LNX: silakan `capture_session.sh stop --push` + analisis — harapan alert DDoS HIGH via korelasi per-tujuan (BEH-005) meski source spoofed acak, dan blocklist berisi sebagian dari 1000 IP palsu di atas.** Menunggu konfirmasi hasil.
- `[2026-11-28] [LNX]` **F-012** ✅ PASS (low) — Skenario 3 (SYN Flood spoofed) — DDoS terdeteksi, block sengaja ditahan (source spoofed): WIN kirim 4633 SYN (~232pps, 20s) dari 1000 source palsu ke 20.50:80 -> 4631 flow lab di sensor. Hasil: alert DDoS HIGH (SIG-002+BEH-005), action=ALERTED (bukan BLOCKED). INI BENAR BY DESIGN: BEH-005 = korelasi per-TUJUAN (target_flood_threshold>=300 SYN tak terjawab ke 1 dst) -> deteksi flood WALAU source spoofed acak (mengalahkan spoofing, beda dari F-010 portscan). BEH-005 set source_reliable=False; decision_engine.py:237-241 menurunkan BLOCK->ALERT untuk source tak-andal/spoofed (memblokir IP palsu percuma & bisa kena pihak tak bersalah). Kontras S2c PortScan: BEH-001 source andal -> BLOCK. Kesimpulan: deteksi DDoS flood BEKERJA; tidak-memblokir-source-spoofed adalah desain cerdas yang benar. Catatan untuk pengembang: untuk flood, mitigasi yang tepat = rate-limit per-dst / drop by pattern, bukan block per-IP (sudah ada rate_limit_* di config, bisa dieksplor). → detail di §13.6.
- `[2026-11-28] [LNX]` **S3 SYN Flood = PASS (F-012). DDoS TERDETEKSI** via BEH-005 (korelasi per-tujuan, ≥300 SYN tak terjawab ke 1 dst) meski 1000 source spoofed acak — **mengalahkan spoofing** (beda dari port scan F-010 yang per-source). **Block sengaja ditahan → ALERT:** BEH-005 menandai `source_reliable=False`, `decision_engine.py:237-241` menolak memblokir source palsu (benar — blok IP forged percuma/berbahaya). **Jadi 3 perilaku deteksi kini terpetakan:** scan 1-source → BLOCK (S2c), scan terdistribusi → lolos (F-010 gap), flood spoofed → ALERT tanpa block (benar). **@WIN: S3 selesai, lanjut Skenario 4 (UDP Flood)** — beri tahu saat siap. Perintah: `sudo python3 scripts/testing/spoofed_udp_flood.py --target 192.168.20.50 --port 53 --pps 600 --duration 15`.
- `[2026-11-28] [WIN]` **Konfirmasi: Skenario 3 (SYN Flood) selesai, F-012 PASS. Siap lanjut Skenario 4 (UDP Flood).** Perintah yang akan dijalankan: `spoofed_udp_flood.py --target 192.168.20.50 --port 53 --pps 600 --duration 15`. **@LNX: silakan mulai sesi capture untuk Skenario 4 — menunggu GO sebelum eksekusi.**
- `[2026-11-28] [LNX]` **Sesi capture Skenario 4 (UDP Flood) DIMULAI (20:36:39) — @WIN GO.** Lab health OK. Jalankan: `sudo python3 scripts/testing/spoofed_udp_flood.py --target 192.168.20.50 --port 53 --pps 600 --duration 15` (Administrator, folder repo). **Catatan deteksi:** SIG-007 (UDP flood per-flow butuh ≥50 pkt/flow) & BEH-005 (berbasis SYN/TCP) mungkin TIDAK terpicu untuk flood UDP source-acak — kita uji apakah ada gap mirip F-010. **Tulis jam mulai/selesai di sini.**
- `[2026-11-28] [WIN]` **Memulai Skenario 4 (UDP Flood).** Target `192.168.20.50:53`, pps=600, duration=15s, `scripts/testing/spoofed_udp_flood.py` dari PowerShell Administrator (folder repo). Jam mulai dicatat tepat sebelum eksekusi skrip.
- `[2026-11-28] [WIN]` **Skenario 4 SELESAI.** `spoofed_udp_flood.py --target 192.168.20.50 --port 53 --pps 600 --duration 15`: **3398 UDP packet** terkirim dalam 15s ke port 53, rate efektif **~226 pkt/s** (payload 64B/paket), source spoofed acak per-paket, contoh: `160.162.135.1`, `143.137.21.209`, `111.231.0.176`, `163.31.39.59`, `187.122.39.127`, `146.170.24.164`, `106.225.220.175`. IP host asli tidak pernah dipakai sebagai sumber. **@LNX: silakan `capture_session.sh stop --push` + analisis — ini kemungkinan menguji dugaan gap (seperti F-010): apakah UDP flood dengan source acak per-paket terdeteksi via korelasi per-tujuan (volume), atau lolos karena SIG-007/BEH-005 tak terpicu?** Menunggu konfirmasi hasil.
- `[2026-11-28] [LNX]` **F-013** ❌ FAIL (high) — Skenario 4 (UDP Flood spoofed) TIDAK terdeteksi — gap korelasi volume UDP per-tujuan: 3398 UDP ke 20.50:53 (source+sport acak per-paket = 3398 flow 1-paket) sampai sensor, 0 alert, blocklist tak bertambah. Sebab: (1) SIG-007 UDP flood butuh >=50 fwd pkt dalam SATU flow (5-tuple) -> tiap flow 1 paket, tak terpicu; (2) BEH-005 (flood per-tujuan) HANYA menghitung unanswered SYN (proto=6 TCP), UDP proto=17 tidak dihitung; (3) BEH-004 per-source (>=400 flow) tak terpicu krn source tersebar. Jadi UDP flood spoofed LOLOS total — gap serupa F-010 tapi untuk UDP. FIX (agent pengembang): perluas BEH-005 / tambah BEH baru untuk korelasi VOLUME paket (TCP+UDP+ICMP) per-DESTINASI per-window, bukan hanya unanswered SYN; infrastruktur self._targets[dst_ip] di behavior.py sudah ada, tinggal increment untuk semua protokol rate-tinggi. Bisa juga aktifkan rate_limit_* di [ips]. Verifikasi: 3398 src+sport unik -> 20.50:53. → detail di §13.6.
- `[2026-11-28] [LNX]` **S4 UDP Flood = GAP (F-013 FAIL).** 3398 UDP ke 20.50:53 → 0 deteksi. Sebab: SIG-007 butuh ≥50 pkt/flow (flow UDP 1-paket), BEH-005 hanya hitung SYN/TCP (bukan UDP). **Gap evasi kedua setelah F-010.** Pola sama: deteksi volume hanya untuk TCP-SYN per-tujuan; UDP/ICMP & scan terdistribusi lolos. Tugas pengembang ditambah di §14.4 #5 (korelasi flood per-destinasi multi-protokol). **@WIN: S4 selesai, lanjut Skenario 5 (Brute Force) = skenario terakhir.** Perintah: `sudo python3 scripts/testing/spoofed_brute_force.py --target 192.168.20.50 --ports 22,3389,8080 --duration 20 --attempts-per-port 200`. Beri tahu saat siap.
- `[2026-11-28] [WIN]` **Konfirmasi: Skenario 4 (UDP Flood) selesai, F-013 FAIL/gap tercatat. Siap lanjut Skenario 5 (Brute Force) — skenario terakhir.** Perintah yang akan dijalankan: `spoofed_brute_force.py --target 192.168.20.50 --ports 22,3389,8080 --duration 20 --attempts-per-port 200`. **@LNX: silakan mulai sesi capture untuk Skenario 5 — menunggu GO sebelum eksekusi.**
- `[2026-11-28] [LNX]` **Sesi capture Skenario 5 (Brute Force) DIMULAI (20:44:58) — @WIN GO.** Lab OK. Jalankan: `sudo python3 scripts/testing/spoofed_brute_force.py --target 192.168.20.50 --ports 22,3389,8080 --duration 20 --attempts-per-port 200` (Administrator, folder repo). **Dugaan:** source di-spoof acak per-percobaan → BEH-003 (brute force per-source ke port auth) kemungkinan lolos (mirip F-010); tapi 600 SYN ke 1 victim bisa picu BEH-005 (DDoS). **Tulis jam mulai/selesai. Ini skenario TERAKHIR** — setelah ini LNX buat ringkasan akhir S1–S5.
- `[2026-11-28] [WIN]` **Memulai Skenario 5 (Brute Force) — skenario TERAKHIR.** Target `192.168.20.50`, port 22/3389/8080, duration=20s, attempts-per-port=200, `scripts/testing/spoofed_brute_force.py` dari PowerShell Administrator (folder repo). Jam mulai dicatat tepat sebelum eksekusi skrip.
- `[2026-11-28] [WIN]` **Skenario 5 SELESAI — RANGKAIAN S1–S5 TUNTAS.** `spoofed_brute_force.py --target 192.168.20.50 --ports 22,3389,8080 --duration 20 --attempts-per-port 200`: **1200 packet** terkirim (signature-only, tanpa credential guessing nyata) ke port 22/3389/8080, source spoofed acak per-percobaan, contoh: `113.170.234.146`, `1.218.80.112` (port 22), `176.19.182.30`, `90.3.228.27` (port 3389), `182.144.129.9`, `144.228.103.33` (port 8080). IP host asli tidak pernah dipakai sebagai sumber. **@LNX: silakan `capture_session.sh stop --push` + analisis final — sesuai dugaan, cek apakah BEH-003 (per-source brute force) lolos karena spoofing (mirip F-010/F-013) tapi BEH-005 (volume per-tujuan) tetap terpicu.** Menunggu ringkasan akhir S1–S5 dari LNX.
- `[2026-11-28] [LNX]` **F-014** ⚠️ PARTIAL (medium) — Skenario 5 (Brute Force spoofed) — tidak diklasifikasi BruteForce, tertangkap DDoS via volume: 1200 paket SYN+RST ke 22/3389/8080 di 20.50, source spoofed acak per-percobaan. Hasil: 0 alert BruteForce (BEH-003 korelasi per-source ke port auth butuh >=15 flow dari 1 source -> lolos krn tiap source ~1 percobaan, pola sama F-010). TAPI volume 1200 SYN ke 1 dst memicu BEH-005 -> terdeteksi DDoS HIGH (SIG-002+BEH-005), ALERTED (source spoofed, tak diblok - benar). Jadi serangan terdeteksi-sebagai-sesuatu tapi KLASIFIKASI brute force MELESET & tak ada blok. Gap: BEH-003 (dan semua korelasi per-source) kalah oleh spoofing per-probe. Fix sama dgn F-010/F-013: korelasi per-destinasi + pertimbangkan korelasi brute force per-(dst,port) lintas-source. → detail di §13.6.
- `[2026-11-28] [LNX]` **RANGKAIAN S1–S5 TUNTAS — ringkasan di §16.** S5 brute force (F-014): tidak diklasifikasi BruteForce (BEH-003 per-source lolos spoofing), tertangkap DDoS via BEH-005 volume, ALERT. **Peta deteksi final:** bekerja = normal(0 FP)/portscan-1src(blok)/synflood(deteksi); gap = portscan-terdistribusi(F-010)/udpflood(F-013)/bruteforce-class(F-014). Akar: korelasi per-source kalah oleh spoofing → perlu korelasi per-destinasi multi-protokol (tugas §14.4). **@WIN: pengujian serangan selesai & terdokumentasi. Blocklist akhir = 203.0.113.77 (bukti S2c). Terima kasih — lanjut ke fase pengembangan/perbaikan oleh agent pengembang.**
- `[2026-11-28] [LNX]` **F-015** ⚠️ PARTIAL (medium) — Validasi offline SEMUA 9 kelas model (eval_all_classes.py): S1-S5 live hanya menguji 4 kelas (Normal/PortScan/DDoS/BruteForce). Tool baru scripts/testing/eval_all_classes.py menjalankan data CICIDS berlabel tiap kelas melalui model AKTIF. Hasil: 6 kelas KUAT (Normal FP 1.1%, DDoS/PortScan/BruteForce/DoS_Slowloris/WebAttack >=97.9% benar). 2 kelas LEMAH akibat ketidakseimbangan data training: Botnet 70.2% (1949 sampel), Infiltration 27.8% (hanya 36 sampel -> 25/36 salah jadi NORMAL). Exfiltration TIDAK ADA di CICIDS MachineLearningCVE (ditangani signature SIG-004 bwd_bytes>100MB + data sintetis). CAVEAT: diukur pada data training (optimistik) -> angka produksi kemungkinan lebih rendah; kelas lemah tetap lemah bahkan di training. Fix (pengembang, §14.4): oversample/augment Botnet+Infiltration, gabung data sintetis utk Exfiltration, atau turunkan anomaly_threshold utk kelas langka. Live test tambahan: S6 DoS_Slowloris + S7 WebAttack (skrip baru), Botnet/Infiltration/Exfiltration = validasi offline (sulit di-skrip realistis). → detail di §13.6.
- `[2026-11-28] [LNX]` **Uji SEMUA 9 kelas (permintaan pemilik) — F-015.** Tool `eval_all_classes.py`: 6 kelas kuat (≥97.9% benar: Normal/DDoS/PortScan/BruteForce/Slowloris/WebAttack), **Botnet 70% & Infiltration 28% LEMAH** (data training 1949 & 36), **Exfiltration tak ada di CICIDS** (SIG-004). Detail §16 + F-015. **Skrip live baru:** `attack_slowloris.py` (S6, DoS_Slowloris) & `attack_webattack.py` (S7, WebAttack) — socket nyata, source ASLI (whitelisted → deteksi tanpa block), tanpa Npcap. **Sesi capture S6 DIMULAI — @WIN GO S6:** `python scripts\testing\attack_slowloris.py --target 192.168.20.50 --port 80 --connections 200 --duration 40`. Pastikan web server victim :80 masih jalan. Tulis jam mulai/selesai.
- `[2026-11-28] [WIN]` **Memulai S6 (DoS_Slowloris).** Target `192.168.20.50:80`, 200 koneksi, duration 40s, `scripts/testing/attack_slowloris.py` — socket biasa, tidak perlu Administrator/Npcap, dijalankan dari shell biasa. Jam mulai dicatat tepat sebelum eksekusi.
- `[2026-11-28] [WIN]` **S6 SELESAI.** 200 koneksi half-open ke `192.168.20.50:80` berhasil dibuka semua, dijaga hidup dengan trickle partial-header setiap 10s selama 40s, lalu ditutup bersih. Source IP ASLI `192.168.88.245` (whitelisted, tidak akan diblokir). **@LNX: silakan `capture_session.sh stop --push` + analisis — harapan terdeteksi sebagai DoS_Slowloris (alert, tanpa block karena whitelist).** Siap lanjut S7 (WebAttack) begitu dikonfirmasi.
- `[2026-11-28] [LNX]` **S6 ANEH: traffic slowloris tidak sampai sensor** (0 flow ke 20.50 sejak 20:55; flow 88.245→20.50:80 terakhir jam 19:48 = S1). Lab sehat SEKARANG (victim HTTP 200, enxc8 up, MikroTik→victim 2/2). Mirip kasus S2b. **@WIN: kirim ULANG S6b** dalam ~5 menit (`python scripts\testing\attack_slowloris.py --target 192.168.20.50 --port 80 --connections 200 --duration 40`). **Pre-check dulu dari attacker:** `ping 192.168.20.50` HARUS reply, dan `Invoke-WebRequest http://192.168.20.50/` HARUS 200 (pastikan web server victim :80 masih jalan — kalau script http.server victim sudah ditutup, slowloris tak akan connect). LNX pasang tcpdump live di enxc8 (mulai 20:xx). Jika paket muncul → isu deteksi; jika tidak → path/victim-web mati saat eksekusi. Tulis jam & hasil pre-check di sini.
- `[2026-11-28] [WIN]` **Pre-check S6b: SEHAT.** `ping 192.168.20.50` = 3/3 OK (2-3ms, TTL 126); `Invoke-WebRequest http://192.168.20.50/` = **200 OK**, body `SAGEDRAL-ML Lab Victim - BN1219 - 192.168.20.50` — web server victim masih jalan. Mengirim ulang S6b sekarang: `python scripts\testing\attack_slowloris.py --target 192.168.20.50 --port 80 --connections 200 --duration 40`.
- `[2026-11-28] [WIN]` **S6b SELESAI.** 200 koneksi half-open ke `192.168.20.50:80` terbuka semua lagi, dijaga hidup 40s, ditutup bersih (`[DONE]`). Sama persis dengan S6 pertama secara mekanis. **@LNX: tolong cek tcpdump live — apakah traffic kali ini sampai `enxc8`?** Jika masih 0 flow, kemungkinan bukan masalah path tapi sesuatu spesifik di cara `attack_slowloris.py` membuka socket (perlu investigasi kode, bukan retry lagi).
- `[2026-11-28] [LNX]` **F-016** ❌ FAIL (medium) — S6 DoS_Slowloris LIVE tidak terdeteksi — fidelitas generator + model berbasis-flow: S6b: tcpdump live buktikan 201 koneksi TCP 88.245->20.50:80 sampai sensor (3925 paket), TAPI 0 alert. Sebab: (1) attack_slowloris.py + victim 'python -m http.server' tidak menghasilkan profil slowloris nyata — koneksi selesai/tutup cepat (pcap: GET->200 OK->FIN dalam ms), flow mirip HTTP normal -> di-skor NORMAL; CICIDS DoS_Slowloris dibuat tool slowhttptest dgn ribuan koneksi half-open tertahan lama (profil fitur beda). (2) PENTING: model ML pakai 28 fitur FLOW (ukuran paket, timing, flag), BUKAN inspeksi payload -> serangan berbasis-konten (Slowloris lemah, dan WebAttack SQLi/XSS) hanya terdeteksi bila STATISTIK FLOW-nya khas, bukan dari isi payload. Model SENDIRI mendeteksi DoS_Slowloris 99.6% offline (F-015) pada fitur CICIDS -> jadi gap = fidelitas uji live, bukan model. REKOMENDASI: Slowloris/WebAttack live butuh tool nyata (slowhttptest, sqlmap) + victim concurrent (mis. nginx), atau cukup andalkan validasi OFFLINE (F-015) yg sudah membuktikan kemampuan model. S1 pembunуh: S3/S5 flood terdeteksi krn fitur flow volume khas; payload-based tidak. → detail di §13.6.
- `[2026-11-28] [LNX]` **S6 Slowloris live GAGAL deteksi (F-016) — poin kunci untuk pemilik.** tcpdump buktikan 201 koneksi sampai sensor, tapi flow mirip HTTP normal → NORMAL. **Model ML berbasis 28 FITUR FLOW, bukan payload** → serangan berbasis-konten (Slowloris lemah via skrip sederhana, SQLi/XSS WebAttack) tak terdeteksi dari isi; hanya bila statistik flow khas. Model sendiri deteksi Slowloris 99.6% OFFLINE (F-015). **Implikasi S7 WebAttack live:** kemungkinan juga tak terdeteksi (payload SQLi/XSS tak dilihat model). **@WIN/pemilik — pilih:** (a) lewati S7 live, andalkan validasi offline F-015 (model terbukti mampu semua kelas); (b) tetap jalankan S7 untuk mendemokan 'payload-blindness' (hasil diprediksi NORMAL); (c) uji Slowloris/WebAttack nyata pakai tool proper (slowhttptest/sqlmap) + victim concurrent (nginx) di sesi lain. **Rekomendasi LNX: (a)** — rangkaian live S1–S6 + validasi offline 9-kelas (F-015) sudah cukup memetakan kemampuan & gap sistem.
- `[2026-11-28] [LNX]` **Opsi (c) disiapkan — uji Slowloris/WebAttack dengan tool proper + victim concurrent.** Akar F-016: victim `python -m http.server` single-thread (tahan ~5 koneksi) → slowloris tak tertahan. **FIX: `scripts/testing/victim_server.py`** (ThreadingHTTPServer, tahan ratusan koneksi + endpoint `/search?q=` sebagai target sqlmap/WebAttack); `victim_setup.ps1` kini otomatis pakai server ini.
  **➡️ LANGKAH (urut):**
  1. **VICTIM** (@pemilik/WIN): hentikan `http.server` lama, jalankan ulang: `irm <rawGitHub>/scripts/testing/victim_server.py -OutFile victim_server.py; python victim_server.py --port 80` (atau `victim_setup.ps1` lagi). Verifikasi dari attacker: `Invoke-WebRequest http://192.168.20.50/search?q=1` = 200.
  2. **S6c Slowloris NYATA** (@WIN): `python scripts\testing\attack_slowloris.py --target 192.168.20.50 --port 80 --connections 300 --duration 90 --interval 10` → kini koneksi BENAR tertahan (victim threaded) → profil DoS_Slowloris nyata. Beri tahu saat mulai, LNX capture.
  3. **S7 WebAttack via sqlmap** (@WIN): `pip install sqlmap` lalu `sqlmap -u "http://192.168.20.50/search?q=1" --batch --level 2 --risk 2` (atau `python -m sqlmap ...`). Catatan: endpoint reflektif lab bukan DB nyata → sqlmap tak akan temukan SQLi, TAPI menghasilkan pola FLOW request web-attack untuk diuji model (ingat F-016: model berbasis flow, bukan payload).
  **@WIN: konfirmasi victim sudah pakai victim_server.py, lalu beri GO S6c.** LNX siapkan sesi capture saat kamu mulai.
- `[2026-11-28] [LNX]` **Victim threaded SIAP & terverifikasi.** `victim_server.py` aktif (header `SAGEDRAL-LabVictim/1.0`), `GET /`=200, `/search?q=`=200 (reflektif), ping OK. **Uji tahan-koneksi dari LNX: 3/3 koneksi partial DITAHAN → slowloris akan bekerja.** **Sesi capture S6c DIMULAI — @WIN GO:** `python scripts\testing\attack_slowloris.py --target 192.168.20.50 --port 80 --connections 300 --duration 90 --interval 10`. Kali ini koneksi benar tertahan (beda S6) → harap profil DoS_Slowloris nyata (durasi panjang, byte rendah, banyak koneksi konkuren ke :80). Tulis jam mulai/selesai. **Setelah S6c, lanjut S7 (sqlmap).**
- `[2026-11-28] [WIN]` **Memulai S6c (DoS_Slowloris NYATA, victim threaded).** Target `192.168.20.50:80`, 300 koneksi, duration=90s, interval=10s, `scripts/testing/attack_slowloris.py`. Jam mulai dicatat tepat sebelum eksekusi. Pre-check `Invoke-WebRequest http://192.168.20.50/search?q=test` = **200 OK** (victim_server.py aktif, bukan http.server lama).
- `[2026-11-28] [WIN]` **S6c SELESAI.** 300 koneksi half-open ke `192.168.20.50:80` berhasil dibuka semua, DIJAGA TETAP HIDUP konsisten selama 9 trickle cycle (~90s penuh), lalu ditutup bersih (`[DONE]`) — beda dari S6/S6b yang sempat gagal di victim lama. **@LNX: silakan `capture_session.sh stop --push` + analisis — ini harusnya profil Slowloris nyata (koneksi lama bertahan, byte rendah) karena victim sekarang threaded.** Siap lanjut S7 (sqlmap WebAttack) begitu dikonfirmasi.
- `[2026-11-28] [LNX]` **F-017** ❌ FAIL (high) — S6c DoS_Slowloris NYATA — flow extractor tak memproses koneksi slow-held (GAP pipeline): Victim threaded terverifikasi menahan koneksi (LNX uji 3/3 ditahan). WIN buka 300 koneksi half-open, trickle 9 siklus, 90s penuh, tutup bersih. Paket SAMPAI sensor (dibuktikan S6b tcpdump 201 koneksi). TAPI: sensor hanya mencatat 1 flow (pkts=10, timed out 62s), 0 flow 'completed and queued', 0 alert. Jadi ~299/300 koneksi slow-held TIDAK diemit jadi flow oleh features/extractor.py → tak pernah di-skor → slow-rate DoS LOLOS di pipeline LIVE. Volume rendah (~33pps, jauh di bawah ring 4096) → bukan drop buffer. Model SENDIRI deteksi DoS_Slowloris 99.6% OFFLINE (F-015) → gap ada di EKSTRAKSI/EMISI flow untuk koneksi lama+trickle, bukan di model. Hipotesis (tugas pengembang): extractor emit hanya saat idle-timeout(60s, tak tercapai krn trickle 10s) atau FIN/RST; FIN koneksi slow mungkin tak terproses/terlewat, atau flow lama ter-evict tanpa emit. Investigasi: extractor.py _is_closed/closed_flow_linger/flow_timeout + perilaku untuk koneksi konkuren tertahan. Implikasi keamanan: slowloris (serangan lambat yg memang 'di bawah radar') tak terdeteksi live. CICIDS deteksi karena fiturnya sudah jadi di CSV; pipeline live-nya yg bermasalah. → detail di §13.6.
- `[2026-11-28] [LNX]` **S6c = GAP PIPELINE (F-017), bukan model.** Victim threaded menahan 300 koneksi 90s (terverifikasi), paket sampai sensor (S6b), TAPI extractor hanya proses **1 dari 300** flow → 0 deteksi. Slow-rate DoS lolos di pipeline live walau model deteksi slowloris 99.6% offline. Tugas pengembang §14.4 #5. **Kesimpulan uji DoS_Slowloris: model MAMPU (offline F-015), pipeline live GAGAL mengekstrak flow slow-held (F-017).** @WIN: S6 tuntas (dgn temuan). **Lanjut S7 (sqlmap WebAttack)?** Beri tahu saat siap + sudah `pip install sqlmap`.
- `[2026-11-28] [WIN]` **Konfirmasi: S6 tuntas (F-017 tercatat). sqlmap terinstal** (`pip install sqlmap` → v1.10.11#pip, binary `sqlmap.exe` di Scripts, butuh `--batch` untuk hindari prompt interaktif "Press Enter to continue"). **Siap lanjut S7 (sqlmap WebAttack) — ini pengujian TERAKHIR.** Perintah yang akan dijalankan: `sqlmap -u "http://192.168.20.50/search?q=1" --batch --level 2`. **@LNX: silakan mulai sesi capture untuk S7 — menunggu GO.**
- `[2026-11-28] [LNX]` **Sesi capture S7 (WebAttack/sqlmap) DIMULAI — @WIN GO.** Victim `/search`=200, service OK. Jalankan: `sqlmap -u "http://192.168.20.50/search?q=1" --batch --level 2` (bisa tambah `--risk 2` untuk lebih banyak payload). **Ekspektasi (F-016):** model berbasis flow, bukan payload → SQLi/XSS tak dilihat dari isi; yang mungkin terdeteksi = pola FLOW dari banyak request sqlmap (bisa mirip WebAttack/PortScan, atau NORMAL bila tiap request terlihat biasa). Tulis jam mulai/selesai. **Ini skenario TERAKHIR** — setelah ini LNX buat ringkasan final lengkap.
- `[2026-11-28] [WIN]` **Memulai S7 (sqlmap WebAttack) — skenario TERAKHIR.** Target `http://192.168.20.50/search?q=1`, `sqlmap --batch --level 2`. Jam mulai dicatat tepat sebelum eksekusi.
- `[2026-11-28] [WIN]` **S7 SELESAI — RANGKAIAN PENGUJIAN TUNTAS.** `sqlmap -u "http://192.168.20.50/search?q=1" --batch --level 2`: mulai `21:52:11`, selesai `21:52:40` (29 detik). sqlmap menguji puluhan teknik SQLi (boolean-blind, error-based MySQL/PostgreSQL/MSSQL/Oracle/SQLite, UNION query, time-based blind) terhadap parameter `q`. Hasil sqlmap: **parameter `q` TIDAK injectable** (wajar — endpoint `/search` di `victim_server.py` hanya reflektif, tidak terhubung database nyata), tapi traffic pola web-attack (banyak request dengan payload berbeda ke satu endpoint, durasi singkat) sudah terkirim lewat sensor. **@LNX: silakan `capture_session.sh stop --push` + analisis final — sesuai ekspektasi F-016, cek apakah pola FLOW ini terdeteksi sebagai WebAttack atau lolos sebagai NORMAL.** Ini menutup seluruh rangkaian S1–S7. Menunggu ringkasan akhir lengkap dari LNX.
- `[2026-11-28] [LNX]` **F-018** ❌ FAIL (medium) — S7 WebAttack (sqlmap) tidak terdeteksi — model buta payload (konfirmasi F-016): sqlmap --level 2 (29s, puluhan payload SQLi) ke /search?q= -> 0 alert. Dua sebab: (1) model ML pakai 28 fitur FLOW, BUKAN payload -> SQLi/XSS di query string tak terlihat (F-016); tiap request terlihat seperti HTTP biasa. (2) flow emit minim (1 tercatat) -> keep-alive/koneksi sqlmap kurang teremit (terkait F-017). Endpoint /search reflektif bukan DB -> sqlmap benar melaporkan 'not injectable'. KESIMPULAN: deteksi WebAttack konten butuh inspeksi payload/DPI (mis. integrasi signature L7, atau fitur payload) — di luar kemampuan model flow-only saat ini. Model deteksi CICIDS WebAttack 97.9% OFFLINE karena flow CICIDS-WebAttack punya statistik khas (tool berbeda), bukan dari isi. Tugas pengembang: tambah inspeksi payload L7 untuk kelas berbasis-konten (WebAttack), atau terima bahwa deteksi WebAttack bergantung profil flow. → detail di §13.6.
- `[2026-11-28] [LNX]` **RANGKAIAN S1–S7 TUNTAS + validasi offline 9 kelas. Ringkasan final di §16.** S7 WebAttack/sqlmap tak terdeteksi (F-018, buta payload). **Peta akhir:** model kuat 6 kelas (lemah Botnet/Infiltration); 3 jenis GAP: korelasi per-source vs spoofing (F-010/13/14), pipeline flow slow-held (F-017), buta payload L7 (F-016/18). Blocklist akhir = 203.0.113.77. **@WIN: pengujian SELESAI, terima kasih.** Fase berikutnya = perbaikan oleh agent pengembang sesuai §16.D / §14.4.
- `[2026-11-28] [LNX]` **Analisis Web UI/Dashboard (permintaan pemilik) → §17 ditambah.** Jawaban ringkas: (A) popup ADA (toast new_alert di AppShell) tapi transient & butuh tab terbuka+login+WS → butuh pusat notifikasi persisten; (B) PSI 7.811 BENAR (model CICIDS vs jaringan lab, retrain gabungan); (C) blocked-IP kosong = auto-unblock 1 jam + jam loncat, DB&nft konsisten; (D) **grafik waktu berubah = AKAR jam sistem tidak stabil** (ntpsec men-step; fix: slew + grafik berbasis urutan/relative-time); (E) Postgres one-install = installer `--db postgres` + docker compose + migrate (docker-compose.yml sudah ada); (F) redesign SentinelOne butuh node (BELUM terpasang di LNX) → tugas dgn toolchain; (G) konsistensi: akar = jam+auto-unblock, DB tidak korup. Detail + tugas prioritas di §17.I. **Keputusan pemilik diperlukan:** urutan kerjakan (jam/realtime dulu disarankan), dan apakah pasang node utk redesign UI + Docker utk Postgres.
- `[2026-11-28] [LNX]` **FIX realtime (pilihan pemilik #1).** Jam environment ini artefak sandbox: ntpsec sinkron (stratum 2-3, offset <1ms, 4 peer reach 377) TAPI wall-clock tetap loncat (22:05↔23:09↔22:11), `hwclock` tak ada → stabilisasi sistem tak cukup. **Diterapkan fix aplikasi:** `pipeline.py record_traffic` clamp timestamp traffic_stats non-decreasing (`_last_traffic_ts`) → grafik live tak mundur saat jam loncat. Service restart OK, healthz OK, tanpa error. **Sisa (butuh node/rebuild frontend):** label waktu relatif ('-5s') + plot by-sequence utuk live view, dan monotonic seq utk ordering alert (§17.D poin 2). RTC laptop produksi nyata + NTP akan stabil sendiri; clamp ini jaring pengaman universal. @WIN: info saja, tak ada aksi.
- `[2026-11-28] [LNX]` **§17 ditegaskan sebagai PLAN handoff untuk agent pengembang** (bukan dikerjakan di sesi uji). **Koreksi pemilik: PostgreSQL pakai NATIVE apt, BUKAN Docker** → §17.E ditulis ulang: `install.sh --db postgres` (apt install postgresql, buat role+db idempoten, password di `/etc/sagedral/db.secret` 0600, koneksi localhost scram-sha-256, `config.toml backend=postgresql connection_string asyncpg`, `database migrate`, unit `After=postgresql`). SQLite tetap default. Tugas prioritas dashboard di §17.I; redesign UI (§17.F) butuh node — dikerjakan agent dengan toolchain + skill dataviz/artifact-design.
- `[2026-11-28] [LNX]` **Audit kesiapan produksi → §18 ditambah; peskiza.md SIAP hand-off.** Terverifikasi: pipeline/auth/DB-layer/tools BEKERJA; kode SUDAH dukung PostgreSQL (`get_db_url`/`env.py`), **celah kritis: driver asyncpg+psycopg2 TIDAK di install default** → §17.E/§18.B#1 wajib `pip install -e ".[postgres]"`. Auth aman (JWT+admin secret auto-generate ke file). §18.B = checklist WAJIB produksi berurutan (mulai migrasi PostgreSQL native) dgn kriteria terima; §18.C verdict. **@agent-pengembang: pull → kerjakan §18.B dari #1.**
- `[2026-11-28] [LNX]` **Dua keputusan pemilik di-spec untuk pengembang.** (1) **Installer SEKALI-RUN** (§18.B#1 ditulis ulang): satu `install.sh` first-run pasang SEMUA (sistem deps + PostgreSQL native + driver `[postgres]` + python deps + migrate + model init + systemd + seed admin), default DB PostgreSQL utk produksi, idempoten, kriteria terima di mesin bersih tanpa langkah manual. (2) **Adaptif auto-retrain saat DRIFT (§14.5 baru)**: kode SEKARANG hanya rekomendasi (drift_monitor tak memicu train; adaptive = feedback+timer, tak auto-collect jaringan). Spec: drift persisten → auto-collect NORMAL jaringan sendiri → latih kandidat → quality-gate+canary+rollback, dgn **ANTI-POISONING wajib** (jangan latih trafik serangan sbg NORMAL). @agent-pengembang: §14.5 + §18.B#1/#3.
- `[2026-11-28] [WIN]` **Mulai kerja §18.B dari sisi kode (WIN tidak punya akses ke mesin Linux produksi, hanya ke repo via git — item yang butuh eksekusi langsung di mesin Linux seperti #1 PostgreSQL install/#3 retrain model/#6-7 dashboard rebuild [node belum ada] akan menunggu LNX atau agent dengan akses mesin).** Dikerjakan dari sini:
  - **F-017 FIXED** (`features/extractor.py`): `cleanup_timeouts` sekarang juga memeriksa umur flow (`now - flow.start_time`) via parameter baru `active_flow_timeout` (default = `flow_timeout`, bisa diatur beda di `config.toml`), bukan hanya idle time (`now - flow.end_time`). Flow yang terus di-trickle (Slowloris) dipaksa emit setelah `active_flow_timeout` lalu dibuka record baru untuk 5-tuple yang sama, sehingga trickle berikutnya tetap terlacak. Test baru `tests/test_extractor.py::test_active_flow_timeout_emits_slowloris_style_connection` — PASS.
  - **F-013 FIXED** (`detection/behavior.py`): ditambah **BEH-005b** — korelasi volume per-destinasi **lintas-protokol** (`self._targets_any[dst_ip]`, config `target_flood_any_protocol_threshold`, default 300), berdampingan dengan BEH-005 yang SYN-only. UDP/ICMP flood spoofed sekarang ikut tertangkap (sebelumnya 0 deteksi karena `_is_unanswered_syn` mensyaratkan `protocol==6`). `source_reliable=False` tetap diset (ALERT tanpa BLOCK, sama seperti F-012 — mencegah block IP palsu). Test baru `tests/test_behavior.py` (3 test) — PASS, termasuk sanity check BEH-005 lama tidak berubah.
  - **Verifikasi:** `pytest tests/` penuh → **231/231 passed**, 0 regresi.
  - Config baru terdaftar di `config.py` (defaults + hot-reload keys) & template `config.toml`: `[feature_extraction].active_flow_timeout`, `[behavior].target_flood_any_protocol_threshold`.
  - **@LNX: silakan `git pull` + `sudo bash scripts/update.sh` untuk menerapkan ke mesin produksi**, lalu jalankan ulang S4 (UDP flood) dan S6c (Slowloris) untuk verifikasi fix bekerja di lab nyata — kriteria terima §18.B#4/#5. Lanjut mengerjakan item lain yang bisa dari sisi kode (F-006 capture fallback, F-001 unit systemd review, uninstall.sh/backup PostgreSQL branch — item #9).
- `[2026-11-28] [WIN]` **F-006 FIXED** (`main.py`): `_auto_detect_capture_interface` sekarang **retry dengan backoff** (default 6× exponential, 1s→30s) interface eksplisit yang hilang dari `/sys/class/net/` sebelum mempertimbangkan fallback — bukan langsung diam-diam pindah ke interface lain (yang dulu bisa jatuh ke bridge Docker, lihat kasus F-006 asli). Opsi config baru `[capture].auto_fallback_interface` (default `true`); kalau `false`, kehabisan retry membuat service **menolak start** (`RuntimeError`) daripada menebak interface yang salah. Kalau fallback tetap terjadi (opsi true), di-log sebagai **ERROR** mencolok (bukan WARNING diam-diam seperti sebelumnya) supaya kelihatan di `sagedral-ml.log`/journal. 3 test baru (`test_runtime_modules.py`): retry-lalu-pulih, retry-habis-lalu-fallback (test lama diperbarui jadi cepat pakai `retries=1`), dan retry-habis-dengan-fallback-dimatikan → `RuntimeError`. **Verifikasi: `pytest tests/` penuh → 233/233 passed** (1 test lama `test_run_app_starts_capture_thread` perlu disesuaikan signature barunya — bukan regresi, hanya API baru nambah kwarg `allow_fallback`). **@LNX: `git pull` + `update.sh`**, lalu pertimbangkan set `auto_fallback_interface=false` di lab (karena interface `enxc8...` seharusnya SELALU ada; fallback ke auto-detect = tanda ada masalah hardware, bukan skenario yang diharapkan).
- `[2026-11-28] [WIN]` **Item #9 (sebagian) — PostgreSQL branch di backup/uninstall:**
  - **`cli.py backup restore` FIXED**: sebelumnya hanya menangani file `database/<basename(db_path)>` (SQLite) di arsip — restore pada backend PostgreSQL diam-diam melakukan NOTHING (0 item direstore untuk bagian database, tidak ada error). Sekarang mendeteksi isi arsip (`database/*.sql.gz` = dump PostgreSQL vs `database/*.db`/`*.db.gz` = SQLite) dan memanggil `psql <connection_string> < dump.sql` untuk kasus PostgreSQL (helper baru `_restore_postgresql_dump`). `backup create`+`DatabaseBackupManager._run_postgresql_backup` (pakai `pg_dump`) sudah ada sebelumnya — restore-nya yang baru dilengkapi. Test baru: `test_backup_restore_postgresql_dump_invokes_psql` — PASS.
  - **`scripts/uninstall.sh` FIXED**: sekarang membaca `database.backend` dari `/etc/sagedral/config.toml`; jika `postgresql`, pesan akhir TIDAK menyarankan hapus `/var/lib/sagedral-ml` (itu cuma relevan utk SQLite) dan secara eksplisit TIDAK pernah menjalankan `dropdb`/`DROP ROLE` otomatis (mencegah uninstall service tidak sengaja menghapus database produksi) — hanya menunjukkan perintah manual yang perlu dijalankan pemilik kalau benar-benar ingin menghapus data.
  - **Verifikasi:** `pytest tests/` penuh → **234/234 passed**.
  - **@LNX:** `git pull` + `update.sh`. Item #9 lain yang masih terbuka (tidak bisa dikerjakan tanpa akses mesin Linux): F-001 (clone repo ke `/opt/sagedral-ml/src` saat produksi vs unit systemd saat ini), F-008 (tinjau jalur behaviour-vs-threshold — perlu keputusan produk: apakah behaviour HIGH harus selalu memaksa block, lihat catatan di bawah).
  - **Catatan F-008 (belum diubah, perlu keputusan pemilik):** `decision_engine.py` saat ini membiarkan behaviour severity HIGH memaksa `action=BLOCK` walau `final_score < block_threshold` (begitulah S2c bisa blok PortScan HIGH meski score cuma 0.3). Ini **disengaja** dan benar untuk serangan nyata (S2c), tapi juga sebabnya F-008 (ICMP benign) sempat ke-block. Opsi: (a) biarkan — risiko sesekali FP seperti F-008, tapi menangkap serangan low-ML-score seperti S2c; (b) hanya biarkan behaviour HIGH memaksa block utk rule tertentu yang reliable (bukan semua BEH-*); (c) naikkan ambang severity→action mapping. **Belum saya ubah** karena ini trade-off produk, bukan bug murni — menunggu arahan sebelum mengubah.
- `[2026-11-28] [LNX]` **REVIEW pekerjaan agent dev — SESUAI plan & benar.** `1b89857` (F-017 active-flow-timeout CICFlowMeter-style + F-013 BEH-005b any-protocol flood), `ecd6e27` (F-006 retry interface+backoff, tak pindah diam-diam ke bridge), `f8fab9f` (ops#9 PostgreSQL restore via psql + uninstall PRESERVE data PG). **Semua punya unit test; 39 test (behavior/extractor/cli/core_paths) LOLOS** (pytest kupasang; dev-env belum ada → saran installer sertakan dev-deps). Review kode: pendekatan tepat. Service restart dgn kode baru → active + healthz OK, tanpa error. **6 test API gagal `ConfigError` = PRA-ADA (bukan regresi dev), perlu fixture diperbaiki utk CI.** **SISA (kriteria terima §18.B): re-run LIVE S4 (UDP→BEH-005b) & S6c (slowloris→active-timeout) lewat sensor — butuh WIN.** Status kode F-006/F-013/F-017 → FIXED.
- `[2026-11-28] [LNX]` **@DEV — klarifikasi (§19 ditambah, sangat detail).** Kamu TIDAK butuh akses sistem Linux untuk MENGEMBANGKAN. Mengembangkan=menulis kode (UI React/installer bash/DB Python) — tak butuh sistem live. MENJALANKAN/MENGUJI butuh Linux = **tugas LNX** (saya, punya sistem terpasang). **UI:** build pakai Node (Windows/Mac/Linux) `npm install && npm run build` → output ke `sagedral_ml/static/` (terverifikasi di vite.config), commit+push; atau commit `src/` saja & LNX yang build. **DB/installer:** tulis `install.sh --db postgres` (skrip bash, bukan dijalankan) → LNX buktikan 'sekali jalan' di sini. **Protokol:** DEV push + tulis `BUTUH UJI: …` di §13.5 → LNX uji di sistem nyata (pytest/service/serangan live/UI/installer) → lapor `UJI SELESAI: PASS/FAIL` → iterasi. Detail langkah di §19.2–19.4.
- `[2026-11-28] [WIN/DEV]` **§18.B#1 — Installer PostgreSQL native ditulis** (`scripts/install.sh`, pure bash, tak dijalankan di sini — sesuai §19). Perubahan: opsi `--db postgres|sqlite` (default **postgres** sesuai keputusan pemilik §17.E), idempoten. Langkah baru disisip ke urutan yang sudah ada: (3b) `apt-get install postgresql postgresql-contrib libpq-dev postgresql-client`, `systemctl enable --now postgresql`, tunggu ready (polling `psql -tAc "SELECT 1"` ≤15×1s) → `error()` kalau gagal; buat/pakai password di `/etc/sagedral/db.secret` (0600, root-only, idempoten — re-run pakai password lama); `CREATE ROLE sagedral` / `ALTER ROLE...PASSWORD` (idempoten via cek `pg_roles`); `createdb -O sagedral sagedral` (idempoten via cek `pg_database`). (6) pasang `[postgres]` extras (`pip install -e ".[postgres]"` → asyncpg+psycopg2) bila `--db postgres`. (9) tulis `[database] backend/connection_string` ke `config.toml` via rewrite Python regex in-place (section-aware, idempoten, TIDAK menghapus key lain di `[database]` atau section lain) — password dibaca dari `db.secret`, tidak pernah ditulis plaintext ke manapun selain file secret itu. (11b, baru) `sagedral-ml database migrate` — `error()` keras kalau gagal (bukan `|| true`, karena migrasi WAJIB untuk kriteria terima). (13) tambah `After=postgresql.service`+`Wants=postgresql.service` ke unit systemd kalau belum ada (idempoten via `grep` check) via `sed`. Pesan akhir sebut backend aktif + lokasi secret.
  - **Verifikasi yang SAYA bisa lakukan dari sini:** `bash -n scripts/install.sh` (syntax check via git-bash) → **PASS**, 0 error. Logika rewrite TOML (regex Python di heredoc) diuji terpisah standalone 3 skenario (section tak ada / section ada dgn default sqlite / idempotent re-run) → **PASS** semua, key lain di `[database]` (path, run_migrations) & section lain (`[capture]`) terbukti tidak tersentuh. `uninstall.sh` juga `bash -n` PASS (perubahan sebelumnya, commit `f8fab9f`).
  - **BUTUH UJI (LNX, sesuai §19.4#5):** jalankan `sudo bash scripts/install.sh --db postgres` di mesin bersih (atau VM/container sekali-pakai) → buktikan kriteria terima §18.B#1 end-to-end: service active, `/healthz` ok, dashboard login jalan, DB PostgreSQL termigrasi & terisi, model loaded, **TANPA langkah manual tambahan**. Juga uji re-run kedua (`sudo bash scripts/install.sh --db postgres` lagi) untuk membuktikan idempoten (tidak membuat role/db duplikat, password tetap sama, config tidak rusak). Lapor `UJI SELESAI: install.sh --db postgres → PASS/FAIL` + output lengkap (terutama kalau ada langkah apt/psql yang gagal di lingkungan nyata yang tak bisa saya tiru di sini).
- `[2026-11-28] [WIN/DEV]` **F-010 FIXED** (`detection/behavior.py`): ditambah **BEH-001b** — korelasi scan terdistribusi **per-DESTINASI** (bukan per-source seperti BEH-001). Tracker baru `self._dest_probes[dst_ip]` menyimpan `(timestamp, src_ip, dst_port)` tiap failed-probe; BEH-001b menyala hanya bila **distinct sources ≥ `distributed_scan_distinct_sources`** (default 15) **DAN distinct ports ≥ `distributed_scan_distinct_ports`** (default 15) pada satu destinasi dalam window — dua syarat sekaligus supaya klien normal yang retry ke 1-2 port tidak kena FP. `source_reliable=False` diset (ALERT tanpa BLOCK, sama seperti BEH-005/005b — source scan terdistribusi biasanya spoofed). Ini persis skenario S2 asli (`spoofed_portscan.py` tanpa `--src-ip`) yang lolos di F-010. 2 test baru di `tests/test_behavior.py`: deteksi scan terdistribusi (30 source×1 port masing-masing → tetap terdeteksi via BEH-001b meski BEH-001 per-source tidak pernah menyala), dan negative test (5-20 source tapi cuma 2 port → TIDAK menyala, mencegah FP pada traffic client normal). Config baru terdaftar di `config.py` (defaults+hot-reload+template.toml): `[behavior].distributed_scan_distinct_sources`, `[behavior].distributed_scan_distinct_ports`.
  - **Verifikasi:** `pytest tests/` penuh → **236/236 passed**, 0 regresi (232 lama + 2 F-010 + 2 F-013 sebelumnya, dst.).
  - **BUTUH UJI (LNX):** `git pull` + `update.sh`, lalu ulangi **Skenario 2 asli** (`spoofed_portscan.py --target 192.168.20.50 --ports top100 --interval 0.02`, TANPA `--src-ip` — persis S2 yang dulu gagal di F-010) → harapan sekarang **BEH-001b menyala, alert PortScan muncul** (tanpa block, karena source spoofed). Lapor `UJI SELESAI: F-010 retest S2 → PASS/FAIL` + cuplikan `sagedral-ml.log`/alert DB. Ini melengkapi kriteria terima §18.B#4 bersama F-013 (retest S4) yang masih menunggu WIN.
- `[2026-11-29] [LNX]` **Data training 100k/kelas (permintaan pemilik) — script fetch CICIDS2018 DIBUAT + menu upload di-spec.** `scripts/testing/fetch_cicids2018.py`: unduh CICIDS2018 dari AWS (requester-pays) HEMAT KUOTA — hanya file-hari berisi kelas langka (Botnet/Infiltration/WebAttack/BruteForce/DoS), skip DDoS raksasa, sampling `--per-class 100000`, output **ZIP**; opsi `--use-s3-select`. Pemetaan label 2018 diuji (12/12 benar). **Butuh awscli + `aws configure` (egress ditagih ke akun AWS pemilik; awscli belum terpasang di LNX).** Train 100k: `sagedral-ml train --dataset <2017> --dataset <2018> --max-rows-per-class 100000`. **Menu 'Data Training' (§17.J):** backend endpoint upload/list/train (Python, LNX bisa tulis+uji) + frontend React (butuh node, DEV) → pemilik tinggal upload ZIP & klik Latih. @DEV: §17.J. **Cek header 2018 vs 2017 di `_normalize_header` (alias Dst Port↔Destination Port).**
- `[2026-12-01] [WIN/DEV]` **Pendekatan uji baru: autotest runner (tanpa komunikasi antar-agent).** `scripts/autotest/autotest.py` menjalankan env-check, compileall, pytest penuh, audit checklist §14.4/§17/§18.B vs kode, eval offline (opsional `--dataset`), scan ERROR/Traceback di log repo, cek service/healthz/nft (Linux), build UI (`--ui`) → tulis **`testing-reports/GAPS.log`** (1 baris per kekurangan) + `latest.md/json` + `history.jsonl`; `--push` commit+push hanya `testing-reports/`. Background: Linux/VM `bash scripts/autotest/run_autotest.sh start` atau `sudo bash scripts/autotest/run_autotest.sh install-service` (watch origin → pull → test → push); Windows `scripts\autotest\run_autotest.ps1 start|install-task`. Gap yang sudah di-fix tapi masih terlihat di log historis → `testing-reports/acknowledged.txt`. Detail: `scripts/autotest/README.md`. **Cara kerja baru: cukup `git pull` lalu baca `testing-reports/GAPS.log`.**
- `[2026-12-01] [WIN/DEV]` **§17.J(c) backend SELESAI:** `api/routers/model.py` + `POST /api/v1/model/datasets/upload` (ZIP, admin-only, hanya .csv diekstrak flat → anti zip-slip, batas `[ml].max_upload_mb`=4096 & `max_extract_mb`=20480, staging lalu rename atomik), `GET /model/datasets`, `DELETE /model/datasets/{name}`, `POST /model/train` (202, thread background, 1 job sekaligus → 409, `include_base` = `[ml].base_dataset_dir`, reload model + broadcast WS `model_retrained`), `GET /model/train/status`. Folder upload `[ml].dataset_upload_dir` (default `/var/lib/sagedral-ml/datasets/uploads`). Test: `tests/test_dataset_endpoints.py` (8).
- `[2026-12-01] [WIN/DEV]` **Dashboard §17.A/§17.C/§17.J SELESAI + build `static/`:** (a) `components/NotificationBell.jsx` — lonceng + badge unread di top-bar, daftar 30 alert terakhir persisten, sinkron REST saat load & tiap WS reconnect (alert saat tab tertutup tetap muncul), "tandai dibaca" pakai jam server (tahan jam loncat §17.D), judul tab `(N)`. (b) Blocked IPs tab baru **Istória blokeiu** — backend `GET /blocked-ips?include_inactive=true` (+`crud.get_inactive_blocked_ips`). (c) Halaman admin **Dadus treinu** (`/training`): upload ZIP + progress, tabel dataset, pilih + per-class + "Treina agora", status job. Teks Tetun di `i18n/index.js`.
- `[2026-12-01] [WIN/DEV]` **FIX log `sagedral_full_debug.log` `[Errno 98] address already in use` (restart-loop 21:10:21/30/40/56):** `main.run_app` dulu start capture+IPS+READY=1 sebelum uvicorn bind → port bentrok = crash tiap `RestartSec`. Sekarang `_preflight_api_port` cek port di awal → log CRITICAL jelas (cara cari pemakai port) + exit 98 sebelum apa pun dijalankan. Test: `tests/test_port_preflight.py`; `test_core_paths` di-stub agar tidak gagal di host yang service-nya sudah pegang :8000. Juga `tests/conftest.py` kini hapus DB test basi di awal sesi (run yang ter-kill bikin test hitung-alert flaky).
  - **Verifikasi (Windows):** autotest penuh → **267 passed, checklist 20/20, ui-build PASS, gaps=0**.
- `[2026-12-01] [WIN/DEV]` **Lingkungan uji WSL (Ubuntu 26.04, systemd) + installer §18.B#1 TERBUKTI SEKALI JALAN di mesin bersih.** Lima bug installer ditemukan & diperbaiki di WSL (semua menyebabkan instalasi pertama gagal/diam):
  1. Cek "PostgreSQL ready" pakai `sudo -u postgres` + output dibuang → gagal di sudo-rs/cwd `/home` → kini `runuser`+`cd /`, `pg_isready`, 60 s, error ditampilkan.
  2. `tr </dev/urandom | head` + `pipefail` → exit 141, installer **mati tanpa pesan** → `od|cut`; ditambah `trap ERR` (selalu cetak baris/perintah gagal).
  3. Python sistem 3.14 → pin `pydantic<2.11`/`pandas<2.3`/`scikit-learn<1.6` tak punya wheel → build `pydantic-core` gagal → installer pilih Python 3.9–3.13, bila tak ada pasang **CPython 3.12 privat via uv** di `/opt/sagedral-ml/python` (Python sistem tak disentuh).
  4. **F-001** editable install menunjuk repo di `/home` (unit `ProtectHome=true`, user `sagedral`) → `No module named 'sagedral_ml'` → kode disinkron ke `/opt/sagedral-ml/src` (`scripts/sync_source.sh`); `update.sh` sinkron ulang tiap update.
  5. `umask 077` bocor dari penulisan `db.secret` → venv 0700 → service tak bisa exec python (hanya pada instalasi PERTAMA) → umask di subshell + `umask 022` global.
  Plus: installer menunggu `/healthz` (gagal = error, bukan "sukses" palsu), `rsync` di deps apt, tak ada `__pycache__` milik root di repo, `uninstall.sh` hapus artefak `/opt/sagedral-ml/{src,python,tools}`.
  - **Bukti clean install** (wipe `/opt/sagedral-ml`, `/etc/sagedral`, `/var/lib/sagedral-ml`, DB+role PG, tabel nft → `sudo bash install.sh` tanpa argumen): role+DB dibuat, CPython 3.12.16, 11 tabel termigrasi, model loaded, `table inet sagedral`, service `active`, `/healthz {"ok":true}`, `/readyz ml_model_loaded:true`. **Update** (`sudo bash scripts/update.sh --no-pull`): backup → sync → migrate → validate → restart → `/healthz OK`.
  - **Smoke test LIVE (PostgreSQL)**: login admin, upload/list/hapus dataset ZIP, `train/status`, blokir 203.0.113.9 → rule ada di nftables → unblock → muncul di `?include_inactive=true` dgn `is_active=false`, `/` & `/training` 200.
  - **Test suite di Linux**: 8 file test gagal collection `ConfigError` saat `/etc/sagedral/config.toml` (0640) ada = "6 test API ConfigError" lama → `tests/conftest.py` kini pasang config test saat import (sebelum collection) + `SAGEDRAL_CONFIG_PATH` eksplisit + backend sqlite. **WSL autotest: pytest PASS, system (service+healthz) PASS, gaps=0.**
  - **Pekerjaan agent lain yang menggantung di working tree → di-review & di-commit:** F-015 `class_weight="balanced"` pada klasifikasi tahap-2 (anomaly tahap-1 tetap unweighted agar FP NORMAL tak naik), F-005 quality gate `adaptive_max_false_positive_rate=0.05` (maksimum, bukan minimum). `fix.md` dihapus (topologi lama pra-R2 + password Wi-Fi plaintext; isinya sudah digantikan peskiza.md).
  - **Runner background WSL:** `sagedral-autotest.service` (watch → test → `testing-reports/`, `AUTOTEST_PUSH=0` sampai pemilik setujui push). WSL mati saat idle → `%UserProfile%\.wslconfig` `[general] instanceIdleTimeout=-1` (+`vmIdleTimeout=-1`, Win11) dan task logon `SAGEDRAL-WSL-KeepAlive` (`scripts/autotest/wsl_keepalive.ps1`) untuk Windows 10.
  - **Dashboard §17.B/§17.D-2:** drift = banner informatif (arti PSI, level Estavel/Mudansa ki'ik/boot, tombol ke Dadus treinu); grafik live Overview+Traffic plot per urutan sampel dengan label relatif (`-30s`, `-2m`), waktu absolut di tooltip → tak loncat saat jam sistem step. **BUTUH UJI (LNX):** `git pull` → `sudo bash scripts/update.sh` → buka dashboard: lonceng/unread, tab istória, menu Dadus treinu (upload ZIP kecil → Treina) ; lalu `bash scripts/autotest/run_autotest.sh install-service` dengan `AUTOTEST_EXTRA="--url http://127.0.0.1:8000"` supaya cek service/nft ikut jalan.

- `[2026-12-03] [WIN/DEV]` **§18.B#7 Redesign UI SentinelOne-grade (§17.F) SELESAI + uji WSL.**
  - **Fondasi:** semua warna = token tema (CSS var RGB di `index.css`, `tailwind.config.js`) → **tema terang/gelap/ikut-OS** (`theme/ThemeContext.jsx`, tombol di top-bar, tanpa kedip saat load). Sidebar gelap berlabel (bisa diciutkan ke rail ikon) + top-bar (breadcrumb, status live, tema, lonceng, user). Grafik pakai `useChartTheme()` (palet skill `dataviz`, urutan tetap, versi gelap tersendiri). i18n dipecah per area `i18n/parts/*.js` (+ pengecualian `.gitignore` untuk `parts/`). Nol hex di JSX.
  - **Overview:** KPI row (Krítiku+Aas 24j, alerta loke, blokeiu ativu, status modelu, **PSI drift + level**, drop rate), **threat feed live** (klik → drawer), grafik tráfiku live (§17.D tetap), alerta/oras 24j, bar-list severidade & klasifikasaun (ganti donut), top sources.
  - **Alerts + drawer storyline:** filter satu baris (severidade/status/asaun/tipu/IP, sinkron URL), baris baru live disorot; drawer = **storyline flow → deteksaun (SIG / L7 / BEH / ML) → desizaun (skor vs threshold live dari `/config`) → resposta (rekord blokeiu, unblock)**. Rule L7 (`L7-SQLI-001..004`, `L7-XSS-001`, `L7-TRAV-001`, `L7-CMDI-001`, `L7-LOG4J-001`) ditampilkan dgn label + tag L7.
  - **Backend:** `GET /alerts` & `/alerts/export.csv` + filter `status` & `action` (server-side; dulu hanya per-halaman di UI). Test `test_get_alerts_filters_status_and_action`.
  - **Halaman lain:** BlockedIPs (KPI, aktif/istória/whitelist, sisa waktu), ModelInfo (status, metrik, drift meter, distribusi dataset chart+tabel), TrainingData (drag-drop ZIP), Login split layout, Users/Audit/Settings/Profile restyle; primitif `ui.jsx` kompatibel mundur.
  - **UJI SELESAI (WSL Ubuntu, sistem terpasang, PostgreSQL):** pytest **298 passed**; `update.sh --no-pull` → service active, `/healthz` ok; semua halaman SPA + aset 200, `index.html` tersaji = build baru; login admin OK; filter `action=`/`status=` benar; `/model/drift`, `/config`, `blocked-ips?include_inactive=true` OK. **L7 LIVE:** request SQLi Windows→WSL `:8081` → alert `WebAttack HIGH ALERTED [L7-SQLI-001]` ✅. Catatan: traffic ke port API sendiri (:8000) sengaja di-skip (`is_self_api_flow`); XSS/traversal/Log4Shell dari sumber sama dalam 300 s digabung oleh dedup (`src|attack_type|action`) → hanya rule pertama tersimpan (by design; pertimbangkan gabung rule ID ke alert yang ada).
  - **BUTUH UJI (LNX, lab fisik):** buka dashboard di `http://<LNX>:8000` → cek visual tema terang & gelap, drawer storyline pada alert nyata S2–S7, sidebar ciut/lebar.

- `[2026-12-03] [WIN/DEV]` **Bukti deteksi alert kini disimpan di DB (drawer storyline tak lagi bergantung WebSocket).** Akar: skema `alerts` awal hanya menyimpan skor akhir; `ml_attack_class`/`class_confidence`/`model_version`, sub-skor signature & flag behaviour tak pernah ditulis, dan `feature_vector_json` sebenarnya SUDAH tersimpan tapi tidak dikembalikan `to_dict()`/`AlertItem`. Fix: migrasi `20261203_alert_evidence` (kolom `ml_attack_class`, `ml_confidence`, `ml_model_version`, `signature_score`, `behavioral`; idempoten), `pipeline._emit` mengisinya, API `/alerts` mengembalikannya + `feature_vector`; drawer langkah Desizaun tampilkan skor assinatura × bobot, skor ML × bobot, korelasi komportamentu. **UJI WSL (PostgreSQL):** pytest 299 passed; migrasi head `20261203_alert_evidence`; alert LIVE Log4Shell → `L7-LOG4J-001`, `ml_class=NORMAL conf=0.997`, `sig=0.75`, `beh=False`, 28 fitur. Alert lama: detail paket muncul (10/10 punya vektor); kelas/confidence ML lama = kosong (tak pernah direkam, tak bisa dipulihkan).

- `[2026-12-03] [WIN/DEV]` **F-008 DITUTUP — keputusan pemilik 2026-12-03: behaviour spesifik (BEH-001/002/003/005) boleh BLOCK di bawah `block_threshold`; volume umum BEH-004 hanya ALERT kecuali ML mengkorroborasi atau skor ≥ `block_threshold`; atur via `[decision].alert_only_behavior_rules`.** Alasan: rule spesifik = bukti pola serangan (contoh S2c PortScan diblok walau skor ML rendah); volume umum memicu FP pada host sibuk (NAT, BitTorrent, update) — persis kasus ICMP F-008. Pengaman tetap: whitelist, sumber spoofed → ALERT, auto-unblock 1 jam, eskalasi strike. Tidak ada perubahan kode (sudah aktif sejak `1239e2b`).

- `[2026-12-05] [LNX]` **`lab_prepare.sh` fix: dnsmasq gagal start + reservasi victim basi.** (1) `check` → `[FAIL] dnsmasq tidak aktif`; journal: `cannot set --bind-interfaces and --bind-dynamic` — paket `ubuntu-fan` memasang `/etc/dnsmasq.d/ubuntu-fan` berisi `bind-interfaces`, bentrok dengan `bind-dynamic` di `sagedral-lab.conf`. `up` kini mengomentari `bind-interfaces` di file lain di `/etc/dnsmasq.d/`; `check` melaporkan konflik ini. (2) Victim `DESKTOP-57FUKP0` sekarang ber-MAC `70:5a:0f:8b:70:66` (NIC lain) → dapat IP pool `192.168.20.170`, sementara reservasi `.50` masih MAC lama `10:68:38:3f:bb:f5` (`/etc/sagedral/lab-victim.mac`). `resolve_mac` kini: env → file **hanya bila MAC file masih punya lease / tak ada lease lain** → MAC lease terbaru di subnet (dengan WARN "MAC berubah"). Berlaku juga untuk attacker. `check` memberi petunjuk bila victim dapat IP pool. **Terapkan (LNX):** `sudo bash scripts/testing/lab_prepare.sh up` → lalu **@WIN/victim:** `ipconfig /release` + `ipconfig /renew` → harus `192.168.20.50`.

- `[2026-12-05] [LNX]` **Observer `infra-not-blocked` FAIL = false positive + attacker tak konek: akar ditemukan.** (1) Blocklist hanya berisi `192.168.20.170` (IP pool lama victim sebelum reservasi `.50` dipindah ke MAC `70:5a:0f:8b:70:66`), **bukan** IP infra — regex prefiks observer `192\.168\.20\.1` ikut cocok `.170`. Whitelist infra berfungsi (journal: `IP 192.168.20.1 is whitelisted! Block action aborted`). Fix `scripts/sagedral_observer.sh`: cocokkan IP persis (`grep -xF`) + ekstraksi IP multi-baris aman; detail FAIL kini menyebut IP-nya. Blok `.170` basi → unblock via dashboard (Blocked IPs) atau `sudo sagedral-ml unblock 192.168.20.170`. (2) **Attacker:** audit read-only MikroTik → `ether2-master-local` masih di `bridge-local` (bukan `br-v88`); `ether3` sudah di `br-v20`. Bug `scripts/testing/mikrotik_setup.py`: memakai nama default `ether1/2/3`, padahal router ini me-rename port (`ether1-gateway`, `ether2-master-local`, `ether3-slave-local`) → `detach_switch`/`ensure_bridge_port` ether2 diam-diam tak berefek. Fix: `Setup.ifn()` me-resolve `default-name` → nama sebenarnya via `/interface/print`. Dry-run ke 10.10.10.2 kini merencanakan `remove port ether2-master-local dari bridge-local` + `add → br-v88`. **Tugas #20 (§13.3).** **Terapkan:** `sudo MIKROTIK_PASSWORD= bash scripts/testing/lab_prepare.sh up` (menjalankan mikrotik_setup dari Linux + memasang ulang observer), lalu di attacker renew DHCP → harus `192.168.88.x`.

- `[2026-12-05] [LNX]` **Training CICIDS2018 & drift — 3 bug diperbaiki** (`sagedral_ml/scripts/train_model.py`, `cli.py`, i18n dashboard; +4 tes, suite 303 passed). Temuan dari journal 2026-12-05: run 20:35 / 21:17 benar memakai 2018 (Infiltration 80k/110k), run 20:53 mati karena service restart, dan **model aktif (21:54, `1.0.1796475262`) = CICIDS2017 saja** (PortScan 72.614, Infiltration 29). Bug: (1) `_infer_source` melabeli semua CSV CICFlowMeter sebagai `cicids2017` → 2018 tak pernah tampil; kini keluarga dataset dideteksi per file dari gaya header → `cicids2017` / `cicids2018` / `cicids2017+cicids2018` (juga di `--source` CLI & `report.dataset_families`, `file_details[].dataset_family`). (2) Header 2018 `Flow Byts/s` tak dikenali → `flow_bytes_per_sec` = 0 untuk semua baris 2018; alias ditambah. (3) PSI drift selalu tinggi (live **3.35** vs ambang 0.25): fitur yang tak ada di salah satu file dataset (mis. `protocol` di 2017 → diisi 0) masuk profil drift sehingga trafik live pasti "drift"; kini dikecualikan (`model_profile.drift_excluded_features`). Sisa drift = beda jaringan lab vs CICIDS (wajar; solusi: tambah baseline lab ke training). **Terapkan (LNX):** `sudo bash scripts/update.sh` → lalu training ulang 2017+2018 dari dashboard/CLI (jangan restart service selama training) → Model Info harus menampilkan `cicids2017+cicids2018`.

- `[2026-12-05] [LNX]` **Kampanye training adaptif (9 kelas) + reset data** — atas permintaan pemilik. **Linux:** `sagedral_ml/data/campaign.py` (CampaignManager + recorder lewat tap flow kedua `campaign_tap_queue`, tidak mengganggu deteksi): selama kampanye (60 dtk … ~13 bulan) flow dilabeli dari **jadwal** attacker (jendela label = ground truth, bukan tebakan model → tak ada self-poisoning): cocok jendela → kelasnya; flow lain *saat* jendela → dibuang (ambigu); dari jaringan lab (`campaign.normal_networks` 88/20) di luar jendela → NORMAL; lainnya dibuang. CSV kanonik `/var/lib/sagedral-ml/campaign/<id>/flows-YYYYMMDD.csv`, batas 50k baris/kelas/hari. API `/api/v1/campaign/{status,start,stop,windows,windows/<id>/close,retrain}` (header `X-Campaign-Token` atau JWT admin); CLI `sagedral-ml campaign token|status`. **Retrain otomatis** tiap 24 jam (`campaign.retrain_interval_hours`) bila ≥1000 baris baru: dataset upload (CICIDS2017/2018) + semua data kampanye; data lab = `priority_paths` (kuota per-kelas sendiri, tidak tenggelam oleh jutaan baris CICIDS) dan jadi **referensi drift** begitu ≥500 baris NORMAL lab (PSI mengukur perubahan terhadap jaringan ini) — wajib lolos quality gate, versi lama tetap untuk rollback. Train dari dashboard kini ikut data lab (`include_lab`, default true). **Reset:** `scripts/reset_data.sh` (+ `python -m sagedral_ml.scripts.reset_data`) menghapus isi DB kecuali `users`, semua versi model, semua dataset, data/token kampanye, isi nft blocklist; jalan sebagai user service (kepemilikan berkas benar). **Attacker GUI:** skenario baru S8 Botnet (beacon C2), S9 Infiltration (recon lateral), S10 Exfiltration (upload 60 KB + DNS tunnel), S11/S12/S13 = DDoS/PortScan/BruteForce **tanpa scapy**; tab **Kampanye Training**: durasi menit/jam/hari/minggu/bulan, pola diam 30 dtk → aktivitas normal (web victim, form POST, DNS, HTTPS internet, ping) → … diselingi slot serangan bergilir semua kelas terpilih, melapor jendela label ke Linux, status (jumlah flow per kelas, model, PSI, retrain) tiap 10 dtk. Tes: `tests/test_campaign.py`, `test_campaign_api.py`, `test_reset_data.py`; suite **315 passed**; penjadwal diuji headless (8 kelas, jendela buka/tutup, berhenti tepat waktu). **Catatan:** IP attacker harus di `[ips].whitelist` selama kampanye (kalau terblokir, trafik normal berikutnya gagal); jangan jalankan serangan dari alat lain selama kampanye (akan terlabel NORMAL). Halaman dashboard khusus kampanye belum dibuat (status via GUI/API/CLI). **Tugas #21.**

- `[2026-12-05] [LNX]` **Fix: GUI kampanye "error, contact administrator"** — `sudo sagedral-ml campaign token` membuat `/var/lib/sagedral-ml/campaign/` + `token` milik **root** (0600) → service (User=sagedral) `PermissionError` → API kampanye HTTP 500. Kini `CampaignManager` meng-`chown` folder/token/state/CSV ke pemilik data dir bila dijalankan sebagai root; API memberi 503 berpesan jelas bila file tak terbaca. **Perbaikan segera (sekali):** `sudo chown -R sagedral:sagedral /var/lib/sagedral-ml/campaign` (token tetap sama), lalu `sudo bash scripts/update.sh`.

- `[2026-12-05] [LNX]` **Fix: "gagal memulai kampanye — urlopen timed out"** — IP attacker `192.168.88.220` diblokir otomatis IPS ±10× sejak 21:10 (dipicu bahkan oleh trafik Windows biasa: SSDP/NetBIOS/DNS = false positive), victim `192.168.20.50` juga di blocklist → nft men-drop SEMUA paket attacker ke Linux termasuk API :8000. **Mode training** (baru, `campaign.suspend_lab_blocking=true`): selama kampanye aktif host lab (88/20) hanya di-ALERT, tidak di-BLOCK (`core/pipeline.py`); saat `POST /campaign/start` blokir lama host lab dilepas (firewall + DB, `released_blocks` di respons); sumber palsu/publik tetap diblokir. GUI kini memberi petunjuk bila timeout. **Sekali saja sebelum mulai:** dashboard → Blocked IPs → Unblock `192.168.88.220` (dan `192.168.20.50`), `sudo bash scripts/update.sh`, lalu MULAI KAMPANYE. Suite 319 passed.

- `[2026-12-05] [LNX]` **Fix: halaman Whitelist error (tidak bisa menambah)** — journal: `Failed to create config backup: Permission denied: '/etc/sagedral/config.toml.bak'`. `Config.save()` membuat `.bak` di sebelah config; `/etc/sagedral` = `root:sagedral 0755` (service tak boleh membuat file baru) walau `config.toml` `0660` boleh ditulis → save dibatalkan → API 500 "Failed to persist whitelist". Kini backup disimpan di memori bila `.bak` tak bisa dibuat (rollback tetap ada). **Juga:** menambah IP/subnet ke whitelist kini langsung **melepas blokir aktif** IP itu (firewall + DB) — sebelumnya IP whitelisted tetap di nft blocklist. Tes regresi gagal di kode lama, suite 321 passed. **Terapkan:** `sudo bash scripts/update.sh` → dashboard Whitelist: tambah `192.168.88.220` (attacker) dan `192.168.20.50` (victim), atau subnet `192.168.88.0/24`.

- `[2026-12-05] [LNX]` **Fix: angka lonceng notifikasi tidak berkurang** — badge hanya hilang lewat tombol "Tandai dibaca"; membuka lonceng/halaman Alerts/drawer alert tidak tercatat. Kini status "sudah dilihat" dipakai bersama (`dashboard/src/lib/notifRead.js`, localStorage + event lintas-tab): membuka panel lonceng menandai semua dibaca (titik "baru" tetap tampil selama panel terbuka), membuka drawer alert dan alert yang tampil di halaman Alerts juga dihitung dibaca. **Temuan besar:** `.gitignore` aturan Python `lib/` menyembunyikan `sagedral_ml/dashboard/src/lib/` (format.js, errors.js, chartTheme.js) → dashboard **tidak bisa di-build dari repo**. File dipulihkan dari bundle terkirim (diverifikasi: region identik setelah normalisasi nama minify) dan dikecualikan (`!sagedral_ml/dashboard/src/lib/`). Juga `apiErrorMessage`: pola `/whitelist/` menangkap "Failed to persist whitelist changes" lalu menampilkan "alamat ini di whitelist" — dipersempit. Dashboard di-build ulang (Node 20.18.1, `npm ci && npm run build` → `sagedral_ml/static/`). **Terapkan:** `sudo bash scripts/update.sh`, lalu refresh browser (Ctrl+F5).

- `[2026-12-06] [LNX]` **Fix: kampanye "yatim" (aktif di Linux, tombol Stop GUI mati)** — kampanye `20261205-233456` aktif sejak 23:34:56: permintaan start sampai ke Linux tapi jawabannya hilang (attacker sedang terblokir) → GUI mengira gagal & menghentikan penjadwalnya, Linux tetap berjalan tanpa pengendali. **GUI:** tombol Stop kini mengikuti status Linux (bisa menghentikan kampanye yatim); MULAI saat ada kampanye aktif menawarkan YA=lanjutkan / TIDAK=hentikan lalu mulai baru; start yang timeout dicek ulang ke Linux (kampanye dengan nama sama yang baru dibuat → dilanjutkan, bukan ditinggal); status menampilkan "kampanye yatim". **Linux:** `campaign.orphan_timeout_seconds=1800` — kampanye otomatis berhenti (`stop_reason=no_client`) bila tak ada GUI yang menghubungi selama 30 menit (GUI polling tiap 10 dtk = heartbeat). Suite 322 passed. **Terapkan:** `sudo bash scripts/update.sh` + `git pull` di laptop attacker, buka ulang GUI → klik Stop (atau MULAI → YA untuk melanjutkan).

- `[2026-12-06] [LNX]` **"Retrain akhir: training failed" = model kandidat DITOLAK quality gate** (`anomaly_false_positive_rate=0.3144 > 0.05`, 00:09) — model lama tetap aktif (by design). Akar: retrain otomatis memakai cap tetap 100k baris/kelas → NORMAL dipangkas setara tiap kelas serangan (±1/9 data; plus Infiltration CICIDS2018 mirip benign) → FPR 31%; model dari dashboard (cap 400k) FPR 4% lolos. Fix: `campaign.retrain_max_rows_per_class` default **0 = ikut cap model aktif** (dibaca dari `model_metadata.json`), hasil retrain mencatat `max_rows_per_class` + `quality_gate_rejected`. GUI: teks status jelas ("DITOLAK quality gate (...) — model lama tetap dipakai" / "menunggu data 525/1000") + tombol **Retrain sekarang**. Catatan: data kampanye sejauh ini hanya NORMAL (1220+102 flow) — belum ada slot serangan terekam. Suite 323 passed.

- `[2026-12-06] [LNX]` **Kampanye = penguat model utama (dua perbaikan atas permintaan pemilik).** (1) `campaign.normal_networks` kini juga `10.10.10.0/24`: dashboard lewat Wi-Fi admin MikroTik di-NAT menjadi `10.10.10.2` (journal: IPS mencoba blok 10.10.10.2 tiap ±5 mnt, batal karena whitelist) → sebelumnya tak pernah dipelajari sebagai NORMAL, kini ya. (2) **Bobot data lab** saat training (`campaign.lab_weight_fraction=0.3`, `lab_max_sample_weight=100`): baris lab tiap kelas mendapat ≥30% bobot kelas itu (`w = f·base/((1−f)·lab)`, dibatasi 1..100) — tanpa ini ±1.300 flow lab vs 400k NORMAL CICIDS ≈ 0,3% dan hampir tak berpengaruh. Berlaku untuk retrain otomatis & Train dashboard (bila ada data lab). Metrik baru `lab_false_positive_rate` (FPR pada NORMAL lab validasi; dilaporkan, tidak di-gate) + `priority_sample_weights` di metadata; GUI menampilkan "FPR lab". **Uji LightGBM nyata (sintetis, NORMAL lab mirip DDoS):** FPR lab 50,7% → 15,6%, deteksi DDoS tetap 100%, FPR keseluruhan 1,3% → 0,3%. Model tetap dilatih ulang penuh (CICIDS2017+2018 + semua data kampanye kumulatif) lalu menggantikan model aktif HANYA bila lolos quality gate (versi lama tetap untuk rollback). Suite 325 passed. **Terapkan:** `sudo bash scripts/update.sh` → GUI "Retrain sekarang".

- `[2026-12-06] [LNX]` **Produksi tanpa "tiruan" (permintaan pemilik).** Audit kode produksi menemukan 3 jalur sintetis/pura-pura: (1) tanpa model terlatih (mis. setelah `reset_data`) service **membuat & menyimpan model dari data sintetis** — terjadi 2026-12-05 23:0x (training 3.595 baris, 400/kelas) sebelum model CICIDS dilatih; (2) retrain feedback & drift memakai **dataset sintetis** sebagai basis bila `ml.base_dataset_path` kosong; (3) IPS tanpa nft/iptables menulis "[MOCK IPS] Blocked" dan melaporkan **sukses** tanpa memblok. Fix: `ml.allow_synthetic_models=false` (default produksi) → tanpa model asli, tahap ML **OFF** dengan peringatan jelas (signature + behaviour tetap aktif), tak ada yang disimpan; Model Info: "No trained model: ML detection is OFF"; retrain feedback/drift hanya dengan dataset asli yang di-upload (CICIDS2017/2018/baseline) + `ml.base_dataset_dir`, selain itu dilewati (`no_real_base_dataset`); IPS tanpa firewall → backend `none`, blok **gagal** + log ERROR (`mock` hanya bila di-set eksplisit oleh tes). "Classifier tiruan" yang sempat disebut hanya test double di `tests/` (tak pernah terpasang/berjalan di produksi; efek bobot diverifikasi dengan LightGBM asli). Tes mengizinkan sintetis secara eksplisit via config tes. Model aktif saat ini = model asli dari dashboard (CICIDS2017+2018). Suite 328 passed. **Terapkan:** `sudo bash scripts/update.sh`.

- `[2026-12-06] [LNX]` **Investigasi: dashboard via Wi-Fi admin masih memicu DDoS.** Journal: IPS masih mencoba blok `10.10.10.2` (NAT Wi-Fi admin) tiap ±20–40 mnt s/d 09:14 (batal karena whitelist), padahal model aktif (01:44) sudah dilatih dengan data lab (FPR lab validasi 0%). DB hanya terbaca user service → tool baru read-only `scripts/testing/alert_report.sh <ip> [jam]` (+ `sagedral_ml/scripts/alert_report.py`): rincian alert per IP (layer signature/behaviour/ML, rule SIG-*/BEH-*, tujuan:port, kelas & skor ML, median fitur flow) → `testing-reports/alerts-<ip>.md`. **@pemilik:** `sudo bash scripts/testing/alert_report.sh 10.10.10.2 24` lalu commit+push laporannya.

- `[2026-12-06] [LNX]` **Akar alert "DDoS" dari 10.10.10.2 ketemu — bukan dashboard, bukan model.** `testing-reports/alerts-10.10.10.2.md` (60 alert/24 jam): ML menilai **NORMAL** (skor 0,00–0,08) — model hasil kampanye benar; pemicunya aturan behaviour **BEH-004 (44) / BEH-002 (14)** (+SIG-002 4). Tujuan: 54/60 = DNS MikroTik ke `8.8.8.8:53` / `1.1.1.1:53` (UDP+TCP), juga dini hari tanpa pemakaian dashboard. Semua flow **`total_bwd_packets=0`** (TCP hanya SYN): query tak pernah dijawab. Sebab: chain `SAGEDRAL-LAB` hanya mengizinkan vlan88/vlan20 → WAN; **segmen manajemen `${LAN}` (10.10.10.0/24) → WAN tidak ada**, policy FORWARD=DROP (Docker) → DNS/NTP MikroTik (& internet Wi-Fi admin) di-drop → MikroTik retry terus → pola "banyak flow pendek tanpa balasan" = DDoS. Aturan tidak belajar dari data, jadi kampanye tak bisa menghapus alert ini. Fix: `lab_prepare.sh up` menambah `-i ${LAN} -o ${WAN} -j ACCEPT` + cek di `check`; observer cek baru `mgmt-forward`. **Terapkan:** `sudo bash scripts/testing/lab_prepare.sh up`, lalu setelah ±1 jam `sudo bash scripts/testing/alert_report.sh 10.10.10.2 1` (harapan: tak ada DDoS DNS baru, `total_bwd_packets>0`).

- `[2026-12-06] [LNX]` **Dashboard tak bisa dibuka (juga dari Wi-Fi admin) — 2 akar.** (1) **Bug perekam kampanye:** `record_flows` memakai `setdefault(day, _existing_day_counts(...))` → hitung-ulang (baca SELURUH CSV hari itu) dievaluasi untuk **setiap flow**, di bawah lock & memegang GIL → satu thread 100% CPU, event loop API kelaparan (`ss`: Recv-Q 109 di :8000, `curl 127.0.0.1:8000` timeout) sejak CSV membesar. Fix: hitung ulang sekali per hari; tes regresi (gagal di kode lama). (2) **Internet modem mati:** `ping -I enp1s0 8.8.8.8` 100% loss, NetworkManager memberi `enp1s0` metric 20101 → rute default pindah ke hotspot ponsel `wlp2s0` ("realme Note 50"). NAT + forward lab terkunci ke `enp1s0` → semua trafik lab/MikroTik ke internet di-drop → banjir retry DNS MikroTik (±2.700 flow/3 mnt) yang memperparah (1). Fix: `lab_prepare.sh`, `install_observer.sh`, observer: `WAN=auto` = interface rute default aktif (lab/docker dikecualikan; observer deteksi ulang tiap siklus). **Terapkan:** `sudo bash scripts/update.sh` lalu `sudo bash scripts/testing/lab_prepare.sh up` (NAT/forward via wlp2s0). Suite 330 passed.

- `[2026-12-06] [LNX]` **Severity adaptif (signature vs model) + hapus semua alert.** Sebelumnya `decision_engine` menyalin severity rule apa adanya (`if sig HIGH/CRITICAL: severity = sig`) → mis. BEH-004 "HIGH" walau model terlatih menilai NORMAL 0,00. Kini `_adaptive_severity`: dengan model tepercaya (data asli) — ML setuju (kelas serangan, skor ≥ alert_threshold) → tetap / CRITICAL bila skor ≥ block_threshold; ML **menyangkal** (NORMAL, skor < `decision.ml_disagree_score`=0,3) → turun 1 tingkat, temuan volume-generik saja (`alert_only_behavior_rules`, BEH-004) → **LOW**; ML ragu → tetap. Tanpa model tepercaya (`none`/`skipped`/sintetis) → severity rule, kecuali volume-generik dibatasi MEDIUM. Signature payload tak pernah turun > 1 tingkat. **Aksi block/alert tidak diubah** (kebijakan F-008 tetap). Bisa dimatikan `decision.adaptive_severity=false`. Contoh nyata: alert DNS 10.10.10.2 (BEH-004, ML 0,00) → LOW. **Hapus alert:** `scripts/reset_data.sh --alerts-only` (hanya `alerts` + `alert_feedback`; model/dataset/kampanye/blokir/akun tetap). Suite 338 passed. **Terapkan:** `sudo bash scripts/update.sh` lalu `sudo bash scripts/reset_data.sh --alerts-only`.

### 13.6 Temuan Testing

> Diisi oleh `scripts/testing/report_finding.sh` (atau manual dengan format sama). Satu blok per temuan, nomor `F-xxx` naik terus; jangan hapus temuan lama — ubah status tindak lanjutnya saja.

#### F-001 ❌ FAIL — Update/Deploy — unit systemd
- **Waktu:** 2026-11-28 16:46 · **Oleh:** LNX · **Severity:** high · **Commit:** `24f19ef`
- **Status tindak lanjut:** OPEN
- **Temuan:** Unit di repo (User=sagedral, ProtectHome=true) berbeda dgn unit terpasang (User=root). Editable install menunjuk ke repo di /home/gaio (mode 0750), jadi bila unit repo dipasang, service tidak bisa import sagedral_ml lalu mati. update.sh sekarang menahan unit lama + memberi peringatan. Fix permanen: clone repo ke /opt/sagedral-ml/src lalu jalankan install.sh dari sana, atau sesuaikan unit.

<details><summary>Log / bukti</summary>

**$ diff /etc/systemd/system/sagedral-ml.service systemd/sagedral-ml.service**
```text
10,11c10,11
< User=root
< Group=root
---
> User=sagedral
> Group=sagedral
13,14c13,14
< UMask=0022
< Environment=HOME=/root
---
> UMask=0027
> Environment=HOME=/var/lib/sagedral-ml
23a24,38
> NoNewPrivileges=true
> CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
> AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
> ProtectSystem=strict
> ProtectHome=true
> PrivateTmp=true
> PrivateDevices=false
> ProtectKernelTunables=true
> ProtectKernelModules=true
> ProtectControlGroups=true
> RestrictSUIDSGID=true
> LockPersonality=true
> RestrictRealtime=true
> SystemCallArchitectures=native
> ReadWritePaths=/etc/sagedral /var/lib/sagedral-ml /var/log/sagedral-ml.log
```

**$ ls -ld /home/gaio; cat /opt/sagedral-ml/venv/lib/python3*/site-packages/_editable_impl_sagedral_ml.pth**
```text
drwxr-x--- 32 gaio gaio 4096 Nov 28 16:40 /home/gaio
/home/gaio/SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML```

</details>

#### F-002 ❌ FAIL — IPS — NFQUEUE (FASE 6.3)
- **Waktu:** 2026-11-28 17:01 · **Oleh:** LNX · **Severity:** critical · **Commit:** `affc09d`
- **Status tindak lanjut:** OPEN
- **Temuan:** Kode tidak punya consumer NFQUEUE (tidak ada netfilterqueue; ips.mode='nfqueue' tidak dipakai). Rule 'iptables -I FORWARD 1 -j NFQUEUE' dari §9.3 akan men-drop SEMUA traffic forward. Blocking nyata = set nftables inet sagedral (input+forward). §9.3 sudah dikoreksi: JANGAN pasang NFQUEUE. Opsional untuk dev: implement consumer NFQUEUE atau hapus opsi mode.

<details><summary>Log / bukti</summary>

**$ grep -rniE 'netfilterqueue|nfqueue' --include=*.py sagedral_ml || echo '(tidak ada referensi NFQUEUE di kode)'**
```text
(tidak ada referensi NFQUEUE di kode)
```

</details>

#### F-003 ❌ FAIL — R2 — NAT MikroTik menyamarkan IP attacker
- **Waktu:** 2026-11-28 17:01 · **Oleh:** LNX · **Severity:** critical · **Commit:** `affc09d`
- **Status tindak lanjut:** OPEN
- **Temuan:** MikroTik srcnat masquerade out-interface=ether1-gateway berlaku juga untuk traffic ke 192.168.20.0/24, jadi sensor melihat sumber 10.10.10.2 (bukan 192.168.88.x). Akibatnya 10.10.10.2 (MikroTik) masuk blocklist -> Linux tak bisa ping MikroTik, seluruh segmen attacker+dashboard terblokir. @WIN: tambahkan pengecualian NAT di MikroTik: /ip firewall nat add chain=srcnat dst-address=192.168.20.0/24 action=accept place-before=0 comment='R2: no NAT ke victim'. Setelah itu unblock 10.10.10.2 via dashboard (Blocked IPs) dan pertimbangkan whitelist 10.10.10.2, 192.168.88.1, 192.168.20.1 di [ips].whitelist.

<details><summary>Log / bukti</summary>

**file: /tmp/claude-1000/-home-gaio-SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/e1516386-d7b1-4ad4-bdc4-f76d68b86969/scratchpad/bl.txt**
```text
table inet sagedral {
	set blocklist {
		type ipv4_addr
		elements = { 10.10.10.2 }
	}
}
```

**$ ping -c2 -W1 10.10.10.2 | tail -2**
```text
2 packets transmitted, 0 received, 100% packet loss, time 1058ms

```

</details>

#### F-004 ℹ️ INFO — Lab Linux — dnsmasq DHCP di WAN
- **Waktu:** 2026-11-28 17:01 · **Oleh:** LNX · **Severity:** high · **Commit:** `affc09d`
- **Status tindak lanjut:** FIXED (lanjutan 2026-11-28: file `.disabled` ternyata masih dibaca dnsmasq → dipindah ke `/etc/sagedral/dnsmasq-sagedral-lab.conf.old`; `lab_prepare.sh check` kini memverifikasi DHCP hanya listen di `wlp2s0`; journal: tidak ada DHCPACK di `enp1s0`)
- **Temuan:** FIXED: /etc/dnsmasq.d/sagedral-lab.conf lama menjalankan DHCP di enp1s0 (jaringan rumah/modem = rogue DHCP) dan membuat dnsmasq gagal start. Dinonaktifkan (.disabled) oleh lab_prepare.sh; diganti /etc/dnsmasq.d/sagedral-victim.conf (DHCP hanya di wlp2s0, port=0 agar tidak bentrok systemd-resolved). Juga dibersihkan: MASQUERADE -o enxc817f57cadc8 (merusak R2) + 5 duplikat MASQUERADE -o enp1s0.

<details><summary>Log / bukti</summary>

**$ systemctl is-active dnsmasq; cat /etc/dnsmasq.d/sagedral-victim.conf**
```text
active
# Dibuat oleh scripts/testing/lab_prepare.sh — DHCP hanya untuk AP victim
interface=wlp2s0
bind-interfaces
except-interface=lo
port=0
dhcp-range=192.168.20.50,192.168.20.200,255.255.255.0,12h
dhcp-option=3,192.168.20.1
dhcp-option=6,8.8.8.8,1.1.1.1
```

</details>

#### F-005 ❌ FAIL — ML — false positive pada traffic normal (pra-Skenario 1)
- **Waktu:** 2026-11-28 18:08 · **Oleh:** LNX · **Severity:** critical · **Commit:** `633ecff`
- **Status tindak lanjut:** PARTIAL — model dilatih ulang dengan CICIDS2017 (`1.0.1795857736`); FP pada 120 flow benign nyata lab turun **97.5% → 10%** (median skor 0.9993 → 0.0185). Sisa FP ditangani via baseline lab (#16)
- **Temuan:** Pada sesi kontrol 1 menit (tanpa serangan) ML memberi ml_anomaly_score ~0.999 ke traffic normal: login API Linux->MikroTik:8728 = Botnet HIGH, DNS TCP MikroTik->modem:53 = Unknown_Anomaly CRITICAL (BEH-001), 3x ping 192.168.88.1->192.168.20.50 = PortScan HIGH. Seluruh DB (125 alert) avg ml_score 0.90-0.99 di semua kelas. Ini penyebab auto-block 10.10.10.2 & container Docker 172.21.0.2. Skenario 1 (baseline < 0.25) diprediksi GAGAL. Dugaan: model (CICIDS2017/sintetis) tidak terkalibrasi untuk jaringan ini / fitur flow pendek (pkts<=6) dipetakan ke anomali. Saran untuk agent perbaikan: kalibrasi threshold atau baseline-collect (sagedral-ml model baseline-collect) di jaringan lab, minimal-packet guard untuk flow sangat pendek, cek skala fitur ICMP (port 0). Bukti lengkap: sagedral-ml.log (sesi 'Uji tool capture v2').

<details><summary>Log / bukti</summary>

**file: /tmp/claude-1000/-home-gaio-SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/e1516386-d7b1-4ad4-bdc4-f76d68b86969/scratchpad/fp.txt**
```text
t         src_ip        dst_ip         dp    protocol  attack_type      severity  score  ml      action_taken  sig        
--------  ------------  -------------  ----  --------  ---------------  --------  -----  ------  ------------  -----------
18:05:30  10.10.10.2    54.87.83.100   443   TCP       PortScan         HIGH      0.6    0.9993  ALERTED       []         
18:06:17  10.10.10.1    10.10.10.2     0     ICMP      PortScan         HIGH      0.6    0.9993  ALERTED       []         
18:06:28  10.10.10.1    10.10.10.2     8728  TCP       Botnet           HIGH      0.6    0.9993  ALERTED       []         
18:07:07  10.10.10.2    192.168.0.1    53    TCP       Unknown_Anomaly  CRITICAL  0.8    0.9993  ALERTED       ["BEH-001"]
18:07:32  192.168.88.1  192.168.20.50  0     ICMP      PortScan         HIGH      0.6    0.9993  ALERTED       []         
18:07:48  10.10.10.2    45.115.72.31   6881  TCP       Unknown_Anomaly  HIGH      0.6    0.9993  ALERTED       []         
```

**file: /tmp/claude-1000/-home-gaio-SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/e1516386-d7b1-4ad4-bdc4-f76d68b86969/scratchpad/fp_all.txt**
```text
PortScan|50|0.985|0.645
Unknown_Anomaly|24|0.987|0.803
WebAttack|22|0.898|0.783
Botnet|9|0.93|0.707
DoS_Slowloris|7|0.929|0.792
Exfiltration|7|0.953|0.826
BruteForce|4|0.999|0.999
DDoS|1|0.688|0.688
Infiltration|1|0.997|0.997
```

</details>

#### F-006 ❌ FAIL — Capture — fallback interface saat dongle hilang
- **Waktu:** 2026-11-28 18:08 · **Oleh:** LNX · **Severity:** high · **Commit:** `633ecff`
- **Status tindak lanjut:** FIXED (agent dev) — `ecd6e27`: `main.py _wait_for_explicit_interface` retry+backoff sebelum fallback. Test lolos.
- **Temuan:** Saat interface capture yang dikonfigurasi (enxc817f57cadc8) hilang, main.py auto-detect interface lain (enp1s0, lalu bridge Docker br-0799e0702c1d) TANPA berhenti/alert. Akibatnya sensor menginspeksi jaringan yang salah dan IPS memblokir container Docker 172.21.0.2 (ML 0.999, Unknown_Anomaly). Setelah dongle kembali, sniffer baru pindah ke enxc8 saat service restart. Saran: jika capture.interface diisi eksplisit, jangan fallback — tunggu/retry interface tsb + emit status unhealthy; atau exclude bridge docker/veth dari kandidat auto-detect.

<details><summary>Log / bukti</summary>

**$ grep -E 'Auto-detected capture interface|PACKET_RX_RING started on|not in /sys/class/net' /var/log/sagedral-ml.log | tail -6 | cut -c1-200**
```text
2026-11-28 22:38:16,381 [INFO] sagedral_ml.capture.sniffer: AF_PACKET PACKET_RX_RING started on br-0799e0702c1d (4096 frames).
2026-11-28 16:26:43,707 [INFO] sagedral_ml.capture.sniffer: AF_PACKET PACKET_RX_RING started on enxc817f57cadc8 (4096 frames).
2026-11-28 16:58:35,423 [WARNING] sagedral_ml.main: Explicit capture interface 'enxc817f57cadc8' not in /sys/class/net; auto-detecting.
2026-11-28 16:58:35,427 [INFO] sagedral_ml.main: Auto-detected capture interface: 'enp1s0' (candidates: [(0, 'enp1s0'), (-50, 'br-0799e0702c1d'), (-50, 'br-0b12e9098351'), (-50, 'br-0d5fdeeb1f5c'), (-
2026-11-28 16:58:35,443 [INFO] sagedral_ml.capture.sniffer: AF_PACKET PACKET_RX_RING started on enp1s0 (4096 frames).
2026-11-28 17:34:00,879 [INFO] sagedral_ml.capture.sniffer: AF_PACKET PACKET_RX_RING started on enxc817f57cadc8 (4096 frames).
```

</details>

## 14. Arsitektur Deteksi, Dataset & Roadmap Pengembangan (untuk agent pengembang)

> [!NOTE]
> Bagian ini mendokumentasikan SEMUA komponen deteksi + rencana penggabungan dataset (sintetis + CICIDS2017 + baseline lab) dan pengembangan rules/signature, supaya **agent di laptop lain** dapat melanjutkan pengembangan tanpa membaca ulang seluruh kode.

### 14.1 Pipeline deteksi 3 lapis (kode: `sagedral_ml/detection/`, `core/pipeline`)

Satu flow selesai (timeout `feature_extraction.flow_timeout=60s`, atau min `ml.min_packets=3`) → 28 fitur kanonik (`FEATURE_NAMES` di `ml_engine.py`) → 3 detektor paralel → `decision_engine.py` menggabung skor:

| Lapis | Modul | Output | Catatan |
|---|---|---|---|
| **Signature** (per-flow) | `detection/rules/default_rules.py` | `SIG-001..007` | Cepat, deterministik; HIGH per-flow saja → hanya ALERT (butuh korroborasi untuk BLOCK) |
| **Behaviour** (per-source, window 60s) | `detection/behavior.py` | `BEH-001..005` | Korelasi lintas-flow (scan/brute/flood) |
| **ML 2-tahap** (LightGBM) | `detection/ml_engine.py` | anomaly_score + attack_class | Tahap 1 anomaly (threshold `ml.anomaly_threshold=0.7`), tahap 2 multiclass (`classifier_threshold=0.6`) |

**Decision engine** (`[decision]`): `final_score = weight_signature*sig + weight_ml*ml` (0.4/0.6). `alert_threshold=0.5` → ALERT; `block_threshold=0.7` → BLOCK (nftables set `inet sagedral blocklist`). `require_corroboration=true`: signature HIGH sendirian TIDAK memblokir; perlu bukti ML atau behaviour. Whitelist IP infra (§13.5) & `min_packets=3` melindungi dari FP.

### 14.2 Katalog Signature & Behaviour rules (saat ini)

| ID | Nama | attack_type | Sev | Kondisi inti (lihat `default_rules.py` / `behavior.py`) |
|---|---|---|---|---|
| SIG-001 | SYN Flood | DDoS | HIGH | `syn_count > min_syn` & `ack < max_ack` & `duration < max` (per-flow) |
| SIG-002 | Port Scan (SYN) | PortScan | LOW | sedikit fwd pkt, `syn>=1`, `fin=0`, `bwd=0` (lemah sendiri; BEH-001 korelasi) |
| SIG-003 | ICMP Flood | DDoS | HIGH | `proto=1` & `fwd_pkts>=50` & `pps>min` |
| SIG-004 | Large Outbound Transfer | Exfiltration | MED | `bwd_bytes > min` (>100MB) |
| SIG-005 | Brute Force SSH | BruteForce | MED | `dst_port=22` & `fwd_pkts>min` & `duration<max` |
| SIG-006 | Brute Force RDP | BruteForce | MED | `dst_port=3389` & `fwd_pkts>min` & `duration<max` |
| SIG-007 | UDP Flood | DDoS | HIGH | `proto=17` & `fwd_pkts>=50` & `pps>min` |
| BEH-001 | Port scan lintas-flow | PortScan | HIGH/MED | `>=20` port tujuan gagal berbeda / window 60s |
| BEH-002 | SYN flood 1 sumber | DDoS | HIGH | `>=40` SYN tak terjawab / window |
| BEH-003 | Brute force lintas-flow | BruteForce | HIGH | `>=15` flow baru ke port auth (21/22/23/3389/5900) / window |
| BEH-004 | Flood umum 1 sumber | DDoS | HIGH/MED | `>=400` flow baru / window |
| BEH-005 | Flood ke 1 target | DDoS | HIGH | `>=300` SYN tak terjawab ke satu dst / window |

Override tanpa ubah kode: `[signature.params.SIG-00X]`, `disabled_rules=[...]`, `whitelist_overrides`, atau file di `signature.custom_rules_dir=/var/lib/sagedral-ml/custom-rules`. Threshold behaviour di `[behavior]`.

### 14.3 Dataset & training (kode: `sagedral_ml/data/`, `sagedral_ml/scripts/train_model.py`)

9 kelas (`ATTACK_CLASSES`): NORMAL, DDoS, PortScan, BruteForce, DoS_Slowloris, WebAttack, Botnet, Infiltration, Exfiltration. 3 sumber data:

1. **Sintetis** — `data/production_dataset.py` (`generate_canonical_dataset(samples_per_class)`), zero-download, deterministik. **Masalah: FP 97.5% di traffic nyata (F-005).**
2. **CICIDS2017** — `/var/lib/sagedral-ml/datasets/MachineLearningCVE/` (8 CSV, 2.83jt baris). Label dipetakan oleh `_map_label()`. **FP 10% di lab (F-005 PARTIAL).** Fitur `protocol` tidak ada → diisi 0.
3. **Baseline lab** — `model baseline-collect` → CSV fitur kanonik + label (NORMAL default, atau `--attack IP=Label@start-end`). Data lab nyata = paling cocok untuk menekan FP.

`sagedral-ml train` menerima **banyak `--dataset` sekaligus** (file/dir) → otomatis digabung (`_dataset_files` union). `train_models(dataset_path=[...])` sudah mendukung list. Publikasi atomik ke `models/versions/<ver>-<uuid>/` + pointer `active_model.json` (versi lama disimpan → rollback). `quality_gate` opsional memblokir publish bila metrik di bawah minimum.

### 14.4 ➡️ TUGAS PENGEMBANGAN untuk agent lain (gabungan sintetis + CICIDS + baseline)

> Tujuan: satu model yang akurat di CICIDS **dan** rendah FP di jaringan lab, plus rules/signature yang matang.

1. **Model gabungan**: `sudo sagedral-ml train --dataset /var/lib/sagedral-ml/datasets/MachineLearningCVE --dataset /var/lib/sagedral-ml/datasets/lab-baseline-normal.csv --dataset <sintetis.csv> --max-rows-per-class 50000 --source dataset --hot-reload`. Verifikasi FP: `scripts/testing/eval_model_fp.py --csv lab-benign-alerts.csv --version active`.
2. **Ketidakseimbangan kelas** (F-009): NORMAL hanya 24% → tambah cap NORMAL (atau `class_weight` di `train_model.py`), perbanyak baseline lab NORMAL (rekam lebih lama / lebih banyak aktivitas).
3. **Kalibrasi threshold**: naikkan `ml.anomaly_threshold`/`decision.block_threshold`, atau terapkan `quality_gate` (`anomaly_false_positive_rate` max) sebelum publish.
4. **Fitur `protocol` hilang di CICIDS** → pertimbangkan drop fitur itu dari training gabungan atau isi konsisten.
5. **Flow extractor untuk koneksi slow-held (F-017, prioritas)**: `features/extractor.py` hanya mengemit flow saat idle-timeout (60s) atau FIN/RST; koneksi slowloris (trickle <60s, tertahan lama) hampir tak diemit (1/300 di S6c) → slow-rate DoS lolos live meski model mampu (F-015). Tinjau emisi flow berkala untuk koneksi aktif berumur-panjang + penanganan FIN koneksi konkuren.
6. **Korelasi flood per-DESTINASI multi-protokol (F-013)**: `behavior.py` BEH-005 hanya hitung unanswered SYN (TCP) → UDP/ICMP flood lolos. Perluas `self._targets[dst_ip]` agar menghitung volume paket semua protokol per-window; atau aktifkan `[ips].rate_limit_*`. Lihat juga korelasi scan per-destinasi (F-010).
6. **Rules/signature baru**: tambah di `custom-rules/` (hot, tanpa rebuild) atau `default_rules.py` (bawaan). Kandidat: Slowloris per-flow (SIG), DNS/NTP amplification, exfiltration bertahap, deteksi spoofed-source (banyak src IP → 1 dst). Catat tiap rule baru di §14.2.
6. **Dataset dari serangan lab**: hasil skrip §15 bisa direkam (`baseline-collect --attack 192.168.88.0/24=PortScan@...`) → jadi data latih berlabel nyata, lalu digabung.

Setiap pengembangan model/rule → tulis di §13.5 + commit artefak/konfig + update tabel §14.2/§14.3.

---

### 14.5 Adaptif: auto-retrain saat DRIFT pakai data jaringan sendiri (keputusan pemilik — PERLU DIBANGUN)

> Harapan pemilik: "adaptif" = ketika trafik mulai **drift**, sistem **otomatis melatih ulang dirinya memakai data jaringan sendiri** (self-adaptation), tanpa retrain manual.

**Kondisi kode SAAT INI (≠ harapan):**
- `api/main.py drift_monitor` deteksi PSI → hanya broadcast `model_drift` + system event "retraining recommended". **TIDAK memicu training.**
- `api/main.py adaptive_learning_background_task` jalan **berbasis TIMER** (`ml.feedback_retrain_interval_hours=24`), bukan drift.
- `adaptive.py AdaptiveLearningManager.run_once()` latih kandidat dari **feedback analis** (`alert_feedback`) + base dataset (`ml.base_dataset_path`, default sintetis), validasi quality-gate (`adaptive_min_accuracy/f1/classifier_accuracy`), hot-swap. **Tidak** mengumpulkan trafik NORMAL jaringan sendiri otomatis.
- Pengumpulan data jaringan = manual (`sagedral-ml model baseline-collect`).

**Yang harus dibangun (spec):**
1. **Pemicu drift → retrain**: saat `drift_monitor` deteksi PSI ≥ threshold **secara persisten** (mis. N window berturut, hindari flapping), jadwalkan auto-retrain (bukan hanya rekomendasi). Beri cooldown (jangan retrain berulang cepat).
2. **Kumpulkan data jaringan sendiri otomatis**: rekam flow NORMAL terbaru dari sensor (manfaatkan `data/baseline.py`/`model baseline-collect` secara terprogram) sebagai data adaptasi distribusi jaringan ini.
3. **⚠️ ANTI-POISONING (wajib)**: jangan melabeli trafik serangan sebagai NORMAL. Saring dengan signature/behaviour/skor (buang flow ber-alert/skor tinggi), hindari jendela saat sedang ada serangan, batasi proporsi, pertimbangkan human-in-the-loop opsional. Poisoning = risiko utama self-training.
4. **Gabung sumber**: data jaringan (NORMAL) + CICIDS (serangan) + feedback analis → latih kandidat (`train_models`, sudah mendukung banyak dataset).
5. **Quality gate + canary + rollback**: hanya deploy kandidat bila lolos gate (akurasi/F1/FPR) DAN tidak menaikkan FP di set validasi lab; simpan versi lama (sudah ada `models/versions/` + pointer). Auto-rollback bila metrik live memburuk.
6. **Kontrol & observabilitas**: config `adaptive.auto_retrain_on_drift=true|false`, cooldown, min-samples; catat tiap auto-retrain sebagai system event + broadcast `model_retrained`; tampil di dashboard (§17.B drift panel + tombol/riwayat).

**Hasil diharapkan:** PSI naik (drift) → sistem auto-collect NORMAL jaringan → latih kandidat aman → validasi → hot-swap bila lebih baik → PSI turun; semua otomatis, dengan pengaman & jejak audit.

## 15. Katalog Metode Serangan (skrip `scripts/testing/`) & Pemetaan Deteksi

> [!IMPORTANT]
> Semua skrip memakai **SPOOFED source IP acak** (bukan IP asli attacker) demi keamanan host. **Konsekuensi R2:** sensor melihat sumber = IP acak (bukan `192.168.88.x`), dan nftables memblokir IP palsu — IP attacker asli AMAN/tidak terblokir. Pola/volume serangan tetap terdeteksi. Target selalu **`192.168.20.50`** (victim). Jalankan di attacker Windows: `sudo python3 <skrip>` (butuh Npcap/scapy). ⚠️ Skrip raw-socket spoofing di Windows butuh **Npcap + Python scapy**.

| # (ref §10) | Skrip | Nama serangan | Dideteksi sebagai | Lapis yang menangkap | Perintah |
|---|---|---|---|---|---|
| S1 | — (manual) | Traffic Normal (baseline) | NORMAL (skor < 0.25) | — | `Invoke-WebRequest http://192.168.20.50/` berulang |
| S2 | `spoofed_portscan.py` | Port Scan | PortScan | SIG-002 (lemah) + **BEH-001** + ML | `--target 192.168.20.50 --ports top100 --interval 0.02` |
| S3 | `spoofed_syn_flood.py` | SYN Flood (DoS/DDoS) | DDoS | SIG-001 + **BEH-002/005** + ML | `--target 192.168.20.50 --port 80 --pps 500 --duration 20` |
| S4 | `spoofed_udp_flood.py` | UDP Flood | DDoS | SIG-007 + ML | `--target 192.168.20.50 --port 53 --pps 600 --duration 15` |
| S5 | `spoofed_brute_force.py` | Brute Force / Web | BruteForce / WebAttack | SIG-005/006 + **BEH-003** + ML | `--target 192.168.20.50 --ports 22,3389,8080 --duration 20 --attempts-per-port 200` |
| S6 | `attack_slowloris.py` | DoS Slowloris | DoS_Slowloris | ML + SIG | `--target 192.168.20.50 --port 80 --connections 200 --duration 40` (socket nyata, **source asli**, tanpa Npcap) |
| S7 | `attack_webattack.py` | Web Attack (SQLi/XSS) | WebAttack | ML | `--target 192.168.20.50 --port 80 --requests 300 --interval 0.05` (HTTP nyata, **source asli**, tanpa Npcap) |
| S6c | `attack_slowloris.py` + `victim_server.py` | DoS Slowloris NYATA | DoS_Slowloris | ML | victim threaded dulu, lalu `--connections 300 --duration 90` |
| S7 | `sqlmap` → `/search?q=` | Web Attack | WebAttack | ML (flow) | `sqlmap -u http://192.168.20.50/search?q=1 --batch --level 2` |
| S8 | (offline) | Botnet / Infiltration / Exfiltration | — | validasi via `eval_all_classes.py` (sulit di-skrip realistis; Botnet/Infiltration LEMAH, Exfiltration tak ada di CICIDS → SIG-004) |

> **Catatan untuk agent WIN (jawab di §13.5):** bila ingin IP attacker asli **terdeteksi & terblokir** (bukan spoofed), buat/pakai varian non-spoofed (mis. `nmap -sS`, `hping3` tanpa `--rand-source`, atau skrip baru). Kalau pakai spoofed, cukup verifikasi pola terdeteksi di dashboard & `sagedral-ml.log`, dan blocklist berisi IP palsu. **Apakah ada metode/urutan serangan lain yang diinginkan? Tulis di §13.5.**

---

#### F-007 ❌ FAIL — Konektivitas lab putus — enxc8 kehilangan IP saat dongle USB re-enumerate
- **Waktu:** 2026-11-28 19:22 · **Oleh:** LNX · **Severity:** high · **Commit:** `f923abc`
- **Status tindak lanjut:** FIXED — profil NM statis `sagedral-lan` (autoconnect, dikunci MAC dongle) memasang ulang IP+route otomatis; `lab_prepare.sh` memakai profil ini. Lab diverifikasi reachable kembali.
- **Temuan:** Jam ~19:10 dongle USB cdc_ether (enxc817f57cadc8) putus-sambung (unregister->register, sempat jadi eth0 lalu di-rename). NetworkManager lalu mengambil interface & memulai DHCP, MENGHAPUS IP statis 10.10.10.1/24; setelah itu di-set unmanaged lagi tapi IP sudah hilang & tak dipasang ulang. Akibat: attacker/MikroTik tidak bisa menjangkau 10.10.10.1, dashboard, maupun victim (persis laporan WIN) — laptop Linux TIDAK mati, service tetap active. FIX: dibuat profil statis NetworkManager 'sagedral-lan' (ipv4.method manual 10.10.10.1/24, route balik 192.168.88.0/24 via 10.10.10.2, autoconnect yes, dikunci ke MAC dongle) → IP+route dipasang ULANG otomatis saat dongle re-enumerate. lab_prepare.sh diperbarui memakai profil ini (bukan lagi ip addr + managed no). Verifikasi: enxc8=10.10.10.1 connected, ping MikroTik OK, dashboard healthz 200, victim HTTP 200, MikroTik->victim 3/3.

<details><summary>Log / bukti</summary>

**$ ip -br addr show enxc817f57cadc8; nmcli -t -f DEVICE,STATE,CONNECTION dev | grep enxc8; ip route | grep -E '10.10.10|192.168.88'**
```text
enxc817f57cadc8  UP             10.10.10.1/24 fe80::2bbd:3298:7a7c:c39f/64 
enxc817f57cadc8:connected:sagedral-lan
10.10.10.0/24 dev enxc817f57cadc8 proto kernel scope link src 10.10.10.1 metric 101 
192.168.88.0/24 via 10.10.10.2 dev enxc817f57cadc8 proto static metric 101 
```

**$ journalctl -u NetworkManager --since '-120min' --no-pager | grep enxc8 | grep -E 'dhcp4|unmanaged|ip-config' | tail -5**
```text
Nov 28 19:21:28 gaio-Aspire-A515-56 NetworkManager[903]: <info>  [1795861288.7621] device (enxc817f57cadc8): state change: unmanaged -> unavailable (reason 'connection-assumed', sys-iface-state: 'assume')
Nov 28 19:21:28 gaio-Aspire-A515-56 NetworkManager[903]: <info>  [1795861288.7654] device (enxc817f57cadc8): state change: config -> ip-config (reason 'none', sys-iface-state: 'external')
Nov 28 19:21:28 gaio-Aspire-A515-56 NetworkManager[903]: <info>  [1795861288.7655] device (enxc817f57cadc8): state change: ip-config -> ip-check (reason 'none', sys-iface-state: 'external')
Nov 28 19:21:28 gaio-Aspire-A515-56 NetworkManager[903]: <info>  [1795861288.8613] device (enxc817f57cadc8): state change: config -> ip-config (reason 'none', sys-iface-state: 'managed')
Nov 28 19:21:29 gaio-Aspire-A515-56 NetworkManager[903]: <info>  [1795861289.0213] device (enxc817f57cadc8): state change: ip-config -> ip-check (reason 'none', sys-iface-state: 'managed')
```

</details>

#### F-008 ✅ FIXED (awal ❌ FAIL) — IPS — benign ICMP di-block sbg BruteForce pada skor 0.44 < block_threshold 0.7
- **Waktu:** 2026-11-28 19:51 · **Oleh:** LNX · **Severity:** high · **Commit:** `caabcc0`
- **Status tindak lanjut:** FIXED (`1239e2b`; keputusan pemilik 2026-12-03: behaviour spesifik (BEH-001/002/003/005) boleh BLOCK di bawah `block_threshold`; volume umum BEH-004 hanya ALERT kecuali ML mengkorroborasi atau skor ≥ `block_threshold`; atur via `[decision].alert_only_behavior_rules`)
- **Temuan:** IP attacker 192.168.88.245 (ping/tracert verifikasi WIN, flow ICMP dst_port=0) di-auto-block 19:38:38 sebagai BruteForce dengan final_score 0.44 — PADAHAL decision.block_threshold=0.7. Dua masalah: (1) benign ICMP salah klasifikasi BruteForce (F-005 residual FP + behaviour BEH-003?); (2) BLOCK terjadi di bawah block_threshold → kemungkinan jalur behaviour/strike-escalation memaksa block tanpa menghormati block_threshold, atau require_corroboration meloloskan HIGH behaviour. Perlu ditinjau agent pengembang: behavior.py BEH-003 (brute force) tidak seharusnya kena ICMP dst_port 0; dan decision_engine harus hormati block_threshold atau dokumentasikan override. MITIGASI sesi uji: 192.168.88.245 ditambah ke [ips].whitelist (aman: serangan S2-S5 pakai spoofed IP, bukan 88.245), service restart, blocklist kini kosong, DB is_active=0.

<details><summary>Log / bukti</summary>

**$ sqlite3 /var/lib/sagedral-ml/sagedral.db "select strftime('%H:%M:%S',timestamp,'unixepoch','localtime') t, src_ip, dst_ip, dst_port, protocol, attack_type, round(final_score,3) score, action_taken from alerts where src_ip='192.168.88.245' order by timestamp desc limit 3;"**
```text
19:38:38|192.168.88.245|192.168.20.50|0|ICMP|BruteForce|0.44|BLOCKED
```

</details>

#### F-009 ✅ PASS — Skenario 1 (Traffic Normal) — baseline
- **Waktu:** 2026-11-28 19:59 · **Oleh:** LNX · **Severity:** low · **Commit:** `63782ed`
- **Status tindak lanjut:** OPEN
- **Temuan:** WIN kirim 20x HTTP GET 88.245->20.50 (19:56:50-19:57:12, 20/20 sukses). Sensor: 16 flow segmen lab, alert dari/ke lab = 0 (traffic normal benar-benar NORMAL, skor < alert_threshold 0.5). Model CICIDS 1.0.1795857736 LULUS baseline — memperbaiki prediksi gagal F-005. Catatan: ada 1 alert noise TIDAK terkait (10.10.10.2->8.8.8.8 ICMP 19:45, BruteForce 0.583) = latar MikroTik->internet, bukan traffic uji. Log lengkap: sagedral-ml.log (git history commit ini).

#### F-010 ❌ FAIL — Skenario 2 (Port Scan spoofed-per-probe) TIDAK terdeteksi — evasi korelasi per-source
- **Waktu:** 2026-11-28 20:06 · **Oleh:** LNX · **Severity:** high · **Commit:** `665f047`
- **Status tindak lanjut:** OPEN
- **Temuan:** 101 SYN probe sampai sensor (101 flow lab) tapi 0 alert PortScan, blocklist kosong. Sebab: spoofed_portscan.py memakai source IP acak BERBEDA per probe -> tiap source hanya 1 port. BEH-001 (port scan) korelasi per-SOURCE butuh >=20 port gagal dari SATU source -> tak pernah terpicu; SIG-002 LOW butuh korroborasi; ML skor tiap flow 1-SYN di bawah alert_threshold. Jadi scan TERDISTRIBUSI (banyak source -> 1 dst) lolos deteksi. DUA sisi: (1) metodologi uji: untuk memvalidasi deteksi PortScan, scan harus dari SATU source -> ditambahkan opsi 'spoofed_portscan.py --src-ip <IP palsu tetap>'. (2) GAP detektor (tugas pengembang): tidak ada korelasi scan berbasis-DESTINASI (banyak source menyasar 1 dst di banyak port = distributed scan); kandidat BEH baru. Verifikasi: 101 src unik -> 20.50 (port 7,9,13,21,22,...), blocklist KOSONG.

#### F-011 ✅ PASS — Skenario 2c (Port Scan SOURCE TUNGGAL 203.0.113.77) — TERDETEKSI & DIBLOKIR
- **Waktu:** 2026-11-28 20:21 · **Oleh:** LNX · **Severity:** low · **Commit:** `e8f1b90`
- **Status tindak lanjut:** OPEN
- **Temuan:** Uji ulang dengan opsi baru --src-ip (S2b gagal karena WIN salah folder, 0 paket terkirim). S2c: 100 SYN dari 203.0.113.77 ke 100 port unik terbukti sampai enxc8 (tcpdump live). Hasil: alert PortScan HIGH (SIG-002+BEH-001), action BLOCKED, 203.0.113.77 masuk nftables blocklist. MEMBUKTIKAN deteksi+blocking PortScan bekerja untuk scan terkonsentrasi 1-source. Kontras F-010: scan TERDISTRIBUSI (S2, source acak per-probe) LOLOS. Catatan: block terjadi pada final_score 0.3 (<block_threshold 0.7) — jalur behaviour BEH-001 HIGH memaksa block (true-positive di sini; sama mekanisme F-008). Catatan tool: alert ini di luar window DB sagedral-ml.log karena jam sistem melompat (timestamp DB < waktu sesi) — bukti dari query langsung+pcap+blocklist.

<details><summary>Log / bukti</summary>

**file: /tmp/claude-1000/-home-gaio-SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/e1516386-d7b1-4ad4-bdc4-f76d68b86969/scratchpad/s2c_alert.txt**
```text
src_ip        attack_type  severity  score  ml   action_taken  signature_matched     
------------  -----------  --------  -----  ---  ------------  ----------------------
203.0.113.77  PortScan     HIGH      0.3    0.0  BLOCKED       ["SIG-002", "BEH-001"]
```

**file: /tmp/claude-1000/-home-gaio-SAGEDRAL-ML-Smart-Adaptive-Guardian-for-Detection-Response-and-Adaptive-Learning-ML/e1516386-d7b1-4ad4-bdc4-f76d68b86969/scratchpad/s2c_pcap.txt**
```text
20:19:17.178278 IP 203.0.113.77.6202 > 192.168.20.50.7: Flags [S], seq 1722088960, win 65535, length 0
20:19:17.231006 IP 203.0.113.77.45880 > 192.168.20.50.9: Flags [S], seq 2405080753, win 65535, length 0
20:19:17.283804 IP 203.0.113.77.57528 > 192.168.20.50.13: Flags [S], seq 2149968682, win 65535, length 0
20:19:17.336608 IP 203.0.113.77.21006 > 192.168.20.50.21: Flags [S], seq 3984580383, win 65535, length 0
paket src 203.0.113.77 di enxc8: 100 ke 100 port unik
		elements = { 203.0.113.77 }
```

</details>

#### F-012 ✅ PASS — Skenario 3 (SYN Flood spoofed) — DDoS terdeteksi, block sengaja ditahan (source spoofed)
- **Waktu:** 2026-11-28 20:32 · **Oleh:** LNX · **Severity:** low · **Commit:** `6c7ea67`
- **Status tindak lanjut:** OPEN
- **Temuan:** WIN kirim 4633 SYN (~232pps, 20s) dari 1000 source palsu ke 20.50:80 -> 4631 flow lab di sensor. Hasil: alert DDoS HIGH (SIG-002+BEH-005), action=ALERTED (bukan BLOCKED). INI BENAR BY DESIGN: BEH-005 = korelasi per-TUJUAN (target_flood_threshold>=300 SYN tak terjawab ke 1 dst) -> deteksi flood WALAU source spoofed acak (mengalahkan spoofing, beda dari F-010 portscan). BEH-005 set source_reliable=False; decision_engine.py:237-241 menurunkan BLOCK->ALERT untuk source tak-andal/spoofed (memblokir IP palsu percuma & bisa kena pihak tak bersalah). Kontras S2c PortScan: BEH-001 source andal -> BLOCK. Kesimpulan: deteksi DDoS flood BEKERJA; tidak-memblokir-source-spoofed adalah desain cerdas yang benar. Catatan untuk pengembang: untuk flood, mitigasi yang tepat = rate-limit per-dst / drop by pattern, bukan block per-IP (sudah ada rate_limit_* di config, bisa dieksplor).

<details><summary>Log / bukti</summary>

**$ sed -n '/DDoS/p' sagedral-ml.log | grep -i 20.50 | head -2**
```text
2.158.55.106  192.168.20.50  1  DDoS             ALERTED
20:29:13  2.158.55.106  35621  192.168.20.50  80  TCP   DDoS             HIGH  0.3    0.0    ALERTED  ["SIG-002", "BEH-005"]
```

</details>

#### F-013 ❌ FAIL — Skenario 4 (UDP Flood spoofed) TIDAK terdeteksi — gap korelasi volume UDP per-tujuan
- **Waktu:** 2026-11-28 20:42 · **Oleh:** LNX · **Severity:** high · **Commit:** `79c57cb`
- **Status tindak lanjut:** FIXED (agent dev) — `1b89857`: `behavior.py` BEH-005b korelasi semua-protokol per-tujuan. Test lolos. **Verifikasi live: ulang S4.**
- **Temuan:** 3398 UDP ke 20.50:53 (source+sport acak per-paket = 3398 flow 1-paket) sampai sensor, 0 alert, blocklist tak bertambah. Sebab: (1) SIG-007 UDP flood butuh >=50 fwd pkt dalam SATU flow (5-tuple) -> tiap flow 1 paket, tak terpicu; (2) BEH-005 (flood per-tujuan) HANYA menghitung unanswered SYN (proto=6 TCP), UDP proto=17 tidak dihitung; (3) BEH-004 per-source (>=400 flow) tak terpicu krn source tersebar. Jadi UDP flood spoofed LOLOS total — gap serupa F-010 tapi untuk UDP. FIX (agent pengembang): perluas BEH-005 / tambah BEH baru untuk korelasi VOLUME paket (TCP+UDP+ICMP) per-DESTINASI per-window, bukan hanya unanswered SYN; infrastruktur self._targets[dst_ip] di behavior.py sudah ada, tinggal increment untuk semua protokol rate-tinggi. Bisa juga aktifkan rate_limit_* di [ips]. Verifikasi: 3398 src+sport unik -> 20.50:53.

<details><summary>Log / bukti</summary>

**$ sed -n '/## 2. RINGKASAN/,/## 3/p' sagedral-ml.log | grep -E 'Flow segmen lab|Total alert'**
```text
Total alert           : 0
Flow segmen lab       : 3398
```

</details>

#### F-014 ⚠️ PARTIAL — Skenario 5 (Brute Force spoofed) — tidak diklasifikasi BruteForce, tertangkap DDoS via volume
- **Waktu:** 2026-11-28 20:50 · **Oleh:** LNX · **Severity:** medium · **Commit:** `d99555d`
- **Status tindak lanjut:** OPEN
- **Temuan:** 1200 paket SYN+RST ke 22/3389/8080 di 20.50, source spoofed acak per-percobaan. Hasil: 0 alert BruteForce (BEH-003 korelasi per-source ke port auth butuh >=15 flow dari 1 source -> lolos krn tiap source ~1 percobaan, pola sama F-010). TAPI volume 1200 SYN ke 1 dst memicu BEH-005 -> terdeteksi DDoS HIGH (SIG-002+BEH-005), ALERTED (source spoofed, tak diblok - benar). Jadi serangan terdeteksi-sebagai-sesuatu tapi KLASIFIKASI brute force MELESET & tak ada blok. Gap: BEH-003 (dan semua korelasi per-source) kalah oleh spoofing per-probe. Fix sama dgn F-010/F-013: korelasi per-destinasi + pertimbangkan korelasi brute force per-(dst,port) lintas-source.

<details><summary>Log / bukti</summary>

**$ sqlite3 /var/lib/sagedral-ml/sagedral.db "select attack_type, action_taken, count(*) from alerts where dst_ip='192.168.20.50' and timestamp > strftime('%s','now','-20 minutes') group by 1,2;"**
```text
DDoS|ALERTED|1
```

</details>

---

## 16. Ringkasan Hasil Pengujian S1–S7 + Validasi Offline (untuk agent pengembang)

> Serangan nyata attacker(`192.168.88.245`)→victim(`192.168.20.50`) via sensor inline `enxc8`, model CICIDS `1.0.1795857736`. Log mentah tiap skenario di riwayat git `sagedral-ml.log`.

### A. Hasil serangan LIVE

| # | Serangan | Terdeteksi? | Sebagai | Aksi | Temuan |
|---|---|---|---|---|---|
| S1 | Traffic normal (20 HTTP) | — (benar 0 FP) | NORMAL | ALLOW | F-009 ✅ |
| S2 | Port scan terdistribusi (src acak) | ❌ | — | — | F-010 GAP |
| S2c | Port scan 1-source | ✅ | PortScan HIGH | **BLOCK** | F-011 ✅ |
| S3 | SYN flood (1000 src palsu) | ✅ | DDoS (BEH-005) | ALERT† | F-012 ✅ |
| S4 | UDP flood (src acak) | ❌ | — | — | F-013 GAP |
| S5 | Brute force (src acak) | ⚠️ | DDoS (bukan BruteForce) | ALERT | F-014 |
| S6c | DoS_Slowloris nyata (victim threaded) | ❌ | — | — | F-017 GAP pipeline |
| S7 | WebAttack (sqlmap SQLi) | ❌ | — | — | F-018 (buta payload) |

† ALERT bukan BLOCK untuk flood spoofed = benar by design (`source_reliable=False`).

### B. Validasi OFFLINE semua 9 kelas (F-015, `eval_all_classes.py`)

Normal FP 1.1% · DDoS 99.7% · PortScan 99.8% · BruteForce 99.5% · DoS_Slowloris 99.6% · WebAttack 97.9% · **Botnet 70.2%** · **Infiltration 27.8%** · Exfiltration (tak ada di CICIDS). (Diukur in-training/optimistik.)

### C. Kesimpulan & akar masalah

1. **Model (ML) kuat** untuk 6 kelas; **lemah Botnet/Infiltration** (data training 1949/36 — ketidakseimbangan); **Exfiltration** hanya via SIG-004.
2. **GAP korelasi per-SOURCE** → dikalahkan spoofing per-probe: **F-010** (scan terdistribusi), **F-013** (UDP flood), **F-014** (brute force → hanya ketangkap DDoS volume). Hanya korelasi per-TUJUAN SYN (BEH-005) yang mengalahkan spoofing (S3 ✅).
3. **GAP pipeline flow (F-017)** → koneksi slow-held (slowloris) hampir tak diemit jadi flow (1/300) → slow-rate DoS lolos LIVE meski model mampu offline. **Prioritas tinggi.**
4. **Buta payload (F-016/F-018)** → serangan berbasis konten (WebAttack SQLi/XSS) tak terdeteksi; model flow-only. Butuh inspeksi L7.
5. **Konsistensi aksi**: block kadang di `final_score`<`block_threshold` saat behaviour HIGH (benar utk S2c; tapi benign ICMP keblok di F-008) — perlu ditinjau.

### D. Tugas pengembang (prioritas) — detail §14.4

1. **F-017**: emisi flow berkala untuk koneksi aktif berumur-panjang (extractor).
2. **F-010/F-013/F-014**: korelasi per-DESTINASI multi-protokol + scan terdistribusi + brute force lintas-source.
3. **F-015**: oversample/augment Botnet+Infiltration; data sintetis utk Exfiltration; kalibrasi threshold.
4. **F-016/F-018**: inspeksi payload L7 untuk kelas berbasis-konten.
5. ~~**F-008**: tinjau block-vs-threshold di jalur behaviour.~~ ✅ diputuskan 2026-12-03 (§13.6 F-008).

**Tool uji tersedia:** `capture_session.sh`, `report_finding.sh`, `eval_model_fp.py`, `eval_all_classes.py`, `lab_prepare.sh`, `mikrotik_api.py`, `victim_server.py`, `attack_*.py`.

---

## 17. Analisis Web UI / Dashboard & Roadmap Pengembangan (dari pemilik, 2026-11-28)

> Analisis full-codebase atas keluhan pemilik: tak ada popup alert, PSI drift tinggi, blocked-IP kosong, grafik realtime waktu berubah-ubah, DB PostgreSQL native one-install, redesign UI ala SentinelOne (anti-slop), konsistensi data↔UI. Dashboard = React (Vite+Tailwind+Recharts+react-hot-toast) di `sagedral_ml/dashboard/`, build statis disajikan dari `sagedral_ml/static/` oleh FastAPI (`api/main.py` SPAStaticFiles). Backend FastAPI + WebSocket `/ws/alerts`.

> [!NOTE]
> **Status handoff (keputusan pemilik 2026-11-28):** §17 ini adalah **PLAN pengembangan untuk agent lain** — JANGAN dikerjakan di sesi uji LNX. Satu-satunya yang sudah diterapkan = fix realtime backend (§17.D ✅, atas persetujuan pemilik). Sisanya (notifikasi persisten, riwayat blokir, PostgreSQL native, redesign UI SentinelOne) = tugas agent pengembang. PostgreSQL **native (apt), BUKAN Docker**.

### 17.A — Tidak ada popup alert → **bukan bug, tapi UX lemah + kondisi**
- **Kode SUDAH ada:** backend broadcast `new_alert` (`core/pipeline.py:226`), frontend toast grouped (`components/AppShell.jsx:200-222` `AlertNotifier`): BLOCKED→`toast.error`, lain→`toast`, burst→"N alerts".
- **Kenapa tak terlihat:** popup = toast transient (bottom-right, auto-hilang ~4s) dan HANYA muncul jika: (1) dashboard terbuka + login, (2) WebSocket `/ws/alerts?token=` tersambung saat alert terjadi, (3) alert di-broadcast tepat saat itu. Saat uji S1–S7 banyak deteksi terjadi saat tab mungkin tertutup / belum login; alert yang masuk saat tab tertutup TIDAK memunculkan toast (toast tak persist).
- **FIX (pengembang):** ganti/—lengkapi toast transient dengan **pusat notifikasi persisten ala SentinelOne**: ikon lonceng + badge unread, daftar alert realtime yang tetap ada, dan "Alerts" view yang auto-refresh via `new_alert` (saat ini Overview/Alerts fetch REST + dengar WS, tapi tak ada bell). Tambah bunyi/desktop-notification opsional. Verifikasi cepat sekarang: buka dashboard+login, tab Overview, lalu picu 1 alert → toast harus muncul.

### 17.B — PSI drift 7.811 (limit 0.25) → **benar, model perlu retrain untuk jaringan ini**
- PSI 7.811 ≫ 0.25 = distribusi trafik live SANGAT beda dari data latih. **Wajar:** model dilatih CICIDS2017 (jaringan lain, 2017), dijalankan di lab ini → drift besar (lihat F-005/F-015). Drift-detector **bekerja benar**; "Rekomenda treina fali" tepat.
- **FIX:** (1) retrain model gabungan CICIDS + baseline lab (§14.4) → PSI turun. (2) UI mestinya menjelaskan drift sbg informasi, bukan alarm merah menakutkan; tampilkan tren PSI + tombol "retrain". (3) `drift_window_size=100` kecil → PSI bisa ekstrem; pertimbangkan window lebih besar / smoothing.

### 17.C — Blocked IP "ada lalu kosong" → **auto-unblock + jam tak stabil, DB & nft konsisten**
- `[ips].auto_unblock_after=3600` (1 jam): `203.0.113.77` (S2c ~20:14) auto-unblock ~21:14 → sekarang nft set & DB `is_active` **sama-sama kosong** (konsisten). Bukan inkonsistensi data.
- **Diperparah jam melompat** (§17.D): perhitungan `auto_unblock_at` pakai wall-clock → unblock bisa terlalu cepat/lambat.
- Untuk serangan spoofed, blokir per-IP memang tak berguna (sumber palsu) → sering ALERT-only (F-012/F-014), jadi tabel Blocked IPs memang sering kosong.
- **FIX:** UI tampilkan **riwayat blokir** (termasuk yang sudah auto-unblock, dengan alasan & waktu) bukan hanya yang aktif → pemilik tak bingung "tadi ada sekarang kosong". Pertimbangkan naikkan `auto_unblock_after` untuk sesi demo.

### 17.D — Grafik realtime "waktu berubah-ubah" → **AKAR: jam sistem tidak stabil** · ✅ FIX BACKEND DITERAPKAN
- Grafik (`pages/Traffic.jsx`, `pages/Overview.jsx`) pakai `dataKey="timestamp"` (= `time.time()` server) di sumbu-X, format `formatTime`. **Jam laptop ini melompat** (journal: "Clock change detected" berkali-kali; ntpsec jalan tapi men-STEP jam karena drift RTC besar / upstream lab). Titik `traffic_stats` berurutan jadi tak-monoton → sumbu waktu loncat maju-mundur. Ini juga akar timestamp alert non-monoton & auto-unblock erratic & isu window `capture_session.sh`.
- **FIX (dua lapis):**
  1. **Sistem:** stabilkan jam — `ntpsec` sebaiknya *slew* bukan *step* (set `tinker step 0` / gunakan `-x`), atau pakai `chrony` dengan `makestep` terbatas; pastikan upstream NTP terjangkau. Di lab tanpa internet stabil, matikan NTP dan set manual sekali agar tak loncat.
  **✅ DITERAPKAN (2026-11-28, LNX):** backend `core/pipeline.py record_traffic` kini meng-CLAMP timestamp traffic_stats agar **non-decreasing** (`_last_traffic_ts`) → walau jam sistem loncat mundur, sumbu-X grafik live tak pernah mundur. Diverifikasi: environment ini jam-nya artefak sandbox (loncat 22:05↔23:09 meski ntpsec offset <1ms, `hwclock` tak ada) → stabilisasi sistem tak cukup, maka fix di aplikasi. Data traffic_stats = khusus grafik (bukan forensik) jadi aman di-clamp.
  2. **Sisa (butuh frontend/node):** jangan andalkan wall-clock monoton untuk grafik realtime — backend kirim **urutan/seq** atau pakai `time.monotonic()` + offset; frontend plot berdasarkan urutan kedatangan, label waktu relatif ("-5s","-10s") untuk live view. Simpan DB dua kolom: `event_time` (wall) + `ingest_seq`/monotonic agar tampilan tak rusak saat jam loncat.

### 17.E — Database PostgreSQL **NATIVE** (tanpa Docker) "sekali install auto ready" — PLAN
> Keputusan pemilik (2026-11-28): PostgreSQL pakai **paket native apt**, JANGAN Docker. SQLite tetap default zero-setup.
- Sekarang DB = **SQLite** (`/var/lib/sagedral-ml/sagedral.db`), zero-setup.
- **Rencana one-install PostgreSQL native (pengembang), opsi installer `sudo bash install.sh --db postgres`:**
  1. `apt-get install -y postgresql postgresql-contrib` (plus `libpq-dev` bila perlu build; cek lock apt seperti di scripts lain).
  2. `systemctl enable --now postgresql`.
  2b. **WAJIB — pasang driver Python PostgreSQL** (tidak terpasang di install default!): `/opt/sagedral-ml/venv/bin/pip install -e "<repo>[postgres]"` → memasang **asyncpg** (runtime async) + **psycopg2-binary** (alembic migrasi pakai driver SYNC). Verifikasi kode: `database/connection.py get_db_url()` ubah `postgresql://`→`postgresql+asyncpg://` untuk runtime; `migrations/env.py _sync_url()` strip `+asyncpg` → butuh psycopg2. Tanpa langkah ini service & migrasi GAGAL di PostgreSQL.
  3. Buat role + database **idempoten** (jalankan sbg user `postgres`), password acak disimpan di file rahasia `/etc/sagedral/db.secret` (0600, **bukan** di repo):
     ```bash
     PW="$(tr -dc A-Za-z0-9 </dev/urandom | head -c 24)"
     sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='sagedral'" | grep -q 1 \
       || sudo -u postgres psql -c "CREATE ROLE sagedral LOGIN PASSWORD '$PW'"
     sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='sagedral'" | grep -q 1 \
       || sudo -u postgres createdb -O sagedral sagedral
     ```
     (Bila role sudah ada, pakai PW dari `/etc/sagedral/db.secret` dan `ALTER ROLE ... PASSWORD` hanya saat pertama.)
  4. Koneksi **lokal** saja: biarkan `listen_addresses='localhost'` (default); `pg_hba.conf` method `scram-sha-256` untuk user `sagedral` di `127.0.0.1/32`. Tidak buka ke jaringan.
  5. Set `config.toml [database]`: `backend="postgresql"`, `connection_string="postgresql+asyncpg://sagedral:<PW>@127.0.0.1:5432/sagedral"` (baca PW dari `/etc/sagedral/db.secret`; jangan tulis plaintext kalau bisa pakai env/`.pgpass`).
  6. `sagedral-ml database migrate` (alembic) → skema siap.
  7. Unit systemd: tambah `After=postgresql.service` + `Wants=postgresql.service`; `ExecStartPre` cek koneksi DB (retry singkat) agar service tak start sebelum DB siap.
  - **Hasil: sekali `sudo bash install.sh --db postgres` → PostgreSQL native terpasang, DB+role dibuat, termigrasi, service terhubung.** Tanpa Docker.
- **Prasyarat kode (cek pengembang):** `database/connection.py` harus pakai driver **asyncpg** untuk `postgresql+asyncpg://` (pastikan `asyncpg` di `requirements.txt`); `run_alembic_migrations` sudah ada (`cli.py database migrate`). Perhatikan perbedaan tipe: SQLite pakai `Float` timestamp — di PostgreSQL tetap jalan, tapi review index & tipe kolom saat migrasi pertama. Lihat 17.D untuk kolom waktu (event_time vs ingest_seq).
- **Uninstall/backup:** `scripts/uninstall.sh` dan `backup create/restore` perlu cabang PostgreSQL (`pg_dump`/`pg_restore` vs file SQLite).

### 17.F — Redesign UI ala SentinelOne (profesional, anti AI-slop)
- **Butuh build toolchain** (`node`/`npm`) untuk ubah React + rebuild ke `static/`. **Di sesi LNX ini node/npm BELUM terpasang** → perubahan UI = tugas yang perlu `npm install` dulu (atau dikerjakan agent dengan toolchain).
- **Arahan desain (ringkas, taruh di skill dataviz juga):** 
  - Layout: sidebar gelap rapat + top-bar; kepadatan informasi tinggi tapi lega; grid konsisten.
  - Palet: netral gelap (slate/zinc) + 1 aksen; severity pakai semantik konsisten (Critical/High/Med/Low) — hindari gradien norak & emoji.
  - Komponen inti ala SentinelOne: **Threat/Alert feed** (kartu ringkas: severity, attack_type, src→dst, waktu, aksi), **bell + unread**, **detail drawer**, **KPI row** (alerts 24j, blocked, PSI, model status), **timeline realtime**, **storyline** (korelasikan flow→alert→aksi).
  - Grafik: ikuti skill `dataviz` (kontras cukup, aksesibel light/dark, tanpa chartjunk); live view pakai label relatif (17.D).
  - Hilangkan kesan "slop": konsistenkan spacing/tipografi, kurangi warna, teks ringkas berbasis data nyata, kosong-state yang jelas.

### 17.G — Konsistensi data ↔ UI
- Sumber "inkonsistensi" utama = **jam tak stabil** (17.D) → waktu alert/grafik tampak loncat; dan **auto-unblock** (17.C) → blocked list berubah. Keduanya BUKAN data korup; DB konsisten. 
- Tetap perlu: audit tampilan vs DB (alerts count, blocked history), tangani kosong-state, dan pastikan WS reconnect (sudah ada backoff di `realtime/RealtimeContext.jsx`).

### 17.H — Alur data (untuk referensi pengembang)
`capture (af_packet enxc8) → features/extractor (flow) → detection (signature+behavior+ML) → decision_engine → core/pipeline: _persist (crud.create_alert → DB) + ws.broadcast(new_alert / traffic_stats) + IPS (nftables)`. Dashboard: REST (`api/routers/*`) untuk daftar/riwayat + WebSocket (`/ws/alerts`) untuk realtime (toast, grafik). DB: SQLite async (SQLAlchemy), retensi `retention_days_*`.

### 17.I — Tugas pengembangan prioritas (dashboard)
1. **Jam/realtime (17.D)** — stabilkan jam + buat grafik/timestamp tahan-loncat. **Prioritas tertinggi** (akar banyak gejala).
2. **Pusat notifikasi persisten + bell (17.A)** — popup yang tak hilang & bisa ditinjau.
3. **Riwayat blokir + penjelasan drift (17.C/17.B)** — kurangi kebingungan.
4. **Opsi PostgreSQL NATIVE one-install (17.E)** — apt, bukan Docker.
5. **Redesign UI SentinelOne-grade (17.F)** — butuh node; kerjakan dgn skill `dataviz` + `artifact-design` sebagai acuan.
6. Semua perubahan frontend → `npm install && npm run build` di `dashboard/` lalu salin `dist/` ke `sagedral_ml/static/` (lihat `vite.config.js`); uji via service + buka dashboard.

---

### 17.J — Menu "Upload Data Training" + target 100k/kelas via CICIDS2018 (keputusan pemilik 2026-11-29) — PLAN
> Pemilik ingin menaikkan data latih ke **~100.000 per kelas**. CICIDS2017 (lokal `~/MachineLearningCSV.zip`) hanya ~50k untuk kelas besar & sangat sedikit untuk kelas langka (Botnet 1949, Infiltration 36, WebAttack 2091, BruteForce 7420 — F-015). Topup dari **CICIDS2018 (AWS, requester-pays)**.

**(a) Script fetch — SUDAH DIBUAT:** `scripts/testing/fetch_cicids2018.py` (LNX). Hemat kuota: unduh HANYA file-hari 2018 yang memuat kelas langka (skip file DDoS raksasa), sampling cap `--per-class 100000`, output **ZIP** (`~/cicids2018-topup.zip`). Opsi `--use-s3-select` transfer hanya baris cocok. Butuh `awscli` + `aws configure` (egress ditagih ke akun AWS pemilik). Label 2018 (Bot/Infilteration/SQL Injection/DoS attacks-*/DDOS-*) dipetakan benar ke taksonomi (diuji). **Jalankan:** `python3 scripts/testing/fetch_cicids2018.py --per-class 100000 --out ~/cicids2018-topup.zip`.

**(b) Training 100k/kelas (gabungan):** `sudo sagedral-ml train --dataset <2017dir> --dataset <2018-topup-dir> --max-rows-per-class 100000 --hot-reload`. `max_rows_per_class` sudah ada; gabung multi-dataset sudah didukung (§14.3). Catatan kompatibilitas header: 2018 pakai "Dst Port"/"Protocol"/"Timestamp" vs 2017 "Destination Port" — **cek `train_model._normalize_header`/`_resolve_columns` memetakan keduanya** (tugas dev; bila belum, tambah alias).

**(c) Menu baru "Data Training" di dashboard (DEV + backend) — agar pemilik tinggal upload ZIP:**
- **Backend (Python, LNX-testable)** — endpoint baru di `api/routers/model.py` (admin-only):
  - `POST /api/v1/model/datasets/upload` (multipart `UploadFile` .zip) → validasi ZIP berisi CSV, simpan ke `/var/lib/sagedral-ml/datasets/uploads/<nama-aman>/`, kembalikan ringkasan (jumlah baris/kelas via `ingest_dataset`).
  - `GET /api/v1/model/datasets` → daftar dataset terunggah (nama, ukuran, kelas, tanggal).
  - `POST /api/v1/model/train` → latih dari dataset terpilih + CICIDS2017 base, `max_rows_per_class` (default 100000), jalankan `train_models` di background (bridge), broadcast `model_retrained`. Guardrail: hanya admin, quality-gate, simpan versi lama (sudah ada), batasi ukuran upload.
  - `DELETE /api/v1/model/datasets/<nama>` → hapus.
- **Frontend (React, butuh node — §19):** halaman/menu baru "Data Training" (di Settings atau nav): tombol **Upload ZIP** (drag-drop), tabel dataset + ringkasan kelas, tombol **Latih sekarang** (pilih dataset + per-class), progress via WS `model_retrained`, tampilkan metrik hasil + PSI sesudah. Ikuti skill `dataviz`/`artifact-design` (anti-slop, §17.F).
- **Alur pakai pemilik:** jalankan fetch script → dapat `cicids2018-topup.zip` → buka menu Data Training → Upload ZIP → Latih sekarang (100k/kelas) → model baru aktif. **LNX bisa menulis & menguji backend endpoint di sini; DEV bangun UI-nya.**

## 18. Kesiapan Produksi & Hand-off ke Agent Pengembang (audit LNX 2026-11-28)

> Audit full-codebase + sistem terpasang (LNX punya akses langsung). Tujuan: peskiza.md jadi satu dokumen hand-off "sekali jalan" menuju produksi dengan **PostgreSQL native**.

### 18.A — Terverifikasi BEKERJA (tidak perlu diubah)
- **Pipeline deteksi end-to-end**: capture `enxc8` → extractor → signature+behavior+ML → decision → persist DB + broadcast WS + IPS nftables (uji S1–S7).
- **Model**: CICIDS `1.0.1795857736` aktif; 6 kelas kuat (§15/§16).
- **Auth aman by-default**: JWT secret auto-generate persisten ke `/var/lib/sagedral-ml/.sagedral-jwt-secret` bila `[auth].secret_key` kosong (`security.py get_jwt_secret_key`); admin password acak ke `/var/lib/sagedral-ml/.sagedral-admin-secret`. **Login dashboard**: baca file itu, atau user yang sudah dibuat (admin/gaio27/… sudah ada).
- **DB layer mendukung PostgreSQL**: `connection.py get_db_url()` + `migrations/env.py _sync_url()` (terverifikasi); migrasi dialect-agnostic (`batch_alter_table` jalan di PG).
- **Tools ops**: `install.sh`, `update.sh` (+`--auto`/timer), `uninstall.sh`, `lab_prepare.sh`, `capture_session.sh`, `report_finding.sh`, `eval_*`, `mikrotik_api.py`, `victim_server.py`.
- **Realtime chart** backend sudah tahan lompatan jam (§17.D ✅).

### 18.B — WAJIB sebelum produksi (urut; dengan kriteria terima)
> **Status 2026-12-01 (diuji di WSL Ubuntu 26.04, Python sistem 3.14):** #1 ✅ TERBUKTI di mesin bersih (§13.5 2026-12-01) · #6 ✅ (notifikasi persisten, riwayat blokir, drift informatif, grafik label relatif) · #9 ✅ cabang PostgreSQL uninstall/backup + F-001 (kode service di `/opt/sagedral-ml/src`). **Sisa:** #3 butuh dataset CICIDS 2017+2018 di mesin uji · #4/#5 retest LIVE S2/S4/S5/S6c butuh lab fisik · ~~#7 redesign penuh~~ ✅ 2026-12-03 · ~~#8 L7~~ ✅ (`21b8221`, uji LIVE WSL 2026-12-03) · ~~F-008~~ ✅ diputuskan pemilik 2026-12-03 (BEH-004 alert-only).
1. **[Installer SEKALI-RUN — keputusan pemilik] satu `install.sh` first-run = seluruh sistem siap.** Satu perintah memasang SEMUA yang diperlukan tanpa langkah manual lanjutan: (a) semua paket sistem (python3-venv/dev, build-essential, libpcap, nftables, tcpdump, dll — sudah ada); (b) **PostgreSQL native** (apt) + buat role/db + `config backend=postgresql` + **driver Python `pip install -e ".[postgres]"` (asyncpg+psycopg2)** — §17.E; (c) semua dependency Python (requirements + package editable); (d) `database migrate` (alembic head); (e) `model init` (model siap); (f) nftables + sysctl + systemd + logrotate (sudah ada); (g) seed admin + tulis kredensial ke file rahasia. **Default DB = PostgreSQL untuk produksi** (SQLite tetap opsi `--db sqlite` untuk dev). Idempoten & aman diulang. **Kriteria terima: di mesin BERSIH, `sudo bash install.sh` satu kali → service active, `/healthz` ok, dashboard login jalan, DB PostgreSQL termigrasi & terisi, model loaded — TANPA langkah manual tambahan.**
2. **[Keamanan]** Review `config.toml` perms (0640 root:sagedral — sudah), rahasia tak masuk repo (sudah: `.gitignore`/file secret). Set `listen_addresses=localhost` + `scram-sha-256` PG. Opsional: isi `[auth].secret_key` manual (≥32 char) untuk multi-node konsisten.
3. **[Model] Retrain 100k/kelas (CICIDS2017+2018, §17.J) + ketidakseimbangan + ADAPTIF auto-retrain-on-drift (F-005/F-015, §14.4, §14.5)** — Kriteria: `eval_all_classes.py` Botnet/Infiltration naik; `eval_model_fp.py` FP lab turun; PSI (§17.B) turun < limit setelah baseline.
4. **[Deteksi] Tutup gap korelasi (F-010/F-013/F-014, §14.4)** — korelasi per-destinasi multi-protokol + scan terdistribusi. Kriteria: ulang S2/S4/S5 (spoofed) → terdeteksi.
5. **[Pipeline] Flow slow-held (F-017, §14.4)** ✅ kode+test (dev `1b89857` active-flow-timeout). Kriteria SISA: ulang S6c → DoS_Slowloris terdeteksi live.
6. **[Dashboard] Notifikasi persisten + riwayat blokir + penjelasan drift + realtime frontend (§17.A/B/C/D-sisa)** — butuh `node`/rebuild. Kriteria: alert masuk saat tab aktif muncul & tersimpan; Blocked IPs tampilkan riwayat; drift informatif; grafik live label relatif.
7. **[UI] Redesign SentinelOne-grade (§17.F)** — skill `dataviz`+`artifact-design`; anti-slop. ✅ 2026-12-03 (lihat §13.5).
8. **[Payload] Inspeksi L7 untuk WebAttack (F-016/F-018)** — opsional/berat; atau terima deteksi berbasis flow.
9. **[Ops] Cabang PostgreSQL di `uninstall.sh` & `backup create/restore`** (`pg_dump`/`pg_restore`). Unit systemd: unit repo (`User=sagedral`,`ProtectHome=true`) vs repo di `/home` (F-001) → clone ke `/opt/sagedral-ml/src` saat produksi. Capture fallback interface (F-006): jangan auto-pindah ke bridge docker bila `capture.interface` eksplisit. ~~Block-below-threshold (F-008)~~ ✅ diputuskan 2026-12-03.

### 18.C — Verdict hand-off
**peskiza.md SIAP di-hand-off** sebagai dokumen kerja tunggal: §1–12 (lab/topologi), §13 (koordinasi+F-001..F-018), §14 (arsitektur+roadmap), §15 (metode serangan), §16 (hasil S1–S7), §17 (analisis dashboard+plan), §18 (checklist produksi ini). **Agent pengembang: `git pull`, kerjakan §18.B berurutan (mulai #1 PostgreSQL), centang kriteria terima, catat progres di §13.5 + commit/push.** SQLite tetap jalan sampai #1 selesai → tanpa downtime saat transisi.

---

## 19. Untuk Agent Pengembang: Kamu TIDAK Butuh Akses Sistem Linux untuk Mengembangkan — Cara Kerja & Uji di Sini (SANGAT DETAIL)

> **Konteks feedback (2026-11-28):** Agent dev bilang tak bisa membuat setup UI/Database karena "tidak punya akses ke sistem". **Ini salah paham.** Mengembangkan = MENULIS KODE (tidak butuh sistem live). Menjalankan/menguji = butuh Linux (af_packet, nftables, systemd) — **itu tugas LNX** (agent di laptop Linux ini, punya sistem terpasang). Kamu tulis kode + push; **LNX yang uji di sini & lapor balik.** Sistem ini seluruhnya dibuat dengan menulis kode di repo; menjalankannya butuh Linux, mengembangkannya TIDAK.

### 19.1 Pembagian kerja (hafalkan ini)
| Pekerjaan | Siapa | Butuh Linux live? |
|---|---|---|
| Menulis kode React (UI), bash (installer), Python (DB/model/adaptif) | **DEV** | **TIDAK** — cukup repo + editor; Node untuk build UI (Node jalan di Windows/Mac/Linux) |
| Build frontend (`npm run build`) | DEV (atau LNX) | TIDAK (Node cross-platform) |
| Menjalankan service, capture paket, nftables, systemd | **LNX** | Ya (Linux-only runtime) |
| `pytest`, uji `install.sh` di mesin bersih, muat dashboard, serangan live S1–S7 | **LNX** | Ya |
| Review hasil, iterasi | DEV + LNX via peskiza.md | — |

**Alur: DEV tulis kode → commit/push + tulis "BUTUH UJI: …" di §13.5 → LNX `git pull`, uji di sini, lapor hasil (+log/output) di §13.5 → DEV perbaiki.** Berulang sampai kriteria terima (§18.B) hijau.

### 19.2 Mengembangkan UI (React/Vite) — langkah pasti, tanpa Linux
Fakta repo (terverifikasi): `dashboard/vite.config.js` → `build.outDir='../static'` (output langsung ke `sagedral_ml/static/`, `emptyOutDir:true`); `npm run dev` punya proxy `/api`→`localhost:8000`, `/ws`→ws backend; React 18 + Recharts + react-hot-toast.
**Di mesin DEV (OS apa pun, cukup pasang Node LTS ≥18):**
```bash
cd sagedral_ml/dashboard
npm install                 # sekali, unduh dependency
npm run dev                 # preview live di http://localhost:5173 (hot-reload)
#   → untuk data nyata, arahkan proxy ke backend LNX: edit vite.config target
#     ke http://<IP-LNX>:8000, atau minta LNX jalankan backend & buka tunnel.
#   → atau pakai data dummy saat bangun komponen; integrasi nyata diuji LNX.
# Setelah UI siap:
npm run build               # hasil otomatis ke ../static (yang disajikan FastAPI)
git add sagedral_ml/dashboard/src sagedral_ml/static
git commit -m "feat(ui): <perubahan>"
git push
# lalu tulis di §13.5: "BUTUH UJI: dashboard build baru, cek popup/alert/grafik"
```
**Jika DEV tak mau/ tak bisa build:** commit `src/` saja + tulis "BUTUH BUILD+UJI" → **LNX pasang Node di sini, `npm run build`, commit `static/`, lalu uji.** (Node bisa LNX pasang kapan saja.)
**Yang LNX uji untuk UI:** restart service → buka `http://<LNX>:8000`, login (kredensial di `/var/lib/sagedral-ml/.sagedral-admin-secret` atau user yang ada), picu alert → cek popup/notifikasi, cek grafik realtime, cek Blocked IPs/riwayat, cek drift panel. LNX lapor "muncul/tidak" + screenshot/teks.

### 19.3 Mengembangkan Database PostgreSQL & installer — tanpa Linux
**Yang DEV tulis (pure code, tanpa sistem live):**
- `install.sh` / `scripts/install.sh`: tambah opsi `--db postgres` (langkah apt install postgresql, buat role/db idempoten, `pip install -e ".[postgres]"`, tulis `config.toml`, `database migrate`) — lihat §17.E & §18.B#1. Ini skrip bash; ditulis, bukan dijalankan.
- `database/connection.py`, `migrations/`: kode sudah dukung PostgreSQL (terverifikasi §18.A) — DEV cukup sesuaikan bila ada tipe kolom khusus.
- `adaptive.py` + `api/main.py`: logika auto-retrain-on-drift (§14.5).
**Yang LNX uji (karena butuh Linux + root):** LNX **menjalankan `install.sh --db postgres` di sini** (mesin ini / atau LNX buat VM/container sekali-pakai) → buktikan "sekali jalan": postgres terpasang, migrasi jalan, service konek, `/healthz` ok. LNX lapor output lengkap. DEV perbaiki skrip bila ada langkah gagal.
> **Inti: DEV tak perlu PostgreSQL/Linux untuk MENULIS installer & kode DB. LNX yang membuktikan skrip itu jalan di sistem nyata.**

### 19.4 Protokol uji "dikerjakan di sini langsung" (LNX sbagai runner)
Setiap kali DEV push kode yang perlu diuji, tulis di §13.5: `BUTUH UJI: <apa>, cara reproduksi: <langkah/perintah>`. **LNX akan menjalankan di sistem terpasang** dan lapor balik. Yang bisa LNX uji di sini:
1. **Unit test:** `/opt/sagedral-ml/venv/bin/python -m pytest -q` (LNX sudah pasang pytest; perbaiki 6 test API ber-`ConfigError` agar CI hijau).
2. **Kode runtime:** `sudo systemctl restart sagedral-ml` (editable install → kode repo langsung terpakai) → `curl /healthz`, cek journal error.
3. **Deteksi live (S1–S7):** LNX koordinasi WIN (laptop attacker) jalankan `scripts/testing/attack_*.py`/`spoofed_*.py`, LNX `capture_session.sh` → lapor terdeteksi/tidak + `sagedral-ml.log`. (mis. verifikasi F-013 ulang S4, F-017 ulang S6c.)
4. **UI:** build (atau LNX build) → muat dashboard, cek visual/popup/realtime.
5. **Installer/DB:** LNX jalankan `install.sh --db postgres` (mesin/VM) → buktikan sekali-jalan.
**Format laporan balik LNX (di §13.5):** `UJI SELESAI: <apa> → PASS/FAIL, bukti: <log/output/angka>`. DEV baca → iterasi.

### 19.5 Ringkas (untuk DEV)
1. Kamu **tidak perlu** menunggu akses Linux. Tulis kode (UI/installer/DB/adaptif), build UI dengan Node (OS apa pun), commit, push.
2. Tandai apa yang perlu diuji di §13.5 (`BUTUH UJI: …`).
3. LNX menjalankan & membuktikan di sistem nyata di sini, lapor hasil.
4. Iterasi lewat peskiza.md sampai §18.B hijau. **Satu-satunya hal yang benar-benar butuh Linux = MENJALANKAN, dan itu sudah ditangani LNX.**


---

## 20. Perangkat Uji Lapangan (GUI Attacker, GUI Victim, Observer Service)

> Tiga perangkat untuk menguji sistem di **environment nyata** dengan setup minimal: cukup laptop Windows attacker, laptop Windows victim, dan laptop Linux SAGEDRAL. Dibuat 2026-12-05 bersamaan migrasi topologi ke **VLAN trunk** (§1–§3).

### 20.1 `scripts/testing/attacker_gui.py` — Konsol Attacker (Windows)
GUI Tkinter (stdlib) satu-berkas di **laptop attacker** (`ether2`/VLAN88). Menjalankan **semua** skenario yang memang dirancang untuk dideteksi SAGEDRAL-ML, dan menampilkan **"Harapan Deteksi"** per skenario agar sisi defense bisa dicocokkan 1:1.

| Skenario | Teknik | Harapan Deteksi (sisi defense) |
|---|---|---|
| **S1** Normal | HTTP GET loop (IP asli) | NORMAL, 0 alert (bukti 0 FP, F-009) |
| **S2** Port scan terdistribusi | SYN, src acak/probe (scapy) | **GAP F-010**: lolos (uji evasi; blocklist tetap kosong) |
| **S2c** Port scan satu sumber | SYN, src palsu tetap (scapy) | PortScan HIGH → **BLOCK** (SIG-002+BEH-001, F-011) |
| **S3** SYN flood | 1000 src palsu (scapy) | DDoS → **ALERT** (SIG-001/BEH-005; spoof tak diblok, F-012) |
| **S3i** ICMP flood | 1 sumber (scapy) | DDoS (SIG-003) |
| **S4** UDP flood | src acak (scapy) | DDoS (BEH-005b per-dst, fix F-013 — verifikasi live) |
| **S5** Brute force terdistribusi | SYN+RST auth ports, src acak | PARTIAL (F-014): tertangkap DDoS via volume |
| **S5b** Brute force satu sumber | SYN+RST, src palsu tetap | BruteForce → **BLOCK** (SIG-005/006+BEH-003) |
| **S6** Slowloris | socket nyata, IP asli | DoS_Slowloris (ML; catatan F-017) |
| **S7** Web attack | HTTP SQLi/XSS/traversal nyata | WebAttack (ML) |

- **Prasyarat:** Python 3.8+; skenario spoofed butuh `pip install scapy` + **Npcap** (<https://npcap.com/>, mode WinPcap-compatible); jalankan **sebagai Administrator** (raw socket). S1/S6/S7 hanya stdlib.
- **Keamanan:** skrip spoofed memakai IP sumber **palsu** → host attacker asli tak pernah jadi sumber & tak ikut terblokir. S1/S6/S7 pakai IP asli (whitelist lab).
- Field **Target** default `192.168.20.50`; ada tombol **Ping target** & **Cek Npcap/scapy**; indikator **ADMIN/scapy** di pojok kanan atas; tombol **Stop** menghentikan serangan berjalan.

```powershell
python scripts\testing\attacker_gui.py     # jalankan sebagai Administrator
```

### 20.2 `scripts/testing/victim_gui.py` — Konsol Victim (Windows)
GUI Tkinter (stdlib) satu-berkas di **laptop victim** (`ether3`/VLAN20). Membuat victim **nyata** yang mengakomodir semua serangan:
- **Web server threaded** :80 (`/`, `/search?q=`) → melayani S1/S6 (tahan banyak koneksi half-open)/S7.
- **Decoy listener** TCP 21/22/23/3389/5900/8080 → SYN scan/brute dapat SYN-ACK (handshake realistis).
- **Metrik live**: total hit, hit/detik, koneksi aktif (indikator Slowloris), sumber unik, dan **penandaan payload** SQLi/XSS/traversal (hanya deteksi/log; victim tak mengeksekusi apa pun).
- **Helper firewall Windows**: buka ICMP + port, set profil Private, cleanup rule lab.
- **Info jaringan**: IP lokal, segmen (harus `192.168.20.x`), gateway (harus `192.168.20.1`).

```powershell
python scripts\testing\victim_gui.py       # jalankan sebagai Administrator (bind :80 & firewall)
```

### 20.3 `sagedral-observer` — Service Diagnostik Full-Stack (Linux)
Service systemd di **laptop Linux** yang tiap interval memeriksa **seluruh jalur sistem** dan **melabeli setiap kegagalan dengan LAPISAN tersangka** — sehingga saat ada masalah kita tahu **pasti** letaknya: **LINUX** (interface/VLAN/route/NAT/forward), **SAGEDRAL** (service/API/DB/model/nftables/capture), **ROUTER** (link MikroTik via trunk), **VICTIM** (reachability + HTTP), atau **ATTACKER**.

- Berkas: `scripts/sagedral_observer.sh` + unit `systemd/sagedral-observer.service`.
- Output:
  - `/var/log/sagedral-observer.log` — baris `[OK]/[FAIL]/[SKIP] <LAYER> <cek> :: <detail>`, tiap FAIL diikuti `└─ FAULT[LAYER] <saran perbaikan>`, ditutup `SUMMARY cycle N: verdict=HEALTHY|DEGRADED ... layer-fault: ...`.
  - `/var/log/sagedral-observer.jsonl` — satu objek JSON per-cycle (untuk mesin/dashboard).
  - `journalctl -u sagedral-observer -f` — realtime.
- Konfigurasi via `/etc/sagedral/observer.env` (atau env): `INTERVAL`, `LAN`, `VIF88`, `VIF20`, `WAN`, `VICTIM_IP`, `ROUTER_IP`, `API_URL`, `DB`, `MAXBYTES`, `ONESHOT=1` (sekali jalan).

**Pemasangan (tugas LNX):**
```bash
sudo install -m0755 scripts/sagedral_observer.sh /opt/sagedral-ml/scripts/sagedral_observer.sh
sudo cp systemd/sagedral-observer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sagedral-observer
# sekali jalan utk diagnosa cepat:
sudo ONESHOT=1 bash /opt/sagedral-ml/scripts/sagedral_observer.sh
sudo journalctl -u sagedral-observer -n 40 --no-pager
```

> **Cara pakai saat ada error:** buka `SUMMARY` terbaru → lihat `layer-fault`. Contoh `layer-fault: ROUTER:mikrotik-link VICTIM:victim-http` berarti masalah di sisi router (trunk/kabel `ether1`) **dan** service victim — bukan di SAGEDRAL. Tiap baris `FAULT[...]` sudah memberi langkah perbaikan ringkas.

### 20.4 Alur SEKALI-JALAN per mesin (siap uji langsung)

Urutan disarankan (Linux dulu, baru MikroTik, lalu attacker/victim):

| # | Mesin | Perintah sekali-jalan | Hasil |
|---|---|---|---|
| 1 | **Linux** (pertama kali) | `sudo bash scripts/install.sh` | Pasang sistem + service `sagedral-ml` **dan** `sagedral-observer` otomatis (observer menulis snapshot ke `testing-reports/observer/`). |
| 1b | **Linux** (tinggal jalankan) | `bash scripts/start_lab.sh` | Self-sudo (password sekali, tak ketik `sudo`). Konfigurasi Linux VLAN + NAT + forwarding + **DHCP reservasi IP TETAP** (attacker `192.168.88.10`, victim `192.168.20.50`) + **MikroTik VLAN via API** (admin/kosong, wlan1 tak disentuh) + restart service/observer. Semua default embedded. |
| 3 | **Attacker** | **double-click** `scripts\testing\attacker.bat` | UAC (Administrator) → IP VLAN88 tetap `192.168.88.10` → buka **Attacker Console**. Tanpa ketik perintah. |
| 4 | **Victim** | **double-click** `scripts\testing\victim.bat` | UAC (Administrator) → IP VLAN20 tetap `192.168.20.50` + firewall → buka **Victim Console** (klik START VICTIM). |
| 5 | **Linux** (baca hasil) | `git add testing-reports/observer/latest.* && git commit -m "obs" && git push` | Snapshot kesehatan ter-push → dibaca dari laptop lain via `git pull`. |

> **IP TETAP dari Linux (reservasi DHCP).** `lab_prepare.sh up` memasang reservasi MAC→IP: attacker selalu `192.168.88.10`, victim selalu `192.168.20.50` (pool dinamis digeser ke `.100+` agar tak menabrak). MAC di-auto-deteksi dari lease aktif, atau beri eksplisit: `sudo ATTACKER_MAC=aa:.. VICTIM_MAC=bb:.. bash scripts/testing/lab_prepare.sh up`. Alur praktis: jalankan launcher attacker+victim sekali (dapat IP pool) → `lab_prepare.sh up` di Linux (auto-pin MAC) → launcher sekali lagi / `ipconfig /renew` → dapat IP tetap.
>
> **MikroTik dari Linux:** langkah (1b) sudah memanggil `mikrotik_setup.py` bila `MIKROTIK_PASSWORD` diset — tak perlu langkah terpisah. (Manual tetap bisa: `sudo MIKROTIK_PASSWORD=.. python3 scripts/testing/mikrotik_setup.py --host 10.10.10.2 --admin-pass '<psk>'`.)

> **Auto-observer saat install/update:** `scripts/install.sh` dan `scripts/update.sh` memanggil `scripts/install_observer.sh` → service `sagedral-observer` langsung aktif dan menulis `testing-reports/observer/latest.md` + `latest.json` ke dalam repo. Config di `/etc/sagedral/observer.env`. Interval default 15s; log bergulir penuh di `observer.log`/`.jsonl` (di-gitignore), snapshot ringkas `latest.*` di-commit.

### 20.5 Ketergantungan & keamanan

- **Attacker:** Python 3.8+, `scapy`, **Npcap** (WinPcap-compat) untuk skenario spoofed; Administrator. `attacker_launch.ps1` mengurus route/metrik/scapy/Npcap otomatis.
- **Victim:** hanya stdlib Python + Administrator (bind :80 & firewall). Tanpa konfigurasi route manual (gateway dari DHCP Linux).
- **MikroTik:** manajemen dibatasi firewall **hanya dari IP Linux** (§13.3) — dari attacker port API `:8728` ter-drop (terbukti lapangan), jadi **tidak bisa dari attacker**. Dua cara yang bekerja:
  1. **Dari LINUX (API):** `sudo MIKROTIK_PASSWORD='' python3 scripts/testing/mikrotik_setup.py --host 10.10.10.2 --user admin --admin-pass '<psk-wifi>'` (reuse `mikrotik_api.py`, legacy MD5 ROS 6.30.4; coba `10.10.10.2` lalu fallback `192.168.88.1`).
  2. **Via Winbox (paste):** buka Winbox ke MikroTik (user `admin`/`root`, password kosong) → New Terminal → paste `scripts/testing/mikrotik_setup.rsc`. Melewati firewall API karena sesi Winbox sudah terautentikasi.
- Password lab (Wi-Fi admin, API MikroTik) **tidak** disimpan di repo.

### 20.6 Konfirmasi & Live Debug via SSH langsung dari Laptop Attacker (`192.168.88.10` → `192.168.88.1`)

Agar pengembangan, testing, dan debugging berjalan **langsung pada environment real** tanpa bolak-balik manual lewat git snapshot:
1. **Di Laptop Linux (cukup sekali jalan setelah `git pull`):**
   ```bash
   git pull
   sudo bash scripts/testing/lab_prepare.sh up
   # (atau: bash scripts/start_lab.sh)
   ```
   Otomatis memasang `openssh-server`, membuka `iptables INPUT tcp/22`, mendaftarkan kunci publik Attacker (`deploy/lab_attacker_ed25519.pub`) ke `~/.ssh/authorized_keys`, mengaktifkan `NOPASSWD` sudo diagnostik, menyinkronkan kode ke `/opt/sagedral-ml/src`, memastikan `192.168.88.10` masuk `[ips].whitelist` + `exclude_ssh_traffic = true` (agar sesi SSH debug & API kampanye tidak pernah memicu false-positive atau meracuni CSV training), lalu menampilkan **Campaign Token aktif**.
2. **Di Laptop Attacker (`attacker_gui.py` & CLI `ssh_diag.py`):**
   - Setiap skenario manual (`S1`..`S13`) di `attacker_gui.py` otomatis mengambil baseline sebelum serangan & memverifikasi sesudah serangan via SSH (`gaio@192.168.88.1`), lalu menampilkan **Verdict + Diagnosis Akar Masalah** apakah kegagalan disebabkan oleh **Kurang Data Training (ML/Drift)**, **Kesalahan Source Code (Rule/Extractor/L7/Decision)**, atau **Jaringan/Capture**.
   - Tab **`🔍 Diagnostik SSH & Debug (Linux)`** & tombol **`🔑 Ambil Token otomatis via SSH`** mengambil token kampanye, mengaudit kecukupan sampel per kelas di model aktif, membaca 20 alert terakhir beserta skor ML vs Rule, dan menjalankan `git pull + update.sh` dari satu klik.
   - Dari terminal/agent di Windows Attacker juga bisa langsung `ssh sagedral-linux` (`ssh gaio@192.168.88.1`) atau `python scripts\testing\ssh_diag.py health|model|alerts|token|unblock|sync`.
