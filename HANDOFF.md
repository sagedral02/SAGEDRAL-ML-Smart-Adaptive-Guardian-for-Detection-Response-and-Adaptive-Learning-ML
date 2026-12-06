# HANDOFF — SAGEDRAL-ML (for the next agent)

Pick up from here. The deep engineering record (root causes, every fix, live
verification) is in **`docs/research.md`** (English section at the top; original
Indonesian field guide below). This file is the short, actionable state + the
remaining backlog.

Branch: `main` at the latest pushed commit. Repo:
`github.com/sagedral02/SAGEDRAL-ML-...`. CI must stay green (see §5).

---

## 1. What this project is

Inline ML IDS/IPS (`sagedral_ml/`). Flow pipeline → 3 detection stages:
signature/behaviour (`detection/signature_engine.py`, `detection/behavior.py`),
L7 payload (`detection/payload_inspector.py`), ML (`detection/ml_engine.py` —
binary anomaly LGBM gating a multiclass LGBM). Decisions in
`detection/decision_engine.py` (ALLOW/ALERT/BLOCK via an nftables set). Web
dashboard in `sagedral_ml/dashboard/` (React/Vite). CLI entry
`sagedral-ml = sagedral_ml.cli:main`.

## 2. Lab / sensor access (DO NOT disturb the running lab)

- Live sensor (Linux): `gaio@192.168.88.1` (host `gaio-Aspire-A515-56`). The
  owner uses it for training + presentation. **Do not touch `lab_prepare.sh`,
  the `sagedral-observer` service, `tests/`, or the running VLAN/NAT setup unless
  asked.**
- From the Windows attacker (`192.168.88.10`) you have key-based SSH + passwordless
  sudo. Read-only diagnostics:
  `python scripts/testing/ssh_diag.py {test|health|model|alerts|token|unblock|sync}`.
- Empirical testing harness pattern (what §4 of research used): drive attacks
  from `scripts/testing/attacker_gui.py` RUNNERS/engine, snapshot the sensor
  before/after via `ssh_diag.probe_linux`, compare detected class vs run class.
  The lab link (attacker UTP cable) is flaky — SSH drops are usually physical.

## 3. What is DONE and live (do not redo)

- **Detection fixes A–E** (all on `main`, deployed, empirically verified per
  scenario S1–S13): balanced anomaly stage (FPR 31%→~2%, quality gate passes,
  adaptive retrain unfrozen); rule label beats unreliable ML label; ML-only
  findings don't BLOCK without corroboration (stopped ~1,100 spoofed-IP blocks);
  new rules BEH-006 Slowloris, BEH-007 single-flow ICMP/UDP flood, BEH-008
  Exfiltration (byte-ratio), BEH-010 Infiltration (lateral hosts), BEH-011 HTTP
  login brute (L7 credential POST + repetition), L7-C2-001 Botnet C2 beacon.
- **Infrastructure attribution fix**: `[ips].ignored_addresses` — infra IPs
  (gateways/router) never alert/block, as src or dst (distinct from the
  block-only whitelist). Wired through `config.py`, `detection/behavior.py`,
  `detection/decision_engine.py`, `main.py`, `core/runtime.py`.
- **Reinforcement (campaign)**: labelled lab flows collected per class and folded
  into retrain; FPR ~2.5%, drift ~0 after the Tahap-E run.
- **CI red-X fixed**: pinned Python jobs to `ubuntu-22.04`, lazy `asyncio.Lock`
  in `adaptive.py`, stopped committing session logs.
- **Docs**: `docs/research.md` (English findings + old guide), `docs/RUNBOOK.md`
  (Tetum), `docs/instalation.md` deleted.
- **Installer modular config** (latest): `sagedral-ml config set section.key=value`
  (TOML-aware) + `install.sh` flags `--interface --whitelist --ignored
  --alert-threshold --block-threshold` + interactive interface/ignored prompt on
  fresh install. Goal: new network = install → train → adaptive train.

## 4. Critical gotchas (read before pushing to the sensor)

- **The sensor's git repo is DIVERGED from origin** (it sits on a merge commit
  and does not even contain some origin commits). `git pull --ff-only` (what
  `ssh_diag.py sync` runs) FAILS. To deploy a specific change: generate a patch,
  `git -C <repo> apply` it on the sensor, then
  `sudo bash scripts/update.sh --no-pull --no-backup` (syncs repo→`/opt/sagedral-ml/src`
  + restarts, no pull). A separate Linux agent commits there concurrently — never
  overwrite whole files.
- **Model files must be owned by `sagedral`** (the service user). Triggering a
  retrain with `sudo` as root makes artifacts root-owned → service shows
  `ml_model_loaded=False`. Trigger retrain via the API
  (`POST /api/v1/campaign/retrain`, runs as the service user) OR
  `sudo chown -R sagedral:sagedral /var/lib/sagedral-ml/models` then restart.
- **nft blocklist repopulates from the DB** (`blocked_ips` where is_active=1) on
  restart. To clear false positives: deactivate the DB rows first, THEN
  `nft flush set inet sagedral blocklist`.
- **`main` was force-reset to `ace8e76`** on owner request, discarding a
  customtkinter console redesign (attack_app.py/victim_app.py/sage_theme/icons/
  build_exe → attack.exe/victim.exe). **Do NOT recreate the console UI** — the
  owner said no more attacker/victim UI changes; `attacker_gui.py`/`victim_gui.py`
  (Tkinter) stay as-is.
- **Docs language**: `docs/research.md` = English, `docs/RUNBOOK.md` = Tetum.

## 5. CI / verify before you push

- `.github/workflows/ci.yml`: ruff (E9/F63/F7/F82), pytest `--cov-fail-under=80`,
  benchmark, pcap regression, node dashboard build, bandit. Python jobs on
  `ubuntu-22.04`.
- Keep coverage ≥80% — add tests for new code (coverage sits ~81%).
- Tests use a global config singleton: **never call `load_config()` in a test**
  (it replaces the singleton and breaks later tests with PermissionError on
  `/var/lib/sagedral-ml`). Use `Config(copy.deepcopy(get_config().to_dict()))`
  and set `_last_loaded_path` if you need `save()`.
- `gh run watch <id> --exit-status` to confirm green.

## 6. Web dashboard backlog (implemented, ready for commit / sensor patch)

Completed in `sagedral_ml/dashboard/` + API routers (`sagedral_ml/static/` rebuilt):

1. **Whitelist two sections (web GUI)** (`BlockedIPs.jsx`, `api/routers/blocked_ips.py` `/api/v1/ignored-addresses`): separate card for block-immune IPs (`ips.whitelist` + `ips.protected_networks`) and a live-reloadable card for alert-immune infrastructure (`ips.ignored_addresses` + `ips.ignored_notes`, e.g. router `10.10.10.2`), including CIDR support and live removal in `DecisionEngine` / `BehaviorTracker` / `IPSModule`.
2. **ML tab retrain-from-campaign** (`TrainingData.jsx`, `ModelInfo.jsx`, `api/routers/campaign.py`, `api/routers/model.py`): when the model is synthetic/untrained, `/training` ("Ba Dadus treinu") stays as the dataset-upload + initial training menu; once trained on a real dataset, that same menu becomes the retrain menu supporting both collected campaign data (`POST /api/v1/campaign/retrain`) and CSV datasets without adding a new menu or separate button, logging every run + operator description into "Servisu treinu" and "Treinu ikus".
3. **Overview card** (`Overview.jsx`, `lib/format.js`, `KpiTile.jsx`): `formatModelShort` compacts long model versions (e.g. `1.0.1733503219-adaptive` → `v1.0-adapt`) so they fit the Overview KPI tile while preserving the full version string in the tooltip and Model Info page.
4. **Config menu** (`Settings.jsx`): synced range sliders + numeric inputs (with a live ALLOW / ALERT / BLOCK zone bar) for `decision.alert_threshold`, `decision.block_threshold`, and `ml.anomaly_threshold`.
5. **Notification bell** (`NotificationBell.jsx`, `lib/notifRead.js`, `Alerts.jsx`, `api/routers/alerts.py` `GET /api/v1/alerts/notifications`): keyed on monotonic DB `AlertModel.id` + `alerts_changed` WebSocket broadcasts so unread counts stay synced with real open alerts across clock skews, >30 alert bursts, alert closes/deletes, and DB resets.

Owner's framing: the system should be portable — install → train → adaptive
train on any network. Keep config modular (installer + web GUI), don't hardcode
the lab.

## 7. Quick orientation commands

```bash
git log --oneline -15            # recent work
python -m pytest -q              # full suite (venv)
python scripts/testing/ssh_diag.py health   # live sensor snapshot (if lab up)
sagedral-ml config set capture.interface=eth1 ips.ignored_addresses=10.0.0.1
```
