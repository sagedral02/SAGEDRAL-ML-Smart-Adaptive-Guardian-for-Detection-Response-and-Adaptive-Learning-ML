#!/usr/bin/env python3
"""SAGEDRAL-ML autonomous test + gap-audit runner.

Runs every check that can run on the current machine (Linux, Windows or a VM),
writes the result into ``testing-reports/`` inside the repo and can commit and
push that folder, so the developer only has to ``git pull`` to see what is still
missing. No second computer or second agent is needed.

Outputs (all in ``testing-reports/``):
  GAPS.log      one line per open gap (what is still missing / failing)
  latest.md     full human-readable report of the last run
  latest.json   same data, machine-readable
  history.jsonl one summary line per run (trend)

Usage:
  python scripts/autotest/autotest.py                 # one run
  python scripts/autotest/autotest.py --push          # run, commit and push reports
  python scripts/autotest/autotest.py --loop 600      # run every 10 minutes
  python scripts/autotest/autotest.py --watch 120 --auto-pull --push
        # poll origin every 2 min; on a new commit: pull, test, push the report

Only the standard library is required; project dependencies are needed only for
the stages that use them (those stages report SKIP/FAIL instead of crashing).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REPORT_DIR = REPO / "testing-reports"
IS_WINDOWS = os.name == "nt"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# --------------------------------------------------------------------------- helpers
def repo_python() -> str:
    for rel in ("venv/Scripts/python.exe", "venv/bin/python", ".venv/Scripts/python.exe", ".venv/bin/python"):
        p = REPO / rel
        if p.exists():
            return str(p)
    return sys.executable


def run(cmd, timeout=900, cwd=REPO, env=None):
    """Run a command, never raise. Returns (rc, combined_output)."""
    try:
        cp = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=env,
        )
        return cp.returncode, (cp.stdout or "") + (cp.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"")
        out = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
        return 124, f"TIMEOUT after {timeout}s\n{out}"
    except FileNotFoundError as exc:
        return 127, f"command not found: {exc}"
    except Exception as exc:  # noqa: BLE001
        return 1, f"{type(exc).__name__}: {exc}"


def read(rel: str) -> str:
    p = REPO / rel
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def read_glob(pattern: str) -> str:
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in REPO.glob(pattern) if p.is_file())


def tail(text: str, n: int = 40) -> str:
    return "\n".join(text.strip().splitlines()[-n:])


class Report:
    def __init__(self):
        self.stages = []
        self.gaps = []

    def stage(self, name, status, detail="", seconds=0.0):
        print(f"[autotest] stage {name}: {status} ({seconds:.0f}s)", flush=True)
        self.stages.append({"name": name, "status": status, "detail": detail, "seconds": round(seconds, 1)})

    def gap(self, gid, severity, title, evidence="", hint="", ref=""):
        self.gaps.append({"id": gid, "severity": severity, "title": title,
                          "evidence": evidence.strip()[:600], "hint": hint, "ref": ref})


# --------------------------------------------------------------------------- stages
def stage_env(rep: Report, py: str):
    t = time.time()
    code = ("import importlib,json;mods=['fastapi','sqlalchemy','pydantic','sklearn','lightgbm','numpy','pandas',"
            "'alembic','uvicorn','pytest'];r={}\n"
            "for m in mods:\n"
            "    try: importlib.import_module(m); r[m]=True\n"
            "    except Exception as e: r[m]=str(e)[:80]\n"
            "print(json.dumps(r))")
    rc, out = run([py, "-c", code], timeout=120)
    missing = []
    try:
        res = json.loads(out.strip().splitlines()[-1])
        missing = [m for m, v in res.items() if v is not True]
    except Exception:  # noqa: BLE001
        missing = ["<cannot import-check>"]
        res = {}
    ver = platform.python_version()
    if missing:
        rep.stage("env", "FAIL", f"python={py} ({ver}); missing: {', '.join(missing)}", time.time() - t)
        rep.gap("ENV-001", "high", "Dependency Python belum terpasang untuk test",
                f"missing: {', '.join(missing)} (python={py})",
                f'jalankan: "{py}" -m pip install -r requirements.txt pytest && "{py}" -m pip install -e .')
    else:
        rep.stage("env", "PASS", f"python={py} ({ver}) all core deps importable", time.time() - t)
    return not missing


def stage_compile(rep: Report, py: str):
    t = time.time()
    rc, out = run([py, "-m", "compileall", "-q", "sagedral_ml", "scripts", "tests"], timeout=300)
    if rc == 0:
        rep.stage("compile", "PASS", "compileall OK", time.time() - t)
    else:
        rep.stage("compile", "FAIL", tail(out, 15), time.time() - t)
        rep.gap("BUILD-001", "critical", "Syntax error pada kode Python", tail(out, 8), "perbaiki file yang disebut")


def stage_pytest(rep: Report, py: str, quick: bool):
    t = time.time()
    cmd = [py, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", "-rfE", "--tb=short"]
    if quick:
        cmd += ["-x"]
    rc, out = run(cmd, timeout=1800)
    summary = tail(out, 3).replace("\n", " | ")
    if rc == 0:
        rep.stage("pytest", "PASS", summary, time.time() - t)
        return
    if rc == 127 or "No module named pytest" in out:
        rep.stage("pytest", "SKIP", "pytest tidak terpasang", time.time() - t)
        return
    rep.stage("pytest", "FAIL", summary, time.time() - t)
    fails = re.findall(r"^(?:FAILED|ERROR) (\S+)(?: - (.*))?$", out, flags=re.M)
    if not fails:
        rep.gap("TEST-000", "high", "pytest gagal (tidak terparse)", tail(out, 15), "lihat testing-reports/pytest.txt")
    for i, (node, msg) in enumerate(fails[:60], 1):
        rep.gap(f"TEST-{i:03d}", "high", f"Test gagal: {node}", msg or "", "jalankan test ini secara lokal dan perbaiki")
    (REPORT_DIR / "pytest.txt").write_text(out[-60000:], encoding="utf-8")


def _has(text: str, *needles, any_=False):
    hits = [n for n in needles if re.search(n, text, flags=re.I)]
    return bool(hits) if any_ else len(hits) == len(needles)


def stage_checklist(rep: Report):
    """Static readiness audit of peskiza.md sec.14.4 / 17 / 18.B against the code."""
    t = time.time()
    install = read("install.sh") + read("scripts/install.sh")
    uninstall = read("scripts/uninstall.sh")
    cli = read("sagedral_ml/cli.py")
    pyproject = read("pyproject.toml")
    train = read("sagedral_ml/scripts/train_model.py")
    model_router = read("sagedral_ml/api/routers/model.py")
    extractor = read("sagedral_ml/features/extractor.py")
    detection = read_glob("sagedral_ml/detection/*.py")
    ui = read_glob("sagedral_ml/dashboard/src/**/*.jsx") + read_glob("sagedral_ml/dashboard/src/**/*.js")
    adaptive = read("sagedral_ml/adaptive.py") + read("sagedral_ml/adaptive_drift.py")
    units = read_glob("systemd/*.service") + read_glob("deploy/**/*.service")

    checks = [
        # id, sev, title, ok, hint, ref
        ("PROD-001", "high", "install.sh: opsi --db postgres + driver [postgres] + migrate",
         _has(install, r"--db", r"postgresql", r"\[postgres\]", r"migrate"),
         "lengkapi installer sekali-jalan (apt postgresql, role/db, pip .[postgres], migrate)", "§17.E/§18.B#1"),
        ("PROD-002", "medium", "pyproject extras 'postgres' (asyncpg + psycopg2-binary)",
         _has(pyproject, r"asyncpg", r"psycopg2"), "tambahkan extras postgres di pyproject.toml", "§17.E"),
        ("PROD-003", "medium", "systemd unit menunggu postgresql (After/Wants)",
         _has(units + install, r"After=\.?\*?postgresql|After=postgresql\.service"), "tambah After=postgresql.service Wants=postgresql.service", "§17.E #7"),
        ("PROD-004", "medium", "uninstall.sh/backup punya cabang PostgreSQL (pg_dump)",
         _has(read("sagedral_ml/database/backup.py") + cli, r"pg_dump") and _has(uninstall, r"postgres|pg_"),
         "tambah cabang PostgreSQL di scripts/uninstall.sh (backup.py sudah punya pg_dump)", "§18.B#9"),
        ("API-001", "high", "Endpoint upload dataset training (POST /model/datasets/upload)",
         _has(model_router, r"datasets/upload"), "implement endpoint upload ZIP admin-only", "§17.J(c)"),
        ("API-002", "high", "Endpoint daftar/hapus dataset (GET/DELETE /model/datasets)",
         _has(model_router, r'"/datasets"', r"datasets/\{"), "implement list + delete dataset", "§17.J(c)"),
        ("API-003", "high", "Endpoint latih dari dataset (POST /model/train)",
         _has(model_router, r'"/train"'), "implement train background + quality gate", "§17.J(c)"),
        ("ML-001", "medium", "Header CICIDS2018 (Dst Port/Protocol) dipetakan di train_model",
         _has(train, r"dst port"), "tambah alias header 2018", "§17.J(b)"),
        ("ML-002", "high", "Penanganan class imbalance Botnet/Infiltration (oversample/class_weight)",
         _has(train, r"oversample|class_weight|SMOTE|balanced", any_=True),
         "oversample/augment kelas langka", "§14.4/F-015"),
        ("ML-003", "medium", "Data sintetis Exfiltration dalam training",
         _has(train + read_glob("sagedral_ml/data/*.py"), r"exfiltration"), "buat generator data sintetis exfiltration", "F-015"),
        ("ML-004", "high", "Auto-retrain saat drift (adaptive)",
         _has(adaptive, r"retrain") and _has(adaptive, r"psi|drift"), "bangun auto-retrain-on-drift", "§14.5"),
        ("DET-001", "high", "Flow berumur panjang diemit berkala (active-flow timeout) F-017",
         _has(extractor, r"active_?flow|active_timeout|long_lived", any_=True), "emisi flow berkala di extractor", "F-017"),
        ("DET-002", "high", "Korelasi per-destinasi multi-protokol (UDP flood, brute force) F-013/F-014",
         _has(detection, r"BEH-\d+") and _has(detection, r"udp", r"per_?dst|dst_?(ip|key)|destination", any_=False),
         "tambah behaviour rule per-destinasi UDP/TCP-auth", "F-013/F-014"),
        ("DET-003", "high", "Deteksi port scan terdistribusi F-010",
         _has(detection, r"distributed|multi_?source|many_sources", any_=True), "korelasi scan lintas-source", "F-010"),
        ("DET-004", "low", "Inspeksi payload L7 (WebAttack SQLi/XSS) F-016/F-018",
         _has(detection, r"sql\s*injection|union\s+select|payload|<script", any_=True), "opsional; berat", "F-018"),
        ("UI-001", "medium", "Pusat notifikasi persisten (bell + unread) di dashboard",
         _has(ui, r"bell", r"unread"), "tambah komponen lonceng + badge unread", "§17.A"),
        ("UI-002", "medium", "Riwayat blokir (termasuk auto-unblock) di Blocked IPs",
         _has(ui, r"history|riwayat", any_=True) and _has(read("sagedral_ml/dashboard/src/pages/BlockedIPs.jsx"), r"history|riwayat|include_inactive|inactive", any_=True),
         "tampilkan blokir historis", "§17.C"),
        ("UI-003", "low", "Label waktu relatif pada grafik live (tahan jam loncat)",
         _has(ui, r"relative|\-\$\{|ago", any_=True), "plot berdasarkan urutan + label relatif", "§17.D-2"),
        ("UI-004", "medium", "Menu 'Data Training' (upload ZIP + latih) di dashboard",
         _has(ui, r"datasets", r"upload", any_=False), "tambah halaman Data Training", "§17.J(c)"),
        ("UI-005", "low", "Build statis dashboard (static/index.html) tersedia",
         (REPO / "sagedral_ml/static/index.html").exists(), "npm install && npm run build", "§19.2"),
    ]
    open_n = 0
    for cid, sev, title, ok, hint, ref in checks:
        if not ok:
            open_n += 1
            rep.gap(cid, sev, title, "", hint, ref)
    status = "PASS" if not open_n else "WARN"
    rep.stage("checklist", status, f"{len(checks) - open_n}/{len(checks)} item terpenuhi; {open_n} belum", time.time() - t)


def stage_offline_eval(rep: Report, py: str, dataset: str | None):
    t = time.time()
    ds = dataset or os.environ.get("SAGEDRAL_DATASET")
    script = REPO / "scripts/testing/eval_all_classes.py"
    if not ds or not Path(ds).exists():
        rep.stage("offline-eval", "SKIP", "set --dataset atau env SAGEDRAL_DATASET (folder CSV CICIDS) untuk evaluasi 9 kelas", time.time() - t)
        return
    rc, out = run([py, str(script), "--dataset", ds], timeout=3600)
    if rc != 0:
        rep.stage("offline-eval", "FAIL", tail(out, 12), time.time() - t)
        rep.gap("EVAL-000", "medium", "eval_all_classes.py gagal dijalankan", tail(out, 8), "cek argumen/dataset")
        return
    rep.stage("offline-eval", "PASS", tail(out, 12).replace("\n", " | "), time.time() - t)
    targets = {"Botnet": 0.85, "Infiltration": 0.70}
    for cls, thr in targets.items():
        m = re.search(rf"{cls}\D{{0,30}}?(\d+(?:\.\d+)?)\s*%", out)
        if m and float(m.group(1)) / 100 < thr:
            rep.gap(f"EVAL-{cls[:3].upper()}", "high", f"Recall {cls} {m.group(1)}% < target {int(thr*100)}%",
                    "", "retrain 100k/kelas + oversample", "§18.B#3")


def stage_logs(rep: Report):
    t = time.time()
    patterns = [
        (r"address already in use", "high", "LOG-BIND", "Port API 8000 bentrok (instance ganda / service lama belum mati)"),
        (r"Traceback \(most recent call last\)", "high", "LOG-TRACE", "Traceback di log runtime"),
        (r"\[CRITICAL\]", "high", "LOG-CRIT", "Entri CRITICAL di log"),
        (r"\[ERROR\](?!.*address already in use)", "medium", "LOG-ERR", "Entri ERROR di log"),
    ]
    seen_any = False
    for name in ("sagedral-ml.log", "sagedral_full_debug.log"):
        p = REPO / name
        if not p.exists():
            continue
        seen_any = True
        size = p.stat().st_size
        with p.open("rb") as fh:
            fh.seek(max(0, size - 3_000_000))
            text = fh.read().decode("utf-8", "replace")
        for pat, sev, gid, title in patterns:
            lines = [ln for ln in text.splitlines() if re.search(pat, ln)]
            if lines:
                rep.gap(f"{gid}:{name}", sev, f"{title} ({len(lines)}x di {name})",
                        lines[-1][:300], "buka log tersebut di sekitar baris ini")
    rep.stage("log-scan", "PASS" if seen_any else "SKIP",
              "log repo dipindai (3 MB terakhir)" if seen_any else "tidak ada log di repo", time.time() - t)


def stage_system(rep: Report, url: str | None):
    t = time.time()
    notes = []
    if url:
        try:
            import urllib.request
            with urllib.request.urlopen(url.rstrip("/") + "/healthz", timeout=8) as r:
                body = r.read(300).decode("utf-8", "replace")
                notes.append(f"healthz {r.status}: {body[:80]}")
        except Exception as exc:  # noqa: BLE001
            rep.gap("SYS-HEALTH", "high", f"/healthz tidak dapat dijangkau di {url}", str(exc), "service mati / port salah")
            notes.append(f"healthz FAIL {exc}")
    if sys.platform.startswith("linux") and shutil.which("systemctl"):
        rc, out = run(["systemctl", "is-active", "sagedral-ml"], timeout=15)
        state = out.strip()
        notes.append(f"systemd sagedral-ml={state}")
        if state != "active":
            rep.gap("SYS-SVC", "high", f"service sagedral-ml tidak aktif ({state})", "", "sudo systemctl status sagedral-ml; journalctl -u sagedral-ml -n 80")
        if shutil.which("nft") and os.geteuid() == 0:
            rc, out = run(["nft", "list", "table", "inet", "sagedral"], timeout=15)
            notes.append("nft table inet sagedral " + ("OK" if rc == 0 else "MISSING"))
            if rc != 0:
                rep.gap("SYS-NFT", "medium", "nftables table 'inet sagedral' tidak ada", tail(out, 3), "restart service / cek IPS")
    else:
        notes.append(f"{platform.system()}: cek service/nftables dilewati (hanya Linux)")
    rep.stage("system", "PASS" if not any("FAIL" in n for n in notes) else "FAIL", "; ".join(notes), time.time() - t)


def stage_ui(rep: Report):
    t = time.time()
    dash = REPO / "sagedral_ml/dashboard"
    # Full path: on Windows npm is npm.cmd, which subprocess cannot find by bare name.
    npm = shutil.which("npm.cmd") if IS_WINDOWS else None
    npm = npm or shutil.which("npm")
    if not npm or not (dash / "package.json").exists():
        rep.stage("ui-build", "SKIP", "npm tidak ada (pasang Node LTS untuk uji build UI)", time.time() - t)
        return
    if not (dash / "node_modules").exists():
        rc, out = run([npm, "install", "--no-audit", "--no-fund"], cwd=dash, timeout=900)
        if rc != 0:
            rep.stage("ui-build", "FAIL", tail(out, 10), time.time() - t)
            rep.gap("UI-BUILD", "high", "npm install gagal", tail(out, 6), "")
            return
    rc, out = run([npm, "run", "build"], cwd=dash, timeout=900)
    ok = rc == 0
    rep.stage("ui-build", "PASS" if ok else "FAIL", tail(out, 6).replace("\n", " | "), time.time() - t)
    if not ok:
        rep.gap("UI-BUILD", "high", "npm run build gagal", tail(out, 8), "perbaiki error build React")


# --------------------------------------------------------------------------- output
def git(*args, timeout=120):
    return run(["git", *args], timeout=timeout, cwd=REPO)


def load_acks() -> dict:
    """testing-reports/acknowledged.txt: '<GAP-ID>  # reason' per line.

    For gaps that are fixed in code but still visible in historical evidence
    (e.g. an old log committed to the repo). Acked gaps are listed, not counted.
    """
    acks = {}
    p = REPORT_DIR / "acknowledged.txt"
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            gid, _, reason = line.partition("#")
            if gid.strip():
                acks[gid.strip()] = reason.strip()
    return acks


def write_reports(rep: Report, meta: dict):
    REPORT_DIR.mkdir(exist_ok=True)
    acks = load_acks()
    acked = [dict(g, ack=acks[g["id"]]) for g in rep.gaps if g["id"] in acks]
    gaps = sorted((g for g in rep.gaps if g["id"] not in acks), key=lambda g: (SEV_ORDER.get(g["severity"], 9), g["id"]))
    n_fail = sum(1 for s in rep.stages if s["status"] == "FAIL")
    summary = {**meta, "stages": rep.stages, "gaps": gaps, "acknowledged": acked, "open_gaps": len(gaps), "failed_stages": n_fail}

    lines = [f"# SAGEDRAL-ML autotest GAPS  ({meta['finished']}  commit {meta['commit']}  host {meta['host']})",
             f"# open_gaps={len(gaps)} failed_stages={n_fail}  | baris kosong = tidak ada gap", ""]
    for g in gaps:
        ev = f" | bukti: {g['evidence'].splitlines()[0][:200]}" if g["evidence"] else ""
        lines.append(f"[{g['severity'].upper():8}] {g['id']:<22} {g['title']}{ev} | saran: {g['hint']} {('(' + g['ref'] + ')') if g['ref'] else ''}".rstrip())
    if acked:
        lines += ["", "# acknowledged (testing-reports/acknowledged.txt, tidak dihitung):"]
        lines += [f"[ACK     ] {g['id']:<22} {g['title']} | {g['ack']}" for g in acked]
    (REPORT_DIR / "GAPS.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    md = [f"# Laporan autotest", "",
          f"- Waktu: {meta['finished']}  (durasi {meta['duration_s']}s)",
          f"- Host: {meta['host']} / {meta['os']}  | Branch: {meta['branch']}  | Commit: {meta['commit']}{' (dirty)' if meta['dirty'] else ''}",
          f"- Gap terbuka: **{len(gaps)}**  | Stage gagal: **{n_fail}**", "", "## Stage", "",
          "| Stage | Status | Detik | Detail |", "|---|---|---|---|"]
    for s in rep.stages:
        md.append(f"| {s['name']} | {s['status']} | {s['seconds']} | {s['detail'].replace('|', '/')[:300]} |")
    md += ["", "## Gap (urut prioritas)", ""]
    if not gaps:
        md.append("Tidak ada gap.")
    for g in gaps:
        md.append(f"- **[{g['severity']}] {g['id']}** {g['title']}  {('_' + g['ref'] + '_') if g['ref'] else ''}")
        if g["evidence"]:
            md.append(f"  - bukti: `{g['evidence'].splitlines()[0][:240]}`")
        if g["hint"]:
            md.append(f"  - saran: {g['hint']}")
    (REPORT_DIR / "latest.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (REPORT_DIR / "latest.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    with (REPORT_DIR / "history.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"t": meta["finished"], "commit": meta["commit"], "host": meta["host"],
                             "open_gaps": len(gaps), "failed_stages": n_fail}) + "\n")
    return summary


def _identity_args():
    """Per-command fallback identity when the runner host has no git user set
    (fresh WSL/VM). Never written to any git config file."""
    args = []
    if git("config", "user.name")[0] != 0:
        args += ["-c", "user.name=sagedral-autotest"]
    if git("config", "user.email")[0] != 0:
        args += ["-c", f"user.email=autotest@{platform.node() or 'runner'}.local"]
    return args


def push_reports(branch: str):
    git("add", "testing-reports")
    rc, out = git("diff", "--cached", "--quiet", "--", "testing-reports")
    if rc == 0:
        return "no report changes"
    rc, out = git(*_identity_args(), "commit", "-m",
                  f"chore(autotest): report {dt.datetime.now():%Y-%m-%d %H:%M}", "--", "testing-reports")
    if rc != 0:
        return f"commit FAILED: {tail(out, 3)}"
    _, dirty = git("status", "--porcelain", "--untracked-files=no")
    if not dirty.strip():
        # Only rebase on a clean tree, never touch someone's uncommitted work.
        rc, out = git(*_identity_args(), "pull", "--rebase", "origin", branch, timeout=180)
        if rc != 0:
            git("rebase", "--abort")
            return f"pull --rebase FAILED (report committed locally): {tail(out, 3)}"
    rc, out = git("push", "origin", branch, timeout=180)
    return "pushed" if rc == 0 else f"push FAILED (report committed locally): {tail(out, 3)}"


def run_once(args) -> dict:
    t0 = time.time()
    REPORT_DIR.mkdir(exist_ok=True)
    py = repo_python()
    rep = Report()
    if stage_env(rep, py):
        stage_compile(rep, py)
        stage_pytest(rep, py, args.quick)
    else:
        rep.stage("compile", "SKIP", "env belum siap")
        rep.stage("pytest", "SKIP", "env belum siap")
    stage_checklist(rep)
    stage_offline_eval(rep, py, args.dataset)
    stage_logs(rep)
    stage_system(rep, args.url)
    if args.ui:
        stage_ui(rep)
    _, commit = git("rev-parse", "--short", "HEAD")
    _, branch = git("rev-parse", "--abbrev-ref", "HEAD")
    _, dirty = git("status", "--porcelain", "--", ".", ":!testing-reports")
    meta = {"finished": dt.datetime.now().isoformat(timespec="seconds"), "duration_s": round(time.time() - t0),
            "host": platform.node(), "os": f"{platform.system()} {platform.release()}",
            "commit": commit.strip(), "branch": branch.strip(), "dirty": bool(dirty.strip())}
    summary = write_reports(rep, meta)
    print(f"[autotest] {meta['finished']} commit={meta['commit']} gaps={summary['open_gaps']} failed_stages={summary['failed_stages']}", flush=True)
    if args.push:
        print("[autotest] git:", push_reports(meta["branch"]), flush=True)
    return summary


def _last_code_commit() -> str:
    _, rev = git("log", "-1", "--format=%H", "HEAD", "--", ".", ":(exclude)testing-reports")
    return rev.strip()


def watch(args):
    """Poll origin; when new commits arrive, pull (ff-only), test, push report."""
    last_seen = None
    while True:
        try:
            _, branch = git("rev-parse", "--abbrev-ref", "HEAD")
            branch = branch.strip()
            git("fetch", "origin", branch, timeout=120)
            _, remote = git("rev-parse", f"origin/{branch}")
            _, local = git("rev-parse", "HEAD")
            changed = remote.strip() != local.strip()
            if changed and args.auto_pull:
                _, dirty = git("status", "--porcelain", "--", ".", ":!testing-reports")
                if dirty.strip():
                    print("[autotest] ada perubahan lokal, auto-pull dilewati")
                else:
                    rc, out = git("pull", "--ff-only", "origin", branch, timeout=180)
                    print("[autotest] pull:", "ok" if rc == 0 else tail(out, 2))
            # Key on the newest commit that touches anything OUTSIDE
            # testing-reports/: the runner's own report commits must not
            # trigger another run (that looped: report -> new HEAD -> run ->
            # report ... every interval).
            code_rev = _last_code_commit()
            if code_rev != last_seen:
                run_once(args)
                last_seen = code_rev
        except Exception as exc:  # noqa: BLE001
            print(f"[autotest] watch error: {exc}", file=sys.stderr)
        time.sleep(args.watch)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--push", action="store_true", help="commit + push testing-reports/")
    ap.add_argument("--loop", type=int, default=0, metavar="SEC", help="ulangi tiap SEC detik")
    ap.add_argument("--watch", type=int, default=0, metavar="SEC", help="poll origin tiap SEC detik, uji saat commit berubah")
    ap.add_argument("--auto-pull", action="store_true", help="dengan --watch: git pull --ff-only otomatis")
    ap.add_argument("--quick", action="store_true", help="pytest berhenti di kegagalan pertama")
    ap.add_argument("--ui", action="store_true", help="juga uji npm build dashboard")
    ap.add_argument("--dataset", help="folder CSV CICIDS untuk eval_all_classes.py")
    ap.add_argument("--url", help="URL service live (mis. http://127.0.0.1:8000) untuk cek /healthz")
    args = ap.parse_args()
    os.chdir(REPO)
    if args.watch:
        watch(args)
    elif args.loop:
        while True:
            run_once(args)
            time.sleep(args.loop)
    else:
        s = run_once(args)
        sys.exit(1 if s["open_gaps"] or s["failed_stages"] else 0)


if __name__ == "__main__":
    main()
