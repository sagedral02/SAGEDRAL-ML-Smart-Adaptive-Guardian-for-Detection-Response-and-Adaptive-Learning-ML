"""
Training campaign: label the lab's OWN live traffic and retrain automatically.

Why this exists (peskiza.md sec13.5, 2026-12-05): a model trained only on
CICIDS2017/2018 never sees this network, so normal lab traffic keeps looking
"anomalous" (false positives) and drift (PSI) stays high. A campaign runs for
a chosen period (hours ... months). During it:

* The attacker console (scripts/testing/attacker_gui.py, "Kampanye" tab)
  alternates realistic NORMAL activity (idle 30 s -> normal requests -> idle
  ...) with attack scenarios covering every class in ``ATTACK_CLASSES``.
  Before each attack it opens a *label window* here
  (``POST /api/v1/campaign/windows``: class, source IPs, target, time) and
  closes it afterwards. Labels therefore come from the schedule = ground
  truth, never from the detector's own guesses (no self-poisoning).
* Every flow the sensor finishes is copied (non-destructively, via the
  aggregator tap) into ``CampaignRecorder``. Flows matching an open window
  get that window's class; lab-originated flows outside every window are
  NORMAL; anything ambiguous (e.g. unrelated traffic *during* an attack
  window) is dropped rather than guessed.
* Rows are written as canonical-feature CSVs under
  ``<data_dir>/campaign/<campaign_id>/flows-YYYYMMDD.csv`` with a per-class
  daily cap (floods produce millions of flows).
* ``run_adaptive_retrain`` retrains on (uploaded public datasets + all
  campaign data) every ``campaign.retrain_interval_hours`` once enough new
  rows exist. Campaign data is passed as ``priority_paths`` so it keeps its
  own per-class cap and becomes the drift reference; the candidate must pass
  the quality gate before it is published (old versions stay for rollback).
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import queue
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from sagedral_ml.detection.ml_engine import ATTACK_CLASSES, FEATURE_NAMES

logger = logging.getLogger("sagedral_ml.data.campaign")

MAX_CAMPAIGN_SECONDS = 400 * 86400          # ~13 months
MAX_WINDOW_SECONDS = 6 * 3600               # one attack slot can never label > 6 h
WINDOW_GRACE_BEFORE = 2.0                   # clock skew between attacker PC and sensor
WINDOW_GRACE_AFTER = 75.0                   # flows finish (idle/active timeout) after the attack stops
# Lab-originated traffic outside attack windows = NORMAL. 10.10.10.0/24 is the
# management segment: the admin Wi-Fi on the MikroTik is NAT-ed to 10.10.10.2,
# so dashboard use over Wi-Fi arrives from there and was flagged DDoS.
DEFAULT_NORMAL_NETWORKS = ("192.168.88.0/24", "192.168.20.0/24", "10.10.10.0/24")
DEFAULT_MAX_ROWS_PER_CLASS_PER_DAY = 50000
CSV_COLUMNS = list(FEATURE_NAMES) + ["label"]


def _now() -> float:
    return time.time()


def _networks(values: Iterable[str]) -> List[ipaddress._BaseNetwork]:
    nets = []
    for value in values or ():
        try:
            nets.append(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError:
            logger.warning("Ignoring invalid campaign network %r", value)
    return nets


def _match_owner(path: Path, reference: Path) -> None:
    """When run as root (``sudo sagedral-ml campaign token``), hand files to the
    service account that owns the data dir — otherwise the service (User=
    sagedral) gets PermissionError on its own campaign files."""
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            st = reference.stat()
            os.chown(str(path), st.st_uid, st.st_gid)
    except OSError:
        pass


def _in_networks(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets)


class CampaignManager:
    """Persistent campaign state + flow labelling + CSV writer (thread-safe)."""

    def __init__(
        self,
        root: str,
        normal_networks: Iterable[str] = DEFAULT_NORMAL_NETWORKS,
        max_rows_per_class_per_day: int = DEFAULT_MAX_ROWS_PER_CLASS_PER_DAY,
        token: str = "",
        clock=_now,
        suspend_lab_blocking: bool = True,
        orphan_timeout_seconds: float = 1800,
    ) -> None:
        self.root = Path(root)
        self.normal_networks = _networks(normal_networks)
        self.max_rows_per_class_per_day = max(1, int(max_rows_per_class_per_day))
        self._configured_token = str(token or "").strip()
        self.suspend_lab_blocking = bool(suspend_lab_blocking)
        # Auto-stop a campaign no attacker console has contacted for this long
        # (laptop shut down, GUI crashed, start reply lost). 0 disables.
        self.orphan_timeout_seconds = max(0.0, float(orphan_timeout_seconds or 0))
        self._clock = clock
        self._lock = threading.RLock()
        self._state: Dict[str, Any] = {}
        self._dirty = False
        self._day_counts: Dict[str, Dict[str, int]] = {}  # day -> label -> rows written
        self._load()

    # ------------------------------------------------------------ persistence
    def _ensure_dir(self, path: Path) -> None:
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
        for item in (self.root, path):
            if item.exists():
                _match_owner(item, self.root.parent)

    @property
    def state_path(self) -> Path:
        return self.root / "state.json"

    def _load(self) -> None:
        try:
            self._state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self._state = {}
        except (OSError, ValueError) as exc:
            logger.error("Campaign state unreadable (%s); starting empty.", exc)
            self._state = {}
        self._state.setdefault("campaign", None)
        self._state.setdefault("history", [])
        self._state.setdefault("retrain", {"last_at": 0.0, "rows_at_last": 0, "last_result": None})

    def save(self, force: bool = False) -> None:
        with self._lock:
            if not (self._dirty or force):
                return
            self._ensure_dir(self.root)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
            _match_owner(tmp, self.root.parent)
            os.replace(tmp, self.state_path)
            self._dirty = False

    # ------------------------------------------------------------ token
    @property
    def token_path(self) -> Path:
        return self.root / "token"

    def token(self) -> str:
        """Shared secret the attacker console sends as ``X-Campaign-Token``."""
        if self._configured_token:
            return self._configured_token
        with self._lock:
            try:
                value = self.token_path.read_text(encoding="utf-8").strip()
                if value:
                    return value
            except FileNotFoundError:
                pass
            self._ensure_dir(self.root)
            value = secrets.token_urlsafe(24)
            fd = os.open(str(self.token_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(value + "\n")
            _match_owner(self.token_path, self.root.parent)
            return value

    def check_token(self, presented: Optional[str]) -> bool:
        if not presented:
            return False
        expected = self.token()
        return hmac.compare_digest(
            hashlib.sha256(presented.strip().encode()).digest(),
            hashlib.sha256(expected.encode()).digest(),
        )

    # ------------------------------------------------------------ lifecycle
    def _campaign(self) -> Optional[Dict[str, Any]]:
        camp = self._state.get("campaign")
        if camp and camp.get("active"):
            now = self._clock()
            if now >= float(camp["ends_at"]):
                self._finish(camp, "duration_reached")
            elif self.orphan_timeout_seconds and now - float(camp.get("client_seen_at") or camp["started_at"]) > self.orphan_timeout_seconds:
                self._finish(camp, "no_client")
        return camp

    def touch_client(self) -> None:
        """Attacker console heartbeat (every token-authenticated API call)."""
        with self._lock:
            camp = self._state.get("campaign")
            if camp and camp.get("active"):
                camp["client_seen_at"] = self._clock()
                self._dirty = True

    def is_active(self) -> bool:
        with self._lock:
            camp = self._campaign()
            return bool(camp and camp.get("active"))

    def start(self, name: str, duration_seconds: float) -> Dict[str, Any]:
        duration = float(duration_seconds)
        if not 60 <= duration <= MAX_CAMPAIGN_SECONDS:
            raise ValueError("duration_seconds must be between 60 and %d" % MAX_CAMPAIGN_SECONDS)
        with self._lock:
            camp = self._campaign()
            if camp and camp.get("active"):
                raise RuntimeError("A campaign is already running (%s)" % camp.get("name"))
            now = self._clock()
            cid = time.strftime("%Y%m%d-%H%M%S", time.localtime(now)) + "-" + uuid.uuid4().hex[:6]
            self._state["campaign"] = {
                "id": cid,
                "name": (str(name or "").strip() or cid)[:80],
                "active": True,
                "started_at": now,
                "ends_at": now + duration,
                "duration_seconds": duration,
                "stopped_at": None,
                "stop_reason": None,
                "windows": [],
                "counts": {label: 0 for label in ATTACK_CLASSES},
                "skipped": {"ambiguous": 0, "not_lab": 0, "capped": 0},
                "client_seen_at": now,
            }
            self._ensure_dir(self.root / cid)
            self._day_counts = {}
            self._dirty = True
            self.save()
            logger.info("Training campaign %s started for %.0fs", cid, duration)
            return self.status()

    def _finish(self, camp: Dict[str, Any], reason: str) -> None:
        camp["active"] = False
        camp["stopped_at"] = self._clock()
        camp["stop_reason"] = reason
        for window in camp.get("windows", []):
            if window.get("closed_at") is None:
                window["closed_at"] = camp["stopped_at"]
        self._state["history"] = (self._state.get("history") or [])[-49:] + [
            {k: camp.get(k) for k in ("id", "name", "started_at", "stopped_at", "stop_reason", "counts")}
        ]
        self._dirty = True
        logger.info("Training campaign %s finished (%s): %s", camp.get("id"), reason, camp.get("counts"))

    def stop(self, reason: str = "stopped") -> Dict[str, Any]:
        with self._lock:
            camp = self._campaign()
            if camp and camp.get("active"):
                self._finish(camp, reason)
                self.save()
            return self.status()

    # ------------------------------------------------------------ label windows
    def open_window(
        self,
        label: str,
        src_ips: Iterable[str] = (),
        target: Optional[str] = None,
        spoofed: bool = False,
        max_seconds: float = 900,
        scenario: str = "",
    ) -> Dict[str, Any]:
        if label not in ATTACK_CLASSES or label == "NORMAL":
            raise ValueError("label must be one of %s" % ", ".join(ATTACK_CLASSES[1:]))
        ips = []
        for ip in src_ips or ():
            ipaddress.ip_address(str(ip).strip())  # raises ValueError
            ips.append(str(ip).strip())
        if target:
            ipaddress.ip_address(str(target).strip())
        if not ips and not (spoofed and target):
            raise ValueError("a window needs src_ips, or spoofed=true with a target")
        max_seconds = min(max(float(max_seconds), 5.0), MAX_WINDOW_SECONDS)
        with self._lock:
            camp = self._campaign()
            if not (camp and camp.get("active")):
                raise RuntimeError("No active campaign")
            now = self._clock()
            window = {
                "id": uuid.uuid4().hex[:12],
                "label": label,
                "scenario": str(scenario or "")[:40],
                "src_ips": ips,
                "target": str(target).strip() if target else None,
                "spoofed": bool(spoofed),
                "start": now,
                "planned_end": now + max_seconds,
                "closed_at": None,
            }
            camp["windows"].append(window)
            # Keep state bounded on month-long campaigns: drop windows whose
            # flows can no longer arrive.
            horizon = now - 3600
            camp["windows"] = [w for w in camp["windows"] if self._window_end(w) >= horizon][-2000:]
            self._dirty = True
            self.save()
            return dict(window)

    def close_window(self, window_id: str) -> Dict[str, Any]:
        with self._lock:
            camp = self._state.get("campaign") or {}
            for window in camp.get("windows", []):
                if window["id"] == window_id:
                    if window.get("closed_at") is None:
                        window["closed_at"] = min(self._clock(), window["planned_end"])
                        self._dirty = True
                        self.save()
                    return dict(window)
        raise KeyError(window_id)

    @staticmethod
    def _window_end(window: Dict[str, Any]) -> float:
        closed = window.get("closed_at")
        return float(closed if closed is not None else window["planned_end"])

    # ------------------------------------------------------------ labelling
    def label_for(self, src_ip: str, dst_ip: str, start_time: float) -> Optional[str]:
        """Class for one finished flow, or None to skip it.

        * matches an attack window          -> that window's class
        * inside any window but no match    -> None (ambiguous, never guessed)
        * lab-originated, outside windows   -> NORMAL
        * anything else (internet noise...) -> None
        """
        with self._lock:
            camp = self._campaign()
            if not camp or (not camp.get("active") and not self._within_campaign(camp, start_time)):
                return None
            if start_time < float(camp["started_at"]) or start_time > float(camp.get("stopped_at") or camp["ends_at"]):
                return None
            overlapping = False
            for window in camp.get("windows", []):
                if not (window["start"] - WINDOW_GRACE_BEFORE <= start_time <= self._window_end(window) + WINDOW_GRACE_AFTER):
                    continue
                overlapping = True
                if src_ip in window["src_ips"] or dst_ip in window["src_ips"]:
                    return window["label"]
                if window["spoofed"] and window["target"] == dst_ip and not _in_networks(src_ip, self.normal_networks):
                    return window["label"]
            if overlapping:
                return None
            if _in_networks(src_ip, self.normal_networks):
                return "NORMAL"
            return None

    @staticmethod
    def _within_campaign(camp: Dict[str, Any], start_time: float) -> bool:
        # Flows of a just-stopped campaign still drain for a minute.
        stopped = camp.get("stopped_at")
        return bool(stopped) and start_time <= float(stopped)

    def _skip(self, key: str) -> None:
        camp = self._state.get("campaign")
        if camp:
            camp["skipped"][key] = int(camp["skipped"].get(key, 0)) + 1
            self._dirty = True

    def record_flows(self, flows: Iterable[Any]) -> int:
        """Label and append a batch of FlowRecords; returns rows written."""
        by_file: Dict[Path, List[Dict[str, Any]]] = {}
        with self._lock:
            camp = self._campaign()
            if not camp:
                return 0
            if not camp.get("active") and self._clock() > float(camp.get("stopped_at") or 0) + WINDOW_GRACE_AFTER:
                return 0  # finished campaign fully drained; ignore traffic
            for flow in flows:
                label = self.label_for(flow.src_ip, flow.dst_ip, float(flow.start_time))
                if label is None:
                    in_window = any(
                        w["start"] - WINDOW_GRACE_BEFORE <= float(flow.start_time) <= self._window_end(w) + WINDOW_GRACE_AFTER
                        for w in camp.get("windows", [])
                    )
                    self._skip("ambiguous" if in_window else "not_lab")
                    continue
                day = time.strftime("%Y%m%d", time.localtime(float(flow.start_time)))
                per_day = self._day_counts.get(day)
                if per_day is None:
                    # Recount from disk ONCE per day (after a restart). NOT
                    # setdefault(day, recount()): that evaluates the recount for
                    # every flow, re-reading the whole day's CSV under the lock
                    # and starving the API thread (dashboard hung, 2026-12-06).
                    per_day = self._day_counts[day] = self._existing_day_counts(camp["id"], day)
                if per_day.get(label, 0) >= self.max_rows_per_class_per_day:
                    self._skip("capped")
                    continue
                per_day[label] = per_day.get(label, 0) + 1
                row = flow.to_feature_vector()
                row["label"] = label
                by_file.setdefault(self.root / camp["id"] / ("flows-%s.csv" % day), []).append(row)
                camp["counts"][label] = int(camp["counts"].get(label, 0)) + 1
                self._dirty = True
            written = 0
            for path, rows in by_file.items():
                self._ensure_dir(path.parent)
                new = not path.exists()
                with open(path, "a", newline="", encoding="utf-8") as handle:
                    writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS, extrasaction="ignore")
                    if new:
                        writer.writeheader()
                    writer.writerows(rows)
                written += len(rows)
            return written

    def _existing_day_counts(self, campaign_id: str, day: str) -> Dict[str, int]:
        """Rebuild today's per-class counts after a service restart."""
        path = self.root / campaign_id / ("flows-%s.csv" % day)
        counts: Dict[str, int] = {}
        if not path.exists():
            return counts
        try:
            with open(path, newline="", encoding="utf-8") as handle:
                for row in csv.DictReader(handle):
                    counts[row.get("label", "")] = counts.get(row.get("label", ""), 0) + 1
        except (OSError, csv.Error) as exc:
            logger.warning("Could not recount %s: %s", path, exc)
        return counts

    # ------------------------------------------------------------ datasets / retrain bookkeeping
    def dataset_files(self) -> List[str]:
        if not self.root.exists():
            return []
        return sorted(str(p) for p in self.root.glob("*/flows-*.csv") if p.is_file())

    def total_rows(self) -> int:
        total = 0
        for path in self.dataset_files():
            try:
                with open(path, "rb") as handle:
                    total += max(0, sum(1 for _ in handle) - 1)
            except OSError:
                pass
        return total

    def retrain_info(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state.get("retrain") or {})

    def mark_retrained(self, result: Dict[str, Any], rows: int) -> None:
        with self._lock:
            info = self._state.setdefault("retrain", {})
            info["last_at"] = self._clock()
            info["last_result"] = result
            if result.get("trained"):
                info["rows_at_last"] = int(rows)
            self._dirty = True
            self.save()

    # ------------------------------------------------------------ training mode
    def is_lab_host(self, ip: str) -> bool:
        return _in_networks(ip, self.normal_networks)

    def protects(self, ip: str) -> bool:
        """Training mode: while a campaign runs, lab hosts are alerted on but
        never auto-blocked — a false-positive block of the attacker/victim would
        cut the campaign API and the very NORMAL traffic meant to fix that FP."""
        return self.suspend_lab_blocking and self.is_lab_host(ip) and self.is_active()

    # ------------------------------------------------------------ status
    def status(self) -> Dict[str, Any]:
        with self._lock:
            camp = self._campaign()
            now = self._clock()
            out: Dict[str, Any] = {"active": False, "campaign": None, "now": now,
                                   "retrain": dict(self._state.get("retrain") or {}),
                                   "history": list(self._state.get("history") or [])[-10:]}
            if camp:
                view = {k: v for k, v in camp.items() if k != "windows"}
                view["remaining_seconds"] = max(0.0, float(camp["ends_at"]) - now) if camp.get("active") else 0.0
                view["open_windows"] = [w for w in camp.get("windows", []) if w.get("closed_at") is None and w["planned_end"] > now]
                view["window_count"] = len(camp.get("windows", []))
                out["campaign"] = view
                out["active"] = bool(camp.get("active"))
            return out


# ---------------------------------------------------------------- recorder thread
class CampaignRecorder(threading.Thread):
    """Drains the aggregator tap queue into the CampaignManager."""

    def __init__(
        self,
        manager: CampaignManager,
        tap: "queue.Queue",
        stop_event: threading.Event,
        skip_flow=None,
    ) -> None:
        super().__init__(name="sagedral-campaign-recorder", daemon=True)
        self.manager = manager
        self.tap = tap
        self.stop_event = stop_event
        self.skip_flow = skip_flow

    def run(self) -> None:
        last_save = time.time()
        while not self.stop_event.is_set():
            batch = []
            try:
                batch.append(self.tap.get(timeout=1.0))
                while len(batch) < 1000:
                    batch.append(self.tap.get_nowait())
            except queue.Empty:
                pass
            if batch and self.skip_flow is not None:
                batch = [f for f in batch if not self.skip_flow(f)]
            if batch:
                try:
                    self.manager.record_flows(batch)
                except Exception:  # noqa: BLE001 - recorder must never die
                    logger.exception("Campaign recorder failed on a batch")
            if time.time() - last_save > 30:
                try:
                    self.manager.save()
                except OSError as exc:
                    logger.warning("Campaign state save failed: %s", exc)
                last_save = time.time()
        self.manager.save()


# ---------------------------------------------------------------- singleton
_manager: Optional[CampaignManager] = None
_manager_lock = threading.Lock()


def get_campaign_manager(config=None) -> CampaignManager:
    global _manager
    with _manager_lock:
        if _manager is None:
            if config is None:
                from sagedral_ml.config import get_config

                config = get_config()
            data_dir = str(config.get("general", "data_dir", "/var/lib/sagedral-ml") or "/var/lib/sagedral-ml")
            _manager = CampaignManager(
                root=os.path.join(data_dir, "campaign"),
                normal_networks=config.get("campaign", "normal_networks", list(DEFAULT_NORMAL_NETWORKS)) or DEFAULT_NORMAL_NETWORKS,
                max_rows_per_class_per_day=int(config.get("campaign", "max_rows_per_class_per_day", DEFAULT_MAX_ROWS_PER_CLASS_PER_DAY) or DEFAULT_MAX_ROWS_PER_CLASS_PER_DAY),
                token=str(config.get("campaign", "token", "") or ""),
                suspend_lab_blocking=bool(config.get("campaign", "suspend_lab_blocking", True)),
                orphan_timeout_seconds=float(config.get("campaign", "orphan_timeout_seconds", 1800) or 0),
            )
        return _manager


def reset_campaign_manager() -> None:
    """Tests / reset script: drop the cached singleton."""
    global _manager
    with _manager_lock:
        _manager = None


# ---------------------------------------------------------------- adaptive retrain
def base_dataset_paths(config) -> List[str]:
    """Public datasets the adaptive model is trained on together with lab data:
    every dataset uploaded via the dashboard + ``ml.base_dataset_dir``."""
    data_dir = str(config.get("general", "data_dir", "/var/lib/sagedral-ml") or "/var/lib/sagedral-ml")
    # Same defaults as api/routers/model.py (dashboard upload + include_base).
    datasets_root = str(config.get("ml", "dataset_upload_dir", os.path.join(data_dir, "datasets", "uploads")) or os.path.join(data_dir, "datasets", "uploads"))
    paths: List[str] = []
    base = str(config.get("ml", "base_dataset_dir", os.path.join(data_dir, "datasets", "MachineLearningCVE")) or "")
    if base and os.path.isdir(base):
        paths.append(os.path.abspath(base))
    if os.path.isdir(datasets_root):
        for entry in sorted(os.listdir(datasets_root)):
            full = os.path.abspath(os.path.join(datasets_root, entry))
            if os.path.isdir(full) and not entry.startswith(".") and not entry.endswith(".partial") and full not in paths:
                if not any(full.startswith(p + os.sep) or p.startswith(full + os.sep) for p in paths):
                    paths.append(full)
    return paths


DEFAULT_RETRAIN_ROWS_PER_CLASS = 100000


def lab_weight_fraction(config) -> float:
    """Minimum share of each class's training weight given to lab rows."""
    value = config.get("campaign", "lab_weight_fraction", 0.3)
    try:
        value = float(value)
    except (TypeError, ValueError):
        return 0.3
    return min(max(value, 0.0), 0.9)


def retrain_rows_per_class(config) -> int:
    """Per-class cap for adaptive retrains.

    ``campaign.retrain_max_rows_per_class`` > 0 wins; otherwise (default 0)
    reuse the cap of the ACTIVE model, i.e. the settings that already passed
    the quality gate. A fixed small cap shrinks NORMAL to the size of each
    attack class (NORMAL ~1/9 of the data) and the anomaly stage then flags
    ~30% of normal traffic (2026-12-06: FPR 0.314 at 100k vs 0.040 at 400k).
    """
    configured = int(config.get("campaign", "retrain_max_rows_per_class", 0) or 0)
    if configured > 0:
        return configured
    try:
        from sagedral_ml.detection.ml_engine import resolve_model_artifact_dir

        model_dir = str(config.get("ml", "model_dir", "/var/lib/sagedral-ml/models"))
        meta_path = Path(resolve_model_artifact_dir(model_dir)) / "model_metadata.json"
        value = int(json.loads(meta_path.read_text(encoding="utf-8")).get("max_rows_per_class") or 0)
        if value > 0:
            return value
    except (OSError, ValueError, TypeError):
        pass
    return DEFAULT_RETRAIN_ROWS_PER_CLASS


def run_adaptive_retrain(config, manager: Optional[CampaignManager] = None, force: bool = False) -> Dict[str, Any]:
    """Blocking: retrain on public datasets + campaign data if due. Run in a thread."""
    manager = manager or get_campaign_manager(config)
    info = manager.retrain_info()
    lab_files = manager.dataset_files()
    rows = manager.total_rows()
    min_new = int(config.get("campaign", "retrain_min_new_rows", 1000) or 1000)
    new_rows = rows - int(info.get("rows_at_last") or 0)
    if not lab_files:
        return {"trained": False, "reason": "no_campaign_data"}
    if not force and new_rows < min_new:
        return {"trained": False, "reason": "not_enough_new_rows", "new_rows": new_rows, "required": min_new}

    from sagedral_ml.scripts.train_model import train_models

    model_dir = str(config.get("ml", "model_dir", "/var/lib/sagedral-ml/models"))
    def _num(key, default):
        value = config.get("ml", key, default)
        return float(default if value is None or value == "" else value)

    gate = {
        "anomaly_accuracy": _num("adaptive_min_accuracy", 0.70),
        "anomaly_f1": _num("adaptive_min_f1", 0.65),
        "classifier_accuracy": _num("adaptive_min_classifier_accuracy", 0.65),
        "anomaly_false_positive_rate": _num("adaptive_max_false_positive_rate", 0.05),
    }
    base = base_dataset_paths(config)
    rows_per_class = retrain_rows_per_class(config)
    started = time.time()
    try:
        result = train_models(
            base,
            model_dir,
            max_rows_per_class=rows_per_class,
            version="1.0.%d-adaptive" % int(started),
            quality_gate=gate,
            priority_paths=lab_files,
            priority_weight_fraction=lab_weight_fraction(config),
            priority_max_weight=float(config.get("campaign", "lab_max_sample_weight", 100) or 100),
        )
        outcome = {"trained": True, "version": result.get("version"), "source": result.get("source"),
                   "metrics": {k: result.get(k) for k in ("anomaly_accuracy", "anomaly_f1", "anomaly_false_positive_rate", "lab_false_positive_rate", "classifier_accuracy")},
                   "lab_weights": result.get("priority_sample_weights"),
                   "lab_rows": rows, "new_rows": new_rows, "base_datasets": [os.path.basename(p) for p in base],
                   "max_rows_per_class": rows_per_class,
                   "duration_s": round(time.time() - started, 1)}
    except Exception as exc:  # noqa: BLE001 - reported to UI / events
        logger.exception("Adaptive campaign retrain failed")
        outcome = {"trained": False, "reason": "training_failed", "error": str(exc)[:500],
                   "quality_gate_rejected": "quality gate failed" in str(exc),
                   "lab_rows": rows, "new_rows": new_rows, "max_rows_per_class": rows_per_class}
    manager.mark_retrained(outcome, rows)
    return outcome


def retrain_due(config, manager: CampaignManager) -> bool:
    if not bool(config.get("campaign", "auto_retrain", True)):
        return False
    interval = float(config.get("campaign", "retrain_interval_hours", 24) or 24) * 3600
    last = float(manager.retrain_info().get("last_at") or 0)
    return time.time() - last >= interval
