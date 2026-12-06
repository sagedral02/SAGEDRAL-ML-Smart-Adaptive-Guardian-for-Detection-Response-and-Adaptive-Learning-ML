"""
SAGEDRAL-ML System Orchestrator.
Coordinates CaptureThread, ProcessingThread (FlowExtractor + Signature + ML + Decision + IPS),
and FastAPI Uvicorn ASGI server with clean multi-thread shutdown handling.
"""

import sagedral_ml
import sys
import warnings
# === FIX NUMPY WSL longdouble warning (cosmetic only; TIDAK PENGARUH detection) ===
# WSL build numpy kadang compiled tanpa extended precision longdouble.
# SAGEDRAL HANYA menggunakan float64/int32; longdouble TIDAK PERNAH dipakai.
warnings.filterwarnings(
    "ignore",
    message=r".*longdouble.*Signature.*does not match any known type.*",
    category=UserWarning,
    module=r"numpy\._core\.getlimits",
)
try:
    import numpy as _np_warn_hack  # noqa: F401 — trigger numpy init sekarang
except Exception:
    pass
import time
import queue
import signal
import threading
import logging
import asyncio
import ipaddress
import re
import subprocess
import os
import socket
from typing import List, Optional
import uvicorn

from sagedral_ml.config import get_config
from sagedral_ml.capture.sniffer import create_packet_capture
from sagedral_ml.features.extractor import FlowAggregator
from sagedral_ml.detection.signature_engine import SignatureEngine
from sagedral_ml.detection.ml_engine import MLEngine
from sagedral_ml.detection.decision_engine import DecisionEngine
from sagedral_ml.ips.response import IPSModule, get_local_broadcast_addresses
from sagedral_ml.detection.behavior import BehaviorTracker
from sagedral_ml.core.async_bridge import AsyncBridge
from sagedral_ml.core.pipeline import DetectionPipeline, run_worker
from sagedral_ml.api.main import app
from sagedral_ml.api.websocket import ws_manager
from sagedral_ml.core.container import global_container
from sagedral_ml.integrations import (
    geoip_resolver,
    notification_manager,
    siem_exporter,
)
from sagedral_ml.observability import metrics

logger = logging.getLogger("sagedral_ml.main")

stop_event = threading.Event()


def _systemd_notify(message: str) -> bool:
    """Send sd_notify datagram without requiring python-systemd."""
    notify_socket = os.environ.get("NOTIFY_SOCKET")
    if not notify_socket:
        return False
    address = notify_socket
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            client.connect(address)
            client.sendall(message.encode("utf-8"))
        return True
    except Exception as exc:
        logger.debug("systemd notify failed: %s", exc)
        return False


def _systemd_watchdog_worker(stop_event_ref: threading.Event) -> None:
    watchdog_usec = int(os.environ.get("WATCHDOG_USEC", "0") or 0)
    interval = max(1.0, watchdog_usec / 2_000_000.0) if watchdog_usec else 30.0
    while not stop_event_ref.wait(interval):
        _systemd_notify("WATCHDOG=1")


def _interface_operstate(name: str) -> Optional[str]:
    """Return the operstate string for `name`, or None if it doesn't exist."""
    try:
        with open("/sys/class/net/" + name + "/operstate") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def _wait_for_explicit_interface(
    explicit: str,
    retries: int = 6,
    initial_delay: float = 1.0,
    stop_event_ref: Optional[threading.Event] = None,
) -> Optional[str]:
    """F-006 fix: when `capture.interface` is set explicitly, a transient
    disappearance (USB dongle re-enumerating, see F-007) must NOT make the
    sensor silently fail over to an auto-detected interface — which has
    previously latched onto a Docker bridge and inspected the wrong
    network entirely. Retry with backoff first; only the caller decides
    whether to fall back afterwards, and it must say so loudly.
    """
    delay = max(0.1, float(initial_delay))
    for attempt in range(max(1, retries)):
        state = _interface_operstate(explicit)
        if state in ("up", "unknown"):
            return explicit
        if stop_event_ref is not None and stop_event_ref.is_set():
            return None
        logger.warning(
            "Explicit capture interface '%s' not ready (attempt %d/%d, operstate=%s); "
            "retrying in %.1fs instead of silently switching interface.",
            explicit, attempt + 1, retries, state, delay,
        )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    return None


def _auto_detect_capture_interface(
    explicit: Optional[str],
    allow_fallback: bool = True,
    retries: int = 6,
    initial_delay: float = 1.0,
) -> str:
    """Select the best default capture interface when user does not explicitly
    override capture.interface in config.toml.

    Heuristic (highest priority first):
      1. Explicit value from config — if operstate exists and is up/unknown.
      2. Any UP non-loopback interface whose IP is NOT on 10.0.2.0/24
         (the canonical VirtualBox NAT subnet) — this picks eth1/enp0s8
         Bridged interfaces over eth0 (10.0.2.15 NAT).
      3. Any UP, non-loopback, non-pointopoint interface with a global IPv4.
      4. Absolute last-resort fallback: "eth0".

    F-006 fix: when `explicit` is set but not (yet) present/up, this no
    longer falls through to auto-detect silently. It retries the explicit
    interface with backoff (`_wait_for_explicit_interface`); only when
    `allow_fallback=True` and retries are exhausted does it pick a
    different interface — and it logs loudly that it did so, since that
    previously caused the sensor to inspect a Docker bridge instead of the
    intended network (see F-006 in peskiza.md).
    """
    if explicit:
        ready = _wait_for_explicit_interface(
            explicit, retries=retries, initial_delay=initial_delay
        )
        if ready:
            return ready
        if not allow_fallback:
            raise RuntimeError(
                f"Explicit capture interface '{explicit}' never became ready "
                "and capture.auto_fallback_interface=false; refusing to guess "
                "another interface. Fix the interface or set capture.interface "
                "to the correct name."
            )
        logger.error(
            "Explicit capture interface '%s' is still not available after "
            "retries; FALLING BACK to auto-detected interface. This can make "
            "the sensor inspect the WRONG network (e.g. a Docker bridge) — "
            "verify `capture.interface` and investigate why '%s' disappeared.",
            explicit, explicit,
        )

    candidates: List[tuple] = []  # (prio, name)
    try:
        res = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=3,
        )
        for line in res.stdout.splitlines():
            toks = line.split()
            if len(toks) < 4:
                continue
            iface = toks[1].split("@", 1)[0]
            cidr = toks[3]
            ip_part = cidr.split("/", 1)[0]
            try:
                addr = ipaddress.IPv4Address(ip_part)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local:
                continue
            flags_path = f"/sys/class/net/{iface}/flags"
            iface_flags = 0
            try:
                with open(flags_path) as f:
                    iface_flags = int(f.read().strip(), 16)
            except Exception:
                pass
            # IFF_LOOPBACK=0x8 / IFF_POINTOPOINT=0x10 — skip these.
            skip_mask = 0x8 | 0x10
            if iface_flags & skip_mask:
                continue
            prio = 0
            # Penalize VirtualBox NAT subnet heavily.
            if addr in ipaddress.IPv4Network("10.0.2.0/24"):
                prio -= 100
            # Penalize container bridges.
            if iface.startswith(("docker", "veth", "br-", "virbr", "vnet", "lxc")):
                prio -= 50
            # Prefer classic bridged / physical naming conventions.
            if re.match(r"^(eth[1-9]|enp0s[8-9]|ens[0-9]+|wlan[0-9]+|wl[a-z0-9]+)$", iface):
                prio += 10
            if not addr.is_private:
                prio += 20
            candidates.append((prio, iface))
    except Exception as e:
        logger.debug(f"Could not enumerate interfaces for capture auto-detect: {e}")

    if candidates:
        candidates.sort(key=lambda x: (-x[0], x[1]))
        best = candidates[0][1]
        logger.info(f"Auto-detected capture interface: '{best}' (candidates: {candidates})")
        return best
    logger.warning("No valid capture interface found via auto-detect; falling back to 'eth0'.")
    return "eth0"


def processing_worker(
    packet_queue: queue.Queue,
    flow_queue: queue.Queue,
    flow_aggregator: FlowAggregator,
    pipeline: DetectionPipeline,
):
    """Worker thread: packets -> flows -> DetectionPipeline."""
    run_worker(pipeline, packet_queue, flow_queue, flow_aggregator, stop_event)


def capture_thread_worker(
    interface: str,
    packet_queue: queue.Queue,
    bpf_filter: str,
    promiscuous: bool,
    stop_event_ref: threading.Event,
    backend: str = "scapy",
    watchdog_idle_seconds: int = 30,
):
    """Capture thread with auto-recovery watchdog (IMP-CAP-02)."""
    restart_count = 0
    sniffer = None

    while not stop_event_ref.is_set():
        sniffer = create_packet_capture(
            backend=backend,
            interface=interface,
            packet_queue=packet_queue,
            bpf_filter=bpf_filter,
            promiscuous=promiscuous,
        )
        try:
            sniffer.start()
            global_container.set_capture_module(sniffer)
            logger.info(f"Capture thread active on '{interface}' (restart #{restart_count})")

            while not stop_event_ref.is_set() and sniffer.is_running:
                time.sleep(1)
                stats = sniffer.get_stats()
                last_seen = stats.get("last_packet_seen_sec_ago")
                received = stats.get("packets_received", 0)
                if (
                    received > 0
                    and last_seen is not None
                    and last_seen > watchdog_idle_seconds
                ):
                    logger.warning(
                        "Capture watchdog: no packets for >%ss on interface '%s', restarting capture",
                        watchdog_idle_seconds,
                        interface,
                    )
                    sniffer.stop()
                    break
        except Exception as e:
            restart_count += 1
            logger.error(
                "Capture thread crashed (restart #%d), retry in 5s: %s",
                restart_count,
                e,
            )
        finally:
            if sniffer is not None and sniffer.is_running:
                try:
                    sniffer.stop()
                except Exception:
                    pass
            global_container.set_capture_module(None)

        if not stop_event_ref.is_set():
            time.sleep(5)

    logger.info("Capture thread exiting.")


def _preflight_api_port(host: str, port: int) -> None:
    """Fail fast if the API port is taken (e.g. a second instance).

    Without this, capture + IPS start and READY=1 is sent before uvicorn
    tries to bind, so a busy port gave a restart loop every RestartSec
    (seen in sagedral_full_debug.log: "[Errno 98] address already in use").
    """
    family = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((str(host), int(port)))
    except OSError as exc:
        logger.critical(
            "API port %s:%s is already in use (%s). Another SAGEDRAL-ML instance "
            "or service is running; stop it first (e.g. `sudo ss -ltnp 'sport = :%s'`, "
            "`sudo systemctl stop sagedral-ml`) or change [api].port.",
            host, port, exc, port,
        )
        raise SystemExit(98)
    finally:
        sock.close()


def run_app(enable_capture: bool = True):
    """Main orchestrator function."""
    config = get_config()

    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass

    # Logging setup
    log_level = getattr(logging, config.get("general", "log_level", "INFO").upper(), logging.INFO)
    handlers = [logging.StreamHandler(sys.stdout)]
    
    log_file = config.get("general", "log_file", "/var/log/sagedral-ml.log")
    actual_log_path = None
    if log_file:
        try:
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            handlers.append(logging.FileHandler(log_file))
            actual_log_path = log_file
        except Exception as e:
            print(f"Could not setup file logging to {log_file}: {e}")
            try:
                # Fallback to local directory
                handlers.append(logging.FileHandler("sagedral-ml.log"))
                actual_log_path = os.path.abspath("sagedral-ml.log")
            except Exception:
                pass

    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )

    logger.info("=== Starting SAGEDRAL-ML NIDPS System ===")
    logger.info(f"Logging initialized: Level={config.get('general', 'log_level', 'INFO')} | File={actual_log_path}")
    _preflight_api_port(config.get("api", "host", "0.0.0.0"), config.get("api", "port", 8000))
    stop_event.clear()

    # Shared Queues
    packet_queue = queue.Queue(maxsize=config.get("capture", "queue_maxsize", 10000))
    flow_queue = queue.Queue(maxsize=10000)

    # Core Components
    flow_aggregator = FlowAggregator(flow_queue, config.get("feature_extraction", {}))
    if bool(config.get("adaptive", "auto_retrain_on_drift", False)):
        # sec14.5: wire a tap queue so adaptive_drift.py can sample live
        # flows for drift-triggered NORMAL-traffic collection without
        # stealing anything from the detection pipeline's own flow_queue.
        # Bounded so a slow/absent collector can never grow unbounded
        # memory; samples are simply dropped if the collector isn't
        # draining it (see FlowAggregator._emit).
        flow_aggregator.sample_tap_queue = queue.Queue(maxsize=5000)
    signature_engine = SignatureEngine(
        disabled_rules=config.get("signature", "disabled_rules", []),
        custom_rules_file=config.get("signature", "custom_rules_file", ""),
    )
    ml_engine = MLEngine(
        model_dir=config.get("ml", "model_dir", "/var/lib/sagedral-ml/models"),
        anomaly_threshold=config.get("ml", "anomaly_threshold", 0.7),
        classifier_threshold=config.get("ml", "classifier_threshold", 0.6),
        enabled=config.get("ml", "enabled", True),
    )
    ml_engine.configure_drift(
        int(config.get("ml", "drift_window_size", 100) or 100)
    )
    ml_predictor = ml_engine
    parallel_ml_engine = None
    detection_workers = max(
        1, int(config.get("performance", "detection_workers", 1) or 1)
    )
    if detection_workers > 1:
        try:
            from sagedral_ml.detection.parallel import MultiprocessMLEngine

            parallel_ml_engine = MultiprocessMLEngine(
                ml_engine, detection_workers
            )
            ml_predictor = parallel_ml_engine
            logger.info(
                "Multiprocess ML inference enabled with %d workers.",
                detection_workers,
            )
        except Exception as exc:
            logger.error(
                "Could not start multiprocess ML inference; using local engine: %s",
                exc,
            )
    protected_networks = config.get("ips", "protected_networks", []) or []
    decision_engine = DecisionEngine(
        alert_threshold=config.get("decision", "alert_threshold", 0.5),
        block_threshold=config.get("decision", "block_threshold", 0.7),
        weight_signature=config.get("decision", "weight_signature", 0.4),
        weight_ml=config.get("decision", "weight_ml", 0.6),
        dedup_window=config.get("decision", "dedup_window", 300),
        require_corroboration=bool(
            config.get("decision", "require_corroboration", True)
        ),
        alert_only_behavior_rules=list(
            config.get("decision", "alert_only_behavior_rules", ["BEH-004"]) or []
        ),
        adaptive_severity=bool(config.get("decision", "adaptive_severity", True)),
        ml_disagree_score=float(config.get("decision", "ml_disagree_score", 0.3) or 0.3),
        protected_networks=protected_networks,
        ignored_addresses=sorted(
            set(get_local_broadcast_addresses())
            | {
                str(a).strip().strip("'\"[]")
                for a in (config.get("ips", "ignored_addresses", []) or [])
                if str(a).strip()
            }
        ),
    )
    decision_engine._broadcast_ignored = set(get_local_broadcast_addresses())
    ips_module = IPSModule(
        enabled=config.get("ips", "enabled", True),
        preferred_backend=config.get("ips", "preferred_backend", "nftables"),
        whitelist=config.get("ips", "whitelist", []),
        auto_unblock_after=config.get("ips", "auto_unblock_after", 3600),
        protected_networks=list(protected_networks)
        + list(config.get("ips", "ignored_addresses", []) or []),
    )

    bridge = AsyncBridge()
    try:
        bridge.start(with_database=True)
    except Exception as exc:
        logger.error("Async bridge/database init failed: %s", exc)

    pipeline = DetectionPipeline(
        config,
        signature_engine,
        ml_predictor,
        decision_engine,
        ips_module,
        behavior_tracker=BehaviorTracker.from_config(config),
        bridge=bridge,
        ws_manager=ws_manager,
        geoip=geoip_resolver,
        siem=siem_exporter,
        notifier=notification_manager,
        metrics=metrics,
    )

    global_container.set_config(config)
    global_container.set_signature_engine(signature_engine)
    global_container.set_ml_engine(ml_engine)
    global_container.set_decision_engine(decision_engine)
    global_container.set_ips_module(ips_module)
    global_container.set_aggregator(flow_aggregator)
    global_container.set_pipeline(pipeline)

    async def _startup_reconcile():
        async with bridge.session_factory() as db:
            rules_loaded = await signature_engine.load_rules_from_db(db)
            logger.info("Loaded %d custom signature rule(s) from database.", rules_loaded)
            await ips_module.reconcile_from_db(db)

    if bridge.session_factory is not None:
        try:
            bridge.call(_startup_reconcile(), timeout=120)
        except Exception as e:
            logger.error(f"Startup reconcile/load-rules failed: {e}")
    pipeline.refresh_blocked_cache()

    # Re-verify and restore application logging handlers in case third-party libraries altered them
    root_log = logging.getLogger()
    if actual_log_path and not any(isinstance(h, logging.FileHandler) for h in root_log.handlers):
        try:
            fh = logging.FileHandler(actual_log_path)
            fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            root_log.addHandler(fh)
            root_log.setLevel(log_level)
            logger.info("Preserved FileHandler on root logger after startup reconcile.")
        except Exception:
            pass

    # Training campaign recorder (data/campaign.py): copies every finished
    # flow off a dedicated tap and labels it only while a campaign runs.
    if bool(config.get("campaign", "enabled", True)):
        try:
            from sagedral_ml.data.campaign import CampaignRecorder, get_campaign_manager

            flow_aggregator.campaign_tap_queue = queue.Queue(maxsize=20000)
            CampaignRecorder(
                get_campaign_manager(config),
                flow_aggregator.campaign_tap_queue,
                stop_event,
                skip_flow=pipeline.is_self_api_flow,
            ).start()
            logger.info("Training campaign recorder ready (campaign data: %s)", get_campaign_manager(config).root)
        except Exception as exc:  # noqa: BLE001 - never block detection startup
            flow_aggregator.campaign_tap_queue = None
            logger.error("Training campaign recorder disabled: %s", exc)

    # Worker Thread
    worker_thread = threading.Thread(
        target=processing_worker,
        args=(packet_queue, flow_queue, flow_aggregator, pipeline),
        daemon=True,
        name="sagedral-detection",
    )
    worker_thread.start()

    # Capture Component (watchdog thread with auto-recovery)
    capture_thread = None
    if enable_capture:
        explicit_iface = config.get("capture", "interface", None)
        # F-006: operators who pin capture.interface explicitly can opt out
        # of ever silently capturing on a different (possibly wrong, e.g.
        # Docker bridge) interface by setting this to false.
        allow_fallback = bool(config.get("capture", "auto_fallback_interface", True))
        interface = _auto_detect_capture_interface(explicit_iface, allow_fallback=allow_fallback)
        logger.info(f"Starting packet capture on interface '{interface}' (explicit={explicit_iface!r})")
        capture_thread = threading.Thread(
            target=capture_thread_worker,
            args=(
                interface,
                packet_queue,
                config.get("capture", "bpf_filter", ""),
                config.get("capture", "promiscuous", True),
                stop_event,
                config.get("capture", "backend", "scapy"),
                int(
                    config.get("capture", "watchdog_idle_seconds", 30) or 30
                ),
            ),
            daemon=True,
            name="sagedral-capture",
        )
        capture_thread.start()

    # Shutdown signal handlers
    def handle_signal(sig, frame):
        logger.info("Signal received: shutting down SAGEDRAL-ML...")
        stop_event.set()
        capture_mod = global_container.capture_module
        if capture_mod and capture_mod.is_running:
            capture_mod.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    # Start FastAPI ASGI server in main thread
    api_host = config.get("api", "host", "0.0.0.0")
    api_port = config.get("api", "port", 8000)
    logger.info(f"Starting FastAPI Web Server & Dashboard at http://{api_host}:{api_port}")
    watchdog_thread = threading.Thread(
        target=_systemd_watchdog_worker,
        args=(stop_event,),
        daemon=True,
        name="sagedral-systemd-watchdog",
    )
    watchdog_thread.start()
    _systemd_notify("READY=1\nSTATUS=SAGEDRAL-ML API and detection pipeline active")
    try:
        uvicorn.run(app, host=api_host, port=api_port, log_level="warning", log_config=None)
    finally:
        stop_event.set()
        _systemd_notify("STOPPING=1")
        worker_thread.join(timeout=10)
        if capture_thread is not None:
            capture_thread.join(timeout=10)
        if parallel_ml_engine is not None:
            parallel_ml_engine.close()
        bridge.stop()
        notification_manager.close()
        siem_exporter.close()
        geoip_resolver.close()


if __name__ == "__main__":
    run_app()
