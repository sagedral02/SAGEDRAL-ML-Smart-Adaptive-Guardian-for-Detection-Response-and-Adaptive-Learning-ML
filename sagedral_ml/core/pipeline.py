"""
Detection pipeline: completed flows -> behaviour + signature + ML -> decision
-> IPS -> persistence/broadcast.

Kept free of capture and HTTP server concerns so it can be driven by unit tests
with synthetic flows.
"""

import logging
import queue
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Set

from sagedral_ml.detection.behavior import BehaviorTracker, merge_behavior
from sagedral_ml.detection.ml_engine import MLResult
from sagedral_ml.detection.payload_inspector import PayloadInspector, merge_payload
from sagedral_ml.ips.models import AlertEvent
from sagedral_ml.ips.response import ConnectionRateLimiter, calculate_escalated_duration


def _campaign_training_mode(ip: str) -> bool:
    """True while a training campaign protects this lab host from auto-block."""
    try:
        from sagedral_ml.data.campaign import get_campaign_manager

        return get_campaign_manager().protects(ip)
    except Exception:  # noqa: BLE001 - never let campaign state break detection
        return False

logger = logging.getLogger("sagedral_ml.core.pipeline")

PROTOCOL_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}


class DetectionPipeline:
    def __init__(
        self,
        config,
        signature_engine,
        ml_engine,
        decision_engine,
        ips_module,
        behavior_tracker: Optional[BehaviorTracker] = None,
        bridge=None,
        ws_manager=None,
        geoip=None,
        siem=None,
        notifier=None,
        metrics=None,
        payload_inspector: Optional[PayloadInspector] = None,
    ) -> None:
        self.config = config
        self.signature_engine = signature_engine
        self.ml_engine = ml_engine
        self.decision_engine = decision_engine
        self.ips_module = ips_module
        self.behavior = behavior_tracker or BehaviorTracker.from_config(config)
        # Rebuilt on apply_config() only when it came from config (not injected).
        self._payload_from_config = payload_inspector is None
        self.payload_inspector = payload_inspector or PayloadInspector.from_config(config)
        self.bridge = bridge
        self.ws_manager = ws_manager
        self.geoip = geoip
        self.siem = siem
        self.notifier = notifier
        self.metrics = metrics
        self.rate_limiter = ConnectionRateLimiter(
            maximum=int(config.get("ips", "rate_limit_connections", 100) or 100),
            window_seconds=int(config.get("ips", "rate_limit_window_seconds", 60) or 60),
        )
        self._lock = threading.Lock()
        # Monotonic floor for the live traffic-graph timestamp. The system wall
        # clock can jump (NTP step / unstable RTC), which makes the realtime
        # chart's time axis go backwards. We keep the broadcast/stored stat
        # timestamp non-decreasing so the graph stays stable regardless.
        self._last_traffic_ts = 0.0
        self.apply_config(config)
        self.flows_processed = 0
        self.flows_skipped_self = 0

    # ------------------------------------------------------------ config
    def apply_config(self, config) -> None:
        """Re-read settings that can change without a restart."""
        with self._lock:
            self.config = config
            self.batch_size = max(1, int(config.get("ml", "batch_size", 32) or 32))
            self.min_packets = max(0, int(config.get("ml", "min_packets", 3) or 0))
            self.rate_limit_enabled = bool(config.get("ips", "rate_limit_enabled", False))
            self.exclude_api_traffic = bool(
                config.get("capture", "exclude_api_traffic", True)
            )
            self.exclude_ssh_traffic = bool(
                config.get("capture", "exclude_ssh_traffic", False)
            )
            self.api_port = int(config.get("api", "port", 8000) or 8000)
            self.ssh_port = int(config.get("capture", "ssh_port", 22) or 22)
            if getattr(self, "_payload_from_config", False):
                self.payload_inspector = PayloadInspector.from_config(config)

    # ------------------------------------------------------------ helpers
    def _local_ips(self) -> Set[str]:
        return set(getattr(self.ips_module, "local_ips", set()) or set())

    def is_self_api_flow(self, flow) -> bool:
        """Flow between a client and this host's own dashboard/API (or mgmt SSH) port."""
        if not (self.exclude_api_traffic or self.exclude_ssh_traffic):
            return False
        local = self._local_ips()
        if not local:
            return False
        ports = set()
        if self.exclude_api_traffic:
            ports.add(self.api_port)
        if self.exclude_ssh_traffic:
            ports.add(self.ssh_port)
        if flow.dst_port in ports and flow.dst_ip in local:
            return True
        if flow.src_port in ports and flow.src_ip in local:
            return True
        return False

    @staticmethod
    def _is_new_connection(vector: Dict[str, Any]) -> bool:
        if int(vector.get("protocol", 0)) == 6:
            return int(vector.get("syn_flag_count", 0)) > 0
        return True

    # ------------------------------------------------------------ core
    def process_flows(self, flow_records: List[Any], now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Evaluate completed flows. Returns alert payloads that were emitted."""
        current_time = time.time() if now is None else now
        candidates = []
        for flow in flow_records:
            if self.is_self_api_flow(flow):
                self.flows_skipped_self += 1
                continue
            vector = flow.to_feature_vector()
            vector["src_ip"] = flow.src_ip
            vector["dst_ip"] = flow.dst_ip
            candidates.append((flow, vector))

        scored = [item for item in candidates if item[0].packet_count >= self.min_packets]
        ml_results = {}
        if scored:
            results = self.ml_engine.predict_batch([vector for _flow, vector in scored])
            for (flow, _vector), result in zip(scored, results):
                ml_results[id(flow)] = result

        alerts = []
        for flow, vector in candidates:
            self.flows_processed += 1
            if self.metrics is not None:
                self.metrics.inc("sagedral_flows_total")
            ml_result = ml_results.get(id(flow)) or MLResult(model_version="skipped")
            sig_result = self.signature_engine.evaluate(vector)
            # F-016/F-018: content-based web attacks the flow statistics miss.
            # Inspect L7 first so the credential-POST hint reaches the behaviour
            # tracker (BEH-011 HTTP login brute force).
            payload = self.payload_inspector.inspect(getattr(flow, "payload_head", b"") or b"")
            behaviour = self.behavior.observe(
                flow.src_ip, flow.dst_ip, vector, current_time, http_auth=payload.auth_attempt
            )
            merge_behavior(sig_result, behaviour)
            if payload.matched:
                merge_payload(sig_result, payload, self.payload_inspector.severity)
                if self.metrics is not None:
                    self.metrics.inc("sagedral_l7_matches_total")
            decision = self.decision_engine.decide(
                sig_result, ml_result, src_ip=flow.src_ip, dst_ip=flow.dst_ip, now=current_time,
            )
            if (
                self.rate_limit_enabled
                and decision.action not in ("ALREADY_BLOCKED",)
                and self._is_new_connection(vector)
                and self.rate_limiter.record(flow.src_ip, current_time)
            ):
                decision.is_threat = True
                decision.attack_type = "ConnectionRateLimit"
                decision.severity = "HIGH"
                decision.final_score = max(decision.final_score, 0.75)
                decision.action = (
                    "ALERT" if self.decision_engine.is_protected(flow.src_ip) else "BLOCK"
                )
            if not decision.is_threat or decision.action not in ("BLOCK", "ALERT"):
                continue
            alerts.append(self._emit(flow, vector, sig_result, ml_result, decision, current_time))
        return alerts

    def _emit(self, flow, vector, sig_result, ml_result, decision, now) -> Dict[str, Any]:
        event = AlertEvent(
            timestamp=now,
            src_ip=flow.src_ip,
            dst_ip=flow.dst_ip,
            src_port=flow.src_port,
            dst_port=flow.dst_port,
            protocol=PROTOCOL_NAMES.get(flow.protocol, str(flow.protocol)),
            attack_type=decision.attack_type,
            severity=decision.severity,
            final_score=decision.final_score,
            action_taken="ALERTED",
            signature_matched=list(sig_result.matched_rules),
            ml_anomaly_score=ml_result.anomaly_score,
            flow_duration=vector["duration"],
            total_bytes=flow.total_fwd_bytes + flow.total_bwd_bytes,
        )
        if decision.action == "BLOCK" and _campaign_training_mode(flow.src_ip):
            event.action_taken = "ALERTED"  # training campaign: lab host alerted, not blocked
        elif decision.action == "BLOCK":
            if self.ips_module is not None and self.ips_module.block_ip(flow.src_ip):
                event.action_taken = "BLOCKED"
                self.decision_engine._blocked_ips_cache.add(flow.src_ip)
        alert = event.to_dict()
        alert["feature_vector"] = {
            name: vector.get(name, 0.0) for name in self.ml_engine.feature_names
        }
        alert["ml_model_version"] = ml_result.model_version
        # Evidence kept with the alert so the drawer can explain it later, not only live.
        alert["ml_attack_class"] = ml_result.attack_class
        alert["ml_confidence"] = ml_result.class_confidence
        alert["signature_score"] = sig_result.signature_score
        alert["behavioral"] = bool(getattr(sig_result, "behavioral", False))
        country_name, country_code = (None, None)
        if self.geoip is not None:
            country_name, country_code = self.geoip.country(flow.src_ip)
        alert["src_country"] = country_name
        alert["src_country_code"] = country_code
        self._persist(alert)
        if self.metrics is not None:
            self.metrics.inc(
                "sagedral_alerts_total",
                labels={"severity": event.severity, "attack_type": event.attack_type},
            )
            if event.action_taken == "BLOCKED":
                self.metrics.inc("sagedral_blocks_total")
        if self.siem is not None:
            self.siem.send(alert)
        if self.notifier is not None:
            self.notifier.submit(alert)
        return alert

    def _block_duration(self, attack_type: str) -> Optional[int]:
        if attack_type == "ConnectionRateLimit":
            return int(self.config.get("ips", "rate_limit_block_seconds", 300) or 300)
        return getattr(self.ips_module, "auto_unblock_after", 3600)

    def _persist(self, alert: Dict[str, Any]) -> None:
        if self.bridge is None:
            return
        from sagedral_ml.database import crud

        bridge = self.bridge
        ws = self.ws_manager
        escalate = bool(self.config.get("ips", "strike_escalation_enabled", True))
        duration = self._block_duration(alert["attack_type"])

        async def _save():
            factory = bridge.session_factory
            if factory is not None:
                async with factory() as db:
                    saved = await crud.create_alert(db, alert)
                    alert["id"] = saved.id
                    alert["status"] = saved.status or "open"
                    if alert["action_taken"] == "BLOCKED":
                        block_for = duration
                        if escalate:
                            offense = await crud.record_ip_offense(db, alert["src_ip"])
                            block_for = calculate_escalated_duration(duration, offense.strike_count)
                        await crud.block_ip_db(
                            db,
                            ip=alert["src_ip"],
                            reason="Auto-blocked: %s" % alert["attack_type"],
                            alert_id=alert["alert_id"],
                            duration_seconds=block_for,
                            blocked_by="system",
                        )
            if ws is not None:
                await ws.broadcast("new_alert", alert)

        bridge.submit(_save, description="persist alert")

    def record_traffic(self, pps: float, bps: float, now: float, flows: int = 0) -> None:
        if self.bridge is None:
            return
        from sagedral_ml.database import crud

        bridge = self.bridge
        ws = self.ws_manager

        # Keep the stat timestamp non-decreasing so a backward wall-clock jump
        # never rewinds the live chart's time axis (see _last_traffic_ts).
        if now <= self._last_traffic_ts:
            now = self._last_traffic_ts + 1.0
        self._last_traffic_ts = now

        async def _save():
            factory = bridge.session_factory
            if factory is None:
                return
            async with factory() as db:
                stat = await crud.add_traffic_stat(
                    db, packets_per_sec=pps, bytes_per_sec=bps, flows_count=flows, timestamp=now,
                )
            if ws is not None:
                await ws.broadcast("traffic_stats", stat.to_dict())

        bridge.submit(_save, description="traffic stats")

    def refresh_blocked_cache(self) -> None:
        """Mirror active DB blocks so manual/auto unblocks re-enable detection."""
        if self.bridge is None or self.bridge.session_factory is None:
            return
        from sagedral_ml.database import crud

        bridge = self.bridge
        engine = self.decision_engine

        async def _load():
            async with bridge.session_factory() as db:
                rows = await crud.get_active_blocked_ips(db)
            engine.update_blocked_cache([row.ip for row in rows if "/" not in row.ip])

        bridge.submit(_load, description="refresh blocked cache")


def drain(source: "queue.Queue", first_timeout: float, limit: int) -> List[Any]:
    """Block up to ``first_timeout`` for one item, then take up to ``limit`` more."""
    items = []
    try:
        items.append(source.get(timeout=first_timeout) if first_timeout > 0 else source.get_nowait())
    except queue.Empty:
        return items
    while len(items) < limit:
        try:
            items.append(source.get_nowait())
        except queue.Empty:
            break
    return items


def run_worker(
    pipeline: DetectionPipeline,
    packet_queue: "queue.Queue",
    flow_queue: "queue.Queue",
    aggregator,
    stop_event: threading.Event,
    packet_batch: int = 512,
    cleanup_interval: float = 5.0,
    stats_interval: float = 5.0,
    blocked_refresh_interval: float = 30.0,
    clock=time.time,
) -> None:
    logger.info("Processing worker thread started.")
    last_cleanup = last_stats = last_refresh = clock()
    packets = 0
    bytes_seen = 0
    flows_at_last_stats = pipeline.flows_processed
    while not stop_event.is_set():
        batch = drain(packet_queue, 0.2, packet_batch)
        for packet in batch:
            packets += 1
            try:
                bytes_seen += len(packet)
            except TypeError:
                bytes_seen += int(packet.get("pkt_len", 0)) if isinstance(packet, dict) else 0
            try:
                aggregator.process_packet(packet)
            except Exception as exc:
                logger.debug("Packet processing error: %s", exc)

        now = clock()
        while True:
            flows = drain(flow_queue, 0, pipeline.batch_size)
            if not flows:
                break
            try:
                pipeline.process_flows(flows, now=now)
            except Exception as exc:
                logger.error("Flow processing error: %s", exc)

        if now - last_cleanup >= cleanup_interval:
            aggregator.cleanup_timeouts(now=now)
            last_cleanup = now
        if now - last_stats >= stats_interval:
            elapsed = max(now - last_stats, 0.001)
            flows_delta = pipeline.flows_processed - flows_at_last_stats
            pipeline.record_traffic(packets / elapsed, bytes_seen / elapsed, now, flows=flows_delta)
            logger.debug(
                "[TRAFFIC] %d pkts in %.1fs | active flows %d",
                packets, elapsed, len(aggregator.active_flows),
            )
            packets = 0
            bytes_seen = 0
            flows_at_last_stats = pipeline.flows_processed
            last_stats = now
        if now - last_refresh >= blocked_refresh_interval:
            pipeline.refresh_blocked_cache()
            last_refresh = now
    logger.info("Processing worker thread exiting.")
