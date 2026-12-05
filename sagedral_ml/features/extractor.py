"""
FlowAggregator class for converting raw packet streams into complete FlowRecords.
"""

import queue
import time
import threading
import logging
from typing import Dict, Tuple, Optional
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet, Padding, Raw

from sagedral_ml.features.models import FlowRecord

logger = logging.getLogger("sagedral_ml.features.extractor")

FlowKey = Tuple[str, str, int, int, int]


def _is_server_port(port: int) -> bool:
    """Well-known/registered service ports are below the ephemeral range."""
    return 0 < port < 10000


class FlowAggregator:
    """
    Aggregates packet streams into 5-tuple FlowRecord objects.

    The flow's ``src_*`` side is always the *initiator* (client). When the
    first packet seen belongs to a reply (capture started mid-connection, or a
    SYN/ACK arrives first) the endpoints are swapped so the server is never
    recorded as the flow source. Flows that ended on FIN/RST leave a short-lived
    tombstone so the trailing ACK/FIN packets of the same connection are
    absorbed instead of creating new, reversed one-packet flows.
    """

    def __init__(self, flow_queue: queue.Queue, config: Optional[Dict] = None):
        self.flow_queue = flow_queue
        config = config or {}
        self.flow_timeout: float = float(config.get("flow_timeout", 60))
        self.max_packets_per_flow: int = int(config.get("max_packets_per_flow", 1000))
        self.max_active_flows: int = int(config.get("max_active_flows", 50000))
        self.closed_flow_linger: float = float(config.get("closed_flow_linger", 10.0))
        # F-017 fix: idle-timeout alone never fires for long-lived connections
        # that keep trickling small packets (e.g. Slowloris), because every
        # packet refreshes `flow.end_time`. CICFlowMeter solves this with an
        # "active timeout": once a flow has been open longer than this many
        # seconds, emit it as-is and start a fresh record for the same
        # 5-tuple so slow-rate attacks still get scored instead of staying
        # invisible until the attacker finally closes the socket.
        self.active_flow_timeout: float = float(
            config.get("active_flow_timeout", self.flow_timeout)
        )
        # F-016/F-018: bytes of client->server TCP payload kept per flow for
        # L7 inspection (detection/payload_inspector.py). 0 disables.
        self.payload_inspect_bytes: int = max(0, int(config.get("payload_inspect_bytes", 2048) or 0))
        self.active_flows: Dict[FlowKey, FlowRecord] = {}
        # key (both orientations) -> expiry timestamp of the tombstone
        self._closed: Dict[FlowKey, float] = {}
        self._lock = threading.Lock()
        # §14.5 (adaptive_drift.py): optional secondary queue every emitted
        # flow is ALSO (non-destructively) copied into, so a drift-triggered
        # NORMAL-traffic collector can sample live flows without stealing
        # them from the detection pipeline's own `flow_queue`. None by
        # default — wiring it is opt-in (set by main.py only when adaptive
        # drift-retrain is enabled) so there is zero overhead otherwise.
        self.sample_tap_queue: Optional["queue.Queue"] = None
        # Training campaign recorder (data/campaign.py): second independent
        # copy of every emitted flow so labelling never competes with the
        # drift sampler or with detection. None = not wired.
        self.campaign_tap_queue: Optional["queue.Queue"] = None

    def _emit(self, flow: FlowRecord) -> None:
        """Push a completed/expired flow to flow_queue and, if wired, tap it
        into sample_tap_queue too (best-effort, never blocks detection).
        """
        try:
            self.flow_queue.put_nowait(flow)
        except queue.Full:
            logger.warning("flow_queue is full, flow dropped.")
        if self.sample_tap_queue is not None:
            try:
                self.sample_tap_queue.put_nowait(flow)
            except queue.Full:
                # The tap is best-effort sampling; drop silently rather
                # than ever blocking or affecting detection.
                pass
        if self.campaign_tap_queue is not None:
            try:
                self.campaign_tap_queue.put_nowait(flow)
            except queue.Full:
                pass

    def _extract_packet_info(self, packet) -> Optional[Dict]:
        """Extract IP, port, protocol, flags, and size from Scapy packet or dict."""
        if isinstance(packet, dict):
            return packet

        if not hasattr(packet, "haslayer"):
            return None

        is_ipv6 = packet.haslayer(IPv6)
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            protocol = int(ip_layer.proto)
            header_len = int(ip_layer.ihl * 4) if hasattr(ip_layer, "ihl") else 20
        elif is_ipv6:
            ip_layer = packet[IPv6]
            protocol = int(getattr(ip_layer, "nh", 0))
            header_len = 40
        else:
            return None

        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        timestamp = float(getattr(packet, "time", time.time()))

        src_port = 0
        dst_port = 0
        flags = {}
        # CICFlowMeter semantics: packet length is the transport payload and
        # header length is the transport header only (IP header excluded).
        header_len = 0
        l4_layer = None

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            l4_layer = tcp_layer
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            header_len = int(tcp_layer.dataofs * 4) if getattr(tcp_layer, "dataofs", None) else 20
            tcp_flags = str(tcp_layer.flags)
            flags = {
                "SYN": "S" in tcp_flags,
                "FIN": "F" in tcp_flags,
                "RST": "R" in tcp_flags,
                "PSH": "P" in tcp_flags,
                "ACK": "A" in tcp_flags,
                "URG": "U" in tcp_flags,
            }
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            l4_layer = udp_layer
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            header_len = 8
        elif packet.haslayer(ICMP):
            l4_layer = packet[ICMP]
            header_len = 8

        pkt_len = 0
        if l4_layer is not None:
            pkt_len = len(l4_layer.payload)
            if packet.haslayer(Padding):
                pkt_len -= len(packet[Padding])
            pkt_len = max(pkt_len, 0)

        payload = b""
        if self.payload_inspect_bytes and pkt_len > 0 and packet.haslayer(TCP) and packet.haslayer(Raw):
            # Raw excludes Ethernet Padding; only a bounded prefix is copied.
            payload = bytes(packet[Raw].load[: min(pkt_len, self.payload_inspect_bytes)])

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "pkt_len": pkt_len,
            "header_len": header_len,
            "flags": flags,
            "timestamp": timestamp,
            "payload": payload,
        }

    def process_packet(self, packet) -> None:
        """Process incoming packet and update or complete flows."""
        info = self._extract_packet_info(packet)
        if not info:
            return

        src_ip = info["src_ip"]
        dst_ip = info["dst_ip"]
        src_port = info["src_port"]
        dst_port = info["dst_port"]
        protocol = info["protocol"]
        timestamp = info["timestamp"]
        flags = info["flags"] or {}

        fwd_key = (src_ip, dst_ip, src_port, dst_port, protocol)
        bwd_key = (dst_ip, src_ip, dst_port, src_port, protocol)
        is_syn_open = bool(flags.get("SYN")) and not flags.get("ACK")

        with self._lock:
            if fwd_key not in self.active_flows and bwd_key not in self.active_flows:
                if self._is_closed(fwd_key, bwd_key, timestamp, reopen=is_syn_open):
                    # Trailing packet of a connection that already ended.
                    return
                self._evict_oldest_flows_if_needed()

            payload = info.get("payload") or b""
            if fwd_key in self.active_flows:
                flow = self.active_flows[fwd_key]
                flow.add_packet(info["pkt_len"], info["header_len"], flags, is_forward=True, timestamp=timestamp)
                flow.append_payload(payload, self.payload_inspect_bytes)
                target_key = fwd_key
            elif bwd_key in self.active_flows:
                flow = self.active_flows[bwd_key]
                flow.add_packet(info["pkt_len"], info["header_len"], flags, is_forward=False, timestamp=timestamp)
                target_key = bwd_key
            else:
                swapped = self._first_packet_is_reply(
                    src_port, dst_port, protocol, flags
                )
                if swapped:
                    flow = FlowRecord(
                        src_ip=dst_ip,
                        dst_ip=src_ip,
                        src_port=dst_port,
                        dst_port=src_port,
                        protocol=protocol,
                        start_time=timestamp,
                        end_time=timestamp,
                    )
                    target_key = bwd_key
                else:
                    flow = FlowRecord(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=protocol,
                        start_time=timestamp,
                        end_time=timestamp,
                    )
                    target_key = fwd_key
                flow.add_packet(
                    info["pkt_len"], info["header_len"], flags,
                    is_forward=not swapped, timestamp=timestamp,
                )
                if not swapped:
                    flow.append_payload(payload, self.payload_inspect_bytes)
                self.active_flows[target_key] = flow

            # Completion check (TCP FIN/RST, or max packets)
            is_complete = False
            tcp_closed = bool(flags.get("FIN") or flags.get("RST"))
            if tcp_closed:
                is_complete = True
            elif (flow.total_fwd_packets + flow.total_bwd_packets) >= self.max_packets_per_flow:
                is_complete = True

            if is_complete:
                completed_flow = self.active_flows.pop(target_key)
                if tcp_closed and self.closed_flow_linger > 0:
                    expiry = timestamp + self.closed_flow_linger
                    self._closed[fwd_key] = expiry
                    self._closed[bwd_key] = expiry
                logger.debug(
                    "Flow completed and queued: %s (pkts=%d)",
                    target_key,
                    completed_flow.total_fwd_packets + completed_flow.total_bwd_packets,
                )
                self._emit(completed_flow)

    @staticmethod
    def _first_packet_is_reply(
        src_port: int, dst_port: int, protocol: int, flags: Dict[str, bool]
    ) -> bool:
        """Return True when the first packet of a flow was sent by the server."""
        if protocol == 6:
            if flags.get("SYN") and flags.get("ACK"):
                return True
            if flags.get("SYN"):
                return False
        elif protocol not in (17,):
            return False
        # Mid-connection pickup / UDP reply first: the side using a service
        # port while the peer uses an ephemeral port is the server.
        return _is_server_port(src_port) and dst_port >= 10000

    def _is_closed(
        self, fwd_key: FlowKey, bwd_key: FlowKey, timestamp: float, reopen: bool
    ) -> bool:
        expiry = self._closed.get(fwd_key) or self._closed.get(bwd_key)
        if expiry is None:
            return False
        if reopen or timestamp >= expiry:
            self._closed.pop(fwd_key, None)
            self._closed.pop(bwd_key, None)
            return False
        return True

    def _evict_oldest_flows_if_needed(self) -> None:
        """Evict oldest flows when active flow cardinality exceeds safety cap."""
        if self.max_active_flows <= 0:
            return
        if len(self.active_flows) < self.max_active_flows:
            return

        evict_count = max(1, int(self.max_active_flows * 0.10))
        sorted_keys = sorted(
            self.active_flows.keys(),
            key=lambda k: self.active_flows[k].end_time,
        )
        for old_key in sorted_keys[:evict_count]:
            old_flow = self.active_flows.pop(old_key)
            self._emit(old_flow)

    def cleanup_timeouts(self, now: Optional[float] = None) -> None:
        """Scan active flows and complete any flow exceeding idle or active timeout."""
        current_time = now if now is not None else time.time()
        idle_expired = []
        active_expired = []

        with self._lock:
            stale = [k for k, expiry in self._closed.items() if expiry <= current_time]
            for key in stale:
                self._closed.pop(key, None)
            for key, flow in self.active_flows.items():
                if (current_time - flow.end_time) >= self.flow_timeout:
                    idle_expired.append(key)
                elif (current_time - flow.start_time) >= self.active_flow_timeout:
                    # F-017: long-lived, still-trickling flow (e.g. Slowloris
                    # half-open connections) — force emission so slow-rate
                    # attacks are scored instead of hiding behind a
                    # continuously-refreshed idle timer.
                    active_expired.append(key)

            for key in idle_expired:
                flow = self.active_flows.pop(key)
                logger.info(
                    f"Flow timed out ({current_time - flow.end_time:.1f}s) and queued: {key} (pkts={flow.total_fwd_packets + flow.total_bwd_packets})"
                )
                self._emit(flow)

            for key in active_expired:
                flow = self.active_flows.pop(key)
                logger.info(
                    f"Long-lived flow force-emitted after active timeout "
                    f"({current_time - flow.start_time:.1f}s, F-017 fix): "
                    f"{key} (pkts={flow.total_fwd_packets + flow.total_bwd_packets})"
                )
                self._emit(flow)
                # Re-open a fresh record for the same 5-tuple so subsequent
                # trickle packets keep accumulating into a new window
                # instead of being dropped or starting mid-connection.
                src_ip, dst_ip, src_port, dst_port, protocol = key
                self.active_flows[key] = FlowRecord(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    start_time=current_time,
                    end_time=current_time,
                )
