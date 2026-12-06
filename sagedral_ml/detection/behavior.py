"""
Per-source behavioural detection across flows.

Per-flow signatures cannot see attacks that are spread over many flows (port
scans, SYN floods with changing source ports, SSH/RDP password guessing). The
tracker keeps a short sliding window of recent flow outcomes per source IP and
raises findings when the pattern across flows crosses a threshold.
"""

import ipaddress
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from sagedral_ml.detection.signature_engine import SEVERITY_RANK

# (timestamp, dst_ip, dst_port, protocol, failed_probe, unanswered_syn)
_Event = Tuple[float, str, int, int, bool, bool]


@dataclass
class BehaviorResult:
    matched_rules: List[str] = field(default_factory=list)
    attack_types: List[str] = field(default_factory=list)
    max_severity: str = "NONE"
    # False when the finding is about a victim (spoofable sources): alert only.
    source_reliable: bool = True

    @property
    def matched(self) -> bool:
        return bool(self.matched_rules)

    def add(self, rule_id: str, attack_type: str, severity: str) -> None:
        if rule_id not in self.matched_rules:
            self.matched_rules.append(rule_id)
        if attack_type not in self.attack_types:
            self.attack_types.append(attack_type)
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(self.max_severity, 0):
            self.max_severity = severity


class _SourceState:
    __slots__ = ("events", "last_seen")

    def __init__(self) -> None:
        self.events = deque()  # type: Deque[_Event]
        self.last_seen = 0.0


# (timestamp, src_ip, dst_port) — one entry per failed probe hitting a
# destination, used by BEH-001b to spot distributed port scans where each
# source only probes a handful of ports (so BEH-001's per-source count never
# crosses `port_scan_distinct_ports`).
_DestProbe = Tuple[float, str, int]


class BehaviorTracker:
    """Sliding-window per-source and per-destination behaviour tracker."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        port_scan_distinct_ports: int = 20,
        syn_unanswered_threshold: int = 40,
        brute_force_attempts: int = 15,
        brute_force_ports: Optional[Iterable[int]] = None,
        new_flows_threshold: int = 400,
        target_flood_threshold: int = 300,
        target_flood_any_protocol_threshold: int = 300,
        distributed_scan_distinct_sources: int = 15,
        distributed_scan_distinct_ports: int = 15,
        distributed_brute_force_attempts: int = 60,
        distributed_brute_force_sources: int = 10,
        slowloris_min_duration: float = 15.0,
        slowloris_max_bytes_per_sec: float = 200.0,
        slowloris_min_connections: int = 20,
        single_flow_flood_packets: int = 300,
        single_flow_flood_pps: float = 100.0,
        exfil_min_fwd_bytes: int = 50000,
        exfil_min_ratio: float = 3.0,
        lateral_ports: Optional[Iterable[int]] = None,
        infiltration_distinct_hosts: int = 10,
        http_brute_attempts: int = 15,
        ignored_sources: Optional[Iterable[str]] = None,
        max_tracked_sources: int = 20000,
        enabled: bool = True,
    ) -> None:
        self.enabled = enabled
        # Infrastructure IPs (gateways, router, loopback) never originate an
        # attack in this topology; their forwarded/health-check flows must not
        # pollute per-destination counters or be mislabelled as scanners/floods.
        self.ignored_sources: Set[str] = set()
        self._ignored_source_nets: List[ipaddress._BaseNetwork] = []
        self._apply_ignored_sources(ignored_sources)
        self.window = max(1.0, float(window_seconds))
        self.port_scan_distinct_ports = max(2, int(port_scan_distinct_ports))
        self.syn_unanswered_threshold = max(2, int(syn_unanswered_threshold))
        self.brute_force_attempts = max(2, int(brute_force_attempts))
        self.brute_force_ports = set(
            int(p) for p in (brute_force_ports or (21, 22, 23, 3389, 5900))
        )
        self.new_flows_threshold = max(2, int(new_flows_threshold))
        self.target_flood_threshold = max(2, int(target_flood_threshold))
        # F-013 fix: BEH-005 above only counts unanswered TCP SYNs, so UDP/ICMP
        # floods (spoofed source per packet) never reach a single source's
        # window and slip through undetected. This tracks ALL protocols
        # arriving at a destination regardless of per-source identity.
        self.target_flood_any_protocol_threshold = max(
            2, int(target_flood_any_protocol_threshold)
        )
        # F-010 fix: a distributed port scan (many spoofed sources, each
        # probing only a few ports of ONE destination) defeats BEH-001
        # because no single source ever crosses port_scan_distinct_ports.
        # These two thresholds gate BEH-001b: it fires only when BOTH the
        # number of distinct sources AND the number of distinct ports
        # probed on one destination cross their threshold in the window,
        # so a handful of legitimate clients hitting a few ports (e.g.
        # normal web traffic) never trips it.
        self.distributed_scan_distinct_sources = max(
            2, int(distributed_scan_distinct_sources)
        )
        self.distributed_scan_distinct_ports = max(
            2, int(distributed_scan_distinct_ports)
        )
        # F-014 fix: BEH-003 counts attempts per SOURCE, so password guessing
        # spread over spoofed/rotating sources (one attempt each) never trips
        # it. BEH-003b counts attempts per (destination, auth port) across
        # all sources and needs many distinct sources too, so one legitimate
        # user reconnecting a few times never matches.
        self.distributed_brute_force_attempts = max(
            2, int(distributed_brute_force_attempts)
        )
        self.distributed_brute_force_sources = max(
            2, int(distributed_brute_force_sources)
        )
        # RC5 (BEH-006): Slowloris / low-and-slow. A connection that stays open
        # a long time while moving almost no data, repeated many times to one
        # web port. Each is a normal-looking flow, so only the per-destination
        # COUNT of such flows reveals the attack.
        self.slowloris_min_duration = max(1.0, float(slowloris_min_duration))
        self.slowloris_max_bytes_per_sec = max(1.0, float(slowloris_max_bytes_per_sec))
        self.slowloris_min_connections = max(2, int(slowloris_min_connections))
        # RC5 (BEH-007): an ICMP/UDP flood with a spoofed source collapses into
        # ONE flow with a flood's worth of packets, which the per-flow volume
        # rules (they count flows, not packets) never see.
        self.single_flow_flood_packets = max(2, int(single_flow_flood_packets))
        self.single_flow_flood_pps = max(1.0, float(single_flow_flood_pps))
        # RC5 (BEH-008): data exfiltration — a flow that pushes a large amount
        # OUT (client->server upload) while receiving little back. A normal
        # download has bwd >> fwd, so the outbound-dominant ratio separates
        # exfil uploads/DNS-tunnels from ordinary browsing and downloads.
        self.exfil_min_fwd_bytes = max(1024, int(exfil_min_fwd_bytes))
        self.exfil_min_ratio = max(1.0, float(exfil_min_ratio))
        # RC5 (BEH-010): lateral movement / Infiltration — a foothold probing
        # many distinct internal HOSTS on admin/SMB/RDP/DB ports.
        self.lateral_ports = set(
            int(p) for p in (lateral_ports or (445, 139, 135, 3389, 22, 5985, 5986, 1433, 3306, 23, 21))
        )
        self.infiltration_distinct_hosts = max(2, int(infiltration_distinct_hosts))
        # RC5 (BEH-011): HTTP login brute force — many credential POSTs (flagged
        # by the L7 inspector) to one web endpoint. One login is normal; many to
        # the same target is the attack. Counted per (dst, port).
        self.http_brute_attempts = max(2, int(http_brute_attempts))
        self.max_tracked_sources = max(100, int(max_tracked_sources))
        self._sources = {}  # type: Dict[str, _SourceState]
        self._targets = defaultdict(deque)  # type: Dict[str, Deque[float]]
        self._target_alerted = {}  # type: Dict[str, float]
        # dst_ip -> deque[timestamp] for ANY protocol (TCP/UDP/ICMP), used by
        # BEH-005b to catch floods that BEH-005's SYN-only tracking misses.
        self._targets_any = defaultdict(deque)  # type: Dict[str, Deque[float]]
        self._target_any_alerted = {}  # type: Dict[str, float]
        # dst_ip -> deque[(timestamp, src_ip, dst_port)] of failed probes,
        # used by BEH-001b to spot distributed scans across many sources.
        self._dest_probes = defaultdict(deque)  # type: Dict[str, Deque[_DestProbe]]
        self._dest_scan_alerted = {}  # type: Dict[str, float]
        # (dst_ip, dst_port) -> deque[(timestamp, src_ip)] of auth-port
        # attempts, used by BEH-003b (distributed brute force).
        self._auth_attempts = defaultdict(deque)  # type: Dict[Tuple[str, int], Deque[Tuple[float, str]]]
        self._auth_alerted = {}  # type: Dict[Tuple[str, int], float]
        # (dst_ip, dst_port) -> deque[timestamp] of long-lived low-byte flows,
        # used by BEH-006 (Slowloris).
        self._slow_conns = defaultdict(deque)  # type: Dict[Tuple[str, int], Deque[float]]
        self._slow_alerted = {}  # type: Dict[Tuple[str, int], float]
        # (dst_ip, dst_port) -> deque[timestamp] of HTTP credential POSTs,
        # used by BEH-011 (HTTP login brute force).
        self._http_auth = defaultdict(deque)  # type: Dict[Tuple[str, int], Deque[float]]
        self._http_auth_alerted = {}  # type: Dict[Tuple[str, int], float]
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls, config) -> "BehaviorTracker":
        section = config.get("behavior", {}) or {}
        return cls(
            enabled=bool(section.get("enabled", True)),
            window_seconds=section.get("window_seconds", 60),
            port_scan_distinct_ports=section.get("port_scan_distinct_ports", 20),
            syn_unanswered_threshold=section.get("syn_unanswered_threshold", 40),
            brute_force_attempts=section.get("brute_force_attempts", 15),
            brute_force_ports=section.get("brute_force_ports"),
            new_flows_threshold=section.get("new_flows_threshold", 400),
            target_flood_threshold=section.get("target_flood_threshold", 300),
            target_flood_any_protocol_threshold=section.get(
                "target_flood_any_protocol_threshold", 300
            ),
            distributed_scan_distinct_sources=section.get(
                "distributed_scan_distinct_sources", 15
            ),
            distributed_scan_distinct_ports=section.get(
                "distributed_scan_distinct_ports", 15
            ),
            distributed_brute_force_attempts=section.get(
                "distributed_brute_force_attempts", 60
            ),
            distributed_brute_force_sources=section.get(
                "distributed_brute_force_sources", 10
            ),
            slowloris_min_duration=section.get("slowloris_min_duration", 15.0),
            slowloris_max_bytes_per_sec=section.get("slowloris_max_bytes_per_sec", 200.0),
            slowloris_min_connections=section.get("slowloris_min_connections", 20),
            single_flow_flood_packets=section.get("single_flow_flood_packets", 300),
            single_flow_flood_pps=section.get("single_flow_flood_pps", 100.0),
            exfil_min_fwd_bytes=section.get("exfil_min_fwd_bytes", 50000),
            exfil_min_ratio=section.get("exfil_min_ratio", 3.0),
            lateral_ports=section.get("lateral_ports"),
            infiltration_distinct_hosts=section.get("infiltration_distinct_hosts", 10),
            http_brute_attempts=section.get("http_brute_attempts", 15),
            ignored_sources=config.get("ips", "ignored_addresses", []) or [],
            max_tracked_sources=section.get("max_tracked_sources", 20000),
        )

    def _apply_ignored_sources(self, entries: Optional[Iterable[str]]) -> None:
        exact: Set[str] = set()
        nets: List[ipaddress._BaseNetwork] = []
        for raw in entries or []:
            cleaned = str(raw).strip().strip("'\"[]")
            if not cleaned:
                continue
            exact.add(cleaned)
            if "/" in cleaned:
                try:
                    nets.append(ipaddress.ip_network(cleaned, strict=False))
                except ValueError:
                    pass
        self.ignored_sources = exact
        self._ignored_source_nets = nets

    def set_ignored_sources(self, entries: Optional[Iterable[str]]) -> None:
        """Replace the infrastructure source set (live config reload)."""
        with self._lock:
            self._apply_ignored_sources(entries)

    def _is_ignored_source(self, src_ip: str) -> bool:
        if src_ip in self.ignored_sources:
            return True
        if not self._ignored_source_nets:
            return False
        try:
            addr = ipaddress.ip_address(src_ip.strip().strip("[]"))
        except ValueError:
            return False
        return any(addr in net for net in self._ignored_source_nets)

    @staticmethod
    def _is_failed_probe(vector: Dict[str, Any]) -> bool:
        """Short TCP flow whose SYN got no answer or was reset."""
        if int(vector.get("protocol", 0)) != 6:
            return False
        packets = int(vector.get("total_fwd_packets", 0)) + int(
            vector.get("total_bwd_packets", 0)
        )
        if int(vector.get("syn_flag_count", 0)) < 1 or packets > 4:
            return False
        return int(vector.get("total_bwd_packets", 0)) == 0 or int(
            vector.get("rst_flag_count", 0)
        ) > 0

    @staticmethod
    def _is_unanswered_syn(vector: Dict[str, Any]) -> bool:
        return (
            int(vector.get("protocol", 0)) == 6
            and int(vector.get("syn_flag_count", 0)) >= 1
            and int(vector.get("total_bwd_packets", 0)) == 0
        )

    def _is_slow_loris(self, vector: Dict[str, Any]) -> bool:
        """Long-lived TCP flow trickling data very slowly (partial headers):
        high duration but a tiny byte rate. Packet count is NOT bounded —
        keepalives/ACKs add packets without data (observed ~50 pkts over 60s on
        a held connection), so the byte RATE, not the packet count, is what
        separates Slowloris from both normal requests and bulk transfers."""
        return (
            float(vector.get("duration", 0.0)) >= self.slowloris_min_duration
            and float(vector.get("flow_bytes_per_sec", 0.0)) <= self.slowloris_max_bytes_per_sec
        )

    def observe(
        self,
        src_ip: str,
        dst_ip: str,
        vector: Dict[str, Any],
        now: float,
        http_auth: bool = False,
    ) -> BehaviorResult:
        """Record one completed flow and return findings for its source.

        ``http_auth`` is set by the L7 inspector when the flow carried an HTTP
        credential submission (login POST), so BEH-011 can count brute force.
        """
        result = BehaviorResult()
        if not self.enabled or not src_ip:
            return result
        # Infrastructure sources are trusted: do not track or attribute any
        # behaviour finding to them (RC: the gateway 192.168.20.1 and router
        # 10.10.10.2 were mislabelled as DDoS/PortScan sources).
        if self._is_ignored_source(src_ip):
            return result
        dst_port = int(vector.get("dst_port", 0))
        protocol = int(vector.get("protocol", 0))
        failed = self._is_failed_probe(vector)
        unanswered = self._is_unanswered_syn(vector)
        cutoff = now - self.window

        with self._lock:
            state = self._sources.get(src_ip)
            if state is None:
                if len(self._sources) >= self.max_tracked_sources:
                    self._evict(now)
                state = _SourceState()
                self._sources[src_ip] = state
            state.last_seen = now
            events = state.events
            events.append((now, dst_ip, dst_port, protocol, failed, unanswered))
            while events and events[0][0] < cutoff:
                events.popleft()

            failed_targets = {(e[1], e[2]) for e in events if e[4]}
            # BEH-010 (RC5): Infiltration / lateral movement. A port scan hits
            # ONE host on many ports; lateral movement hits MANY distinct hosts
            # on admin/SMB/RDP ports (445/139/135/3389/22/...). Distinguishing
            # by the number of distinct destination HOSTS on lateral ports makes
            # S9 read as Infiltration instead of PortScan.
            lateral_hosts = {e[1] for e in events if e[4] and e[2] in self.lateral_ports}
            if len(lateral_hosts) >= self.infiltration_distinct_hosts:
                result.add("BEH-010", "Infiltration", "HIGH")
            elif len(failed_targets) >= self.port_scan_distinct_ports:
                result.add("BEH-001", "PortScan", "HIGH")
            elif len(failed_targets) >= self.port_scan_distinct_ports // 2:
                result.add("BEH-001", "PortScan", "MEDIUM")

            # F-010 fix (BEH-001b): distributed port scan — one destination
            # probed on many distinct ports by many distinct (often
            # spoofed) sources. BEH-001 above tracks per-SOURCE history and
            # never fires if each source only touches a few ports; this
            # tracks per-DESTINATION history across all sources instead.
            if failed and dst_ip:
                probes = self._dest_probes[dst_ip]
                probes.append((now, src_ip, dst_port))
                while probes and probes[0][0] < cutoff:
                    probes.popleft()
                distinct_sources = {p[1] for p in probes}
                distinct_ports = {p[2] for p in probes}
                if (
                    len(distinct_sources) >= self.distributed_scan_distinct_sources
                    and len(distinct_ports) >= self.distributed_scan_distinct_ports
                ):
                    last_scan = self._dest_scan_alerted.get(dst_ip, 0.0)
                    if now - last_scan >= self.window:
                        self._dest_scan_alerted[dst_ip] = now
                        result.add("BEH-001b", "PortScan", "HIGH")
                        result.source_reliable = False
                if len(self._dest_probes) > self.max_tracked_sources:
                    self._prune_targets(cutoff)

            unanswered_count = sum(1 for e in events if e[5])
            if unanswered_count >= self.syn_unanswered_threshold:
                result.add("BEH-002", "DDoS", "HIGH")

            if dst_port in self.brute_force_ports:
                attempts = sum(
                    1 for e in events if e[1] == dst_ip and e[2] == dst_port
                )
                if attempts >= self.brute_force_attempts:
                    result.add("BEH-003", "BruteForce", "HIGH")

                # F-014 fix (BEH-003b): the same auth service attacked from
                # many sources. Reported as BruteForce (not DDoS) so the
                # classification is right even when BEH-005 also fires.
                if dst_ip and protocol == 6:
                    target = (dst_ip, dst_port)
                    tries = self._auth_attempts[target]
                    tries.append((now, src_ip))
                    while tries and tries[0][0] < cutoff:
                        tries.popleft()
                    if (
                        len(tries) >= self.distributed_brute_force_attempts
                        and len({t[1] for t in tries}) >= self.distributed_brute_force_sources
                    ):
                        last_bf = self._auth_alerted.get(target, 0.0)
                        if now - last_bf >= self.window:
                            self._auth_alerted[target] = now
                            result.add("BEH-003b", "BruteForce", "HIGH")
                            result.source_reliable = False
                    if len(self._auth_attempts) > self.max_tracked_sources:
                        self._prune_targets(cutoff)

            if len(events) >= self.new_flows_threshold:
                result.add("BEH-004", "DDoS", "HIGH")
            elif len(events) >= self.new_flows_threshold // 2:
                result.add("BEH-004", "DDoS", "MEDIUM")

            if unanswered and dst_ip:
                victims = self._targets[dst_ip]
                victims.append(now)
                while victims and victims[0] < cutoff:
                    victims.popleft()
                if len(victims) >= self.target_flood_threshold:
                    last = self._target_alerted.get(dst_ip, 0.0)
                    if now - last >= self.window:
                        self._target_alerted[dst_ip] = now
                        result.add("BEH-005", "DDoS", "HIGH")
                        result.source_reliable = False
                if len(self._targets) > self.max_tracked_sources:
                    self._prune_targets(cutoff)

            # F-013 fix (BEH-005b): any-protocol volume per destination.
            # Each completed flow (TCP/UDP/ICMP) counts once here, so a
            # spoofed-source UDP or ICMP flood is caught the same way
            # BEH-005 catches spoofed SYN floods, instead of being invisible
            # because it never satisfies `_is_unanswered_syn`.
            if dst_ip:
                hits_any = self._targets_any[dst_ip]
                hits_any.append(now)
                while hits_any and hits_any[0] < cutoff:
                    hits_any.popleft()
                if len(hits_any) >= self.target_flood_any_protocol_threshold:
                    last_any = self._target_any_alerted.get(dst_ip, 0.0)
                    if now - last_any >= self.window:
                        self._target_any_alerted[dst_ip] = now
                        result.add("BEH-005b", "DDoS", "HIGH")
                        result.source_reliable = False
                if len(self._targets_any) > self.max_tracked_sources:
                    self._prune_targets(cutoff)

            # BEH-006 (RC5): Slowloris / low-and-slow DoS. Many long-lived TCP
            # flows carrying almost no data to one port — missed by the volume
            # rules (few flows, few packets) and by the ML anomaly head. Real
            # source IP, so the finding is blockable (source_reliable stays True).
            if protocol == 6 and dst_ip and self._is_slow_loris(vector):
                key = (dst_ip, dst_port)
                slow = self._slow_conns[key]
                slow.append(now)
                while slow and slow[0] < cutoff:
                    slow.popleft()
                if len(slow) >= self.slowloris_min_connections:
                    last_slow = self._slow_alerted.get(key, 0.0)
                    if now - last_slow >= self.window:
                        self._slow_alerted[key] = now
                        result.add("BEH-006", "DoS_Slowloris", "HIGH")
                if len(self._slow_conns) > self.max_tracked_sources:
                    self._prune_targets(cutoff)

            # BEH-007 (RC5): a spoofed ICMP/UDP flood collapses into ONE flow
            # with a flood's worth of packets, which per-flow volume rules never
            # see. Flag a single ICMP/UDP flow carrying many packets at a high
            # rate. TCP bulk transfers are excluded (they are not proto 1/17).
            if protocol in (1, 17) and (
                int(vector.get("total_fwd_packets", 0)) >= self.single_flow_flood_packets
                and float(vector.get("flow_packets_per_sec", 0.0)) >= self.single_flow_flood_pps
            ):
                result.add("BEH-007", "DDoS", "HIGH")

            # BEH-008 (RC5): data exfiltration. A flow that uploaded a large
            # amount while receiving little back (POST of a big body, DNS tunnel
            # payload). Outbound-dominant ratio distinguishes it from downloads.
            fwd_bytes = int(vector.get("total_fwd_bytes", 0))
            bwd_bytes = int(vector.get("total_bwd_bytes", 0))
            if fwd_bytes >= self.exfil_min_fwd_bytes and fwd_bytes >= self.exfil_min_ratio * max(bwd_bytes, 1):
                result.add("BEH-008", "Exfiltration", "HIGH")

            # BEH-011 (RC5): HTTP login brute force. The L7 inspector flagged
            # this flow as a credential POST; many to one web endpoint within
            # the window is a brute force (one login is normal). Real source, so
            # blockable.
            if http_auth and dst_ip:
                key = (dst_ip, dst_port)
                auth = self._http_auth[key]
                auth.append(now)
                while auth and auth[0] < cutoff:
                    auth.popleft()
                if len(auth) >= self.http_brute_attempts:
                    last_auth = self._http_auth_alerted.get(key, 0.0)
                    if now - last_auth >= self.window:
                        self._http_auth_alerted[key] = now
                        result.add("BEH-011", "BruteForce", "HIGH")
                if len(self._http_auth) > self.max_tracked_sources:
                    self._prune_targets(cutoff)
        return result

    def _evict(self, now: float) -> None:
        """Drop the least recently seen 10% of tracked sources."""
        drop = max(1, len(self._sources) // 10)
        oldest = sorted(self._sources.items(), key=lambda item: item[1].last_seen)
        for key, _state in oldest[:drop]:
            self._sources.pop(key, None)

    def _prune_targets(self, cutoff: float) -> None:
        for key in [k for k, v in self._targets.items() if not v or v[-1] < cutoff]:
            self._targets.pop(key, None)
            self._target_alerted.pop(key, None)
        for key in [k for k, v in self._targets_any.items() if not v or v[-1] < cutoff]:
            self._targets_any.pop(key, None)
            self._target_any_alerted.pop(key, None)
        for key in [
            k for k, v in self._dest_probes.items() if not v or v[-1][0] < cutoff
        ]:
            self._dest_probes.pop(key, None)
            self._dest_scan_alerted.pop(key, None)
        for key in [
            k for k, v in self._auth_attempts.items() if not v or v[-1][0] < cutoff
        ]:
            self._auth_attempts.pop(key, None)
            self._auth_alerted.pop(key, None)
        for key in [k for k, v in self._slow_conns.items() if not v or v[-1] < cutoff]:
            self._slow_conns.pop(key, None)
            self._slow_alerted.pop(key, None)
        for key in [k for k, v in self._http_auth.items() if not v or v[-1] < cutoff]:
            self._http_auth.pop(key, None)
            self._http_auth_alerted.pop(key, None)

    def tracked_sources(self) -> int:
        with self._lock:
            return len(self._sources)

    def reset(self, ips: Optional[Set[str]] = None) -> None:
        """Forget state for the given IPs (or everything)."""
        with self._lock:
            if ips is None:
                self._sources.clear()
                self._targets.clear()
                self._target_alerted.clear()
                self._targets_any.clear()
                self._target_any_alerted.clear()
                self._dest_probes.clear()
                self._dest_scan_alerted.clear()
                self._auth_attempts.clear()
                self._auth_alerted.clear()
                self._slow_conns.clear()
                self._slow_alerted.clear()
                self._http_auth.clear()
                self._http_auth_alerted.clear()
            else:
                for ip in ips:
                    self._sources.pop(ip, None)


def merge_behavior(signature_result, behavior: BehaviorResult):
    """Fold behavioural findings into a ``SignatureResult`` (returned)."""
    from sagedral_ml.detection.signature_engine import SEVERITY_SCORE_MAP

    if not behavior.matched:
        return signature_result
    signature_result.matched = True
    for rule_id in behavior.matched_rules:
        if rule_id not in signature_result.matched_rules:
            signature_result.matched_rules.append(rule_id)
    stronger = SEVERITY_RANK.get(behavior.max_severity, 0) >= SEVERITY_RANK.get(
        signature_result.max_severity, 0
    )
    # attack_types[0] names the alert, so the strongest finding goes first.
    others = [t for t in signature_result.attack_types if t not in behavior.attack_types]
    if stronger:
        signature_result.attack_types = list(behavior.attack_types) + others
    else:
        signature_result.attack_types = others + list(behavior.attack_types)
    if SEVERITY_RANK.get(behavior.max_severity, 0) > SEVERITY_RANK.get(
        signature_result.max_severity, 0
    ):
        signature_result.max_severity = behavior.max_severity
    signature_result.signature_score = max(
        signature_result.signature_score,
        SEVERITY_SCORE_MAP.get(behavior.max_severity, 0.0),
    )
    signature_result.behavioral = True
    signature_result.source_reliable = (
        signature_result.source_reliable and behavior.source_reliable
    )
    return signature_result
