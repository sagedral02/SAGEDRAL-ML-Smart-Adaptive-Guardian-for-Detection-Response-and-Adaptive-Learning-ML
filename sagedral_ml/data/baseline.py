"""
Collect labelled flows from the lab network using SAGEDRAL's own extractor.

The output CSV uses canonical feature names, so ``train_models`` can combine it
with CICIDS2017. Flows are labelled NORMAL unless their source IP matches an
attack rule (an attacker IP, optionally limited to a time window), which is how
traffic from ``scripts/testing/spoofed_*`` runs gets its label.
"""

import csv
import ipaddress
import logging
import queue
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional

from sagedral_ml.detection.ml_engine import ATTACK_CLASSES, FEATURE_NAMES
from sagedral_ml.features.extractor import FlowAggregator

logger = logging.getLogger("sagedral_ml.data.baseline")


@dataclass
class AttackRule:
    """Label flows from ``network`` (optionally within [start, end]) as ``label``."""

    network: str
    label: str
    start: Optional[float] = None
    end: Optional[float] = None

    def __post_init__(self) -> None:
        if self.label not in ATTACK_CLASSES or self.label == "NORMAL":
            raise ValueError(
                "attack label must be one of %s" % ", ".join(ATTACK_CLASSES[1:])
            )
        self._net = ipaddress.ip_network(self.network, strict=False)

    @classmethod
    def parse(cls, text: str) -> "AttackRule":
        """Parse ``IP_OR_CIDR=Label[@start-end]`` (epoch seconds)."""
        target, _, rest = text.partition("=")
        label, _, window = rest.partition("@")
        start = end = None
        if window:
            first, _, second = window.partition("-")
            start, end = float(first), float(second)
        return cls(network=target.strip(), label=label.strip(), start=start, end=end)

    def matches(self, ip: str, timestamp: float) -> bool:
        try:
            if ipaddress.ip_address(ip) not in self._net:
                return False
        except ValueError:
            return False
        if self.start is not None and timestamp < self.start:
            return False
        if self.end is not None and timestamp > self.end:
            return False
        return True


def label_flow(flow, rules: List[AttackRule]) -> str:
    for rule in rules:
        if rule.matches(flow.src_ip, flow.start_time):
            return rule.label
    return "NORMAL"


def flows_to_rows(flows: Iterable, rules: List[AttackRule]) -> List[dict]:
    rows = []
    for flow in flows:
        row = flow.to_feature_vector()
        row["label"] = label_flow(flow, rules)
        rows.append(row)
    return rows


def write_rows(path: str, rows: List[dict], append: bool = False) -> int:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    exists = target.exists() and target.stat().st_size > 0
    with open(target, "a" if append else "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FEATURE_NAMES + ["label"])
        if not (append and exists):
            writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, 0.0) for key in FEATURE_NAMES + ["label"]})
    return len(rows)


def collect_from_packets(packets: Iterable, rules: List[AttackRule], flow_config: Optional[dict] = None) -> List[dict]:
    """Aggregate an iterable of packets into labelled feature rows."""
    completed = queue.Queue()
    aggregator = FlowAggregator(completed, flow_config or {})
    last_ts = 0.0
    for packet in packets:
        aggregator.process_packet(packet)
        last_ts = max(last_ts, float(getattr(packet, "time", 0.0) or 0.0))
    # Flush everything still active.
    aggregator.cleanup_timeouts(now=last_ts + aggregator.flow_timeout + 1)
    flows = []
    while True:
        try:
            flows.append(completed.get_nowait())
        except queue.Empty:
            break
    return flows_to_rows(flows, rules)


def collect_from_pcap(pcap_path: str, rules: List[AttackRule], flow_config: Optional[dict] = None) -> List[dict]:
    from scapy.utils import PcapReader

    with PcapReader(str(pcap_path)) as reader:
        return collect_from_packets(reader, rules, flow_config)


def collect_live(interface: str, duration: int, rules: List[AttackRule], bpf_filter: str = "", flow_config: Optional[dict] = None) -> List[dict]:
    """Capture live traffic for ``duration`` seconds (needs CAP_NET_RAW)."""
    from scapy.all import sniff

    logger.info("Collecting baseline on %s for %ds", interface, duration)
    started = time.time()
    packets = sniff(iface=interface, filter=bpf_filter or None, timeout=int(duration), store=True)
    logger.info("Captured %d packets in %.1fs", len(packets), time.time() - started)
    return collect_from_packets(packets, rules, flow_config)


def summarize(rows: List[dict]) -> dict:
    counts = {}
    for row in rows:
        counts[row["label"]] = counts.get(row["label"], 0) + 1
    return counts
