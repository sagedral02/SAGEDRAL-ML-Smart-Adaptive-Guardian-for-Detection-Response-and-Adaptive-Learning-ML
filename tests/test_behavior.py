"""
Unit tests for BehaviorTracker, in particular the F-013 fix: UDP/ICMP
floods against a single destination must be detected even though they
only satisfy `_is_unanswered_syn` for TCP traffic.
"""

from sagedral_ml.detection.behavior import BehaviorTracker


def _udp_flow_vector(dst_port: int = 53) -> dict:
    return {
        "dst_port": dst_port,
        "protocol": 17,  # UDP
        "total_fwd_packets": 1,
        "total_bwd_packets": 0,
        "syn_flag_count": 0,
        "rst_flag_count": 0,
    }


def _tcp_syn_flow_vector(dst_port: int = 80) -> dict:
    return {
        "dst_port": dst_port,
        "protocol": 6,
        "total_fwd_packets": 1,
        "total_bwd_packets": 0,
        "syn_flag_count": 1,
        "rst_flag_count": 0,
    }


def test_udp_flood_with_spoofed_sources_is_detected_via_beh005b():
    """F-013 regression: BEH-005 (SYN-only) never fires for UDP, so before
    the fix a spoofed-source UDP flood against one destination produced
    zero findings no matter how many packets arrived. BEH-005b tracks
    all protocols per-destination and must catch this case.
    """
    tracker = BehaviorTracker(
        window_seconds=60,
        target_flood_threshold=300,
        target_flood_any_protocol_threshold=50,
    )
    now = 1_000_000.0
    matched_any = False
    for i in range(60):
        # Every packet looks like it comes from a different spoofed source,
        # exactly like spoofed_udp_flood.py — BEH-002/BEH-004/BEH-005 (all
        # per-source or SYN-only) cannot see this pattern.
        result = tracker.observe(
            src_ip=f"203.0.113.{i % 250}",
            dst_ip="192.168.20.50",
            vector=_udp_flow_vector(),
            now=now + i * 0.05,
        )
        if "BEH-005b" in result.matched_rules:
            matched_any = True
            assert result.source_reliable is False
            assert "DDoS" in result.attack_types
            break

    assert matched_any, "UDP flood against one destination was not detected (F-013)"


def test_udp_flood_below_threshold_does_not_trigger():
    tracker = BehaviorTracker(
        window_seconds=60,
        target_flood_any_protocol_threshold=300,
    )
    now = 2_000_000.0
    for i in range(10):
        result = tracker.observe(
            src_ip=f"203.0.113.{i}",
            dst_ip="192.168.20.50",
            vector=_udp_flow_vector(),
            now=now + i * 0.05,
        )
        assert "BEH-005b" not in result.matched_rules


def test_tcp_syn_flood_still_detected_via_beh005_unchanged():
    """Sanity check that the pre-existing SYN-only path (F-012, S3) keeps
    working after adding the any-protocol tracker alongside it.
    """
    tracker = BehaviorTracker(
        window_seconds=60,
        target_flood_threshold=50,
        target_flood_any_protocol_threshold=10_000,  # won't fire first
    )
    now = 3_000_000.0
    matched_any = False
    for i in range(60):
        result = tracker.observe(
            src_ip=f"198.51.100.{i % 250}",
            dst_ip="192.168.20.50",
            vector=_tcp_syn_flow_vector(),
            now=now + i * 0.02,
        )
        if "BEH-005" in result.matched_rules:
            matched_any = True
            assert result.source_reliable is False
            break
    assert matched_any


def _failed_tcp_probe_vector(dst_port: int) -> dict:
    """A short, unanswered TCP SYN probe — a single scan packet (F-010's
    spoofed_portscan.py sends exactly this: 1 SYN per probe, per source).
    """
    return {
        "dst_port": dst_port,
        "protocol": 6,
        "total_fwd_packets": 1,
        "total_bwd_packets": 0,
        "syn_flag_count": 1,
        "rst_flag_count": 0,
    }


def test_distributed_port_scan_is_detected_via_beh001b():
    """F-010 regression: spoofed_portscan.py (original S2) used a DIFFERENT
    random source IP per probe, so each source only ever touched ONE port
    and BEH-001's per-source distinct-port count never crossed its
    threshold — the scan was invisible. BEH-001b correlates by destination
    across all sources and must catch this pattern.
    """
    tracker = BehaviorTracker(
        window_seconds=60,
        port_scan_distinct_ports=20,  # unreachable per-source in this test
        distributed_scan_distinct_sources=10,
        distributed_scan_distinct_ports=10,
    )
    now = 4_000_000.0
    matched_any = False
    for i in range(30):
        # Every probe: new spoofed source, new destination port — exactly
        # spoofed_portscan.py's default behaviour without --src-ip.
        result = tracker.observe(
            src_ip=f"203.0.113.{i}",
            dst_ip="192.168.20.50",
            vector=_failed_tcp_probe_vector(dst_port=1000 + i),
            now=now + i * 0.02,
        )
        assert "BEH-001" not in result.matched_rules, (
            "per-source BEH-001 should never fire here (1 port per source)"
        )
        if "BEH-001b" in result.matched_rules:
            matched_any = True
            assert result.source_reliable is False
            assert "PortScan" in result.attack_types
            break

    assert matched_any, "distributed port scan across many sources was not detected (F-010)"


def test_distributed_scan_requires_both_sources_and_ports_thresholds():
    """A handful of distinct sources hammering the SAME one or two ports
    (e.g. ordinary clients retrying a connection) must not be mistaken for
    a distributed scan — BEH-001b needs breadth in both dimensions.
    """
    tracker = BehaviorTracker(
        window_seconds=60,
        distributed_scan_distinct_sources=5,
        distributed_scan_distinct_ports=10,
    )
    now = 5_000_000.0
    for i in range(20):
        result = tracker.observe(
            src_ip=f"198.51.100.{i}",
            dst_ip="192.168.20.50",
            # Only 2 distinct ports no matter how many sources hit them.
            vector=_failed_tcp_probe_vector(dst_port=80 + (i % 2)),
            now=now + i * 0.02,
        )
        assert "BEH-001b" not in result.matched_rules


def test_distributed_brute_force_is_classified_via_beh003b():
    """F-014 regression: spoofed_brute_force.py sends ~1 attempt per random
    source to 22/3389, so per-source BEH-003 never fires and the attack was
    only seen as DDoS volume. BEH-003b must name it BruteForce."""
    tracker = BehaviorTracker(
        window_seconds=60,
        brute_force_attempts=15,
        distributed_brute_force_attempts=40,
        distributed_brute_force_sources=10,
    )
    now = 6_000_000.0
    matched = None
    for i in range(60):
        result = tracker.observe(
            src_ip=f"198.18.{i // 250}.{i % 250}",
            dst_ip="192.168.20.50",
            vector={"dst_port": 22, "protocol": 6, "total_fwd_packets": 2,
                    "total_bwd_packets": 1, "syn_flag_count": 1, "rst_flag_count": 1},
            now=now + i * 0.05,
        )
        assert "BEH-003" not in result.matched_rules
        if "BEH-003b" in result.matched_rules:
            matched = result
            break
    assert matched is not None, "distributed brute force not detected (F-014)"
    assert matched.attack_types[0] == "BruteForce"
    assert matched.source_reliable is False


def test_single_user_reconnecting_is_not_distributed_brute_force():
    tracker = BehaviorTracker(
        window_seconds=60,
        brute_force_attempts=1000,
        distributed_brute_force_attempts=20,
        distributed_brute_force_sources=10,
    )
    now = 7_000_000.0
    for i in range(50):
        result = tracker.observe(
            src_ip="192.168.88.245" if i % 2 else "192.168.88.10",
            dst_ip="192.168.20.50",
            vector={"dst_port": 22, "protocol": 6, "total_fwd_packets": 20,
                    "total_bwd_packets": 18, "syn_flag_count": 1, "rst_flag_count": 0},
            now=now + i,
        )
        assert "BEH-003b" not in result.matched_rules
