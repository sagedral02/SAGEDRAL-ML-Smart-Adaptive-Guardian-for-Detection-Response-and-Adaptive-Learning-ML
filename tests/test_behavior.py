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
