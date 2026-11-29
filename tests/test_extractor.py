"""
Basic unit tests for FlowAggregator and FlowRecord feature extraction.
"""

import queue
import time

from sagedral_ml.features.extractor import FlowAggregator
from sagedral_ml.features.models import FlowRecord, RunningStat


def test_running_stat_mean_std():
    stat = RunningStat()
    for value in (10.0, 20.0, 30.0):
        stat.update(value)
    assert stat.n == 3
    assert abs(stat.mean - 20.0) < 1e-6
    assert stat.std >= 0.0


def test_flow_record_feature_vector_has_28_keys():
    flow = FlowRecord(
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=12345,
        dst_port=443,
        protocol=6,
    )
    flow.add_packet(100, 20, {"SYN": True, "ACK": False}, is_forward=True, timestamp=time.time())
    flow.add_packet(80, 20, {"SYN": False, "ACK": True}, is_forward=False, timestamp=time.time() + 0.1)

    features = flow.to_feature_vector()
    assert len(features) == 28
    assert features["total_fwd_packets"] == 1
    assert features["total_bwd_packets"] == 1
    assert features["syn_flag_count"] == 1


def test_flow_aggregator_processes_dict_packet():
    flow_q = queue.Queue()
    aggregator = FlowAggregator(flow_q, {"flow_timeout": 60, "max_active_flows": 100})
    now = time.time()

    aggregator.process_packet({
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.1",
        "src_port": 40000,
        "dst_port": 80,
        "protocol": 6,
        "pkt_len": 64,
        "header_len": 40,
        "flags": {"SYN": True},
        "timestamp": now,
    })
    aggregator.process_packet({
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.1",
        "src_port": 40000,
        "dst_port": 80,
        "protocol": 6,
        "pkt_len": 52,
        "header_len": 40,
        "flags": {"FIN": True},
        "timestamp": now + 0.05,
    })

    assert not flow_q.empty()
    completed = flow_q.get_nowait()
    assert isinstance(completed, FlowRecord)
    assert completed.src_ip == "10.0.0.5"


def test_active_flow_timeout_emits_slowloris_style_connection():
    """F-017 regression: a flow whose packets keep trickling in (so
    `end_time` never goes idle) must still be force-emitted once it has
    been open longer than `active_flow_timeout`, and a fresh record must
    be opened for the same 5-tuple so later trickle packets keep being
    tracked. Without this, slow-rate attacks (Slowloris) stay invisible
    to the ML/signature engines until the attacker finally closes the
    socket.
    """
    flow_q = queue.Queue()
    aggregator = FlowAggregator(
        flow_q,
        {"flow_timeout": 60, "active_flow_timeout": 30, "max_active_flows": 100},
    )
    start = 1_000_000.0

    # Open the connection.
    aggregator.process_packet({
        "src_ip": "192.168.88.245",
        "dst_ip": "192.168.20.50",
        "src_port": 51000,
        "dst_port": 80,
        "protocol": 6,
        "pkt_len": 64,
        "header_len": 40,
        "flags": {"SYN": True},
        "timestamp": start,
    })
    assert flow_q.empty()

    # Trickle a tiny header every 10s, well under the 60s idle timeout, for
    # longer than active_flow_timeout (30s) — this is exactly what
    # attack_slowloris.py does and what F-017 showed extractor.py missing.
    for i in range(1, 5):
        aggregator.process_packet({
            "src_ip": "192.168.88.245",
            "dst_ip": "192.168.20.50",
            "src_port": 51000,
            "dst_port": 80,
            "protocol": 6,
            "pkt_len": 16,
            "header_len": 40,
            "flags": {"PSH": True, "ACK": True},
            "timestamp": start + i * 10.0,
        })
        aggregator.cleanup_timeouts(now=start + i * 10.0)

    # By t=40s the flow has been open 40s > active_flow_timeout(30s), while
    # its idle time (10s since the last packet) never crossed flow_timeout.
    assert not flow_q.empty(), "long-lived trickling flow was never force-emitted (F-017)"
    emitted = flow_q.get_nowait()
    assert emitted.src_ip == "192.168.88.245"
    assert emitted.dst_ip == "192.168.20.50"

    # A fresh record for the same 5-tuple must still be tracked so the
    # connection isn't silently dropped after the forced emission.
    assert len(aggregator.active_flows) == 1


def test_sample_tap_queue_receives_completed_flows_without_affecting_main_queue():
    """sec14.5 (adaptive_drift.py): when a sample_tap_queue is wired, every
    completed flow must be copied there in ADDITION to the normal
    flow_queue — the detection pipeline must see exactly the same flows it
    always did.
    """
    flow_q = queue.Queue()
    tap_q = queue.Queue()
    aggregator = FlowAggregator(flow_q, {"flow_timeout": 60, "max_active_flows": 100})
    aggregator.sample_tap_queue = tap_q
    now = time.time()

    aggregator.process_packet({
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 40000,
        "dst_port": 80, "protocol": 6, "pkt_len": 64, "header_len": 40,
        "flags": {"SYN": True}, "timestamp": now,
    })
    aggregator.process_packet({
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 40000,
        "dst_port": 80, "protocol": 6, "pkt_len": 52, "header_len": 40,
        "flags": {"FIN": True}, "timestamp": now + 0.05,
    })

    assert flow_q.qsize() == 1
    assert tap_q.qsize() == 1
    main_flow = flow_q.get_nowait()
    tap_flow = tap_q.get_nowait()
    assert main_flow is tap_flow  # same FlowRecord object, not a copy


def test_no_tap_queue_is_a_zero_overhead_noop():
    """Default behaviour (no adaptive drift-retrain wiring) must be
    unaffected: sample_tap_queue is None and nothing changes.
    """
    flow_q = queue.Queue()
    aggregator = FlowAggregator(flow_q, {"flow_timeout": 60, "max_active_flows": 100})
    assert aggregator.sample_tap_queue is None
    now = time.time()
    aggregator.process_packet({
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 40000,
        "dst_port": 80, "protocol": 6, "pkt_len": 64, "header_len": 40,
        "flags": {"SYN": True}, "timestamp": now,
    })
    aggregator.process_packet({
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 40000,
        "dst_port": 80, "protocol": 6, "pkt_len": 52, "header_len": 40,
        "flags": {"FIN": True}, "timestamp": now + 0.05,
    })
    assert flow_q.qsize() == 1
