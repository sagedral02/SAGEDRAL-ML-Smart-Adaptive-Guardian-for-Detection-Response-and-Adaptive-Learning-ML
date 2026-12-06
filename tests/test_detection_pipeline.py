"""
False-positive regression tests and attack scenarios for the detection path:
FlowAggregator -> BehaviorTracker/Signature/ML -> DecisionEngine -> IPS.
"""

import queue
import subprocess
import time
from types import SimpleNamespace

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from sagedral_ml.config import Config, DEFAULT_CONFIG_DICT
from sagedral_ml.core.pipeline import DetectionPipeline, drain
from sagedral_ml.core.runtime import apply_runtime_config
from sagedral_ml.detection.behavior import BehaviorTracker
from sagedral_ml.detection.decision_engine import DecisionEngine
from sagedral_ml.detection.ml_engine import FEATURE_NAMES, MLResult
from sagedral_ml.detection.signature_engine import SignatureEngine, SignatureResult
from sagedral_ml.features.extractor import FlowAggregator
from sagedral_ml.features.models import FlowRecord
from sagedral_ml.ips.response import IPSModule

CLIENT = "192.168.88.30"
SERVER = "192.168.88.20"
ATTACKER = "192.168.88.66"
SENSOR = "10.10.10.1"


_MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _tcp(src, dst, sport, dport, flags, t, payload=b""):
    # Explicit MACs: otherwise Scapy ARP-resolves dst while building bytes.
    pkt = Ether(**_MACS) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        pkt = pkt / Raw(load=payload)
    pkt = Ether(bytes(pkt))
    pkt.time = t
    return pkt


def _udp(src, dst, sport, dport, t, payload=b"x" * 30):
    pkt = Ether(bytes(Ether(**_MACS) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=payload)))
    pkt.time = t
    return pkt


def _session(src, dst, sport, dport, t0, data_packets=4, close=True):
    """A complete client/server TCP conversation."""
    packets = [
        _tcp(src, dst, sport, dport, "S", t0),
        _tcp(dst, src, dport, sport, "SA", t0 + 0.01),
        _tcp(src, dst, sport, dport, "A", t0 + 0.02),
    ]
    t = t0 + 0.03
    for index in range(data_packets):
        packets.append(_tcp(src, dst, sport, dport, "PA", t, b"q" * 60))
        packets.append(_tcp(dst, src, dport, sport, "PA", t + 0.01, b"r" * 400))
        t += 0.2
    if close:
        packets += [
            _tcp(src, dst, sport, dport, "FA", t),
            _tcp(dst, src, dport, sport, "FA", t + 0.01),
            _tcp(src, dst, sport, dport, "A", t + 0.02),
        ]
    return packets


def _flows(packets, cleanup_at=None, **cfg):
    out = queue.Queue()
    agg = FlowAggregator(out, dict({"flow_timeout": 60}, **cfg))
    for pkt in packets:
        agg.process_packet(pkt)
    if cleanup_at is not None:
        agg.cleanup_timeouts(now=cleanup_at)
    return drain(out, 0, 100000), agg


# ------------------------------------------------------------------ aggregator


def test_tcp_session_is_one_bidirectional_flow_with_client_as_source():
    flows, agg = _flows(_session(CLIENT, SERVER, 50000, 80, 1000.0))
    flows += drain(agg.flow_queue, 0, 100)
    agg.cleanup_timeouts(now=5000.0)
    flows += drain(agg.flow_queue, 0, 100)
    assert len(flows) == 1, [(f.src_ip, f.packet_count) for f in flows]
    flow = flows[0]
    assert flow.src_ip == CLIENT and flow.dst_port == 80
    assert flow.total_fwd_packets > 0 and flow.total_bwd_packets > 0


def test_trailing_ack_after_fin_does_not_create_reversed_flow():
    packets = _session(CLIENT, SERVER, 50001, 443, 10.0)
    # Late duplicate ACK from the server after the flow closed.
    packets.append(_tcp(SERVER, CLIENT, 443, 50001, "A", 12.0))
    flows, agg = _flows(packets)
    agg.cleanup_timeouts(now=1000.0)
    flows += drain(agg.flow_queue, 0, 100)
    assert [f.src_ip for f in flows] == [CLIENT]


def test_mid_connection_pickup_keeps_client_as_source():
    packets = [
        _tcp(SERVER, CLIENT, 443, 51000, "PA", 1.0, b"x" * 200),
        _tcp(CLIENT, SERVER, 51000, 443, "A", 1.1),
    ]
    flows, agg = _flows(packets, cleanup_at=500.0)
    assert len(flows) == 1
    assert flows[0].src_ip == CLIENT and flows[0].dst_port == 443


def test_new_syn_reopens_tombstoned_tuple():
    first = _session(CLIENT, SERVER, 52000, 22, 1.0)
    second = _session(CLIENT, SERVER, 52000, 22, 2.0)
    flows, _agg = _flows(first + second)
    assert len(flows) == 2


def test_packet_length_is_payload_and_header_is_transport_only():
    flows, _ = _flows([_tcp(CLIENT, SERVER, 53000, 80, "S", 1.0), _tcp(CLIENT, SERVER, 53000, 80, "PA", 1.1, b"z" * 100)], cleanup_at=100.0)
    vector = flows[0].to_feature_vector()
    assert vector["total_fwd_bytes"] == 100
    assert vector["fwd_header_len"] == 40  # two 20-byte TCP headers, no IP header


def test_down_up_ratio_is_packet_ratio():
    flow = FlowRecord(CLIENT, SERVER, 1, 2, 6)
    flow.add_packet(10, 20, {}, True, 1.0)
    flow.add_packet(10000, 20, {}, False, 1.1)
    flow.add_packet(10000, 20, {}, False, 1.2)
    assert flow.to_feature_vector()["down_up_ratio"] == 2.0


def test_udp_reply_first_is_oriented_to_client():
    flows, _ = _flows([_udp("8.8.8.8", CLIENT, 53, 40000, 1.0)], cleanup_at=100.0)
    assert flows[0].src_ip == CLIENT and flows[0].dst_port == 53


# ------------------------------------------------------------------ pipeline


class FakeML:
    feature_names = FEATURE_NAMES
    version = "test"

    def __init__(self, result=None):
        self.result = result or MLResult(anomaly_score=0.05, attack_class="NORMAL", class_confidence=0.95, model_version="test")
        self.scored = []

    def predict_batch(self, vectors):
        self.scored.extend(vectors)
        return [self.result for _ in vectors]


def _config(**overrides):
    import copy

    data = copy.deepcopy(DEFAULT_CONFIG_DICT)
    for dotted, value in overrides.items():
        section, key = dotted.split(".", 1)
        data[section][key] = value
    return Config(data)


def _pipeline(config=None, ml=None, protected=None):
    config = config or _config()
    ips = IPSModule(enabled=True, protected_networks=protected or [])
    ips.backend = "mock"
    ips.local_ips = {SENSOR}
    decision = DecisionEngine(
        require_corroboration=True,
        protected_networks=protected or [],
        dedup_window=300,
    )
    return DetectionPipeline(
        config, SignatureEngine(), ml or FakeML(), decision, ips,
        behavior_tracker=BehaviorTracker.from_config(config),
    )


def _run(pipeline, packets, now=2000.0):
    flows, agg = _flows(packets)
    agg.cleanup_timeouts(now=now)
    flows += drain(agg.flow_queue, 0, 100000)
    return pipeline.process_flows(flows, now=now)


def test_benign_mix_produces_no_alerts():
    packets = []
    t = 100.0
    for i in range(30):  # browsing
        packets += _session(CLIENT, SERVER, 40000 + i, 443, t)
        t += 0.5
    packets += _session(CLIENT, SERVER, 45000, 22, t, data_packets=60)  # busy SSH session
    for i in range(10):  # DNS lookups, single packets
        packets.append(_udp(CLIENT, "192.168.88.1", 55000 + i, 53, t + i))
    for i in range(40):  # dashboard polling to the sensor itself
        packets += _session(CLIENT, SENSOR, 47000 + i, 8000, t + 20 + i)
    pipeline = _pipeline()
    alerts = _run(pipeline, packets)
    assert alerts == []
    assert pipeline.flows_skipped_self == 40


def test_single_packet_flows_are_not_scored_by_ml():
    ml = FakeML()
    pipeline = _pipeline(ml=ml)
    _run(pipeline, [_udp(CLIENT, "192.168.88.1", 55555, 53, 1.0)])
    assert ml.scored == []


def test_port_scan_is_blocked():
    packets = [_tcp(ATTACKER, SERVER, 60000 + p, p, "S", 1.0 + p * 0.001) for p in range(1, 41)]
    pipeline = _pipeline()
    alerts = _run(pipeline, packets)
    assert any(a["attack_type"] == "PortScan" and a["action_taken"] == "BLOCKED" for a in alerts)
    assert all(a["src_ip"] == ATTACKER for a in alerts)


def test_syn_flood_from_one_source_is_blocked():
    packets = [_tcp(ATTACKER, SERVER, 1024 + i, 80, "S", 1.0 + i * 0.001) for i in range(60)]
    pipeline = _pipeline(config=_config(**{"behavior.port_scan_distinct_ports": 1000}))
    alerts = _run(pipeline, packets)
    assert any(a["attack_type"] == "DDoS" and a["action_taken"] == "BLOCKED" for a in alerts)


def test_ssh_brute_force_is_blocked():
    packets = []
    for i in range(20):
        packets += _session(ATTACKER, SERVER, 30000 + i, 22, 1.0 + i, data_packets=3)
    alerts = _run(_pipeline(), packets)
    assert any(a["attack_type"] == "BruteForce" and a["action_taken"] == "BLOCKED" for a in alerts)


def test_protected_source_is_alerted_not_blocked():
    packets = [_tcp(ATTACKER, SERVER, 60000 + p, p, "S", 1.0) for p in range(1, 41)]
    alerts = _run(_pipeline(protected=[ATTACKER + "/32"]), packets)
    assert alerts
    assert all(a["action_taken"] == "ALERTED" for a in alerts)


def test_spoofed_distributed_flood_alerts_without_blocking_sources():
    config = _config(**{"behavior.target_flood_threshold": 50})
    packets = [_tcp("203.0.113.%d" % (i % 250 + 1), SERVER, 2000 + i, 80, "S", 1.0) for i in range(60)]
    alerts = _run(_pipeline(config=config), packets)
    assert alerts and all(a["action_taken"] == "ALERTED" for a in alerts)


def test_rate_limiter_counts_only_new_connections():
    config = _config(**{"ips.rate_limit_enabled": True, "ips.rate_limit_connections": 5})
    pipeline = _pipeline(config=config)
    vectors_flow = FlowRecord(CLIENT, SERVER, 1, 2, 6)
    vectors_flow.add_packet(10, 20, {"ACK": True}, True, 1.0)  # mid-connection chunk, no SYN
    for _ in range(20):
        assert pipeline.process_flows([vectors_flow], now=10.0) == []


# ------------------------------------------------------------------ decisions


def test_high_signature_alone_alerts_when_corroboration_required():
    engine = DecisionEngine(require_corroboration=True)
    sig = SignatureResult(matched=True, matched_rules=["SIG-001"], max_severity="HIGH", attack_types=["DDoS"], signature_score=0.75)
    decision = engine.decide(sig, MLResult(anomaly_score=0.1), src_ip="198.51.100.9")
    assert decision.action == "ALERT"


def test_dedup_applies_to_blocks_per_attack_type():
    engine = DecisionEngine(dedup_window=300)
    sig = SignatureResult(matched=True, matched_rules=["SIG-001"], max_severity="HIGH", attack_types=["DDoS"], signature_score=0.75)
    first = engine.decide(sig, MLResult(), src_ip="198.51.100.9", now=1.0)
    second = engine.decide(sig, MLResult(), src_ip="198.51.100.9", now=2.0)
    other = engine.decide(
        SignatureResult(matched=True, max_severity="HIGH", attack_types=["BruteForce"], signature_score=0.75),
        MLResult(), src_ip="198.51.100.9", now=3.0,
    )
    assert first.action == "BLOCK" and second.action == "ALLOW" and other.action == "BLOCK"


def test_directed_broadcast_is_ignored():
    engine = DecisionEngine(ignored_addresses=["192.168.88.255"])
    sig = SignatureResult(matched=True, max_severity="CRITICAL", signature_score=1.0)
    assert engine.decide(sig, MLResult(), src_ip=CLIENT, dst_ip="192.168.88.255").action == "ALLOW"


def test_runtime_config_applies_without_restart():
    pipeline = _pipeline()
    container = SimpleNamespace(
        decision_engine=pipeline.decision_engine,
        ml_engine=SimpleNamespace(anomaly_threshold=0.7, classifier_threshold=0.6),
        ips_module=pipeline.ips_module,
        pipeline=pipeline,
    )
    config = _config(**{
        "decision.block_threshold": 0.9,
        "ml.anomaly_threshold": 0.8,
        "ml.min_packets": 7,
        "ips.protected_networks": ["192.168.88.0/24"],
    })
    applied = apply_runtime_config(config, container)
    assert set(applied) == {"decision", "ml", "ips", "pipeline"}
    assert pipeline.decision_engine.block_threshold == 0.9
    assert container.ml_engine.anomaly_threshold == 0.8
    assert pipeline.min_packets == 7
    assert pipeline.ips_module.is_whitelisted(CLIENT)
    assert pipeline.decision_engine.is_protected(CLIENT)


# ------------------------------------------------------------------ IPS


class _FakeRun:
    def __init__(self, responses):
        self.calls = []
        self.responses = responses

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        for matcher, code, stderr in self.responses:
            if matcher(cmd):
                return subprocess.CompletedProcess(cmd, code, "", stderr)
        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_nft_unblock_of_missing_element_is_success(monkeypatch):
    ips = IPSModule(enabled=True)
    ips.backend = "nftables"
    fake = _FakeRun([(lambda c: "delete" in c, 1, "Error: Could not process rule: No such file or directory")])
    monkeypatch.setattr(subprocess, "run", fake)
    assert ips.unblock_ip("198.51.100.7") is True
    assert ips.unblock_network("198.51.100.0/24") is True


def test_nft_block_of_existing_element_is_success(monkeypatch):
    ips = IPSModule(enabled=True)
    ips.backend = "nftables"
    monkeypatch.setattr(subprocess, "run", _FakeRun([(lambda c: "add" in c, 1, "Error: File exists")]))
    assert ips.block_ip("198.51.100.7") is True


def test_iptables_block_checks_before_insert(monkeypatch):
    ips = IPSModule(enabled=True)
    ips.backend = "iptables"
    fake = _FakeRun([(lambda c: "-C" in c, 0, "")])  # rule already present
    monkeypatch.setattr(subprocess, "run", fake)
    assert ips.block_ip("198.51.100.7") is True
    assert not any("-I" in call for call in fake.calls)


def test_iptables_unblock_removes_duplicates(monkeypatch):
    ips = IPSModule(enabled=True)
    ips.backend = "iptables"
    state = {"remaining": 3}

    def run(cmd, **kwargs):
        if "-D" in cmd and state["remaining"] > 0:
            state["remaining"] -= 1
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "Bad rule")

    monkeypatch.setattr(subprocess, "run", run)
    assert ips.unblock_ip("198.51.100.7") is True
    assert state["remaining"] == 0


def test_protected_networks_block_cidr_overlap():
    ips = IPSModule(enabled=True, protected_networks=["192.168.88.20"])
    ips.backend = "mock"
    assert ips.block_ip("192.168.88.20") is False
    assert ips.block_network("192.168.88.0/24") is False
    assert ips.block_network("203.0.113.0/24") is True


@pytest.mark.asyncio
async def test_reconcile_skips_expired_and_flushes(monkeypatch):
    from sagedral_ml.database import crud

    expired = [SimpleNamespace(ip="198.51.100.1")]
    active = [SimpleNamespace(ip="198.51.100.2"), SimpleNamespace(ip="203.0.113.0/24")]
    deactivated = []

    async def get_expired(db):
        return expired

    async def unblock(db, ip):
        deactivated.append(ip)
        return True

    async def get_active(db):
        return active

    monkeypatch.setattr(crud, "get_expired_blocked_ips", get_expired)
    monkeypatch.setattr(crud, "unblock_ip_db", unblock)
    monkeypatch.setattr(crud, "get_active_blocked_ips", get_active)
    ips = IPSModule(enabled=True)
    ips.backend = "nftables"
    fake = _FakeRun([])
    monkeypatch.setattr(subprocess, "run", fake)
    await ips.reconcile_from_db(object())
    assert deactivated == ["198.51.100.1"]
    assert any(call[:3] == ["nft", "flush", "set"] for call in fake.calls)
    assert any("198.51.100.2" in " ".join(call) for call in fake.calls)
    assert not any("198.51.100.1 " in " ".join(call) + " " for call in fake.calls if "add" in call)


# ------------------------------------------------------------------ bridge


def test_async_bridge_persists_alert_and_traffic():
    from sagedral_ml.core.async_bridge import AsyncBridge
    from sagedral_ml.database import crud

    bridge = AsyncBridge().start(with_database=True)
    try:
        pipeline = _pipeline()
        pipeline.bridge = bridge
        packets = [_tcp("198.51.100.200", SERVER, 61000 + p, p, "S", 1.0) for p in range(1, 41)]
        alerts = _run(pipeline, packets)
        assert alerts
        pipeline.record_traffic(10.0, 1000.0, time.time(), flows=3)
        deadline = time.time() + 15
        found = None

        async def lookup():
            async with bridge.session_factory() as db:
                return await crud.get_alert_by_alert_id(db, alerts[0]["alert_id"])

        while time.time() < deadline and found is None:
            found = bridge.call(lookup())
            if found is None:
                time.sleep(0.1)
        assert found is not None

        async def blocked():
            async with bridge.session_factory() as db:
                return await crud.is_ip_blocked_db(db, "198.51.100.200")

        deadline = time.time() + 15
        while time.time() < deadline and not bridge.call(blocked()):
            time.sleep(0.1)
        assert bridge.call(blocked())
        pipeline.refresh_blocked_cache()
        deadline = time.time() + 15
        while time.time() < deadline and not pipeline.decision_engine.is_blocked("198.51.100.200"):
            time.sleep(0.1)
        assert pipeline.decision_engine.is_blocked("198.51.100.200")
    finally:
        bridge.stop()
    assert bridge.submit(lambda: None) is None


def test_run_worker_processes_queues_until_stopped():
    import threading

    from sagedral_ml.core.pipeline import run_worker

    pipeline = _pipeline()
    packet_queue = queue.Queue()
    for pkt in [_tcp(ATTACKER, SERVER, 62000 + p, p, "S", 1.0) for p in range(1, 41)]:
        packet_queue.put(pkt)
    flow_queue = queue.Queue()
    aggregator = FlowAggregator(flow_queue, {"flow_timeout": 0.0})
    stop = threading.Event()
    clock = {"t": 5000.0}

    def tick():
        clock["t"] += 10.0
        if clock["t"] > 5100.0:
            stop.set()
        return clock["t"]

    run_worker(pipeline, packet_queue, flow_queue, aggregator, stop, cleanup_interval=1.0, stats_interval=1.0, blocked_refresh_interval=1.0, clock=tick)
    assert pipeline.flows_processed == 40
    assert "192.168.88.66" in pipeline.decision_engine._blocked_ips_cache


def _http_session(src, dst, sport, request, t0):
    return [
        _tcp(src, dst, sport, 80, "S", t0),
        _tcp(dst, src, 80, sport, "SA", t0 + 0.01),
        _tcp(src, dst, sport, 80, "A", t0 + 0.02),
        _tcp(src, dst, sport, 80, "PA", t0 + 0.03, request),
        _tcp(dst, src, 80, sport, "PA", t0 + 0.05, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        _tcp(src, dst, sport, 80, "FA", t0 + 0.06),
    ]


def test_sqli_request_alerts_as_webattack_via_l7():
    """F-018: S7 (sqlmap) was invisible to the flow model; L7 must flag it."""
    attack = b"GET /item.php?id=1%20UNION%20SELECT%20user,pass%20FROM%20users-- HTTP/1.1\r\nHost: v\r\n\r\n"
    alerts = _run(_pipeline(), _http_session(ATTACKER, SERVER, 41000, attack, 1.0))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["attack_type"] == "WebAttack"
    assert "L7-SQLI-001" in alert["signature_matched"]
    # HIGH without ML/behaviour corroboration: alert, not block (decision rules).
    assert alert["action_taken"] == "ALERTED"
    # Evidence persisted with the alert for the drawer storyline.
    assert alert["signature_score"] > 0
    assert alert["behavioral"] is False
    assert "ml_attack_class" in alert and "ml_confidence" in alert
    assert alert["feature_vector"]["total_fwd_packets"] >= 1


def test_benign_http_request_does_not_alert():
    ok = b"GET /products?id=5&sort=price HTTP/1.1\r\nHost: v\r\nCookie: a=1; id=2\r\n\r\n"
    assert _run(_pipeline(), _http_session(CLIENT, SERVER, 41001, ok, 1.0)) == []


def test_l7_critical_severity_blocks():
    attack = b"GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: v\r\n\r\n"
    config = _config(**{"l7.severity": "CRITICAL"})
    alerts = _run(_pipeline(config=config), _http_session(ATTACKER, SERVER, 41002, attack, 1.0))
    assert alerts and alerts[0]["action_taken"] == "BLOCKED"


def test_exclude_ssh_traffic_skips_sensor_ssh_but_detects_victim_ssh():
    config = _config(**{"capture.exclude_ssh_traffic": True})
    pipeline = _pipeline(config=config)
    # 20 SSH attempts to the sensor itself (management debug) -> skipped, 0 alerts
    mgmt_pkts = [_tcp(CLIENT, SENSOR, 50000 + i, 22, "S", 10.0 + i * 0.01) for i in range(20)]
    assert _run(pipeline, mgmt_pkts, now=100.0) == []
    assert pipeline.flows_skipped_self == 20
    # 20 SSH brute-force attempts to the victim SERVER -> still detected & blocked
    atk_pkts = [_tcp(ATTACKER, SERVER, 51000 + i, 22, "S", 200.0 + i * 0.01) for i in range(20)]
    alerts = _run(pipeline, atk_pkts, now=300.0)
    assert any(a["attack_type"] == "BruteForce" and a["action_taken"] == "BLOCKED" for a in alerts)
