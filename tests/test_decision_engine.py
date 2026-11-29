"""
Unit tests for DecisionEngine.
"""

from sagedral_ml.detection.decision_engine import DecisionEngine
from sagedral_ml.detection.signature_engine import SignatureResult
from sagedral_ml.detection.ml_engine import MLResult


def test_normal_decision_allow():
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    sig = SignatureResult(matched=False, signature_score=0.0)
    ml = MLResult(anomaly_score=0.1, is_anomaly=False, attack_class="NORMAL")

    decision = engine.decide(sig, ml, src_ip="192.168.1.100")
    assert decision.is_threat is False
    assert decision.action == "ALLOW"


def test_high_signature_override_block():
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    sig = SignatureResult(matched=True, matched_rules=["SIG-001"], max_severity="HIGH", signature_score=0.75)
    ml = MLResult(anomaly_score=0.2, is_anomaly=False)

    decision = engine.decide(sig, ml, src_ip="192.168.1.100")
    assert decision.is_threat is True
    assert decision.action == "BLOCK"


def test_combined_score_triggers_block():
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7, weight_signature=0.4, weight_ml=0.6)
    sig = SignatureResult(matched=True, max_severity="MEDIUM", signature_score=0.5)
    ml = MLResult(anomaly_score=0.9, is_anomaly=True, attack_class="DDoS")

    # (0.4 * 0.5) + (0.6 * 0.9) = 0.2 + 0.54 = 0.74 >= 0.7
    decision = engine.decide(sig, ml, src_ip="192.168.1.100")
    assert decision.is_threat is True
    assert decision.action == "BLOCK"


def test_already_blocked_ip():
    engine = DecisionEngine()
    engine.update_blocked_cache(["10.0.0.55"])

    sig = SignatureResult(matched=True, max_severity="HIGH", signature_score=0.75)
    ml = MLResult(anomaly_score=0.9, is_anomaly=True)

    decision = engine.decide(sig, ml, src_ip="10.0.0.55")
    assert decision.action == "ALREADY_BLOCKED"
    assert decision.is_threat is False


def test_volume_only_behaviour_alerts_instead_of_blocking():
    """F-008: benign ICMP from a busy host tripped BEH-004 (HIGH) and was
    BLOCKED at final_score 0.44 and stored as "BruteForce" from a 0.23 ML
    class. Volume-only behaviour must alert, keep its own attack type."""
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    sig = SignatureResult(
        matched=True, matched_rules=["BEH-004"], max_severity="HIGH",
        attack_types=["DDoS"], signature_score=0.75, behavioral=True,
    )
    ml = MLResult(anomaly_score=0.23, attack_class="BruteForce", model_version="1.0.1795857736")

    decision = engine.decide(sig, ml, src_ip="192.168.88.245", dst_ip="192.168.20.50")
    assert decision.action == "ALERT"
    assert decision.attack_type == "DDoS"


def test_volume_behaviour_still_blocks_when_ml_corroborates():
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    sig = SignatureResult(
        matched=True, matched_rules=["BEH-004"], max_severity="HIGH",
        attack_types=["DDoS"], signature_score=0.75, behavioral=True,
    )
    ml = MLResult(anomaly_score=0.6, attack_class="DDoS", model_version="1.0.1795857736")

    assert engine.decide(sig, ml, src_ip="198.51.100.7").action == "BLOCK"


def test_reliable_scan_behaviour_still_blocks_low_score():
    """S2c (F-011) must keep working: BEH-001 HIGH blocks even at score 0.3."""
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7)
    sig = SignatureResult(
        matched=True, matched_rules=["SIG-002", "BEH-001"], max_severity="HIGH",
        attack_types=["PortScan"], signature_score=0.75, behavioral=True,
    )
    ml = MLResult(anomaly_score=0.0, attack_class="NORMAL")

    decision = engine.decide(sig, ml, src_ip="203.0.113.77")
    assert decision.action == "BLOCK"
    assert decision.attack_type == "PortScan"
