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


# ---------------------------------------------------------- adaptive severity
TRUSTED = "1.0.1796489052"  # model trained on real data


def _sev(rules, sig_sev, ml_class, ml_score, version=TRUSTED, behavioral=False):
    engine = DecisionEngine(alert_threshold=0.5, block_threshold=0.7, dedup_window=0)
    sig = SignatureResult(matched=True, matched_rules=rules, max_severity=sig_sev,
                          attack_types=["DDoS"], signature_score=0.75, behavioral=behavioral)
    ml = MLResult(anomaly_score=ml_score, is_anomaly=ml_score >= 0.5, attack_class=ml_class, model_version=version)
    return engine.decide(sig, ml, src_ip="10.10.10.2")


def test_volume_rule_high_but_ml_normal_becomes_low():
    """The 10.10.10.2 DNS case: BEH-004 HIGH, trusted ML says NORMAL 0.00."""
    assert _sev(["BEH-004"], "HIGH", "NORMAL", 0.0, behavioral=True).severity == "LOW"


def test_specific_signature_high_but_ml_normal_drops_one_level():
    d = _sev(["SIG-002", "BEH-002"], "HIGH", "NORMAL", 0.06, behavioral=True)
    assert d.severity == "MEDIUM"
    assert d.action in ("BLOCK", "ALERT")  # action policy (F-008) unchanged


def test_critical_payload_signature_never_drops_below_high():
    assert _sev(["SIG-010"], "CRITICAL", "NORMAL", 0.0).severity == "HIGH"


def test_ml_agrees_keeps_or_raises():
    assert _sev(["SIG-002"], "HIGH", "DDoS", 0.6).severity == "HIGH"
    assert _sev(["SIG-002"], "HIGH", "DDoS", 0.95).severity == "CRITICAL"


def test_ml_undecided_keeps_signature_severity():
    assert _sev(["SIG-002"], "HIGH", "NORMAL", 0.45).severity == "HIGH"


def test_untrusted_or_missing_model_keeps_rule_severity_but_caps_volume():
    assert _sev(["SIG-002"], "HIGH", "NORMAL", 0.0, version="none").severity == "HIGH"
    assert _sev(["SIG-002"], "HIGH", "NORMAL", 0.0, version="skipped").severity == "HIGH"
    assert _sev(["BEH-004"], "HIGH", "NORMAL", 0.0, version="skipped").severity == "MEDIUM"


def test_adaptive_severity_can_be_disabled():
    engine = DecisionEngine(adaptive_severity=False, dedup_window=0)
    sig = SignatureResult(matched=True, matched_rules=["BEH-004"], max_severity="HIGH", signature_score=0.75)
    ml = MLResult(anomaly_score=0.0, attack_class="NORMAL", model_version=TRUSTED)
    assert engine.decide(sig, ml, src_ip="10.10.10.2").severity == "HIGH"
