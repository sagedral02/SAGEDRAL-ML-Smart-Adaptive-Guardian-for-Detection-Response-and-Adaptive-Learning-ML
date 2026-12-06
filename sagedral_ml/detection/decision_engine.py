"""
DecisionEngine class for combining Signature and ML scores into a unified threat action.
"""

import ipaddress
import time
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from sagedral_ml.detection.signature_engine import SignatureResult
from sagedral_ml.detection.ml_engine import MLResult

logger = logging.getLogger("sagedral_ml.detection.decision")


def is_ignorable_address(ip_str: str) -> bool:
    """
    Check if an IP address is an internal broadcast, multicast, link-local,
    or unspecified address that should NEVER be blocked or alerted on.
    """
    if not ip_str:
        return True
    clean = ip_str.strip().strip("'\"[]")
    if clean in ("0.0.0.0", "255.255.255.255", "::", "::1", "127.0.0.1"):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
        return (
            ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj == ipaddress.IPv4Address("255.255.255.255"))
        )
    except ValueError:
        return False


_UNTRUSTED_MODEL_MARKERS = ("synthetic", "fallback", "rulebased", "production", "none", "error", "skipped")


def _ml_model_trusted(ml_result: MLResult) -> bool:
    """True for models trained on real data (CICIDS2017 and/or lab baseline).

    ``-production`` is listed because releases before this change used that
    suffix for the synthetic bootstrap model.
    """
    version = str(getattr(ml_result, "model_version", "") or "").lower()
    return not any(marker in version for marker in _UNTRUSTED_MODEL_MARKERS)


@dataclass
class DecisionResult:
    is_threat: bool
    final_score: float
    action: str  # "ALLOW", "ALERT", "BLOCK", "ALREADY_BLOCKED"
    attack_type: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float


class DecisionEngine:
    """
    Evaluates Signature and ML results to determine final security action.
    """

    def __init__(
        self,
        alert_threshold: float = 0.5,
        block_threshold: float = 0.7,
        weight_signature: float = 0.4,
        weight_ml: float = 0.6,
        dedup_window: float = 300.0,
        require_corroboration: bool = False,
        protected_networks: Optional[List[str]] = None,
        ignored_addresses: Optional[List[str]] = None,
        alert_only_behavior_rules: Optional[List[str]] = None,
        adaptive_severity: bool = True,
        ml_disagree_score: float = 0.3,
    ):
        # Severity weighs the signature finding against a trusted ML model
        # (see _adaptive_severity) instead of copying the rule's severity.
        self.adaptive_severity = bool(adaptive_severity)
        self.ml_disagree_score = float(ml_disagree_score)
        self.alert_only_behavior_rules: Set[str] = set(
            ["BEH-004"] if alert_only_behavior_rules is None else alert_only_behavior_rules
        )
        self.alert_threshold = alert_threshold
        self.block_threshold = block_threshold
        self.weight_signature = weight_signature
        self.weight_ml = weight_ml
        self.dedup_window = dedup_window
        self.require_corroboration = require_corroboration
        # Directed-broadcast and infrastructure addresses suppressed from alerts/blocks.
        self._broadcast_ignored: Set[str] = set()
        self.ignored_addresses: Set[str] = set()
        self._ignored_networks: List[ipaddress._BaseNetwork] = []
        self.add_ignored_addresses(ignored_addresses or [])
        self._protected: List[ipaddress._BaseNetwork] = []
        self.set_protected_networks(protected_networks or [])

        # Deduplication cache: {"ip|attack_type|action": last_event_timestamp}
        self._dedup_cache: Dict[str, float] = {}
        # Active blocked IP cache: {ip: True}
        self._blocked_ips_cache: Set[str] = set()

    def set_protected_networks(self, entries: List[str]) -> None:
        """Addresses that may raise alerts but are never blocked."""
        parsed: List[ipaddress._BaseNetwork] = []
        for entry in entries or []:
            try:
                parsed.append(ipaddress.ip_network(str(entry).strip(), strict=False))
            except ValueError:
                logger.warning("Ignoring invalid protected network: %r", entry)
        self._protected = parsed

    def add_ignored_addresses(self, entries: Optional[List[str]]) -> None:
        """Add infrastructure IPs or CIDRs (gateways, router, mgmt) that are never
        alerted or blocked, as source or destination. Unlike protected
        networks (block-only), these are suppressed entirely so the gateway or
        router is never reported as an attack source."""
        for entry in entries or []:
            cleaned = str(entry).strip().strip("'\"[]")
            if not cleaned:
                continue
            self.ignored_addresses.add(cleaned)
            if "/" in cleaned:
                try:
                    net = ipaddress.ip_network(cleaned, strict=False)
                    if net not in self._ignored_networks:
                        self._ignored_networks.append(net)
                except ValueError:
                    logger.warning("Ignoring invalid ignored network: %r", entry)

    def set_ignored_addresses(self, entries: Optional[List[str]]) -> None:
        """Replace configured infrastructure IPs/CIDRs while preserving host broadcasts."""
        self.ignored_addresses = set(self._broadcast_ignored)
        self._ignored_networks = []
        self.add_ignored_addresses(entries or [])

    def is_ignored(self, ip_str: str) -> bool:
        if not ip_str:
            return False
        if ip_str in self.ignored_addresses:
            return True
        if not self._ignored_networks:
            return False
        try:
            address = ipaddress.ip_address(ip_str.strip().strip("[]"))
        except ValueError:
            return False
        return any(address in net for net in self._ignored_networks)

    def is_protected(self, ip_str: str) -> bool:
        try:
            address = ipaddress.ip_address(ip_str.strip().strip("[]"))
        except ValueError:
            return False
        return any(address in network for network in self._protected)

    def update_blocked_cache(self, blocked_ips: List[str]) -> None:
        """Update active blocked IP set cache."""
        self._blocked_ips_cache = set(blocked_ips)

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips_cache

    _LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    def _shift(self, severity: str, steps: int) -> str:
        if severity not in self._LEVELS:
            return severity
        index = min(max(self._LEVELS.index(severity) + steps, 0), len(self._LEVELS) - 1)
        return self._LEVELS[index]

    def _adaptive_severity(self, sig_result, ml_result, final_score: float, volume_only: bool, ml_corroborates: bool) -> str:
        """Severity from the signature finding, adjusted by the ML verdict.

        A rule's own severity (e.g. BEH-004 "HIGH") used to win outright, so a
        flow the trained model scored NORMAL 0.00 was still stored as HIGH.
        With a trusted model (real training data):
          * ML agrees (attack class, score >= alert_threshold): keep; raise to
            CRITICAL when the ML score also crosses block_threshold.
          * ML denies (NORMAL, score < ml_disagree_score): one level down;
            generic-volume-only findings (alert_only_behavior_rules) -> LOW.
          * ML undecided: keep.
        Without a trusted ML opinion the rule severity stands, except generic
        volume alone which is capped at MEDIUM (weak evidence, see F-008).
        Payload/specific signatures never drop more than one level.
        """
        base = self._score_to_severity(final_score)
        sig_sev = sig_result.max_severity if sig_result.max_severity in self._LEVELS else None
        if not sig_sev or self._LEVELS.index(sig_sev) <= self._LEVELS.index(base):
            return base
        if not self.adaptive_severity:
            return sig_sev
        trusted = _ml_model_trusted(ml_result)
        if not trusted:
            return min(sig_sev, "MEDIUM", key=self._LEVELS.index) if volume_only else sig_sev
        if ml_corroborates:
            return "CRITICAL" if ml_result.anomaly_score >= self.block_threshold else sig_sev
        ml_denies = (ml_result.attack_class in (None, "", "NORMAL")) and ml_result.anomaly_score < self.ml_disagree_score
        if ml_denies:
            # No floor from final_score here: that score is mostly the same
            # signature again, so flooring would count the rule twice.
            return "LOW" if volume_only else self._shift(sig_sev, -1)
        return sig_sev

    def _score_to_severity(self, score: float) -> str:
        if score >= 0.75:
            return "CRITICAL"
        elif score >= 0.50:
            return "HIGH"
        elif score >= 0.25:
            return "MEDIUM"
        else:
            return "LOW"

    def decide(
        self,
        sig_result: SignatureResult,
        ml_result: MLResult,
        src_ip: str,
        now: Optional[float] = None,
        dst_ip: Optional[str] = None,
    ) -> DecisionResult:
        # Ignore non-routable / broadcast / link-local / multicast addresses (eliminate false positives)
        if (
            is_ignorable_address(src_ip)
            or (dst_ip and is_ignorable_address(dst_ip))
            or self.is_ignored(src_ip)
            or (dst_ip and self.is_ignored(dst_ip))
        ):
            return DecisionResult(
                is_threat=False,
                final_score=0.0,
                action="ALLOW",
                attack_type="NORMAL",
                severity="NONE",
                confidence=1.0,
            )

        current_time = now if now is not None else time.time()

        # Calculate combined weighted score
        final_score = (self.weight_signature * sig_result.signature_score) + (
            self.weight_ml * ml_result.anomaly_score
        )
        final_score = min(max(final_score, 0.0), 1.0)

        # Determine attack type. A low-confidence ML class must not rename a
        # signature/behaviour finding (F-008: an ICMP flow flagged by BEH-004
        # was stored as "BruteForce" because the ML class won at score 0.23).
        # RC3: the ML multiclass head is unreliable on out-of-distribution
        # traffic — one HTTP flood was relabelled across seven classes
        # (DoS_Slowloris/Infiltration/PortScan/WebAttack...). So the
        # signature/behaviour label wins whenever a rule fired; ML names the
        # finding only when no rule did, or when it agrees with the rule.
        ml_attack = bool(ml_result.attack_class and ml_result.attack_class != "NORMAL")
        if sig_result.attack_types:
            if ml_attack and ml_result.attack_class in sig_result.attack_types:
                attack_type = ml_result.attack_class
            else:
                attack_type = sig_result.attack_types[0]
        elif ml_attack:
            attack_type = ml_result.attack_class
        else:
            attack_type = "Anomaly_Traffic"

        confidence = max(ml_result.class_confidence, sig_result.signature_score)

        # Already blocked check
        if self.is_blocked(src_ip):
            return DecisionResult(
                is_threat=False,
                final_score=final_score,
                action="ALREADY_BLOCKED",
                attack_type=attack_type,
                severity=self._score_to_severity(final_score),
                confidence=confidence,
            )

        # Decision rules
        is_threat = False
        action = "ALLOW"

        # Check if classifier explicitly classified traffic as NORMAL and no signature matched
        is_classified_normal = (
            ml_result.attack_class == "NORMAL"
            and sig_result.signature_score == 0.0
            and not sig_result.matched
        )

        ml_corroborates = bool(
            ml_result.attack_class
            and ml_result.attack_class != "NORMAL"
            and ml_result.anomaly_score >= self.alert_threshold
        )
        corroborated = bool(getattr(sig_result, "behavioral", False)) or ml_corroborates
        # F-008: findings made only of alert-only behaviour rules (generic
        # flow volume, BEH-004) are too weak to block a source on their own;
        # a busy legitimate host trips them. They still alert, and still
        # block when ML corroborates or the combined score crosses
        # block_threshold.
        volume_only = bool(sig_result.matched_rules) and all(
            rule in self.alert_only_behavior_rules for rule in sig_result.matched_rules
        )

        if volume_only and sig_result.max_severity in ("HIGH", "CRITICAL") and not ml_corroborates and final_score < self.block_threshold:
            is_threat = True
            action = "ALERT"
        elif sig_result.max_severity == "CRITICAL" or (
            sig_result.max_severity == "HIGH"
            and (corroborated or not self.require_corroboration)
        ):
            is_threat = True
            action = "BLOCK"
        elif sig_result.max_severity == "HIGH":
            # Single per-flow signature without supporting evidence: alert only.
            is_threat = True
            action = "ALERT"
        elif final_score >= self.block_threshold:
            is_threat = True
            action = "BLOCK"
        elif (
            ml_result.anomaly_score >= self.block_threshold
            and ml_result.attack_class
            and ml_result.attack_class != "NORMAL"
        ):
            # Standalone ML attack (no signature/behaviour rule fired). RC4:
            # the source of a single anomalous flow may be spoofed, and the ML
            # anomaly head over-fires on out-of-distribution flows — random-
            # source floods (S3/S5) filled the blocklist with ~1100 fake IPs
            # this way. Block only when a signature/behaviour rule corroborates
            # the source (per-source/per-dst correlation); otherwise alert.
            is_threat = True
            action = "BLOCK" if sig_result.matched else "ALERT"
        elif not is_classified_normal and (
            final_score >= self.alert_threshold
            or (
                ml_result.anomaly_score >= self.alert_threshold
                and ml_result.attack_class
                and ml_result.attack_class != "NORMAL"
            )
        ):
            is_threat = True
            action = "ALERT"

        # Never block protected assets or findings whose source may be spoofed.
        if action == "BLOCK" and (
            self.is_protected(src_ip)
            or not getattr(sig_result, "source_reliable", True)
        ):
            action = "ALERT"

        logger.debug(
            "Decision for %s: sig=%.2f ml=%.2f final=%.2f threat=%s action=%s",
            src_ip, sig_result.signature_score, ml_result.anomaly_score,
            final_score, is_threat, action,
        )

        if is_threat:
            dedup_key = "%s|%s|%s" % (src_ip, attack_type, action)
            last_event_time = self._dedup_cache.get(dedup_key)
            if (
                last_event_time is not None
                and (current_time - last_event_time) < self.dedup_window
            ):
                action = "ALLOW"
                is_threat = False
            else:
                self._dedup_cache[dedup_key] = current_time
                if len(self._dedup_cache) > 50000:
                    cutoff = current_time - self.dedup_window
                    self._dedup_cache = {
                        k: v for k, v in self._dedup_cache.items() if v >= cutoff
                    }

        severity = self._adaptive_severity(sig_result, ml_result, final_score, volume_only, ml_corroborates)

        return DecisionResult(
            is_threat=is_threat,
            final_score=final_score,
            action=action,
            attack_type=attack_type,
            severity=severity,
            confidence=confidence,
        )
