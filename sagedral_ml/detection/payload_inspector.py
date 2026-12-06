"""Lightweight L7 payload inspection for content-based web attacks (peskiza F-016/F-018).

The flow model and the flow signatures only see 28 numeric statistics, so a
SQL injection or XSS request looks like any other short HTTP flow (S7 sqlmap
went undetected live). This module inspects the first bytes the CLIENT sent in
a flow (captured by FlowAggregator, ``FlowRecord.payload_head``) and matches
well-known attack patterns on the decoded HTTP request line, headers and body.

Scope and limits (documented on purpose):
  * plaintext HTTP only - TLS (443/8443) payload is encrypted and cannot be read;
  * only the first ``payload_inspect_bytes`` of the client direction (default
    2048) - enough for the request line, headers and a short body;
  * no TCP reassembly beyond simple concatenation of in-order segments.
"""

import logging
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import unquote_plus

logger = logging.getLogger("sagedral_ml.detection.payload")

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")

# (rule_id, name, pattern, attack_type) - patterns run on the lower-cased,
# URL-decoded text. attack_type names the finding (WebAttack for content
# injection; Botnet for C2 beacon URIs).
_RULES: Tuple[Tuple[str, str, str, str], ...] = (
    ("L7-SQLI-001", "SQL injection: UNION SELECT",
     r"\bunion\b[\s/*+]+(?:all[\s/*+]+)?select\b", "WebAttack"),
    ("L7-SQLI-002", "SQL injection: tautology",
     r"['\"`)]\s*(?:or|and)\s+['\"`]?\w+['\"`]?\s*(?:=|like)\s*['\"`]?\w+", "WebAttack"),
    ("L7-SQLI-003", "SQL injection: time/stacked query",
     r"(?:\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|;\s*(?:drop|insert|update|delete)\s+\w)", "WebAttack"),
    ("L7-SQLI-004", "SQL injection: schema probing / comment terminator",
     r"(?:information_schema|\bsysobjects\b|@@version|['\"]\s*(?:--|#|/\*))", "WebAttack"),
    ("L7-XSS-001", "Cross-site scripting: script/event handler",
     r"(?:<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|click)\s*=|<\s*(?:img|svg|iframe)\b[^>]*\bsrc\s*=)", "WebAttack"),
    ("L7-TRAV-001", "Path traversal / local file read",
     r"(?:\.\./\.\./|\.\.\\\.\.\\|/etc/(?:passwd|shadow)\b|\bwin\.ini\b|/proc/self/environ)", "WebAttack"),
    ("L7-CMDI-001", "Command injection",
     # Single "&" is a query-string separator and "; name=" a cookie
     # separator, so neither counts; a command word followed by "=" is a
     # parameter name (?id=5), not a command.
     r"(?:(?:;|\||&&|`)\s*(?:cat|wget|curl|nc|bash|sh|id|whoami|uname)\b(?!\s*=)|\$\(\s*(?:id|whoami|cat|curl|wget)\b)", "WebAttack"),
    ("L7-LOG4J-001", "Log4Shell JNDI lookup",
     r"\$\{\s*jndi\s*:", "WebAttack"),
    # Botnet C2 beacon: classic malware C2 panel URIs (gate.php/panel.php with a
    # cmd= action is a long-standing IOC for Zeus/Pony/Andromeda-style bots).
    # Legitimate sites virtually never serve ``gate.php?...cmd=poll``.
    ("L7-C2-001", "Botnet C2 beacon (gate/panel cmd=)",
     r"/(?:gate|panel|cmd|bot)\.php\?[^\s]*\bcmd=(?:poll|result|ping|beacon|cmd|task)\b", "Botnet"),
)


# HTTP credential submission: a POST to a login endpoint, or a body/query that
# carries BOTH a user field and a password field. One of these is a normal
# login; MANY to one target is a brute force (counted by behaviour BEH-011).
_AUTH_PATH = re.compile(
    r"^\s*post\s+/\S*(?:login|signin|sign-in|logon|auth(?:enticate)?|sessions?|wp-login\.php|j_security_check)\b"
)
_AUTH_USER = re.compile(r"(?:^|[?&])(?:user(?:name)?|login|email|j_username|user_login)=")
_AUTH_PASS = re.compile(r"(?:^|[?&])(?:pass(?:word|wd)?|passwd|pwd|j_password)=")


@dataclass
class PayloadResult:
    matched_rules: List[str] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    attack_types: List[str] = field(default_factory=list)
    auth_attempt: bool = False

    @property
    def matched(self) -> bool:
        return bool(self.matched_rules)


def looks_like_http_request(head: bytes) -> bool:
    return head.lstrip()[:8].upper().startswith(HTTP_METHODS)


def _decode(head: bytes, max_rounds: int = 2) -> str:
    """Latin-1 decode, then URL-decode up to ``max_rounds`` times (double encoding)."""
    text = head.decode("latin-1", errors="replace")
    for _ in range(max_rounds):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text.lower()


class PayloadInspector:
    def __init__(self, enabled: bool = True, severity: str = "HIGH", disabled_rules: Optional[List[str]] = None):
        self.enabled = bool(enabled)
        severity = str(severity or "HIGH").upper()
        self.severity = severity if severity in ("MEDIUM", "HIGH", "CRITICAL") else "HIGH"
        disabled = set(disabled_rules or [])
        self._rules = [(rid, name, re.compile(pat), atk) for rid, name, pat, atk in _RULES if rid not in disabled]

    @classmethod
    def from_config(cls, config) -> "PayloadInspector":
        section = config.get("l7", {}) or {}
        return cls(
            enabled=section.get("enabled", True),
            severity=section.get("severity", "HIGH"),
            disabled_rules=section.get("disabled_rules", []),
        )

    def inspect(self, head: bytes) -> PayloadResult:
        result = PayloadResult()
        if not self.enabled or not head or not looks_like_http_request(head):
            return result
        text = _decode(head)
        for rule_id, name, pattern, attack_type in self._rules:
            if pattern.search(text):
                result.matched_rules.append(rule_id)
                result.names.append(name)
                if attack_type not in result.attack_types:
                    result.attack_types.append(attack_type)
        # Flag (do not alert on) an HTTP credential submission; repetition to one
        # target is what the behaviour layer turns into a BruteForce finding.
        result.auth_attempt = bool(
            _AUTH_PATH.search(text) or (_AUTH_USER.search(text) and _AUTH_PASS.search(text))
        )
        return result


def merge_payload(signature_result, payload: PayloadResult, severity: str = "HIGH"):
    """Fold L7 findings into a ``SignatureResult``; WebAttack names the alert."""
    from sagedral_ml.detection.signature_engine import SEVERITY_RANK, SEVERITY_SCORE_MAP

    if not payload.matched:
        return signature_result
    signature_result.matched = True
    for rule_id in payload.matched_rules:
        if rule_id not in signature_result.matched_rules:
            signature_result.matched_rules.append(rule_id)
    # Content evidence is more specific than flow statistics: name it first.
    # The class comes from the matched rules (WebAttack for injection, Botnet
    # for a C2 beacon URI) rather than a hard-coded label.
    l7_types = payload.attack_types or ["WebAttack"]
    signature_result.attack_types = list(l7_types) + [
        t for t in signature_result.attack_types if t not in l7_types
    ]
    if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(signature_result.max_severity, 0):
        signature_result.max_severity = severity
    signature_result.signature_score = max(
        signature_result.signature_score, SEVERITY_SCORE_MAP.get(severity, 0.0)
    )
    # A completed TCP handshake carried this request, so the source is real.
    return signature_result
