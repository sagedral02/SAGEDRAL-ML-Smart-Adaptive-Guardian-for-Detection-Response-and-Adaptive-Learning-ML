"""Apply configuration changes to running engines without a restart."""

import logging
from typing import List

logger = logging.getLogger("sagedral_ml.core.runtime")

# Keys applied live by ``apply_runtime_config``.
RUNTIME_KEYS = (
    "decision.alert_threshold",
    "decision.block_threshold",
    "decision.weight_signature",
    "decision.weight_ml",
    "decision.dedup_window",
    "decision.require_corroboration",
    "ml.anomaly_threshold",
    "ml.classifier_threshold",
    "ml.min_packets",
    "ml.batch_size",
    "ips.protected_networks",
    "ips.ignored_addresses",
    "ips.rate_limit_enabled",
    "capture.exclude_api_traffic",
    "capture.exclude_ssh_traffic",
)


def apply_runtime_config(config, container) -> List[str]:
    """Push live-tunable settings into attached engines. Returns what changed."""
    applied = []
    decision = getattr(container, "decision_engine", None)
    if decision is not None:
        decision.alert_threshold = float(config.get("decision", "alert_threshold", 0.5))
        decision.block_threshold = float(config.get("decision", "block_threshold", 0.7))
        decision.weight_signature = float(config.get("decision", "weight_signature", 0.4))
        decision.weight_ml = float(config.get("decision", "weight_ml", 0.6))
        decision.dedup_window = float(config.get("decision", "dedup_window", 300))
        decision.require_corroboration = bool(
            config.get("decision", "require_corroboration", True)
        )
        decision.set_protected_networks(config.get("ips", "protected_networks", []) or [])
        if hasattr(decision, "set_ignored_addresses"):
            decision.set_ignored_addresses(config.get("ips", "ignored_addresses", []) or [])
        else:
            decision.add_ignored_addresses(config.get("ips", "ignored_addresses", []) or [])
        applied.append("decision")

    ml = getattr(container, "ml_engine", None)
    if ml is not None:
        ml.anomaly_threshold = float(config.get("ml", "anomaly_threshold", 0.7))
        ml.classifier_threshold = float(config.get("ml", "classifier_threshold", 0.6))
        applied.append("ml")

    ips = getattr(container, "ips_module", None)
    if ips is not None and hasattr(ips, "set_protected_networks"):
        protected = list(config.get("ips", "protected_networks", []) or [])
        ignored = list(config.get("ips", "ignored_addresses", []) or [])
        ips.set_protected_networks(protected + ignored)
        applied.append("ips")

    pipeline = getattr(container, "pipeline", None)
    if pipeline is not None:
        pipeline.apply_config(config)
        behavior = getattr(pipeline, "behavior", None)
        if behavior is not None and hasattr(behavior, "set_ignored_sources"):
            behavior.set_ignored_sources(config.get("ips", "ignored_addresses", []) or [])
        applied.append("pipeline")

    if applied:
        logger.info("Applied runtime configuration to: %s", ", ".join(applied))
    return applied
