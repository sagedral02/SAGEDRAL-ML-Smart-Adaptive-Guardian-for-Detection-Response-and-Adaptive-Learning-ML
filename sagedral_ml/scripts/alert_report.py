"""Read-only breakdown of recent alerts for one source IP (false-positive triage).

    python -m sagedral_ml.scripts.alert_report --ip 10.10.10.2 --hours 24

Prints Markdown: which layer fired (signature / behaviour / ML), destinations,
ports, protocols, model versions, and the feature averages of the flows, so a
false positive can be traced to the rule or model that raised it.
Wrapper: scripts/testing/alert_report.sh (runs as the service user, writes
testing-reports/alerts-<ip>.md).
"""

import argparse
import asyncio
import json
import statistics
import sys
import time
from collections import Counter

from sqlalchemy import text

KEY_FEATURES = (
    "duration", "total_fwd_packets", "total_bwd_packets", "total_fwd_bytes", "total_bwd_bytes",
    "flow_packets_per_sec", "flow_bytes_per_sec", "syn_flag_count", "fin_flag_count",
    "rst_flag_count", "ack_flag_count", "psh_flag_count", "protocol", "dst_port",
)


async def fetch(ip: str, since: float):
    import sagedral_ml.database.models  # noqa: F401
    from sagedral_ml.database.connection import create_session_factory

    engine, _ = create_session_factory()
    try:
        async with engine.connect() as conn:
            rows = (await conn.execute(text(
                "SELECT timestamp, dst_ip, dst_port, protocol, attack_type, severity, final_score, "
                "action_taken, signature_matched, ml_anomaly_score, ml_attack_class, ml_confidence, "
                "ml_model_version, signature_score, behavioral, flow_duration, total_bytes, "
                "feature_vector_json, status, feedback_label "
                "FROM alerts WHERE src_ip = :ip AND timestamp >= :since ORDER BY timestamp DESC"),
                {"ip": ip, "since": since})).mappings().all()
            totals = (await conn.execute(text(
                "SELECT src_ip, attack_type, COUNT(*) AS n FROM alerts WHERE timestamp >= :since "
                "GROUP BY src_ip, attack_type ORDER BY n DESC LIMIT 15"), {"since": since})).mappings().all()
    finally:
        await engine.dispose()
    return [dict(r) for r in rows], [dict(r) for r in totals]


def _sigs(value):
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else [str(parsed)]
    except (TypeError, ValueError):
        return [str(value)] if value else []


def _layer(row) -> str:
    sigs = _sigs(row["signature_matched"])
    beh = [s for s in sigs if str(s).startswith("BEH-")]
    sig = [s for s in sigs if not str(s).startswith("BEH-")]
    parts = []
    if sig:
        parts.append("signature")
    if beh or row.get("behavioral"):
        parts.append("behaviour")
    if (row.get("ml_anomaly_score") or 0) >= 0.5:
        parts.append("ML")
    return "+".join(parts) or "other"


def render(ip: str, hours: float, rows, totals) -> str:
    out = [f"# Alert report — {ip} (last {hours:g} h)", "",
           f"Generated {time.strftime('%Y-%m-%d %H:%M:%S')} · {len(rows)} alert(s) from {ip}", ""]
    out += ["## Top sources overall (same window)", "", "| src_ip | attack_type | alerts |", "|---|---|---|"]
    out += [f"| {t['src_ip']} | {t['attack_type']} | {t['n']} |" for t in totals]
    if not rows:
        out += ["", "_No alerts from this IP in the window._"]
        return "\n".join(out) + "\n"

    def table(title, counter):
        lines = ["", f"## {title}", "", "| value | alerts |", "|---|---|"]
        lines += [f"| {k} | {v} |" for k, v in counter.most_common(15)]
        return lines

    out += table("Attack type", Counter(r["attack_type"] for r in rows))
    out += table("Action", Counter(r["action_taken"] for r in rows))
    out += table("Detection layer", Counter(_layer(r) for r in rows))
    out += table("Rules matched (signature SIG-* / behaviour BEH-*)", Counter(s for r in rows for s in _sigs(r["signature_matched"])))
    out += table("Destination ip:port/proto", Counter(f"{r['dst_ip']}:{r['dst_port']}/{r['protocol']}" for r in rows))
    out += table("ML class (model version)", Counter(f"{r['ml_attack_class']} ({r['ml_model_version']})" for r in rows))
    scores = [r["ml_anomaly_score"] for r in rows if r["ml_anomaly_score"] is not None]
    if scores:
        out += ["", f"ML anomaly score: min {min(scores):.3f} · median {statistics.median(scores):.3f} · max {max(scores):.3f}"]
    feats = {}
    for r in rows:
        try:
            vec = json.loads(r["feature_vector_json"] or "{}")
        except (TypeError, ValueError):
            continue
        for k in KEY_FEATURES:
            if isinstance(vec.get(k), (int, float)):
                feats.setdefault(k, []).append(float(vec[k]))
    if feats:
        out += ["", "## Flow features (median / max)", "", "| feature | median | max |", "|---|---|---|"]
        out += [f"| {k} | {statistics.median(v):.3f} | {max(v):.3f} |" for k, v in feats.items()]
    out += ["", "## Latest 25 alerts", "",
            "| time | dst | type | sev | score | action | rules | ml score/class |", "|---|---|---|---|---|---|---|---|"]
    for r in rows[:25]:
        out.append("| {t} | {d}:{p}/{pr} | {a} | {s} | {f:.2f} | {act} | {rules} | {ms} {mc} |".format(
            t=time.strftime("%m-%d %H:%M:%S", time.localtime(r["timestamp"])), d=r["dst_ip"], p=r["dst_port"],
            pr=r["protocol"], a=r["attack_type"], s=r["severity"], f=r["final_score"] or 0, act=r["action_taken"],
            rules=",".join(map(str, _sigs(r["signature_matched"]))) or "-",
            ms=("%.2f" % r["ml_anomaly_score"]) if r["ml_anomaly_score"] is not None else "-", mc=r["ml_attack_class"] or ""))
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ip", required=True)
    ap.add_argument("--hours", type=float, default=24.0)
    args = ap.parse_args(argv)
    rows, totals = asyncio.run(fetch(args.ip, time.time() - args.hours * 3600))
    sys.stdout.write(render(args.ip, args.hours, rows, totals))
    return 0


if __name__ == "__main__":
    sys.exit(main())
