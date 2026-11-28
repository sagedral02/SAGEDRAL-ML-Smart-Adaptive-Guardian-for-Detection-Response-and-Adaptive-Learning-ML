#!/usr/bin/env python3
"""Offline evaluation of SAGEDRAL-ML model versions on recorded lab flows.

Scores a CSV produced by ``sagedral-ml model baseline-collect`` (canonical
feature columns + ``label``) with one or more model versions and reports, per
version: false-positive rate on NORMAL rows, detection rate on attack rows,
score distribution and predicted attack classes.

  sudo /opt/sagedral-ml/venv/bin/python scripts/testing/eval_model_fp.py \
       --csv /var/lib/sagedral-ml/datasets/lab-baseline-normal.csv \
       --version active --version 1.0.0-production          # prefix match on versions/
"""
import argparse
import collections
import csv
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from sagedral_ml.detection.ml_engine import MLEngine, resolve_model_artifact_dir  # noqa: E402


def version_dir(model_dir, spec):
    if spec == "active":
        return resolve_model_artifact_dir(model_dir)
    vroot = os.path.join(model_dir, "versions")
    hits = sorted(d for d in os.listdir(vroot) if d.startswith(spec))
    if not hits:
        sys.exit("no model version matching %r in %s" % (spec, vroot))
    return os.path.join(vroot, hits[-1])


def load_rows(path):
    with open(path, newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    return rows


def evaluate(directory, rows, anomaly_threshold, classifier_threshold):
    engine = MLEngine(model_dir=directory, anomaly_threshold=anomaly_threshold,
                      classifier_threshold=classifier_threshold, enabled=True)
    vectors = [{k: float(v or 0) for k, v in r.items() if k != "label"} for r in rows]
    results = engine.predict_batch(vectors)
    labels = [r.get("label", "NORMAL") or "NORMAL" for r in rows]
    normal = [res for res, lab in zip(results, labels) if lab == "NORMAL"]
    attack = [(res, lab) for res, lab in zip(results, labels) if lab != "NORMAL"]
    scores = sorted(res.anomaly_score for res in normal)

    def pct(p):
        return round(scores[min(len(scores) - 1, int(p * len(scores)))], 4) if scores else None

    report = {
        "model_dir": directory,
        "version": engine.version,
        "source": engine.model_source,
        "rows": len(rows),
        "normal_rows": len(normal),
        "fp_rate_normal": round(sum(r.is_anomaly for r in normal) / len(normal), 4) if normal else None,
        "normal_score_p50_p90_p99_max": [pct(0.5), pct(0.9), pct(0.99), scores[-1] if scores else None],
        "normal_rows_score_ge_0.25": sum(s >= 0.25 for s in scores),
        "fp_predicted_classes": dict(collections.Counter(r.attack_class for r in normal if r.is_anomaly).most_common()),
    }
    if attack:
        report["attack_rows"] = len(attack)
        report["detection_rate_attack"] = round(sum(r.is_anomaly for r, _ in attack) / len(attack), 4)
        report["attack_class_confusion"] = dict(collections.Counter(
            "%s->%s" % (lab, r.attack_class if r.is_anomaly else "NORMAL") for r, lab in attack).most_common())
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", required=True)
    ap.add_argument("--model-dir", default="/var/lib/sagedral-ml/models")
    ap.add_argument("--version", action="append", default=None, help="'active' or version prefix; repeatable")
    ap.add_argument("--anomaly-threshold", type=float, default=0.7)
    ap.add_argument("--classifier-threshold", type=float, default=0.6)
    a = ap.parse_args()
    rows = load_rows(a.csv)
    if not rows:
        sys.exit("CSV has no rows")
    for spec in a.version or ["active"]:
        print(json.dumps(evaluate(version_dir(a.model_dir, spec), rows,
                                  a.anomaly_threshold, a.classifier_threshold), indent=2))


if __name__ == "__main__":
    main()
