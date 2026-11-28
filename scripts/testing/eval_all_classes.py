#!/usr/bin/env python3
"""Offline per-class validation of the ACTIVE SAGEDRAL-ML model on CICIDS2017.

Samples up to N held-out rows per class from the dataset, runs them through the
deployed MLEngine (active_model.json pointer), and reports, per class:
  - detection rate (fraction flagged is_anomaly by stage-1)
  - predicted attack_class confusion (stage-2)
This validates ALL 9 classes the model knows, including ones not easily tested
live (Botnet, Infiltration, Exfiltration).

  sudo /opt/sagedral-ml/venv/bin/python scripts/testing/eval_all_classes.py \
       --dataset /var/lib/sagedral-ml/datasets/MachineLearningCVE --per-class 3000
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from sagedral_ml.detection.ml_engine import MLEngine, resolve_model_artifact_dir  # noqa: E402
from sagedral_ml.scripts.train_model import ingest_dataset  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default="/var/lib/sagedral-ml/datasets/MachineLearningCVE")
    ap.add_argument("--model-dir", default="/var/lib/sagedral-ml/models")
    ap.add_argument("--per-class", type=int, default=3000, help="max rows sampled per class")
    ap.add_argument("--anomaly-threshold", type=float, default=0.7)
    ap.add_argument("--classifier-threshold", type=float, default=0.6)
    a = ap.parse_args()

    X, y, report = ingest_dataset(a.dataset, max_rows_per_class=a.per_class)
    feats = list(X.columns)
    rows = X.to_dict("records")
    labels = list(y)

    art = resolve_model_artifact_dir(a.model_dir)
    eng = MLEngine(model_dir=a.model_dir, anomaly_threshold=a.anomaly_threshold,
                   classifier_threshold=a.classifier_threshold, enabled=True)
    print("model_version=%s source=%s artifact=%s" % (eng.version, eng.model_source, os.path.basename(art)))
    print("rows=%d per_class_cap=%d\n" % (len(rows), a.per_class))

    results = eng.predict_batch([{k: float(r.get(k, 0.0)) for k in feats} for r in rows])

    per_true = collections.defaultdict(lambda: {"n": 0, "flagged": 0, "pred": collections.Counter()})
    for res, lab in zip(results, labels):
        b = per_true[lab]
        b["n"] += 1
        if res.is_anomaly:
            b["flagged"] += 1
        pred = res.attack_class if res.is_anomaly else "NORMAL"
        b["pred"][pred] += 1

    print("%-14s %6s %9s   %s" % ("CLASS", "N", "DETECT%", "top predicted classes"))
    print("-" * 78)
    order = ["NORMAL", "DDoS", "PortScan", "BruteForce", "DoS_Slowloris",
             "WebAttack", "Botnet", "Infiltration", "Exfiltration"]
    summary = {}
    for lab in order + [k for k in per_true if k not in order]:
        if lab not in per_true:
            continue
        b = per_true[lab]
        # For NORMAL, "detection" is false-positive rate; for attacks it's detection rate.
        rate = round(100.0 * b["flagged"] / b["n"], 1) if b["n"] else 0.0
        top = ", ".join("%s=%d" % (c, n) for c, n in b["pred"].most_common(3))
        tag = "(FP%)" if lab == "NORMAL" else ""
        print("%-14s %6d %8.1f%s   %s" % (lab, b["n"], rate, tag, top))
        correct = b["pred"].get(lab, 0)
        summary[lab] = {"n": b["n"], "detect_rate" if lab != "NORMAL" else "fp_rate": rate,
                        "correct_class": correct,
                        "correct_class_pct": round(100.0 * correct / b["n"], 1) if b["n"] else 0.0}
    print("\nJSON:", json.dumps(summary))


if __name__ == "__main__":
    main()
