#!/usr/bin/env python3
"""Fetch CSE-CIC-IDS2018 flows to top up SAGEDRAL training data toward N rows per class.

The "Processed Traffic Data for ML Algorithms" CSVs are in the PUBLIC AWS Open
Data bucket ``cse-cic-ids2018`` and can be read anonymously over HTTPS - no AWS
account, no awscli, no egress bill (verified 2026-12-01: anonymous GET = 200).

How it works (low memory, low disk - fine for a 3 GB WSL VM):
  * streams each needed day-file over HTTPS, never storing the raw 0.1-4 GB CSV;
  * maps labels with the SAME function the trainer uses (train_model._map_label);
  * keeps a deterministic reservoir sample of up to --per-class rows per class
    across all files (CICIDS files are time-ordered, so "first N rows" is biased);
  * drops the repeated header lines that occur inside the 2018 files;
  * writes ONE CSV PER SOURCE FILE into the output ZIP, each with its own header
    (the 20-02 file has 4 extra columns; merging under one header shifts columns).

Which files: only the day-files that contain the classes you ask for. Defaults
are the classes CICIDS2017 cannot fill to 100k (peskiza F-015): Botnet,
Infiltration, WebAttack, BruteForce. CICIDS2017 already has >100k NORMAL, DDoS,
PortScan and DoS (Hulk/GoldenEye/slow* map to DoS_Slowloris).

Real-data ceiling (published CSE-CIC-IDS2018 counts): WebAttack has only ~0.9k
rows in 2018 (+~2k in 2017) and Exfiltration has none in either dataset, so those
two classes cannot reach 100k from real data. The script reports the shortfall.

USAGE
    python3 scripts/testing/fetch_cicids2018.py --out ~/cicids2018-topup.zip
    python3 scripts/testing/fetch_cicids2018.py --classes Botnet,Infiltration --per-class 100000
    python3 scripts/testing/fetch_cicids2018.py --list            # show files/sizes only

Then train with 2017 + this ZIP (unzipped), capped per class:
    unzip ~/cicids2018-topup.zip -d ~/cicids2018-topup
    sudo sagedral-ml train --dataset <MachineLearningCVE dir> --dataset ~/cicids2018-topup \\
         --max-rows-per-class 100000 --hot-reload
  or upload the ZIP in the dashboard menu "Dadus treinu" and press "Treina agora".
"""
import argparse
import io
import os
import random
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

BASE_URL = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"
PREFIX = "Processed Traffic Data for ML Algorithms/"

# Exact object names in the bucket (note the bucket's own typo "Thuesday").
FILE_CLASSES = {
    "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv": ["BruteForce"],       # FTP/SSH brute force
    "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv": ["DoS_Slowloris"],     # GoldenEye/Slowloris
    "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv": ["DoS_Slowloris"],       # SlowHTTPTest/Hulk
    "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv": ["DDoS"],              # LOIC-HTTP (4 GB)
    "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv": ["DDoS"],             # LOIC-UDP/HOIC
    "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv": ["WebAttack"],         # web brute/XSS/SQLi
    "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv": ["WebAttack"],           # web brute/XSS/SQLi
    "Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv": ["Infiltration"],
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv": ["Infiltration"],
    "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv": ["Botnet"],
}
DEFAULT_CLASSES = ["Botnet", "Infiltration", "WebAttack", "BruteForce"]
KNOWN_CLASSES = {"NORMAL", "DDoS", "PortScan", "BruteForce", "DoS_Slowloris", "WebAttack",
                 "Botnet", "Infiltration", "Exfiltration"}


def _label_mapper():
    """Use the trainer's mapping so fetched labels are counted exactly as trained."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from sagedral_ml.scripts.train_model import _map_label  # noqa: WPS433
        return _map_label
    except Exception as exc:  # pragma: no cover - only when deps are missing
        sys.exit("Cannot import sagedral_ml.scripts.train_model._map_label (%s). "
                 "Run with the project venv, e.g. venv/bin/python." % exc)


def files_for_classes(classes):
    wanted = set(classes)
    return sorted(f for f, cls in FILE_CLASSES.items() if wanted & set(cls))


def url_for(fname):
    return BASE_URL + urllib.parse.quote(PREFIX + fname)


class ReservoirSampler:
    """Deterministic per-class reservoir over (file_index, raw_line) items."""

    def __init__(self, caps, seed=42):
        self.caps = caps                      # class -> max rows
        self.seen = defaultdict(int)
        self.kept = defaultdict(list)
        self.rng = random.Random(seed)

    def offer(self, cls, item):
        cap = self.caps.get(cls, 0)
        if cap <= 0:
            return
        self.seen[cls] += 1
        bucket = self.kept[cls]
        if len(bucket) < cap:
            bucket.append(item)
        else:
            j = self.rng.randrange(self.seen[cls])
            if j < cap:
                bucket[j] = item


def scan_lines(lines, file_index, sampler, map_label):
    """Feed one file's data lines (header already consumed) to the sampler.

    Returns the number of raw labels that did not map to a known class.
    """
    unknown = 0
    for line in lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        label = line.rsplit(",", 1)[-1].strip()
        if label == "Label":           # repeated header inside 2018 files
            continue
        cls = map_label(label)
        if cls is None:
            unknown += 1
            continue
        sampler.offer(cls, (file_index, line))
    return unknown


def stream_lines(url, retries=3):
    """Yield decoded text lines from an HTTPS object, retrying the connection."""
    for attempt in range(1, retries + 1):
        try:
            resp = urllib.request.urlopen(url, timeout=60)
            total = int(resp.headers.get("Content-Length") or 0)
            reader = io.TextIOWrapper(resp, encoding="utf-8", errors="replace", newline="")
            return reader, total
        except Exception as exc:  # noqa: BLE001
            if attempt == retries:
                raise
            print("   connect failed (%s), retry %d/%d" % (exc, attempt, retries), flush=True)
            time.sleep(5 * attempt)


def write_zip(out_path, headers, sampler):
    by_file = defaultdict(list)
    for cls, items in sampler.kept.items():
        for file_index, line in items:
            by_file[file_index].append(line)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".partial")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for file_index, lines in sorted(by_file.items()):
            name, header = headers[file_index]
            arc = "cicids2018-" + name.replace("_TrafficForML_CICFlowMeter", "")
            with z.open(arc, "w") as fh:
                fh.write((header + "\n").encode("utf-8"))
                for line in lines:
                    fh.write((line + "\n").encode("utf-8"))
    os.replace(tmp, out_path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--classes", default=",".join(DEFAULT_CLASSES),
                    help="comma list of classes to top up (default: %(default)s)")
    ap.add_argument("--per-class", type=int, default=100000, help="max rows kept per class (default 100000)")
    ap.add_argument("--normal", type=int, default=50000,
                    help="2018 NORMAL rows to keep for network diversity (default 50000, 0 = none)")
    ap.add_argument("--out", default=os.path.expanduser("~/cicids2018-topup.zip"), help="output ZIP")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--list", action="store_true", help="only list the files that would be fetched")
    a = ap.parse_args()

    classes = [c.strip() for c in a.classes.split(",") if c.strip()]
    bad = [c for c in classes if c not in KNOWN_CLASSES]
    if bad:
        sys.exit("Unknown class(es): %s (known: %s)" % (bad, sorted(KNOWN_CLASSES)))
    files = files_for_classes(classes)
    if not files:
        sys.exit("No CICIDS2018 file contains %s" % classes)

    print("Classes : %s (cap %d each) + NORMAL cap %d" % (classes, a.per_class, a.normal))
    print("Files   : %d -> %s" % (len(files), ", ".join(files)))
    if a.list:
        for f in files:
            req = urllib.request.Request(url_for(f), method="HEAD")
            with urllib.request.urlopen(req, timeout=30) as r:
                print("  %-55s %6.0f MB" % (f, int(r.headers.get("Content-Length", 0)) / 1e6))
        return

    map_label = _label_mapper()
    caps = {c: a.per_class for c in classes}
    caps["NORMAL"] = a.normal
    sampler = ReservoirSampler(caps, seed=a.seed)
    headers = {}
    unknown_total = 0
    started = time.time()
    for index, fname in enumerate(files):
        t0 = time.time()
        print("==> [%d/%d] %s" % (index + 1, len(files), fname), flush=True)
        reader, total = stream_lines(url_for(fname))
        with reader:
            header = reader.readline().rstrip("\r\n")
            headers[index] = (fname, header)
            unknown_total += scan_lines(reader, index, sampler, map_label)
        print("    %.0f MB in %.0fs | kept so far: %s" % (
            total / 1e6, time.time() - t0,
            {k: len(v) for k, v in sorted(sampler.kept.items())}), flush=True)

    out = Path(a.out).expanduser()
    write_zip(out, headers, sampler)
    print("\nDONE in %.0f min -> %s (%.0f MB)" % ((time.time() - started) / 60, out, out.stat().st_size / 1e6))
    print("Rows seen in 2018 per class : %s" % dict(sorted(sampler.seen.items())))
    print("Rows kept per class         : %s" % {k: len(v) for k, v in sorted(sampler.kept.items())})
    short = {c: len(sampler.kept.get(c, [])) for c in classes if len(sampler.kept.get(c, [])) < a.per_class}
    if short:
        print("SHORTFALL vs --per-class (CICIDS2018 has no more real rows): %s" % short)
    if unknown_total:
        print("Unmapped labels skipped: %d" % unknown_total)


if __name__ == "__main__":
    main()
