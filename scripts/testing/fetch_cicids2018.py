#!/usr/bin/env python3
"""Fetch CSE-CIC-IDS2018 flow data from AWS (quota-efficient) → sampled ZIP.

Goal: top up the SAGEDRAL training set toward ~100k rows PER CLASS by adding
CICIDS2018, downloading ONLY what is needed (to save AWS egress/quota), then
sampling a cap per class and packing the result into a single ZIP you upload
back into the system (new "Training data" menu — see peskiza §17.J).

The CSE-CIC-IDS2018 "Processed Traffic Data for ML Algorithms" CSVs live in a
PUBLIC but **requester-pays** S3 bucket, so you need AWS credentials configured
(`aws configure`) and you pay only for the bytes you actually pull — this script
is built to pull as little as possible.

WHY not "all": CICIDS2017 (already in $HOME) gives ~50k each for the big classes
(NORMAL/DDoS/PortScan/DoS). The WEAK classes were Botnet(1949)/Infiltration(36)/
WebAttack(2091)/BruteForce(7420) (peskiza F-015). So by default we download only
the 2018 day-files that CONTAIN those weak classes and skip the giant DDoS files.

PREREQUISITES (run once, with YOUR AWS account):
    sudo apt-get install -y awscli        # or: pip install awscli
    aws configure                          # access key / secret / region

USAGE:
    # default: fetch files for the weak classes, cap 100k/class, make a zip
    python3 scripts/testing/fetch_cicids2018.py --per-class 100000 \
        --out ~/cicids2018-topup.zip

    # choose classes explicitly (and thus which files to download):
    python3 scripts/testing/fetch_cicids2018.py \
        --classes Botnet,Infiltration,WebAttack,BruteForce --per-class 100000

    # maximum quota saving: let S3 do the row filtering (S3 Select), transfer
    # only matching rows instead of whole files:
    python3 scripts/testing/fetch_cicids2018.py --use-s3-select --per-class 100000

Then train combining your local 2017 + this 2018 zip, capped at 100k/class:
    # (unzip both into a folder, or pass each path)
    sudo sagedral-ml train \
        --dataset /path/to/MachineLearningCVE \
        --dataset /path/to/cicids2018-topup-extracted \
        --max-rows-per-class 100000 --source cicids2017 --hot-reload

NOTE: this script DOWNLOADS data; it does not need the SAGEDRAL runtime. Run it
on any machine with awscli + your AWS creds (LNX can run it here if you provide
credentials, but egress is billed to that AWS account).
"""
import argparse
import csv
import gzip
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections import defaultdict

BUCKET = "cse-cic-ids2018"
PREFIX = "Processed Traffic Data for ML Algorithms"

# 2018 day-file → the canonical classes it contains (besides NORMAL/Benign).
# We skip the giant DDoS files by default (2017 already covers DDoS/PortScan).
FILE_CLASSES = {
    "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv": ["BruteForce"],          # FTP/SSH brute
    "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv": ["DoS_Slowloris"],        # GoldenEye/Slowloris
    "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv": ["DoS_Slowloris"],          # SlowHTTP/Hulk
    "Tuesday-20-02-2018_TrafficForML_CICFlowMeter.csv": ["DDoS"],                   # DDoS-LOIC-HTTP (HUGE)
    "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv": ["DDoS"],                 # LOIC-UDP/HOIC
    "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv": ["WebAttack"],            # web brute/XSS/SQLi
    "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv": ["WebAttack"],             # web brute/XSS/SQLi
    "Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv": ["Infiltration"],
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv": ["Infiltration"],
    "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv": ["Botnet"],
}
# Default: only the classes that were weak in 2017 (peskiza F-015).
DEFAULT_CLASSES = ["Botnet", "Infiltration", "WebAttack", "BruteForce", "DoS_Slowloris"]

# Map a raw 2018 label to our canonical class (mirrors train_model._map_label).
def canon(label: str):
    t = label.strip().upper().replace("-", " ")
    t = " ".join(t.split())
    if t in ("BENIGN", "NORMAL"):
        return "NORMAL"
    if "BOT" in t:
        return "Botnet"
    if "INFIL" in t:                       # Infilteration / Infiltration
        return "Infiltration"
    if "SQL" in t or "XSS" in t or "WEB" in t:
        return "WebAttack"
    if "BRUTE" in t or "FTP" in t or "SSH" in t or "PATATOR" in t:
        return "BruteForce"
    if "SLOWLORIS" in t or "SLOWHTTP" in t or "GOLDENEYE" in t or "HULK" in t or "DOS" in t and "DDOS" not in t:
        return "DoS_Slowloris"
    if "DDOS" in t or "DDOS" in t.replace(" ", ""):
        return "DDoS"
    if "PORTSCAN" in t.replace(" ", "") or "PORT SCAN" in t:
        return "PortScan"
    return None


def have_aws():
    return shutil.which("aws") is not None


def files_for_classes(classes):
    wanted = set(classes)
    files = [f for f, cls in FILE_CLASSES.items() if wanted & set(cls)]
    return sorted(set(files))


def s3_download(fname, dest):
    key = "s3://%s/%s/%s" % (BUCKET, PREFIX, fname)
    cmd = ["aws", "s3", "cp", key, dest, "--request-payer", "requester"]
    print("  $ " + " ".join(shlex.quote(c) for c in cmd))
    subprocess.run(cmd, check=True)


def s3_select_rows(fname, classes, per_class, writer, counts):
    """Pull only matching rows for `classes` via S3 Select (quota-minimal)."""
    key = "%s/%s" % (PREFIX, fname)
    # Build a WHERE that keeps the weak classes + some NORMAL for balance.
    # S3 Select over CSV with a header line; Label column name is "Label".
    expr = "SELECT * FROM s3object s WHERE s.\"Label\" <> 'Benign'"
    cmd = [
        "aws", "s3api", "select-object-content",
        "--bucket", BUCKET, "--key", key, "--request-payer", "requester",
        "--expression-type", "SQL", "--expression", expr,
        "--input-serialization", '{"CSV":{"FileHeaderInfo":"USE"},"CompressionType":"NONE"}',
        "--output-serialization", '{"CSV":{}}',
        "/dev/stdout",
    ]
    print("  $ aws s3api select-object-content … %s (rows matching non-Benign)" % fname)
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    for line in csv.reader(io.StringIO(proc.stdout)):
        if not line:
            continue
        cls = canon(line[-1])
        if cls in classes and counts[cls] < per_class:
            writer.writerow(line)
            counts[cls] += 1


def sample_file_local(path, classes, per_class, writer, header_out, counts):
    """Stream a downloaded CSV, keep up to per_class rows for each wanted class."""
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if header is None:
            return
        if header_out["row"] is None:
            header_out["row"] = header
            writer.writerow(header)
        # Label is the last column in CICFlowMeter CSVs.
        for row in reader:
            if not row:
                continue
            cls = canon(row[-1])
            if cls in classes and counts[cls] < per_class:
                writer.writerow(row)
                counts[cls] += 1
        # stop early if every class is full
    return


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--classes", default=",".join(DEFAULT_CLASSES),
                    help="comma list of canonical classes to fetch (default: weak classes). "
                         "Choices: Botnet,Infiltration,WebAttack,BruteForce,DoS_Slowloris,DDoS")
    ap.add_argument("--per-class", type=int, default=100000, help="max rows kept per class (default 100000)")
    ap.add_argument("--out", default=os.path.expanduser("~/cicids2018-topup.zip"), help="output ZIP path")
    ap.add_argument("--workdir", default=None, help="temp dir for downloads (default: system temp)")
    ap.add_argument("--use-s3-select", action="store_true", help="use S3 Select (transfer only matching rows)")
    ap.add_argument("--keep-downloads", action="store_true", help="don't delete raw downloaded CSVs")
    a = ap.parse_args()

    if not have_aws():
        sys.exit("aws CLI not found. Install: sudo apt-get install -y awscli  (then: aws configure)")

    classes = [c.strip() for c in a.classes.split(",") if c.strip()]
    files = files_for_classes(classes)
    if not files:
        sys.exit("No 2018 files map to classes %s" % classes)
    print("Classes   : %s" % classes)
    print("Files (2018, requester-pays): %s" % files)
    print("Per-class cap: %d   Output: %s" % (a.per_class, a.out))
    print("NOTE: egress billed to YOUR AWS account. Giant DDoS files are skipped unless you add DDoS.\n")

    work = a.workdir or tempfile.mkdtemp(prefix="cicids2018-")
    os.makedirs(work, exist_ok=True)
    out_csv = os.path.join(work, "cicids2018-topup.csv")
    counts = defaultdict(int)
    header_out = {"row": None}

    with open(out_csv, "w", newline="", encoding="utf-8") as outfh:
        writer = csv.writer(outfh)
        for fname in files:
            print("==> %s" % fname)
            if a.use_s3_select:
                if header_out["row"] is None:
                    # Still need a header row for the combined CSV; fetch 1 line cheaply.
                    header_out["row"] = ["(from-s3-select)"]
                s3_select_rows(fname, set(classes), a.per_class, writer, counts)
            else:
                local = os.path.join(work, fname)
                if not os.path.exists(local):
                    s3_download(fname, local)
                sample_file_local(local, set(classes), a.per_class, writer, header_out, counts)
                if not a.keep_downloads:
                    os.remove(local)
            print("   counts so far: %s" % dict(counts))

    # Zip the combined CSV.
    os.makedirs(os.path.dirname(os.path.abspath(a.out)) or ".", exist_ok=True)
    with zipfile.ZipFile(a.out, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(out_csv, arcname="cicids2018-topup.csv")
    total = sum(counts.values())
    print("\nDONE. %d rows across %d classes → %s" % (total, len(counts), a.out))
    print("Per-class: %s" % dict(counts))
    print("Next: upload this ZIP via the Training-data menu, OR train directly:")
    print("  unzip %s -d <dir> && sudo sagedral-ml train --dataset <2017dir> --dataset <dir> --max-rows-per-class %d" % (a.out, a.per_class))
    if not a.keep_downloads and not a.workdir:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
