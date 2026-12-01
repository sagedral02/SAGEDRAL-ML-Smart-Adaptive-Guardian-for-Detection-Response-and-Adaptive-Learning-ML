"""Offline tests for scripts/testing/fetch_cicids2018.py (no network)."""

import importlib.util
import zipfile
from pathlib import Path

from sagedral_ml.scripts.train_model import _map_label

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("fetch2018", ROOT / "scripts/testing/fetch_cicids2018.py")
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)


def test_real_2018_labels_map_to_taxonomy():
    expected = {
        "Benign": "NORMAL", "Bot": "Botnet", "Infilteration": "Infiltration",
        "Brute Force -Web": "WebAttack", "Brute Force -XSS": "WebAttack", "SQL Injection": "WebAttack",
        "FTP-BruteForce": "BruteForce", "SSH-Bruteforce": "BruteForce",
        "DoS attacks-Hulk": "DoS_Slowloris", "DoS attacks-SlowHTTPTest": "DoS_Slowloris",
        "DDOS attack-HOIC": "DDoS", "DDoS attacks-LOIC-HTTP": "DDoS",
    }
    assert {label: _map_label(label) for label in expected} == expected


def test_scan_skips_repeated_headers_and_caps_per_class():
    sampler = fetch.ReservoirSampler({"Botnet": 3, "NORMAL": 1}, seed=1)
    lines = ["1,2,Bot\n"] * 10 + ["Dst Port,Protocol,Label\n"] + ["3,4,Benign\n"] * 5 + ["5,6,Weird\n"]
    unknown = fetch.scan_lines(lines, 0, sampler, _map_label)
    assert unknown == 1
    assert len(sampler.kept["Botnet"]) == 3 and sampler.seen["Botnet"] == 10
    assert len(sampler.kept["NORMAL"]) == 1
    assert "Label" not in {line for _, line in sampler.kept["Botnet"]}


def test_reservoir_is_deterministic_and_unbiased_over_time():
    def run(seed):
        s = fetch.ReservoirSampler({"Botnet": 100}, seed=seed)
        fetch.scan_lines(["%d,Bot\n" % i for i in range(10000)], 0, s, _map_label)
        return [line for _, line in s.kept["Botnet"]]

    first = run(42)
    assert first == run(42)
    # Not just the first 100 rows of a time-ordered file.
    assert max(int(line.split(",")[0]) for line in first) > 5000


def test_zip_keeps_one_csv_per_source_with_its_own_header(tmp_path):
    sampler = fetch.ReservoirSampler({"Botnet": 5, "Infiltration": 5})
    fetch.scan_lines(["1,2,Bot\n"], 0, sampler, _map_label)
    fetch.scan_lines(["9,8,7,6,Infilteration\n"], 1, sampler, _map_label)
    out = tmp_path / "top.zip"
    headers = {0: ("Friday-02-03-2018_TrafficForML_CICFlowMeter.csv", "A,B,Label"),
               1: ("Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv", "Flow ID,A,B,C,Label")}
    fetch.write_zip(out, headers, sampler)
    with zipfile.ZipFile(out) as z:
        names = sorted(z.namelist())
        assert names == ["cicids2018-Friday-02-03-2018.csv", "cicids2018-Thuesday-20-02-2018.csv"]
        assert z.read(names[1]).decode().splitlines() == ["Flow ID,A,B,C,Label", "9,8,7,6,Infilteration"]


def test_default_files_target_classes_2017_cannot_fill():
    files = fetch.files_for_classes(fetch.DEFAULT_CLASSES)
    assert "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv" in files
    assert not any("20-02" in f or "21-02" in f for f in files)  # giant DDoS files skipped
