"""Train SAGEDRAL models from canonical or CICIDS flow CSV files."""

import argparse
import json
import logging
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split

from sagedral_ml.detection.ml_engine import FEATURE_NAMES

logger = logging.getLogger("sagedral_ml.scripts.train")
MIN_FEATURE_COVERAGE = 20
# Lab NORMAL rows (own network, see data/campaign.py) needed before the drift
# profile is built from them instead of from the public dataset's NORMAL rows.
DRIFT_MIN_LAB_NORMAL = 500
TIME_FEATURES = ("duration", "fwd_iat_mean", "fwd_iat_std", "bwd_iat_mean", "bwd_iat_std")


def _normalize_header(value):
    value = str(value).replace("\ufeff", "").strip().lower()
    return re.sub(r"[^a-z0-9]+", "", value)


def _is_canonical_header(raw_name, feature):
    """Canonical columns are exact snake_case names (aside from BOM/space)."""
    return str(raw_name).replace("\ufeff", "").strip().lower() == feature


_ALIASES = {
    "duration": ("flow duration",),
    "total_fwd_packets": ("total fwd packets", "tot fwd pkts"),
    "total_bwd_packets": ("total backward packets", "total bwd packets", "tot bwd pkts"),
    "total_fwd_bytes": ("total length of fwd packets", "totlen fwd pkts"),
    "total_bwd_bytes": ("total length of bwd packets", "totlen bwd pkts"),
    "fwd_packet_len_mean": ("fwd packet length mean", "fwd pkt len mean"),
    "fwd_packet_len_std": ("fwd packet length std", "fwd pkt len std"),
    "bwd_packet_len_mean": ("bwd packet length mean", "bwd pkt len mean"),
    "bwd_packet_len_std": ("bwd packet length std", "bwd pkt len std"),
    "flow_bytes_per_sec": ("flow bytes/s", "flow bytes s", "flow byts/s"),  # "Flow Byts/s" = CICIDS2018
    "flow_packets_per_sec": ("flow packets/s", "flow pkts/s"),
    "fwd_iat_mean": ("fwd iat mean",),
    "fwd_iat_std": ("fwd iat std",),
    "bwd_iat_mean": ("bwd iat mean",),
    "bwd_iat_std": ("bwd iat std",),
    "psh_flag_count": ("psh flag count", "psh flag cnt"),
    "urg_flag_count": ("urg flag count", "urg flag cnt"),
    "syn_flag_count": ("syn flag count", "syn flag cnt"),
    "fin_flag_count": ("fin flag count", "fin flag cnt"),
    "rst_flag_count": ("rst flag count", "rst flag cnt"),
    "ack_flag_count": ("ack flag count", "ack flag cnt"),
    "avg_fwd_segment_size": ("avg fwd segment size", "fwd seg size avg"),
    "avg_bwd_segment_size": ("avg bwd segment size", "bwd seg size avg"),
    "fwd_header_len": ("fwd header length", "fwd header len"),
    "bwd_header_len": ("bwd header length", "bwd header len"),
    "down_up_ratio": ("down/up ratio", "down up ratio"),
    "protocol": ("protocol",),
    "dst_port": ("destination port", "dst port"),
}
_ALIAS_TO_FEATURE = {_normalize_header(name): name for name in FEATURE_NAMES}
for _feature, _aliases in _ALIASES.items():
    for _alias in _aliases:
        _ALIAS_TO_FEATURE[_normalize_header(_alias)] = _feature
_LABEL_HEADERS = {_normalize_header(name) for name in ("label", "attack_type", "attack type", "attacklabel")}
MANAGED_ARTIFACTS = (
    "anomaly_detector.pkl", "attack_classifier.pkl", "feature_names.json",
    "model_profile.json", "model_metadata.json",
)


def _dataset_files(dataset_path):
    """CSV files for one path or a list of paths (files and/or directories)."""
    if isinstance(dataset_path, (list, tuple)):
        files = []
        for item in dataset_path:
            for found in _dataset_files(item):
                if found not in files:
                    files.append(found)
        return files
    path = Path(dataset_path)
    if path.is_file():
        return [path] if path.suffix.lower() == ".csv" else []
    if path.is_dir():
        return sorted((item for item in path.rglob("*") if item.is_file() and item.suffix.lower() == ".csv"), key=lambda item: str(item).lower())
    return []


def split_files_by_day(files, holdout_day):
    """Split CICIDS files by weekday token in the file name (e.g. 'Friday')."""
    token = str(holdout_day or "").strip().lower()
    if not token:
        return list(files), []
    train, holdout = [], []
    for path in files:
        (holdout if token in Path(path).name.lower() else train).append(path)
    return train, holdout


def _drift_profile(normal, skip=()):
    """Decile bin edges and expected proportions per feature from NORMAL rows.

    ``skip`` lists features some source file did not provide (filled with 0 at
    ingest, e.g. ``protocol`` in CICIDS2017 MachineLearningCSV). Their training
    distribution is an artificial spike at zero, so live traffic would always
    look "drifted" on them; leaving them out keeps PSI meaningful (the runtime
    ignores features without bins).
    """
    bins = {}
    skip = set(skip or ())
    for name in FEATURE_NAMES:
        if name in skip:
            continue
        values = normal[name].to_numpy(dtype=np.float64)
        if values.size == 0:
            continue
        edges = np.unique(np.quantile(values, np.linspace(0.1, 0.9, 9)))
        full = np.concatenate(([-np.inf], edges, [np.inf]))
        counts, _ = np.histogram(values, bins=full)
        expected = counts.astype(np.float64) / max(float(counts.sum()), 1.0)
        bins[name] = {"edges": [float(e) for e in edges], "expected": [float(p) for p in expected]}
    return bins


def _map_label(value):
    text = str(value).strip().upper().replace("–", "-").replace("—", "-")
    text = re.sub(r"[^A-Z0-9]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    canonical = {"NORMAL", "DDOS", "PORTSCAN", "BRUTEFORCE", "DOS SLOWLORIS", "WEBATTACK", "BOTNET", "INFILTRATION", "EXFILTRATION"}
    if text in canonical:
        return {"NORMAL": "NORMAL", "DDOS": "DDoS", "PORTSCAN": "PortScan", "BRUTEFORCE": "BruteForce", "DOS SLOWLORIS": "DoS_Slowloris", "WEBATTACK": "WebAttack", "BOTNET": "Botnet", "INFILTRATION": "Infiltration", "EXFILTRATION": "Exfiltration"}[text]
    if text in ("BENIGN", "NORMAL"):
        return "NORMAL"
    if "DDOS" in text.replace(" ", ""):
        return "DDoS"
    if any(token in text for token in ("WEB ATTACK", "WEB BRUTE", "XSS", "SQL INJECTION")) or ("BRUTE FORCE" in text and any(token in text for token in ("WEB", "XSS"))):
        return "WebAttack"
    if any(token in text for token in ("FTP-PATATOR", "SSH-PATATOR", "BRUTE FORCE", "BRUTEFORCE", "PATATOR")):
        return "BruteForce"
    if "PORTSCAN" in text.replace(" ", "") or "PORT SCAN" in text:
        return "PortScan"
    if "BOT" in text:
        return "Botnet"
    if "INFILTRATION" in text:
        return "Infiltration"
    if "INFILTERATION" in text:
        return "Infiltration"
    if "EXFILTRATION" in text:
        return "Exfiltration"
    if any(token in text for token in ("DOS HULK", "DOS GOLDENEYE", "DOS SLOWHTTPTEST", "DOS SLOWLORIS", "DOS ATTACKS HULK", "DOS ATTACKS GOLDENEYE", "DOS ATTACKS SLOWHTTPTEST", "DOS ATTACKS SLOWLORIS")):
        return "DoS_Slowloris"
    return None


def _resolve_columns(columns):
    mapping = {}
    for column in columns:
        normalized = _normalize_header(column)
        if normalized in _LABEL_HEADERS:
            mapping.setdefault("__label__", column)
        elif normalized in _ALIAS_TO_FEATURE:
            mapping.setdefault(_ALIAS_TO_FEATURE[normalized], column)
    return mapping


_CICIDS2018_MARKERS = {"dstport", "totfwdpkts", "totbwdpkts", "flowbyts", "fwdpktlenmean"}
_CICIDS2017_MARKERS = {"destinationport", "totalfwdpackets", "totalbackwardpackets", "flowbytes", "fwdpacketlengthmean"}


def _dataset_family(columns):
    """CICIDS2018 (CSE-CIC-IDS2018) and CICIDS2017 both come from CICFlowMeter
    but use different header spellings ("Tot Fwd Pkts" vs "Total Fwd Packets").
    Returns "cicids2018", "cicids2017" or None (canonical/other CSV)."""
    names = {_normalize_header(column) for column in columns}
    hits18 = len(names & _CICIDS2018_MARKERS)
    hits17 = len(names & _CICIDS2017_MARKERS)
    if hits18 >= 2 and hits18 >= hits17:
        return "cicids2018"
    if hits17 >= 2:
        return "cicids2017"
    return None


def ingest_dataset(dataset_path, max_rows_per_class=100000, chunksize=100000, files=None, require_normal=True, priority_files=None):
    """Read CICIDS files one chunk at a time, retaining deterministic class samples.

    ``priority_files`` (own-network lab data) are sampled with their OWN
    per-class cap instead of competing with millions of public-dataset rows
    for the same cap — otherwise a few thousand lab flows would be sampled
    out almost entirely. Priority rows are placed after the base rows;
    ``report["priority_start"]`` is the first priority row index.
    """
    if int(max_rows_per_class) < 0:
        raise ValueError("max_rows_per_class must be zero or greater")
    if int(chunksize) <= 0:
        raise ValueError("chunksize must be positive")
    files = list(files) if files is not None else _dataset_files(dataset_path)
    if not files:
        raise ValueError("No CSV files found in --dataset path")
    root = (
        Path(dataset_path)
        if not isinstance(dataset_path, (list, tuple)) and Path(dataset_path).is_dir()
        else None
    )
    priority = {str(Path(p).resolve()) for p in (priority_files or [])}
    # In capped mode this is the only corpus-sized state: at most cap rows/class
    # per group (group False = base datasets, True = priority lab data).
    retained_groups = {False: {}, True: {}}
    frames_groups = {False: [], True: []}  # Full-corpus mode is explicit and intentionally memory hungry.
    source_formats = set()
    dataset_families = set()
    union_missing = set()
    source_rows = 0
    unknown_labels = 0
    invalid_numeric = 0
    deduplicated_rows = 0
    valid_rows = 0
    per_class_seen = {}
    file_metadata = []
    for file_path in files:
        is_priority = str(Path(file_path).resolve()) in priority
        retained = retained_groups[is_priority]
        frames = frames_groups[is_priority]
        header = pd.read_csv(file_path, encoding="utf-8-sig", nrows=0)
        mapping = _resolve_columns(header.columns)
        if "__label__" not in mapping:
            raise ValueError("%s has no Label or attack_type column" % file_path.name)
        missing = set(FEATURE_NAMES) - set(mapping)
        coverage = len(FEATURE_NAMES) - len(missing)
        if coverage < MIN_FEATURE_COVERAGE:
            raise ValueError("%s matched only %d/%d features; minimum is %d" % (file_path.name, coverage, len(FEATURE_NAMES), MIN_FEATURE_COVERAGE))
        union_missing.update(missing)
        selected = list(dict.fromkeys([mapping[name] for name in FEATURE_NAMES if name in mapping] + [mapping["__label__"]]))
        converted = []
        for feature in TIME_FEATURES:
            if feature in mapping and not _is_canonical_header(mapping[feature], feature):
                converted.append(feature)
        source_formats.add("CICFlowMeter" if converted else "canonical")
        family = _dataset_family(header.columns)
        if family:
            dataset_families.add(family)
        try:
            display_name = str(file_path.relative_to(root)) if root else file_path.name
        except ValueError:
            display_name = file_path.name
        file_metadata.append({"name": display_name, "feature_coverage": coverage, "missing_features": sorted(missing), "time_converted_features": converted, "dataset_family": family, "priority": is_priority})
        file_rows = 0
        # Header was read above, so only required source columns are decoded here.
        for raw in pd.read_csv(file_path, encoding="utf-8-sig", usecols=selected, chunksize=int(chunksize)):
            source_rows += len(raw)
            file_rows += len(raw)
            output = pd.DataFrame(index=raw.index)
            for feature in FEATURE_NAMES:
                if feature not in mapping:
                    output[feature] = np.float32(0.0)
                    continue
                values = pd.to_numeric(raw[mapping[feature]], errors="coerce")
                if feature in TIME_FEATURES and feature in converted:
                    values = values / 1000000.0
                invalid_numeric += int((values.isna() | ~np.isfinite(values)).sum())
                output[feature] = values.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(np.float32)
            labels = raw[mapping["__label__"]].map(_map_label)
            unknown_labels += int(labels.isna().sum())
            output["label"] = labels
            output = output[labels.notna()].copy()
            valid_rows += len(output)
            for name, count in output["label"].value_counts().items():
                per_class_seen[name] = per_class_seen.get(name, 0) + int(count)
            if not int(max_rows_per_class):
                frames.append(output)
                continue
            # Stable values make top-N independent of chunk boundaries and source order.
            output["__priority__"] = pd.util.hash_pandas_object(output[FEATURE_NAMES + ["label"]], index=False).astype("uint64")
            for label, group in output.groupby("label", sort=False):
                prior = retained.get(label)
                candidates = group if prior is None else pd.concat((prior, group), ignore_index=True)
                before = len(candidates)
                candidates = candidates.drop_duplicates(subset=FEATURE_NAMES + ["label"])
                deduplicated_rows += before - len(candidates)
                retained[label] = candidates.nsmallest(int(max_rows_per_class), "__priority__", keep="first").reset_index(drop=True)
        file_metadata[-1]["source_rows"] = file_rows
    sampled = bool(int(max_rows_per_class))
    parts = []
    for group in (False, True):
        if sampled:
            retained = retained_groups[group]
            part = pd.concat([retained[name] for name in sorted(retained)], ignore_index=True) if retained else pd.DataFrame()
            if not part.empty:
                part = part.drop(columns=["__priority__"])
        else:
            frames = frames_groups[group]
            if not frames:
                part = pd.DataFrame()
            else:
                if not group:
                    logger.warning("max_rows_per_class=0: accumulating the full corpus in memory")
                part = pd.concat(frames, ignore_index=True)
                before_dedup = len(part)
                part = part.drop_duplicates(subset=FEATURE_NAMES + ["label"]).reset_index(drop=True)
                deduplicated_rows += before_dedup - len(part)
        parts.append(part)
    priority_start = len(parts[0])
    priority_rows = len(parts[1])
    nonempty = [part for part in parts if not part.empty]
    data = pd.concat(nonempty, ignore_index=True) if nonempty else pd.DataFrame()
    if union_missing:
        logger.warning("Unavailable features filled with zero: %s", ", ".join(sorted(union_missing)))
    if unknown_labels:
        logger.warning("Dropped %d rows with unsupported labels", unknown_labels)
    if invalid_numeric:
        logger.warning("Replaced %d invalid numeric values with zero", invalid_numeric)
    if len(data) == 0:
        raise ValueError("No usable labelled rows found")
    if require_normal and (data["label"].nunique() < 2 or "NORMAL" not in set(data["label"])):
        raise ValueError("Need usable rows with at least two classes including NORMAL")
    retained_counts = {name: int(count) for name, count in data["label"].value_counts().items()}
    report = {"files": [item["name"] for item in file_metadata], "file_count": len(files), "file_details": file_metadata, "source_rows": source_rows, "rows_seen": source_rows, "valid_pre_sample_rows": valid_rows, "retained_rows": len(data), "sample_counts": retained_counts, "per_class_seen": per_class_seen, "per_class_retained": retained_counts, "dropped_rows": source_rows - len(data), "deduplicated_rows": None if sampled else deduplicated_rows, "reservoir_duplicate_rows": deduplicated_rows if sampled else 0, "not_retained_rows": valid_rows - len(data) if sampled else 0, "unknown_label_rows": unknown_labels, "dropped_unknown_labels": unknown_labels, "invalid_numeric_values": invalid_numeric, "feature_coverage": len(FEATURE_NAMES) - len(union_missing), "missing_features": sorted(union_missing), "source_format": "+".join(sorted(source_formats)), "dataset_families": sorted(dataset_families), "time_unit_normalization": "CICFlowMeter duration/IAT aliases divide microseconds by 1e6; canonical columns unchanged", "chunksize": int(chunksize), "max_rows_per_class": int(max_rows_per_class), "sampling_applied": sampled, "priority_start": int(priority_start), "priority_rows": int(priority_rows), "priority_class_counts": {name: int(count) for name, count in (parts[1]["label"].value_counts().items() if priority_rows else [])}}
    return data[FEATURE_NAMES], data["label"], report


def _validate_artifact_set(directory):
    """Reject incomplete or unreadable staged artifacts before they become live."""
    directory = Path(directory)
    for name in ("anomaly_detector.pkl", "attack_classifier.pkl"):
        joblib.load(str(directory / name))
    loaded = {}
    for name in ("feature_names.json", "model_profile.json", "model_metadata.json"):
        with open(str(directory / name), "r", encoding="utf-8") as handle:
            loaded[name] = json.load(handle)
    if loaded["feature_names.json"] != list(FEATURE_NAMES):
        raise ValueError("staged feature_names.json does not match runtime features")
    for key in ("dataset_rows", "class_distribution", "version", "trained_at"):
        if key not in loaded["model_metadata.json"]:
            raise ValueError("staged metadata is missing %s" % key)


def _fsync_path(path, directory=False):
    """Durability barrier where supported; Windows does not fsync directories."""
    if os.name == "nt" and directory:
        return
    # Regular files are opened writable because fsync/_commit may reject a
    # read-only descriptor. Directories use the POSIX read-only directory fd.
    flags = os.O_RDONLY if directory else os.O_RDWR
    if os.name == "nt" and hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if directory and hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    descriptor = os.open(str(path), flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish_artifact_set(staging_dir, output_dir, version):
    """Publish immutable version then atomically advance the root pointer."""
    staging_dir = Path(staging_dir).resolve()
    output_dir = Path(output_dir).expanduser().resolve()
    if output_dir == output_dir.parent:
        raise ValueError("output directory must not be a filesystem root")
    versions = (output_dir / "versions").resolve()
    if versions.parent != output_dir or staging_dir.parent != versions or not staging_dir.is_dir():
        raise ValueError("staging directory must be contained directly in output_root/versions")
    final_dir = versions / ("%s-%s" % (str(version).replace(os.sep, "_"), uuid.uuid4().hex))
    pointer = output_dir / "active_model.json"
    pointer_temp = None
    published = False
    try:
        os.rename(str(staging_dir), str(final_dir))
        _fsync_path(versions, directory=True)
        relative = os.path.relpath(str(final_dir), str(output_dir))
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(output_dir), prefix=".active-", suffix=".json", delete=False) as handle:
            pointer_temp = Path(handle.name)
            json.dump({"artifact_dir": relative, "version": version}, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(pointer_temp), str(pointer))
        pointer_temp = None
        # From this point the new version may already be active. Never delete it,
        # even if the directory durability barrier below reports a failure.
        published = True
        _fsync_path(output_dir, directory=True)
    except Exception:
        if pointer_temp is not None and pointer_temp.exists():
            pointer_temp.unlink()
        if final_dir.exists() and not published:
            import shutil
            shutil.rmtree(str(final_dir), ignore_errors=True)
        raise
    return final_dir


SOURCE_LABELS = ("cicids2017", "cicids2018", "cicids2017+cicids2018", "cicids2017+cicids2018+lab", "lab", "baseline", "synthetic", "feedback", "dataset")


def _infer_source(report):
    families = sorted({f for f in report.get("dataset_families") or [] if str(f).startswith("cicids")})
    parts = list(families)
    if not parts and "CICFlowMeter" in str(report.get("source_format", "")):
        parts = ["cicids2017"]
    if int(report.get("priority_rows") or 0) > 0:
        parts.append("lab")
    return "+".join(parts) if parts else "dataset"


def priority_sample_weights(labels, is_priority, target_fraction, max_weight=100.0):
    """Per-row weights so own-network (priority) rows of each class carry at
    least ``target_fraction`` of that class's total weight.

    A few thousand lab flows next to 400k CICIDS rows would otherwise be ~0.3%
    of NORMAL and barely move the model. Weight per class c:
        w = f * base_c / ((1 - f) * lab_c), clamped to [1, max_weight]
    (the clamp avoids memorising a tiny lab sample). Returns (weights, info).
    """
    labels = pd.Series(labels).reset_index(drop=True)
    is_priority = pd.Series(is_priority, dtype=bool).reset_index(drop=True)
    weights = np.ones(len(labels), dtype=np.float64)
    info = {}
    f = float(target_fraction or 0)
    if not 0 < f < 1:
        return weights, info
    for cls in labels[is_priority].unique():
        lab_mask = (labels == cls) & is_priority
        lab_n = int(lab_mask.sum())
        base_n = int(((labels == cls) & ~is_priority).sum())
        if not lab_n:
            continue
        w = 1.0 if base_n == 0 else min(max(f * base_n / ((1.0 - f) * lab_n), 1.0), float(max_weight))
        weights[lab_mask.to_numpy()] = w
        share = (w * lab_n) / (w * lab_n + base_n) if (w * lab_n + base_n) else 0.0
        info[str(cls)] = {"lab_rows": lab_n, "base_rows": base_n, "weight": round(w, 3), "effective_share": round(share, 4)}
    return weights, info


def _fit(model, X, y, weights):
    """fit() with sample weights only when they matter (keeps simple estimators working)."""
    if weights is not None and not np.allclose(weights, 1.0):
        return model.fit(X, y, sample_weight=weights)
    return model.fit(X, y)


def _binary_f1(truth, predicted):
    try:
        return f1_score(truth, predicted, zero_division=0)
    except TypeError:
        return f1_score(truth, predicted)


def train_models(dataset_path, output_dir, validation_split=0.2, max_rows_per_class=100000, chunksize=100000, version=None, holdout_day=None, source=None, quality_gate=None, priority_paths=None, priority_weight_fraction=None, priority_max_weight=100.0):
    """Train both stages and publish an immutable, pointer-activated version.

    ``dataset_path`` may be one path or a list of CSV files/directories (for
    example CICIDS2017 plus a lab baseline). With ``holdout_day`` the files
    whose name contains that token (e.g. ``Friday``) are kept out of training
    and used as a cross-day test set. ``quality_gate`` is an optional dict with
    ``anomaly_accuracy``/``anomaly_f1``/``classifier_accuracy`` minimums that
    must hold before anything is published. ``priority_paths`` are own-network
    lab datasets (data/campaign.py): added to the training set with their own
    per-class cap, and — once they hold enough NORMAL rows — used as the drift
    reference so PSI measures change against THIS network, not CICIDS.
    """
    if not 0.05 <= float(validation_split) <= 0.5:
        raise ValueError("validation_split must be between 0.05 and 0.5")
    priority_files = _dataset_files(list(priority_paths)) if priority_paths else []
    if priority_files:
        base = list(dataset_path) if isinstance(dataset_path, (list, tuple)) else ([dataset_path] if dataset_path else [])
        dataset_path = base + [str(p) for p in priority_files]
    files = _dataset_files(dataset_path)
    if not files:
        raise ValueError("No CSV files found in --dataset path")
    train_files, holdout_files = split_files_by_day(files, holdout_day)
    if holdout_day and (not train_files or not holdout_files):
        raise ValueError("--holdout-day %r must match some, but not all, dataset files" % holdout_day)

    X, y, report = ingest_dataset(dataset_path, max_rows_per_class=max_rows_per_class, chunksize=chunksize, files=train_files, priority_files=priority_files)
    counts = y.value_counts()
    if (counts < 2).any():
        raise ValueError("Each retained class needs at least 2 rows for stratification: %s" % counts.to_dict())

    holdout_report = None
    if holdout_files:
        X_train, y_train = X, y
        X_val, y_val, holdout_report = ingest_dataset(dataset_path, max_rows_per_class=max_rows_per_class, chunksize=chunksize, files=holdout_files, require_normal=False)
        split_strategy = "cross_day_holdout"
        caveat = "Holdout is the %s file(s), unseen during training; attack classes absent from training are scored by the anomaly stage only." % holdout_day
    else:
        validation_rows = int(np.ceil(len(y) * float(validation_split)))
        if validation_rows < y.nunique() or len(y) - validation_rows < y.nunique():
            raise ValueError("validation_split leaves too few rows for every retained class; add samples or adjust split")
        X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=float(validation_split), random_state=42, stratify=y)
        split_strategy = "stratified_random"
        caveat = "Random holdout from the same capture; it does not prove accuracy on other days or networks. Use --holdout-day for a cross-day test."

    binary_train = y_train != "NORMAL"
    binary_val = y_val != "NORMAL"
    logger.info("Training rows: %d; class distribution: %s", len(y_train), y_train.value_counts().to_dict())
    logger.info("Validation rows: %d (%s)", len(X_val), split_strategy)
    priority_start = int(report.get("priority_start", len(X)))
    train_is_lab = pd.Series(X_train.index >= priority_start, index=X_train.index) if int(report.get("priority_rows") or 0) else pd.Series(False, index=X_train.index)
    sample_weights, weight_info = priority_sample_weights(y_train.to_numpy(), train_is_lab.to_numpy(), priority_weight_fraction, priority_max_weight)
    if weight_info:
        logger.info("Lab (priority) sample weights per class: %s", weight_info)
    # RC2: with every class capped at max_rows_per_class the binary task is
    # ~6:1 attack:NORMAL, so an UNWEIGHTED model predicts "attack" by default
    # and flags ~30% of NORMAL as attacks (FPR 0.31, which the 0.05 quality
    # gate can never clear -> adaptive retrain frozen). Balanced class weights
    # restore NORMAL's voice and drive the false-positive rate down.
    anomaly = _fit(LGBMClassifier(n_estimators=100, learning_rate=0.05, num_leaves=31, random_state=42, verbosity=-1, class_weight="balanced"), X_train, binary_train, sample_weights)
    # F-015: rare classes (Botnet ~2k, Infiltration 36 rows vs ~100k NORMAL)
    # were swamped; balanced weights make each class count equally.
    classifier = _fit(LGBMClassifier(n_estimators=100, learning_rate=0.05, num_leaves=31, random_state=42, verbosity=-1, class_weight="balanced"), X_train, y_train, sample_weights)
    anomaly_pred = anomaly.predict(X_val)
    anomaly_accuracy = float(accuracy_score(binary_val, anomaly_pred))
    anomaly_f1 = float(_binary_f1(binary_val, anomaly_pred))
    normal_val = ~binary_val
    false_positive_rate = float(np.mean(anomaly_pred[normal_val.to_numpy()])) if normal_val.any() else None
    # FPR on THIS network's normal traffic (lab validation rows) — the number
    # the campaign is meant to drive down; reported, not gated (small sample).
    lab_normal_val = (normal_val & pd.Series(X_val.index >= priority_start, index=X_val.index)).to_numpy() if not holdout_files else np.zeros(len(X_val), dtype=bool)
    lab_false_positive_rate = float(np.mean(anomaly_pred[lab_normal_val])) if lab_normal_val.any() else None
    if lab_false_positive_rate is not None:
        logger.info("Lab NORMAL validation FPR: %.4f (%d rows)", lab_false_positive_rate, int(lab_normal_val.sum()))
    seen = y_val.isin(set(y_train.unique()))
    unseen_classes = sorted(set(y_val.unique()) - set(y_train.unique()))
    classifier_accuracy = float(accuracy_score(y_val[seen], classifier.predict(X_val[seen]))) if seen.any() else 0.0
    logger.info("Stage metrics: anomaly accuracy=%.4f f1=%.4f fpr=%s classifier accuracy=%.4f", anomaly_accuracy, anomaly_f1, false_positive_rate, classifier_accuracy)

    metrics = {"anomaly_accuracy": anomaly_accuracy, "anomaly_f1": anomaly_f1, "classifier_accuracy": classifier_accuracy}
    if quality_gate:
        gate = dict(quality_gate)
        # Maximum, not minimum: NORMAL validation rows flagged as attacks (F-005).
        max_fpr = gate.pop("anomaly_false_positive_rate", None)
        failed = {key: (metrics.get(key, 0.0), float(minimum)) for key, minimum in gate.items() if metrics.get(key, 0.0) < float(minimum)}
        problems = ["%s=%.4f<%.4f" % (k, v[0], v[1]) for k, v in sorted(failed.items())]
        if max_fpr is not None and false_positive_rate is not None and false_positive_rate > float(max_fpr):
            problems.append("anomaly_false_positive_rate=%.4f>%.4f" % (false_positive_rate, float(max_fpr)))
        if problems:
            raise ValueError("candidate quality gate failed: %s" % ", ".join(problems))

    source = source or _infer_source(report)
    output_path = Path(output_dir).expanduser().resolve()
    if output_path == output_path.parent:
        raise ValueError("output directory must not be a filesystem root")
    output_path.mkdir(parents=True, exist_ok=True)
    versions_path = (output_path / "versions").resolve()
    if versions_path.parent != output_path:
        raise ValueError("versions directory escapes output root")
    versions_path.mkdir(exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=str(versions_path))).resolve()
    try:
        joblib.dump(anomaly, str(staging / "anomaly_detector.pkl"))
        joblib.dump(classifier, str(staging / "attack_classifier.pkl"))
        with open(str(staging / "feature_names.json"), "w", encoding="utf-8") as handle:
            json.dump(FEATURE_NAMES, handle, indent=2)
        normal = X_train[y_train == "NORMAL"]
        drift_skip = sorted(report.get("missing_features") or ())
        drift_reference = "training"
        lab_normal = normal[normal.index >= int(report.get("priority_start", len(X)))] if int(report.get("priority_rows") or 0) else normal.iloc[0:0]
        if len(lab_normal) >= DRIFT_MIN_LAB_NORMAL:
            # Own-network NORMAL traffic is the honest reference for "has live
            # traffic changed?"; lab rows come from SAGEDRAL's own extractor so
            # every feature (incl. protocol) is real -> nothing to skip.
            normal, drift_skip, drift_reference = lab_normal, [], "lab"
        report["drift_reference"] = drift_reference
        with open(str(staging / "model_profile.json"), "w", encoding="utf-8") as handle:
            json.dump({"feature_mean": {name: float(normal[name].mean()) for name in FEATURE_NAMES}, "feature_std": {name: float(normal[name].std(ddof=0) or 0.0) for name in FEATURE_NAMES}, "feature_bins": _drift_profile(normal, skip=drift_skip), "drift_excluded_features": drift_skip, "drift_reference": drift_reference, "normal_sample_count": int(len(normal)), "generated_at": time.time()}, handle, indent=2)
        if not version:
            version = "1.0.%d" % int(time.time())
        else:
            version = str(version)
        report.update({
            "source": source,
            "dataset_rows": len(X_train) + (0 if holdout_files else len(X_val)),
            "training_rows": len(X_train),
            "validation_rows": len(X_val),
            "class_distribution": {name: int(count) for name, count in y.value_counts().items()},
            "validation_split": float(validation_split) if not holdout_files else None,
            "split_strategy": split_strategy,
            "holdout_day": holdout_day or None,
            "holdout_files": [Path(p).name for p in holdout_files],
            "holdout_class_distribution": {name: int(count) for name, count in y_val.value_counts().items()},
            "holdout_unseen_classes": unseen_classes,
            "random_state": 42,
            "validation_caveat": caveat,
            "anomaly_accuracy": anomaly_accuracy,
            "anomaly_f1": anomaly_f1,
            "anomaly_false_positive_rate": false_positive_rate,
            "lab_false_positive_rate": lab_false_positive_rate,
            "priority_sample_weights": weight_info,
            "classifier_accuracy": classifier_accuracy,
            "version": version,
            "trained_at": time.time(),
        })
        if holdout_report is not None:
            report["holdout_source_rows"] = holdout_report.get("source_rows")
        with open(str(staging / "model_metadata.json"), "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
        for name in MANAGED_ARTIFACTS:
            _fsync_path(staging / name)
        _fsync_path(staging, directory=True)
        _validate_artifact_set(staging)
        _publish_artifact_set(staging, output_path, version)
    except Exception:
        if staging.exists():
            import shutil
            shutil.rmtree(str(staging), ignore_errors=True)
        raise
    logger.info("Models successfully saved to %s", output_dir)
    return {"version": version, "source": source, "split_strategy": split_strategy, "anomaly_accuracy": anomaly_accuracy, "anomaly_f1": anomaly_f1, "anomaly_false_positive_rate": false_positive_rate, "lab_false_positive_rate": lab_false_positive_rate, "classifier_accuracy": classifier_accuracy, "holdout_unseen_classes": unseen_classes, "priority_sample_weights": weight_info}


def main():
    parser = argparse.ArgumentParser(description="Train SAGEDRAL-ML LightGBM models")
    parser.add_argument("--dataset", required=True, action="append", help="CSV file or directory; repeat to combine (e.g. CICIDS2017 + lab baseline)")
    parser.add_argument("--output-dir", default="/var/lib/sagedral-ml/models")
    parser.add_argument("--validation-split", type=float, default=0.2)
    parser.add_argument("--max-rows-per-class", type=int, default=100000)
    parser.add_argument("--holdout-day", default=None, help="Weekday token in CICIDS2017 file names held out for testing, e.g. Friday")
    parser.add_argument("--source", default=None, choices=SOURCE_LABELS)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    dataset = args.dataset[0] if len(args.dataset) == 1 else args.dataset
    result = train_models(dataset, args.output_dir, args.validation_split, args.max_rows_per_class, holdout_day=args.holdout_day, source=args.source)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
