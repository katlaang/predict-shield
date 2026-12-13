#!/usr/bin/env python3
"""LANL source-provenance preflight only, no training or scored evaluation.

Public mirror, not independently authenticated as the official LANL bytes.
Downloads only the small redteam.txt.gz, validates a pinned mirror SHA256,
and writes aggregate schema/manifest evidence without revealing labels.
"""
import argparse
import gzip
import hashlib
import io
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = "https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/main/lanl-2015/redteam.txt.gz"
EXPECTED_SHA256 = "606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669"
MAX_COMPRESSED = 100_000
SOURCE_SITE = "https://csr.lanl.gov/data/cyber1/"
MIRROR_CARD = "https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/blob/main/lanl-2015/redteam.txt.gz"


def fetch():
    req = urllib.request.Request(URL, headers={
        "User-Agent": "PREDICT-SHIELD-public-study-provenance/1"})
    with urllib.request.urlopen(req, timeout=30) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("Refusing insecure final download endpoint")
        raw = response.read(MAX_COMPRESSED + 1)
    if not raw or len(raw) > MAX_COMPRESSED:
        raise ValueError("Missing or unexpectedly large public red-team archive")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED_SHA256:
        raise ValueError("PUBLIC DATA INTEGRITY FAILURE: SHA256 differs from published mirror metadata")
    if raw[:2] != b"\x1f\x8b":
        raise ValueError("Invalid gzip signature")
    return raw, digest


def validate_shape(raw):
    # Do not log any individual label or timestamp; no holdout inspection.
    seen = set()
    rows = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as source:
        for line in source:
            if len(line) > 2048:
                raise ValueError("Abnormally long row")
            parts = line.decode("utf-8", "strict").strip().split(",")
            if len(parts) != 4 or not parts[0].isdigit() or not all(parts[1:]):
                raise ValueError("Malformed red-team event record")
            rows += 1
            seen.add(tuple(parts))
    if not rows:
        raise ValueError("No red-team events")
    return {"records": rows, "unique_records": len(seen), "columns": [
        "time", "user@domain", "source_computer", "destination_computer"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True)
    args = p.parse_args()
    output = Path(args.output)
    if output.exists():
        p.error("Refusing to overwrite evidence")
    raw, digest = fetch()
    schema = validate_shape(raw)
    report = {
        "schema": "predict-shield/public-data/lanl-source-feasibility/1",
        "phase": "DATA_SOURCE_PREFLIGHT_ONLY",
        "utc_observed_at": datetime.now(timezone.utc).isoformat(),
        "source_owner": "Los Alamos National Laboratory",
        "official_dataset_page": SOURCE_SITE,
        "retrieval_copy": URL,
        "third_party_mirror_metadata": MIRROR_CARD,
        "mirror_sha256": digest,
        "mirror_bytes": len(raw),
        "redteam_schema": schema,
        "model_trained": False,
        "auth_log_downloaded": False,
        "attack_detection_scored": False,
        "heldout_outcomes_inspected": False,
        "safety_caveat": "Mirror hash match is not verification against original LANL bytes without independently published official digest",
        "label_limitation": "Red-team events are documented positives; other events are unlabeled, NOT adjudicated benign",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"LANL public source FEASIBILITY PASS: {len(raw)} compressed bytes and {schema['records']} labeled rows. No model scoring.")


if __name__ == "__main__":
    main()
