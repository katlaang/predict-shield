"""Rebuild observations from the eight authorized Stage 6C artifact ZIPs."""
import argparse
import hashlib
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def extract(directory):
    manifest = json.loads((HERE / "source-manifest.json").read_text())
    rows = []
    for name, digest in sorted(manifest["sha256"].items()):
        path = directory / (name + ".zip")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("Artifact digest mismatch: " + name)
        with zipfile.ZipFile(path) as archive:
            for entry in archive.namelist():
                if entry.endswith(".jsonl"):
                    rows.extend(json.loads(line) for line in archive.read(entry).splitlines() if line)
    index = {(r["configuration_id"], r["repeat"], r["response_policy"]): r for r in rows}
    if len(index) != len(rows) or len(rows) != 128:
        raise ValueError("Incomplete or duplicate campaign")

    def output(row):
        if row["untampered_group"] == "tanks":
            return row["oracle_truth"]["discharged"] + row["oracle_truth"]["delivered"]
        if row["untampered_group"] == "cranes":
            return row["outcome"]["crane_lifts"]
        raise ValueError("Unknown output unit")

    observations = []
    for cid, rep in sorted({(r["configuration_id"], r["repeat"]) for r in rows}):
        control, scoped, unscoped = [
            index[cid, rep, policy] for policy in (
                "monitor_only", "isolate_and_restart_scoped", "isolate_and_restart")]
        if not scoped["granted_target_identification"] or scoped["scope_target"] != scoped["tamper_target"]:
            raise ValueError("Expected fixture-supplied correct target")
        if len({r["untampered_group"] for r in (control, scoped, unscoped)}) != 1 or output(control) <= 0:
            raise ValueError("Invalid matched control")
        observations.append({
            "configuration_id": cid, "repeat": rep, "supplied_target": scoped["scope_target"],
            "cargo_level": scoped["cargo_level"], "service": scoped["untampered_group"],
            "control_output": output(control),
            "actions": {name: {"output": output(row), "clean": bool(
                row["outcome"]["contained"] and row["outcome"]["envelope_ok"])}
                for name, row in (("scoped", scoped), ("unscoped", unscoped))}})
    return json.dumps(observations, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(extract(args.directory))
