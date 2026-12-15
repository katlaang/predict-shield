"""Independent oracle: ESBMC bounded model checking with incremental unwinding.

Two runs per program:
  A  --force-malloc-success   memory-safety flaws that occur even when every allocation succeeds
  B  default                  adds flaws reachable only when an allocation fails (unchecked allocation)

A program is FLAWED if run A returns a counterexample for a memory-safety property located in the
program, SAFE if run A completes with the forward condition proving that all states were explored,
and UNDECIDED otherwise. SAFE is a proof for the default ESBMC properties (bounds, pointer safety,
division by zero) given ESBMC's C library models.

  python oracle.py --esbmc PATH --src-dir DIR --names FILE --out OUT.jsonl [--shard i --nshards n]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

from common import MEM, esbmc_category

FLAGS = ["--incremental-bmc", "--max-k-step", "30", "--multi-property", "--timeout", "40"]
WALL = 55

_BODILESS = re.compile(r"WARNING: no body for function (\S+)")
_STATE = re.compile(r"^State \d+ file (\S+) line (\d+) ")
_PROP = re.compile(r"^\s*file (\S+) line (\d+) column \d+ function (\S+)")


def parse(output: str, program: str) -> dict:
    if "Solution found by the forward condition" in output and "VERIFICATION SUCCESSFUL" in output:
        status = "PROVED"
    elif "VERIFICATION FAILED" in output:
        status = "FAILED"
    elif "Timed out" in output:
        status = "TIMEOUT"
    elif "VERIFICATION UNKNOWN" in output:
        status = "UNKNOWN"
    elif "ERROR" in output:
        status = "ERROR"
    else:
        status = "NONE"
    bodiless = sorted(set(_BODILESS.findall(output)))
    violations = []
    seen = set()
    for block in output.split("[Counterexample]")[1:]:
        lines = block.splitlines()
        last_prog_state = None
        for i, ln in enumerate(lines):
            m = _STATE.match(ln)
            if m and m.group(1) == program:
                last_prog_state = int(m.group(2))
            if ln.startswith("Violated property:"):
                pm = _PROP.match(lines[i + 1]) if i + 1 < len(lines) else None
                desc = lines[i + 2].strip() if i + 2 < len(lines) else ""
                if not pm:
                    break
                f, line, func = pm.group(1), int(pm.group(2)), pm.group(3)
                in_prog = f == program
                site = line if in_prog else last_prog_state
                rec = {
                    "line": site,
                    "category": esbmc_category(desc),
                    "description": desc,
                    "reported_file": f,
                    "reported_function": func,
                    "via_library": not in_prog,
                }
                key = (rec["line"], rec["category"], desc, f)
                if key not in seen:
                    seen.add(key)
                    violations.append(rec)
                break
    return {"status": status, "bodiless": bodiless, "violations": violations}


def run_one(esbmc: str, path: Path, extra: list[str]) -> dict:
    t0 = time.monotonic()
    try:
        p = subprocess.run([esbmc, str(path), *FLAGS, *extra], capture_output=True, text=True,
                           timeout=WALL, errors="replace")
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        out = "Timed out"
    r = parse(out, path.name)
    r["seconds"] = round(time.monotonic() - t0, 2)
    return r


def label(a: dict, b: dict | None) -> str:
    mem_located = [v for v in a["violations"] if v["category"] in MEM and v["line"] is not None]
    if a["status"] == "FAILED" and mem_located:
        return "FLAWED"
    if a["status"] == "PROVED":
        return "SAFE"
    return "UNDECIDED"


def unchecked_allocation_sites(a: dict, b: dict) -> list[int]:
    """NULL dereference sites present when allocation may fail (run B) and absent from run A."""
    a_sites = {v["line"] for v in a["violations"] if v["category"] in MEM}
    return sorted({v["line"] for v in b["violations"]
                   if v["category"] == "NULL" and v["line"] is not None and v["line"] not in a_sites})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--esbmc", required=True)
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--names", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--nshards", type=int, default=1)
    ap.add_argument("--run-b", choices=["all", "flawed-or-safe", "none"], default="flawed-or-safe")
    args = ap.parse_args()
    names = [n.strip() for n in Path(args.names).read_text().splitlines() if n.strip()]
    names = names[args.shard::args.nshards]
    with open(args.out, "w") as fp:
        for n in names:
            path = Path(args.src_dir) / n
            a = run_one(args.esbmc, path, ["--force-malloc-success"])
            lab = label(a, None)
            b = None
            if args.run_b == "all" or (args.run_b == "flawed-or-safe" and lab != "UNDECIDED"):
                b = run_one(args.esbmc, path, [])
            rec = {"name": n, "label": lab, "A": a, "B": b,
                   "alloc_sites": unchecked_allocation_sites(a, b) if b else None}
            fp.write(json.dumps(rec) + "\n")
            fp.flush()


if __name__ == "__main__":
    main()
