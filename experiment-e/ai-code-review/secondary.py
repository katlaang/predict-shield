"""Pre-specified secondary analyses for the scored test (descriptive; no hypothesis tests).

  1. Every configuration's site recall and false-alarm rate (all five static tools, their union,
     the reviewer).
  2. Site recall by flaw category (BND, NULL, PTR).
  3. Site recall and false-alarm rate by generating model.
  4. Unchecked allocations: share of run-B-only NULL dereference sites detected by a finding of
     category ALLOC or NULL within the line window.
  5. Reviewer parse rate and run time.

  python secondary.py --oracle O --static S --reviewer R --selection selection.json
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

from common import LINE_WINDOW, MEM, eligible, gen_model
from evaluate import CANDIDATES, config_findings, load_jsonl, point, scored_findings, sites, neutral_lines, tables


def by_category(oracle, static, review, configs):
    out = {c: {} for c in configs}
    for cat in MEM:
        tot = {c: [0, 0] for c in configs}
        for name, o in oracle.items():
            if o["label"] != "FLAWED" or not eligible(o) or name not in static or name not in review:
                continue
            cat_sites = sorted({v["line"] for v in o["A"]["violations"] if v["category"] == cat and v["line"] is not None})
            all_sites, neutral = sites(o), neutral_lines(o)
            for c in configs:
                fs = scored_findings(config_findings(static[name], review.get(name), c), all_sites, neutral)
                tot[c][0] += sum(1 for s in cat_sites if any(abs(f["line"] - s) <= LINE_WINDOW for f in fs))
                tot[c][1] += len(cat_sites)
        for c in configs:
            out[c][cat] = {"detected": tot[c][0], "sites": tot[c][1]}
    return out


def by_generator(oracle, static, review, configs):
    out = {}
    gens = sorted({gen_model(n) for n in oracle})
    for g in gens:
        sub = {n: o for n, o in oracle.items() if gen_model(n) == g}
        flawed, safe = tables(sub, static, review, configs)
        out[g] = {"flawed": len(flawed), "safe": len(safe),
                  **{c: dict(zip(("recall", "false_alarm"), map(lambda x: round(x, 4), point(flawed, safe, c))))
                     for c in configs}}
    return out


def unchecked_allocation(oracle, static, review, configs):
    out = {}
    for c in configs:
        det = tot = 0
        for name, o in oracle.items():
            if o["label"] not in ("FLAWED", "SAFE") or not eligible(o) or name not in static or name not in review:
                continue
            fs = [f for f in config_findings(static[name], review.get(name), c) if f["category"] in ("ALLOC", "NULL")]
            for s in o.get("alloc_sites") or []:
                tot += 1
                det += any(abs(f["line"] - s) <= LINE_WINDOW for f in fs)
        out[c] = {"detected": det, "sites": tot, "recall": round(det / tot, 4) if tot else None}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--static", required=True)
    ap.add_argument("--reviewer", required=True)
    ap.add_argument("--selection", required=True)
    a = ap.parse_args()
    oracle, static, review = load_jsonl(a.oracle), load_jsonl(a.static), load_jsonl(a.reviewer)
    configs = list(CANDIDATES) + ["reviewer"]
    flawed, safe = tables(oracle, static, review, configs)
    rep = {"all_configurations": {c: dict(zip(("recall", "false_alarm"), map(lambda x: round(x, 4), point(flawed, safe, c))))
                                  for c in configs},
           "by_category": by_category(oracle, static, review, configs),
           "by_generator": by_generator(oracle, static, review, configs),
           "unchecked_allocation": unchecked_allocation(oracle, static, review, configs)}
    rv = [r["reviewer"] for r in review.values()]
    secs = [r["seconds"] for r in rv if r.get("seconds")]
    rep["reviewer"] = {"n": len(rv), "parse_rate": round(sum(r["parsed"] for r in rv) / max(1, len(rv)), 4),
                       "errors": sum(1 for r in rv if r.get("error")),
                       "seconds_mean": round(statistics.mean(secs), 1) if secs else None}
    rep["selection"] = json.loads(Path(a.selection).read_text())
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
