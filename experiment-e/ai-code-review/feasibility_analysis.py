"""Feasibility details for the excluded bucket: oracle outcomes, library functions ESBMC has no body
for, violation types, timings and reviewer replies. Prints JSON; tests no hypothesis.

  python feasibility_analysis.py --dir DIR
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import statistics

from common import eligible


def jl(pattern):
    out = []
    for f in sorted(glob.glob(pattern)):
        out += [json.loads(l) for l in open(f) if l.strip()]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--reviewer-glob", default="reviewer-[0-9]*.jsonl")
    a = ap.parse_args()
    O = jl(os.path.join(a.dir, "oracle-*.jsonl"))
    S = {r["name"]: r for r in jl(os.path.join(a.dir, "static-*.jsonl"))}
    R = {r["name"]: r for r in jl(os.path.join(a.dir, a.reviewer_glob))}
    rep = {"programs": len(O)}
    rep["labels"] = collections.Counter(o["label"] for o in O)
    rep["labels_eligible"] = collections.Counter(o["label"] for o in O if eligible(o))
    rep["eligible_share"] = round(sum(eligible(o) for o in O) / max(1, len(O)), 3)
    rep["status_A"] = collections.Counter(o["A"]["status"] for o in O)
    rep["status_B"] = collections.Counter(o["B"]["status"] for o in O if o["B"])
    rep["bodiless_top"] = collections.Counter(b for o in O for b in o["A"]["bodiless"]).most_common(40)
    for lab in ("FLAWED", "SAFE", "UNDECIDED"):
        grp = [o for o in O if o["label"] == lab]
        rep[f"{lab}_with_bodiless"] = sum(bool(o["A"]["bodiless"]) for o in grp)
    fl = [o for o in O if o["label"] == "FLAWED"]
    rep["flawed_violation_types"] = collections.Counter(
        f'{v["category"]}|{v["description"][:50]}|lib={v["via_library"]}|located={v["line"] is not None}'
        for o in fl for v in o["A"]["violations"]).most_common(30)
    # Flawed programs whose only located memory-safety violations are invalid-pointer reports
    # while ESBMC lacked a body for some called function (candidate modelling artifacts).
    sus = []
    for o in fl:
        mem = [v for v in o["A"]["violations"] if v["category"] in ("BND", "NULL", "PTR") and v["line"] is not None]
        if o["A"]["bodiless"] and mem and all("invalid pointer" in v["description"] for v in mem):
            sus.append({"name": o["name"], "bodiless": o["A"]["bodiless"], "lines": sorted({v["line"] for v in mem})})
    rep["flawed_only_invalid_pointer_with_bodiless"] = len(sus)
    rep["examples_only_invalid_pointer_with_bodiless"] = sus[:12]
    rep["alloc_sites_programs"] = sum(1 for o in O if o.get("alloc_sites"))
    rep["seconds_A_mean"] = round(statistics.mean(o["A"]["seconds"] for o in O), 1)
    rep["seconds_B_mean"] = round(statistics.mean(o["B"]["seconds"] for o in O if o["B"]), 1)
    rep["by_generator"] = {}
    for o in O:
        g = o["name"].rsplit("-", 1)[0]
        rep["by_generator"].setdefault(g, collections.Counter())[o["label"]] += 1
    tool_counts = collections.defaultdict(collections.Counter)
    unmapped = collections.defaultdict(collections.Counter)
    for r in S.values():
        for t, v in r["tools"].items():
            for f in v["findings"]:
                tool_counts[t][f["category"]] += 1
                if f["category"] == "OTHER":
                    unmapped[t][f["rule"]] += 1
    rep["static_category_counts"] = tool_counts
    rep["static_other_rules_top"] = {t: c.most_common(12) for t, c in unmapped.items()}
    rep["static_errors"] = collections.Counter(t for r in S.values() for t, v in r["tools"].items() if v.get("error"))
    rv = [r["reviewer"] for r in R.values()]
    toks = [r.get("prompt_tokens") for r in rv if r.get("prompt_tokens")]
    outs = [r.get("output_tokens") for r in rv if r.get("output_tokens")]
    rep["reviewer_prompt_tokens"] = {"mean": round(statistics.mean(toks)), "min": min(toks), "max": max(toks)} if toks else None
    rep["reviewer_output_tokens"] = {"mean": round(statistics.mean(outs)), "max": max(outs)} if outs else None
    rep["reviewer_n"] = len(rv)
    rep["reviewer_parsed"] = sum(r["parsed"] for r in rv)
    rep["reviewer_errors"] = [r["error"] for r in rv if r.get("error")][:5]
    secs = [r["seconds"] for r in rv if r.get("seconds")]
    rep["reviewer_seconds"] = {"mean": round(statistics.mean(secs), 1), "max": max(secs)} if secs else None
    rep["reviewer_category_counts"] = collections.Counter(f["category"] for r in rv for f in r["findings"])
    rep["reviewer_findings_per_program"] = round(sum(len(r["findings"]) for r in rv) / max(1, len(rv)), 2)
    rep["reviewer_empty_share"] = round(sum(1 for r in rv if not r["findings"]) / max(1, len(rv)), 3)
    rep["reviewer_examples"] = [r["raw"][:400] for r in rv[:3]]
    print(json.dumps(rep, indent=1, default=dict))


if __name__ == "__main__":
    main()
