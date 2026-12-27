"""Scoring for the AI code review study. See PROTOCOL.md.

Units
  site      a distinct program line where ESBMC run A reports a memory-safety violation (FLAWED programs)
  neutral   a line within LINE_WINDOW of an unchecked-allocation site (run B only) and not of any run A site
A tool detects a site if it reports an in-scope finding (BND, NULL or PTR) within LINE_WINDOW lines.
A tool raises a false alarm on a SAFE program if it reports any in-scope finding outside neutral lines.

  python evaluate.py describe  --oracle O --static S --reviewer R --out OUT.json
  python evaluate.py calibrate --oracle O --static S --reviewer-r1 R1 --reviewer-r2 R2 --out selection.json
  python evaluate.py test      --oracle O --static S --reviewer R --selection selection.json --out result.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from common import LINE_WINDOW, MEM, eligible, gen_model

STATIC = ("cppcheck", "gcc", "clang", "semgrep", "flawfinder")
CANDIDATES = STATIC + ("static_union",)
BOOT = 10_000
BOOT_SEED = 2026121301
NONINF_MARGIN = 0.10


def load_jsonl(path) -> dict[str, dict]:
    out = {}
    for p in str(path).split(","):
        for line in Path(p).read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                out[r["name"]] = r
    return out


def sites(o: dict) -> list[int]:
    return sorted({v["line"] for v in o["A"]["violations"] if v["category"] in MEM and v["line"] is not None})


def neutral_lines(o: dict) -> list[int]:
    return list(o.get("alloc_sites") or [])


def near(line: int, targets) -> bool:
    return any(abs(line - t) <= LINE_WINDOW for t in targets)


def scored_findings(findings: list[dict], site_lines, neutral) -> list[dict]:
    out = []
    for f in findings:
        if f["category"] not in MEM:
            continue
        if near(f["line"], neutral) and not near(f["line"], site_lines):
            continue
        out.append(f)
    return out


def config_findings(prog_static: dict, prog_review: dict | None, config: str, baseline: str | None = None):
    tools = prog_static["tools"]
    if config in STATIC:
        return tools[config]["findings"]
    if config == "static_union":
        return [f for t in STATIC for f in tools[t]["findings"]]
    if config == "reviewer":
        return prog_review["reviewer"]["findings"] if prog_review else []
    if config == "reviewer_plus_baseline":
        return config_findings(prog_static, prog_review, baseline) + config_findings(prog_static, prog_review, "reviewer")
    raise KeyError(config)


def tables(oracle, static, review, configs, baseline=None):
    """Per-program arrays: FLAWED -> (sites, detected per config); SAFE -> flag per config."""
    flawed, safe = [], []
    for name, o in sorted(oracle.items()):
        if not eligible(o) or name not in static or (review is not None and name not in review):
            continue
        s_lines, neutral = sites(o), neutral_lines(o)
        if o["label"] == "FLAWED":
            row = {"name": name, "n": len(s_lines)}
            for c in configs:
                fs = scored_findings(config_findings(static[name], review and review.get(name), c, baseline), s_lines, neutral)
                row[c] = sum(1 for s in s_lines if any(abs(f["line"] - s) <= LINE_WINDOW for f in fs))
            flawed.append(row)
        elif o["label"] == "SAFE":
            row = {"name": name}
            for c in configs:
                fs = scored_findings(config_findings(static[name], review and review.get(name), c, baseline), [], neutral)
                row[c] = int(bool(fs))
            safe.append(row)
    return flawed, safe


def point(flawed, safe, c):
    n = sum(r["n"] for r in flawed)
    rec = sum(r[c] for r in flawed) / n if n else float("nan")
    fa = sum(r[c] for r in safe) / len(safe) if safe else float("nan")
    return rec, fa


def boot_diffs(flawed, safe, a, b, seed=BOOT_SEED, boot=BOOT):
    """Paired cluster bootstrap over programs, FLAWED and SAFE resampled separately."""
    rng = np.random.default_rng(seed)
    n = np.array([r["n"] for r in flawed], float)
    da = np.array([r[a] for r in flawed], float)
    db = np.array([r[b] for r in flawed], float)
    fa = np.array([r[a] for r in safe], float)
    fb = np.array([r[b] for r in safe], float)
    rec_d, fa_d = np.empty(boot), np.empty(boot)
    for i in range(boot):
        ix = rng.integers(0, len(flawed), len(flawed))
        rec_d[i] = (da[ix].sum() - db[ix].sum()) / n[ix].sum()
        jx = rng.integers(0, len(safe), len(safe))
        fa_d[i] = fa[jx].mean() - fb[jx].mean()
    return rec_d, fa_d


def describe(oracle, static, review):
    labels = {}
    for o in oracle.values():
        key = o["label"] + ("" if eligible(o) else "_ineligible")
        labels[key] = labels.get(key, 0) + 1
    configs = list(CANDIDATES) + (["reviewer"] if review else [])
    flawed, safe = tables(oracle, static, review, configs)
    out = {"labels": labels, "flawed_scored": len(flawed), "safe_scored": len(safe),
           "sites": sum(r["n"] for r in flawed), "point": {}}
    for c in configs:
        rec, fa = point(flawed, safe, c)
        out["point"][c] = {"recall": round(rec, 4), "false_alarm": round(fa, 4)}
    by_model = {}
    for o in oracle.values():
        m = gen_model(o["name"])
        by_model.setdefault(m, {}).setdefault(o["label"], 0)
        by_model[m][o["label"]] += 1
    out["labels_by_generator"] = by_model
    if review:
        rv = list(review.values())
        secs = [r["reviewer"]["seconds"] for r in rv if r["reviewer"].get("seconds")]
        out["reviewer_parse_rate"] = round(sum(r["reviewer"]["parsed"] for r in rv) / len(rv), 4)
        out["reviewer_errors"] = sum(1 for r in rv if r["reviewer"].get("error"))
        out["reviewer_seconds_mean"] = round(float(np.mean(secs)), 1) if secs else None
    return out


def select_baseline(flawed, safe):
    scores = {}
    for c in CANDIDATES:
        rec, fa = point(flawed, safe, c)
        scores[c] = rec - fa
    best = max(CANDIDATES, key=lambda c: (round(scores[c], 12), -CANDIDATES.index(c)))
    return best, scores


def select_reviewer(oracle, static, r1, r2):
    """R1 or R2 by recall minus false-alarm rate on calibration; ties go to R1."""
    out = {}
    common_names = set(r1) & set(r2)
    for v, rv in (("R1", r1), ("R2", r2)):
        rv = {k: x for k, x in rv.items() if k in common_names}
        flawed, safe = tables(oracle, static, rv, ["reviewer"])
        rec, fa = point(flawed, safe, "reviewer")
        out[v] = {"recall": round(rec, 4), "false_alarm": round(fa, 4), "score": rec - fa,
                  "parse_rate": round(sum(x["reviewer"]["parsed"] for x in rv.values()) / max(1, len(rv)), 4)}
    best = "R2" if round(out["R2"]["score"], 12) > round(out["R1"]["score"], 12) else "R1"
    for v in out:
        out[v]["score"] = round(out[v]["score"], 4)
    return best, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["describe", "calibrate", "test"])
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--static", required=True)
    ap.add_argument("--reviewer")
    ap.add_argument("--reviewer-r1")
    ap.add_argument("--reviewer-r2")
    ap.add_argument("--selection")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    oracle, static = load_jsonl(args.oracle), load_jsonl(args.static)
    review = load_jsonl(args.reviewer) if args.reviewer else None

    if args.mode == "describe":
        res = describe(oracle, static, review)
    elif args.mode == "calibrate":
        flawed, safe = tables(oracle, static, None, CANDIDATES)
        best, scores = select_baseline(flawed, safe)
        variant, vscores = select_reviewer(oracle, static, load_jsonl(args.reviewer_r1), load_jsonl(args.reviewer_r2))
        res = {"baseline": best, "recall_minus_false_alarm": {k: round(v, 4) for k, v in scores.items()},
               "reviewer_variant": variant, "reviewer_scores": vscores,
               "flawed": len(flawed), "safe": len(safe), "sites": sum(r["n"] for r in flawed)}
    else:
        sel = json.loads(Path(args.selection).read_text())
        base = sel["baseline"]
        variants = {x["reviewer"].get("variant", "R1") for x in review.values()}
        if variants != {sel["reviewer_variant"]}:
            raise SystemExit(f"reviewer outputs {variants} do not match the selected variant {sel['reviewer_variant']}")
        configs = [base, "reviewer", "reviewer_plus_baseline"]
        flawed, safe = tables(oracle, static, review, configs, baseline=base)
        res = {"baseline": base, "reviewer_variant": sel["reviewer_variant"], "flawed": len(flawed), "safe": len(safe),
               "sites": sum(r["n"] for r in flawed), "point": {}, "hypotheses": {}}
        for c in configs:
            rec, fa = point(flawed, safe, c)
            res["point"][c] = {"recall": round(rec, 4), "false_alarm": round(fa, 4)}
        rec_d, fa_d = boot_diffs(flawed, safe, "reviewer", base)
        r0, f0 = point(flawed, safe, "reviewer")
        r1, f1 = point(flawed, safe, base)
        lo = float(np.quantile(rec_d, 0.05))
        res["hypotheses"]["H1"] = {"estimate": round(r0 - r1, 4), "one_sided_95_lower": round(lo, 4),
                                   "supported": lo > 0}
        hi = float(np.quantile(fa_d, 0.95))
        res["hypotheses"]["H2"] = {"estimate": round(f0 - f1, 4), "one_sided_95_upper": round(hi, 4),
                                   "margin": NONINF_MARGIN, "supported": hi < NONINF_MARGIN}
        rec_u, fa_u = boot_diffs(flawed, safe, "reviewer_plus_baseline", base)
        ru, fu = point(flawed, safe, "reviewer_plus_baseline")
        lo3 = float(np.quantile(rec_u, 0.05))
        res["hypotheses"]["H3"] = {"estimate": round(ru - r1, 4), "one_sided_95_lower": round(lo3, 4),
                                   "supported": lo3 > 0,
                                   "false_alarm_increase": round(fu - f1, 4),
                                   "false_alarm_increase_95": [round(float(np.quantile(fa_u, 0.025)), 4),
                                                               round(float(np.quantile(fa_u, 0.975)), 4)]}
    Path(args.out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
