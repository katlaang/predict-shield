"""List the programs that enter scoring: labelled FLAWED or SAFE by the oracle, and eligible.

  python scored_names.py --oracle-dir DIR --out scored.txt
"""
from __future__ import annotations

import argparse
import glob
import json
import os

from common import eligible


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle-dir", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    recs = [json.loads(l) for f in sorted(glob.glob(os.path.join(a.oracle_dir, "oracle-*.jsonl")))
            for l in open(f) if l.strip()]
    names = sorted(r["name"] for r in recs if r["label"] in ("FLAWED", "SAFE") and eligible(r))
    open(a.out, "w").write("\n".join(names) + "\n")
    print(len(recs), "labelled programs read;", len(names), "scored")


if __name__ == "__main__":
    main()
