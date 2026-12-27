"""Write the ordered program list for one split: per generating model, positions [start, start+per_model).

  python make_names.py --src-dir DIR --split feasibility --seed S --start 0 --per-model 30 --out names.txt
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from common import sampling_order, take
from reviewer import MAX_CHARS


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--split", required=True, choices=["feasibility", "calibration", "test"])
    ap.add_argument("--seed", required=True)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--per-model", type=int, required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    names = [n for n in os.listdir(args.src_dir) if n.endswith(".c")]
    # Size rule, fixed before sampling: programs longer than the reviewer's input limit are not eligible.
    names = [n for n in names if (Path(args.src_dir) / n).stat().st_size <= MAX_CHARS]
    order = sampling_order(names, args.split, args.seed)
    picked = take(order, args.start, args.per_model)
    Path(args.out).write_text("\n".join(picked) + "\n")
    print(len(picked), "programs")


if __name__ == "__main__":
    main()
