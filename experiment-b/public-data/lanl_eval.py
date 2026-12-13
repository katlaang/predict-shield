"""Evaluation for the LANL contextual detection study. See PROTOCOL_PUBLIC_CONTEXT_LANL_DARPA_2026_12_13.md.

Unit: a user-day. A user-day is positive if the red-team file lists that user on that day.
Alert budget: each method flags its top K user-days per day (ties broken by a fixed hash).
Recall: flagged positive user-days divided by all positive user-days in the window.

Methods
  M0  rule          new (user, destination) edges that day; ties by new (source, destination), then new (user, source)
  M1  request-only  highest rarity of (auth type, logon type, orientation, outcome) that day
  M2  volume ML     Isolation Forest on volume features only
  M3  contextual ML Isolation Forest on volume, novelty, request-rarity and own-history features

  python lanl_eval.py dev   --features F --redteam R   (fit days 3-9, evaluate days 10-12; labels <= day 12 only)
  python lanl_eval.py test  --features F --redteam R   (fit days 3-12, evaluate days 13-30)
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

K_PRIMARY = 10
K_SECONDARY = (1, 5, 25, 50)
SEED = 20261213
BOOT = 10_000
BOOT_SEED = 2026121302
VOLUME = ["n_events", "n_fail", "n_dst", "n_src", "n_auth_types", "n_logon_types", "frac_offhours"]
CONTEXT = VOLUME + ["new_user_dst", "new_user_src", "new_src_dst", "max_rarity", "days_active_before",
                    "dst_ratio_hist"]
LOG_COLS = {"n_events", "n_fail", "n_dst", "n_src", "new_user_dst", "new_user_src", "new_src_dst",
            "days_active_before"}
WINDOWS = {"dev": {"fit": (3, 9), "eval": (10, 12), "label_max": 12},
           "test": {"fit": (3, 12), "eval": (13, 30), "label_max": 30}}
METHODS = ("M0", "M1", "M2", "M3")


def load_labels(path: str, max_day: int) -> pd.DataFrame:
    rows = []
    with gzip.open(path, "rt") as fp:
        for line in fp:
            t, user, src, dst = line.strip().split(",")
            d = (int(t) - 1) // 86400 + 1
            if d <= max_day:
                rows.append((d, user))
    df = pd.DataFrame(rows, columns=["day", "user"])
    return df.groupby(["day", "user"]).size().rename("events").reset_index()


def matrix(df: pd.DataFrame, cols) -> np.ndarray:
    x = df[cols].astype(float).copy()
    for c in cols:
        if c in LOG_COLS:
            x[c] = np.log1p(x[c])
    return x.to_numpy()


def tiebreak(df: pd.DataFrame) -> np.ndarray:
    return np.array([int(hashlib.sha256(f"{d}:{u}".encode()).hexdigest()[:12], 16)
                     for d, u in zip(df["day"], df["user"])], dtype=np.int64)


def scores(fit: pd.DataFrame, ev: pd.DataFrame) -> dict[str, np.ndarray]:
    out = {
        "M0": (ev["new_user_dst"] * 1e6 + ev["new_src_dst"] * 1e3 + ev["new_user_src"]).to_numpy(float),
        "M1": ev["max_rarity"].to_numpy(float),
    }
    for name, cols in (("M2", VOLUME), ("M3", CONTEXT)):
        m = IsolationForest(n_estimators=300, max_samples=256, random_state=SEED, n_jobs=1)
        m.fit(matrix(fit, cols))
        out[name] = -m.score_samples(matrix(ev, cols))
    return out


def flag_top_k(ev: pd.DataFrame, score: np.ndarray, k: int) -> np.ndarray:
    tb = tiebreak(ev)
    flagged = np.zeros(len(ev), bool)
    for d in np.unique(ev["day"]):
        idx = np.where(ev["day"].to_numpy() == d)[0]
        order = np.lexsort((tb[idx], -score[idx]))
        flagged[idx[order[:k]]] = True
    return flagged


def recall_table(pos: pd.DataFrame, ev: pd.DataFrame, flags: dict[str, np.ndarray]) -> pd.DataFrame:
    key = ev[["day", "user"]].copy()
    for m, f in flags.items():
        key[m] = f
    t = pos.merge(key, on=["day", "user"], how="left")
    t["matched"] = t[METHODS[0]].notna()
    for m in flags:
        t[m] = t[m].fillna(False).astype(bool)
    return t


def cluster_boot(t: pd.DataFrame, a: str, b: str, seed=BOOT_SEED, boot=BOOT) -> np.ndarray:
    users = t["user"].unique()
    per = {u: (t.loc[t.user == u, a].sum(), t.loc[t.user == u, b].sum(), (t.user == u).sum()) for u in users}
    arr = np.array([per[u] for u in users], float)
    rng = np.random.default_rng(seed)
    out = np.empty(boot)
    for i in range(boot):
        s = arr[rng.integers(0, len(arr), len(arr))].sum(axis=0)
        out[i] = (s[0] - s[1]) / s[2]
    return out


def run(mode: str, features: str, redteam: str) -> dict:
    w = WINDOWS[mode]
    feats = pd.read_csv(features)
    fit = feats[(feats.day >= w["fit"][0]) & (feats.day <= w["fit"][1])].reset_index(drop=True)
    ev = feats[(feats.day >= w["eval"][0]) & (feats.day <= w["eval"][1])].reset_index(drop=True)
    labels = load_labels(redteam, w["label_max"])
    pos = labels[(labels.day >= w["eval"][0]) & (labels.day <= w["eval"][1])].reset_index(drop=True)
    sc = scores(fit, ev)
    res = {"mode": mode, "fit_days": w["fit"], "eval_days": w["eval"], "fit_rows": len(fit), "eval_rows": len(ev),
           "positive_user_days": int(len(pos)), "positive_events": int(pos["events"].sum()),
           "positive_users": int(pos["user"].nunique()),
           "positive_user_days_by_day": {int(d): int(c) for d, c in pos.groupby("day").size().items()},
           "recall": {}}
    tables = {}
    for k in (K_PRIMARY,) + K_SECONDARY:
        flags = {m: flag_top_k(ev, sc[m], k) for m in METHODS}
        t = recall_table(pos, ev, flags)
        tables[k] = t
        res["recall"][k] = {m: {"user_days": round(float(t[m].mean()), 4) if len(t) else None,
                                "events": round(float((t[m] * t["events"]).sum() / t["events"].sum()), 4) if len(t) else None}
                            for m in METHODS}
    t = tables[K_PRIMARY]
    res["unmatched_positive_user_days"] = int((~t["matched"]).sum())
    res["alert_share_on_labelled_red_team"] = {m: round(float(t[m].sum()) / (K_PRIMARY * ev["day"].nunique()), 4)
                                               for m in METHODS}
    if mode == "test" and len(t):
        res["hypotheses"] = {}
        for h, (a, b) in {"H1": ("M3", "M0"), "H2": ("M3", "M2"), "H3": ("M3", "M1")}.items():
            d = cluster_boot(t, a, b)
            est = float(t[a].mean() - t[b].mean())
            lo = float(np.quantile(d, 0.05))
            res["hypotheses"][h] = {"compare": f"{a} minus {b}", "estimate": round(est, 4),
                                    "one_sided_95_lower": round(lo, 4), "supported": lo > 0}
        res["per_day_primary"] = {int(d): {m: int(g[m].sum()) for m in METHODS} | {"positives": int(len(g))}
                                  for d, g in t.groupby("day")}
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["dev", "test"])
    ap.add_argument("--features", required=True)
    ap.add_argument("--redteam", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    res = run(a.mode, a.features, a.redteam)
    with open(a.out, "w") as fp:
        json.dump(res, fp, indent=1, default=str)
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
