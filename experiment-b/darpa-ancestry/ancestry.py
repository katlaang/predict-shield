"""Exploratory process-link ablation on the pinned DARPA E3 tables."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import json
import platform
import sklearn
from pathlib import Path
import sys

import duckdb
import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "darpa-external"))
from evaluate import HOUR, LOCAL, digest, labels

DAY = 24 * HOUR
# Link direction is the processed event's source -> destination for fork/clone.
# A marker is an execute, connect or unlink event, not a malicious label.


class Links:
    def __init__(self, rows):
        self.edges = defaultdict(list)
        for parent, child, time, marker in rows:
            self.edges[child].append((time, parent, bool(marker)))
        self.times = {}
        for child, edges in self.edges.items():
            edges.sort()
            self.times[child] = [e[0] for e in edges]

    def features(self, node, cutoff):
        """Only links strictly before cutoff, following decreasing timestamps."""
        limit = cutoff
        seen = {node}
        markers = []
        for _ in range(3):
            index = bisect_left(self.times.get(node, ()), limit) - 1
            if index < 0:
                break
            time, parent, marker = self.edges[node][index]
            if time < cutoff - DAY or parent in seen:
                break
            markers.append(marker)
            seen.add(parent)
            node, limit = parent, time
        return [float(len(markers) >= 1), float(markers[0]) if markers else 0.0,
                float(any(markers[1:])), float(len(markers))]


def evaluate(data, name, boundary="hour-end", audit=False):
    paths = [data / f"{name}_E3_event_table.parquet",
             data / f"{name}_E3_process_node_table.parquet",
             data / f"{name.lower()}_labels.csv"]
    con = duckdb.connect()
    con.execute("SET threads=4")
    con.execute("SET memory_limit='2GB'")
    con.read_parquet(str(paths[0])).create_view("events")
    con.read_parquet(str(paths[1])).create_view("nodes")
    lo, hi = con.execute("SELECT min(timestamp_rec),max(timestamp_rec) FROM events").fetchone()
    start, end = lo // HOUR, hi // HOUR
    cut = start + max(1, (end - start + 1) // 4)
    con.execute("""
      CREATE TEMP TABLE links AS
      SELECT e.src_index_id AS parent, e.dst_index_id AS child, min(e.timestamp_rec) AS t
      FROM events e JOIN nodes a ON a.index_id=e.src_index_id
      JOIN nodes b ON b.index_id=e.dst_index_id
      WHERE e.operation IN ('EVENT_FORK','EVENT_CLONE') AND e.src_index_id<>e.dst_index_id
      GROUP BY 1,2
    """)
    # ASOF finds the most recent marker strictly before the link.
    rows = con.execute(f"""
      WITH markers AS (
        SELECT src_index_id AS s, timestamp_rec AS t FROM events
        WHERE operation IN ('EVENT_EXECUTE','EVENT_CONNECT','EVENT_UNLINK')
      )
      SELECT l.parent,l.child,l.t,coalesce(l.t-m.t <= {DAY},false)
      FROM links l ASOF LEFT JOIN markers m ON l.parent=m.s AND l.t>m.t
    """).fetchall()
    graph = Links(rows)
    del rows
    con.execute(f"""
      CREATE TEMP TABLE local AS
      SELECT e.src_index_id AS src, lower(n.node_uuid) AS uuid,
       e.timestamp_rec // {HOUR} AS hr, count(*) AS n,
       count(DISTINCT dst_index_id) AS dest, count(DISTINCT operation) AS ops,
       count(*) FILTER (WHERE operation='EVENT_EXECUTE') AS exe,
       count(*) FILTER (WHERE operation IN ('EVENT_WRITE','EVENT_WRITE_SOCKET_PARAMS')) AS wr,
       count(*) FILTER (WHERE operation='EVENT_CONNECT') AS conn,
       count(*) FILTER (WHERE operation='EVENT_UNLINK') AS unl
      FROM events e JOIN nodes n ON e.src_index_id=n.index_id
      WHERE e.timestamp_rec IS NOT NULL GROUP BY 1,2,3
    """)
    frame = con.execute("""
      SELECT src,uuid,hr,ln(1+n),ln(1+dest),ln(1+ops),ln(1+exe),
        ln(1+wr),ln(1+conn),ln(1+unl) FROM local ORDER BY hr,src
    """).fetchall()
    con.close()
    if not frame:
        raise ValueError("No candidates")
    src = np.array([r[0] for r in frame], dtype=np.int64)
    uuid = np.array([r[1] for r in frame], dtype=str)
    hr = np.array([r[2] for r in frame], dtype=np.int64)
    local = np.array([r[3:] for r in frame], dtype=float)
    if boundary not in ("hour-start", "hour-end"):
        raise ValueError("Unknown context boundary")
    context = np.array([graph.features(int(s), (int(h)+(boundary == "hour-end"))*HOUR)
                        for s,h in zip(src,hr)])
    # Each configuration uses the same rows and training sample.
    # Match the previous adapter's feature definitions for local counts.
    train_idx = np.flatnonzero(hr < cut)
    test_idx = np.flatnonzero(hr >= cut)
    if not len(train_idx) or not len(test_idx):
        raise ValueError("Empty chronological split")
    if len(train_idx) > 100000:
        train_idx = np.random.RandomState(42).choice(train_idx, 100000, replace=False)
    xt = local[test_idx]
    scores = {"rule":3*xt[:,3]+2*xt[:,4]+2*xt[:,5]+2*xt[:,6]+xt[:,1]}
    matrices = {
        "local_iforest":local,
        "one_hop_iforest":np.column_stack([local,context[:,:2]]),
        "three_hop_iforest":np.column_stack([local,context]),
    }
    for key, matrix in matrices.items():
        model = IsolationForest(n_estimators=100,max_samples=256,random_state=42,n_jobs=4)
        model.fit(matrix[train_idx])
        scores[key] = -model.score_samples(matrix[test_idx])
    positive = labels(paths[2])
    ids = uuid[test_idx]
    eligible = set(ids) & positive
    hours, sources = hr[test_idx], src[test_idx]
    diagnostics = None
    if audit:
        from sklearn.metrics import roc_auc_score
        y = np.array([u in positive for u in ids])
        train_labels = np.array([u in positive for u in uuid[train_idx]])
        diagnostics = {
            "status": "post_hoc_exploratory",
            "train_labeled_windows": int(train_labels.sum()),
            "test_labeled_windows": int(y.sum()),
            "parent_marker_fraction_labeled": float(context[test_idx,1][y].mean()) if y.any() else None,
            "parent_marker_fraction_unknown": float(context[test_idx,1][~y].mean()) if (~y).any() else None,
            "methods": {},
        }
        # Diagnostic only. The boost was chosen after inspecting this dataset.
        scores["marker_boosted_rule_diagnostic"] = scores["rule"] + 100*context[test_idx,1]
    results = {}
    for key, score in scores.items():
        order = np.lexsort((sources,-score,hours))
        ordered_hours = hours[order]
        starts = np.r_[True, ordered_hours[1:] != ordered_hours[:-1]]
        offsets = np.maximum.accumulate(np.where(starts,np.arange(len(order)),0))
        selected = order[(np.arange(len(order))-offsets)<10]
        hits = set(ids[selected]) & positive
        if audit:
            diagnostics["methods"][key] = {
                "window_label_proxy_auc": float(roc_auc_score(y, score)) if y.any() and (~y).any() else None,
                "selected_labeled_windows": int(y[selected].sum()),
                "selected_distinct_processes": len(set(ids[selected])),
                "selected_distinct_labeled_processes": len(hits),
            }
        results[key] = {"reviewed_windows":len(selected),"labeled_processes_hit":len(hits),
                         "coverage":len(hits)/len(eligible) if eligible else None}
    result = {"dataset":name, "input_sha256":{p.name:digest(p) for p in paths},
            "context_boundary":boundary,
            "versions":{"python":platform.python_version(),"duckdb":duckdb.__version__,
                        "numpy":np.__version__,"scikit_learn":sklearn.__version__},
            "test_start_ns":cut*HOUR, "train_windows":len(train_idx),
            "test_windows":len(test_idx), "eligible_labeled_processes":len(eligible),
            "process_links":sum(len(v) for v in graph.edges.values()),
            "test_windows_with_parent":int(context[test_idx,0].sum()),
            "test_windows_with_parent_marker":int(context[test_idx,1].sum()),
            "labeled_test_windows":int(sum(u in positive for u in ids)),
            "labeled_test_windows_with_parent":int(sum(u in positive and bool(v)
                for u,v in zip(ids,context[test_idx,0]))),
            "results":results}
    if audit:
        result["diagnostics"] = diagnostics
    return result


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--data",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--boundary", choices=("hour-start","hour-end"), default="hour-end")
    p.add_argument("--audit", action="store_true", help="Add post hoc diagnostics")
    args=p.parse_args()
    result=[]
    for name in ("THEIA","CADETS"):
        result.append(evaluate(args.data,name,args.boundary,args.audit))
        args.output.write_text(json.dumps(result,indent=2)+"\n")
        print(name,json.dumps(result[-1]["results"]),flush=True)


if __name__=="__main__":
    main()
