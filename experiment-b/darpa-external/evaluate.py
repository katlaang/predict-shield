"""Offline exploratory ranking of published DARPA E3 process windows."""
import argparse
import csv
import hashlib
import json
import platform
from pathlib import Path

import duckdb
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

HOUR = 3_600_000_000_000
LOCAL = ["log_events", "log_destinations", "log_operations", "log_execute", "log_write",
         "log_connect", "log_unlink"]
GRAPH = ["log_prior_events", "log_prior_destinations", "log_incoming_events",
         "log_incoming_sources"]


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def labels(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {r["uuid"].strip().lower() for r in csv.DictReader(f)
                if r["label"].strip().lower() == "attack"}


def evaluate(data, name, budget, temp):
    events = data / f"{name}_E3_event_table.parquet"
    nodes = data / f"{name}_E3_process_node_table.parquet"
    truth = data / f"{name.lower()}_labels.csv"
    con = duckdb.connect()
    con.execute("SET threads=4")
    con.execute("SET memory_limit='2GB'")
    con.execute("SET temp_directory=?", [str(temp / name)])
    con.read_parquet(str(events)).create_view("events")
    con.read_parquet(str(nodes)).create_view("nodes")
    lo, hi, total = con.execute(
        "SELECT min(timestamp_rec),max(timestamp_rec),count(*) FROM events"
    ).fetchone()
    start = lo // HOUR
    end = hi // HOUR
    cut = start + max(1, (end - start + 1) // 4)
    # Graph context uses only the immediately preceding completed hour.
    # All event counts within the current hour become available at its end.
    con.execute(f"""
      CREATE TEMP TABLE outgoing AS
      SELECT src_index_id AS src, timestamp_rec // {HOUR} AS hr,
        count(*) AS n, count(DISTINCT dst_index_id) AS dest,
        count(DISTINCT operation) AS ops,
        count(*) FILTER (WHERE operation='EVENT_EXECUTE') AS exe,
        count(*) FILTER (WHERE operation IN ('EVENT_WRITE','EVENT_WRITE_SOCKET_PARAMS')) AS wr,
        count(*) FILTER (WHERE operation='EVENT_CONNECT') AS conn,
        count(*) FILTER (WHERE operation='EVENT_UNLINK') AS unl
      FROM events WHERE src_index_id IS NOT NULL AND timestamp_rec IS NOT NULL
      GROUP BY 1,2
    """)
    con.execute(f"""
      CREATE TEMP TABLE incoming AS
      SELECT dst_index_id AS dst, timestamp_rec // {HOUR} AS hr,
        count(*) AS n, count(DISTINCT src_index_id) AS sources
      FROM events WHERE dst_index_id IS NOT NULL AND timestamp_rec IS NOT NULL
      GROUP BY 1,2
    """)
    con.execute("""
      CREATE TEMP TABLE features AS
      SELECT o.src, lower(n.node_uuid) AS uuid, o.hr,
       ln(1+o.n) AS log_events, ln(1+o.dest) AS log_destinations,
       ln(1+o.ops) AS log_operations, ln(1+o.exe) AS log_execute,
       ln(1+o.wr) AS log_write, ln(1+o.conn) AS log_connect,
       ln(1+o.unl) AS log_unlink,
       ln(1+coalesce(sum(o.n) OVER (PARTITION BY o.src ORDER BY o.hr
           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),0)) AS log_prior_events,
       ln(1+coalesce(sum(o.dest) OVER (PARTITION BY o.src ORDER BY o.hr
           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),0)) AS log_prior_destinations,
       ln(1+coalesce(i.n,0)) AS log_incoming_events,
       ln(1+coalesce(i.sources,0)) AS log_incoming_sources
      FROM outgoing o JOIN nodes n ON n.index_id=o.src
      LEFT JOIN incoming i ON i.dst=o.src AND i.hr=o.hr-1
    """)
    train = con.execute(f"""
      SELECT {','.join(LOCAL+GRAPH)} FROM features WHERE hr < {cut}
      ORDER BY hash(src,hr),src,hr LIMIT 100000
    """).fetchnumpy()
    if not len(train[LOCAL[0]]):
        raise ValueError("No training windows")
    train_x = np.column_stack([train[c] for c in LOCAL+GRAPH])
    test = con.execute(f"""
      SELECT src,uuid,hr,{','.join(LOCAL+GRAPH)}
      FROM features WHERE hr >= {cut} ORDER BY hr,src
    """).fetchnumpy()
    if not len(test["src"]):
        raise ValueError("No test windows")
    x = np.column_stack([test[c] for c in LOCAL+GRAPH])
    # Fixed heuristic emphasizes execution, writes, connections and deletion.
    scores = {"rule": 3*x[:,3] + 2*x[:,4] + 2*x[:,5] + 2*x[:,6] + x[:,1]}
    for method, cols in [("local_iforest",len(LOCAL)),("graph_iforest",len(LOCAL+GRAPH))]:
        model = IsolationForest(n_estimators=100, max_samples=256, random_state=42, n_jobs=4)
        model.fit(train_x[:,:cols])
        scores[method] = -model.score_samples(x[:,:cols])
    positive = labels(truth)
    uuids = np.asarray(test["uuid"], dtype=str)
    eligible = set(uuids) & positive
    hr = test["hr"]
    src = test["src"]
    results = {}
    for method, score in scores.items():
        # Stable ties by numeric source ID. One review per process per hour.
        order = np.lexsort((src, -score, hr))
        ordered_hours = hr[order]
        starts = np.r_[True, ordered_hours[1:] != ordered_hours[:-1]]
        offsets = np.maximum.accumulate(np.where(starts, np.arange(len(order)), 0))
        selected = order[(np.arange(len(order))-offsets) < budget]
        hit = set(uuids[selected]) & positive
        labeled_windows = sum(u in positive for u in uuids[selected])
        results[method] = {
          "reviewed_windows": len(selected), "labeled_processes_hit": len(hit),
          "labeled_process_coverage": len(hit)/len(eligible) if eligible else None,
          "reviewed_windows_on_labeled_processes": int(labeled_windows),
          "unlabeled_reviewed_windows": int(len(selected)-labeled_windows)}
    result = {
      "dataset":name, "input_sha256": {p.name:digest(p) for p in [events,nodes,truth]},
      "event_rows":total, "first_timestamp_ns":lo, "last_timestamp_ns":hi,
      "test_start_ns":cut*HOUR, "window_seconds":3600, "budget_per_hour":budget,
      "training_windows_used":len(train_x), "test_process_windows":len(src),
      "published_labeled_processes":len(positive), "labeled_processes_in_test_candidates":len(eligible),
      "results":results,
      "versions":{"python":platform.python_version(),"duckdb":duckdb.__version__,
                  "numpy":np.__version__,"scikit_learn":sklearn.__version__}}
    con.close()
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--temp", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.temp.mkdir(parents=True, exist_ok=True)
    results = []
    for name in ("THEIA","CADETS"):
        results.append(evaluate(args.data,name,10,args.temp))
        args.output.write_text(json.dumps(results,indent=2)+"\n")
        print(name, json.dumps(results[-1]["results"]), flush=True)


if __name__ == "__main__":
    main()
