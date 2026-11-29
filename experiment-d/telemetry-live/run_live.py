"""Physical driver for study P8-LIVE-20261128 (see protocol.json).

Runs the unchanged mechanism-lab campaign (campaign.run_batch, pilot.run_case)
and, at the pre-action moment of every arm, collects operator telemetry under
each registered fault condition through the live fault proxy. Variants are
written beside, never inside, the audited campaign record directory.

  python run_live.py --plan P --records R --variants V --plan-seed S --configurations N
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import campaign
import pilot
from collect import load_plan
from plan import create_plan

import live_faults as lf

PLACEMENT_SEED = json.loads((Path(__file__).parent / "protocol.json").read_text())["placement_seed"]


def install(state: lf.FaultState, token: str, variants_dir: Path, design: str = "sequential") -> dict:
    """Wrap three lab functions; the wrapped originals run unchanged."""
    ctx = {"trial": None, "phase": None, "stale_raw": None, "collections": None}
    orig_request, orig_telemetry, orig_execute = pilot.request, pilot.operator_telemetry, campaign.execute_with_rerun_rule

    def request(name, path, *, method="GET", **kw):
        if method == "POST" and path.startswith("/admin/fault/") and ctx["trial"] is not None:
            # Clean convergence has been reached and the Kafka fault is about to be set:
            # capture the real responses a stalled collector cache would keep serving.
            stale, raw = {}, []
            for node in lf.ENFORCERS:
                status, body = lf.fetch(pilot.HOST[node] + "/operator/telemetry", token, timeout=lf.CLIENT_TIMEOUT_S)
                raw.append({"node": node, "http_status": status, "body": body.decode("utf-8", "replace")})
                if status == 200:
                    stale[node] = body
            with state.lock:
                state.stale = stale
            ctx["stale_raw"], ctx["phase"], ctx["collections"] = raw, "pre", None
        return orig_request(name, path, method=method, **kw)

    def operator_telemetry(control_token):
        result = orig_telemetry(control_token)
        if ctx["phase"] == "pre":
            t = ctx["trial"]
            place = lf.placement(PLACEMENT_SEED, t["configuration_id"], t["repeat"])
            out, window, snap = {}, None, None
            if design == "snapshot":
                snap = lf.take_snapshot(state.upstream, control_token)
                with state.lock:
                    state.snapshot = snap["bodies"]
                window = (snap["start_epoch_ms"], snap["end_epoch_ms"])
            for condition in lf.CONDITIONS:
                state.set(condition, place)
                c = lf.collect(control_token)
                ok, reason = lf.gate(c, window)
                out[condition] = {**c, "gate_admitted": ok, "gate_reason": reason}
            with state.lock:
                state.snapshot = None
            state.set("clean", place)
            ctx["collections"], ctx["phase"] = {"placement": place, "design": design, "conditions": out,
                                                "snapshot": None if snap is None else {"raw": snap["raw"], "window": window}}, "post"
        return result

    def execute(trial, root, attempt, ready):
        ctx.update(trial=trial, phase=None, stale_raw=None, collections=None)
        observation = orig_execute(trial, root, attempt, ready)
        if observation is not None:
            if ctx["collections"] is None:
                raise RuntimeError("No live telemetry variants captured for " + trial["run_id"])
            variants_dir.mkdir(parents=True, exist_ok=True)
            (variants_dir / f"{trial['run_id']}.json").write_text(json.dumps({
                "schema": "predict-shield/paper8-live-variants/1", "run_id": trial["run_id"],
                "configuration_id": trial["configuration_id"], "repeat": trial["repeat"],
                "action_id": trial["action_id"], "stale_capture": ctx["stale_raw"], **ctx["collections"],
            }, sort_keys=True, default=str) + "\n")
        ctx["trial"] = None
        return observation

    pilot.request, pilot.operator_telemetry, campaign.execute_with_rerun_rule = request, operator_telemetry, execute
    return ctx


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--records", type=Path, required=True)
    p.add_argument("--variants", type=Path, required=True)
    p.add_argument("--plan-seed", type=int, required=True)
    p.add_argument("--configurations", type=int, required=True)
    p.add_argument("--design", choices=("sequential", "snapshot"), default="sequential")
    a = p.parse_args()
    configs, trials = load_plan(a.plan)
    if (configs, trials) != create_plan(seed=a.plan_seed, version="v3.1"):
        raise SystemExit("Plan does not match the registered seed")
    chosen = [c["configuration_id"] for c in configs[: a.configurations]]
    control, oracle = os.environ["LAB_CONTROL_TOKEN"], os.environ["LAB_ORACLE_TOKEN"]
    state = lf.FaultState({n: pilot.HOST[n] for n in lf.ENFORCERS})
    lf.start_proxy(state)
    install(state, control, a.variants, a.design)
    for cid in chosen:
        idx = [i for i, t in enumerate(trials) if t["configuration_id"] == cid]
        if len(idx) != 12 or idx != list(range(idx[0], idx[0] + 12)):
            raise SystemExit("Configuration trials are not 12 contiguous arms: " + cid)
        report = campaign.run_batch(configs, trials, a.records, control, oracle,
                                    start=idx[0], max_trials=12, kind="paper8-live")
        print("CONFIG", cid, json.dumps({k: report[k] for k in ("newly_executed_trials", "partial", "invalid",
                                                                "newly_excluded", "reruns_total")}), flush=True)
        if report["partial"] or report["invalid"]:
            raise SystemExit("Campaign audit failure: run is void")
    print("DONE", len(chosen), "configurations", flush=True)


if __name__ == "__main__":
    main()
