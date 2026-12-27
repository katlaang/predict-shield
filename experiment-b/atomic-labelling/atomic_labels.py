"""Ground-truth labels recorded while adversary emulation runs, not reconstructed after it.

The DARPA evaluations in this repository join detector output against labels
that somebody else derived from a recorded corpus. That join is the weakest
link: when a method scores badly it is rarely clear whether the method or the
label mapping is at fault.

A label written at execution time does not have that problem. The harness knows
which technique it asked for, on which host, between which two instants, and
whether cleanup succeeded. This module is the record of that, and the join from
it onto telemetry.

The schema deliberately carries no technique commands. A label references an
atomic by technique id, GUID and content digest; the commands live in the
Atomic Red Team checkout that produced them.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "atomic-labelling/1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def digest(*parts: object) -> str:
    content = ":".join(str(p) for p in parts).encode("utf-8")
    return hashlib.sha256(content).hexdigest()


@dataclass
class AtomicLabel:
    """One executed atomic, with everything needed to label telemetry against it."""

    plan_id: str
    technique_id: str
    atomic_guid: str
    name: str
    host: str
    executor: str
    atomic_sha256: str
    started_utc: str
    ended_utc: str
    duration_s: float
    exit_status: int | None
    executed: bool
    cleanup_attempted: bool
    cleanup_exit_status: int | None = None
    # Exit status says the command ran, never that the technique achieved its
    # effect. Many atomics exit 0 having done nothing observable. Populating
    # this needs a separate post-condition check per atomic, so it stays None
    # until one exists and `coverage` reports how many are still unverified.
    effect_verified: bool | None = None
    error: str | None = None
    notes: dict = field(default_factory=dict)

    @property
    def label_id(self) -> str:
        return "lbl-" + digest(self.plan_id, self.technique_id,
                               self.atomic_guid, self.host, self.started_utc)[:16]

    def as_record(self) -> dict:
        return {"schema": SCHEMA_VERSION, "label_id": self.label_id} | asdict(self)


def write_labels(path: Path, labels: list[AtomicLabel]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as f:
        for label in labels:
            f.write(json.dumps(label.as_record(), sort_keys=True) + "\n")
    return path


def load_labels(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _parse(ts: str) -> datetime:
    value = datetime.fromisoformat(ts)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def attack_windows(labels: list[dict], pad_before_s: float = 0.0,
                   pad_after_s: float = 0.0, *,
                   include_failed: bool = False) -> list[dict]:
    """Attack intervals per host, with padding fixed in advance and recorded.

    Detection can fire slightly after the behaviour that caused it, so a window
    usually needs a tail. Choosing that tail after seeing the scores is how a
    null becomes a result, so it is an argument here and it is written into
    every window it produced.

    An atomic that exited non-zero is excluded by default. The invocation
    failed or timed out, so whatever happened in that interval is not the
    technique, and a window over it would mark ordinary host activity as
    co-temporal with an attack that never ran. A timeout can leave partial
    activity behind, which is why `include_failed` exists, but turning it on
    means the windows no longer correspond to techniques that completed.
    """
    if pad_before_s < 0 or pad_after_s < 0:
        raise ValueError("Padding must not be negative")
    out = []
    for rec in labels:
        if not rec.get("executed"):
            continue
        if not include_failed and rec.get("exit_status") not in (0, None):
            continue
        start = _parse(rec["started_utc"]).timestamp() - pad_before_s
        end = _parse(rec["ended_utc"]).timestamp() + pad_after_s
        if end < start:
            raise ValueError(f"{rec['label_id']} ends before it starts")
        out.append({"label_id": rec["label_id"], "technique_id": rec["technique_id"],
                    "atomic_guid": rec["atomic_guid"], "host": rec["host"],
                    "start_epoch": start, "end_epoch": end,
                    "pad_before_s": pad_before_s, "pad_after_s": pad_after_s,
                    "include_failed": include_failed,
                    "exit_status": rec.get("exit_status")})
    return sorted(out, key=lambda w: (w["host"], w["start_epoch"]))


def label_events(events: list[dict], windows: list[dict], *, host_key: str = "host",
                 time_key: str = "epoch") -> list[dict]:
    """Mark each telemetry event with the atomic whose window contains it.

    The field is `in_attack_window`, not `is_attack`, and the distinction is
    load-bearing. A window contains the emulated technique and everything else
    the host did at the same time, so an event inside one is co-temporal with
    an atomic, not proven malicious. Treating window membership as an attack
    label is only sound on a host that ran nothing else during collection, and
    even then it labels the technique's incidental activity as attack too.

    An event outside every window is benign under the same assumption.
    """
    by_host: dict[str, list[dict]] = {}
    for w in windows:
        by_host.setdefault(w["host"], []).append(w)
    labelled = []
    for event in events:
        host, when = event.get(host_key), event.get(time_key)
        hits = [w for w in by_host.get(host, [])
                if when is not None and w["start_epoch"] <= when <= w["end_epoch"]]
        labelled.append(event | {
            "in_attack_window": bool(hits),
            "technique_ids": sorted({w["technique_id"] for w in hits}),
            "label_ids": sorted(w["label_id"] for w in hits)})
    return labelled


def coverage(labels: list[dict], windows: list[dict], events: list[dict],
             **kwargs) -> dict:
    """What the labelling actually achieved, for the README of any run that uses it.

    An atomic that executed but caught no telemetry is a hole in the ground
    truth, not a detection failure, and it has to be visible before anyone
    scores a detector against this data.
    """
    marked = label_events(events, windows, **kwargs)
    seen = {lid for e in marked for lid in e["label_ids"]}
    executed = [rec for rec in labels if rec.get("executed")]
    silent = sorted({rec["label_id"] for rec in executed} - seen)
    return {
        "atomics_planned": len(labels),
        "atomics_executed": len(executed),
        "atomics_exited_non_zero": sorted(rec["label_id"] for rec in executed
                                          if rec.get("exit_status") not in (0, None)),
        "atomics_with_telemetry": len(seen),
        "atomics_without_telemetry": silent,
        "events_total": len(marked),
        "events_in_attack_window": sum(1 for e in marked if e["in_attack_window"]),
        "techniques": sorted({rec["technique_id"] for rec in executed}),
        "effect_unverified": sum(1 for rec in executed
                                 if rec.get("effect_verified") is None),
        "effect_failed": sorted(rec["label_id"] for rec in executed
                                if rec.get("effect_verified") is False),
        "cleanup_failures": sorted(rec["label_id"] for rec in executed
                                   if rec.get("cleanup_attempted")
                                   and rec.get("cleanup_exit_status") not in (0, None)),
    }
