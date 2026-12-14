"""One traceable record per case, from discovery through outcome.

Each module in the engine produces its own evidence: discovery, CVE
correlation, the frozen exploitation rank, applicability checks, the policy
decision, the signed change and its verification. This ledger links them for
one case, in order, so a reviewer can follow a single incident end to end and
check that nothing was skipped or edited afterwards.

Storage is an append-only JSON-lines file per case. Every record carries the
SHA-256 of its evidence, the hashes of the earlier records it relied on, and
the hash of the previous record, so removing, reordering or editing a record
breaks `verify()`. Stage order is enforced on append: a change result cannot be
recorded before a decision, and a closed case accepts nothing further.

The ledger records what other modules decided. It does not execute, approve or
verify anything itself.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Stage -> stages allowed next. CLOSED is terminal.
TRANSITIONS = {
    None: {"DISCOVERED"},
    "DISCOVERED": {"CORRELATED", "CLOSED"},
    "CORRELATED": {"PREDICTED", "ASSESSED", "CLOSED"},
    "PREDICTED": {"ASSESSED", "CLOSED"},
    "ASSESSED": {"DECIDED"},
    "DECIDED": {"CHANGE_PROPOSED", "CLOSED"},
    "CHANGE_PROPOSED": {"CHANGE_RESULT"},
    "CHANGE_RESULT": {"CHANGE_PROPOSED", "CLOSED"},
    "CLOSED": set(),
}
STAGES = tuple(s for s in TRANSITIONS if s is not None)
OUTCOMES = {"NO_ACTION_NOT_APPLICABLE", "MONITOR", "ESCALATED", "CONTAINED_VERIFIED",
            "CHANGE_ROLLED_BACK", "CHANGE_REFUSED", "FIXED_VERIFIED"}


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def _sha(obj) -> str:
    return hashlib.sha256(_canonical(obj)).hexdigest()


class CaseTraceCorrupt(ValueError):
    """A trace exists but cannot be parsed or trusted."""


class CaseTrace:
    def __init__(self, root, case_id: str):
        if not isinstance(case_id, str) or not CASE_ID.fullmatch(case_id):
            raise ValueError("Case id must be 1-128 characters of [A-Za-z0-9._-]")
        self.case_id = case_id
        self.root = Path(root)
        self.path = self.root / (case_id + ".jsonl")
        self.root.mkdir(parents=True, exist_ok=True)

    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            text = self.path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CaseTraceCorrupt("trace file is unreadable or not UTF-8") from exc

        def no_constants(name):  # NaN and Infinity are never valid evidence
            raise ValueError("non-finite number " + name)

        records = []
        for index, line in enumerate(text.splitlines()):
            if not line.strip():
                continue
            try:
                record = json.loads(line, parse_constant=no_constants)
                if not isinstance(record, dict):
                    raise ValueError("not an object")
            except (ValueError, RecursionError) as exc:
                raise CaseTraceCorrupt(f"record {index}: malformed trace JSON") from exc
            records.append(record)
        return records

    def append(self, stage: str, evidence: dict, *, source: str,
               relies_on: tuple[str, ...] = (), at: datetime | None = None) -> dict:
        """Append one stage. `relies_on` lists record_sha256 values of earlier
        records in this case that this stage used as input."""
        if stage not in STAGES:
            raise ValueError("Unknown stage " + repr(stage))
        if not isinstance(evidence, dict) or not isinstance(source, str) or not source:
            raise ValueError("Evidence must be a mapping and source a module name")
        if stage == "CLOSED" and evidence.get("outcome") not in OUTCOMES:
            raise ValueError("A closed case needs one of the recorded outcomes")
        at = at or datetime.now(timezone.utc)
        if at.tzinfo is None:
            raise ValueError("Timestamp must be timezone-aware")
        _canonical(evidence)  # refuse NaN or non-JSON evidence before locking
        lock = self.root / (self.case_id + ".lock")
        with open(lock, "a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                existing = self.records()
                last = existing[-1] if existing else None
                allowed = TRANSITIONS[last["stage"] if last else None]
                if stage not in allowed:
                    raise ValueError(f"{stage} cannot follow "
                                     f"{last['stage'] if last else 'an empty case'}")
                known = {r["record_sha256"] for r in existing}
                if any(h not in known for h in relies_on):
                    raise ValueError("relies_on names a record that is not in this case")
                body = {
                    "case_id": self.case_id, "sequence": len(existing), "stage": stage,
                    "source": source, "evidence": evidence,
                    "evidence_sha256": _sha(evidence),
                    "relies_on": sorted(set(relies_on)),
                    "previous_sha256": last["record_sha256"] if last else GENESIS,
                    "recorded_at": at.astimezone(timezone.utc).isoformat(),
                }
                body["record_sha256"] = _sha(body)
                with self.path.open("a", encoding="utf-8") as out:
                    out.write(json.dumps(body, sort_keys=True) + "\n")
                    out.flush()
                return body
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def verify(self) -> tuple[bool, str]:
        try:
            return self._verify()
        except CaseTraceCorrupt as exc:
            return False, str(exc)
        except (TypeError, ValueError, AttributeError, KeyError, RecursionError) as exc:
            return False, "malformed trace record: " + type(exc).__name__

    def _verify(self) -> tuple[bool, str]:
        try:
            records = self.records()
        except CaseTraceCorrupt as exc:
            return False, str(exc)
        previous, stage, seen = GENESIS, None, set()
        for index, record in enumerate(records):
            if (not isinstance(record.get("evidence"), dict)
                    or not isinstance(record.get("relies_on"), list)
                    or not isinstance(record.get("stage"), str)
                    or not isinstance(record.get("record_sha256"), str)
                    or not isinstance(record.get("recorded_at"), str)):
                return False, f"record {index}: malformed trace record structure"
            body = {k: v for k, v in record.items() if k != "record_sha256"}
            if _sha(record.get("evidence")) != record.get("evidence_sha256"):
                return False, f"record {index}: evidence edited"
            if _sha(body) != record.get("record_sha256"):
                return False, f"record {index}: record edited"
            if record.get("previous_sha256") != previous:
                return False, f"record {index}: chain broken"
            if record.get("case_id") != self.case_id or record.get("sequence") != index:
                return False, f"record {index}: wrong case or sequence"
            if record.get("stage") not in TRANSITIONS.get(stage, set()):
                return False, f"record {index}: stage out of order"
            if any(h not in seen for h in record.get("relies_on", [])):
                return False, f"record {index}: relies on an unknown record"
            seen.add(record["record_sha256"])
            previous, stage = record["record_sha256"], record["stage"]
        return True, "ok"

    def export(self) -> dict:
        ok, reason = self.verify()
        try:
            records = self.records()
        except CaseTraceCorrupt:
            records = []  # Never publish a corrupt row as verified evidence.
        last = records[-1] if records else {}
        closed = bool(ok and last.get("stage") == "CLOSED")
        return {
            "schema": "predict-shield/case-trace/1",
            "case_id": self.case_id,
            "verified": ok, "verification": reason,
            "head_sha256": last.get("record_sha256") or GENESIS,
            "closed": closed,
            "outcome": last["evidence"].get("outcome") if closed else None,
            "records": records,
        }


def _summary(root: Path, case_id: str) -> dict:
    trace = CaseTrace(root, case_id)
    ok, reason = trace.verify()
    if not ok:
        # An unverified trace contributes no stage, outcome or times: its
        # contents are not evidence, and other cases must still list.
        return {"case_id": case_id, "verified": False, "verification": reason,
                "records": None, "stage": None, "outcome": None,
                "opened_at": None, "updated_at": None}
    records = trace.records()
    last = records[-1] if records else {}
    return {
        "case_id": case_id, "verified": True, "verification": reason,
        "records": len(records), "stage": last.get("stage"),
        "outcome": last["evidence"].get("outcome") if last.get("stage") == "CLOSED" else None,
        "opened_at": records[0]["recorded_at"] if records else None,
        "updated_at": last.get("recorded_at"),
    }


def list_cases(root) -> list[dict]:
    """One summary per trace file. A damaged or unreadable trace is listed as
    unverified and never stops the other cases from listing. Files whose
    names are not valid case ids are skipped; they cannot be fetched."""
    root = Path(root)
    out = []
    for path in sorted(root.glob("*.jsonl")) if root.exists() else []:
        if not CASE_ID.fullmatch(path.stem):
            continue
        try:
            out.append(_summary(root, path.stem))
        except Exception as exc:  # defensive: verify() already fails closed
            out.append({"case_id": path.stem, "verified": False,
                        "verification": "unreadable trace: " + type(exc).__name__,
                        "records": None, "stage": None, "outcome": None,
                        "opened_at": None, "updated_at": None})
    return out
