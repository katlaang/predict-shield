"""Authorized security validation with an established scanner (Nuclei).

This module does not contain attack techniques. It runs a pinned Nuclei binary
and its public template library against targets an owner has authorized in a
signed scope, and turns the results into findings with evidence.

Control order:

    1. Authorization. A scope document lists URL prefixes, a time window, the
       environment and the testing tiers allowed. It must be signed by an owner
       key registered for that scope. Every target and every reported match
       must fall inside a listed prefix.
    2. Tiers.
         PASSIVE          inventory, configuration and intelligence only; no
                          requests to the target (not run by this module).
         NON_DISRUPTIVE   an allowlist: templates from detection directories
                          whose every request is a GET or HEAD, with no code,
                          javascript, headless, network or file sections and
                          none of the dos, intrusive, fuzz or brute-force
                          tags. A denylist of tags alone let a file-write
                          template through in the feasibility run.
         INTRUSIVE        Nuclei's DAST fuzzing of supplied request inputs.
                          Allowed only when the signed scope lists it, and
                          never in a production environment.
    3. Limits. Request rate, concurrency, per-request timeout and a wall-clock
       limit are set by the scope. Out-of-band interaction (interactsh) and
       update checks are disabled, so nothing leaves the authorized targets.
    4. Integrity. The binary's SHA-256 must match the pinned value before it
       runs. The template directory digest is recorded with every result.

A finding is evidence that a template matched; it is a claim to be checked
like any other, and the absence of findings is not evidence of safety.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

PASSIVE, NON_DISRUPTIVE, INTRUSIVE = "PASSIVE", "NON_DISRUPTIVE", "INTRUSIVE"
TIERS = (PASSIVE, NON_DISRUPTIVE, INTRUSIVE)
ENVIRONMENTS = ("lab", "staging", "production")
EXCLUDED_TAGS = ("dos", "intrusive", "fuzz", "bruteforce", "brute-force")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _parse_time(value: str) -> datetime:
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("Scope times must carry a timezone")
    return t.astimezone(timezone.utc)


def _prefix_ok(prefix: str) -> tuple[str, str, int, str]:
    parts = urlsplit(prefix)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
        raise ValueError("Scope prefixes must be http(s) URLs without query or fragment")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if not path.startswith("/"):
        raise ValueError("Scope prefix path must be absolute")
    return parts.scheme, parts.hostname.lower(), port, path


def in_scope(url: str, prefixes: list[str]) -> bool:
    """True only when scheme, host and port are equal and the path starts
    with the prefix path at a path boundary."""
    try:
        scheme, host, port, path = _prefix_ok(url.split("?", 1)[0].split("#", 1)[0])
    except ValueError:
        return False
    for prefix in prefixes:
        s, h, p, base = _prefix_ok(prefix)
        if (scheme, host, port) != (s, h, p):
            continue
        if path in (base, base.rstrip("/") or "/") or \
                path.startswith(base.rstrip("/") + "/"):
            return True
    return False


# ------------------------------------------------------------ scope


SCOPE_FIELDS = {"scope_id", "owner_id", "environment", "targets", "tiers",
                "not_before", "not_after", "max_requests_per_second",
                "max_concurrency", "max_minutes", "signature"}


def sign_scope(body: dict, private_key) -> dict:
    """Owner-side helper. The owner holds this key; the runner does not."""
    clean = {k: v for k, v in body.items() if k != "signature"}
    return dict(clean, signature=private_key.sign(_canonical(clean)).hex())


@dataclass(frozen=True)
class AuthorizedScope:
    scope_id: str
    owner_id: str
    environment: str
    targets: tuple[str, ...]
    tiers: tuple[str, ...]
    not_before: datetime
    not_after: datetime
    max_requests_per_second: int
    max_concurrency: int
    max_minutes: int
    document_sha256: str

    def allows(self, tier: str, now: datetime) -> None:
        if tier not in self.tiers:
            raise PermissionError(f"Scope {self.scope_id} does not authorize {tier}")
        if not self.not_before <= now < self.not_after:
            raise PermissionError("Outside the authorized testing window")
        if tier == INTRUSIVE and self.environment == "production":
            raise PermissionError("Intrusive validation is never run in production")


def verify_scope(document: dict, owner_keys: dict[str, str]) -> AuthorizedScope:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(document, dict) or set(document) != SCOPE_FIELDS:
        raise ValueError("Scope must contain exactly the authorization fields")
    key = owner_keys.get(document["owner_id"])
    if not isinstance(key, str) or not HEX64.fullmatch(key):
        raise ValueError("Scope owner is not registered")
    signature = document["signature"]
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{128}", signature):
        raise ValueError("Invalid scope signature encoding")
    body = {k: v for k, v in document.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(signature), _canonical(body))
    except InvalidSignature:
        raise ValueError("Scope signature does not verify") from None
    if document["environment"] not in ENVIRONMENTS:
        raise ValueError("Unknown environment")
    tiers = tuple(document["tiers"])
    if not tiers or any(t not in TIERS for t in tiers):
        raise ValueError("Unknown testing tier")
    targets = tuple(document["targets"])
    if not targets:
        raise ValueError("Scope lists no targets")
    for t in targets:
        _prefix_ok(t)
    limits = (document["max_requests_per_second"], document["max_concurrency"], document["max_minutes"])
    if not all(isinstance(x, int) and x > 0 for x in limits) or limits[0] > 100 or \
            limits[1] > 25 or limits[2] > 240:
        raise ValueError("Scope limits must be positive and within the runner's ceilings")
    start, end = _parse_time(document["not_before"]), _parse_time(document["not_after"])
    if end <= start:
        raise ValueError("Empty testing window")
    return AuthorizedScope(document["scope_id"], document["owner_id"], document["environment"],
                           targets, tiers, start, end, *limits,
                           hashlib.sha256(_canonical(document)).hexdigest())


# ------------------------------------------------------------ runner


@dataclass(frozen=True)
class ScannerPin:
    binary: Path
    binary_sha256: str
    templates_dir: Path

    def check(self) -> tuple[str, str]:
        digest = hashlib.sha256(Path(self.binary).read_bytes()).hexdigest()
        if digest != self.binary_sha256:
            raise RuntimeError("Scanner binary does not match its pinned SHA-256")
        return digest, templates_digest(self.templates_dir)


NON_DISRUPTIVE_DIRS = ("http/technologies", "http/exposed-panels", "http/exposures/configs",
                       "http/misconfiguration/http-missing-security-headers.yaml", "ssl")
_METHOD = re.compile(r"^[\s-]*method:\s*([A-Za-z]+)\s*$", re.M)
_RAW_LINE = re.compile(r"^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP/", re.M)
_ACTIVE_SECTIONS = re.compile(r"^(code|javascript|headless|network|tcp|file|dns|whois|flow|multi):", re.M)
_TAGS = re.compile(r"^\s*tags:\s*(.+)$", re.M)


def read_only_template(text: str) -> bool:
    """True when every request the template declares is GET or HEAD and it
    uses only the http or ssl protocols. This is a second filter only: a GET
    can still have side effects on a vulnerable server (the ThinkPHP 6 file
    write is triggered by a GET with a crafted cookie). The primary control is
    NON_DISRUPTIVE_DIRS, which admits detection categories only."""
    if _ACTIVE_SECTIONS.search(text):
        return False
    methods = {m.upper() for m in _METHOD.findall(text)} | {m for m in _RAW_LINE.findall(text)}
    if "payloads:" in text or "fuzzing:" in text or not methods <= {"GET", "HEAD"}:
        return False
    tags = ",".join(_TAGS.findall(text)).lower()
    return not any(t in {x.strip() for x in tags.split(",")} for t in EXCLUDED_TAGS)


def build_non_disruptive_set(templates_root: Path, dest: Path) -> dict:
    """Copy the allowlisted read-only templates into `dest`. Returns counts so
    a run records how many were kept and refused."""
    import shutil
    kept = refused = 0
    for entry in NON_DISRUPTIVE_DIRS:
        source = Path(templates_root) / entry
        files = [source] if source.is_file() else sorted(source.rglob("*.yaml")) if source.exists() else []
        for path in files:
            if read_only_template(path.read_text(errors="replace")):
                target = dest / path.relative_to(templates_root)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
                kept += 1
            else:
                refused += 1
    return {"kept": kept, "refused": refused}


def templates_digest(root: Path) -> str:
    """Digest over template paths and bytes, so a result names the exact
    template set that produced it."""
    h = hashlib.sha256()
    for path in sorted(Path(root).rglob("*.yaml")):
        h.update(str(path.relative_to(root)).encode() + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


@dataclass(frozen=True)
class ValidationRequest:
    check_id: str
    tier: str
    targets: tuple[str, ...]
    tags: tuple[str, ...] = ()
    severities: tuple[str, ...] = ()


def build_argv(pin: ScannerPin, scope: AuthorizedScope, req: ValidationRequest,
               targets_file: Path, output: Path, templates: Path | None = None) -> list[str]:
    if any(not SAFE_TAG.fullmatch(t) for t in req.tags):
        raise ValueError("Unsupported template tag")
    if any(s not in SEVERITIES for s in req.severities):
        raise ValueError("Unsupported severity")
    argv = [str(pin.binary), "-l", str(targets_file), "-t", str(templates or pin.templates_dir),
            "-jsonl", "-o", str(output), "-silent", "-no-color",
            "-disable-update-check", "-no-interactsh",
            "-rl", str(scope.max_requests_per_second), "-c", str(scope.max_concurrency),
            "-timeout", "10", "-retries", "0"]
    if req.tags:
        argv += ["-tags", ",".join(req.tags)]
    if req.severities:
        argv += ["-severity", ",".join(req.severities)]
    if req.tier == NON_DISRUPTIVE:
        argv += ["-etags", ",".join(EXCLUDED_TAGS)]
    elif req.tier == INTRUSIVE:
        argv += ["-dast"]
    else:
        raise ValueError("This runner executes NON_DISRUPTIVE or INTRUSIVE checks only")
    return argv


def parse_results(text: str, scope: AuthorizedScope) -> tuple[list[dict], list[dict]]:
    """Findings inside scope, and anything reported outside it (kept as an
    alarm; never treated as a finding)."""
    findings, outside = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            outside.append({"unparsed_sha256": hashlib.sha256(line.encode()).hexdigest()})
            continue
        matched = str(item.get("matched-at") or item.get("url") or "")
        info = item.get("info") or {}
        record = {
            "template_id": str(item.get("template-id", "")),
            "name": str(info.get("name", "")),
            "severity": str(info.get("severity", "unknown")),
            "tags": sorted(str(t) for t in (info.get("tags") or [])) if isinstance(
                info.get("tags"), list) else str(info.get("tags", "")),
            "matched_at": matched,
            "type": str(item.get("type", "")),
            "fuzzing_parameter": item.get("fuzzing_parameter"),
            "extracted": [str(x)[:200] for x in (item.get("extracted-results") or [])][:5],
            "raw_sha256": hashlib.sha256(line.encode()).hexdigest(),
        }
        (findings if in_scope(matched, list(scope.targets)) else outside).append(record)
    return findings, outside


def scanner_input_url(url: str) -> str:
    """Avoid template-created // paths while retaining original signed URL."""
    parts = urlsplit(url)
    if len(parts.path) > 1 and url.endswith("/"):
        return url[:-1]
    return url


def run_validation(pin: ScannerPin, scope: AuthorizedScope, req: ValidationRequest, *,
                   now: datetime | None = None, runner=None) -> dict:
    now = now or datetime.now(timezone.utc)
    scope.allows(req.tier, now)
    if not req.targets or any(not in_scope(t, list(scope.targets)) for t in req.targets):
        raise PermissionError("A requested target is outside the authorized scope")
    binary_sha, templates_sha = pin.check()
    with tempfile.TemporaryDirectory(prefix="ps-validate-") as folder:
        targets_file, output = Path(folder) / "targets.txt", Path(folder) / "out.jsonl"
        scanner_targets = tuple(scanner_input_url(t) for t in req.targets)
        targets_file.write_text("\n".join(scanner_targets) + "\n")
        output.touch()
        selected, selection = None, None
        if req.tier == NON_DISRUPTIVE:
            selected = Path(folder) / "read-only-templates"
            selection = build_non_disruptive_set(pin.templates_dir, selected)
            selection["sha256"] = templates_digest(selected)
            if not selection["kept"]:
                raise RuntimeError("No read-only templates available for a non-disruptive run")
        argv = build_argv(pin, scope, req, targets_file, output, selected)
        started = datetime.now(timezone.utc)
        if runner is None:
            # Actual execution: isolate the scanner's entire network stack.
            # The Unix gateway validates every HTTP destination before connect.
            from .scoped_egress import run_scanner_in_no_network_container
            real_now = datetime.now(timezone.utc)
            scope.allows(req.tier, real_now)
            remaining = int((scope.not_after - real_now).total_seconds())
            if remaining <= 0:
                raise PermissionError("Authorized scan window has ended")
            proc, isolation = run_scanner_in_no_network_container(
                pin=pin, scope=scope, argv=argv, workdir=Path(folder),
                timeout=min(scope.max_minutes * 60, remaining), tier=req.tier)
            exit_code = None if proc is None else proc.returncode
            timed_out = isolation["timed_out"]
        else:
            # Explicit dependency-injection seam for offline unit tests only.
            # Never use this path to claim authorized or scoped live scanning.
            isolation = {"network_enforced": False, "unit_test_runner": True}
            try:
                proc = runner(argv, capture_output=True, text=True,
                              timeout=scope.max_minutes * 60,
                              env={"PATH": os.environ.get("PATH", ""), "HOME": folder})
                exit_code, timed_out = proc.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = None, True
        findings, outside = parse_results(output.read_text(), scope)
    return {
        "schema": "predict-shield/validation-run/1",
        "check_id": req.check_id, "tier": req.tier, "scope_id": scope.scope_id,
        "scope_document_sha256": scope.document_sha256, "environment": scope.environment,
        "targets": list(req.targets), "scanner_targets": list(scanner_targets),
        "tags": list(req.tags),
        "scanner_binary_sha256": binary_sha, "templates_sha256": templates_sha,
        "read_only_selection": selection,
        "argv": [a if not a.startswith(str(Path(folder))) else "<tmp>" for a in argv],
        "started_at": started.isoformat(), "exit_code": exit_code, "timed_out": timed_out,
        "findings": findings, "outside_scope": outside,
        "network_isolation": isolation,
        "coverage_limited": isolation.get("gateway", {}).get("refused", 0) > 0,
        "coverage_note": "Refusals are blocked before reaching the target and reduce scan coverage" if isolation.get("gateway", {}).get("refused", 0) else "No gateway denials observed",
        "complete": (
            exit_code == 0 and not timed_out and not outside
            and (isolation.get("unit_test_runner") or (
                isolation.get("network_enforced") is True
                and isolation.get("gateway", {}).get("errors") == 0
            ))
        ),
    }
