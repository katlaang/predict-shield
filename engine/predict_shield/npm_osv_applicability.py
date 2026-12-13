"""Read-only npm installation + OSV advisory correlation for authorized projects.

This establishes whether an actual installed package version is listed by
OSV for a specified CVE, not whether an attacker can exploit the application.
Never authorizes a patch or converts a correlation into confirmed exploitation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

OSV_URL = "https://api.osv.dev/v1/query"
PACKAGE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
MAX_BYTES = 4_000_000
MAX_PAGES = 10


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(raw: bytes):
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("Expected object")
    return obj


def inspect_installed(root: Path, name: str, *, runner=subprocess.run) -> dict:
    """Three read-only views of one installed direct npm dependency."""
    if not isinstance(name, str) or not PACKAGE.fullmatch(name):
        raise ValueError("Invalid npm package name")
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project root must be a directory")
    lock_path = (root / "package-lock.json").resolve(strict=True)
    manifest_path = (root / "node_modules" / name / "package.json").resolve(strict=True)
    if not lock_path.is_relative_to(root) or not manifest_path.is_relative_to(root):
        raise ValueError("Refusing a project file symlink escaping the authorized root")
    lock_raw = lock_path.read_bytes()
    manifest_raw = manifest_path.read_bytes()
    lock = _json(lock_raw)
    manifest = _json(manifest_raw)
    result = runner(["npm", "ls", "--depth=0", "--json", "--", name],
                    cwd=root, check=False, capture_output=True, text=True, timeout=30)
    if result.returncode != 0 or len(result.stdout) > MAX_BYTES:
        raise ValueError("npm ls did not confirm installed dependency")
    runtime = _json(result.stdout.encode())
    version = manifest.get("version")
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("Unsupported or missing npm lockfile package map")
    locked = packages.get("node_modules/" + name)
    listed = (runtime.get("dependencies") or {}).get(name)
    if (manifest.get("name") != name or not isinstance(version, str) or not version or
            not isinstance(locked, dict) or locked.get("version") != version or
            not isinstance(listed, dict) or listed.get("version") != version):
        raise ValueError("Runtime package, lockfile and npm inventory disagree")
    return {
        "package": name, "installed_version": version,
        "package_manifest_sha256": digest(manifest_raw),
        "package_lock_sha256": digest(lock_raw),
        "npm_inventory_sha256": digest(result.stdout.encode()),
        "direct_installation": True,
        "evidence_limit": "Three corroborating local views; not independent device attestation",
    }


def osv_post(query: dict) -> dict:
    raw = json.dumps(query, sort_keys=True).encode()
    req = Request(OSV_URL, method="POST", data=raw,
                  headers={"Content-Type": "application/json",
                           "User-Agent": "PREDICT-SHIELD-readonly-asset-assessment/1"})
    with urlopen(req, timeout=30) as response:
        if response.geturl() != OSV_URL:
            raise ValueError("Unexpected OSV redirect")
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("OSV result exceeded size cap")
    return _json(data)


def osv_exact(name: str, version: str, *, query=osv_post) -> dict:
    if not PACKAGE.fullmatch(name) or not isinstance(version, str) or len(version) > 128:
        raise ValueError("Invalid exact package lookup")
    token = None
    vulnerabilities = []
    seen = set()
    pages = []
    for _ in range(MAX_PAGES):
        request = {"package": {"ecosystem": "npm", "name": name}, "version": version}
        if token is not None:
            request["page_token"] = token
        response = query(request)
        if not isinstance(response, dict) or not isinstance(response.get("vulns", []), list):
            raise ValueError("Invalid OSV response")
        pages.append(digest(json.dumps(response, sort_keys=True).encode()))
        for vuln in response.get("vulns", []):
            vid = vuln.get("id") if isinstance(vuln, dict) else None
            aliases = vuln.get("aliases", []) if isinstance(vuln, dict) else None
            if (not isinstance(vid, str) or not vid or vid in seen or
                    not isinstance(aliases, list) or
                    any(not isinstance(a, str) for a in aliases)):
                raise ValueError("Invalid or duplicate OSV vulnerability")
            seen.add(vid)
            vulnerabilities.append({"id": vid, "aliases": aliases})
        nxt = response.get("next_page_token")
        if not nxt:
            return {"vulnerabilities": vulnerabilities, "response_page_sha256": pages,
                    "page_count": len(pages)}
        if not isinstance(nxt, str) or len(nxt) > 2048 or nxt == token:
            raise ValueError("Invalid or repeating OSV pagination cursor")
        token = nxt
    raise ValueError("OSV pagination not complete; applicability remains unknown")


def correlate(installed: dict, osv: dict, cve: str, asset_id: str) -> dict:
    if not CVE.fullmatch(cve) or not isinstance(asset_id, str) or not asset_id:
        raise ValueError("CVE and local asset identifier required")
    match = sorted(v["id"] for v in osv["vulnerabilities"]
                   if cve == v["id"] or cve in v["aliases"])
    record = {
        "schema": "predict-shield/npm-osv-applicability/1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "asset_id": asset_id,
        "cve": cve,
        "ecosystem": "npm",
        "package": installed["package"],
        "installed_version": installed["installed_version"],
        "installed_evidence": installed,
        "osv_response_page_sha256": osv["response_page_sha256"],
        "osv_vulnerability_ids": match,
        "status": "PACKAGE_VERSION_LISTED_FOR_CVE" if match else "NO_OSV_MATCH_FOR_CVE",
        "exploitable_in_application": "UNKNOWN",
        "asset_vulnerability_independently_confirmed": False,
        "action_executed": False,
        "recommended_next_step": "INDEPENDENT_APPLICABILITY_REVIEW",
    }
    record["sha256"] = digest(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    return record


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--project-root", type=Path, required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--cve", required=True)
    p.add_argument("--asset-id", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if args.output.exists():
        p.error("Refusing overwrite of existing audit evidence")
    installed = inspect_installed(args.project_root, args.package)
    osv = osv_exact(installed["package"], installed["installed_version"])
    report = correlate(installed, osv, args.cve, args.asset_id)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("Package correlation: " + report["status"] +
          "; exploitability unknown, no actions dispatched")


if __name__ == "__main__":
    main()
