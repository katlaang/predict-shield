"""Read-only, offline PREDICT-SHIELD IIS and dangling-DNS evidence checks."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path

SOURCES = {
 "nemesiis": "https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/",
 "dangling_dns": "https://www.intruder.io/research/taking-over-us-treasury-subdomains-for-3-each",
}

def _record(kind, subject, verdict, reasons, input_record):
    canonical = json.dumps(input_record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {"check": kind, "subject": subject, "verdict": verdict, "reasons": reasons,
            "snapshot_sha256": hashlib.sha256(canonical.encode()).hexdigest(),
            "source": SOURCES[kind], "automated_change": False}

def audit_dns(snapshot):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("dns_records"), list):
        raise ValueError("dns_records must be a list")
    accounts = snapshot.get("accounts", [])
    if not isinstance(accounts, list):
        raise ValueError("accounts must be a list")
    complete = bool(accounts) and all(isinstance(a, dict) and a.get("authenticated") is True and a.get("complete") is True for a in accounts)
    owned = {str(ipaddress.ip_address(ip)) for a in accounts for ip in a.get("allocated_eips", [])}
    released = {str(ipaddress.ip_address(ip)) for ip in snapshot.get("documented_released_eips", [])}
    out = []
    for rec in snapshot["dns_records"]:
        if not isinstance(rec, dict) or not isinstance(rec.get("name"), str) or not rec["name"].strip():
            raise ValueError("DNS record name is required")
        if rec.get("type") != "A":
            continue
        ip = str(ipaddress.ip_address(rec["value"]))
        if ipaddress.ip_address(ip).version != 4:
            raise ValueError("A record requires IPv4")
        if ip in owned:
            verdict, reason = "owned", "Address found in supplied owned Elastic IP inventory."
        elif not complete:
            verdict, reason = "unknown_inventory", "Account/region ownership inventories are incomplete or unauthenticated."
        elif ip in released:
            verdict, reason = "confirmed_dangling_record", "Operator documents this address as released and it is absent from complete owned inventories. Current claimability unverified."
        else:
            verdict, reason = "unresolved_ownership", "Address not in supplied owned EIP inventory; may belong to an authorized external service. Release not proven."
        out.append(_record("dangling_dns", rec["name"], verdict, [reason], rec))
    return out

def audit_iis(snapshot):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("hosts"), list):
        raise ValueError("hosts must be a list")
    out = []
    for host in snapshot["hosts"]:
        if not isinstance(host, dict) or not isinstance(host.get("id"), str) or not host["id"]:
            raise ValueError("host id required")
        patch = host.get("nemesiis_patch_verified")
        reboot = host.get("reboot_after_patch_verified")
        if patch is not None and not isinstance(patch, bool):
            raise ValueError("patch flag must be true, false or null")
        if reboot is not None and not isinstance(reboot, bool):
            raise ValueError("reboot flag must be true, false or null")
        applicable = host.get("iis") is True and host.get("classic_aspnet") is True
        exposed = host.get("internet_facing") is True
        signals = set()
        for event in host.get("events", []):
            if not isinstance(event, dict):
                raise ValueError("events must be objects")
            parent = str(event.get("parent_image", "")).replace("/", "\\").lower().split("\\")[-1]
            child = str(event.get("image", "")).replace("/", "\\").lower().split("\\")[-1]
            if parent == "w3wp.exe" and child in ("vbc.exe", "cmd.exe", "powershell.exe", "pwsh.exe"):
                signals.add("w3wp_child_" + child)
            path = str(event.get("url_path", "")).lower()
            if "(x(" in path or "%2e%2e" in path or "/.../" in path:
                signals.add("suspicious_url_path")
        if not applicable:
            verdict = "not_confirmed_applicable"
        elif patch is False or reboot is False:
            verdict = "patch_action_required" if exposed else "patch_review_required"
        elif patch is True and reboot is True:
            verdict = "update_verified_in_inventory"
        else:
            verdict = "patch_status_unknown"
        reasons = []
        if applicable:
            reasons.append("Classic ASP.NET on IIS; separately verify CVE-2026-142748 and CVE-2026-105519 updates.")
        if exposed:
            reasons.append("Operator inventory says internet-facing.")
        if patch is not True or reboot is not True:
            reasons.append("Patch installation and full server reboot not both verified by authoritative update management.")
        if signals:
            verdict = "investigate_host_indicators"
            reasons.append("Suspicious telemetry: " + ", ".join(sorted(signals)) + "; no confirmed exploit success.")
        out.append(_record("nemesiis", host["id"], verdict, reasons, host))
    return out

def main():
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=["dns", "iis"])
    p.add_argument("snapshot", type=Path)
    args = p.parse_args()
    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    results = audit_dns(snapshot) if args.kind == "dns" else audit_iis(snapshot)
    print(json.dumps({"schema_version": "1", "mode": "offline_read_only", "results": results}, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
