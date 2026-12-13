# Read-only IIS and cloud-ownership checks (December 13, 2026)

These offline tools address two documented incident classes without exploiting servers, allocating cloud IP addresses or making changes.

## Run

From this directory:

```bash
python -m unittest -v
python defensive_checks.py dns operator_snapshot.json
python defensive_checks.py iis operator_snapshot.json
```

The input is **operator-authorized evidence only**; do not commit credentials, client records, secrets or sensitive HTTP bodies.

### DNS input
```json
{
  "dns_records": [{"type": "A", "name": "retired.example.test", "value": "198.51.100.7"}],
  "accounts": [{"authenticated": true, "complete": true, "allocated_eips": []}],
  "documented_released_eips": ["198.51.100.7"]
}
```
The example uses documentation-only TEST-NET space and does not claim a live AWS ownership issue. `complete=true` must mean all relevant AWS accounts and regions were inventoried through a trusted source. Only operator-backed release records distinguish `confirmed_dangling_record` from `unresolved_ownership`; a finding does **not** prove external takeover or address claimability. This tool does not fetch Route 53 or external authoritative DNS data by itself.

### IIS input
```json
{
  "hosts": [{
    "id": "iis-lab-1",
    "iis": true,
    "classic_aspnet": true,
    "internet_facing": true,
    "nemesiis_patch_verified": false,
    "reboot_after_patch_verified": false,
    "events": [{"parent_image": "w3wp.exe", "image": "vbc.exe"}]
  }]
}
```
Patch and reboot verification must come from authoritative OS-specific update management. The process and path indicators are triage heuristics, not proof of exploitation. Verify **both** the December 8 .NET Framework update (CVE-2026-142748) and the separate December 10 IIS out-of-band update (CVE-2026-105519) where applicable. A machine already compromised may remain compromised after patching.

Outputs include category, verdict, evidence explanations, per-record SHA256 and source. No autonomous remediation. No AI evaluation is performed; this is a deterministic evidence input for PREDICT-SHIELD's broader risk and decision pipeline.

## Remaining integration gates

1. Least-privilege authenticated cloud collector across all accounts/regions and hosted/external DNS zones, with signed lifecycle and release evidence.
2. Authenticated Windows update inventory and defensible IIS, WAF, Defender and Sysmon telemetry capture, with raw event evidence.
3. Cross-source correlation, baseline performance measurements, AI risk ranking and safe response selection.
4. Operator-approved change execution, verified rollback and an independent post-remediation oracle.
5. Repeatable fresh operator trials, preserved negative outcomes and independently audited statistics.

**Status:** prototype offline checks; not yet an end-to-end field validated company-ready framework. The seven tests were run locally on a companion reference implementation; GitHub CI has not yet verified this exact branch.

Sources: [Microsoft Security Research, Dec 11 2026](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) and [Intruder, Nov 24/26 2026](https://www.intruder.io/research/taking-over-us-treasury-subdomains-for-3-each).
