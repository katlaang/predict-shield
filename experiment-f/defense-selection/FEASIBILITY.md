# V1 feasibility (not scored)

Workflow `v1-validation-feasibility.yml`, run 49189714869, on DVWA commit 502ac150 behind nginx.

## Pins observed

- Nuclei v3.11.1: release zip SHA-256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`, checked against the release checksum file; binary SHA-256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`.
- Template library commit `295b7f3b4c08d5b66fa5bd9faba19aae2c083049`. Read-only selection: 2,722 kept, 323 refused, selection digest `9061e2c03352f35de56f10cf84aad7dec188fe787dfe67a2a5e77c5e4db3ffbd`.

## Results

| Step | Result |
|---|---|
| Non-disruptive scan, before | 41 informational findings (technology detection, missing security headers), none outside scope, finished within limits |
| Intrusive scan of the SQL injection route, before | 1 finding: time-based SQL injection on parameter `id` (DVWA at security level low is vulnerable here) |
| Response | `decide()` chose QUARANTINE; signed approval; applied and verified (`APPLIED_VERIFIED`); `/vulnerabilities/sqli`, `/vulnerabilities/sqli/` and a path below both return 403 |
| Intrusive scan, after | 0 findings |
| Non-disruptive scan, after | 41 informational findings, unchanged |

## What the first run taught (run 49186085421)

With the non-disruptive tier defined by a tag denylist, the scan hit the 15-minute limit, reported 4 matches outside scope, and ran `thinkphp6-arbitrary-write`, which attempts a file write using GET requests and reported "critical" on an application that is not ThinkPHP. The tier is now an allowlist of detection directories, with a second filter that keeps only GET/HEAD templates without code, network, file, payload or fuzzing sections. A scanner finding is therefore treated as a claim to be confirmed, as the protocol already requires.

## Consequences for the protocol

1. **Size.** One intrusive template family on one DVWA route gives one validated finding. The study needs many validated findings with more than one permitted response each. Next: run the intrusive tier per DVWA module and per security level, and add a second application, to count findings before fixing the minimum size.
2. **Response options.** For the SQL injection route the registered options are the prepared-statement fix, quarantine, and escalate. Each finding needs its option set listed before the lock, or the arms cannot differ.
3. **Retest.** The scanner retest agreed with the independent payload check on this case. The protocol keeps both.
