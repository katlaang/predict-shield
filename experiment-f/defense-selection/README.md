# V1: defense selection on validated findings

**Status: feasibility and unregistered protocol only. No AI-versus-runbook result has been scored.**

- `PROTOCOL.md` distinguishes **VULNERABILITY_ELIMINATED**, **MITIGATION_VERIFIED**, and **EXPOSURE_CONTAINED**. A missing post-change scanner alert behind a 403 does not prove the vulnerability has been patched.
- `feasibility_validation.py` runs a pinned Nuclei check, a *deterministic* signed-approval quarantine, and a retest against disposable DVWA. This is a laboratory exposure-containment observation, not an AI-selected defense.
- `validation_orchestrator.py` retains signed scope, tier limits, pinned scanner/template hashes and audit evidence.

## V1 active-scan network boundary

- Live scanning requires `scoped_egress.py`, Docker and a digest-pinned image in `PREDICT_SHIELD_SCANNER_IMAGE`.
- Nuclei runs inside a container with `--network none`, no Linux capabilities, read-only root filesystem and memory/process limits. Its only usable transport to a target is an HTTP proxy relayed over a mounted Unix socket to a host-side gateway. That gateway checks the destination and URL path **before connecting**.
- Wrong origins or ports, out-of-scope paths, path traversal and HTTP CONNECT are refused. Direct sockets are blocked by container network isolation. Redirects to prohibited locations cannot bypass the gateway.
- **Intentional limitation:** only literal IPv4 127.0.0.1 HTTP laboratory targets are supported. HTTPS, other hosts, real companies and production/staging scans fail closed until independently reviewed egress controls exist.
- `engine/tests/test_scoped_egress.py` exercises approved and refused HTTP requests. CI also checks that its scanner container has no direct external network route before running Nuclei through the proxy.
- An explicit `runner=` parameter remains as a mock-scanner *unit-test seam*. Such results carry `network_enforced: false` and must not be counted as network-isolated tests.

## Open research requirements

AI and fixed-runbook arms must use separately reset but identical application states, independent vulnerability ground truth, multiple meaningful permitted responses, the same policy and safety budget, and a distinct verifier. Pre-register minimum independent application clusters, case eligibility and inference before touching held-out outcomes.

The proposed company pilot remains read-only and separate. No operator validation is claimed.

The gateway refuses non-GET/HEAD methods in NON_DISRUPTIVE scans. Refusals are counted separately from transport errors and represent reduced coverage, not unauthorized traffic reaching the target. The sandbox uses the host runner's unprivileged UID/GID and a 0600 socket. The feasibility JSON is written before any final assertion failure and uploaded on CI failure.
