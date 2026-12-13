# CVE-to-quarantine evidence-bound handoff (laboratory contract)

The merged intelligence modules can observe an NVD/CISA event and score a CVE. A finding is **not** automatically an authorization to remove production traffic. This module makes the missing transition explicit, without introducing a second change executor.

Code: engine/predict_shield/event_cve_quarantine_handoff.py
Test: engine/tests/test_event_cve_quarantine_handoff.py
Workflow: .github/workflows/event-cve-quarantine-handoff.yml

## New policy gate

1. Validate the exact SHA256 of the existing frozen-model enrichment report, and require a single asset/CVE finding with a matching frozen model and CVE JSON 5 source hash.
2. Require a separate **registered Ed25519 reviewer** to sign this report SHA256, the exact registered asset-definition SHA256, the CVE ID, and an applicability-evidence SHA256. Timestamps must be fresh, no longer than 24 hours, and have no future observation.
3. Recompute the existing deterministic vulnerability_response.decide() decision from the bound asset's route, essential-service flag, KEV status and model rank. Refuse if the rule does not produce an eligible QUARANTINE or the source finding disagrees.
4. Parse the existing quarantine include and produce a new closed-grammar nginx include **preserving all previous quarantines**; never allow untrusted text to supply arbitrary configuration.
5. Call the existing vulnerability_response.quarantine_plan() and produce a ChangeSpec bound to the case and target. The plan is PROPOSE_FOR_APPROVAL, never automatically eligible.
6. Delegate execution solely through change_execution.apply_change. Default dry run remains true. A **separate signed change approval** is required for an actual apply; existing snapshot/activation, independent verifier callback, hash-chained audit and rollback paths remain unchanged.

This module does **not** sign evidence on behalf of a customer. The sign_lab_applicability helper is an explicit offline operator/test helper. Cryptographic signatures establish issuer identity and the exact assessed bytes, **not the truth** of the issuer's assessment. An approved reviewer must independently collect and evaluate the underlying applicability evidence. No model inference is a source of approval.

## Verified scope in the tests

Ten isolated contract tests check malformed signatures, stale evidence, changed report/asset, refusal without a signed execution approval, essential-route veto, preservation of earlier quarantines, audit chain integrity, successful signed file update and actual rollback after simulated failed verification. The adapter is a **disposable file**; a file readback does not demonstrate the nginx daemon has loaded the change or that an attack can no longer succeed.

Actual network-level containment, independent health probes, continuous packet capture or vulnerability-specific Windows patch checks are not implemented in this PR. For a live nginx pilot, the production integration must use the registered NginxQuarantineIncludeAdapter and independent HTTP/service-health verification instead of a caller-supplied always-VERIFIED lambda. This cannot be established from the file tests alone.

## Safety caveats and reviewer checks

- Issuer authentication is distinct from independent correctness. A trusted but incorrect operator assessment can still yield a signed proposal. Production needs independently grounded inventory and vulnerability-applicability checks.
- The caller supplies the verifier callback to the legacy executor. This handoff does not authenticate that callback's independence or trustworthiness. It is a serious remaining operational integration requirement.
- Approval receipt/reuse is handled by the existing executor and scoped to the exact change digest. The PostgreSQL event inbox never performs an external side effect.
- Existing quarantine content is kept, but cross-process coordination and race-free patching of a shared nginx include must be added before multiple workers change the same target.
- The case does not automatically infer which real asset is affected from package-version correlations. It requires a separate signed review backed by independently inspected evidence.
- No deployment, production patch, executed exploit, real intrusion containment or improved AI decision outcome is claimed.

## Next validation

Conduct an end-to-end authorized nginx laboratory test with the same two-stage signatures and direct HTTP evidence, including healthy unrelated routes and disruption measurement; then add a registered customer-owned staging deployment. Continue to maintain a hard human approval requirement for production.
