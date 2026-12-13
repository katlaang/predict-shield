# Read-only installed npm package versus official OSV vulnerability evidence

**Lab integration, not a verified customer finding.** The goal is to replace self-declared CVE strings with observed installed software and external advisory evidence, beginning with one reproducible package ecosystem.

Module: engine/predict_shield/npm_osv_applicability.py
CI: .github/workflows/npm-osv-applicability.yml
Unit tests: engine/tests/test_npm_osv_applicability.py

## Evidence chain

1. An operator explicitly selects an authorized local npm project root and package name.
2. The module checks the installed package manifest, the package-lock entry, and the actual npm listing; all must agree on the **exact version**. Package name inputs cannot inject npm command-line options, symlinks escaping the root are refused, and no package installation or code execution is performed by the module.
3. The module queries the official OSV query endpoint for that exact ecosystem, package and version. All returned pages are required. It checks the requested CVE against primary IDs and aliases returned by OSV.
4. It emits source hashes and a record reading PACKAGE_VERSION_LISTED_FOR_CVE or NO_OSV_MATCH_FOR_CVE. Neither outcome means an exploit succeeded, and no-match does not mean the installation is safe. The report preserves exploitability=UNKNOWN and no execution.

The CI job creates a **disposable fictional workspace**, installs lodash 4.17.18 with lifecycle scripts disabled, and checks CVE-2020-8203 against the live official OSV service. This is an authoritative public advisory match for a particular installed package version, but it is not evidence of exposure, application reachability or real attack success. The source can fail or change; CI failure should be reported rather than declaring the target safe.

## Example operator command

    PYTHONPATH=engine python -m predict_shield.npm_osv_applicability \
      --project-root /approved/npm/project --package lodash \
      --cve CVE-2020-8203 --asset-id approved-asset-id \
      --output /immutable-evidence/npm-cve-record.json

No credentials or private source contents are sent to OSV: only package name and version. The local filesystem path and lockfile hashes remain in the local evidence report.

## Security / validation boundaries

This is not yet an independent enterprise asset-attestation service. All three local observations ultimately concern the same npm installation; signatures/authenticated agents and machine inventory are not implemented. OSV is a separate database, but version matching alone does not demonstrate practical exploitability. A locked npm package may be unused at runtime; a separate service exposure check is needed.

Do not automatically populate the existing field named confirmed_affected_cves from this correlation alone. Do not use this as authorization for production quarantine or remediation. The later asset registry must distinguish advisory-listed component, application vulnerability confirmed by authorized evidence, and actually exposed vulnerable service. A CVE may be absent from OSV and still affect a product.

## Next steps toward real operator matching

- Bind asset identities to authenticated inventory/host telemetry with fresh collected_at times, source registries and signed attestations.
- Integrate container image digests and SBOMs, operating system and Windows component versions, and approved cloud inventory queries, with independent source reconciliation.
- Add vendor/CISA/NVD applicability logic with explicit unknowns and human review of ambiguous ranges.
- Test on multiple **authorized real assets** with independent ground truth, measuring detection coverage, misses, false matches and time-to-assessment before enabling any change executor.

Official API documentation: https://google.github.io/osv.dev/post-v1-query/
Public advisory: https://github.com/advisories/GHSA-p6mc-m468-83gw
