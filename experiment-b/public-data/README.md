# PUBCTX-1: Public dataset research preflight

Separate from the CTX-1 BOLA study and its existing frozen models. Tracks issue #246.

## Current stage

**Unscored feasibility only.** The code validates the format and a mirror-published SHA256 for the public 4.8KB LANL red-team archive. It does not download the 7.2GB authentication corpus, fit or score an AI, or establish a true false-positive rate. LANL unlabeled traffic is not verified benign.

- Protocol: experiment-b/public-data/PROTOCOL_PUBLIC_CONTEXT_LANL_DARPA_2026_12_13.md
- Ingestion check: experiment-b/public-data/lanl_preflight.py
- CI: .github/workflows/lanl-data-provenance-preflight.yml

This PR must remain open until independent reviewers approve exact data provenance, temporal partitioning, outcome handling and the registered baseline comparison. The proposed next phase requires persistent hosted data storage and a separate freeze before any heldout scoring.

For local reproducibility (not required for the user), the unscored tool can also be run with:
    python experiment-b/public-data/lanl_preflight.py --output lanl-source-feasibility.json

CI runs in a GitHub-hosted Ubuntu instance and uploads only its small source-manifest JSON.

## Git attribution and review hygiene

Use the **katlaang GitHub account**. For any command-line commits, explicitly configure:
    git config user.name katlaang
    git config user.email katlaang@users.noreply.github.com

The GitHub contents connector acts on behalf of the linked katlaang account but does not expose fields for overriding the raw Git commit author name/email. Verify raw author metadata before merging. No existing default branch history may be rewritten to change authorship without explicit authorization.

The public-data preflight must not be presented as detection accuracy, independently verified exploit success, model novelty or operational risk reduction. Keep all missing and negative results.
