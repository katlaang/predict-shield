# V1: defense selection on validated findings

- `PROTOCOL.md`: the draft study, unregistered.
- `feasibility_validation.py`: Nuclei validates the DVWA SQL injection route under a signed lab scope, the gated change path quarantines it, and Nuclei retests. Run by `.github/workflows/v1-validation-feasibility.yml`. Not scored.
- The runner is `engine/predict_shield/validation_orchestrator.py`: owner-signed scope, PASSIVE / NON_DISRUPTIVE / INTRUSIVE tiers, intrusive never in production, pinned binary hash, recorded template-set digest, out-of-band interaction disabled, findings outside scope kept apart as alarms.
