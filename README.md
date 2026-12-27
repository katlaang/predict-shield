# PREDICT-SHIELD

An AI-enabled cybersecurity research prototype for predictive threat intelligence, risk assessment and policy-governed adaptive defense.

PREDICT-SHIELD brings advisory analysis, action proposals, policy checks and independent outcome verification into a traceable workflow. It is intended for research on critical infrastructure and network operators. **It is not ready for unattended production deployment.**

## How it works

1. Discover assets and collect available dependency evidence.
2. Match advisories and assess exposure.
3. Use a model to propose actions from a registered catalog.
4. Screen proposals against policy, evidence and service budgets.
5. Apply eligible changes in the registered lab environment.
6. Verify outcomes independently and roll back changes that fail verification where the executor supports rollback.

The model cannot authorize execution. Coverage and enforcement depend on the specific adapter and workflow.

## Evidence and limitations

- **Verification:** Controlled lab workflows exercise remediation checks, approval boundaries and rollback. See the [evidence index](docs/evidence/README.md).
- **Detection:** A historical NSL-KDD evaluation reported 66.86% attack recall and 2.82% benign false-positive rate. A separate rule-generation run accepted no proposed rules and detected 0 of 33 selected held-out attack recordings. Neither establishes performance on live operator traffic. See the [detection evidence](docs/evidence/REAL_AI_RULE_SUGGESTION_NEGATIVE_RESULT_2026_11_19.md) and [benchmark PR](https://github.com/katlaang/predict-shield/pull/138).
- **Deployment:** End-to-end changes have been exercised on controlled infrastructure. Live operator integration, field validation and production-scale operation remain open.

The [detailed capability record](docs/README_EVIDENCE_ARCHIVE.md) preserves the previous README's experiment descriptions and limitations.

## Quick start

For the Python engine tests, use Python 3.12 from the repository root.

```bash
PYTHONPATH=engine python -m unittest discover -s engine/tests -v
```

For the isolated mechanism lab, use Docker Compose with support for Java 25 images. Follow the [Experiment B guide](experiment-b/README.md) for setup, credentials and scope.

## Documentation

- [Architecture](docs/architecture/README.md)
- [Unified AI pipeline](docs/development/UNIFIED_LOCAL_AI_VULNERABILITY_PIPELINE.md)
- [Evidence index](docs/evidence/README.md)
- [Engineering roadmap](docs/development/ROADMAP.md)
- [Asset dashboard](dashboard/README.md)

## Safety

The lab intentionally includes vulnerable services. Keep it isolated. Do not expose it to the internet or use it for unattended changes to operational systems. Keep credentials and private evidence out of source control.

Licensed under [Apache 2.0](LICENSE).
