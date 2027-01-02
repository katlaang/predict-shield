# PREDICT-SHIELD

**An open-source research framework that tests AI security methods against simple rules and standard tools, on data the methods have never seen.**

Every study is registered before its results are read. The data split, the methods, the alert or patching budget and the success criteria are written down and locked by SHA-256 hash. Results are reported whichever way they fall, and failed or void runs stay on record.

## Registered results

| Study | Data | Result | Record |
|---|---|---|---|
| Predicting next month's CISA KEV additions | 12 monthly forecasts, Oct 2025 to Sep 2026; 165 later additions | The model using EPSS as an input placed 20 of 165 in its monthly top 100, against 4 for EPSS alone: +1.33 points of precision at 100, 95% interval 0.58 to 2.17. No gain on industrial-control-system CVEs (13 cases). | [Results](docs/evidence/MEASURED_KEV_FORECAST_2026_11_28.md) |
| Finding compromised accounts in enterprise authentication logs | LANL (Kent, 2015), official files verified by hash: 509 million events; 122 compromised account-days in the untouched test window | At 10 alerts a day, context-aware ML caught 7, the strongest rule 4; the difference was within the uncertainty. At 50 a day, 23.8% against 8.2% (observed; no hypothesis was registered for that budget). | [Results](experiment-b/public-data/RESULTS_LANL.md) |
| Choosing a response in a port-operations testbed | 120 simulated incidents and false alarms over Modbus, MQTT and OPC UA | An evidence-based rule succeeded in 72 of 120, the learned selectors in 70 and 66, and the rule caused less disruption. | [port-testbed PR #8](https://github.com/katlaang/port-testbed/pull/8) (under review) |
| Anomaly detection on a historical benchmark | NSL-KDD, 22,544 held-out rows | Attack recall 66.86% at a 2.82% benign false-positive rate; several attack types were missed entirely. | [Evidence PR #138](https://github.com/katlaang/predict-shield/pull/138) |
| AI-generated detection rules | 33 held-out attack recordings | 0 of 33 detected: the model's replies were truncated JSON and no rule passed the acceptance gate. | [Record](docs/evidence/REAL_AI_RULE_SUGGESTION_NEGATIVE_RESULT_2026_11_19.md) |

A prospective test is running: the KEV forecast for December 2026 was committed on 28 November, before the month began, and is scored in early January 2027.

## What the framework does

1. **Discover** assets, services and their dependencies, with every record hashed.
2. **Assess** them against vulnerability advisories and rank what matters, including the KEV forecasting model.
3. **Detect** suspicious activity, for example compromised accounts in authentication logs, within a fixed alert budget.
4. **Propose** a response. A language model may suggest only actions from a registered catalogue, and advisory text is screened as untrusted input.
5. **Decide** through a deterministic policy gate that checks service-continuity budgets and risk limits. The model never makes the decision.
6. **Apply** an approved change with a signed, single-use approval, a snapshot and a dry run. Today this runs against lab infrastructure only.
7. **Verify** the outcome with an independent checker, and roll back automatically on anything short of VERIFIED.

The full capability record, including what is built and what is still needed, is in [the detailed status page](docs/DETAILED_STATUS.md).

## How studies are run

- The protocol and code are committed and locked by hash before the test data is read. A CI gate refuses to score if any locked file has changed.
- Test data is held out by time, by account or by site, and is scored once.
- Each AI method is compared with the strongest simple rule and with standard tools on the same data.
- Amendments are dated and explained in the protocol. Void runs are kept and reported.

## Research collaboration

We are looking for organisations willing to run a read-only pilot on their own historical data: vulnerability findings or authentication logs. Nothing is installed on their systems, the protocol is agreed and registered before any data is analysed, and the organisation receives a written report on its data. Contact Eunice Kamau, eunice.n.kamau@outlook.com.

## Quick start

Requirements: Python 3.12, Docker with Docker Compose, and a Docker environment able to build Java 25 images.

Run the Python evidence-engine tests:

```bash
PYTHONPATH=engine python -m unittest discover -s engine/tests -v
```

Bring up the isolated, localhost-only mechanism lab to see fixes applied and verified:

```bash
cd experiment-b
export LAB_TOKEN="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')"
export LAB_ORACLE_TOKEN="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')"
docker compose up --build -d
python integration_smoke.py
docker compose down
```

The [unified pipeline guide](docs/development/UNIFIED_LOCAL_AI_VULNERABILITY_PIPELINE.md) shows how to run the AI case pipeline against a local model.

## Documentation

- [Detailed capability status](docs/DETAILED_STATUS.md)
- [Evidence index](docs/evidence/README.md)
- [Architecture notes](docs/architecture/README.md)
- [Experiment B guide](experiment-b/README.md)
- [Engineering roadmap](docs/development/ROADMAP.md)
- [Development history](docs/development/CHANGELOG.md)

## Safety

The mechanism lab deliberately reproduces incorrect authorization decisions for testing. Run it only on an isolated machine, never on the internet, production infrastructure or operational systems. Keep credentials and raw oracle observations out of source control. Nothing in this repository authorizes unattended action against a real network.

## Licence

Apache License 2.0; see [LICENSE](LICENSE). Copyright Eunice Kamau.
