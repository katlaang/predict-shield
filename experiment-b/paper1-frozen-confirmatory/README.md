# Paper 1 confirmatory physical laboratory campaign

See [protocol.md](protocol.md) for the prespecified comparison. `campaign.py` executes three freshly reset DVWA sessions using the original frozen v3 detector. It reports verified attack successes, failed attack attempts, synthetic benign alerts, and both field-only and full fusion detector outcomes. The GitHub Actions workflow attaches raw per-request decision records and SHA-256 manifests as downloadable artifacts.

This is a real, authorized local DVWA laboratory experiment. The attack families have been used in prior work and **are not previously unseen families**. New benign value patterns and a mock new parameter are synthetic. This experiment cannot establish behavior on production sites or true cross-application transfer.

The workflow's result is unknown until it completes. Do not cite tests of scoring code as empirical evidence.
