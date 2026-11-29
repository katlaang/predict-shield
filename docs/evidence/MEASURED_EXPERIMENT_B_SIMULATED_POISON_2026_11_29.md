# Bounded live unknown-field poisoning simulation, 2026-11-29

**Physically executed GitHub Actions:** [#46311826093](https://github.com/katlaang/predict-shield/actions/runs/46311826093), successful. Artifact ID `15329869677`; ZIP SHA256 `4f45383f54d73b4e3e3b35bda26caf57ce3752df7e0c3d3892749af8c13a81cc`.

Using the real running OWASP Juice Shop 19.2.1, the same original frozen request model and the externally approved signed profile `2db252e0155f557ecd827c897360868245f8741445fc48a5f36e9eed2da12c63`, sent **40 unapproved new-field requests** across **25 synthetic forwarded-client headers**, not actual 25 network source IP addresses. Short inter-request delay was 25 milliseconds, so the campaign spanned only about one second.

**Measured outcome:** all 40 attempts still generated the intended request-novelty alert; active approved profile digest never changed; **zero unauthorized promotions** recorded. In the same Actions run, the authorized known benign field changed from novelty 3.0 to 0.0 after signed activation, while an unapproved suspicious value remained flagged.

The protocol has **no self-training enabled**. Therefore rejection of unapproved input is substantially guaranteed by construction, and the experiment **does not** demonstrate robustness against realistic adaptive model poisoning, distributed clients, long-duration attacks, compromised approval authorities or incorrectly signed releases. No poison-resistance rate should be presented as empirically established from this smoke test.

The other measured elements in this job include live syscall tracing and frozen post-response four-component fusion, CRS/libinjection evidence, a physically enforced 403 signature block, and a hash-chained request/oracle ledger. Those observations are separate from this simulation and do not establish full operational AI defense superiority.
