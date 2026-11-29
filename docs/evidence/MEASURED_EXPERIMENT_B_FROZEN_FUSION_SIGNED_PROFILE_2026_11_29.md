# Measured post-response fusion and simulated signed-profile promotion, 2026-11-29

**Measured physical run:** [GitHub Actions 46311293781](https://github.com/katlaang/predict-shield/actions/runs/46311293781) **success**. Full artifacts ID `15330535473`; ZIP SHA-256 `fe397f9e74cb92ec2c8550cd73687f452d84968de40b9edf3b38ff70f05221d1`.

## Four frozen model components, instrumented application

- Original frozen OWASP Juice Shop v3.1 model **unchanged**, freeze SHA-256 `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`.
- Original four-component Cauchy fusion threshold **21.270439120732213**, never recalibrated from the measured requests.
- Actual `strace` host instrumentation attached to the experimental application process while the two paired HTTP trials executed. **14** syscalls total, **11** attributed to the login trial, **0** attributed to the benign request.
- Tracer SHA-256 `16804cb1ffae1a4ebc2b89dff05b3731ce13fbf53638ac4ce5d8d05718152489`.
- Benign product search: request novelty **0**, host novelty **0**, frozen response shift **0.2877387129241236**, IsolationForest anomaly score **0.39534510884331026**, frozen Cauchy combined score **0.0**, no alert.
- Controlled login-injection request: request novelty **9.700439718141093**, host novelty **0**, response shift **0.08084382899783193**, IsolationForest anomaly score **0.667133311176227**, frozen Cauchy score **167.27134699824936**, alert.
- All four combined components are evaluated **after** app execution. Response shift comes from the original inline observer before the posthoc scorer recomputes and combines frozen components. IsolationForest is the actual frozen model, not a placeholder.

**Critical limitations:** The fast benign request had no attributable traced syscall. An observed zero does not establish full syscall coverage. Host files/paths may differ from the application environment of model training; this is an instrumented laboratory replay, not a proof of online prevention or model generalization. The original model is **post-execution**; do not silently treat the resulting alert as an action capable of blocking its own triggering exploit.

## Simulated release, live profile activation and unapproved drift

- Two real application instances live, but **no real application software version upgrade took place**.
- The study explicitly stages a `SIMULATED_signed_optional_field_v1` release contract. An external Ed25519 signing process, outside the AI gateway, creates a bounded signed profile update. Only public verification material enters the gateway. Registry HMAC key is created and held in the separate signer process; not recorded or provided to the scorer.
- The independent development validation digest and release ID are from an **operator fixture**, not an actual production release artifact or independently measured dataset. This is an authorization-flow smoke test only.
- Applied optional `display_pref` field profile for `GET /rest/products/search` after a signed bounded approval, with the original model still frozen and intact.
- Before approval: the benign `display_pref=dark` request scored novelty **3.0**, alert. Three repeated unapproved suspicious values each scored **3.0**, remained alerted and did not modify the active profile.
- After signed approval: legitimate `display_pref=dark` scored novelty **0.0**, no alert. The same unapproved suspicious values each scored **7.584962500721156**, remained alerted and did not change the profile. Active signed profile digest was `2db252e0155f557ecd827c897360868245f8741445fc48a5f36e9eed2da12c63`.
- External registry advanced atomically to revision **1**, with signed claims bound to the resolved application digest and original frozen model.

**Critical limitations:** This does not establish automated benign drift detection, learning from unknown safe examples, resilience to distributed poisoning, authentic release-drift adaptation, or any population-level detection-rate benefit. Candidate promotion is explicitly signed, not AI-self-authorized.

## Interpretation
This experiment is supporting engineering evidence for a proposed adaptive web defense architecture. It must not be pooled into Paper 1's attack-detection denominators or used to claim model superiority. It does establish that the pre-request field model, actual post-request frozen IsolationForest/fusion, real host instrumentation, signature evidence, authenticated profile activation and append-only result handling can execute together inside an isolated Github Actions lab.

The separate crAPI and VulnerableApp live oracle campaigns are run under the `Experiment B live secondary-app oracle experiments` workflow, and must have their own verified outcome reports before being cited.
