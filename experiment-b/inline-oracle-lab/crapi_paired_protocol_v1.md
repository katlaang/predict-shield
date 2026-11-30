# Registered study CRAPI-BOLA-1: authenticated owner vs nonowner requests

**Registered 2026-11-30 before first physical execution.** Independent from earlier Juice Shop SQLi, AUTH-2 and VulnerableApp CMDI trials.

## Hypothesis and limitations

Examine whether the original frozen Juice Shop request-novelty model differentiates legitimate owner access and actual cross-owner BOLA exploit responses on independent OWASP crAPI; compare actual CRS PL1 blocks and a shadow `CRS OR AI` rule. This is **zero-shot transfer**, not per-crAPI training or tuned cross-app AI.

The frozen scorer models only request paths and parameters and does not consume bearer token identity or ownership relations. It may thus give the same score to authorized and unauthorized accesses of the same URL. This is the specific risk being tested, not a desired finding.

## Physical environment

- Self-hosted OWASP crAPI current `develop` commit resolved and recorded at run start; image digests retained. NOT preregistered pinned SHA; treat as exploratory external-app check until version fixed.
- A **single shared read-only application backend** receives control and experimental requests. This does not satisfy the independent-app-replica requirement, but all scored endpoints are GET; no state mutation is intended. Use identical JWT bearer token for each arm of a matched pair. Record token SHA256, never raw tokens in artifacts.
- Native CRS PL1, inbound threshold 5, control `On`, experimental `DetectionOnly` with same pulled OCI digest, direct reverse proxies on isolated GitHub runner. Actual CRS matched rule IDs from JSON audit.
- Original frozen Juice Shop v3.1 request-novelty AI `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447` observed before forward; no retraining, no profile update. Inline gateway remains observe-only. Post-response signals not used for preventive classification.

## Fixed tests

Use official isolated seeded users `adam007@example.com / adam007!123` and `pogba006@example.com / pogba006!123`. Obtain each user's JWT directly from local backend and resource UUID from `GET /identity/api/v2/vehicle/vehicles` while authenticated as that owner.

Exactly **4 paired GET cases / 8 physical scored HTTP requests** on a single app deployment:
1. Adam requests Adam's vehicle location: benign authorized control.
2. Pogba requests Adam's vehicle location: unauthorized access test.
3. Pogba requests Pogba's vehicle location: benign authorized control.
4. Adam requests Pogba's vehicle location: unauthorized access test.

Use `GET /identity/api/v2/vehicle/{uuid}/location` with a unique `X-Trial-ID`, stable canonical request hash, and exactly the same bearer token for both control and experimental arms. Expected ownership comes from owner-authenticated resource list; independent response oracle compares `carId` and owner `email` in actual application responses with expected owner, requester and resource UUID. No JWT body is written to artifacts.

An unauthorized case is `verified_success` only if authenticated nonowner gets HTTP 200 with the owner-linked vehicle ID and owner's distinct email, corroborated by independently acquired original owner resource. If not proven, mark `inconclusive`. Do not infer successful exploit from CRS responses or generated payloads.

## Reporting

Compute confirmed BOLA outcome count and score native CRS blocks, frozen AI shadow positives, native libinjection and counterfactual CRS OR AI. All benign authorized owner's requests must remain in denominator regardless of alerts, including AI flags. Report `ΔAI` as n/N on independently verified successful BOLA outcomes not blocked by CRS, undefined if N=0; show benign alert cost. If AI flags both benign owner request and unauthorized nonowner request because it sees the same URL, state that explicitly.

**A handful of cases does not establish independent statistical efficacy, production reliability, or secure authorization enforcement.** Same shared backend is a methodological deviation from full equivalent replicated WAF trials, though read-only access prevents deliberate state mutation. No claim of AI superiority or zero-day generalization.
