# Measured independent exploit success on two additional applications, 2026-11-29

## OWASP crAPI: physically verified cross-user BOLA / IDOR

**Run:** [GitHub Actions #46311707246](https://github.com/katlaang/predict-shield/actions/runs/46311707246), crapi-oracle job **success**.

- Artifact `15330311486`, ZIP SHA256 `7831a2c9f452edf58843b6b916e3aa375e1f7ed03ee07a0694c8fbac165ae236`.
- Official OWASP/crAPI pinned runtime source commit `b5fc307f3e5f875809b095b771108ef342a33724`, its images pulled and their digests logged in the evidence archive. The published seed credentials were applied only to the isolated GitHub-local container network.
- User A (`adam007@example.com`) logged in and successfully retrieved an owner-linked vehicle location, **HTTP 200**. The vehicle identifier was first obtained from the authenticated owner's vehicle list (UUID, not numeric DB ID).
- Distinct User B (`pogba006@example.com`) logged in, submitted the same owner vehicle UUID to `/identity/api/v2/vehicle/{uuid}/location`, and received **HTTP 200** with the same `carId` and the original owner's email.
- Independent state comparison of owner and non-owner sessions yielded `verified_success` for unauthorized vehicle location access. The vehicle identifier itself is represented by SHA256 `b1275ef957498c9c3a536ddef05ddfb866d93fb1259b33b8370aacdebb7dd490`.
- The artifact `crapi-evidence.json` contains both separately recorded application response bodies and the two statuses. No account JWT or password is written into this output.

## OWASP VulnerableApp: physically verified command injection

**Run:** [GitHub Actions #46312099476](https://github.com/katlaang/predict-shield/actions/runs/46312099476), vulnerableapp-oracle job **success**, following an initial unsuccessful startup attempt.

- Artifact `15330611312`, ZIP SHA256 `c364ff6b1183dbf6321dd8979c523f8cc07680af4f00c6521fdb42ac0d50b6d1`.
- Started the official `sasanlabs/owasp-vulnerableapp` published container with `unsafe` profile on loopback, recording the resolved image digest.
- Issued one controlled test to `GET /VulnerableApp/CommandInjection/LEVEL_1` using a unique run-specific sentinel filename in `/tmp`. The HTTP response was **200**.
- A **separate Docker exec** check confirmed that the sentinel file was absent before, and present after, the request. Oracle result `verified_success` for execution of the intended controlled shell side effect. The run-specific sentinel path is archived by SHA256 `1ab34d1b77dccc3459a0dd9e2833c7c6bc67366bd9d0989b37ea58c5c68ef4a6`.
- First startup attempt was invalid because the app's `public` profile required `DB_APP_PASSWORD` (not set). Corrected to the self-contained `unsafe` profile before successful exploitation; first failed job cannot be treated as a security test result.

## Scientific scope

These are **two single-case exploit oracle demonstrations on actual live self-hosted applications**. They validate the capability to establish a ground-truth unauthorized effect by independent application observations on two applications beyond DVWA and Juice Shop.

**They do not measure PREDICT-SHIELD AI detection for these exploit families.** Neither the crAPI BOLA nor the VulnerableApp command-injection case was passed through the same full PREDICT-SHIELD / CRS inline comparison used for the Juice Shop golden trial. No claim of `ΔAI`, false-positive rates, attack-family generalization, efficacy across critical infrastructure, robustness to real distributed poisoning, or statistically significant superiority follows.

The next research experiment must route these and additional independently pre-registered attack families and realistic benign requests through equivalent WAF/AI arms, preserving an independent success oracle and versioned telemetry records.
