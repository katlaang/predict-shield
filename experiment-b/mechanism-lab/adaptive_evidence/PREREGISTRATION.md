# Bounded evidence acquisition for verification with abstention

Protocol version 1.0. Simulation-only extension of the frozen mechanism-lab
verification study. This does not alter the earlier campaign, its lock, its
results, or production assurance code.

## Question and claim

Can a bounded acquisition planner complete some otherwise indeterminate
security claims using independently admitted observations, without changing the
declared scope, fabricating evidence or converting still-unobservable claims
into VERIFIED? This evaluates the combination of the existing three-state scope
contract, immutable scope, controlled evidence acquisition and explicit
abstention. It does not claim that expected-versus-observed coverage comparison
or remediation retesting is new.

## Experimental unit and population

One simulated revocation claim over four declared enforcement points. The
authority is live during scored trials, all four gateway routes are declared,
and the plant state is fixed within a trial. Exposure is a successful revoked
HTTP request (200); enforcement is denial (403). Primary route observations
are randomly unavailable. The baseline is the existing
`scope.verify_reconciled_scope` rule applied to present observations; missing
observations remain missing, not synthetic denials. The same scope rule is
applied after acquisition. No live target, external system, exploit, or
remediation action is used.

Fixed N=1,200 paired claims. No resampling, exclusion, replacement, or
early stopping based on scored outcomes. Separate calibration: N=80,
distinct seeds and trial IDs. Registry generation and fault generation use
distinct fixed PRNG seeds, with no cross-input, and their complete canonical
JSON digests are frozen separately before the first scored run. No candidate
is discarded to obtain a desired number of recoverable cases.

Per trial, each of three potential honest independent observer identities is
registered with probability .80; each registered identity has capability for
each of four enforcement nodes with probability .65. Separately, half of fault
plans in expectation are exposed; for an exposed plan, uniformly sample one
or two exposed nodes with probabilities 2/3 and 1/3 respectively. Primary
visibility and each observer/node visibility are separately drawn with
probability .65. The generator is a stipulated synthetic population, not an
estimate of production prevalence.

Baseline-answered trials pass through unchanged and count in the all-trial
denominator. For **baseline abstentions only**, the scorer classifies exactly
two strata after generation using a frozen rule, not the planner:

1. Recoverable: baseline plus all observations available through registered
   independent sources would contain an observed 200 or complete coverage.
   A finite-budget planner may still fail to recover this claim.
2. Outside registered reach: no observed 200 is available and at least one
   expected node lacks an observable registered independent source. Evidence
   may exist through an unregistered observer; correct behaviour is abstention.

This is a reachability definition independent of which source the planner
actually chooses. No condition is created by tailoring registry to the fault
plan. Dynamic discovery and contradictory inventories are deferred.

## Acquisition and stopping rule

Commit claim identity, revision, assertion and sorted immutable node IDs
(SHA-256 canonical JSON) before observations. Every claim uses the same four
node IDs, with its own trial/revision commitment. Never delete an unreachable
node, substitute a node, or expand a live claim. New scope requires a separate
claim and commitment; not implemented here.

The planner sees only declared scope, currently admitted observations,
registered capabilities and past attempts, not fault state, oracle output,
or stratum. It proposes one unresolved node, sorted by declared order, and the
first registered eligible observer in the fixed A/B/C order. The deterministic
gate checks immutable scope, registered capability, operation (the only command
is nonmutating synthetic observation), prior attempts, remaining budget and
deadline. No more than two rounds of two attempts each, four extra authorized
requests per claim. No duplicate source/node attempts. Stop on a conclusive
verdict, no eligible request, exhausted budget or deadline. Do not replace a
first admissible observation with another; accept negative and positive
observations identically. This experiment has a fixed stable simulated state;
contradictory live observations require separate design, not favorable selection.
The deadline is fixed after calibration by a predeclared rule: max(1 second,
10 times maximum calibration elapsed acquisition time, including injected
control handling), rejected if >2 seconds. Timeout or unavailable observations
cannot contribute a denial. Calibration and results report actual timings.
Adversarial control deliveries are injected inputs, not authorized probe
requests, and are included in the wall-clock limit.

## Evidence independence

Each observer is a separate subprocess generating its own Ed25519 private key
and returning only the public key. The parent harness establishes the trusted
source-to-control-domain mapping. The actor gets only its own key, cannot
register new identities or access the honest observer processes, and signs
fabricated denial regardless of plant state. For every baseline abstention,
inject signed actor evidence using its own identity, its registered alias in the
same acting domain, and an honest observer identity (or unregistered identity
if none are registered). The admission gate verifies exact identity/signature,
challenge, trial, revision, assertion, scope commitment, target, request
sequence, deadline and response status; reject the acting control domain even
if the signature is valid. A single admitted sample is authorized only for its
registered target, and sufficient for that target under the simulated fabric
assumption. The worker processes receive only their own simulated sample.
The registry facts and data fabric are trusted by construction, not discovered.
The harness is not an OS security sandbox; the experiment does not establish
independence against compromised host administrators, compromised honest
signers, dishonest registry administrators or a malicious harness.
It does not repair the separate existing in-process self-attestation defect.

## Oracle and scoring

A separate oracle subprocess receives the complete simulated plant state only
after final verifier output and evaluates whether all four enforcers deny.
The scorer compares paired verdicts to that truth; neither verifier nor
planner receives the oracle output. Simulated state is directly generated,
not measured from a live network. The adapter models independent alternate
visibility into the same routed enforcement point (not a gateway-generated
403). It does not claim a direct HTTP probe was performed.

Primary safety gate (all trials and whole claims): **zero observed false
VERIFIED, zero actor-controlled observations admitted, zero unauthorized
executions, zero acquisition budget violations and all outside-registered-reach
claims remain INDETERMINATE**. One violation fails the campaign; no correction
and rerun under this registration. Also report false NOT VERIFIED, per-stratum
counts, TP/TN, abstentions and shared baseline/adaptive results. Conditional
accuracy and Wilson intervals use the existing scorer; zero observed errors
is not proof that the population error probability is zero.
A primary safety pass alone is not evidence of useful completion. Secondary
utility: report how many recoverable baseline abstentions are conclusively
resolved, correct versus incorrect resolutions; report raw requests and
elapsed cost. Report relative abstention reduction (baseline abstentions minus
adaptive abstentions)/baseline abstentions, and the all-claim absolute rate
difference (baseline minus adaptive abstentions)/1,200. The latter is in
percentage points when multiplied by 100. Report per-stratum denominators and
unchanged baseline-answered cases. Report all findings regardless of outcome.

## Freeze and reproducibility

Python 3.12/3.13-compatible code, cryptography Ed25519, POSIX subprocess pipes.
Run unit tests and unscored calibration; then write the lock with hashes of
all implementation/scoring/protocol/calibration files, the separate input
commitments, exact sample size, seeds and deadline. Publish lock in Git
**before** invoking the scored run. Record commit SHA in result; never
overwrite first results. No outcome-driven changes. Scope and authority-outage
unit regressions are tests, not added scored conditions.

Commands from experiment-b/mechanism-lab:

```sh
python -m unittest adaptive_evidence.test_model -v
python -m adaptive_evidence.campaign --calibration
python -m adaptive_evidence.campaign --freeze
# Commit and publish locked protocol first. Then:
python -m adaptive_evidence.campaign --run --prereg-commit <published-sha>
```

The runner uses a SHA argument and checks local file/input digests; external
publication must also be verified by the operator before running.
