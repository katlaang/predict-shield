# Experiment E feasibility (excluded hash bucket 99 only)

**Status: paused before registration on 13 December 2026, as future research.** No calibration or test program has been labelled, analysed or reviewed. The protocol in `PROTOCOL.md` is an unregistered draft. Sample sizes are left blank, and nothing is locked.

All figures below come from bucket 99, which the draft protocol excludes from every scored analysis. They are pipeline checks and do not test any hypothesis.

## Runs

| Run | What it did |
|---|---|
| 49129615894 | Feasibility: 270 programs (30 per generating model). ESBMC runs A and B on all of them; five static tools; reviewer R1 |
| 49135849538 | Detailed analysis of 49129615894's artifacts |
| 49136344657 | Reviewer R2 on the 55 labelled, eligible programs of the bucket. Its report job prints R1 and R2 side by side |

## Oracle yield (270 programs)

| Label | Programs |
|---|---|
| FLAWED | 49 |
| SAFE (forward-condition proof) | 32 |
| UNDECIDED | 189 |

Run A ended in a timeout for 108 programs, an unknown result for 65 and a parse error for 8. Mean ESBMC time was 18 seconds for run A and 15 for run B.

There were 78 flaw sites in the 49 flawed programs. The most common kinds:
- out-of-bounds array accesses;
- invalid-pointer dereferences;
- NULL dereferences, some of them inside ESBMC's library models and traced back to the program line.

**Artifact found.** In 11 of the 49 flawed programs, the only flaws were invalid-pointer reports involving library functions ESBMC has no body for (`readdir`, `gethostbyname`, `localtime`, `mmap` and others). An unconstrained pointer result creates these counterexamples, so they are not real bugs. The draft protocol therefore adds an allowlist rule (`common.ALLOWED_BODILESS`). After that rule, 55 of the 270 programs (20%) were labelled and eligible.

## Descriptive figures on the bucket (before the eligibility rule)

| Configuration | Site recall | False-alarm rate on SAFE |
|---|---|---|
| cppcheck | 6.4% | 9.4% |
| GCC -fanalyzer | 7.7% | 0.0% |
| Clang analyzer | 21.8% | 6.3% |
| Semgrep | 11.5% | 31.3% |
| Flawfinder | 30.8% | 40.6% |
| Union of the five | 51.3% | 56.3% |
| Reviewer R1 (Qwen2.5-Coder-7B, schema-constrained) | 5.1% | 0.0% |

Reviewer R1 parsed 270 of 270 replies, averaged 44 seconds per program, and returned an empty list for 96% of programs. That led to variant R2, which reasons in free text before giving its JSON answer. R2 was written before it reviewed any program and takes about 2.6 minutes per program on a CPU runner.

## Cost of the planned study

At about 20% labelled-and-eligible yield, 250 safe and 250 flawed test programs would need roughly 2,500 to 3,000 oracle runs (about 20 runner-hours) plus reviewer time. That is feasible on GitHub-hosted runners across 20 shards.

## Pinned inputs recorded so far

- FormAI commit `0056a748`, archive SHA-256 `3098694c…`
- ESBMC 7.5.0, zip SHA-256 `900bdd69…`
- `qwen2.5-coder:7b`, digest `dae161e2…`
- Ollama 0.40.22, image `sha256:d7edb565…`
- prompt fingerprints: R1 `113f1e11…`, R2 `74a056ac…`
- cppcheck 2.13.0, Flawfinder 2.0.19, GCC 13.3.0, Clang 18.1.3
- Semgrep 1.189.0, rules commit `42b26ef1`

## To resume

1. Read R2's results in run 49136344657.
2. Fill in the calibration and test sizes in `PROTOCOL.md` and `protocol.json`.
3. Run `lock.py create`.
4. Set `STAGE` to `label-calibration`.

Because the bucket-99 results were seen before registration, the registered protocol must cite them as feasibility only, and neither prompt may change after that point.
