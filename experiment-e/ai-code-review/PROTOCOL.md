# Experiment E protocol: AI review of AI-written C code

**UNREGISTERED DRAFT. The study is paused as future research (see FEASIBILITY.md). Nothing in this file is locked, and the placeholders below are unfilled.**

To be registered after the feasibility runs on the excluded hash bucket (runs 49129615894, 49135849538 and __R2RUN__) and before any calibration or test program was labelled, analysed or reviewed. Copyright Eunice Kamau, Apache-2.0.

## Question

On C programs written by large language models, does an open-weight AI code reviewer find memory-safety flaws that standard static analysis misses, and at what cost in false alarms?

## Data

FormAI-v2 without clones (Tihanyi et al., MIT license): 310,531 compilable C programs from nine models (CodeLlama-13B, Falcon-180B, Falcon2-11B, Gemini Pro, Gemma-7B, GPT-3.5, GPT-4o-mini, Llama2-13B, Mistral-7B). Repository commit `0056a748b8a087e533be94a3ad2b2135065b0102`; archive SHA-256 `3098694cee2f4eb37e19d4c2bb7f0c2a5e053c50169a9a4679b1c3b4f6dd03c4`. FormAI's own labels are not used.

Programs are assigned by SHA-256 of the file name, modulo 100: bucket 99 is the feasibility bucket and is excluded from every scored analysis; buckets 0 to 19 form the calibration split; buckets 20 to 98 form the test split. Within a split, programs are taken in a fixed pseudo-random order per generating model (`common.sampling_order`), the same number from each model:

| Split | Seed | Programs per generating model | Programs |
|---|---|---|---|
| Calibration | `calibration-2026-12-13` | __CALN__ | __CALT__ |
| Test | `test-2026-12-13` | __TESTN__ | __TESTT__ |

No program is compiled to an executable or run. All tools read source text; ESBMC reasons symbolically.

## Oracle

ESBMC 7.5.0 (release archive SHA-256 `900bdd69…`), incremental bounded model checking, up to 30 unwinding steps, all properties, 40 seconds per run:

- **Run A** with `--force-malloc-success`: every allocation succeeds.
- **Run B** without it, run on every program that run A labels.

Labels come from run A:

- **FLAWED:** a counterexample for a memory-safety property (out-of-bounds access, NULL dereference, invalid or freed pointer) at a line of the program. A violation reported inside ESBMC's C library models is placed at the last program line of its counterexample trace.
- **SAFE:** ESBMC reports that the forward condition proved all states reachable within the bound, so no execution violates the checked properties.
- **UNDECIDED:** everything else (timeouts, unknown results, parse errors). Not scored.

**Unchecked allocation sites** are NULL dereference sites present in run B and absent from run A. They are scored only in a secondary analysis. A finding within 3 lines of such a site, and not within 3 lines of a run A site, counts neither as a detection nor as a false alarm.

**Eligibility.** ESBMC gives a library function it has no body for an unconstrained result, which for a pointer-returning or memory-writing function can produce counterexamples no real run has. Feasibility found 11 of 49 flawed programs whose only flaws were invalid-pointer reports of this kind (`readdir`, `gethostbyname`, `localtime`, `mmap` and similar). A program is eligible only if every bodiless function ESBMC reports in runs A and B is on the allowlist in `common.ALLOWED_BODILESS`: functions that return no pointer and write no program memory. The list was written from the functions' signatures, before calibration.

## Tools

**AI reviewer.** Qwen2.5-Coder-7B (`qwen2.5-coder:7b`, Ollama digest `dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364`) served by Ollama 0.40.22 (image `ollama/ollama@sha256:d7edb565…`) on a CPU-only runner, temperature 0, seed 7. Two prompt variants, defined in `reviewer.py`:

- **R1** (fingerprint `113f1e11…`): the reply is constrained to the findings JSON schema. Written before feasibility.
- **R2** (fingerprint `74a056ac…`): the model reasons in free text, then ends with `FINDINGS:` and the same JSON. Added after feasibility showed R1 returning no findings for 96% of programs; written before R2 had reviewed any program.

Neither prompt is changed after registration.

**Static analysis baselines**, each mapped to the study categories by the fixed tables in `static_tools.py` (unmapped rules are not scored):

- cppcheck 2.13.0 (warning, style and portability checks, inconclusive on)
- Flawfinder 2.0.19 (default minimum level)
- GCC 13.3.0 `-fanalyzer`
- Clang 18.1.3 static analyzer (core, unix, security, alpha.security, alpha.unix.cstring)
- Semgrep 1.189.0 with the C rules of semgrep-rules commit `42b26ef1…`
- the union of all five

## Measures

- **Site:** a distinct program line with a run A memory-safety violation in an eligible FLAWED program.
- **Detection:** a tool detects a site if it reports a finding of category BND, NULL or PTR within 3 lines of it.
- **Site recall:** detected sites divided by all sites.
- **False-alarm rate:** the share of eligible SAFE programs on which the tool reports any BND, NULL or PTR finding outside neutral lines.

## Calibration choices (made once, on the calibration split)

1. **Baseline:** among the five static tools and their union, the configuration with the highest site recall minus false-alarm rate. Ties go to the earlier entry in the order cppcheck, GCC, Clang, Semgrep, Flawfinder, union.
2. **Reviewer variant:** R1 or R2, by the same criterion; ties go to R1.

The choices are written to `selection.json`, committed, and verified against the calibration run's artifact before scoring.

## Hypotheses (test split, scored once)

Paired cluster bootstrap over programs, FLAWED and SAFE programs resampled separately, 10,000 resamples, seed 2026121301.

- **H1 (primary):** the reviewer's site recall exceeds the baseline's. Supported if the one-sided 95% lower bound of the difference is above 0.
- **H2:** the reviewer's false-alarm rate is no more than 10 points above the baseline's. Supported if the one-sided 95% upper bound of the difference is below 0.10.
- **H3:** the reviewer adds detections to the baseline. The union of the two is compared with the baseline alone, and H3 is supported if the one-sided 95% lower bound of the recall gain is above 0. The added false-alarm rate is reported with a two-sided 95% interval.

## Secondary analyses (descriptive)

`secondary.py`: every configuration's recall and false-alarm rate; recall by flaw category; recall and false-alarm rate by generating model; detection of unchecked allocation sites; the reviewer's parse rate and run time.

## Reporting

All results are reported whether or not they support the hypotheses, including undecided and ineligible counts. A run that fails for infrastructure reasons is kept and reported, and is re-run unchanged. Any change to a locked file fails the registration gate. There is no deviation path for the scored test.

## Limits known in advance

- SAFE is a proof only for ESBMC's default properties within its C library models. A real flaw of another kind can exist in a SAFE program.
- FLAWED and SAFE programs are those ESBMC can decide within 40 seconds. They are smaller and simpler than the undecided ones.
- The reviewer may have seen FormAI programs in training. The dataset is distributed as compressed archives, which makes verbatim exposure less likely without ruling it out.
- One 7B open-weight model is tested on a CPU. Larger models may behave differently. This study does not measure them.
