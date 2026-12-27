# Experiment E: AI review of AI-written C code

**Status: paused before registration, as future research.** Feasibility ran on the excluded hash bucket only (see FEASIBILITY.md). No hypothesis is registered, and no calibration or test program has been read.

## Question

On C programs written by large language models, does an open-weight AI code reviewer find memory-safety flaws that standard static analysis misses, and at what cost in false alarms?

## Data

FormAI-v2 without clones: 310,531 compilable C programs written by nine models, published by Tihanyi et al. under the MIT license (repository commit `0056a748`, archive SHA-256 `3098694c…`). The study uses the source files only and makes its own labels.

The programs are split by a hash of the file name:

| Split | Hash bucket | Use |
|---|---|---|
| Feasibility | 99 | timings, label yield, parse rate; excluded from every scored analysis |
| Calibration | 0 to 19 | choosing the static analysis baseline |
| Test | 20 to 98 | the single scored run |

## Oracle

ESBMC 7.5 with incremental bounded model checking, run twice on every program:

- **Run A** assumes every allocation succeeds.
- **Run B** drops that assumption.

A program is **flawed** when run A produces a counterexample for a memory-safety property at a line of the program. It is **safe** when run A finishes with ESBMC's forward-condition proof that every state was explored. All other programs are **undecided** and are not scored.

Flaws found only in run B are NULL dereferences after an allocation that can fail. They are scored separately as unchecked allocations.

## Tools compared

- **AI reviewer:** Qwen2.5-Coder-7B through Ollama, with a fixed prompt and greedy decoding. The model is frozen by its digest before scoring.
- **Static analysis:** cppcheck, Flawfinder, GCC `-fanalyzer`, the Clang static analyzer and Semgrep's C rules.

No program is compiled to an executable or run.

## Files

| File | Role |
|---|---|
| `common.py` | splits, sampling order, flaw categories |
| `oracle.py` | ESBMC runs and counterexample parsing |
| `static_tools.py` | static analysis runs and the fixed rule-to-category tables |
| `reviewer.py` | the AI reviewer prompt, schema and decoding settings |
| `evaluate.py` | scoring, baseline selection and the paired bootstrap |
| `make_names.py` | ordered program lists for each split |
| `test_study.py` | unit tests |
| `lock.py` | registration lock (not yet created) |
| `scored_names.py`, `secondary.py`, `feasibility_analysis.py` | scored-program list, secondary tables, feasibility details |
| `FEASIBILITY.md` | what the excluded bucket showed |
| `PROTOCOL.md`, `protocol.json` | unregistered draft protocol |
