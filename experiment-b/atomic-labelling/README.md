# Atomic labelling: ground truth recorded while emulation runs

**Status: harness implemented and unit tested; no emulation campaign has been run with it yet.**

This records what adversary emulation actually did, at the moment it did it, so
detector evaluation can be scored against labels nobody had to reconstruct
afterwards.

The DARPA evaluations elsewhere in this repository join detector output against
a label mapping derived from a recorded corpus. When a method scores badly
there, it is hard to separate a weak method from a weak mapping. A label
written at execution time removes that ambiguity: the harness knows which
technique it asked for, on which host, between which two instants, and whether
cleanup succeeded.

## What it does not do

It does not contain, copy or generate technique commands. A plan pins each
atomic by technique id, GUID and the SHA-256 of its YAML definition; the
commands live in the [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
checkout. Execution wraps Red Canary's own `Invoke-AtomicTest` rather than
reimplementing an execution engine, so this directory is instrumentation around
a published tool.

It is also not a detection result. It produces labelled telemetry. Whether any
detector finds the activity is a separate question, measured separately.

Two limits on what the labels mean, both of which matter before anyone scores
a detector against this data.

A window contains the emulated technique *and everything else the host did at
the same time*. The join therefore sets `in_attack_window`, not `is_attack`:
an event inside a window is co-temporal with an atomic, not proven malicious.
Reading window membership as an attack label is only sound on a host running
nothing else, and even then it sweeps up the technique's incidental activity.

An atomic that exited non-zero produces no window by default. The invocation
failed or timed out, so the interval holds ordinary host activity rather than
the technique, and a window over it would label that activity as co-temporal
with an attack that never ran. `include_failed=True` overrides this for the
timeout case, where partial activity may exist, and every window records which
choice produced it.

A zero exit status means `Invoke-AtomicTest` ran the command, not that the
technique achieved anything observable. Plenty of atomics exit cleanly having
done nothing. `effect_verified` is therefore `None` until a per-atomic
post-condition check populates it, and `coverage` reports how many remain
unverified. No such check exists yet.

## Safety

Atomics change the machine they run on by design: they create files, spawn
processes and alter configuration. Run them only on a disposable host you own
and can rebuild.

Three guards sit in front of execution.

* `--plan-only` is the default. Without `--execute`, nothing runs, and the
  labels it writes carry `executed: false` and produce no attack windows.
* `--execute` additionally requires `--marker` pointing at a file you created
  by hand on that host containing the text `disposable emulation host`. A plan
  cannot run somewhere nobody intended it to.
* The plan's digests are re-checked against the checkout before anything runs,
  so an edited atomic halts the run rather than producing a label that
  misdescribes it.

Selection is conservative by default. Atomics requiring elevation, offering no
cleanup command, or taking input arguments without defaults are excluded unless
explicitly allowed, because a host that cannot be returned to a known state
produces wrong labels for every run after it. Cleanup runs for every executed
atomic and its exit status is recorded; a failed cleanup is reported loudly at
the end of the run.

## Prerequisites

Python 3.10+ and PyYAML for planning. For execution, PowerShell (`pwsh`) with
Invoke-AtomicRedTeam installed on the emulation host, and a local
atomic-red-team checkout.

## Run

Freeze a plan:

```bash
git clone --depth 1 --filter=blob:none https://github.com/redcanaryco/atomic-red-team /path/to/art
python atomic_plan.py --atomics /path/to/art/atomics --platform linux \
    --technique T1059 --technique T1053 --out plan.json
```

See what it would do, changing nothing:

```bash
python atomic_runner.py --plan plan.json --atomics /path/to/art/atomics
```

Execute on a disposable host:

```bash
echo 'disposable emulation host' > /var/tmp/DISPOSABLE_EMULATION_HOST
python atomic_runner.py --plan plan.json --atomics /path/to/art/atomics \
    --execute --marker /var/tmp/DISPOSABLE_EMULATION_HOST \
    --host lab-01 --out labels.jsonl
```

Join the labels onto collected telemetry:

```python
from pathlib import Path
import atomic_labels as L

labels = L.load_labels(Path("labels.jsonl"))
windows = L.attack_windows(labels, pad_before_s=0, pad_after_s=30)
marked = L.label_events(events, windows)          # events need host and epoch
print(L.coverage(labels, windows, events))
```

## Two things the padding and coverage report exist for

`attack_windows` takes its padding as an argument and writes the value into
every window it produces. Telemetry lags the behaviour that caused it, so a
window usually needs a tail, but choosing that tail after seeing the scores is
how a null turns into a result. Fix it in advance and it stays visible in the
output.

`coverage` reports atomics that executed and produced no telemetry at all.
Those are holes in the ground truth rather than detection failures, and they
have to be visible before anyone scores a detector against the data. It also
lists cleanup failures, which mean the host is no longer in a known state.

## Smoke check against the real corpus

Planning all Linux atomics from a current checkout selects 140 tests across 59
techniques and excludes 1,810, broken down by reason: 1,515 unsupported on the
platform, 164 requiring elevation, 128 without a cleanup command, and 3 with
input arguments lacking defaults.

## Unit tests

```bash
python -m unittest discover -s experiment-b/atomic-labelling -p "test_*.py" -v
```

24 tests cover selection, digest binding, the host guard, window padding, the
exclusion of failed invocations, the telemetry join, and the reporting of
unverified effects.
