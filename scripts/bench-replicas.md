# Performance comparisons across executable copies

`bench-ab.py` measures repeated runs of two saved files. Its uncertainty does
not include differences between copies of those files. We observed identical
Linux executables differing by approximately 0.6–1.1% between saved copies,
enough to reverse a sub-percent performance decision. The underlying kernel
or hardware mechanism has not been established.

Use `bench-replicas.py` when deciding whether a change stays within a small
cumulative slowdown budget. It creates fresh executable copies for every
block, randomly assigns implementations to creation slots, warms them, and
measures balanced cyclic/reverse execution orders. Copies use distinct inodes
and userspace byte copying; symlinks, hard links, and reflinks are not used for
the measured files. Copying, warming, and output validation are untimed.

Each replica block contributes **one** median paired log ratio. Confidence
bounds operate on these block observations; increasing inner repetitions does
not pretend to increase the number of independent file replicas. The estimand
is the median block effect, including inner-round measurement noise, rather
than the mean time across an arbitrary population of programs.

Create a plan before collecting acceptance samples.

## Development cadence

The 128-block example below is a confirmation run, not the default development
loop. Iterate with correctness tests, targeted hardware counters, and short
timing screens on the affected workload plus a serial/no-op control. Use those
screens to reject clear regressions and prioritize candidates, not to certify
sub-percent neutrality. A small replica pilot can help expose copy sensitivity;
its bounds may be too wide to make an acceptance decision.

Batch promising changes before running the full confidence-bound gate. Choose
its sample count from separate pilot data, estimate its wall-clock cost, and
agree on the checkpoint before launching it. Keep the campaign baseline,
correctness checks, and acceptance budget fixed. Inconclusive results are not
permission to repeat or extend a gate until it passes. The sample count in this
example is not a universal requirement.

## Screen and confirm modes

Use [bench-replica-plan.py](bench-replica-plan.py) to derive a **new plan** from
an existing replica plan. It does not run benchmarks. It preserves workload
commands/checkers, all declared inputs, output-validation mode, host controls,
confidence and budget. The source plan is not modified. Pick a fresh seed and
new destination/report names for each experiment. Source arm names below are
examples; select the names in your own plan.

For iteration, explicitly select the affected workload and relevant regression
controls; do not choose them by which measured fastest:

```sh
uv run --script scripts/bench-replica-plan.py screen campaign-plan.json screen-plan.json \
  --before prev --after cand --seed iteration-1 \
  --workload affected --workload tiny --workload parallel-control
uv run --script scripts/bench-replicas.py screen-plan.json --estimate
uv run --script scripts/bench-replicas.py screen-plan.json screen-report.json
```

The screen preset uses two arms, eight fresh-copy blocks, three warmups and
four timed rounds per arm/workload. Three workloads require at most **336 link
launches**. Its default `max_seconds` is 30; `--blocks` and `--max-seconds` can
override these explicitly. Screens retain the existing correctness checks, but
report only descriptive effects: `acceptance_eligible: false`, `passes: null`,
no confidence bounds. Exit 0 means successful data collection, **not** budget
acceptance. Use counters/profiles separately when investigating a mechanism;
do not overlap them with timing or equate fewer instructions with faster links.
A screen without a worthwhile targeted benefit should not trigger confirmation.

For a promising batch, explicitly set checkpoints and a time budget:

```sh
uv run --script scripts/bench-replica-plan.py confirm campaign-plan.json confirm-plan.json \
  --before old --after cand --seed batch-1 \
  --checkpoints 16 32 64 --max-seconds 120
uv run --script scripts/bench-replicas.py confirm-plan.json --estimate
uv run --script scripts/bench-replicas.py confirm-plan.json confirm-report.json
```

These counts are illustrative, not calibrated defaults. The builder requires
explicit confirmation checkpoints and a time budget. A single final checkpoint
is valid too. Confirmation uses all source workloads unless `--workload` is
explicitly supplied; accepting a subset says nothing about excluded workloads.
It uses campaign baseline, candidate and an independent byte-identical baseline
control. Three arms require six balanced timed rounds: **27 links per workload
per block**, versus 44 for four arms/eight rounds. The source's comparisons are
replaced explicitly by candidate/baseline and baseline/control equivalence.
Add `--previous prev` if previous-commit neutrality is also an acceptance
requirement; that retains four arms and the additional comparison. The builder
cannot infer which binary is the true campaign baseline; review the plan.

Both modes print maximum link-launch counts before running. `--estimate` only
validates the plan and prints costs; it launches no binaries and creates no
report. Add `--seconds-per-block 1.5` to an estimate to extrapolate a **separate,
comparable pilot's** block cost. It is not a measured duration or a guarantee,
and does not adjust for workload retirement. Progress records elapsed time.

### Confirmation stopping rules

Plans with `mode: "confirm"` require strictly increasing integer `checkpoints`
ending at `blocks`, positive finite `max_seconds`, a candidate comparison and
an A/A equivalence check. A/A binary hashes must match before measurement.
Fresh-copy independence, balanced orders, input/checker fingerprints and output
checks remain unchanged. Each checkpoint shares the error budget with **all**
other planned checkpoints and all original workloads/comparisons. Specifically,
the existing per-tail probability is divided by the number of planned looks.
This conservative union-bound construction controls repeated checking without
introducing a new statistical dependency or assuming independent looks.
The original IID block assumptions still apply; scheduling cannot eliminate
unknown host drift or temporal correlation.

A workload retires only when **every** declared comparison, including both A/A
tails, passes at a checkpoint. Its decision and bounds freeze there. Later
blocks omit it, but neither its error allocation nor unused future allocations
are redistributed to remaining workloads. Reports retain per-workload decision
sample counts, the planned look count and per-tail probability. The runner
stops early if all workloads retire. No statistical claim of a regression is
made merely because a row did not pass.

The time limit is a **soft limit checked between complete blocks**, including
elapsed setup time. A block already in progress completes; final fingerprint
checks also run. It is not a hard wall-clock timeout; keep the existing
per-process `timeout` bounded for potentially slow or hanging workloads. A cap
between checkpoints never becomes an extra acceptance look. Reports may have
`status: "complete"` (the bounded protocol completed) with `stop_reason:
"time_limit"` and `summary.passes: false`. Inspect the summary and pending rows,
not status alone. Zero completed blocks cannot pass. Screen time limits also
preserve collected observations without creating acceptance claims.

More checkpoints make each bound more conservative, so staged stopping is not
automatically cheaper. Use a few decision points chosen before new data, not a
check after every block. Do not rerun an inconclusive plan until it passes or
promote a screen into acceptance. This controls looks within one frozen run,
not selection across repeated candidates/runs. No existing budget is relaxed.

Plans without `mode` retain the original fixed-count behavior and statistics.
They cannot acquire a time cap or staged stopping implicitly.

## Acceptance plan

Unknown fields and incorrectly typed acceptance settings are rejected so a
misspelled confidence, budget, or equivalence flag cannot silently select a
weaker default. Put free-form build notes under `provenance`.

For example:

```json
{
  "binaries": {
    "base": "/saved/campaign-baseline",
    "prev": "/saved/parent",
    "cand": "/saved/candidate",
    "sham": "/saved/campaign-baseline"
  },
  "blocks": 128,
  "seed": "campaign-confirmation-1",
  "confidence": 0.95,
  "budget_percent": 0.5,
  "threads": 4,
  "affinity": [0, 1, 2, 3, 4, 5],
  "replica_root": "/tmp",
  "output_root": "/dev/shm",
  "comparisons": [
    {"before": "base", "after": "cand"},
    {"before": "prev", "after": "cand"},
    {"before": "sham", "after": "cand"},
    {"before": "base", "after": "sham", "equivalence": true}
  ],
  "workloads": [
    {
      "name": "example",
      "cwd": "/corpus/example",
      "args": ["start.o", "main.o"],
      "expected": 42,
      "rounds": 8
    }
  ]
}
```

```sh
uv run --managed-python --python 3.13 scripts/bench-replicas.py plan.json report.json
```

The runner uses POSIX `fork`; it does not support native Windows. Paths should
be absolute. Omit `affinity` for unrestricted CPUs and use
`"threads": "auto"` for production worker selection. Directory roots must
exist and allow execution. `expected` is an exit code, or `"version"` to run
the linked program with `--version` and require exit zero. Every timed output
is executed; warmup outputs must also be byte-identical across all arms and
blocks. Alternatively, predeclare `"validation": "bytes"` to execute and hash
every warmup output, then hash every timed output and require equality with
that executed reference. This avoids fresh-image execution between timed
links, which can disturb subsequent measurements on macOS. Timed outputs are
not executed in this mode; all output validation remains outside the clock.
The default is `"validation": "execute"`. Inputs that intentionally produce
different bytes need a different validation harness. Rounds must be a multiple
of twice the arm count.

For fewer repeated program launches, predeclare `"validation": "reference"`.
This executes the first linked output for each arm/workload pair once across
the entire run. Every output, including all later warmups and timed outputs,
must match the executed reference bytes for its workload. Each arm must pass
its own execution check. Warmup link counts and timing boundaries stay the
same; this changes the untimed validation workload, so record the mode in the
plan rather than treating results from different modes as interchangeable.
Use `timeout` to bound each link and output execution; it defaults to 120
seconds and can be much shorter for programs that immediately return.

For non-native outputs, a workload may supply an explicit `check_command`, for
example `["/usr/bin/node", "/absolute/check-wasm.js", "{output}"]`. The executable
must be an absolute path and exactly one argument must be the literal
`{output}` placeholder. The command runs in the workload's `cwd`, outside timing,
and must return the integer exit code in `expected`; `"version"` is not supported
with a checker. Without this field, native output execution is unchanged.

This replaces only the output execution/check step. `execute`, `bytes`, and
`reference` keep their existing check frequency and byte-equality requirements;
in particular, reference mode checks each arm once and hashes **every** output.
The checker executable and file arguments are fingerprinted and checked for
changes after measurement. Include any other checker dependencies in `inputs`.
State the checker's semantics in `provenance`: compiling a Wasm module validates
its structure but does not demonstrate application runtime behavior. Use a
runtime harness when that behavior is part of the acceptance contract. The
confidence bounds, A/A equivalence checks and slowdown budget are unchanged.

The harness records the plan, binary hashes, copy identities, randomized slot
assignments, workload and execution orders, raw times, output hashes, affinity,
host controls, harness source hashes, and controlled benchmark environment.
An optional `inputs` list records input file hashes and verifies them again
after timing; include response files and their resolved inputs. Harness source
changes during a run also invalidate it. `BALD_CACHE=0` and fresh output paths
prevent cache hits. The shared `bench_exec` boundary stops at the linker
parent's exit and drains descendants before the next sample. Reports are
checkpointed atomically after each block and never reused for a new run.

Acceptance uses one-sided binomial order-statistic upper bounds, with
Bonferroni correction across every workload and comparison in the plan. An
equivalence check reserves both tails and must fit entirely inside the
symmetric budget. This catches an A/A control that appears spuriously faster
as well as one that appears slower. Too few blocks yield an unbounded upper
limit and cannot pass. Nominal family coverage assumes independent,
identically distributed block observations. Randomized copies and balanced
execution reduce specific confounds; they cannot exclude all host bias or
temporal correlation.

Keep the campaign baseline fixed across commits, use matching compiler and
PGO configurations, and record build provenance with the plan. Choose sample
counts using separate pilots; do not keep extending a failing acceptance run
until it passes. In fixed/confirm mode, exit 0 means every declared bound passed; 1 means inconclusive
or over budget; 2 means invalid measurement. A failed A/A control invalidates
a sub-percent acceptance decision even if candidate comparisons look good.
Do not accept a partial report, loosen the budget after looking, or select a
favorable baseline copy. No passing result establishes exactly zero slowdown
or generalizes automatically to other workloads or platforms.
