# Executable-copy benchmarks

`bald-bench` times linker binaries from independent executable copies. It has
two modes: `screen` for quick descriptive checks while iterating, and
`confirm` for a fixed-count acceptance run. There is no adaptive stopping,
workload retirement, or intermediate acceptance decision.

```sh
cargo build --release --locked -p bald-bench
target/release/bald-bench --help
```

## Screen while iterating

Select the two arms and the affected workloads plus relevant controls:

```sh
target/release/bald-bench screen campaign-plan.json screen-report.json \
  --before prev --after cand \
  --workload affected --workload tiny --workload parallel-control
```

Each workload gets three warmups and four balanced timed rounds per block;
the default is 8 blocks (`--blocks N`) with a 30-second soft cap
(`--seconds S`). Three workloads therefore take 336 link launches. Screens
report descriptive effects only, never confidence bounds or acceptance. An
unpromising screen does not justify a confirmation run. Run hardware counters
and profilers separately.

## Confirm a worthwhile batch

```sh
target/release/bald-bench confirm campaign-plan.json confirm-report.json --blocks 32
```

- `--blocks` is required. Choose it before collecting data, from a separate
  pilot and the precision the decision needs, not from this example.
- Confirmation uses every arm, comparison, workload, and round count in the
  plan. The plan needs at least one candidate comparison and one A/A
  equivalence control whose binaries are byte-identical. Keep the campaign
  baseline fixed across commits.
- `--seconds S` stops only between complete blocks; setup and the final block
  may exceed it. A capped confirmation is incomplete and cannot pass.
- `--estimate` (either mode) prints the maximum launch count without running
  anything or writing a report.

Exit status: 0 for a complete screen or a passing confirmation; 1 for a time
cap, insufficient evidence, or an over-budget result; 2 for invalid
configuration or measurement. Screens always report `acceptance_eligible:
false` and `summary.passes: null`. Only a complete, valid confirmation can
report `summary.passes: true`. Interrupted runs keep their completed blocks
but cannot pass. Report paths must be new.

## Workload plan

```json
{
  "binaries": {
    "base": "/saved/campaign-baseline",
    "cand": "/saved/candidate",
    "sham": "/saved/campaign-baseline"
  },
  "seed": "confirmation-1",
  "confidence": 0.95,
  "budget_percent": 0.5,
  "threads": 2,
  "affinity": [24, 25],
  "validation": "reference",
  "inputs": ["/corpus/start.o"],
  "comparisons": [
    {"before": "base", "after": "cand"},
    {"before": "base", "after": "sham", "equivalence": true}
  ],
  "workloads": [
    {
      "name": "example",
      "cwd": "/corpus",
      "args": ["start.o"],
      "expected": 0,
      "rounds": 6
    }
  ]
}
```

- Paths are absolute. `args` excludes the linker and the output; the runner
  appends `-o` and a fresh temporary output.
- `rounds` must be a positive multiple of twice the arm count. Per block, a
  workload costs arms × (rounds + 3) launches: 27 for three arms and six
  rounds, 44 for four arms and eight rounds.
- `threads` defaults to `"auto"` (unrestricted); omit `affinity` for
  unrestricted CPUs.
- `replica_root` and `output_root` optionally select existing temporary roots.
- `timeout` bounds launcher setup and execution separately (default 120
  seconds each).
- `blocks` is optional; the command-line count overrides it.
- Put free-form notes under `provenance`. Unknown fields are errors, including
  the removed staged-plan fields `mode`, `checkpoints`, and `max_seconds`.

By default each linked output is executed. `expected` is an integer exit code,
or `"version"` to run the output with `--version` and expect zero. A workload
may instead set `check_command`, such as
`["/absolute/node", "/absolute/check-wasm.js", "{output}"]`, with an integer
`expected` and exactly one literal `{output}` argument. Checkers must not
modify outputs. Compiling a Wasm module is structural validation, not proof of
runtime behavior; run runtime integration separately.

Every output is hashed and must match the workload's reference. `validation`
selects how often outputs are checked: `execute` (default) checks every
output, `bytes` checks every warmup, and `reference` checks the first output
of each arm and workload, then compares hashes. List every input, library,
response file, and checker dependency in `inputs`. The runner fingerprints
those files, the binaries, its own executable, the plan, and checker
executables and file arguments before and after measurement.

## Measurement contract

Each block makes independent executable copies by userspace byte copying (no
hardlinks or reflinks). Copy assignment and workload order are shuffled;
cyclic and reverse timed orders balance positions and pair order. Reports
record the effective plan, hashes, copy identities, orders, raw times, host
controls, and affinity.

The child sets up its environment, working directory, and descriptors before a
handshake. Timing starts on release immediately before `exec` and ends when the
launcher observes the process's exit event (`timing_boundary:
"release-to-exit-observed"`). Status reaping, descendant draining, and output
validation are outside timing. The interval still includes dispatch and
notification latency; it is neither an exact kernel exit timestamp nor CPU
time. Reports without `timing_boundary` also timed the first status-reaping
call; do not pool samples across boundaries or with reports from the removed
Python runner, whose schedule differed. Linux uses pidfd exit events;
macOS uses kqueue. Windows is not supported. Timeout and error cleanup target
only the launched process group.

Confirmation computes one median paired log ratio per block. Confidence bounds
use binomial order statistics, corrected across all declared workloads and
comparison tails; A/A equivalence reserves both tails. The bounds assume IID
block observations, which balanced copies cannot fully guarantee under host
drift. Too few samples or a failed A/A control means no acceptance. Do not
rerun an inconclusive confirmation until it passes, and do not promote
screening data into acceptance.

## Tests

`cargo test --locked -p bald-bench` covers statistics, balanced scheduling,
copy independence, and real subprocess failure, timeout, and output-check
behavior.
