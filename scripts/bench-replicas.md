# Executable-copy benchmarks

Build the single Rust runner once:

```sh
cargo build --release --locked -p bald-bench
```

It reads existing workload JSON directly. There is no plan generator,
adaptive stopping, workload retirement, or intermediate acceptance decision.

## Screen while iterating

Select the affected workload and relevant controls explicitly:

```sh
target/release/bald-bench screen campaign-plan.json screen-report.json \
  --before prev --after cand \
  --workload affected --workload tiny --workload parallel-control
```

Screen mode uses two selected binaries, eight fresh-copy blocks, three warmups
and four balanced timed rounds per workload. Three workloads require 336 link
launches. Override the count with `--blocks N`; the default soft time cap is
30 seconds, adjustable with `--seconds S`. Screens report descriptive effects,
not confidence bounds or acceptance passes. An unpromising screen should not
trigger a confirmation run. Run hardware counters/profilers separately.

## Confirm a worthwhile batch

```sh
target/release/bald-bench confirm campaign-plan.json confirm-report.json --blocks 32
```

The sample count is mandatory and chosen before collecting new acceptance
data. Confirmation uses **all** arms, comparisons, workloads and timed-round
counts in the source plan. It does not silently drop previous-commit comparisons
or change the confidence/budget. At least one candidate comparison and an A/A
equivalence control are required; equivalence-control binaries must have
identical bytes. The campaign baseline remains fixed across commits.

Choose counts using a separate pilot and the decision's required precision,
not the number in this example. More samples are not automatically useful.
Add `--estimate` to either command to print maximum link-launch counts without
running anything or writing a report. An optional `--seconds S` cap stops
**between complete blocks**; setup and the last block/final checks may exceed
the cap. A capped confirmation is incomplete and cannot pass, even if the
partial observations look favorable. There is no statistical early stopping.

Exit 0 means a complete screen, or a passing confirmation. Exit 1 means a time
cap, insufficient evidence, or over-budget confirmation. Exit 2 means invalid
configuration/measurement. In every screen, `acceptance_eligible` is false and
`summary.passes` is null. Only a complete, valid confirmation can have
`summary.passes: true`. Interrupted runs preserve the last completed blocks,
but cannot pass. Report paths must be new; existing reports are not overwritten.

## Workload plan

The original fixed-count JSON format is retained (the command-line count
overrides its optional `blocks` field):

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

Paths are absolute. Arguments exclude the linker executable and output path;
the runner appends `-o` and a fresh temporary output. Rounds must be a positive
multiple of twice the arm count. Three arms/six rounds need 27 links per
workload/block; four arms/eight rounds need 44. Use `threads: "auto"` for
unrestricted worker selection and omit `affinity` for unrestricted CPUs.
`replica_root` and `output_root` optionally select existing temporary roots.
`timeout` bounds launcher setup and execution separately (default 120 seconds
for each).
Put free-form notes under `provenance`. Unknown fields and invalid settings
are errors, including the removed `mode`, `checkpoints`, and `max_seconds`
plan fields: use an original fixed-count plan and the command-line options,
rather than silently reinterpreting a staged plan.

By default linked outputs execute. `expected` is an integer exit code, or
`"version"` to invoke the output with `--version` and expect zero. A workload
may instead provide `check_command`, e.g.
`["/absolute/node", "/absolute/check-wasm.js", "{output}"]`, with an integer
expected exit code and exactly one literal `{output}` argument.

Every output is hashed and must match the workload's reference. `execute`
checks every output; `bytes` checks every warmup; `reference` checks the first
output of **each arm/workload** once and hashes all subsequent outputs.
Checkers must not modify outputs. Compiling a Wasm module is structural
validation, not proof of runtime behavior; run runtime integration separately.
List all input/library/response-file and extra checker dependencies in `inputs`.
The runner also fingerprints binaries, its own executable, the plan, checker
executables and checker file arguments before/after measurement.

## Measurement contract

Each block creates independent executable files using userspace byte copying
(no hardlinks or reflinks). Copy assignment and workload order are shuffled;
cyclic/reverse timed orders balance positions and pair order. Reports record
the effective plan, hashes, copy identities, orders, raw times, host controls
and affinity. The stable Rust schedule differs from the historical Python
schedule; this is a new runner, not a bit-for-bit replay of historical launches.

The child prepares its environment/cwd/descriptors before a handshake. Timing
starts on release immediately before exec and ends when the launcher observes
the original process's exit event. Status reaping, descendant draining and
output validation are outside timing. The interval still includes dispatch
and notification latency; it is not an exact kernel exit timestamp or CPU time.
Reports record `timing_boundary: "release-to-exit-observed"`. Earlier reports
without this field included the first status-reaping call too; do not pool
samples across these timing boundaries. Runner fingerprints distinguish builds.
Linux uses pidfd exit events (kernel support required); macOS uses kqueue.
Timeout/error cleanup targets only the launched process group. Windows is not
supported by this runner; other platform-specific benchmark tools are unchanged.

Confirmation computes one median paired log ratio per block. Confidence
bounds use binomial order statistics, corrected across all declared
workloads/comparison tails; A/A equivalence reserves both tails. No repeated
looks or sample extensions are allowed. The coverage assumption is IID block
observations: balanced copies cannot eliminate every source of host drift.
Too few samples or a failed A/A control means no acceptance. Do not repeat an
inconclusive run until it passes or promote screening data into acceptance.

## Maintenance

`cargo test --locked -p bald-bench` covers statistics, balanced scheduling,
copy independence and real subprocess failure/timeout/output-check behavior.
The old Python replica runner, plan generator and staged protocol are removed
(their history remains in Git). Shared Python helpers used by other benchmark
tools are retained; this is not a repository-wide scripting-language rewrite.
