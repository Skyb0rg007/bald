# WebAssembly and RISC-V many-core scorecards

`bench-many-core.py` runs the Wasm or RISC-V backend scorecard at every worker
width the host supports. It reuses the backend harnesses, runtime validators,
direct-exec timing boundary, paired statistics, and input tracing. The
fixed-width [RISC-V](bench-riscv.md) and [Wasm](WASM-BENCHMARKS.md) scorecards
remain available for 1/8/16-thread comparisons. Published results are
summarized in [BENCHMARKS.md](../BENCHMARKS.md).

The [2026-10-16 follow-up](results/wasm-readiness-2026-10-16/validation.json)
records current Linux diagnostics and benchmark-runner repairs. The four Wasm
and two RISC-V older-Bald losses in the
[September record](results/many-core-fixes-2026-09-17/summary.md#remaining-regressions-and-limits)
remain unresolved: the original optimized baseline and complete Wasm captures
are unavailable. Current-build comparisons against other linkers cannot close
those historical before/after findings.

## Preparing a campaign

Prepare the 49-workload Wasm manifest with `prepare-wasm-scorecard.py`, or the
18-workload RISC-V corpus with `prepare-riscv-benchmarks.py`. Finish
preparation, compiler builds, PGO training, and tool installation before
timing.

- Use explicit, immutable linker paths and keep their source revisions, build
  recipes, and profiles.
- An extra arm may keep an ordinary release build beside a PGO build. Report
  both; do not pick whichever row looks better.
- RISC-V commands come from `--arms` (format in [bench-riscv.md](bench-riscv.md));
  Wasm commands are in the manifest.

## Running

Run on an otherwise idle Linux host with permission to read user and kernel
hardware counters and to set CPU frequency governors:

```sh
uv run --script scripts/bench-many-core.py --backend wasm \
  --manifest /path/to/wasm-manifest.json --readobj /usr/bin/llvm-readobj-18 \
  --directory /path/to/new-wasm-campaign

uv run --script scripts/bench-many-core.py --backend riscv \
  --manifest /path/to/riscv-inputs/manifest.json --arms /path/to/riscv-arms.json \
  --directory /path/to/new-riscv-campaign
```

- `--directory` must be new. Failed and interrupted directories are kept; a
  partial campaign cannot publish a complete scorecard.
- `--preflight-only` links the whole corpus at every width without timing or
  changing governors.
- `--summarize` revalidates and republishes a completed campaign without
  collecting samples. Use the original manifest, topology, and sample counts.
- `--samples` and `--confirmation-samples` default to 12 and 24. Larger counts
  must be declared before the campaign; smaller counts are rejected.

No other benchmark or build may run concurrently. The runner records the
original governors, sets `performance` on the allowed CPUs, and restores the
recorded values on exit.

## Width plan

The runner reads the inherited CPU affinity and the socket/core topology,
selects one logical CPU per physical core, and measures 1, 4, 8, 16, 32, and
the physical-core count, dropping widths the host cannot supply. All
physical-width configurations share that CPU mask, so only the worker count
changes. On SMT hosts one more configuration uses every allowed logical CPU.
Automatic mode also sees every allowed CPU, with explicit thread flags and
`RAYON_NUM_THREADS` removed.

On the 48-core / 96-thread EPYC host:

| Policy | Requested workers | Allowed CPUs |
|---|---|---|
| Matched physical-core scaling | 1, 4, 8, 16, 32, 48 | One hardware thread per physical core |
| Matched SMT scaling | 96 | All 96 logical CPUs |
| Automatic policy | No explicit request | All 96 logical CPUs |

Every workload runs at every configuration: 392 Wasm or 144 RISC-V cells per
pass on this host.

Scope limits:

- Automatic results compare each linker's default pool-sizing policy, not equal
  worker counts.
- Bald and Wild run with `--no-fork`; results do not measure forked
  caller latency.
- SMT is reported separately from physical-core scaling.
- RISC-V linkers run on the host; QEMU checks outputs outside timing.
  This does not measure a linker running on RISC-V hardware.

## Measurement

- Each cell takes 12 primary and 24 confirmation samples, three RSS samples
  per arm per pass, Student-t intervals per case and 4,000 bootstrap resamples
  for aggregates.
- Every output goes to a fresh path with Bald's cache disabled. Inputs stay
  warm in the page cache. Linker order is balanced.
- Elapsed time, instructions, and RSS are collected in separate runs. Input
  tracing, compilation, bootstrap analysis, and reporting happen outside
  measured links.
- Every successful arm must pass the backend's runtime or structural checks.
- All observations are retained. Losses and inconclusive comparisons are
  reported and never trigger extra samples.

A confirmed win requires the upper 95% Bald/competitor bound below one in both
passes, with no practical margin or suite-wide adjustment. Unsupported or
invalid outputs are unavailable, never wins. Full LTO, ThinLTO, and non-LTO stay
separate, as do physical, SMT, and automatic configurations. There is no
aggregate across widths.

Publishing requires complete primary and confirmation coverage, valid sample
counts and medians, hardware counters running for at least 99% of their
interval, unchanged input and tool identities, and byte-identical Bald outputs
across all widths and both passes.

## Qualifying a source change

Add the previous Bald binary as a `before` arm with identical arguments. Both
backends then enforce the output-size guard and a 3% instruction-growth guard;
Wasm also requires byte-identical output against `before`. The `before`
comparisons appear in the report beside the external linkers.

The instruction guard uses total instructions (`instructions`, user plus
kernel), because filesystem allocation and copying are linker work too.
`instructions:u` is collected alongside for diagnosis. Both counters must run
for at least 99% of the interval. Older records with only user counts keep
their user-only guard; never mix event sets across arms, passes, or widths.

A width that fails a guard does not stop the grid. The runner measures the
remaining widths, lists every failure in the root summary, and exits non-zero.
A timing win in a failed scorecard does not mean the guards passed.

## Outputs

Each backend subdirectory keeps raw measurements, resolved-input traces,
commands, hashes, and runtime outcomes. The campaign root adds the CPU plan,
original and restored governors, all comparisons, and per-width geometric
means. `summary.md` is the readable report; `summary.json` holds every
comparison, including losses and inconclusive cases.
