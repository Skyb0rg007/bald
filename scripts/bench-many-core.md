# WebAssembly and RISC-V many-core scorecards

Use `bench-many-core.py` for complete scaling coverage. It runs the existing
backend scorecards, runtime validators, direct-exec measurement boundary,
paired statistics and input tracing. It does not introduce a second timer.
The older 1/8/16 backend scorecards remain reproducible as dated fixed-width
comparisons; the many-core command is the full scaling entry point.

Prepare the complete 49-workload Wasm manifest with
`prepare-wasm-scorecard.py`, or the complete 19-workload RISC-V corpus with
`prepare-riscv-benchmarks.py`. Preparation, compiler builds, PGO training and
runtime/tool installation must finish before timing. Use explicit, immutable
linker paths and retain their source revisions, build recipes and profiles.
For Reld, force `--engine=reld` so an unsupported target cannot silently use
its LLD bridge. An extra comparator arm can retain an ordinary release build
alongside a PGO build; do not silently choose whichever produces a better row.

Run on an otherwise idle Linux host with permission to read hardware counters
and set CPU frequency governors:

```sh
python3 scripts/bench-many-core.py --backend wasm \
  --manifest /path/to/wasm-manifest.json --readobj /usr/bin/llvm-readobj-18 \
  --directory /path/to/new-wasm-campaign

python3 scripts/bench-many-core.py --backend riscv \
  --manifest /path/to/riscv-inputs/manifest.json --arms /path/to/riscv-arms.json \
  --directory /path/to/new-riscv-campaign
```

Every campaign directory must be new. `--preflight-only` exercises the entire
corpus at every width without timing or changing governors. `--summarize`
revalidates a completed campaign without recollecting samples; use its original
manifest, topology and sample counts. Failures and interrupted directories are
retained. A partial campaign cannot publish a complete scorecard.

## Fixed coverage and CPU policy

The runner discovers the inherited CPU affinity and Linux socket/core topology.
It selects one logical CPU per physical core, then measures 1, 4, 8, 16, 32 and
the physical-core maximum, deduplicating widths and omitting only those beyond
the host's capacity. All physical-width configurations share that same physical
CPU mask. This keeps available CPU placement constant while changing worker
count. If SMT siblings are available, an additional explicit configuration
uses every allowed logical CPU. Automatic mode also sees every allowed CPU,
with explicit thread flags and `RAYON_NUM_THREADS` removed.

On the 48-core / 96-thread EPYC host this means:

| Policy | Requested workers | Allowed CPUs |
|---|---|---|
| Matched physical-core scaling | 1, 4, 8, 16, 32, 48 | One hardware thread per physical core |
| Matched SMT scaling | 96 | All 96 logical CPUs |
| Automatic policy | No explicit request | All 96 logical CPUs |

All 49 Wasm or 19 RISC-V workloads run at every configuration: 392 or 152 cells
per pass on this host. This includes tiny links as well as large, archive,
debug, GC, language and target-specific cases. Automatic results measure each
linker's default pool-sizing policy, not equal worker counts. The measured
Bald/Wild/Reld commands retain `--no-fork`; automatic does not mean forked
caller latency. SMT is reported
separately from physical-core scaling. RISC-V linkers execute on the host;
QEMU checks output behavior outside timing. This does not measure execution of
the linker on native RISC-V hardware.

## Measurement and acceptance

The fixed default is 12 primary and 24 independent confirmation samples,
three RSS samples per arm per pass, and 4,000 paired bootstrap resamples.
Higher sample counts can be declared before the campaign using `--samples`
and `--confirmation-samples`; reduced counts cannot claim this scope. Retain
all observations. Losses and inconclusive comparisons are valid results and
must remain in the report; they do not trigger automatic sample extensions.

Every successful arm must pass the backend's runtime/structural contract.
Every output uses a fresh path with Bald's cache disabled. Inputs remain warm
in the page cache. Linker order is balanced; instructions, elapsed time and RSS
are collected separately. Input tracing, compilation, bootstrap analysis and
report generation happen outside measured links. No other benchmark or build
may run concurrently. The runner records original governors, uses performance
mode for the allowed CPUs, and restores the recorded values on exit.

Publishing requires complete primary/confirmation coverage, valid sample
counts and medians, hardware counters running at least 99% of their interval,
unchanged input/tool identities, and identical Bald output bytes across all
widths and both passes. A confirmed win requires the upper 95% Bald/competitor
ratio bound below one in both passes. Unsupported or invalid comparator
outputs remain unavailable, never wins. Full LTO, ThinLTO and non-LTO averages
remain separate, as do physical, SMT and automatic configurations.

Each backend retains raw measurements, resolved-input traces, commands,
hashes and runtime outcomes. The parent directory adds the CPU plan, governor
records, complete comparisons and per-width geometric averages. `summary.md`
is the readable report and `summary.json` contains all comparisons, including
losses and inconclusive cases. There is no aggregate across worker widths.

For source-change qualification, include the prior Bald binary as a `before`
arm with identical arguments. Both backends then enforce the existing output
size and three-percent instruction regression guards; Wasm also requires
byte-identical baseline output. The `before` comparisons remain in the complete
report alongside the external linkers.

New measurements retain both `instructions:u` and `instructions` (user plus
kernel), collected together. The three-percent work guard uses total
instructions: filesystem allocation and copying are linker work too. This
avoids penalizing sparse output for replacing kernel work with a smaller user
scan. User-only counts remain visible for diagnosis. Both counters must run
for at least 99% of the interval; permissions must include kernel events.
Historical records without the total counter keep their original user-only
guard. Event sets cannot be mixed across arms, passes or thread widths, and
this protocol change does not reclassify any historical measurement.

A completed width with failed qualification guards does not truncate the grid.
The runner collects the remaining planned widths, retains every failure in the
root summary, and exits unsuccessfully. Incomplete measurements, invalid samples,
changed inputs, and missing outputs still prevent publication of a complete grid.
A timing win in a failed scorecard does not imply passed regression guards.
