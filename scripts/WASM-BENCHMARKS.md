# WebAssembly benchmark scorecard

The standard scorecard is **49 required workloads**: 23 core cases including
Rust and full/ThinLTO, 15 captured application/stress cases, five large-code
cases, and six Emscripten Lua/zlib/nlohmann-json variants across wasm32/wasm64.
It compares Bald, LLD, Wild and Reld at **1, 8, 16 and automatic threads**, with
12 primary and 24 independent confirmation rounds. Unsupported comparator
invocations remain visible in coverage. Every Bald output must pass its runtime
contract.

`prepare-wasm-scorecard.py` assembles the complete suite. Missing toolchains,
LTO support or application captures fail preparation or preflight. They never
silently shrink the benchmark. `wasm_benchmark_suite.py` owns the required case
list; changing standard coverage is a reviewed source change.

The generated core fixtures now supply the startup, 1 MiB/16 MiB data, and
Rust collections measurements once each. Standard preparation omits these
four overlapping historical captures:

| Historical capture | Retained standard case |
| --- | --- |
| `tiny` | `core-startup` |
| `data-1mib` | `core-data-1mib` |
| `data-16mib` | `core-data-16mib` |
| `rust-collections` | `core-rust-collections` |

These pairs cover the same workload families, not identical bytes or commands.
The core fixtures use the configured compiler, explicit GC/debug policy and
feature metadata. Historical captures use older compiler/debug, stack-size and
data-merging settings; those combinations remain available for focused
diagnostics through the capture importer. Standard preparation accepts either
the older 19-case or consolidated 15-case capture manifest, verifies and retains
its original input fingerprints, and excludes only the four named rows. Missing
required cases, duplicates and unknown cases still fail.

Regenerate combined manifests with `prepare-wasm-scorecard.py`. An old 53-case
combined manifest is no longer a standard campaign; it remains usable with an
explicit diagnostic case selection. Historical reports retain their original
coverage and must not be pooled with the new 49-case aggregates. The six-case
CI smoke suite is unchanged.

| Dimension | Required standard coverage |
| --- | --- |
| Input scale | Tiny startup, dense code, many small objects, five large-code cases |
| Languages / applications | C, C++ COMDAT/templates, Rust std, ripgrep, pulldown-cmark, WASI zlib, Emscripten Lua/zlib/JSON |
| Archives | Sparse/dense extraction, thin archives, large lazy archives |
| GC / relocations | Mostly dead code, function pointers, compressed relocations |
| Data / debug | 1 MiB and 16 MiB data, full and stripped debug |
| Wasm modes | wasm32, memory64, shared memory, PIC shared library, relocatable output |
| LTO | Multi-object full and ThinLTO with a matching backend |
| Workers | 1, 8, 16 and automatic on a recorded CPU mask |

CI has a fixed **six-case runtime smoke test**, selected by `--smoke`. It runs
at one and two threads without timing and labels its report `ci-smoke`.
A focused `--case` run is labelled `diagnostic`; reduced sampling or a different
thread matrix also produces a diagnostic report. An incomplete manifest with
no explicit case selection fails. Only the complete corpus and sampling policy
can produce a `standard` performance report.

## Prepare and run

Linux dependencies: Python 3.11+, Clang/LLD/LLVM tools with Wasm support, a
matching Bald LTO backend, Rust with `wasm32-unknown-unknown` installed, an
Emscripten SDK, Node with memory64 support (Node 24 works), `strace`, `perf`,
and GNU `time`. Existing captures must be present and match their fingerprints.
Preparation and measurement do not download dependencies.

Copy [host.example.json](fixtures/wasm-bench/host.example.json) and fill in this
machine's tool and capture locations. The config specifies six tool paths,
the four linker commands, the normal/large capture manifests, the application
capture report, SDK location and source-to-target arm names. It has no switches
for removing Rust, LTO, applications or large workloads.

```sh
python3 scripts/prepare-wasm-scorecard.py \
  --config /data/wasm-host.json --directory /data/wasm-suite

# Validate the complete standard matrix first; no perf counters required.
taskset -c 0-15 python3 scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-suite/manifest.json --directory /data/wasm-preflight \
  --readobj /opt/llvm/bin/llvm-readobj --preflight-only

# Run the standard scorecard with its fixed coverage and sampling defaults.
taskset -c 0-15 python3 scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-suite/manifest.json --directory /data/wasm-campaign \
  --readobj /opt/llvm/bin/llvm-readobj
```

Choose CPUs from the host's **allowed affinity**, preferably physical cores.
The runner rejects explicit widths larger than the available CPU count.
`0` means native automatic sizing inside that same mask. It does not imply the
same actual pool size in each linker. The runner records governor, SMT,
frequency driver, cgroup quota and pressure; it does not alter those controls.
Use a quiet host and keep builds and other campaigns out of the timing window.
Directories must be new: neither corpus preparation nor campaigns overwrite
previous records.

The standard preparer always builds Rust and full/ThinLTO fixtures. Configure
the Bald arm's `--lto-backend` with a backend matching the compiler's LLVM
reader, and include its files in `fingerprint_files`. These are fresh-output
final-link workloads with no configured persistent ThinLTO cache.
Compiler-driver timing, warm-cache LTO, exhaustive SDK feature combinations
and aggregate cgroup CPU/memory profiling have separate purposes and remain
outside this bounded scorecard.

## Corpus maintenance and diagnostic tools

The commands below are building blocks for maintaining captures and running
focused investigations. The standard preparer already calls them and assembles
all required parts. `prepare-wasm-benchmarks.py` alone builds core fixtures;
its output is not a complete scorecard.

### Captured applications and before/after gates

`--arms arms.json` accepts a dictionary of exact commands/environments, or a
manifest containing that dictionary. This supports source-matched optimized
executables, alternate LLD builds, and a prior Bald baseline. For example:

```json
{
  "bald": {"command": ["/opt/bald/new/bald-wasm"]},
  "before": {"command": ["/opt/bald/previous/bald-wasm"]},
  "lld": {"command": ["/opt/llvm/bin/wasm-ld"]},
  "wild": {
    "command": ["/opt/wild/wild", "-flavor", "wasm", "--no-fork"],
    "environment": {"WILD_EXPERIMENTAL_PLATFORMS": "1"},
    "omit_arguments": ["--strip-debug"]
  }
}
```

`omit_arguments` applies when **generating** core or Emscripten application arguments. The provided
Wild convenience configuration omits its unsupported `--strip-debug` flag;
the preflight still demands debug-free output in stripped rows. It does not
omit unsupported features to make their cases pass. All final per-arm
arguments are visible in the generated manifest. A debug-preserving row
requires actual debug sections.

Adapt an existing `bench-wasm-linkers.py` capture using explicit arm mappings:

```sh
python3 scripts/import-wasm-benchmarks.py \
  --source /data/captured-applications/manifest.json --arms /data/arms.json \
  --map bald=after --map before=before --map lld=lld --map wild=wild-head \
  --metadata /data/application-strata.json --output /data/applications.json

python3 scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-core/manifest.json --manifest /data/applications.json \
  --directory /data/wasm-expanded --readobj /opt/llvm/bin/llvm-readobj \
  --reference bald --baseline before --case core-dense --case rust-ripgrep --threads 1 8 16 0
```

The Emscripten application adapter also accepts native final-link reports from
`bench-wasm-final.py` and `bench-wasm-partial-size.py`:

```sh
python3 scripts/prepare-wasm-application-benchmarks.py \
  --capture-report /data/applications/final-links.json --arms /data/arms.json \
  --sdk /opt/emsdk --node /opt/emsdk/node/bin/node \
  --output /data/emscripten-applications.json
```

It imports the six established Lua, zlib and nlohmann-json wasm32/wasm64 native
variants. The runtime checker post-links a **copy** with the matching SDK,
then executes the application contract in Node. The measured output remains
unchanged. Add this manifest with another `--manifest`; compiler-driver and
post-link work stay outside timing. Applications with different contracts need
explicit checker commands, not guessed success criteria.

Use the same arm configuration for both manifests. Duplicate case names and
conflicting arm/environment/input definitions are rejected. Use `--map reld=-`
when a capture has no Reld invocation; this leaves that arm explicitly unconfigured. Importing retains
runtime checks, exact arguments, input hashes and source scope; it does not
reuse timing samples or invent missing linker arguments. Inputs and SDKs stay
external, like the ELF capture corpus. Preserve their directories or regenerate
captures on a new machine. Missing or changed inputs fail closed.

A metadata file maps case names to `family`, `language`, `width`,
`mode` and `population`. For example, a captured ripgrep link can declare
`{"family":"application","language":"Rust","width":32,"mode":"native","population":"held-out"}`.
Unknown metadata remains **unclassified**. Generated cases start as
`generated-unclassified`; the harness does not infer whether a PGO profile has
seen a workload. Declare training populations only with provenance, keep
acceptance inputs out of training, and do not combine warmed-cache and fresh
full-link samples into a headline number.

`--baseline before` enforces output byte identity and the existing 3%
instruction / non-growing output-size guards in both passes. Cross-linker
comparisons require semantic equivalence, not identical bytes or layout.
There is no noisy wall-time CI gate and no requirement that Bald win a campaign.
A failed reference runtime check or baseline guard makes the command fail.
Other failed arms remain explicitly unavailable, not wins. A `link-failed`
status records the actual error; it is not proof that a feature is universally
unsupported by every version of that linker.

## Measurement and reports

The scorecard reuses ELF's `bench_exec`, `bench_stats`, `bench_env` and
`bench_manifest` helpers:

- Seeded cyclic/reverse multi-arm schedules balance positions without factorial
  growth. Workload order changes between passes. Every per-metric arm schedule
  and raw sample is retained.
- Wall time starts immediately before direct exec, after launcher setup, and
  ends at linker-parent exit. Descendants are drained before the next sample,
  including counter and resource-measurement runs. Timed commands must invoke
  the linker directly, with no shell/compiler wrapper or detached process.
- `perf instructions:u`, elapsed time and resource samples are separate.
  Counters must run at least 99% of the interval. Outputs are removed before
  every sample, checked for deterministic bytes afterward, and matched to the
  output validated before timing.
- Untimed `strace` discovers opened regular files, including resolved libraries
  and thin members. Inputs, executables, helpers and declared backend files are
  hashed and rechecked. Shared fingerprints and per-arm output hashes must
  match between passes. Manifest runtime check tools/assets should be included
  in `input_sha256`, and backend executables in `fingerprint_files`.
- CPU uses GNU time's waited-child user+system time, at 0.01-second resolution;
  very short links can report zero. RSS is the maximum individual-process peak,
  **not an aggregate cgroup memory peak**. Full ELF cgroup CPU/memory accounting
  is deliberately not duplicated here; use dedicated profiling for that scope.
- Ratios use `exp(median(log(reference / competitor)))` over paired rounds.
  Paired bootstrap intervals preserve within-round covariance. A confirmed win
  needs its 95% interval below 1 in **both** primary and confirmation. A tiny
  median lead can therefore be inconclusive.
- Geometric means are separated by thread setting, competitor and stratum.
  They report their comparable-cell counts; competitors with different coverage
  do not have interchangeable denominators. Intervals describe this fixed
  corpus, not unseen workloads.

`summary.md` is the readable scorecard; `summary.json` retains all cells,
confidence intervals, strata, coverage exceptions and regression failures.
`primary/` and `confirmation/` contain raw records and traces. Keep the complete
campaign directory with the corpus and executable identities when publishing.
All Wasm link measurements use direct execution with balanced arm orders.
Historical subprocess-timed campaigns have a different measurement boundary
and must not be compared numerically as if it were identical.

CI runs unit tests and the fixed smoke test. The standard performance campaign
belongs on an isolated machine and includes all required SDK/application cases.
