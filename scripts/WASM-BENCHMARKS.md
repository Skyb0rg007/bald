# WebAssembly benchmark scorecard

The standard scorecard has **49 required workloads**: 23 core cases (including
Rust and full/ThinLTO), 15 captured application/stress cases, five large-code
cases, and six Emscripten Lua/zlib/nlohmann-json variants across wasm32/wasm64.
It compares Bald, LLD and Wild at **1, 8, 16 and automatic threads**, with
12 primary and 24 independent confirmation rounds. Every Bald output must pass
its runtime contract. Unsupported comparator invocations stay visible in
coverage.

`wasm_benchmark_suite.py` owns the required case list; changing it is a
reviewed source change. `prepare-wasm-scorecard.py` assembles the whole suite.
Missing toolchains, LTO support or captures fail preparation or preflight
rather than shrinking the benchmark.

| Dimension | Required coverage |
| --- | --- |
| Input scale | Tiny startup, dense code, many small objects, five large-code cases |
| Languages / applications | C, C++ COMDAT/templates, Rust std, ripgrep, pulldown-cmark, WASI zlib, Emscripten Lua/zlib/JSON |
| Archives | Sparse/dense extraction, thin archives, large lazy archives |
| GC / relocations | Mostly dead code, function pointers, compressed relocations |
| Data / debug | 1 MiB and 16 MiB data, full and stripped debug |
| Wasm modes | wasm32, memory64, shared memory, PIC shared library, relocatable output |
| LTO | Multi-object full and ThinLTO with a matching backend |
| Workers | 1, 8, 16 and automatic on a recorded CPU mask |

## Report labels

- `standard`: the complete corpus, the full thread matrix and at least the
  default sampling. Only this label is a performance scorecard.
- `diagnostic`: a `--case` selection, a different `--threads` matrix or reduced
  sampling. An incomplete manifest without a case selection fails.
- `ci-smoke`: `--smoke`, a fixed six-case runtime check at one and two threads
  with no timing. CI runs this and the unit tests; standard campaigns belong on
  an isolated machine.

## Current results

The [2026-10-16 rebuilt-corpus baseline](results/wasm-corpus-2026-10-16/README.md)
publishes the complete 49-workload matrix with standard 12/24-round sampling.
All 196 Bald cells and all 196 LLD cells pass in both stages; Wild passes 140,
with rejected or output-incompatible cells retained in coverage. This is a
shared Linux host with a dynamic governor, not isolated-host qualification.
The record includes timings, instruction counts, RSS, input/tool hashes and
the external capture archive checksum.

The previous complete historical Wasm campaign is the
[2026-09-16 many-core scorecard](results/many-core-2026-09-16/wasm-summary.md),
which used the earlier 53-workload corpus; see
[bench-many-core.md](bench-many-core.md) for that procedure. Do not pool
53-workload results with 49-workload aggregates.

The [2026-10-16 investigation](results/wasm-readiness-2026-10-16/validation.json)
fixes Wasm ThinLTO contention caused by the one-shot glibc arena limit.
Eight-thread confirmation improves from 683 ms to 120 ms, with about 9 MiB
more peak RSS. The 34-workload before/after diagnostic passes instruction and
output guards with no confirmed timing losses; native-object and explicitly
serial links retain their earlier arena policy.

The historical capture archives and their documented recovery commit are
unavailable in this checkout and its origin. The maintained
`prepare-wasm-captured-benchmarks.py` now rebuilds all 15 normal and five large
captures as **regenerated-wasm-v1**. This is a fresh baseline population, not a
recovery of the historical bytes; it cannot close the old older-Bald comparisons.

## Prepare and run

Linux dependencies: uv, Clang/LLD/LLVM tools with Wasm support, a
matching Bald LTO backend, Rust with `wasm32-unknown-unknown` and
`wasm32-wasip1`, an Emscripten SDK, Node with memory64 support (Node 24 works),
`strace`, `perf` and GNU
`time`. Existing captures must be present and match their fingerprints.
Scorecard assembly and measurement download nothing; the capture rebuilder
below downloads checksum-pinned application sources during preparation only.

Copy [host.example.json](fixtures/wasm-bench/host.example.json) and fill in
this machine's paths: six tools, the linker commands, the normal and large
capture manifests, the application capture report, the SDK and the
source-to-target arm names. It has no switches for dropping workload families.

```sh
uv run --script scripts/prepare-wasm-scorecard.py \
  --config /data/wasm-host.json --directory /data/wasm-suite

# Validate the complete matrix first; no perf counters required.
taskset -c 0-15 uv run --script scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-suite/manifest.json --directory /data/wasm-preflight \
  --readobj /opt/llvm/bin/llvm-readobj --preflight-only

# Standard campaign with the fixed coverage and sampling defaults.
taskset -c 0-15 uv run --script scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-suite/manifest.json --directory /data/wasm-campaign \
  --readobj /opt/llvm/bin/llvm-readobj
```

- Pick CPUs from the host's allowed affinity, preferably physical cores. Thread
  counts above the mask's CPU count are rejected. `0` means each linker's own
  automatic sizing within the mask; pool sizes may differ between linkers.
- The runner records governor, SMT, frequency driver, cgroup quota and
  pressure but does not change them. Keep builds and other campaigns off the
  host during timing.
- Output directories must be new; nothing overwrites earlier records.
- Configure the Bald arm's `--lto-backend` with a backend matching the
  compiler's LLVM, and list its files in `fingerprint_files`. LTO rows are
  fresh-output final links with no persistent ThinLTO cache.

Out of scope for this scorecard: compiler-driver timing, warm-cache LTO,
exhaustive SDK feature combinations and aggregate cgroup CPU/memory profiling.

### Consolidated historical captures

Core fixtures replace four older captures, which standard preparation omits.
The pairs cover the same workload families, not the same bytes or commands.
The older captures used different compiler, debug, stack-size and
data-merging settings. They remain eligible for diagnostics when their input
files are available.

| Historical capture | Standard case |
| --- | --- |
| `tiny` | `core-startup` |
| `data-1mib` | `core-data-1mib` |
| `data-16mib` | `core-data-16mib` |
| `rust-collections` | `core-rust-collections` |

Preparation accepts either the older 19-case or the 15-case capture manifest,
verifies and keeps its input fingerprints, and excludes only these four rows.
Missing, duplicate and unknown cases still fail. An old 53-case combined
manifest can only be run with an explicit diagnostic case selection;
regenerate it with `prepare-wasm-scorecard.py`.

## Corpus maintenance and diagnostics

The standard preparer calls these tools itself. Use them directly to maintain
captures or run focused investigations. `prepare-wasm-benchmarks.py` alone
builds only the core fixtures.

### Arms

`--arms arms.json` takes a dictionary of exact commands and environments, or a
manifest containing one. This allows source-matched optimized builds,
alternate LLD builds and a previous Bald as a baseline:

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

`omit_arguments` applies when generating core, regenerated captures or
Emscripten application arguments. The Wild example drops its unsupported `--strip-debug`; preflight
still requires debug-free output in stripped rows and real debug sections in
debug-preserving rows. Unsupported features are never omitted to make a case
pass. Final per-arm arguments are recorded in the generated manifest.

### Rebuilding the normal and large captures

Historical scratch directories are not required. The rebuilder emits
`normal.json` (15 workloads) and `large.json` (five workloads), including every
case previously blocked by missing inputs. Keep these directories under a
durable data root, outside Git; objects, libraries and compiler SDKs exceed the
repository's file-size limit. The preparation recipes and runtime checkers
stay in Git so the inputs can always be rebuilt.

```sh
rustup target add --toolchain 1.97.1 wasm32-unknown-unknown wasm32-wasip1

uv run --script scripts/prepare-wasm-captured-benchmarks.py \
  --directory /data/wasm-captures-v1 --arms /data/arms.json \
  --clang /opt/llvm18/bin/clang --cxx /opt/llvm18/bin/clang++ \
  --ar /opt/llvm18/bin/llvm-ar --lld /opt/llvm23/bin/wasm-ld \
  --node /opt/node24/bin/node \
  --rustc /opt/rust-1.97.1/bin/rustc --cargo /opt/rust-1.97.1/bin/cargo \
  --wasi-sdk /opt/wasi-sdk-33.0-x86_64-linux
```

Use the same `arms.json` for every preparer. Set the host config's
`normal_manifest` and `large_manifest` to those new files and map each
`capture_arms` entry to its own name (`bald=bald`, `lld=lld`, `wild=wild`).
Then run `prepare-wasm-scorecard.py` as above, with matching-reader LLVM tools
for its full/ThinLTO core cases. No historical report is needed for the normal
and large captures. The six Emscripten variants use their separate maintained
capture procedure below.

The rebuilder uses the retained workload shapes: 16,000-function dense links,
32,000 mostly-dead functions, 256 small objects and sparse/dense archives,
512 unmerged data segments, 4,000 duplicate C++ templates, 4,096 function
pointers, 512 constructors, 1,024 TLS variables, atomics, and 24/32-object
large-code variants. Runtime checks also enforce the 512-segment layout and
the large cases' opposite sides of the 1 MiB CODE-payload boundary. The
archive-only, archive-tail and combined-partial layouts share the large-code
runtime oracle; unsupported comparator commands remain failures in coverage.

Application sources are unmodified and checksum-pinned: pulldown-cmark 0.13.4,
ripgrep 14.1.1 at `4649aa9700619f94cf9c66876e9549d83420e16c`, and zlib 1.3.2.
Cargo uses each source's lockfile. The proxy expands response files and copies
temporary objects and Rust libraries before the compiler deletes them. WASI
contracts cover Markdown/Unicode/extensions/error exits, Unicode regex/stdin
matching and no-match exits, and zlib compression levels, corruption,
dictionaries and file roundtrips. Checks run outside timing in disposable
filesystems. Input, source, helper and tool hashes, build commands and tool
versions accompany the manifests.

WASI SDK 33's Linux x86-64 archive is
[`wasi-sdk-33.0-x86_64-linux.tar.gz`](https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-33/wasi-sdk-33.0-x86_64-linux.tar.gz),
SHA256 `0ba8b5bfaeb2adf3f29bab5841d76cf5318ab8e1642ea195f88baba1abd47bce`.
`--offline` requires pre-seeding the otherwise empty capture directory with
`pulldown-cmark.tar.gz` (the published `.crate` bytes), `ripgrep.tar.gz` and
`zlib.tar.gz`, plus the locked Cargo dependencies in its cache. The same
checksums are enforced. Existing generated directories are never reused.
`--part` produces diagnostic subsets; standard assembly still requires all 20
captures and fails if any are absent.

### Importing captures

Adapt an existing `bench-wasm-linkers.py` capture with explicit arm mappings:

```sh
uv run --script scripts/import-wasm-benchmarks.py \
  --source /data/captured-applications/manifest.json --arms /data/arms.json \
  --map bald=after --map before=before --map lld=lld --map wild=wild-head \
  --metadata /data/application-strata.json --output /data/applications.json

uv run --script scripts/bench-wasm-scorecard.py \
  --manifest /data/wasm-core/manifest.json --manifest /data/applications.json \
  --directory /data/wasm-expanded --readobj /opt/llvm/bin/llvm-readobj \
  --reference bald --baseline before --case core-dense --case rust-ripgrep --threads 1 8 16 0
```

`--map wild=-` leaves an arm explicitly unconfigured when the capture has no
invocation for it. Importing keeps runtime checks, exact arguments, input
hashes and source scope; it does not reuse timing samples or invent missing
arguments. Inputs and SDKs stay external: preserve their directories or
regenerate captures on a new machine. Missing or changed inputs fail.

The Emscripten adapter imports the six Lua, zlib and nlohmann-json native
variants from `bench-wasm-final.py` or `bench-wasm-partial-size.py` reports:

```sh
uv run --script scripts/prepare-wasm-application-benchmarks.py \
  --capture-report /data/applications/final-links.json --arms /data/arms.json \
  --sdk /opt/emsdk --node /opt/emsdk/node/bin/node \
  --output /data/emscripten-applications.json
```

Its runtime checker post-links a **copy** with the matching SDK and runs the
application contract in Node; the measured output is untouched and post-link
work is untimed. Add the result with another `--manifest`, using the same arm
configuration. Duplicate case names and conflicting arm, environment or input
definitions are rejected. Applications with other contracts need explicit
checker commands.

To regenerate the six native Emscripten captures with SDK 4.0.14, first run
the application acceptance suite with `--mode native --node /opt/node24/bin/node`,
then use `bench-wasm-partial-size.py --direct` to retain final-link inputs and
commands. Pass its report to the adapter above. The SDK's bundled Node 22
cannot run all memory64/table64 cases. Acceptance explicitly selects the SDK's
data-first layout for Bald (`--no-stack-first`), while the SDK's older LLD
uses that layout by default. Retain this flag in final-link captures when
replaying with Bald or LLD 23.

### Metadata

A metadata file maps case names to `family`, `language`, `width`, `mode` and
`population`, for example
`{"family":"application","language":"Rust","width":32,"mode":"native","population":"held-out"}`.
Cases without metadata are **unclassified**; generated cases start as
`generated-unclassified`. The harness does not infer whether a PGO profile has
seen a workload. Declare training populations only with provenance, keep
acceptance inputs out of training, and never combine warm-cache and
fresh-link samples in one headline number.

### Baseline gates

`--baseline before` requires identical output bytes, at most 3% more
instructions and no output growth, in both passes. A failed reference runtime check or
baseline guard fails the command. Cross-linker comparisons require semantic
equivalence, not identical bytes. There is no wall-time CI gate and no
requirement that Bald win. Other failed arms are reported as unavailable, not
as wins; `link-failed` records the actual error and does not prove a feature is
unsupported in every version of that linker.

## Measurement

The scorecard uses the ELF harness's `bench_exec`, `bench_stats`, `bench_env`
and `bench_manifest` helpers.

- **Schedules.** Seeded cyclic/reverse arm orders balance positions; workload
  order changes between passes. All schedules and raw samples are kept.
- **Timing boundary.** Wall time runs from just before direct exec (after
  launcher setup) to linker-parent exit. Descendants are drained before the
  next sample. Timed commands must invoke the linker directly: no shell,
  compiler wrapper or detached process.
- **Counters.** `perf instructions:u`, elapsed time and resource samples are
  taken in separate runs. Counters must cover at least 99% of the interval.
  Outputs are removed before each sample and afterwards must match, byte for
  byte, the output validated before timing.
- **Provenance.** Untimed `strace` finds every opened regular file, including
  resolved libraries and thin-archive members. Inputs, executables, helpers
  and declared backend files are hashed and rechecked; fingerprints and
  per-arm output hashes must match between passes. Include runtime-check
  tools and assets in `input_sha256` and backend executables in
  `fingerprint_files`.
- **Resources.** CPU is GNU time's user+system time at 0.01 s resolution; very
  short links can report zero. RSS is the peak of the largest single process,
  **not an aggregate cgroup peak**. Use dedicated profiling for cgroup-wide
  CPU and memory.
- **Statistics.** Per-case paired geometric means use 95% Student-t intervals;
  wins require the upper bound below 1 in both passes, with no practical
  margin or suite-wide adjustment. Aggregates use paired bootstrap intervals,
  split by thread setting, competitor and stratum, with comparable-cell counts.

## Reports

`summary.md` is the readable scorecard. `summary.json` holds all cells,
intervals, strata, coverage exceptions and regression failures. `primary/`
and `confirmation/` hold raw records and traces. Publish raw campaigns outside
Git with corpus and executable identities. Older
subprocess-timed campaigns used a different timing boundary and are not
numerically comparable.
