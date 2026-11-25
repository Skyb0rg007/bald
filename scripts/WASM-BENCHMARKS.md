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

- `standard`: the complete corpus, full thread matrix and default sampling.
  Only this label is a performance scorecard.
- `diagnostic`: a `--case` selection, other `--threads` or reduced sampling.
- `ci-smoke`: `--smoke`, a six-case runtime check with no timing.

## Prepare and run

Linux dependencies: uv, Clang/LLD/LLVM tools with Wasm support, a matching
Bald LTO backend, Rust with `wasm32-unknown-unknown` and `wasm32-wasip1`, an
Emscripten SDK, Node with memory64 support (Node 24), `strace`, `perf` and GNU
`time`. Only the capture rebuilder downloads anything (checksum-pinned
sources).

Copy [host.example.json](fixtures/wasm-bench/host.example.json) and fill in
this machine's paths.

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

- Pick CPUs from the allowed affinity, preferably physical cores. `0` threads
  means each linker's automatic sizing within the mask.
- The runner records governor and cgroup settings but does not change them.
- Output directories must be new.
- Configure the Bald arm's `--lto-backend` to match the compiler's LLVM and
  list its files in `fingerprint_files`. LTO rows have no persistent ThinLTO
  cache.

Do not pool 53-workload results from the older corpus with 49-workload
aggregates.

## Corpus maintenance and diagnostics

The standard preparer calls these tools itself; use them directly to
maintain captures or investigate.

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

`omit_arguments` drops arguments an arm does not support (Wild's
`--strip-debug`); preflight still checks the output's debug contents.
Unsupported features are never omitted to make a case pass.

### Rebuilding the normal and large captures

The rebuilder emits `normal.json` (15 workloads) and `large.json` (five).
Keep the directories outside Git; the recipes and runtime checkers stay in Git
so the inputs can be rebuilt.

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

Use the same `arms.json` for every preparer, point the host config's
`normal_manifest` and `large_manifest` at the new files, and map each
`capture_arms` entry to its own name. Runtime checks also enforce the
512-segment layout and the large cases' opposite sides of the 1 MiB
CODE-payload boundary.

WASI SDK 33's Linux x86-64 archive is
[`wasi-sdk-33.0-x86_64-linux.tar.gz`](https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-33/wasi-sdk-33.0-x86_64-linux.tar.gz),
SHA256 `0ba8b5bfaeb2adf3f29bab5841d76cf5318ab8e1642ea195f88baba1abd47bce`.
`--offline` requires pre-seeding the otherwise empty capture directory with
`pulldown-cmark.tar.gz` (the published `.crate` bytes), `ripgrep.tar.gz` and
`zlib.tar.gz`, plus the locked Cargo dependencies in its cache. The same
checksums are enforced. `--part` produces diagnostic subsets.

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

`--map wild=-` leaves an arm unconfigured. Importing does not reuse timing
samples or invent missing arguments; missing or changed inputs fail.

The Emscripten adapter imports the six Lua, zlib and nlohmann-json native
variants from `bench-wasm-final.py` or `bench-wasm-partial-size.py` reports:

```sh
uv run --script scripts/prepare-wasm-application-benchmarks.py \
  --capture-report /data/applications/final-links.json --arms /data/arms.json \
  --sdk /opt/emsdk --node /opt/emsdk/node/bin/node \
  --output /data/emscripten-applications.json
```

Its checker post-links a **copy** with the matching SDK and runs it in Node,
untimed. Add the result with another `--manifest`.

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
The harness does not infer whether a PGO profile has seen a workload: declare
training populations only with provenance, and never combine warm-cache and
fresh-link samples in one headline number.

### Baseline gates

`--baseline before` requires identical output bytes, at most 3% more
instructions and no output growth, in both passes. Cross-linker comparisons
require semantic equivalence. Failed arms are unavailable, not wins;
`link-failed` does not prove a feature is unsupported in every version of
that linker.

## Measurement

Uses the ELF harness's `bench_exec`, `bench_stats`, `bench_env` and
`bench_manifest` helpers and the same rules: balanced seeded orders, direct
exec timing to linker-parent exit (no shell or wrapper), counters in separate
runs covering at least 99% of the interval, outputs removed before each
sample and byte-checked after, and `strace` provenance with hashes rechecked
between passes (include runtime-check tools in `input_sha256` and backend
executables in `fingerprint_files`). CPU is GNU time's user+system at 0.01 s
resolution, so very short links can report zero; RSS is the largest single
process, not a cgroup aggregate. Wins need the 95% upper bound below 1 in
both passes (no practical margin or suite-wide adjustment).

`summary.md` is the readable scorecard; `summary.json` holds all cells.
Publish raw campaigns outside Git. Older subprocess-timed campaigns used a
different timing boundary and are not comparable.
