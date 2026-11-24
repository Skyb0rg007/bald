# Developer scripts

Use [uv](https://docs.astral.sh/uv/) for Python tooling:
`uv run --script scripts/NAME.py`. `uv.toml` and `.python-version` pin the
tools and managed interpreter; `scripts/setup.sh` provisions them.

On macOS, install the test tools with `brew install llvm node make binutils` and put
`~/.cargo/bin` and `$(brew --prefix llvm)/bin` on `PATH`. The Make quoting
tests prefer Homebrew's `gmake`: Apple's GNU Make 3.81 does not unquote
colons in prerequisites. ELF tests that execute Linux syscalls require a
Linux host; portable Mach-O CPU probes use a pinned Unicorn fallback when
Linux user-mode QEMU is unavailable.
Append `$(brew --prefix binutils)/bin` to `PATH` for `gobjcopy` and `greadelf`.

The directory is flat: scripts call one another by stable `scripts/<name>`
paths, and the filename prefixes are the catalog (see [Families](#families)).

The Linux test toolchains serve different roles. The pinned Rust toolchain
supplies LLD 23.1.1 for reference comparisons. Clang/LLVM 18 supplies the native
LTO development SDK and profiling runtime, while selected fixtures need Clang
and LLVM tools 22 (LoongArch PCADD, authenticated-pointer assembly and CFGuard). Exact GNU
script-layout comparisons use binutils 2.44; Ubuntu 24.04's `ld` is 2.42 and
has different layout rules. `scripts/provision-test-env.sh` provisions these
tools. `scripts/nightly.sh OUT suite llvm22` selects the matching tools for each
stage, using its provisioned `env.sh` and `BALD_REFERENCE_GNU_LD` override.
Build the test binaries with the native SDK before running the LLVM 22 stage;
the runner changes PATH only while executing those fixtures.

## Main entry points

| Task | Command | Purpose |
| --- | --- | --- |
| Check a library release | `uv run --script scripts/publish-crate.py CRATE` | Checks one crate's SemVer compatibility and dry-runs publishing; [details below](#publishing-a-crate). |
| Validate a change | `scripts/test-all.sh` | Workspace tests, skip census, harness checks, and fuzz-target compilation. `--full` adds differential, fuzz, soak, self-host, and corpus runs. |
| Find copied and near-duplicated code | `uv run --script scripts/check-duplicates.py` | Pinned token and syntax-tree scans with HTML and stable JSON reports; first run `npm ci --prefix scripts --ignore-scripts`. See [scope and interpretation](../docs/duplicate-code.md). |
| Prepare a Linux cloud agent | `scripts/setup.sh` | Align uv with the repo pin, install Python and the test toolchains, build GNU ld 2.44 and point `BALD_REFERENCE_GNU_LD` at it in the cargo config, running independent steps concurrently so the cloud environment cache (which needs setup to finish in about five minutes) applies. `BALD_SETUP_BENCH=1` also fetches and builds the reference linkers with the pinned Rust toolchain and the benchmark workloads, including the C++ mold that W6/W8 link. |
| Prepare a Windows host | `scripts/setup-windows.ps1` | Bootstrap a bare Windows Server host, clone Bald, and install its PE development and benchmark toolchains. |
| Compare native PE linkers | `scripts/bench-pe.ps1` | Run an order-balanced Windows comparison of candidate/baseline Bald, RAD, LLD, and MSVC link. |
| Build the release linker | `scripts/build-release.sh` | Plain release build, the one the gate and benchmarks measure. PGO is switched off for now (see [pgo/README.md](../pgo/README.md)). |
| Build a separate LLVM LTO helper | `cargo run --locked -p bald-lto-build -- --install-dir target/release` | For packaging or another SDK; normal `cargo build` compiles and embeds the helper automatically. |
| Check `cargo install`ed linkers | `scripts/test-installed-linkers.sh <bin-dir> [--lto\|--no-lto]` | Links with each installed linker from outside the checkout: gcc and GCC LTO for ELF, Mach-O, MinGW/lld-link PE and Wasm objects made without LLVM, and the ld64.lld/lld-link/wasm-ld names; `--lto` adds clang LTO for every format. `--no-lto` checks installations built with `--no-default-features`, including disabled GCC LTO diagnostics and the omitted Wasm LTO worker. CI runs both installation modes. |
| Check standalone format binaries | `uv run --managed-python --script scripts/test-format-binaries.py target/release` | Build `bald`, `bald-elf`, `bald-macho`, `bald-pe`, and `bald-wasm` first; checks dependency isolation, output parity, response files, and format rejection. |
| Build a reference linker | `scripts/build-reference-linker.sh wild\|mold` | Plain release build of a rival for benchmarks, so neither side uses PGO. |
| Build with the PGO profile (disabled) | `scripts/build-pgo.sh` | Kept for when PGO returns; nothing else calls it. `scripts/pgo-select.sh` accepts a new profile. |
| Gate performance | `scripts/perf-gate.sh CONTROL_BINARY` | Compare the current release build against a saved control, built with `build-release.sh`, on the maintained workload set. The recorded 2026-10-09 control was a PGO build; take a new plain-build control before using the gate. |
| Measure Wasm final links | `uv run --script scripts/bench-wasm-final.py --help` | Replay captured final links with paired instruction/time measurements, A/A controls, memory samples, and exact output checks. |
| Profile Wasm runtime costs | `uv run --script scripts/profile-wasm-runtime.py --help` | Replay captured apps with runtime checks, separate wall timings, and CPU attribution for parsing, validation, and other link work. |
| Screen or confirm wall-time changes | `target/release/bald-bench screen\|confirm PLAN REPORT ...` | One Rust runner; targeted screens and fixed-count confirmation. Build with `cargo build --release -p bald-bench`; see [usage](bench-replicas.md). |
| Generate the Mach-O unwind workload | `uv run --script scripts/generate-macho-unwind-corpus.py OUTPUT` | Build a 12,000-function object and workload row for compact-unwind scaling comparisons. |
| Qualify changes on the captured-app corpus | `uv run --script scripts/bench-captured-apps.py --help` | 144 links from 133 projects. |
| Run the complete application corpus | `uv run --script scripts/bench-corpus.py --help` | Captured applications plus the 84-case large-C++ matrix; `--require-wins` rejects any loss, inconclusive interval, or recorded error. |
| Prepare large C++ inputs | `uv run --script scripts/prepare-large-cpp-corpus.py --help` | Verifies the pinned archive and writes a content-addressed input manifest. |
| Compare large C++ workloads | `uv run --script scripts/bench-large-cpp.py --help` | 21 Mold README workloads × fresh/existing output × fork/no-fork; see [BENCHMARKS.md](../BENCHMARKS.md#large-c-corpus). Check the harness with `test-bench-mold-readme.py` and `test-large-cpp-corpus.py`. |
| Build the ARM64 smoke runtime | `scripts/fetch-arm64-runtime.sh DIR` | ARM64 libraries from Ubuntu ports (keyring-verified, private APT state) for `bench-large-cpp.py --arm64-runtime DIR`, which smoke-runs Chromium ARM64 outputs under `qemu-aarch64-static`. |
| Qualify a build on one host | `scripts/bench-qualify.sh OUT BALD MOLD INPUTS REFERENCE` | One Mold README suite session (`SESSIONS=2` on the reference host for published results), then the scorecard; waits out compilers and resumes interrupted suites. |
| Diagnose a Bald candidate on large C++ inputs | `uv run --script scripts/bench-article.py --help` | Paired same-output candidate/control measurements. |
| Screen cross-target ELF links | `uv run --script scripts/generate-cross-elf-corpus.py --help`, then `scripts/bench-cross-elf.py --help` | Synthetic workloads for 20 ELF targets: TLS models, IFUNC, commons, weak refs, far calls and relaxation alignment, optional C++ and thunk-forcing padding. Times static/PIE/shared/dynamic links; `--verify` runs hosted outputs natively or under qemu and compares linkers. |
| Run the benchmark suite | `scripts/bench.sh` | Synthetic workload comparison against installed linkers. |
| Measure section-ordering effects | `uv run --script scripts/bench-section-ordering.py --help` | Compare SQLite/Lua startup, runtime, compressed size and full-link time. |
| Check real linked programs | `scripts/corpus-check.sh` | Self-host, sqlite, ICF, and loader/runtime checks when their corpora are available. |
| Full differential fuzzing | `scripts/difftest.py` | Randomized ELF comparison with the reference linker. |
| Run GNU gold's own suite | `uv run --managed-python --script scripts/difftest-gold-testsuite.py WORK --expect scripts/expectations/gold-testsuite/bald-passes.txt --semantic-expect scripts/expectations/gold-testsuite/semantic-passes.txt` | Builds pinned binutils 2.44 and runs gold's separate end-to-end tests with gold and Bald, followed by 36 semantic companions. Internal gold unit tests are excluded. Needs GCC/G++, make, bison, flex, texinfo, zlib development files, llvm-dwarfdump and GDB (`GDB=PATH` overrides it). Runs in `nightly.sh` and Linux deep validation. |
| Run Apple's ld64 suite natively | `uv run --managed-python --script scripts/difftest-ld64-testsuite.py WORK --mode native --report-only` | On macOS, runs pinned ld64-951.9 Makefiles with Apple's linker and Bald using the public SDK. Defaults to the host architecture; `--arch arm64,x86_64` tries both. `--tools-dir DIR` supplies optional Apple helpers such as machocheck and ObjectDump; cases missing these stay visible as reference failures. Runs as a survey in macOS deep validation until a native pass gate is established. |
| Run Apple fixtures on Linux | `uv run --managed-python --script scripts/difftest-ld64-testsuite.py WORK --mode cross --expect scripts/expectations/ld64-cross/bald-passes.txt --assertions-expect scripts/expectations/ld64-cross/bald-assertions.txt` | Cross-compiles 19 upstream source-fixture families for arm64 and x86-64. Adapted assertions cover archives, symbols, stripping, layout and strings; Unicorn executes self-contained code. Reference: pinned LLD, not Apple ld. Original Makefiles and macOS runtime behavior remain native coverage. Runs in nightly and Linux deep validation; observed coverage. |
| Run RAD Linker's own PE/COFF suite | `uv run --managed-python --script scripts/difftest-rad-testsuite.py WORK --report-only` | Builds pinned RAD v0.9.28-alpha and runs its original torture assertions with RAD and Bald. Windows uses the native SDK and loader; Linux runs the upstream Linux-enabled structural tests. `--reference PATH` selects another native PE linker, including LLD or MSVC link. Retains per-case artifacts, logs, invocation records and binary hashes. Linux has a regression gate in nightly and deep validation; native Windows starts as a separate deep-validation survey. See coverage and requirements. |
| Run LLD's own test suite against Bald | `uv run --script scripts/difftest-lld-lit.py run --suite llvm-project/lld/test --work DIR`, then `report --work DIR` | Runs LLD 23's lit tests (ELF, wasm, COFF, MachO) with the reference LLD. At every linker invocation, `lld_lit_shim.py` also runs Bald on the same inputs. The report sorts invocations into crashes, links Bald rejects or accepts against LLD, warning parity and address-independent output differences (`elf_facts.py`), and ranks first the consistency rules Bald's output breaks and LLD's keeps. Needs `llvm-23-tools` from apt.llvm.org; the script's docstring shows the checkout. `run --mode strict` lets the tests' own CHECK lines judge Bald instead. |
| Check every output a test suite links | `BALD_INTERNAL_VERIFY_OUTPUT=$PWD/scripts/verify-output.py cargo test -p bald` (or `verify-output.py FILE...`) | Makes each Bald link run in a child process, then checks its output against reference-free ELF consistency rules (`elf_verify.py`): segment and section mapping, symbol ranges, dynamic tags and relocation targets, hash-table lookups, version indices, `.eh_frame_hdr`, `-r` and `--emit-relocs` relocation offsets. A broken rule fails the link. `BALD_VERIFY_LOG=FILE` records every checked output; `BALD_VERIFY_SKIP=rule,...` ignores rules. |
| Fuzz symbol resolution by meaning | `uv run --script scripts/fuzz-symbolized-elf.py [--arch x86_64\|aarch64\|riscv64\|...]`, `fuzz-symbolized-pe.py`, `fuzz-symbolized-macho.py [--arch arm64\|x86_64]` | Random objects carry tables of relocated words (and x86-64 code that loads addresses); after linking with the reference (GNU ld for `ld`, pinned LLD for each LLD flavor) and with bald, every probe is decoded and mapped back to `symbol+offset`, so differently laid-out outputs compare equal exactly when they resolve the same. Archives, groups, `-r`, GC, ICF, ordering and PIE modes; shared code in `fuzz_probes.py`. Disagreeing cases stay in `--work`. See [DIFFUZZ](../docs/audit34/DIFFUZZ.md). |
| Fuzz linker-script layouts exactly | `uv run --script scripts/fuzz-script-exact.py [--personality gnu,lld]`, then `--reduce WORK/c<seed> --symbol NAME` | Random `SECTIONS` scripts with assignments, `PROVIDE`, `AT`, `ALIGN`/`SUBALIGN`, address expressions and forward references; every section address and size and every symbol value must equal GNU ld's (as `ld`) or LLD's (as `ld.lld`). `--reduce` shrinks a kept case to the statements that still disagree. |
| Fuzz incremental relinks of a real program | `uv run --script scripts/fuzz-incremental-lua.py [--cross aarch64\|riscv64] [--personality ld.lld]` | Random edits to Lua 5.4 sources that an unchanged object reaches through weak references; each step relinks with `--incremental` and from scratch, runs both (natively or under qemu), and requires a patch link to be byte-identical. Uses the `lua-src` crate from the Cargo registry unless `--lua-src` says otherwise. |
| Fuzz Mach-O and COFF links end to end | `scripts/fuzz-link-inputs.py BALD OUT --seconds 600` | Mutates clang-built Mach-O (arm64, x86-64) and COFF/CodeView (x64, ARM64) objects and links them; panics, signals and hangs land in `OUT/findings/` with a replay script. Use a build with `-C overflow-checks=on -C debug-assertions=on` to catch silent wraparound. |
| Check a Mach-O link's relocations | `scripts/verify-macho-relocs.py OUTPUT MAP` | Decodes every relocated instruction and pointer in the output (link with `-map MAP`) and checks it reaches its target, accepting ld64-style rewrites; shares no code with Bald. `test-verify-macho-relocs.py` runs it over a C/C++ corpus in `test-all.sh`. |
| Check a PE link's relocations | `scripts/verify-coff-relocs.py IMAGE MAP [ARCHIVE...]` | The same for PE/COFF (x64, ARM64): link with `/lldmap:MAP /demangle:no`; checks every relocation, exception-table entry and base relocation. `test-verify-coff-relocs.py` runs it over a C corpus in `test-all.sh`. |
| Check relinks against full links | `uv run --script scripts/test-riscv-relink.py BALD`, `uv run --script scripts/test-wasm-relink.py BALD` | Seeded edit-and-relink cases; every null, patch or full relink must equal a scratch link byte for byte. Each catches the patch-path bugs it was checked against within its default 8 seeds. |
| Check output determinism | `cargo test --release -p bald --test determinism -- --nocapture` | Links a generated C/C++ corpus as x86-64 ELF (PIE with `--gc-sections --icf=all -z pack-relative-relocs --build-id`; RELR with `-z noseparate-code`; `--gdb-index`, zlib debug and `--emit-relocs` with a map; a zstd shared library; `-r`; a FILL/LONG/QUAD linker script), cross ELF for AArch64/RISC-V/Arm/ppc64le/s390x, MinGW PE (an EXE and a DLL with its import library), Wasm and arm64 Mach-O (stand-in libSystem without an SDK) at `--threads=1,2,7,32`, then over same-size/larger/smaller garbage outputs with and without the relink cache, and requires the bytes of the first link every time. About 1 s of links; missing toolchains skip their case. `BALD_DETERMINISM_LONG=1` grows the corpus, adds thread counts 3/16/64 and repeats six times through `--threads`, `RAYON_NUM_THREADS` and `--no-fork` (about 25 s). Differences land in `$TMPDIR/bald-determinism/<case>/<variant>/` with both files and a `repro.sh`; `BALD_DETERMINISM_KEEP=1` keeps every case's directory. |
| Fuzz relinks against scratch links | `BALD_RELINK_FUZZ_STEPS=40 cargo test --profile ci-test -p bald --test elf_relink_fuzz` (also `pe_`, `macho_`, `wasm_relink_fuzz`) | Seeded edit sequences over generated programs for ELF (x86-64, AArch64 and riscv64 under qemu), PE (`/incremental`, run under Wine), Mach-O and Wasm; see [Relink fuzzing](#relink-fuzzing). |
| Inventory incremental fallback coverage | `uv run --managed-python --script scripts/test-incremental-fallbacks.py target/ci-test/bald --work /tmp/bald-fallbacks --rounds 2` | Deterministic edit/revert/repeat loops across ELF, Mach-O, PE and Wasm, with unchanged controls and scratch byte/behavior checks. Records final outcomes and diagnostics without benchmarking. Use `--policy-boundaries` in a separate run to isolate intentional object-count/byte/share cutoffs. See the initial findings and capability fixes. |
| Run a linked PE program without Windows | `uvx uv@0.12.8 run --managed-python --script scripts/pe-emulate.py IMAGE [--relocate] [--json]` | Loads an x64, ARM64 or i386 image into unicorn (relocated with `--relocate`), binds its imports to a stand-in kernel32/msvcrt (exit, stdio, heap, TLS slots, string routines), runs its TLS callbacks around the entry point, and reports the exit code, output and any fault (an unresolved call faults at its target). `--structure` prints imports, exports, TLS callbacks and sections. CRT-free programs run their own `.CRT$XC*` constructors. |
| Fuzz PE `/incremental` patches by behaviour | `uvx uv@0.12.8 run --managed-python --script scripts/fuzz-pe-relink-behavior.py --arch x64\|arm64\|i386 [--seed N] [--seeds N] [--steps N]` | Random multi-TU C/C++ programs and random edits (constants, calls, globals, header inlines, selectany and `#define`s, strings, TLS and its callbacks, static constructors, imports, weak definitions, function tables, functions, the only provider of a COMDAT); after each, the `/incremental` relink and a scratch link run under `pe-emulate.py` (the patched image also relocated) and must print, exit and import alike. Findings land in `WORK/findings/` with a `REPRO.txt`. Uses `target/release/bald` unless `--bald` says otherwise. |

The gold, ld64 and RAD runners retain full logs and linker invocation traces, and
record the upstream commit and linker binary hashes in `WORK/results.json`.
They rerun the reference on each invocation. Reference failures remain visible
but do not count as Bald findings. Without `--expect`, compatibility findings
fail the run; `--report-only` permits a survey while still failing on setup
errors or zero reference passes.

Establish or refresh a gate with `--expect FILE --update`, then use
`--expect FILE` to fail on lost passes, including loss of reference coverage.
Use the same test selection and architectures when recording and checking it.
Gold also keeps separate results in `WORK/semantic-results.json` and artifacts
under `WORK/semantic/`. Its companions check Linux x86-64 execution, ELF load
mapping, script expressions, DWARF targets, ICF and explicit symbol policies.
They use original object inputs and isolated outputs, recording any copied
script adjustments or replacement drivers. The semantic gate preserves Bald
passes even when gold fails a companion; it never changes original verdicts.
Replay an existing fixture build with `scripts/difftest-gold-semantics.py WORK
--source SOURCE --bald BALD --expect scripts/expectations/gold-testsuite/semantic-passes.txt`.
The ld64 command selects cross mode automatically on Linux and native mode
on macOS. Cross mode uses separate fixture recipes and a separate gate; it
does not claim the original Apple Makefiles passed. It records original input
hashes, portability edits, per-case assertions, skipped fixtures and emulated
return values. It supplies a minimal libSystem text stub for link metadata,
with no implementation of libc, dyld, constructors, threads or system calls.
Import-dependent execution is rejected. Native acceptance must still run on
macOS; no native pass baseline is assumed from Linux checks. After establishing one, use
`BALD_LD64_EXPECT=FILE scripts/nightly.sh OUT ld64` on that Mac.

## Publishing a crate

Install the SemVer checker tested by the release workflow:

```sh
cargo install cargo-semver-checks --version 0.51.0 --locked
uv run --script scripts/publish-crate.py bald-msvc-syntax
```

The command accepts one exact workspace library crate name and defaults to
`cargo publish --dry-run --locked`. The **Crate release check** workflow runs the
same gate for a manually selected crate. It does not publish automatically.

The first publication must be `1.0.0` and establishes that crate's baseline.
For subsequent versions, `cargo-semver-checks` selects the registry baseline and
checks the proposed version bump, including for internal crates. Existing
published versions are rejected before packaging. Network failures and registry
rate limits stop the release instead of skipping compatibility checks.

Crates with features are checked with default features, all features, and no
features. For platform-dependent APIs, add `--target TRIPLE` once per relevant
target; the Rust targets and native build prerequisites must already be installed.
Behavioral tests remain part of release validation.

After reviewing the dry run, explicitly append `--publish` to run the same gate
and upload the selected crate. `--allow-dirty` forwards Cargo's corresponding
option when intentionally checking uncommitted changes. Crate versions are
independent, and this command never selects the whole workspace. Binary-only
packages need their own CLI/ABI release checks rather than this Rust-library gate.

## Relink fuzzing

`crates/bald-test-support-relink-program` generates a C program (a hub that
checksums every function and global, and units that define them) and the
edits to it; `crates/bald-test-support-relink` applies seeded edits one at a
time and after each links the inputs twice: through the relink cache into
`live/` and with `BALD_CACHE=0` into `scratch/`.
Outputs must match the scratch link byte for byte except in the cases below,
and the program must run. A PE re-placing patch and a Mach-O
`--incremental` patch match a full link only in behaviour, and so does a PE
full link whose tail reserves grew for objects earlier patches touched (its
section table differs from the scratch link's). Then the PE check compares
PDB publics and what the programs print under Wine (their checksum and
`RtlCaptureStackBackTrace`/`RtlLookupFunctionEntry` walks), and the Mach-O
check compares the images symbolically: code with every branch, ADRP pair
and literal load named by its target (whichever ADRP/ADR/LDR-literal or GOT
form the linker chose), symbols, global data, fixups, exports and unwind
entries; atoms a scratch `-dead_strip` link drops may survive a patch.

Edits cover function bodies (same size and resized), data, rodata, BSS and
TLS values and sizes, added and removed functions, globals and objects,
weak/strong and visibility changes, strong overrides of weak definitions,
object order, archive membership, recompiles with other flags, touches,
same-size rewrites that keep the old mtime (`cp -p`, `touch -r`), symlinked
objects retargeted to earlier versions, and the link itself: catalog flags
(`--incremental`, `--gc-sections`, `--icf=all`, section reordering, ...),
symbol ordering files, linker scripts and version scripts. Each format test
also runs a fixed scenario that uses every edit kind.

The test suite runs a few seeds of a dozen steps per format, in seconds.
The environment turns that into a long run:

| Variable | Meaning |
| --- | --- |
| `BALD_RELINK_FUZZ_STEPS` | Edits per seed; setting it selects the long mode (1000 seeds unless `BALD_RELINK_FUZZ_SEEDS` says otherwise). |
| `BALD_RELINK_FUZZ_SEEDS`, `BALD_RELINK_FUZZ_SEED` | How many seeds, and the first. A seed replays exactly. |
| `BALD_RELINK_FUZZ_SECONDS` | Start no new seed after this long. |
| `BALD_RELINK_FUZZ_JOBS` | Seeds run at once within each test. |
| `BALD_RELINK_FUZZ_SKIP` | Comma-separated edit kinds (`Revert`) and link flags (`--emit-relocs`) to leave out, to steer around a known bug. |
| `BALD_RELINK_FUZZ_KEEP` | Keep every session directory, not just failing ones. |
| `BALD_RELINK_FUZZ_TIMING` | Append one JSON line per checked step to this file: the cached link's verdicts, wall and `--stats` times of both links, and both logs. `relink-fuzz-timing.py FILE...` groups them by format and verdict and lists the steps where the cached link lost to the scratch link. |

```bash
BALD_RELINK_FUZZ_STEPS=40 BALD_RELINK_FUZZ_SECONDS=1800 BALD_RELINK_FUZZ_JOBS=8 \
  cargo test --profile ci-test -p bald --test elf_relink_fuzz -- --nocapture
```

The same sessions screen relink latency: every step runs a cached link and a
cache-disabled link on identical inputs, so

```bash
BALD_RELINK_FUZZ_TIMING=/tmp/t.jsonl BALD_RELINK_FUZZ_STEPS=25 BALD_RELINK_FUZZ_SEEDS=8 \
  cargo test --profile ci-test -p bald --test elf_relink_fuzz -- x86_64
python3 scripts/relink-fuzz-timing.py /tmp/t.jsonl
```

reports, per verdict, the median cached/scratch time ratio and how many
steps lost. These are single unpaired samples of small programs with
`--no-fork` (teardown included): a screen for losing routes, not a benchmark.

A failure keeps its session directory and names it; `REPRO.txt` there holds
the seed, the generated program, every edit with the cached link's verdict
and fallback reason, and the last commands. To inspect the state just before
the failing step, rerun the seed with `BALD_RELINK_FUZZ_STEPS` one lower and
`BALD_RELINK_FUZZ_KEEP=1`. A run prints its verdict tally (`null`, `patch`,
`replace`, `full`, and `invalid` for generated edits both links refused,
which are undone).

`coarse-time-mount.py SOURCE MOUNTPOINT` mounts a directory through FUSE,
without root, with every timestamp rounded down to a whole second (`--tick
2` for FAT's even seconds, `--tick 0` to pass nanosecond times through),
so the relink cache's handling of coarse and network-like filesystems can be
exercised on any Linux host; it exits 77 where FUSE is unavailable.
`--readdir-delay S` slows directory listings, which holds a forked link's
teardown open after it releases the build. Point `TMPDIR` into the mount to run `fuzz-incremental.py` or
`soak-incremental.py` there; `elf_fast_relink_safety` mounts one itself
for its coarse-timestamp and forked-teardown tests and skips without FUSE.

## PGO profiles

Profile storage, training and selection are described in
[pgo/README.md](../pgo/README.md).

## Optimization loop and competitors

Keep the inner loop short: profile the affected workload, then run
`bench-captured-apps.py --project NAME --runs 3` (repeat `--project` for a few
representative controls) against a frozen Bald binary with the same build
configuration. Short runs choose experiments; they do not establish wins.
Reserve the full captured corpus and long paired runs against Mold and Wild
for final qualification, and confirm remaining losses with targeted reruns.

`scripts/update-benchmark-linkers.sh` checks out the Mold and Wild commits
pinned in the script. It preserves build directories and refuses tracked
local edits. To refresh, update the pins and rerun it; `setup.sh` uses the
same pins for new environments.

`scripts/bench-scorecard.py` then rebuilds plain release builds of Bald and
every rival (no PGO on either side) and measures the native ELF matrix, with
Wild and Mold built by Bald's pinned Rust toolchain. The W6/W8 workloads link
`perf/workloads/llvm-driver.cpp` against `llvm-18-dev`'s static libraries, so
they do not change when a rival does. Do not compare results collected during
compiler builds.

Record the frequency policy on the actual test CPUs, including governor,
driver, frequency limits and shared policy CPUs. `bench_manifest.linux_host_controls`
includes this mapping; a machine-wide list of governor names cannot identify
the policy used by a pinned run. Keep power-policy diagnostics separate from
qualification: changing governors must not erase an existing regression.
The C caller-time investigation
shows a proposal retiring fewer instructions while running slower under
`schedutil`, with the comparison reversing under `performance`.

## Families

- `bench-*` measures a linker or transforms benchmark results. Shared Python
  process/argument helpers are `bench_env.py`, `bench_exec.py`,
  `bench_manifest.py`, `bench_rwargs.py`, and `bench_stats.py`.
  `bench_corpus.py` owns the shared native diagnostic workloads; timing and
  sampling policies stay in each harness.
- `pgo-*` and `build-*pgo*` train, key, select, and consume optimization
  profiles. Their `test-pgo-*` files test that tooling itself.
- `route-capture-compiler.py` and `route-replay-compiler.py` record compiler
  driver invocations and replay them through Bald for the captured-application
  corpus.
- `difftest-*` compare Bald with a reference linker for ELF cross targets,
  Mach-O, PE, ICF, and scale cases, and run LLD's lit suite differentially
  (`lld_lit_shim.py`, with `elf_facts.py` for address-independent ELF facts).
- `verify-*` check a linked output without a reference linker.
  `elf_verify.py` holds the ELF rules; `linker_args.py` finds a command
  line's output file.
- `fuzz-*` are semantic or subprocess fuzzers. `fuzz_support.py` contains their
  common helpers. Coverage-guided parser fuzzing lives separately under
  `fuzz/` and is described in `fuzz/corpus/README.md`.
- `generate-*corpus*` creates maintained performance corpora; `capture-*` and
  `real-macho.py` capture real linker invocations.
- `soak-*`, `selfhost.sh`, and `corpus-check.sh` are longer-running correctness
  checks.
- `test-*.py` tests developer tooling without running a link benchmark.

New scripts should join an existing prefix family and reuse the shared
helpers. Add a script to the table above only if it is a human-facing entry
point.

## Native Windows bootstrap

Start from an x64 Windows Server 2025 installation; Server Core is enough,
since setup installs command-line Build Tools rather than the IDE. The
repository is private, so transfer a Git bundle instead of typing a GitHub
token on the server. On the Linux workstation:

```bash
git -C /path/to/bald pull --ff-only origin main
git -C /path/to/bald bundle create /tmp/bald-main.bundle main
cat ~/.ssh/id_ed25519.pub
```

In an elevated PowerShell console on the provider's KVM, enable the inbox SSH
server:

```powershell
$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' |
    Select-Object -First 1
if ($capability.State -ne 'Installed') {
    Add-WindowsCapability -Online -Name $capability.Name
}
Set-Service sshd -StartupType Automatic
Start-Service sshd
if (-not (Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name OpenSSH-Server-In-TCP `
        -DisplayName 'OpenSSH Server (sshd)' -Enabled True `
        -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
}
```

Copy the setup script and bundle with the administrator password, then
connect (the explicit `powershell.exe` also works when OpenSSH defaults to
cmd):

```bash
scp /path/to/bald/scripts/setup-windows.ps1 /tmp/bald-main.bundle \
    Administrator@SERVER_IP:
ssh -t Administrator@SERVER_IP powershell.exe -NoProfile
```

In that elevated session:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& "$HOME\setup-windows.ps1" `
    -RepositoryUrl "$HOME\bald-main.bundle" `
    -SshPublicKey 'ssh-ed25519 AAAA... workstation'
```

The standalone script installs pinned Git for Windows, the current
Microsoft-signed Visual Studio 2026 C++ Build Tools and Windows SDK, enables
OpenSSH, clones `main` to `C:\src\bald`, and hands off to the setup script in
that checkout. It then installs native LLVM for MSVC-targeted development,
LLVM-MinGW (only for the gnullvm runtime check), MSYS2's MinGW-w64 GCC and
binutils (appended to `PATH` for tests of GNU-built inputs), uv, Rust's MSVC and gnullvm
toolchains, and the released RAD Linker. `build-pe-llvm-sdk.py` then builds
that LLVM release as a DLL with `LTO.dll` and Bald's LTO helper beside it
(`BALD_PE_LTO_SDK`); `windows-env.ps1` puts it first on `PATH`, because a
release `LTO.dll` links LLVM statically and no helper can share its runtime.
This takes a few minutes on a many-core host. Before it,
`build-windows-test-llvm.py` builds clang and the LLVM tools of the same
release for every target the tests assemble for (the installer's clang has no
PowerPC, SystemZ, LoongArch, Sparc or Mips), with zlib, zstd and dsymutil; the SDK
links them into its `bin`. That build takes about 15 minutes on a many-core host, once. It builds Bald and keeps that clean
pre-edit executable as `BALD_BASELINE`, builds `origin/main` in a temporary
worktree as `BALD_MAIN`, and runs the native PE checks. Generated workloads
and the disposable main build tree live on the benchmark volume; JSON reports
and immutable executables stay on the OS disk.

The setup is idempotent. Pinned downloads are checked by SHA-256; the moving
Visual Studio bootstrapper is checked by its Authenticode signature.

| Option | Effect |
| --- | --- |
| `-SshPublicKey KEY` | Installs the key for administrators and disables SSH password authentication. Without it, the Windows password keeps working over SSH. |
| `-SkipSsh` | Leaves remote access unchanged. |
| `-RepositoryRoot`, `-RepositoryUrl`, `-Branch` | Override the clone. A bundle clone has the bundle as `origin`; point it at `git@github.com:kevinheavey/bald.git` and set up GitHub authentication before pushing. |
| `-GitUserName`, `-GitUserEmail` | Set a Git identity on a fresh host. Setup never accepts or stores a GitHub token. |
| `-BenchmarkRoot D:\bald-bench` | Use an existing formatted data disk. Without it, a volume labelled `BALD_BENCH` or `DATA` is used. Setup never guesses which generic disk is safe to erase. |
| `-InitializeAzureNvme` | Stripe and format only unused devices whose Azure model name contains `NVMe Direct Disk`, label the volume `BALD_BENCH`, and record it in `BALD_BENCH_ROOT`. |
| `-ExcludeBenchmarkFromDefender` | Exclude only the generated-data directory from Defender, recorded in benchmark provenance. Needs elevation; for disposable VMs only. |
| `-SkipLargePagePrivilege` | Do not grant the current user the large-page (lock pages in memory) privilege. Setup grants it by default: Bald links large applications about 30% faster with it, and `bench-pe.ps1 -RadLargePages` needs it. It changes local security policy and takes effect after signing out and back in. `-GrantLargePagePrivilege` is still accepted. |
| `-ResetBaseline` | Replace the preserved `BALD_BASELINE` and `BALD_MAIN` on rerun. |
| `-SkipLtoSdk` | Skip the PE LTO runtime; PE LTO tests then fail under `BALD_REQUIRE_PE_LTO`. |
| `-SkipTestLlvm` | Skip the all-target test clang and tools; tests for targets the installer's clang lacks, and those needing zlib, zstd or dsymutil, then fail. |
| `-SkipMsys2` | Skip MSYS2's MinGW-w64 GCC and binutils; tests linking GCC-built programs or GNU import libraries then skip. |
| `-SkipMainBuild`, `-SkipBuild`, `-SkipTests`, `-SkipPowerPlan` | Partial reruns. |

Keep the repository on `C:` and commit results rather than storing them with
disposable workloads. Chromium and the application suite need extra
components; see [windows-perf.md](windows-perf.md).

In each later PowerShell session, load the LLVM and MSVC environment:

```powershell
cd C:\src\bald
. .\scripts\windows-env.ps1
```

### Synthetic PE comparison

After rebuilding a candidate, compare it with the setup-time baseline and the
three native reference linkers (RAD, LLD, MSVC `link`):

```powershell
cargo build --release --locked -p bald
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200 -DebugInfo
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200 -BaldOnly
```

`-BaldOnly` is the fast iteration loop: every sample goes to the candidate and
the preserved baseline. Run the multi-linker forms before and after a batch
of changes.

The harness links to a fresh output with Bald's cache disabled, executes
every image, balances arm order by cyclic and reverse rotations, and reports
paired bootstrap 95% intervals. Under `BALD_BENCH_RESULTS` it records raw
samples, the order schedule, tool and input hashes, Git state, CPU and power
plan, and pre-run background CPU. Synthetic COFF inputs are compiled once per
native-Clang hash and reused. A busy host fails the run unless
`-AllowBusyHost` is given for a non-decisional diagnostic.

These are synthetic iteration workloads, not RAD's application benchmarks.
GC and ICF are disabled on every arm, because reference linkers would
otherwise discard the synthetic padding that Bald keeps. With `-DebugInfo`,
ratios are diagnostic only: running the executable does not validate the
PDB. Full-debug claims use the application suite's source, type, variable and
stack checks. Reports include image and PDB sizes.

`--stats` and `--time-trace` split PE links into input preparation, loading,
parsing and archive extraction, linking, output writing and cleanup. They
omit some process startup and exit cost; compare with the harness's external
wall time.

`-RadLargePages` adds RAD's large-page mode as a separate, non-headline arm.
RAD recommends large pages only in disposable VMs because repeated use can
fragment Windows memory until a reboot. Elevated setup grants the privilege
by default; sign out and back in once, then pass `-RadLargePages`.

## CI tiers

All GitHub Actions workflows are manual-only: start them from the Actions tab
or with `gh workflow run`. Pushes, pull requests and schedules run nothing.

- `CI`: deterministic validation on Linux, macOS and Windows.
  Cross-architecture, musl, i386 and Windows gnullvm jobs install their
  toolchains explicitly and fail if an assigned test skip-passes. The
  coverage-guided targets under `fuzz/` are compiled, not run.
- `Deep validation`: each subprocess or semantic fuzzer gets 20 seconds;
  differential sweeps and soaks run on Linux; the native Mach-O differential
  and semantic campaigns run on macOS.
- `Coverage-guided fuzzing`: cargo-fuzz in two shards, 60 seconds per target
  by default (configurable per run), with a separate wall-clock limit that
  covers corpus startup. Crash artifacts are kept for 14 days.
- `WebAssembly acceptance`: the Wasm test suite.

## WebAssembly

[The backend guide](../crates/bald-wasm/README.md) describes scope, and
[WASM-BENCHMARKS.md](WASM-BENCHMARKS.md) the benchmark procedure.

- `test-wasm.py [binary]`: Clang/LLD differential links, Node/WASI execution,
  malformed-input checks and output preservation. Requires all test tools.
- `test-wasm-relink.py BALD`: seeded relinks (null, patch, `--incremental`
  growth) across static, PIE, shared and shared-memory modules, archives,
  `--start-lib` and duplicate inputs, each compared with a scratch link.
- `test-wasm-gc.py [binary]`: GC types and typed-reference objects across
  direct, partial and compressed links, imports, archives, shared interfaces
  and passive data/element-backed arrays. Requires Node 22+ via `NODE`;
  `BALD_WASM_TEST_MEMORY64=1` repeats it in memory64 mode.
- `test-wasm-toolchains.py --wasmtime PATH`: run C/Rust outputs in Node and
  Wasmtime.
- `test-wasm-startup-path.py`: compare Emscripten startup dependency search
  with explicit `locateFile` routing.
- `build-wasm-wine-backend.py`, `test-wasm-wine.py`: cross-build and exercise
  Windows LLVM workers under Wine.
- `test-wasm-sdk-source.py`: safe, atomic extraction of the pinned LLVM source
  subset.
- `test-wasm-package-isolated.py --runtime-lib-dir DIR`: test against an older
  Linux userspace's libraries and loader.
- `bench-wasm-instructions.py --output FILE`: generated wasm32 workloads with
  alternating `perf instructions:u` samples and runtime validation. Build
  `bald-wasm` with `--release` first.
- `bench-wasm-captured.py`: compare two Bald binaries on an Emscripten
  invocation captured by `wasm-emscripten-measure.py`.
- `wasm-lto-archive-corpus.py`: prepare a mostly-unused bitcode archive for
  memory and performance checks.

The advanced LTO control tests need an on-disk LLVM helper for their installation,
discovery, and failure fixtures, even when the linker has an embedded helper.
`test-wasm.py` checks `BALD_LTO_ADAPTER` first, then the helper beside the tested
binary. To enable these tests for a Linux release build:

```sh
cargo build --release --locked -p bald-wasm
cargo run --locked -p bald-lto-build -- --output target/release/libbald-lto.so
uv run --managed-python --script scripts/test-wasm.py target/release/bald-wasm
```

Use the tested binary's actual directory when selecting a custom target directory
or profile; the helper builder otherwise defaults to `target/ci-test`. macOS uses
`libbald-lto.dylib`, and Windows uses `bald-lto.dll`. A run without an available
helper reports the advanced tests as skipped; check the skip count when recording
validation results.
