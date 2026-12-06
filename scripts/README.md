# Developer scripts

Use [uv](https://docs.astral.sh/uv/) for Python tooling:
`uv run --script scripts/NAME.py`. `uv.toml` sets the oldest supported uv and `.python-version` pins the
interpreter; `scripts/setup.sh` provisions them. Scripts call one
another by `scripts/<name>` paths, so the directory stays flat; new scripts
should join an existing prefix family (`bench-*`, `difftest-*`, `fuzz-*`,
`verify-*`, `test-*`, `pgo-*`, ...) and reuse its shared helpers.

On macOS, install `brew install llvm node make binutils` and put
`~/.cargo/bin`, `$(brew --prefix llvm)/bin` and (appended)
`$(brew --prefix binutils)/bin` on `PATH`. The Make quoting tests prefer
Homebrew's `gmake`: Apple's GNU Make 3.81 does not unquote colons in
prerequisites. ELF tests that execute Linux syscalls need a Linux host.

Linux test toolchains: the pinned Rust toolchain supplies LLD 23.1.5 for
reference comparisons; Clang/LLVM 18 the LTO SDK and profiling runtime;
Clang/LLVM 22 a few fixtures (LoongArch PCADD, authenticated-pointer
assembly, CFGuard). Exact GNU script-layout comparisons need binutils 2.44:
Ubuntu 24.04's `ld` 2.42 has different layout rules.
`scripts/provision-test-env.sh` provisions these, and
`scripts/nightly.sh OUT suite llvm22` selects the right tools per stage.

## Main entry points

Each script's `--help` (or docstring) has its options.

| Task | Command | Notes |
| --- | --- | --- |
| Check a library release | `uv run --script scripts/publish-crate.py CRATE` | See [below](#publishing-a-crate). |
| Validate a change | `scripts/test-all.sh` | `--full` adds differential, fuzz, soak, self-host and corpus runs. |
| Find copied code | `uv run --script scripts/check-duplicates.py` | First run `npm ci --prefix scripts --ignore-scripts --no-audit --no-fund`. Matches are review candidates: test oracles deliberately reimplement behaviour, and sharing code with production would weaken them. Compare `findings.json`, not the native reports (they hold timestamps and absolute paths). |
| Prepare a Linux cloud agent | `scripts/setup.sh` | Steps run concurrently so the cloud environment cache (which needs setup to finish in about five minutes) applies. `BALD_SETUP_BENCH=1` also builds the reference linkers and benchmark workloads. |
| Prepare a Windows host | `scripts/setup-windows.ps1` | See [Native Windows bootstrap](#native-windows-bootstrap). |
| Compare native PE linkers | `scripts/bench-pe.ps1` | Candidate/baseline Bald, RAD, LLD and MSVC link. |
| Build the release linker | `scripts/build-release.sh` | Plain release build; PGO is off (see [pgo/README.md](../pgo/README.md)). |
| Build a separate LLVM LTO helper | `cargo run --locked -p bald-lto-build -- --install-dir target/release` | Only for packaging or another SDK. |
| Check `cargo install`ed linkers | `scripts/test-installed-linkers.sh <bin-dir> [--lto\|--no-lto]` | Links with each installed linker from outside the checkout. |
| Check standalone format binaries | `uv run --managed-python --script scripts/test-format-binaries.py target/release` | Build all five binaries first. |
| Survey CLI contracts across drivers | `uv run --script scripts/difftest-cli.py target/release --work /tmp/bald-cli-audit` | Collects all findings; the work directory must be new and outside the checkout. See [CLI audit](#cli-audit). |
| Build a reference linker | `scripts/build-reference-linker.sh wild\|mold` | Plain release build, so neither side uses PGO. |
| Gate performance | `scripts/perf-gate.sh CONTROL_BINARY` | |
| Measure Wasm final links | `scripts/bench-wasm-final.py` | |
| Profile Wasm runtime costs | `scripts/profile-wasm-runtime.py` | |
| Screen or confirm wall-time changes | `target/release/bald-bench screen\|confirm PLAN REPORT ...` | See [usage](bench-replicas.md). |
| Mach-O unwind workload | `scripts/generate-macho-unwind-corpus.py OUTPUT` | |
| Captured-app corpus | `scripts/bench-captured-apps.py` | |
| Complete application corpus | `scripts/bench-corpus.py` | |
| Large C++ inputs | `scripts/prepare-large-cpp-corpus.py`, `scripts/bench-large-cpp.py` | See [BENCHMARKS.md](../clanker-docs/BENCHMARKS.md#large-c-corpus). |
| Measure the Rust compiler link | `scripts/bench-rustc.py build\|replay\|save` | See [Rust compiler link](#rust-compiler-link). |
| Record the Zed, Bevy and Mold debug links | `scripts/bench-apps.py build\|save` | See [Application links](#application-links). |
| Isolate one link cost synthetically | `scripts/bench-synth.py gen\|run` | See [Synthetic links](#synthetic-links). |
| Replay a whole build's links | `scripts/bench-build.py build\|save\|run` | See [Whole-build links](#whole-build-links). |
| ARM64 smoke runtime | `scripts/fetch-arm64-runtime.sh DIR` | For `bench-large-cpp.py --arm64-runtime DIR`. |
| Qualify a build on one host | `scripts/bench-qualify.sh OUT BALD MOLD INPUTS REFERENCE` | |
| Diagnose a candidate on large C++ | `scripts/bench-article.py` | |
| Cross-target ELF screens | `scripts/generate-cross-elf-corpus.py`, `scripts/bench-cross-elf.py` | |
| Synthetic benchmark | `scripts/bench.sh` | |
| Section-ordering effects | `scripts/bench-section-ordering.py` | |
| Real linked programs | `scripts/corpus-check.sh` | |
| Differential fuzzing | `scripts/difftest.py` | |
| LLVM's YAML parser | `scripts/difftest-llvm-yaml.py --compare`, or without it to rewrite `crates/bald-llvm-yaml/tests/llvm/cases.jsonl` | Needs clang++ and LLVM's libraries (`--llvm-config llvm-config-18`). |
| GNU gold's suite | `scripts/difftest-gold-testsuite.py WORK --expect scripts/expectations/gold-testsuite/bald-passes.txt --semantic-expect scripts/expectations/gold-testsuite/semantic-passes.txt` | Needs GCC/G++, make, bison, flex, texinfo, zlib headers, llvm-dwarfdump and GDB. |
| Apple's ld64 suite | `scripts/difftest-ld64-testsuite.py WORK --mode native --report-only` (macOS) or `--mode cross --expect scripts/expectations/ld64-cross/bald-passes.txt --assertions-expect scripts/expectations/ld64-cross/bald-assertions.txt` (Linux) | Cross mode uses pinned LLD as reference and does not claim the Apple Makefiles pass. |
| RAD Linker's PE/COFF suite | `scripts/difftest-rad-testsuite.py WORK --report-only` | The manual RAD workflow checks both native baselines. On Windows each case must pass or satisfy a reviewed check for its diagnostic, PE output, PDB, or upstream skip. Unresolved failures fail the job and appear in `windows-failures.json`. |
| Windows RAD tests under Wine | `scripts/difftest-rad-wine.py WORK --source RAD_CHECKOUT --reference RADLINK_EXE --bald BALD_PE_EXE --report-only` | [Toolchain setup and results](rad-wine.md). |
| LLD's lit suite | `scripts/difftest-lld-lit.py run --suite llvm-project/lld/test --work DIR`, then `report --work DIR` | Needs `llvm-23-tools`. |
| Check every output a test suite links | `BALD_INTERNAL_VERIFY_OUTPUT=$PWD/scripts/verify-output.py cargo test -p bald` | `BALD_VERIFY_LOG=FILE`, `BALD_VERIFY_SKIP=rule,...`. Only a build with the `test-hooks` feature reads the variable; `cargo test` turns it on. |
| Fuzz symbol resolution | `scripts/fuzz-symbolized-elf.py`, `fuzz-symbolized-pe.py`, `fuzz-symbolized-macho.py` | Compares outputs by what each relocated word resolves to, so different layouts compare equal. |
| Fuzz linker-script layouts | `scripts/fuzz-script-exact.py`, then `--reduce WORK/c<seed> --symbol NAME` | |
| Fuzz Lua incremental relinks | `scripts/fuzz-incremental-lua.py` | |
| Fuzz Mach-O and COFF inputs | `scripts/fuzz-link-inputs.py BALD OUT --seconds 600` | Use `-C overflow-checks=on -C debug-assertions=on` to catch silent wraparound. |
| Check Mach-O relocations | `scripts/verify-macho-relocs.py OUTPUT MAP` | Link with `-map MAP`. |
| Check PE relocations | `scripts/verify-coff-relocs.py IMAGE MAP [ARCHIVE...]` | Link with `/lldmap:MAP /demangle:no`. |
| Check relink crash recovery at every cache-write byte prefix | `scripts/test-relink-crash-prefixes.py BALD` | Linux x86-64, dynamically linked Bald, `cc`, and COFF-capable Clang. Compares recovered ELF and PE/PDB outputs with clean links. |
| Check the ELF mapped-commit threshold and crash recovery | `scripts/test-relink-crash-prefixes.py --mapped target/ci-test/bald` | Build with `cargo build --locked --profile ci-test --no-default-features -p bald -p bald-fast-relink-commit --features bald-fast-relink-commit/mapped-crash-test`. On Linux x86-64 with `cc`, checks the 63-file positional control and every byte prefix of three selected stores in a 64-file mapped commit. |
| Check relinks against full links | `scripts/test-riscv-relink.py BALD`, `scripts/test-wasm-relink.py BALD` | |
| Check output determinism | `cargo test --release -p bald --test determinism -- --nocapture` | `BALD_DETERMINISM_LONG=1` for the long run, `BALD_DETERMINISM_KEEP=1` keeps case directories. |
| Fuzz relinks | `BALD_RELINK_FUZZ_STEPS=40 cargo test --profile ci-test -p bald --test elf_relink_fuzz` (also `pe_`, `macho_`, `wasm_relink_fuzz`) | See [Relink fuzzing](#relink-fuzzing). |
| Incremental fallback coverage | `scripts/test-incremental-fallbacks.py target/ci-test/bald --work /tmp/bald-fallbacks --rounds 2` | |
| Run a PE program without Windows | `uv run --managed-python --script scripts/pe-emulate.py IMAGE [--relocate]` | Unicorn with a stand-in kernel32/msvcrt. |
| Fuzz PE `/incremental` by behaviour | `uv run --managed-python --script scripts/fuzz-pe-relink-behavior.py --arch x64\|arm64\|i386` | |

The gold, ld64 and RAD runners rerun the reference on each invocation;
reference failures stay visible but are not Bald findings. Without `--expect`,
findings fail the run; `--report-only` surveys. Record a gate with
`--expect FILE --update` using the same test selection and architectures you
will check with.

## CLI audit

`difftest-cli.py` exercises GNU ELF (both `ld` aliases and native Bald names),
LLVM ELF, Mach-O, COFF, GNU/LLVM MinGW and Wasm through the universal and
standalone binaries, with direct arguments and response files. Run it manually
when auditing CLI changes; it is not a
required release gate. Build all five binaries first:

```sh
cargo build --locked --profile ci-test -p bald -p bald-elf -p bald-macho -p bald-pe -p bald-wasm
uv run --script scripts/difftest-cli.py target/ci-test --work /tmp/bald-cli-audit
```

It generates flag-looking operands from the pinned LLVM arity tables and GNU
ld's help, including every position of multiargument options. Bald and Gold
extensions augment that inventory; driver and format selectors are tested
as literal operands too. Advisory compatibility options also get successful
link cases with flag-looking values. Wasm's separate operands are explicitly
enumerated. It checks warning-policy combinations
against the pinned reference linkers, observability controls against a plain
link, frontend and response-file equivalence, actual reuse on a repeated
incremental link with a named cache, and report destinations that alias
inputs or the main output. It tests paths containing spaces, quotes,
backslashes, Unicode and, on Unix, non-UTF-8 bytes. Failed commands
must not publish a new image; existing-output deletion follows the native
drivers' compatibility policy. Wasm preserves the existing output.
GNU MinGW output mode permutations also compare the DLL header bit and the
presence of automatic exports against the cross-linker.
Mach-O mode cases inspect the file type and dyld flag, and check that
conflicting PIE controls and options that require a different output kind
report an error and preserve existing output.
Relocatable Wasm cases compare the encoded memory limits and page size
against wasm-ld and check that invalid limits preserve existing output.
The sweep also rejects output switches for the wrong object format and
checks that streaming a binary image reserves standard output for its bytes.

The runner collects failures instead of stopping at the first one. Exit 0
means no findings; exit 1 means findings or an execution failure. Inspect
`summary.txt` and `findings.json` in the work directory, including captured
diagnostics, expanded commands, response-file mode, and binary hashes. A tool
or fixture failure also fails the run and preserves the partial report.
Use `--driver wasm` (repeatable) for a focused rerun. Clang and the pinned
Rust toolchain's LLD are required; GNU uses `BALD_REFERENCE_GNU_LD` or
`/opt/bald-test/binutils-2.44/bin/ld`, overridable with `--gnu-ld`.
GNU MinGW uses `BALD_REFERENCE_MINGW_LD` or the provisioned binutils 2.44
cross-linker, overridable with `--mingw-ld`.

Counts describe failed checks, not distinct bugs. Group reproductions by
cause before fixing them. `shared-control-symmetry` findings are design
review candidates: a control supported by the native drivers may be
intentionally absent elsewhere. Bald extensions are checked against Bald's
contract rather than a reference that rejects the extension. In particular,
Wasm's `--no-warnings` has its own oracle. There is no blanket failure
allowlist. Promote confirmed bugs into the normal regression suites as they
are fixed; the discovery runner itself can remain useful while findings are
open. Its oracle tests run in `test-all.sh`.

This is a deterministic contract sweep, not exhaustive option fuzzing or a
complete review of the public interface. Extend it by whole contract classes
(precedence, defaults, unsupported controls, transport, cached behavior), and
review the help/defaults inventory for asymmetries whose intended behavior
cannot be inferred from another linker. All work artifacts stay out of Git.

## Publishing a crate

```sh
cargo install cargo-semver-checks --version 0.51.0 --locked
uv run --script scripts/publish-crate.py bald-msvc-syntax
```

It first builds the library with the toolchain its `rust-version` names,
which must be installed, for example
`rustup toolchain install 1.88.0 --profile minimal`. The command takes one
workspace library crate and defaults to
`cargo publish --dry-run --locked`; append `--publish` to upload. The first
publication must be `1.0.0`; later versions are checked against the registry
baseline (default, all and no features; add `--target TRIPLE` for
platform-dependent APIs). Network failures and rate limits stop the release
rather than skipping checks. `--allow-dirty` forwards Cargo's option.
Binary-only packages need their own CLI/ABI checks.

To release the whole workspace, pass `--all` in place of a crate name:

```sh
uv run --script scripts/publish-crate.py --all
uv run --script scripts/publish-crate.py --all --publish
```

It takes every publishable crate in dependency order (normal, build, and
dev-dependencies that keep a version in the published manifest) and skips
versions already on crates.io, so it can be rerun after an interruption. Each
crate gets the checks above; binary-only crates are accepted for their first
release, which has no API baseline. A dry run can only check crates whose
dependencies are already published, and reports how many wait. With
`--publish`, a crates.io rate limit is waited out and the upload retried;
any other failure stops the batch. `--limit N` stops after releasing N crates; a
rerun with a larger limit, or none, continues from there. Install the toolchain for every declared
`rust-version` first (1.85.0, 1.87.0, 1.88.0 and 1.97.0).

The rayon forks live outside the workspace, so publish them first, core
first, as the batch refuses to start without them:

```sh
cargo publish --locked --manifest-path third-party/rayon-core/Cargo.toml
cargo publish --locked --manifest-path third-party/rayon/Cargo.toml
```

## Relink fuzzing

`crates/bald-test-support-relink-program` generates a C program and edits to
it; `crates/bald-test-support-relink` applies seeded edits one at a time and
after each links through the relink cache into `live/` and with
`BALD_CACHE=0` into `scratch/`. Outputs must match byte for byte and the
program must run, except for some PE and Mach-O patches that match only in
behaviour.

The test suite runs a few short seeds per format. The environment turns that
into a long run:

| Variable | Meaning |
| --- | --- |
| `BALD_RELINK_FUZZ_STEPS` | Edits per seed; setting it selects the long mode (1000 seeds unless `BALD_RELINK_FUZZ_SEEDS` says otherwise). |
| `BALD_RELINK_FUZZ_SEEDS`, `BALD_RELINK_FUZZ_SEED` | How many seeds, and the first. A seed replays exactly. |
| `BALD_RELINK_FUZZ_SECONDS` | Start no new seed after this long. |
| `BALD_RELINK_FUZZ_JOBS` | Seeds run at once within each test. |
| `BALD_RELINK_FUZZ_SKIP` | Comma-separated edit kinds (`Revert`) and link flags (`--emit-relocs`) to leave out. |
| `BALD_RELINK_FUZZ_KEEP` | Keep every session directory, not just failing ones. |
| `BALD_RELINK_FUZZ_TIMING` | Append one JSON line per step; `relink-fuzz-timing.py FILE...` groups them by verdict and lists steps where the cached link lost. |

```bash
BALD_RELINK_FUZZ_STEPS=40 BALD_RELINK_FUZZ_SECONDS=1800 BALD_RELINK_FUZZ_JOBS=8 \
  cargo test --profile ci-test -p bald --test elf_relink_fuzz -- --nocapture
```

Timing samples are single unpaired `--no-fork` links of small programs: a
screen for losing routes, not a benchmark.

A failure keeps its session directory; `REPRO.txt` holds the seed, program,
edits with verdicts and fallback reasons, and the last commands. To inspect
the state before the failing step, rerun with `BALD_RELINK_FUZZ_STEPS` one
lower and `BALD_RELINK_FUZZ_KEEP=1`.

`coarse-time-mount.py SOURCE MOUNTPOINT` mounts a directory through FUSE
without root, rounding timestamps to whole seconds (`--tick 2` for FAT,
`--tick 0` for nanoseconds), to exercise the relink cache on coarse
filesystems; `--readdir-delay S` holds a forked link's teardown open. It exits
77 without FUSE.

## Benchmarking against competitors

Profile the affected workload, then run
`bench-captured-apps.py --project NAME --runs 3` against a frozen Bald binary
with the same build configuration; reserve full corpora for qualification.
`scripts/update-benchmark-linkers.sh` checks out the Mold and Wild commits
pinned in the script (`setup.sh` uses the same pins).

Record the frequency policy on the actual test CPUs (governor, driver,
limits, shared policy CPUs; `bench_manifest.linux_host_controls` does this).

### Rust compiler link

This recipe builds Rust 1.100.0's optimized stage 1 compiler on x86-64 or
AArch64 Linux and captures the link that produces `librustc_driver.so` for
that host. Use
Python 3, Rustup, Clang, GNU binutils, `strace`, and `findmnt`. Supply
release builds of Bald and Mold. The recorded result used
the `bald-elf` binary from `scripts/build-release.sh -p bald-elf`.

`scripts/bench-rustc.py build` does the whole capture: it installs the
1.99.0 (bootstrap) and 1.100.0 toolchains with Rustup, downloads and checks
the 1.100.0 source and the CI LLVM build of the same LLVM revision
(`0a5579eb649d3634a9c30ac873300cc2944fa070`), writes `bootstrap.toml` with
the capture shims as the target linker (`prepare` alone writes only the
shims), and builds the stage 1 library. Clang and the Rust 1.100.0
`gcc-ld/ld.lld` are the defaults for the compilers and the linker the shim
runs (`--cc`, `--cxx`, `--reference`). It prints the capture's `link.json`.
A rerun reuses the downloads and the build tree.

```sh
work=/path/to/rustc-capture
scripts/bench-rustc.py build --work-dir "$work"
src="$work/rustc-1.100.0-src"
host=$(rustc +1.100.0 -vV | sed -n 's/^host: //p')
```

Keep the build tree and LLVM installation in place for replay. Select the
capture for the built driver if the build was repeated and there is more
than one `link.json`.

```sh
scripts/bench-rustc.py replay --capture "$work"/capture/link-*/link.json \
  --stage "$src/build/$host/stage1" \
  --llvm-lib-dir "$work/llvm/lib" --bald target/release/bald-elf \
  --mold /path/to/mold --output-dir "$work/results"
```

The runner verifies exports and compiles and runs a Rust program with each
replayed driver. It saves the input inventories, timing samples, and
validation receipts in `results.json` under the output directory.
[Reference results](../clanker-docs/BENCHMARKS.md#rust-compiler-elf).

`scripts/bench-scorecard.py` replays the same link as its `rustc-driver`
row. Save it once with Wild's `WILD_SAVE_BASE`, into the benchmark corpus
(`/home/user/reference/bench`, or `BALD_BENCH_ROOT`):

```sh
scripts/bench-rustc.py save --capture "$work"/capture/link-*/link.json \
  --wild /home/user/reference/wild/target/release/wild \
  --output-dir /home/user/reference/bench/rustc-driver
```

The saved tree (about 570 MiB) holds every input the link opens, for the
architecture it was captured on. The scorecard refuses a capture from
another CPU family, so each host family needs its own: run this recipe on
one host of the family, then copy the tree to the others.

### Application links

The scorecard's `zed-debug`, `bevy-dylib` and `mold-debug` rows replay three
links that `scripts/bench-apps.py` records from pinned revisions: Zed's
dev-profile executable, Bevy's `dynamic_linking` library, and Mold 2.42.1's
RelWithDebInfo executable built with Clang (the last C++ Mold, a mid-size
C++ debug link). `build` checks the app out and builds it (Cargo, or CMake
and Ninja for Mold) through an `ld.lld` shim that records the final link's
command and inputs, then prints that link record; `save` replays it with
Wild's `WILD_SAVE_BASE` into the benchmark corpus. Zed needs the system
packages its `script/linux` installs; Bevy needs ALSA, udev and Wayland
development packages; Mold needs zlib and zstd development packages. Each
build takes a few minutes on 32 CPUs.

```sh
reference=$(rustc +1.100.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld
for app in zed-debug bevy-dylib mold-debug; do
  link=$(scripts/bench-apps.py build --app $app --work-dir "$work/$app" \
    --cc "$(command -v clang)" --cxx "$(command -v clang++)" \
    --reference "$reference" | tail -n 1)
  scripts/bench-apps.py save --app $app --link "$link" \
    --wild /home/user/reference/wild/target/release/wild \
    --output-dir /home/user/reference/bench/$app
done
```

The saved trees are about 6.5 GiB (Zed), 6 GiB (Bevy) and 1 GiB (Mold). The
scorecard runs `zed --help` (with `ZED_ALLOW_ROOT=true`) on Zed's output, so
the host needs Zed's runtime libraries; it loads Bevy's library with the
saved `libstd` and resolves the export `save` recorded; it runs
`mold --version` on Mold's output.

### Synthetic links

`scripts/bench-synth.py` generates C links shaped like large Rust links where
it matters to a linker (v0-mangled names of 100+ bytes, one section per
function, archives of which only part is needed, version scripts listing
thousands of exports), one shape per cost: `archive-scan` (member scan,
lazy table, member parse), `version-classify` (a dylib's export list),
`resolve-heavy`, `sections` (many small named sections) and `debug`
(write-heavy). `front-scan` (a twentieth of the archive members load) and
`front-load` (nearly all load, as in Zed) isolate the front end: tiny
function bodies and `--strip-all` leave little to lay out or write, so
Bald's write lead cannot hide a front-end loss. Each links in 15-45 ms,
so a change worth 1 ms on rustc-driver shows clearly. `gen` compiles them
with Clang into `/root/scratch/synth` (about 2 GiB; `--scale N` multiplies
the object counts); `run` compares Bald with Wild, or with another Bald
build (`--b-bald`), in paired fresh-output runs, and `--phases` adds each
linker's phase medians, grouped into front end, layout and write.

```sh
scripts/bench-synth.py gen
scripts/bench-synth.py run --phases
scripts/bench-synth.py run --shapes archive-scan --bald base/bald --b-bald target/release/bald
```

### Whole-build links

`scripts/bench-build.py` replays all 497 links of Firedancer's `make all`
(Clang, -g; mostly unit and fuzz tests sharing library objects) the way the
build runs them: each round is a clean build, J links at a time on the
first J CPUs, each link writing `$@.tmp` that is then renamed, with every
linker's defaults (Bald's relink cache on). It reports the time until the
last link returns, the time until every process the links left has exited,
and the round's cgroup CPU time, as paired ratios against the first
`--linker`; `--edits` adds an edit-relink loop on three outputs. This is
where per-link fixed costs, contention between concurrent links and the
default cache's work show; the single-link harnesses run cold with the
cache off. It needs root (a cgroup per round) and a Clang toolchain, and
the links still read the host's crt files, libc and libgcc, whose hashes
the save records.

```sh
scripts/bench-build.py build --work-dir "$work/firedancer" \
  --cc "$(command -v clang)" --cxx "$(command -v clang++)"
scripts/bench-build.py save --work-dir "$work/firedancer" \
  --output-dir /home/user/reference/bench/firedancer
scripts/bench-build.py run --linker bald=target/release/bald \
  --linker mold=/home/user/reference/mold/target/release/mold --edits
```

The build needs the packages Firedancer's `./deps.sh check` names and Mold
on PATH (its Makefile then selects `-fuse-ld=mold`; the shim keeps the
recorded arguments). The saved corpus is 178 MiB.

## Native Windows bootstrap

Start from x64 Windows Server 2025 (Server Core is enough). The repository is
private, so transfer a Git bundle (`git bundle create bald-main.bundle main`)
instead of typing a GitHub token on the server. Enable the inbox OpenSSH
server, copy `setup-windows.ps1` and the bundle over, and in an elevated
PowerShell session run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& "$HOME\setup-windows.ps1" `
    -RepositoryUrl "$HOME\bald-main.bundle" `
    -SshPublicKey 'ssh-ed25519 AAAA... workstation'
```

Setup is idempotent. A bundle clone has the bundle as `origin`; repoint it
before pushing. The clean pre-edit build is kept as `BALD_BASELINE` and
`origin/main` as `BALD_MAIN`, which `bench-pe.ps1` compares a rebuilt
candidate against. Setup grants the large-page privilege, effective after
signing out and back in. Chromium and the application suite need extra
components; see [windows-perf.md](windows-perf.md).

`setup-windows.ps1` has no help text, so its non-obvious options are:

- `-SshPublicKey KEY` disables SSH password authentication; `-SkipSsh` leaves
  remote access alone.
- `-BenchmarkRoot D:\bald-bench` names a formatted data disk; otherwise a
  volume labelled `BALD_BENCH` or `DATA` is used, never a guessed disk.
  `-InitializeAzureNvme` stripes and formats only unused Azure `NVMe Direct
  Disk` devices.
- `-ExcludeBenchmarkFromDefender` is for disposable VMs only.
- `-SkipLargePagePrivilege`, `-ResetBaseline` (replace `BALD_BASELINE`/
  `BALD_MAIN`), and `-SkipLtoSdk`, `-SkipTestLlvm`, `-SkipMsys2` (tests needing
  them then fail or skip).

In each later PowerShell session, load the LLVM and MSVC environment:

```powershell
cd C:\src\bald
. .\scripts\windows-env.ps1
```

## WebAssembly

[The backend guide](../crates/bald-wasm/README.md) describes scope, and
[WASM-BENCHMARKS.md](WASM-BENCHMARKS.md) the benchmark procedure.
