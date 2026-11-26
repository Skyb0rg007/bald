# Developer scripts

Use [uv](https://docs.astral.sh/uv/) for Python tooling:
`uv run --script scripts/NAME.py`. `uv.toml` and `.python-version` pin the
tools and interpreter; `scripts/setup.sh` provisions them. Scripts call one
another by `scripts/<name>` paths, so the directory stays flat; new scripts
should join an existing prefix family (`bench-*`, `difftest-*`, `fuzz-*`,
`verify-*`, `test-*`, `pgo-*`, ...) and reuse its shared helpers.

On macOS, install `brew install llvm node make binutils` and put
`~/.cargo/bin`, `$(brew --prefix llvm)/bin` and (appended)
`$(brew --prefix binutils)/bin` on `PATH`. The Make quoting tests prefer
Homebrew's `gmake`: Apple's GNU Make 3.81 does not unquote colons in
prerequisites. ELF tests that execute Linux syscalls need a Linux host.

Linux test toolchains: the pinned Rust toolchain supplies LLD 23.1.1 for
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
| Build a reference linker | `scripts/build-reference-linker.sh wild\|mold` | Plain release build, so neither side uses PGO. |
| Build with the PGO profile (disabled) | `scripts/build-pgo.sh` | Kept for when PGO returns. |
| Gate performance | `scripts/perf-gate.sh CONTROL_BINARY` | The recorded control was a PGO build; take a new plain-build control first. |
| Measure Wasm final links | `scripts/bench-wasm-final.py` | |
| Profile Wasm runtime costs | `scripts/profile-wasm-runtime.py` | |
| Screen or confirm wall-time changes | `target/release/bald-bench screen\|confirm PLAN REPORT ...` | See [usage](bench-replicas.md). |
| Mach-O unwind workload | `scripts/generate-macho-unwind-corpus.py OUTPUT` | |
| Captured-app corpus | `scripts/bench-captured-apps.py` | |
| Complete application corpus | `scripts/bench-corpus.py` | |
| Large C++ inputs | `scripts/prepare-large-cpp-corpus.py`, `scripts/bench-large-cpp.py` | See [BENCHMARKS.md](../BENCHMARKS.md#large-c-corpus). |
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
| RAD Linker's PE/COFF suite | `scripts/difftest-rad-testsuite.py WORK --report-only` | |
| LLD's lit suite | `scripts/difftest-lld-lit.py run --suite llvm-project/lld/test --work DIR`, then `report --work DIR` | Needs `llvm-23-tools`. |
| Check every output a test suite links | `BALD_INTERNAL_VERIFY_OUTPUT=$PWD/scripts/verify-output.py cargo test -p bald` | `BALD_VERIFY_LOG=FILE`, `BALD_VERIFY_SKIP=rule,...`. |
| Fuzz symbol resolution | `scripts/fuzz-symbolized-elf.py`, `fuzz-symbolized-pe.py`, `fuzz-symbolized-macho.py` | Compares outputs by what each relocated word resolves to, so different layouts compare equal. |
| Fuzz linker-script layouts | `scripts/fuzz-script-exact.py`, then `--reduce WORK/c<seed> --symbol NAME` | |
| Fuzz Lua incremental relinks | `scripts/fuzz-incremental-lua.py` | |
| Fuzz Mach-O and COFF inputs | `scripts/fuzz-link-inputs.py BALD OUT --seconds 600` | Use `-C overflow-checks=on -C debug-assertions=on` to catch silent wraparound. |
| Check Mach-O relocations | `scripts/verify-macho-relocs.py OUTPUT MAP` | Link with `-map MAP`. |
| Check PE relocations | `scripts/verify-coff-relocs.py IMAGE MAP [ARCHIVE...]` | Link with `/lldmap:MAP /demangle:no`. |
| Check relinks against full links | `scripts/test-riscv-relink.py BALD`, `scripts/test-wasm-relink.py BALD` | |
| Check output determinism | `cargo test --release -p bald --test determinism -- --nocapture` | `BALD_DETERMINISM_LONG=1` for the long run, `BALD_DETERMINISM_KEEP=1` keeps case directories. |
| Fuzz relinks | `BALD_RELINK_FUZZ_STEPS=40 cargo test --profile ci-test -p bald --test elf_relink_fuzz` (also `pe_`, `macho_`, `wasm_relink_fuzz`) | See [Relink fuzzing](#relink-fuzzing). |
| Incremental fallback coverage | `scripts/test-incremental-fallbacks.py target/ci-test/bald --work /tmp/bald-fallbacks --rounds 2` | |
| Run a PE program without Windows | `uvx uv@0.12.8 run --managed-python --script scripts/pe-emulate.py IMAGE [--relocate]` | Unicorn with a stand-in kernel32/msvcrt. |
| Fuzz PE `/incremental` by behaviour | `uvx uv@0.12.8 run --managed-python --script scripts/fuzz-pe-relink-behavior.py --arch x64\|arm64\|i386` | |

The gold, ld64 and RAD runners rerun the reference on each invocation;
reference failures stay visible but are not Bald findings. Without `--expect`,
findings fail the run; `--report-only` surveys. Record a gate with
`--expect FILE --update` using the same test selection and architectures you
will check with.

## Publishing a crate

```sh
cargo install cargo-semver-checks --version 0.51.0 --locked
uv run --script scripts/publish-crate.py bald-msvc-syntax
```

The command takes one workspace library crate and defaults to
`cargo publish --dry-run --locked`; append `--publish` to upload. The first
publication must be `1.0.0`; later versions are checked against the registry
baseline (default, all and no features; add `--target TRIPLE` for
platform-dependent APIs). Network failures and rate limits stop the release
rather than skipping checks. `--allow-dirty` forwards Cargo's option.
Binary-only packages need their own CLI/ABI checks.

## Relink fuzzing

`crates/bald-test-support-relink-program` generates a C program and edits to
it; `crates/bald-test-support-relink` applies seeded edits one at a time and
after each links through the relink cache into `live/` and with
`BALD_CACHE=0` into `scratch/`. Outputs must match byte for byte and the
program must run, except that a PE re-placing patch, a PE full link whose tail
reserves grew, and a Mach-O `--incremental` patch match only in behaviour:
PE compares PDB publics and program output under Wine, Mach-O compares images
symbolically.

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
limits, shared policy CPUs; `bench_manifest.linux_host_controls` does this). A
proposal retiring fewer instructions ran slower under `schedutil`, with the
comparison reversing under `performance`.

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

Setup is idempotent. `build-pe-llvm-sdk.py` builds LLVM as a DLL with
`LTO.dll` and Bald's helper beside it, and `windows-env.ps1` puts it first
on `PATH` (so builds find its `llvm-config`), because a release `LTO.dll` links
LLVM statically and no helper can share its runtime. `build-windows-test-llvm.py`
builds clang for every target the tests assemble for (the installer's clang
has no PowerPC, SystemZ, LoongArch, Sparc or Mips), about 15 minutes once.
The clean pre-edit build is kept as `BALD_BASELINE` and `origin/main` as
`BALD_MAIN`.

| Option | Effect |
| --- | --- |
| `-SshPublicKey KEY` | Installs the key for administrators and disables SSH password authentication. Without it, the Windows password keeps working over SSH. |
| `-SkipSsh` | Leaves remote access unchanged. |
| `-RepositoryRoot`, `-RepositoryUrl`, `-Branch` | Override the clone. A bundle clone has the bundle as `origin`; point it at `git@github.com:kevinheavey/bald.git` and set up GitHub authentication before pushing. |
| `-GitUserName`, `-GitUserEmail` | Set a Git identity on a fresh host. Setup never accepts or stores a GitHub token. |
| `-BenchmarkRoot D:\bald-bench` | Use an existing formatted data disk. Without it, a volume labelled `BALD_BENCH` or `DATA` is used. Setup never guesses which generic disk is safe to erase. |
| `-InitializeAzureNvme` | Stripe and format only unused devices whose Azure model name contains `NVMe Direct Disk`, label the volume `BALD_BENCH`, and record it in `BALD_BENCH_ROOT`. |
| `-ExcludeBenchmarkFromDefender` | Exclude only the generated-data directory from Defender, recorded in benchmark provenance. Needs elevation; for disposable VMs only. |
| `-SkipLargePagePrivilege` | Do not grant the current user the large-page (lock pages in memory) privilege. Setup grants it by default: Bald links large applications about 30% faster with it, and `bench-pe.ps1 -RadLargePages` needs it. It changes local security policy and takes effect after signing out and back in. |
| `-ResetBaseline` | Replace the preserved `BALD_BASELINE` and `BALD_MAIN` on rerun. |
| `-SkipLtoSdk` | Skip the PE LTO runtime; PE LTO tests then fail under `BALD_REQUIRE_PE_LTO`. |
| `-SkipTestLlvm` | Skip the all-target test clang and tools; tests for targets the installer's clang lacks, and those needing zlib, zstd or dsymutil, then fail. |
| `-SkipMsys2` | Skip MSYS2's MinGW-w64 GCC and binutils; tests linking GCC-built programs or GNU import libraries then skip. |
| `-SkipMainBuild`, `-SkipBuild`, `-SkipTests`, `-SkipPowerPlan` | Partial reruns. |

Chromium and the application suite need extra components; see
[windows-perf.md](windows-perf.md). In each later PowerShell session, load
the LLVM and MSVC environment:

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

`-BaldOnly` compares only candidate and baseline. GC and ICF are disabled on
every arm, because reference linkers would otherwise discard the synthetic
padding Bald keeps. With `-DebugInfo` ratios are diagnostic only: running the
executable does not validate the PDB. `--stats` omits some process startup
and exit cost; compare with the harness's wall time. `-RadLargePages` adds
RAD's large-page mode as a separate arm; RAD recommends it only in disposable
VMs because repeated use can fragment Windows memory until a reboot.

## CI tiers

Workflows are manual-only. `CI` is deterministic validation on Linux, macOS
and Windows; jobs that install a toolchain fail if an assigned test
skip-passes. `Deep validation` runs fuzzers, differential sweeps and soaks.
`Coverage-guided fuzzing` runs cargo-fuzz targets. `WebAssembly acceptance`
runs the Wasm suite.

## WebAssembly

[The backend guide](../crates/bald-wasm/README.md) describes scope, and
[WASM-BENCHMARKS.md](WASM-BENCHMARKS.md) the benchmark procedure.

`test-wasm-gc.py` needs Node 22+ via `NODE`; `BALD_WASM_TEST_MEMORY64=1`
repeats it in memory64 mode.

`test-wasm.py`'s advanced LTO tests need an on-disk helper even when the
linker embeds one (`BALD_LTO_ADAPTER`, else beside the tested binary):

```sh
cargo build --release --locked -p bald-wasm
cargo run --locked -p bald-lto-build -- --output target/release/libbald-lto.so
uv run --managed-python --script scripts/test-wasm.py target/release/bald-wasm
```

macOS uses `libbald-lto.dylib` and Windows `bald-lto.dll`. Without a helper
the advanced tests skip; check the skip count.
