# Developer scripts

Python tooling is run exclusively through [uv](https://docs.astral.sh/uv/).
The repository pins uv and Python in `uv.toml` and `.python-version`, and uv is
configured to reject system interpreters. Run files with `uv run --script`, or
execute a Python script directly through its uv shebang. CI installs both uv
and the pinned uv-managed Python before running validation.

The script directory is intentionally flat: commands invoke one another by
stable `scripts/<name>` paths, and moving them into nested directories would
add import/path plumbing without changing what they do. The filename prefixes
are the catalog.

## Main entry points

| Task | Command | Purpose |
| --- | --- | --- |
| Validate a change | `scripts/test-all.sh` | Workspace tests, skip census, harness checks, and fuzz-target compilation. `--full` adds differential, fuzz, soak, self-host, and corpus runs. |
| Prepare a Windows host | `scripts/setup-windows.ps1` | Bootstrap a bare Windows Server host, clone Bald, and install its PE development and benchmark toolchains. |
| Compare native PE linkers | `scripts/bench-pe.ps1` | Run an order-balanced Windows comparison of candidate/baseline Bald, RAD, LLD, and MSVC link. |
| Build the release linker | `scripts/build-pgo.sh` | Build with the committed, host/source/toolchain-keyed PGO profile when that host has one. Linux retains the legacy unsuffixed profile; other hosts use target-suffixed profiles. |
| Accept a new PGO profile | `scripts/pgo-select.sh` | On x86-64 Linux, train candidates and accept one only through the maintained performance comparison. Other hosts use `pgo-train.sh` plus a host-native comparison. |
| Gate performance | `scripts/perf-gate.sh CONTROL_BINARY` | Compare the current PGO build against a saved control on the maintained workload set. |
| Measure Wasm final links | `uv run --script scripts/bench-wasm-final.py --help` | Replay captured final links with paired instruction/time measurements, A/A controls, memory samples, and exact output checks. |
| Profile Wasm runtime costs | `python3 scripts/profile-wasm-runtime.py --help` | Replay captured apps with runtime checks, separate wall timings, and CPU attribution for parsing, validation, and other link work. |
| Screen or confirm wall-time changes | `target/release/bald-bench screen\|confirm PLAN REPORT ...` | One Rust runner; targeted screens and fixed-count confirmation. Build with `cargo build --release -p bald-bench`; see [usage](bench-replicas.md). |
| Generate the Mach-O unwind workload | `uv run --script scripts/generate-macho-unwind-corpus.py OUTPUT` | Build a 12,000-function object and workload row for compact-unwind scaling comparisons. |
| Run the benchmark suite | `scripts/bench.sh` | Synthetic workload comparison against installed linkers, including native-engine Reld when present. |
| Measure section-ordering effects | `uv run --script scripts/bench-section-ordering.py --help` | Compare SQLite/Lua startup, runtime, compressed size and full-link time; [recorded results](results/section-ordering-2026-09-19/README.md). |
| Check real linked programs | `scripts/corpus-check.sh` | Self-host, sqlite, ICF, and loader/runtime checks when their corpora are available. |
| Full differential fuzzing | `scripts/difftest.py` | Randomized ELF comparison with the reference linker. |

## Families

- `bench-*` measures a linker or transforms benchmark results. Shared Python
  process/argument helpers are `bench_env.py`, `bench_exec.py`,
  `bench_manifest.py`, `bench_rwargs.py`, and `bench_stats.py`.
- `pgo-*` and `build-*pgo*` train, key, select, and consume optimization
  profiles. Their `test-pgo-*` files test that tooling itself.
- `route-*`, `run-route-*`, `gen-route-*`, and `validate-*route*` capture,
  replay, analyze, and validate automatic performance-routing data. Production
  decisions live in Rust; these scripts only produce evidence.
- `difftest-*` compare Bald with a reference linker for ELF cross targets,
  Mach-O, PE, ICF, and scale cases.
- `fuzz-*` are semantic or subprocess fuzzers. `fuzz_support.py` contains their
  common helpers. Coverage-guided parser fuzzing lives separately under
  `fuzz/` and is described in `fuzz/corpus/README.md`.
- `generate-*corpus*` creates maintained performance corpora; `capture-*` and
  `real-macho.py` capture real linker invocations.
- `soak-*`, `selfhost.sh`, and `corpus-check.sh` are longer-running correctness
  checks.
- `test-*.py` tests developer tooling without running a link benchmark.

New scripts should join an existing prefix family, reuse the shared helpers,
and be added to the table above only if they are a human-facing entry point.
Use `printf '%s\n' scripts/* | sed 's#scripts/##' | sort` for the exhaustive
machine-readable list.

## Native Windows bootstrap

Start with an x64 Windows Server 2025 installation. Server Core is sufficient;
the setup installs command-line Build Tools rather than the Visual Studio IDE.
The repository is private, so transfer a Git bundle instead of putting a GitHub
token in the server's command history. On the Linux workstation, update `main`,
create the bundle, and copy the public key that will be used to log in:

```bash
git -C /path/to/bald pull --ff-only origin main
git -C /path/to/bald bundle create /tmp/bald-main.bundle main
cat ~/.ssh/id_ed25519.pub
```

Open an elevated PowerShell console through the provider's KVM and temporarily
enable the inbox SSH server:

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

Use the administrator password once to transfer the setup script and bundle,
then connect from Linux:

```bash
scp /path/to/bald/scripts/setup-windows.ps1 /tmp/bald-main.bundle \
    Administrator@SERVER_IP:
ssh -t Administrator@SERVER_IP powershell.exe -NoProfile
```

Run the transferred script in the elevated SSH PowerShell session (the
explicit `powershell.exe` above also works when OpenSSH still defaults to cmd):

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& "$HOME\setup-windows.ps1" `
    -RepositoryUrl "$HOME\bald-main.bundle" `
    -SshPublicKey 'ssh-ed25519 AAAA... workstation'
```

The standalone copy installs pinned Git for Windows, installs the current
Microsoft-signed Visual Studio 2026 C++ Build Tools and Windows SDK, enables
OpenSSH, clones `main` to `C:\src\bald`, and delegates to the setup script in
that checkout. Supplying `-SshPublicKey` writes the key for administrators and
disables SSH password authentication. Without it, the server's Windows
password remains usable over SSH. `-SkipSsh` leaves remote access unchanged.
Use `-RepositoryRoot`, `-RepositoryUrl`, or `-Branch` to override the clone.
The bundle-backed checkout initially has the local bundle as `origin`; configure
GitHub authentication and replace it with `git@github.com:kevinheavey/bald.git`
before pushing work from the host.

Add `-GitUserName 'Your Name' -GitUserEmail 'you@example.com'` if the disposable
host has no Git identity yet. Authentication remains interactive: the setup
never accepts or stores a GitHub access token. After it finishes, connect from
Linux with `ssh Administrator@SERVER_IP` (or the administrator name chosen
during Windows installation).

For a disposable measurement VM, `-ExcludeBenchmarkFromDefender` excludes only
the generated-data directory on the benchmark volume and records that choice
in benchmark provenance. It requires elevation and is not the default because
it changes host security policy; source, preserved binaries, and reports remain
on `C:` and are not excluded. The benchmark's CPU-idle gate remains active.

On generic bare metal, pass `-BenchmarkRoot D:\bald-bench` to use an existing,
formatted data disk. The setup never guesses which generic physical disk is
safe to erase. The legacy `-InitializeAzureNvme` switch remains deliberately
explicit: it stripes and formats only unused physical devices whose Azure
model name contains `NVMe Direct Disk`, labels the volume `BALD_BENCH`, and
records its directory in `BALD_BENCH_ROOT`. The repository stays on `C:`;
commit and push results rather than storing them with disposable workloads.

The setup is idempotent. Pinned downloads are verified by SHA-256; the moving
Visual Studio stable-channel bootstrapper is verified with Microsoft's
Authenticode signature, and benchmark reports capture the linker executable's
hash and version. It installs native LLVM for MSVC-targeted development,
LLVM-MinGW solely for the separate gnullvm runtime check, uv, Rust's MSVC and
gnullvm toolchains, and the released RAD Linker. It then builds Bald, preserves
that clean pre-edit executable as
`BALD_BASELINE`, builds `origin/main` in a temporary Git worktree as
`BALD_MAIN`, and runs the native PE checks. The generated workload and the
disposable main build tree stay on the temporary benchmark volume, while JSON
reports and immutable executables stay on the persistent OS disk. Reruns keep
the references unless `-ResetBaseline` is given. `-SkipMainBuild`, `-SkipBuild`,
`-SkipTests`, and `-SkipPowerPlan` are available for a partial rerun. In each
later PowerShell session, import the native LLVM and MSVC environment with:

```powershell
cd C:\src\bald
. .\scripts\windows-env.ps1
```

After rebuilding a candidate, compare it with the setup-time Bald baseline and
all three native reference linkers:

```powershell
cargo build --release --locked -p bald
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200 -DebugInfo
.\scripts\bench-pe.ps1 -Objects 2000 -Runs 200 -BaldOnly
```

The last form is the fast iteration loop: it spends all samples on the
candidate versus the preserved pre-edit baseline. The multi-linker runs are
the wider competitive check before and after a batch of changes.

The harness uses fresh output with Bald's cache disabled, executes every image,
balances arm order by cyclic and reverse rotations, and reports paired
bootstrap 95% intervals. It records raw samples, the complete order schedule,
tool and input hashes, Git state, CPU/power-plan details, and pre-run background
CPU readings under `BALD_BENCH_RESULTS`. Synthetic COFF inputs are compiled in
parallel once per native-Clang hash and reused from the temporary benchmark
volume; outputs are still recreated on every timed link. A busy host fails the
run unless `-AllowBusyHost` is explicitly supplied for a non-decisional
diagnostic.

These are synthetic iteration workloads, not RAD's application benchmarks.
GC and ICF are explicitly disabled on every arm: reference linkers otherwise
discard the synthetic padding by default while Bald retains it. These settings
do not represent optimized application links.
With `-DebugInfo`, the synthetic cross-linker timing ratios remain **diagnostic
only**: running the resulting executable does not validate PDB fidelity. Bald
now merges TPI/IPI types, but full-debug performance claims use the application
suite's source, type, variable, and stack checks. Synthetic reports include the
final image/PDB sizes.

For the application targets and reproduction protocol, see
[Windows performance work](windows-perf.md). `--stats` and `--time-trace`
now separate PE input preparation, loading, parsing/archive extraction, linking,
output writing, and cleanup. These phase timings do not include all process
startup/exit overhead; use the harness's external wall time for comparisons.

`-RadLargePages` is deliberately separate. RAD recommends large pages only in
a disposable VM because repeated use can fragment Windows memory and require a
reboot; headline comparisons leave them disabled for every arm. To test that
secondary mode, run setup elevated with `-GrantLargePagePrivilege`, sign out
and back in (or restart the disposable VM), and then pass `-RadLargePages` to
the benchmark. The privilege switch is idempotent but intentionally not part
of the default setup because it changes local security policy.

## CI tiers

All GitHub Actions workflows are manual-only. Start them from the Actions tab
or with `gh workflow run`; pushes, pull requests and schedules do not run jobs.

The `CI` workflow runs deterministic validation on Linux,
macOS, and Windows. Cross-architecture, musl, i386, and Windows gnullvm jobs install their
toolchains explicitly and fail if one of their assigned tests skip-passes. The
coverage-guided targets under `fuzz/` are compiled here, but not run.

The `Deep validation` workflow gives each subprocess or
semantic fuzzer a 20-second budget, runs differential sweeps and soaks on
Linux, and exercises the native Mach-O differential and semantic campaigns on
macOS. The separate `Coverage-guided fuzzing` workflow runs cargo-fuzz
in two shards, with 60 seconds per target and crash artifacts retained for 14
days. A second wall-clock limit also covers corpus startup. The cargo-fuzz
budget is configurable when starting a manual run.

## WebAssembly

- `test-wasm.py [binary]`: Clang/LLD differential links, Node/WASI execution,
  malformed-input checks, and output preservation. Requires all test tools.
- `bench-wasm-instructions.py --output FILE`: generated wasm32 workloads and
  alternating `perf instructions:u` samples, including counter coverage and
  runtime validation. Build `bald-wasm` with `--release` first.

See [the backend documentation](../crates/bald-wasm/README.md) for scope.

Additional WebAssembly acceptance tools:

- `test-wasm-gc.py [binary]`: recursive GC types and typed-reference native objects,
  direct/partial/compressed links, imports, archives, shared interfaces and passive
  data/element-backed arrays (including function retention, segment remapping,
  table initialization, constructed element expressions and dropped-state traps). Requires
  Node 22+ via `NODE`; `BALD_WASM_TEST_MEMORY64=1` repeats in memory64 mode.
- `test-wasm-toolchains.py --wasmtime PATH`: run C/Rust outputs in Node and Wasmtime.
- `test-wasm-startup-path.py`: compare Emscripten startup dependency search and explicit `locateFile` routing.
- `build-wasm-wine-backend.py` and `test-wasm-wine.py`: cross-build and exercise Windows LLVM workers under Wine.
- `test-wasm-sdk-source.py`: safe, atomic extraction of the pinned LLVM source subset.
- `test-wasm-package-isolated.py --runtime-lib-dir DIR`: test with an older Linux userspace's libraries and loader.
- `bench-wasm-captured.py`: reuse isolated-link measurement on identical captured Emscripten inputs.
- `wasm-lto-archive-corpus.py`: prepare a mostly-unused bitcode archive for memory/performance checks.
