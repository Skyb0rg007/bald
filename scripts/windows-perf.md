# Windows performance targets

This runbook covers Bald's native Windows application benchmarks against the
RAD Linker and LLD: the workloads, how to prepare and measure them, and the
rules a result must meet. Host setup and the synthetic `bench-pe.ps1` loop are
in [Native Windows bootstrap](README.md#native-windows-bootstrap).

## Current result

The [2026-09-30 application comparison](results/windows-2026-09-30/README.md)
at `24e460be` covers the six public application workloads against RAD
0.9.28-alpha (ordinary and large pages) and LLD 22.1.8 on a Ryzen 9 9900X.
Bald leads the faster RAD configuration on median and mean for every
workload, with every paired 95% interval in its favor, and wins 47 of 48
measured rounds. It saves 21.7% (Blender) to 40.0% (SQLite) of median link
time. The one lost round is a slow Blender sample; both large-page linkers
varied on that workload.

Chromium was last measured in the
[2026-09-09 comparison](results/windows-2026-09-09/final-full-link-summary.md)
at `8ae38e3d` on a Ryzen 9 7950X: 16.02 s versus 28.29 s for RAD with large
pages. That run also covered the six applications and won all 56 pairs.

The runs are fresh full links with `BALD_CACHE=0` and warm filesystem caches;
they say nothing about cold-disk or first-link-after-boot performance.

## Targets

RAD's [published benchmark](https://github.com/EpicGames/raddebugger#the-rad-linker)
uses these applications:

| Target | Published configuration | Reproduction status |
| --- | --- | --- |
| Chrome.dll | Windows x64; other build flags and source revision unspecified | Public Chromium source; reproduced below |
| UE5 Editor | Win64 Shipping | Needs the corresponding Unreal source/build inputs |
| Fortnite Game | Win64 Debug | Needs Epic's game source or a supplied link reproduction |

RAD's chart uses RADLink 0.9.13, including a large-pages arm, on a 64-core
Threadripper PRO 3995WX with 256 GiB RAM. Those numbers are not baselines for
other machines. Run the installed RAD on the same host as Bald and record its
binary hash. A new Chromium build is the same application target, not the
unpublished inputs from that chart. No UE5 or Fortnite result is claimed.

## Comparison rules

- Preserve each workload's inputs, response file, build arguments, source and
  tool revisions, output sizes and checksums.
- Replay identical inputs with matching GC, ICF, LTO, debug and
  incremental-link settings. Record unsupported flags or inputs as
  compatibility failures; never drop them silently from one linker's command.
- Disable Bald's persistent reuse with `BALD_CACHE=0`. The harness scripts
  set it for every linker invocation.
- Validate every output before it counts. A successful link and a parseable
  PDB do not establish debug equivalence: check execution, source breakpoints,
  typed locals and stack walking.
- Run balanced, repeated full links with fresh outputs. Report paired
  intervals. Keep cold-cache and warm-cache results separate.
- Include RAD's large-pages mode as its own arm. Never compare only against a
  weaker RAD configuration.
- Commit code and concise aggregate summaries only, never generated run
  directories or raw evidence archives.

RAD 0.9.28-alpha accepts `/guard:cf` but emits no CFG function table and no CET
compatibility metadata; Bald and the reference outputs keep both. RAD's Chromium
command drops only the unsupported `/OPT:NOLLDTAILMERGE` and uses RAD
equivalents for the timestamp and environment settings. Results therefore
compare usable full-debug outputs with this recorded difference, not identical
security behavior.

## Chromium

### Preparation

The checkout is pinned at `775573f259685e606bca03d8e1fea309ec1c9f58` under
`D:\chromium\src`. Follow the pinned
[Chromium Windows build instructions](https://chromium.googlesource.com/chromium/src/+/775573f259685e606bca03d8e1fea309ec1c9f58/docs/windows_build_instructions.md)
(Visual Studio 2026, ATL/MFC, SDK 10.0.28000, SDK debugging tools). Beyond
`scripts/setup-windows.ps1`, Chromium needs the
`Microsoft.VisualStudio.Component.VC.ATLMFC` and
`Microsoft.VisualStudio.Component.Windows11SDK.28000` components, plus the SDK
installer's `OptionId.WindowsDesktopDebuggers` feature; the VS component alone
does not supply `dbghelp.dll`.

On a fresh machine, clone
`https://chromium.googlesource.com/chromium/tools/depot_tools.git` and run
`fetch --no-history --nohooks chromium` in the parent directory. Record the
resolved revision and keep it fixed during an experiment. Use **cmd.exe** for
depot_tools, as upstream recommends:

```bat
set DEPOT_TOOLS_WIN_TOOLCHAIN=0
set vs2026_install=C:\BuildTools
set PATH=C:\src\depot_tools;%PATH%
cd /d D:\chromium\src
call gclient runhooks
```

`out\BaldPerf\args.gn` selects a monolithic native-object link with full
compiler debug records. It is not an official Chrome build, which may enable
ThinLTO:

```gn
is_component_build = false
is_debug = false
symbol_level = 2
use_thin_lto = false
use_remoteexec = false
target_cpu = "x64"
```

Run `gn gen out\BaldPerf`, then
`autoninja -C out\BaldPerf -j 24 -d keeprsp chrome`. Capture the final
`chrome.dll` link command and keep its response file. LLD's `/reproduce:PATH`
can package the inputs; see Chromium's
[linker reproduction instructions](https://chromium.googlesource.com/chromium/src/+/main/docs/clang_gardening.md#linker-error).

### Fast iteration

```powershell
Set-Location C:\src\bald
. .\scripts\windows-env.ps1
uv run --python 3.13 scripts/bench-iterate-chromium-windows.py
```

This builds Bald with a persistent dependency cache and runs one Chromium link
with `--stats`. It accepts uncommitted edits. Source bytes are fingerprinted
before and after the build, so changed sources rebuild workspace and patched
local packages even when a transfer preserved old mtimes; registry
dependencies stay cached. The executable, logs, source identity and phase/wall
times go to `iteration-<UTC>` under `--evidence` (default
`C:\Users\Administrator\bald-results\chromium-link`). Diagnostic outputs go to
`out\BaldPerf\.bald-iteration` and are replaced by the next run.

Native runtime and debugger checks run for each new DLL/PDB/import-library
hash. They are reused only when the output hashes and validation context
(inputs, runtime support files, probe scripts, debugger binaries, Windows
version) match; `--fresh-validation` bypasses reuse. The report is one
as-is-cache sample with no warmup or interval, shown next to the latest
completed comparison of the same inputs; `--reference-report PATH` picks a
different baseline. A source edit took about 83 s versus about 29 minutes for a
full comparison ([measurements](results/windows-2026-09-06/README.md#fast-iteration-measurements)).
A per-build lock prevents concurrent iterations and comparisons.

### Full comparison

```powershell
Set-Location C:\src\bald
. .\scripts\windows-env.ps1
uv run --python 3.13 scripts/bench-chromium-windows.py --rounds 6 --include-lld
```

`bench-chromium-windows.py` replays the captured command with one warmup per
arm and `--rounds` balanced rounds (default 6). `--include-lld` adds an LLD
arm. `--rad-large-pages` adds RAD with large pages; it first runs
`scripts/test-large-pages-windows.ps1`, which enables the existing
`SeLockMemoryPrivilege` and allocates one large page, and it fails rather than
falling back if the privilege is missing. It checks both the return value and
last error of `AdjustTokenPrivileges`, which can succeed without assigning the
privilege ([Microsoft documentation](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)).
It never grants account rights.

The harness requires a clean checkout and a quiet host. It builds Bald from the
locked dependencies in a fresh directory and verifies the checkout did not
change during the build. It checks the input inventory and linker hashes,
records every command and raw sample, and preserves the original Chromium
outputs. The report goes to `comparison-<UTC>/comparison.json` under
`--evidence`.

Outside the timers, each output is validated by the native probes, matched to
its DLL/PDB hashes, then copied into a content-addressed archive and rehashed
before the working filenames are reused. Only hash-identical outputs within an
arm share a copy. `--artifact-root PATH` puts the archive on another volume
(default: the experiment's `artifacts` directory). Each copy needs a 20 GiB
reserve, and after warmups the harness requires room for every remaining
artifact to differ. It never compresses or evicts. Reports include medians,
means, ranges, sample standard deviations and paired intervals.

Post-run modes (mutually exclusive):

- `--validate-report PATH` rechecks each retained sample against its native
  validation, even after build-tree outputs changed.
- `--archive-report PATH` audits every retained sample and rejects
  unvalidated reports, replaced artifacts and conflicting files.
- `--finish-report PATH` completes an archive interrupted after all links and
  checks finished. It keeps the original report and hash, checks sample order,
  inputs and linker identities, and never reruns a link. Missing measurements,
  changed inputs or overwritten unarchived outputs are rejected.

### Native probes

The harness runs the probes in `scripts/results/windows-2026-09-05/`:

- `chromium-runtime-probe.ps1` runs a headless DOM check with a fresh profile
  in a directory keyed by DLL hash and run tag. It keeps its own copy of the
  candidate and preserves failed output and timeout evidence.
- `chromium-runtime-system-probe.ps1` runs that probe as a temporary SYSTEM
  scheduled task. Under an SSH logon even the original Chromium build fails
  DPAPI initialization; the SYSTEM context is a headless smoke test, not
  interactive-user parity.
- `chromium-debug-probe.ps1` uses LLDB 22.1.8's native PDB reader with its
  Python 3.11 runtime. It checks the breakpoint at `chrome_main.cc:152`,
  initialized members of `content::ContentMainParams`, sandbox-pointer
  equality, and the stack through `MainDllLoader::Launch` and `wWinMain`. The
  SDK's CDB cannot read these application types even in LLD's PDB.

`/SECTION:prot,R` matters: Chromium's protected-memory initializer checks the
actual page protection, and ignoring the directive caused renderer crash loops
despite a successful link.

## Public application suite beyond Chromium

| Program | Pin | Configuration |
| --- | --- | --- |
| Godot editor | `4.4.1-stable`, `49a5bc7b616bd04689a2c89e89bda41f50241464` | x64 LLVM, optimized full editor, full PDB; D3D12 disabled; Vulkan/OpenGL enabled |
| ripgrep | `15.1.0`, `af60c2de9d85e7f3d81c78601669468cf02dabab` | x64 MSVC Rust release, full debuginfo, default features |
| SQLite shell | 3.50.4 amalgamation | x64 Clang `/O2 /Z7 /MD`, FTS5 and RTree enabled |
| Clang compiler | LLVM 22.1.8, `ca7933e47d3a3451d81e72ac174dcb5aa28b59d1` | Optimized native x64 build, X86 target backend, full embedded compiler debug records |
| LLD linker | Same LLVM revision | Standalone multi-format linker, X86 target backend, optimized full debug build |
| Blender | 4.5.3, `67807e1800cc48cc7bff3c793525e1179a4d64ca` | Release with full PDB; PCH/unity builds and precompiled GPU kernels disabled; Cycles retained |

All use full PDB output, GC and ICF, without LTO or incremental linking. They
are public breadth targets, not reproductions of RAD's UE5/Fortnite inputs.
Build choices follow upstream guidance for
[Godot](https://docs.godotengine.org/en/stable/development/compiling/compiling_for_windows.html),
[ripgrep](https://github.com/BurntSushi/ripgrep/blob/15.1.0/Cargo.toml),
[SQLite](https://www.sqlite.org/howtocompile.html),
[LLVM](https://llvm.org/docs/CMake.html) and
[Blender](https://github.com/blender/blender/blob/v4.5.3/build_files/cmake/platform/platform_win32.cmake).

### Preparation

From `C:\src\bald`:

```powershell
. .\scripts\windows-env.ps1 -Quiet
$ErrorActionPreference = 'Continue' # Native compiler stderr is diagnostic output in Windows PowerShell 5.1.
# Server Core needs its application compatibility component for dinput8.dll.
.\scripts\setup-windows-apps.ps1
# If setup returns 3010, restart Windows and reload windows-env.ps1 first.
uv run --python 3.13 scripts/prepare-windows-apps.py --jobs 24
uv run --python 3.13 scripts/prepare-windows-llvm.py --jobs 24
uv run --python 3.13 scripts/prepare-windows-blender.py --jobs 24
uv run --python 3.13 scripts/bench-windows-apps.py
```

`setup-windows-apps.ps1` installs the
[Server Core application compatibility component](https://learn.microsoft.com/en-us/windows-server/get-started/server-core-app-compatibility-feature-on-demand)
from a temporary SYSTEM task, because Windows Update rejects the SSH logon
token. It keeps servicing logs and never restarts Windows itself.

Preparation clones pinned sources under `D:\bald-workloads` (`--root`),
compiles once, and captures the final link before temporary Rust/SCons
response files disappear. Objects, archives and resources are copied into each
application's capture directory. SDK libraries and compiler type-server PDBs
stay in place, inventoried by path, size and SHA-256. Source pins, compiler
identities and recipes are verified on reuse; a changed recipe needs a separate
`--root`. `--only` selects a subset for `prepare-windows-apps.py`,
`prepare-windows-llvm.py` and the benchmark scripts.

Recipe details:

- SCons is pinned to 4.10.1, the release that supports Visual Studio 2026.
- The SQLite ZIP checksum is enforced before extraction and on reuse.
- LLVM and Blender install CMake 3.31.6 and Ninja 1.11.1.4 into the corpus
  Python environment. LLVM disables optional zlib, zstd and libxml2.
- Blender uses its pinned Windows dependency submodule
  `a5426d2cc41dddeaea3dfa150c24798e02f757fc`. Its manifest and private
  assemblies accompany every replay. A verified copy of its CRT/shared
  libraries is cached on the output volume and hardlinked into each sample
  directory, because Windows rejects cross-volume junctions for these
  activation contexts.

### Comparison

`bench-windows-apps.py` builds a fresh Bald release from a clean checkout and
runs Bald, RAD, RAD with large pages and LLD on identical inputs. After one
warmup per arm, it runs blocks of eight rounds in which every linker takes each
position, and follows each linker (itself included), equally often. `--rounds`
must be a multiple of eight (default 8); simple rotation does not balance
predecessor effects.

Link wall time includes linker subprocesses such as resource conversion.
Compilation, hashing, execution and debugging are outside the timer. Every
sample gets a fresh EXE/PDB, response file and logs, and must pass execution
plus a live LLDB source breakpoint, typed-value and stack check:

| Program | Functional check |
| --- | --- |
| SQLite | Transactions, FTS5, JSON, integrity |
| ripgrep | Unicode matches, no-match exit status |
| Godot | Loads and instantiates a scene; GDScript, vectors, JSON |
| Clang | Compiles a C++ template fixture to optimized IR; reports a deliberate error |
| LLD | Links and runs a fixture returning 42; reports an undefined symbol |
| Blender | Creates a mesh and evaluates a subdivision modifier in background mode |

These are smoke and debug checks, not application test suites. The report
records every attempt. A failed link or validation is excluded from claims but
kept in the table; paired bootstrap intervals need all rounds to pass for both
linkers, and any input or tool mutation invalidates the run. The `lld` workload
is the program being linked, distinct from the `lld` comparison arm.
`--diagnostic --bald <existing-binary>` does one link per arm and is ineligible
for performance claims.

### Iteration

```powershell
. .\scripts\windows-env.ps1 -Quiet
uv run --python 3.13 scripts/bench-iterate-windows-apps.py --only blender
uv run --python 3.13 scripts/bench-iterate-windows-apps.py --only clang lld
```

`--only` is required; the runner never runs RAD, LLD or the whole suite. It
keeps its Cargo target, content-addressed linker snapshots, provenance and
reports under `--state` (default `D:\bald-workloads\.bald-iteration`; use a
drive with ample space). Changed source bytes rebuild local packages even with
preserved timestamps, and an interrupted build invalidates the previous build
key. `--bald <path>` skips the build and records the supplied tool.

The first run hashes the whole input corpus. Later runs reuse that check when
manifest content and file metadata match, which misses same-size edits with
restored timestamps; `--fresh-inputs` forces hashing. Every new EXE/PDB gets
fresh functional and LLDB validation and a hash audit before reclamation.
Failed outputs are kept; `--keep-outputs` also keeps successful ones.
`--repeat N` runs a diagnostic batch with idle settling once per application.
Stage timings separate build, input verification, idle settling, linking,
hashing, validation and reclamation.

Iteration samples use the cache as-is and support no competitive claim. Once a
candidate shows promise, run the balanced comparison and the relevant native
tests. Over SSH, batch source transfers through one ControlMaster connection,
wait for them to finish, then invoke the runner once; the benchmark host has
shown intermittent pre-authentication resets.

## Incremental edit replay

`bench-incremental-windows.py` measures the edit loop rather than fresh
links. It keeps its own Debug LLVM worktree and build (`llvm-replay-src`,
`llvm-replay-build` under `--root`), captures the final `clang.exe` link,
and then replays source edits: each step edits one function of a clang or
LLVM library source (`--kinds`: a comment that moves later lines, a new
local, a debug print, a new helper), rebuilds the objects and static
libraries with ninja, and times each arm's relink in its own output
directory:

| Arm | Command |
| --- | --- |
| `bald-incremental` | `/INCREMENTAL` with the relink cache |
| `bald-full` | `/INCREMENTAL:NO`, `BALD_CACHE=0` |
| `link-incremental` | MSVC `link.exe /INCREMENTAL` |
| `lld`, `rad` | full links |

```powershell
. .\scripts\windows-env.ps1 -Quiet
uv run --python 3.13 scripts/bench-incremental-windows.py --prepare-only --root C:\bald-workloads
uv run --python 3.13 scripts/bench-incremental-windows.py --root C:\bald-workloads --bald <bald.exe> --steps 12
```

Bald's `--stats` outcome (patched, null or full, with the fallback reason)
is recorded per step, and every output runs `clang --version` and compiles
a fixture outside the timer. `--edits-per-file` (default 3) revisits each
file, as an edit loop does: a library member's first edit links in full
and marks it hot, and its later edits can patch. Samples are single,
unbalanced and diagnostic; they support no comparative claim.

## Profiling

`--stats` reports PDB collection, type merging, names, module writing, symbol
indexes, streams and MSF serialization as separate phases. For sampled CPU
stacks and page faults, see [Native Windows CPU and page-fault profiles](windows-cpu-stacks.md).

## Windows-specific output and allocation

- PDB MSF streams are written with disjoint parallel page writes into a fresh
  file mapping on local fixed NTFS/ReFS volumes. Large DLL/EXE outputs use
  mapped copies there when the kernel is at least 10.0.17763. Other volumes
  and older kernels use buffered output. All paths share the rollback
  transaction.
- Allocations of at least 2 MiB, and the 2 MiB magazines that serve smaller
  ones, use large pages when the account already holds
  `SeLockMemoryPrivilege`. Bald enables that right only in its own process
  token. A missing privilege or failed allocation falls back to pageable
  memory. Once cumulative large-page allocation time across workers exceeds
  64 ms plus 0.15 ms per allocated MiB, later requests use ordinary pages;
  calls already in flight still finish, so this is not a latency bound.
  `BALD_LARGE_PAGES=0` disables large pages. Benchmark reports record this
  variable.

## Regression commands

In an initialized Windows shell:

```powershell
cargo test -p bald-bumpalloc -p bald-pe-pdb
cargo test -p bald --test pe --test pe_archives_comdat --test pe_imports --test pe_exports --test pe_options_debug --test pe_compat
cargo build --locked -p bald --release
.\scripts\test-pdb-windows.ps1 -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\pdb-validation
.\scripts\test-pdb-windows.ps1 -TypeServer -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\type-server-validation
uv run --python 3.13 scripts/test-bench-chromium-windows.py
uv run --python 3.13 scripts/test-bench-iterate-chromium-windows.py
uv run --python 3.13 scripts/test-bench-windows-apps.py
uv run --python 3.13 scripts/test-bench-iterate-windows-apps.py
```

The PDB fixtures cover Clang and MSVC at both optimization levels: source
breakpoints, initialized locals, recursive types, globals, folded aliases and
stack frames. Two import cases that need GNU dlltool run on Linux only. The
Linux workspace suite needs LLVM tools on `PATH`.

## Experiment records

Optimization experiments, including rejected ones, are summarized under
[windows-2026-09-07](results/windows-2026-09-07/) and
[windows-2026-09-08](results/windows-2026-09-08/). For example, an
archive-resolution reuse cache had zero hits on Blender and was
[removed](results/windows-2026-09-07/archive-resolution-candidate.md).
Earlier comparisons and diagnostics are in
[windows-2026-09-06](results/windows-2026-09-06/README.md) and the
[implementation history](results/windows-2026-09-05/HISTORY.md).
