# Windows performance targets

Native Windows application benchmarks against the RAD Linker and LLD. Host
setup and the synthetic `bench-pe.ps1` loop are in
[Native Windows bootstrap](README.md#native-windows-bootstrap).

Results are in [BENCHMARKS.md](../BENCHMARKS.md#pecoff-windows). They are
fresh full links with warm caches and say nothing about cold-disk performance.

## Targets

RAD's [published benchmark](https://github.com/EpicGames/raddebugger#the-rad-linker)
uses these applications:

| Target | Published configuration | Reproduction status |
| --- | --- | --- |
| Chrome.dll | Windows x64; other build flags and source revision unspecified | Public Chromium source; reproduced below |
| UE5 Editor | Win64 Shipping | Needs the corresponding Unreal source/build inputs |
| Fortnite Game | Win64 Debug | Needs Epic's game source or a supplied link reproduction |

RAD's chart (RADLink 0.9.13 on a 64-core Threadripper PRO) is not a baseline
for other machines: run RAD on the same host as Bald. No UE5 or Fortnite
result is claimed.

## Comparison rules

- Replay identical inputs with matching GC, ICF, LTO, debug and incremental
  settings. Record unsupported flags as compatibility failures; never drop
  them silently from one linker's command.
- Validate every output. A successful link and a parseable PDB do not
  establish debug equivalence: check execution, source breakpoints, typed
  locals and stack walking.
- Include RAD's large-pages mode as its own arm; never compare only against a
  weaker RAD configuration.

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

`scripts/prepare-windows-chromium.ps1` does all of this section's steps,
including the build below (about two hours at `-j 32`; googlesource.com
rate-limits parallel fetches, so it syncs with four jobs and retries).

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
uv run --script scripts/bench-iterate-chromium-windows.py
```

This builds Bald (uncommitted edits included; sources are fingerprinted, so
transfers that preserve old mtimes still rebuild) and runs one Chromium link
with `--stats` and native checks: about 83 s against 29 minutes for a full
comparison. It is one as-is-cache sample, not a measurement.

### Full comparison

```powershell
Set-Location C:\src\bald
. .\scripts\windows-env.ps1
uv run --script scripts/bench-chromium-windows.py --rounds 6 --include-lld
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

The harness requires a clean checkout and a quiet host. Outside the timers
each output is validated and copied into a content-addressed archive
(`--artifact-root PATH`; each Chromium run keeps about 110 GB). The copies use
unbuffered I/O: through the file cache, about 29 GB of archive a round filled
the standby list, and Bald's later rounds slowed from 12.5 s to 15.6-19.1 s
because large pages had to be taken back from that cache. `--validate-report`,
`--archive-report` and `--finish-report` recheck or complete a finished run
without relinking.

### Native probes

The harness runs the probes in `scripts/windows-probes/`:

- `chromium-runtime-probe.ps1` runs a headless DOM check with a fresh profile.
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
uv run --script scripts/prepare-windows-apps.py --jobs 24
uv run --script scripts/prepare-windows-llvm.py --jobs 24
uv run --script scripts/prepare-windows-blender.py --jobs 24
uv run --script scripts/bench-windows-apps.py
```

`setup-windows-apps.ps1` installs the
[Server Core application compatibility component](https://learn.microsoft.com/en-us/windows-server/get-started/server-core-app-compatibility-feature-on-demand)
from a temporary SYSTEM task, because Windows Update rejects the SSH logon
token. It keeps servicing logs and never restarts Windows itself.

Preparation clones pinned sources under `D:\bald-workloads` (`--root`),
compiles once, and captures the final link before temporary Rust/SCons
response files disappear. A changed recipe needs a separate `--root`.
SCons is pinned to 4.10.1, the release that supports Visual Studio 2026.
Blender's CRT/shared libraries are hardlinked into each sample directory from
a copy on the output volume, because Windows rejects cross-volume junctions
for these activation contexts.

### Comparison

`bench-windows-apps.py` runs Bald, RAD, RAD with large pages and LLD in
blocks of eight rounds in which every linker takes each position and follows
each linker equally often (`--rounds` must be a multiple of eight; simple
rotation does not balance predecessor effects). Link wall time includes
linker subprocesses such as resource conversion. Every sample must pass
execution plus a live LLDB breakpoint, typed-value and stack check:

| Program | Functional check |
| --- | --- |
| SQLite | Transactions, FTS5, JSON, integrity |
| ripgrep | Unicode matches, no-match exit status |
| Godot | Loads and instantiates a scene; GDScript, vectors, JSON |
| Clang | Compiles a C++ template fixture to optimized IR; reports a deliberate error |
| LLD | Links and runs a fixture returning 42; reports an undefined symbol |
| Blender | Creates a mesh and evaluates a subdivision modifier in background mode |

These are smoke and debug checks, not application test suites.
`--diagnostic --bald <existing-binary>` does one link per arm and supports no
performance claim.

### Iteration

```powershell
. .\scripts\windows-env.ps1 -Quiet
uv run --script scripts/bench-iterate-windows-apps.py --only blender
uv run --script scripts/bench-iterate-windows-apps.py --only clang lld
```

`--only` is required. Input-hash reuse misses same-size edits with restored
timestamps; `--fresh-inputs` forces hashing. Iteration samples support no
competitive claim. Over SSH, batch source transfers through one
ControlMaster connection and invoke the runner once: the benchmark host has
shown intermittent pre-authentication resets.

## Incremental edit replay

`bench-incremental-windows.py` replays source edits to a Debug LLVM build
and times each arm's relink of `clang.exe`:

| Arm | Command |
| --- | --- |
| `bald-incremental` | `/INCREMENTAL` with the relink cache |
| `bald-full` | `/INCREMENTAL:NO`, `BALD_CACHE=0` |
| `link-incremental` | MSVC `link.exe /INCREMENTAL` |
| `lld`, `rad` | full links |

```powershell
. .\scripts\windows-env.ps1 -Quiet
uv run --script scripts/bench-incremental-windows.py --prepare-only --root C:\bald-workloads
uv run --script scripts/bench-incremental-windows.py --root C:\bald-workloads --bald <bald.exe> --steps 12
```

`--edits-per-file` (default 3) revisits each file, as an edit loop does.
The edit kinds are `lines`, `body`, `helper` and `print` (an `#include` and
a C library call); `--kinds call` adds the call without the `#include`. Each
link is timed until the output is complete and the build's pipes are
released, as Ninja or MSBuild would wait; `/INCREMENTAL` records the next
patch's state after that, and the next link waits for it. Before the next
arm the harness waits, untimed, for that worker to finish: an arm that
started beside it measured 0.6 s slow. Step 0 clears every arm's output, so
it is a fresh link even after an earlier replay; one untimed link per arm
first keeps step 0's first arm from also paying the linker's first start.
`--equivalence-every N` checks behaviour too: every N steps it compiles
three LLVM sources with the patched, fully linked and LLD-linked
`clang.exe` (copied to one path, with `/Brepro`) and requires
byte-identical objects; `--deep-every N` reads the whole PDB back and
stops LLDB in an edited file.

Each link runs once per replay; for a scored table, run five replays
with `--order-offset 0` to `4` (each arm then takes the fresh link first
once) and combine their `replay.json` reports with
`summarize-incremental-windows.py`. Reboot first: a fresh
link's 16 GB of large pages took 0.25-0.8 s to obtain, depending on what ran
just before.

Read a Bald link's outcome from its `--stats` log (`link-<step>.log` in the
arm's output directory): `patch-link` patched, otherwise the `declined:`
lines say why it linked in full. A `print` edit first declines with
`archive selection dependencies changed` and then patches after selecting
archive members again.

## Profiling

`--stats` reports PDB collection, type merging, names, module writing, symbol
indexes, streams and MSF serialization as separate phases. For sampled CPU
stacks and page faults, see [Native Windows CPU and page-fault profiles](windows-cpu-stacks.md).

A link's CPU hot spots can also be studied off the box: add
`/reproduce:<tar>` to the captured command, copy the tar, and replay its
`response.txt` with Bald on Linux (named `lld-link`). File mapping, page
faults and large pages behave differently there, so check any timing on
Windows.

## Windows-specific output and allocation

- PDB streams and large outputs use parallel writes into a file mapping only
  on local fixed NTFS/ReFS volumes (and for outputs, kernel 10.0.17763+);
  elsewhere output is buffered.
- Allocations of at least 2 MiB, and the 2 MiB magazines serving smaller
  ones, use large pages when the account holds `SeLockMemoryPrivilege`. Once
  cumulative large-page allocation time exceeds 64 ms plus 0.15 ms per MiB,
  later requests use ordinary pages (fragmented memory makes large-page
  allocation slow). `BALD_LARGE_PAGES=0` disables them.
- Links of 256 or more inputs, and every `/INCREMENTAL` link, run in a
  worker the first process starts; the first process exits once the outputs
  are published, and the worker's teardown and deferred recording go on
  after it. The worker closes its copies of the caller's standard handles
  first, or a caller that reads them to their end waits for the worker
  anyway. Time links through pipes as well as to files.

## Regression commands

In an initialized Windows shell:

```powershell
cargo test -p bald-bumpalloc -p bald-pe-pdb
cargo test -p bald --test pe --test pe_archives_comdat --test pe_imports --test pe_exports --test pe_options_debug --test pe_compat
cargo build --locked -p bald --release
.\scripts\test-pdb-windows.ps1 -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\pdb-validation
.\scripts\test-pdb-windows.ps1 -TypeServer -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\type-server-validation
uv run --script scripts/test-bench-chromium-windows.py
uv run --script scripts/test-bench-iterate-chromium-windows.py
uv run --script scripts/test-bench-windows-apps.py
uv run --script scripts/test-bench-iterate-windows-apps.py
```

Two import cases that need GNU dlltool run on Linux only.

An archive-resolution reuse cache had zero hits on Blender and was removed.
