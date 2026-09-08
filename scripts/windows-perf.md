# Windows performance targets

The [final September 9 full-link comparison](results/windows-2026-09-09/final-full-link-summary.md)
covers all seven available public workloads against both RAD configurations and
LLD. It measures fresh full links with incremental reuse disabled and warm
filesystem caches.

RAD's [published benchmark](https://github.com/EpicGames/raddebugger#the-rad-linker)
uses these application targets:

| Target | Published configuration | Reproduction status |
| --- | --- | --- |
| Chrome.dll | Windows x64; other build flags and source revision unspecified | Public Chromium source; first application target |
| UE5 Editor | Win64 Shipping | Requires access to the corresponding Unreal source/build inputs |
| Fortnite Game | Win64 Debug | Requires Epic's game source or a supplied link reproduction |

The chart uses RADLink 0.9.13, including a large-pages arm, on a Threadripper PRO
3995WX with 64 cores and 256 GiB RAM. Its numbers are not baselines for a
different machine. Use the installed RAD 0.9.28-alpha on the same server as
Bald, and record its binary hash. A new Chromium build represents the same
application target, not the exact unpublished inputs from that chart.

## Correctness before a performance claim

Bald now merges embedded CodeView types into TPI/IPI and preserves module
symbols, including local types and inline sites. Global/public name indexes,
a public address map, section contributions, a segment map, and image section
headers support debugger lookup. CDB function/data lookup, source breakpoints,
initialized locals, types, and stacks pass native Clang/MSVC fixtures at both
optimization levels. Chromium now also passes a live LLVM debugger check:
the source breakpoint in `chrome_main.cc:152`, initialized typed members of
`content::ContentMainParams`, sandbox-pointer equality, and the stack through
`MainDllLoader::Launch` and `wWinMain` match the reference and RAD builds.
External type-server PDBs (`/Zi`) are resolved at the recorded path, beside the
object/archive, or in the image output directory. Their GUID and minimum age
are validated, and their independent TPI/IPI maps are shared across dependent
objects. Precompiled embedded type streams still require a build without a PCH.
A successful executable and a parseable PDB do not establish full-debug
equivalence. Full-debug application comparisons must validate types, locals,
source breakpoints, and stack walking before making a competitive claim.

Preserve each workload's inputs, response file, build arguments, source and
tool revisions, output sizes, and checksums. Replay identical inputs, with
matching GC, ICF, LTO, debug, and incremental-link settings. Record unsupported
flags or input features as compatibility failures; do not silently remove them
from one linker's command. Verify the application and debug information, then
run balanced repeated full links with fresh outputs. Keep cold-cache results
separate from warm-cache results and report paired intervals. Include RAD's
large-pages mode as a separate competitive arm once it is available; never
compare only against a deliberately weaker RAD configuration.

## Chromium preparation on the Windows server

The initial checkout is pinned at
`775573f259685e606bca03d8e1fea309ec1c9f58`, under `D:\chromium\src`.
The public [Chromium Windows build instructions](https://chromium.googlesource.com/chromium/src/+/775573f259685e606bca03d8e1fea309ec1c9f58/docs/windows_build_instructions.md)
specify Visual Studio 2026, ATL/MFC, SDK 10.0.28000, and the SDK debugging tools.
`scripts/setup-windows.ps1` prepares Bald's toolchain; Chromium additionally
needs the `Microsoft.VisualStudio.Component.VC.ATLMFC` and
`Microsoft.VisualStudio.Component.Windows11SDK.28000` VS components. Install the SDK installer's `OptionId.WindowsDesktopDebuggers`
feature as well; the VS SDK component alone does not supply `dbghelp.dll`.

Use a **cmd.exe** environment for depot_tools, as upstream recommends:

```bat
set DEPOT_TOOLS_WIN_TOOLCHAIN=0
set vs2026_install=C:\BuildTools
set PATH=C:\src\depot_tools;%PATH%
cd /d D:\chromium\src
call gclient runhooks
```

For a fresh machine, clone depot_tools from
`https://chromium.googlesource.com/chromium/tools/depot_tools.git`, then run
`fetch --no-history --nohooks chromium` in the parent directory. Record the
resolved source revision before building; do not move it during an experiment.

The intended `out\BaldPerf\args.gn` is:

```gn
is_component_build = false
is_debug = false
symbol_level = 2
use_thin_lto = false
use_remoteexec = false
target_cpu = "x64"
```

This selects a monolithic native-object link with full compiler debug records.
It is not an official Chrome distribution build, which may enable ThinLTO and
other settings. Generate with `gn gen out\BaldPerf`, then build with
`autoninja -C out\BaldPerf -j 24 -d keeprsp chrome`. Capture the final `chrome.dll` link command
and retain its response file. LLD's `/reproduce:PATH` can package the inputs;
see Chromium's [linker reproduction instructions](https://chromium.googlesource.com/chromium/src/+/main/docs/clang_gardening.md#linker-error).

On this server, bootstrap logs are in
`C:\Users\Administrator\bald-results\chromium-{fetch,prepare}.log`.
The completed native comparison and its validation are recorded below.

## Completed Chromium comparison (2026-09-06)

The [completed reports](results/windows-2026-09-06/README.md) include native
runtime/debugger checks for every sample and independent final artifact archives.
The six-round run of `ac43e7a0` measured **25.746 s Bald**,
**29.982 s RAD**, and **31.029 s RAD with large pages**.
Both paired confidence intervals favor Bald; its median link time is
14.13% and 17.02% lower, respectively.
All 21 outputs passed, and all nine final artifacts were archived. This is a
measured lead on the pinned Chromium workload. The
[raw report](results/windows-2026-09-06/chromium-ac43e7a0-comparison.json) retains every sample,
command, hash, interval and allocation preflight.

The prior Bald median was 44.631 s. The earlier
[LLD-inclusive run](results/windows-2026-09-06/chromium-1fa019de-comparison.json)
measured LLD at 22.417 s; LLD was not rerun in this experiment. RAD's missing
requested CFG/CET output remains an explicit capability difference. Bald's
DLL/PDB/import-library hashes are unchanged from the earlier comparisons.

## Fast development iteration

Use the candidate-only command in an initialized Windows shell:

```powershell
Set-Location C:\src\bald
. .\scripts\windows-env.ps1
uv run --python 3.13 scripts/bench-iterate-chromium-windows.py
```

It builds Bald using a persistent dependency cache, then runs one complete
Chromium link with `--stats`. It accepts uncommitted source edits and fingerprints
source bytes before and after building. Changed sources force recompilation of
workspace packages and local patched dependencies, so transferred source mtimes
cannot select a stale executable. Registry dependencies remain cached. The
measured executable, build/link logs, source identity and phase/wall times are
retained under `chromium-link/iteration-<UTC>`.

Native headless execution and live typed-local/source/stack checks run for new
DLL/PDB/import-library hashes. Successful checks are reused only for identical
output hashes and validation context, including pinned link inputs, runtime
support-file content, probe scripts, debugger binaries and Windows version.
`--fresh-validation` bypasses reuse. Full comparisons still validate every sample.
The first iteration populates the caches and takes longer. Native Windows
verification measured **83 seconds after a source edit**, including recompilation
and reused checks for identical outputs, versus about **29 minutes** for the
full comparison. A run with cached compilation and fresh native checks took
101 seconds. See the [workflow measurements](results/windows-2026-09-06/README.md#fast-iteration-measurements).

The latest diagnostic outputs live in `out\BaldPerf\.bald-iteration` and are
replaced by the next iteration. Original Chromium outputs and completed
comparison archives are preserved. A per-build process lock prevents simultaneous
comparisons and iterations. Reports explicitly identify a single diagnostic
sample with the OS cache as-is; there is no warmup or competitive confidence
interval. The most recent completed comparison of matching pinned inputs is
shown as a historical reference, avoiding a RAD rerun after each edit.
`--reference-report PATH` chooses a specific compatible completed baseline.
Use the full comparison command below to establish performance claims.

## Native Chromium validation and comparison harness (2026-09-06)

Revision `5c6b268c` links the complete pinned Chromium workload and its full
PDB, then passes the native headless DOM check. This includes the Microsoft
SDK type-server PDBs, Clang 24 variable-location records, resources, manifests,
Natvis, delay imports, CFG, CET, GC, ICF, section merging, and section memory
attributes used by this build. `/SECTION:prot,R` is essential: Chromium's
protected-memory initializer checks the actual page protection, and ignoring
that compiler directive caused renderer crash loops despite a successful link.
Native tests now verify `VirtualQuery`/`VirtualProtect` behavior and relocated
merged subsections against LLD. Unknown embedded directives fail together with
their originating objects instead of being silently discarded.

The preserved probes are in `scripts/results/windows-2026-09-05/`:

* `chromium-runtime-probe.ps1` uses a fresh profile and a runtime directory
  identified by the DLL hash and run tag. Its independent candidate copy survives
  later links that truncate the output in place. It preserves failed output and
  timeout evidence.
* `chromium-runtime-system-probe.ps1` runs that probe in a temporary SYSTEM
  scheduled task and propagates failures. The original Chromium build also
  fails its DPAPI initialization under this server's SSH logon; the SYSTEM
  context is a headless service-context smoke test, not interactive-user parity.
* `chromium-debug-probe.ps1` uses LLDB 22.1.8's native PDB reader and its Python
  3.11 runtime. The SDK CDB reader loads symbols and source lines but cannot
  read the complex application types even in the original LLD PDB. LLVM reads
  those types and initialized locals in all three builds. The script checks
  source location, member values, pointer equality, and stack frames, and
  associates the result with DLL and PDB hashes. It uses the runtime probe's
  recorded directory and verifies the candidate copy before launching LLDB.

`scripts/bench-chromium-windows.py` replays the captured link command with one
warmup per arm and six balanced rounds by default. Run it from the environment
initialized by `scripts/windows-env.ps1`, using `uv run --python 3.13` and
`--include-lld` to retain an LLD arm. It preserves the original Chromium
outputs, requires a clean candidate checkout and a quiet host, checks the input
inventory and linker hashes, records every command and raw sample, and hashes
all outputs outside the timed interval. It builds Bald with the locked dependency
versions in a fresh directory for each experiment and verifies that the checkout
did not change during the build. Existing release binaries and retained Cargo
timestamps cannot substitute stale code for the reported revision.
Each report is retained under
`bald-results/chromium-link/comparison-<UTC>/comparison.json`. The harness runs the runtime/debug probes outside timing for each output before
replacing it, and matches those checks to its DLL/PDB hashes. This also covers
linkers whose output identities vary across identical replays. `--validate-report PATH` can attach
those checks to retained final outputs without repeating the links; it cannot
retroactively validate earlier nonidentical artifacts that were already replaced.

After each sample's validation, the harness copies its DLL, PDB and import
library into a content-addressed archive and verifies their hashes before the
working filenames can be reused. Only exact hash-identical content within an
arm shares a copy. Every warmup and scored sample remains available, including
nonidentical early outputs. The final audit verifies the entire archive.
These independent copies survive later links that reuse the build-tree output
names. Use `--artifact-root PATH` to place a fresh run-specific archive directory
on another volume; the default is the experiment's `artifacts` directory. A
20 GiB reserve is required before each new copy. After warmups, the harness also
requires room for every remaining artifact to differ; it does not assume that
deduplication will make the measured rounds fit. No compression or cache eviction
is performed by the harness. Reports include arithmetic means, ranges and sample
standard deviations as well as medians and paired intervals.
`--archive-report PATH` audits a new all-sample archive or resumes final-output
archiving for legacy reports; it refuses unvalidated reports, replaced inputs
and conflicting retained files. Legacy reports do not acquire all-sample
retention retroactively.
`--validate-report PATH` can recheck a completed archive even after the original
build-tree outputs have changed. Archiving runs outside all link timers.

If all scheduled links and their native checks finished before final archiving
was interrupted, `--finish-report PATH` completes the missing copies and audit.
It preserves the original report and its hash, checks the exact sample order,
inputs and linker identities, and derives summaries from the original timings.
It never reruns a link or substitutes validation for an earlier output. Missing
measurements, changed inputs, or overwritten unarchived outputs are rejected.

To run the full comparison from the existing pinned build:

```powershell
Set-Location C:\src\bald
. .\scripts\windows-env.ps1
uv run --python 3.13 scripts/bench-chromium-windows.py --rounds 6 --include-lld
```

There is an explicit competitor capability difference: installed RAD
0.9.28-alpha accepts `/guard:cf` but emits no CFG function table, and emits no
CET compatibility metadata. The reference and Bald outputs retain both. RAD's
response removes only the unsupported `/OPT:NOLLDTAILMERGE`; environment and
timestamp settings use RAD equivalents. These runs measure usable full-debug
outputs with that recorded difference, not identical security behavior.
`--rad-large-pages` is a separate arm and fails if the current login lacks
`SeLockMemoryPrivilege`; it never silently substitutes the ordinary mode.
Before building the candidate, it runs `test-large-pages-windows.ps1`, which
enables the existing process privilege and allocates, reads, writes and releases
one native large page. The report records the page size and probe hash. This
check does not grant account rights. It checks both the return value and last
error from `AdjustTokenPrivileges`, since that API can return success without
assigning the requested privilege ([Microsoft documentation](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)).

With `--stats`, Bald reports PDB collection, type merging, names, module
writing, symbol indexes, streams, and MSF serialization as separate phases.
This exposes the next optimization targets without changing emitted data.

## Optimized Windows candidate (2026-09-06)

The new candidate retains identical Chromium DLL, full PDB and import-library
bytes while removing repeated archive-summary copies and moving name-table,
ICF and PDB construction onto workers. Archive extraction still starts a fresh
ordered graph for each default-library restart. Name hashes only select buckets;
exact name/record comparisons and earliest-definition ordering remain required.

PDB output now writes its MSF streams directly into a fresh file mapping on
local fixed NTFS/ReFS volumes, with disjoint parallel page writes. Other volumes
and platforms use buffered output. The mapping is closed before returning, and
all paths participate in the existing rollback transaction. This removes the
separate 8 GB serialized PDB staging buffer on Chromium.

Large DLL/image outputs use disjoint mapped copies on local NTFS/ReFS volumes
when the Windows kernel is at least 10.0.17763. Older Windows versions and
uncertain filesystems retain the buffered writer. Existing-output reuse,
hardlink isolation and rollback follow the same transaction protocol. Native
regressions cover complete byte replacement, truncation and hardlink rollback.
CFG metadata and PDB type/constant record hashes are scanned on workers and
merged in input order, with exact record comparisons on hash collisions. xxHash enables
its portable runtime SIMD dispatch; unsupported CPUs retain its scalar fallback.

On Windows, allocations of at least 2 MiB opportunistically use large pages if
the account already has `SeLockMemoryPrivilege`. Bald enables that existing
right only in its process token; it does not grant account rights. An unavailable
privilege or failed allocation falls back to pageable memory. The independent
buffer and magazine paths each stop retrying after their first resource failure.
They also share a process-wide latency backoff: cumulative large-page
allocation time exceeding 64 ms plus 0.15 ms per allocated MiB disables
subsequent requests. The allowance tolerates isolated delayed calls in otherwise
fast links; times are summed across workers, rather than measured as link time.
Successfully allocated memory remains valid, and ordinary pages serve later requests. This
avoids repeatedly paying for slow successful allocations under file-cache
pressure; in-flight calls still finish, so it is not a hard latency guarantee.
Set `BALD_LARGE_PAGES=0` to disable this path. Both native benchmark
reports record that environment setting. Smaller allocations use magazines,
which also acquire large pages when available. Native tests cover rounded
large-page buffers, zero initialization, resizing back into magazines, address
ownership collisions, the unavailable-large-page route, and the transition to
ordinary pages with live allocations after latency backoff. Application reports
include mean, minimum, maximum and sample standard deviation alongside the
median so occasional stalls remain visible.

The [development series](results/windows-2026-09-06/chromium-perf-iterations.json)
ends at 26.513 seconds, versus 44.939 seconds with only phase instrumentation.
Every step emits the same DLL/PDB/import-library bytes. The last candidate
passed fresh native runtime and debugger validation. These are single diagnostic
runs; a paired comparison is required to establish a competitive speedup.

## Current implementation and remaining limits

The pinned Chromium command now completes with its requested full debug output,
resources/manifests, Natvis, delayed imports, CFG/CET, GC and ICF. The regressions
cover command-line and embedded directives, Windows response quoting, machine
neutral CRT objects, MSVC COMDAT variants, thin archives, recursive weak aliases,
section merging and memory attributes, and SDK type-server PDBs.

Revision `1fa019de` adds these performance changes:

* Reuse immutable parsed COFF objects as default-library discovery restarts,
  retaining a fresh ordered resolution graph for each pass.
* Group PDB type DAGs in parallel while preserving scalar record order. Every
  remapped record is compared exactly against its proposed representative;
  hash collisions fall back to the scalar merger. Tests compare complete maps
  and stream bytes against that scalar implementation.
* Allocate large Windows buffers in separate virtual-memory reservations to
  avoid serialized heap allocation and freeing. Alignment, zero initialization,
  resize boundaries and allocation failure routing are preserved. No account
  privilege or large-page setting is needed.

All 1,068 workspace tests passed, with one ignored test. Native Windows allocator
and PDB tests pass, including collision, namespace, forward-reference, cycle,
type-server and allocation-route checks. The combined diagnostic Chromium link
was 46.00 seconds, and its DLL, PDB and import library matched the preceding
validated candidate byte-for-byte. Repeated competitive timings belong in the
completed report above; a single diagnostic sample is not a speedup claim.

Full embedded precompiled-type/PCH streams, safe ICF with address-significance
analysis and ARM64 delayed-import support remain outside this tested workload.
Unsupported inputs fail explicitly. No UE5 or Fortnite result is claimed without
the corresponding source/build inputs. These limits do not prevent the native
Chromium comparison from running to completion.

## Regression commands

Run in the initialized Windows environment:

```powershell
cargo test -p bald-bumpalloc -p bald-pe-pdb
cargo test -p bald --test pe --test pe_archives_comdat --test pe_imports --test pe_exports --test pe_options_debug --test pe_compat
cargo build --locked -p bald --release
.\scripts\test-pdb-windows.ps1 -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\pdb-validation
.\scripts\test-pdb-windows.ps1 -TypeServer -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\type-server-validation
uv run --python 3.13 scripts/test-bench-chromium-windows.py
uv run --python 3.13 scripts/test-bench-iterate-chromium-windows.py
```

The debugger fixtures cover Clang/MSVC, optimized/unoptimized builds, source
breakpoints, initialized locals, recursive types, globals, folded aliases and
stack frames. Two GNU-dlltool-dependent import cases run on Linux rather than
Windows. The Linux workspace suite needs LLVM tools on `PATH`.

The [implementation history](results/windows-2026-09-05/HISTORY.md) retains earlier
compatibility failures, diagnostic timings, native evidence locations and
resolved issues. It is historical context, not the current comparison status.

## Public application suite beyond Chromium

The native suite has pinned preparation recipes for these public programs:

| Program | Pin | Configuration |
| --- | --- | --- |
| Godot editor | `4.4.1-stable`, `49a5bc7b616bd04689a2c89e89bda41f50241464` | x64 LLVM, optimized full editor, full PDB; D3D12 disabled; Vulkan/OpenGL enabled |
| ripgrep | `15.1.0`, `af60c2de9d85e7f3d81c78601669468cf02dabab` | x64 MSVC Rust release, full debuginfo, default features |
| SQLite shell | 3.50.4 amalgamation | x64 Clang `/O2 /Z7 /MD`, FTS5 and RTree enabled |
| Clang compiler | LLVM 22.1.8, `ca7933e47d3a3451d81e72ac174dcb5aa28b59d1` | Optimized native x64 build, X86 target backend, full embedded compiler debug records |
| LLD linker | Same LLVM revision | Standalone multi-format linker, X86 target backend, optimized full debug build |
| Blender | 4.5.3, `67807e1800cc48cc7bff3c793525e1179a4d64ca` | Release with full PDB; PCH/unity builds and precompiled GPU kernels disabled; Cycles retained |

All use full PDB output, GC and ICF, without LTO or incremental linking.
These are public breadth targets, not additional reproductions of RAD's private
UE5/Fortnite demonstration inputs. Build choices follow the upstream
[Godot Windows instructions](https://docs.godotengine.org/en/stable/development/compiling/compiling_for_windows.html),
[ripgrep manifest](https://github.com/BurntSushi/ripgrep/blob/15.1.0/Cargo.toml), and
[SQLite compilation guide](https://www.sqlite.org/howtocompile.html).
SCons is pinned to 4.10.1 because that release supports Visual Studio 2026.
The SQLite ZIP checksum is enforced before extraction and on reuse.

On the native server, from `C:\src\bald`:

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

The runtime setup uses a temporary SYSTEM task because Windows Update capability
acquisition rejects this host's SSH logon token. It uses the supported
[Server Core application compatibility component](https://learn.microsoft.com/en-us/windows-server/get-started/server-core-app-compatibility-feature-on-demand)
and retains servicing logs. It does not restart Windows automatically.

The LLVM and Blender recipes install CMake 3.31.6 and Ninja 1.11.1.4 in the
corpus Python environment. LLVM disables optional zlib, zstd and libxml2
dependencies. Blender uses its pinned Windows dependency submodule
`a5426d2cc41dddeaea3dfa150c24798e02f757fc`; these libraries and all captured
inputs remain on Windows. Build settings follow the upstream
[LLVM CMake documentation](https://llvm.org/docs/CMake.html) and
[Blender Windows build configuration](https://github.com/blender/blender/blob/v4.5.3/build_files/cmake/platform/platform_win32.cmake).

To compare only the new programs, use `--only clang lld blender`. The `lld`
workload is the linker application being built, distinct from the `lld`
comparison arm used to link it. Clang validation compiles a C++ template
fixture to optimized LLVM IR and verifies a deliberate compilation error.
LLD validation links and executes a fixture returning 42 and checks an
undefined-symbol failure. Blender validation creates a mesh and evaluates
a subdivision modifier in background mode with its pinned runtime resources.
Each program also has a live source breakpoint, initialized typed fields and
stack checks; a link-time result is ineligible if any check fails.

Blender's external application manifest and private assemblies accompany every
replay. A verified copy of its CRT/shared libraries is cached on the output
volume, then hardlinked into ordinary per-sample directories; Windows rejects
cross-volume directory junctions for these activation contexts. Both copies and
the measured image, PDB, import library and manifest are checked for content
changes outside link timing.

The new corpora also exercise CMake's explicit manifest IDs, image version and
executable import-library options; archive filenames referenced by embedded
`/DEFAULTLIB` directives; and bigobj's 32-bit section numbers and 20-byte symbol
records. Captures preserve library basenames inside content-addressed directories.
Bald recognizes already supplied default libraries even outside `/LIBPATH` and
handles wide associative COMDAT section references without truncation.

Preparation clones pinned public sources under `D:\bald-workloads`, compiles them
once, and captures the final invocation before temporary Rust/SCons response
files disappear. Explicit objects, archives and resource inputs are copied into
each application's capture directory. SDK libraries and compiler type-server
PDBs remain on Windows, with their paths, sizes and SHA-256 hashes inventoried.
Source pins, compiler identities and build recipes are recorded and verified on
reuse; changed recipes require a separate `--root`. No compiled inputs need to
leave Windows. `--only sqlite ripgrep` selects a subset during either preparation
or measurement.

The comparison builds a fresh Bald release from a clean Windows checkout, then
runs Bald, RAD ordinary pages, RAD large pages and LLD against identical preserved
inputs. One warmup per arm precedes blocks of eight measured rounds. Every
linker appears equally often in each position and follows each linker (including
itself) equally often, counting round boundaries. Use a multiple of eight for
`--rounds`; simple rotation does not balance the preceding linker's effects. Link
wall time includes linker subprocess work such as resource conversion, while
compilation, hashing, application execution and debugging are outside the timer.
Every sample gets a fresh retained EXE/PDB pair and its own response file and
logs. Each output must pass functional execution plus a live LLDB source
breakpoint, typed values and stack checks. SQLite checks transactions, FTS5,
JSON and integrity; ripgrep checks Unicode matches and no-match exit status;
Godot loads and instantiates a scene and exercises GDScript, vectors and JSON.
These are concrete smoke/debug checks, not exhaustive application test suites.

The report contains every attempted outcome. A failed linker or validation arm
is recorded and excluded from competitive claims; it is never silently removed
from the table. Paired bootstrap intervals require all measured rounds to pass
for both linkers. Input/tool mutations invalidate the experiment. Diagnostic
runs (`--diagnostic --bald <existing-binary>`) perform one link per arm and are
explicitly ineligible for performance claims. `scripts/test-bench-windows-apps.py`
checks input mutation detection, replay safety, output retention and result
eligibility. Run the smaller applications for quick iteration and retain the
separate Chromium run for large-input coverage.

For day-to-day candidate development, use the dedicated single-link runner:

```powershell
. .\scripts\windows-env.ps1 -Quiet
uv run --python 3.13 scripts/bench-iterate-windows-apps.py --only blender
# Select affected applications; no automatic RAD/LLD runs or full-suite sweep.
uv run --python 3.13 scripts/bench-iterate-windows-apps.py --only clang lld
```

This diagnostic keeps its Cargo target, content-addressed linker snapshots,
source provenance and reports under `D:\bald-workloads\.bald-iteration`.
Changed source bytes invalidate the affected local Cargo packages even when a
transfer preserves old timestamps; dependencies remain cached. Interrupted
builds invalidate the previous build key. `--bald <path>` skips compilation and
explicitly records an externally supplied tool. `--state <directory>` selects
an independent cache and report location; keep it on a drive with ample space.

The first run hashes the complete pinned input corpus. Subsequent diagnostics
reuse verification when manifest content and input metadata match; this shortcut
cannot detect every same-size edit with restored timestamps. Use `--fresh-inputs`
to force hashing. Each new EXE/PDB still receives fresh functional and LLDB
validation, followed by an independent hash audit before temporary outputs are
reclaimed. Failed outputs are retained. `--keep-outputs` also retains successful
EXE/PDBs. Logs, every attempted timing, validation proofs, hashes and linker
snapshots remain local in either mode. Do not commit generated run directories
or raw evidence archives; publish code and concise aggregate summaries only.

Stage timings distinguish build, input verification, idle settling, linking,
output hashing, validation and reclamation. `--repeat N` is an optional diagnostic
batch, with idle settling once per application. Its as-is-cache samples do not
support competitive claims. Use the balanced comparison above, plus the native
tests relevant to the code change, after a candidate shows promise. Avoid full
test suites, fresh build directories and repeated control-linker conditioning
for every exploratory edit. Keep one SSH ControlMaster connection open, batch
source transfers, wait for transfer completion, then invoke this runner once;
the intermittent pre-authentication resets remain a separate unresolved issue.

The latest [full-suite verification](results/windows-2026-09-06/windows-full-suite-92bbb94d.md)
records median wins over ordinary RAD of 38.26% on SQLite, 20.35% on ripgrep,
11.70% on Godot and 37.66% on Chromium at `92bbb94d`. Chromium also saves
36.60% versus RAD with large pages. All four win on arithmetic mean and every
measured pair; all 129 outputs passed native execution and debugger checks.
Every scored artifact is retained and independently rehashed. The report
preserves Chromium's 98.68-second first Bald warmup and the untimed recovery
of an interrupted archive copy; no measured timing was changed or removed.

The [same-implementation Blender, Clang and LLD comparison](results/windows-2026-09-06/windows-consistency-87b9e1df.md)
records median wins of 7.81%, 10.06% and 7.45%, respectively. All three also
win on arithmetic mean, with paired 95% intervals favoring Bald. All 108
outputs passed native execution and debugger checks; all 270 artifacts were
independently rehashed. Together, the reports establish median and mean wins
on all seven available public workloads, in separate runs with their own
cache/storage state. Blender and Clang still have occasional slower links.
The reports retain earlier allocator regressions and every scored artifact.

The [archive-resolution follow-up](results/windows-2026-09-07/archive-resolution-candidate.md)
completed after retrying the intermittent SSH connection. Its paired Blender
trial had no cache reuse hits and no convincing timing improvement, so the
cache was removed. Only the separately tested fix for an eager COFF object
repeatedly loaded through `/DEFAULTLIB` is retained. This follow-up is a
diagnostic and does not replace the scored comparisons above.

The [alias-continuation follow-up](results/windows-2026-09-07/archive-alias-summary.md)
continues fallback-alias resolution against an unchanged archive index while
preserving full default-library restarts. It wins all four measured pairs on
both Blender and Clang, reducing medians 2.77% and 2.21% against Bald's preserved
baseline. All seven workloads pass native execution and debugger checks with
the same release binary. Detailed evidence is retained locally and on Windows,
including the ineffective first revision, the inconclusive sub-millisecond
SQLite difference, and every timing. These diagnostics do not replace the
scored RAD comparisons.
