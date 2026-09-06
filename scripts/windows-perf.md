# Windows performance targets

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
The six-round run of `1ed48ad1` measured **28.038 s Bald**, **29.933 s RAD**, and
**31.144 s RAD with large pages**. Both paired confidence intervals favor Bald;
its median link time is 6.33% and 9.97% lower, respectively. All 21 outputs passed,
and all nine final artifacts were archived. This is a first, modest lead on the
pinned Chromium workload. The [raw report](results/windows-2026-09-06/chromium-1ed48ad1-comparison.json)
retains every sample, command, hash, interval and allocation preflight.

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

After validation, the harness copies the final DLL, PDB and import library for
each arm into the experiment's `artifacts` directory and verifies their hashes.
These independent copies survive later links that reuse the build-tree output
names. `--archive-report PATH` resumes an interrupted archive; it refuses
unvalidated reports, replaced inputs and conflicting retained files.
`--validate-report PATH` can recheck a completed archive even after the original
build-tree outputs have changed. Archiving runs outside all link timers.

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

On Windows, allocations of at least 8 MiB opportunistically use large pages if
the account already has `SeLockMemoryPrivilege`. Bald enables that existing
right only in its process token; it does not grant account rights. An unavailable
privilege or failed allocation falls back to pageable memory, and after the
first failed attempt no further large-page allocations are attempted in that
process. Set `BALD_LARGE_PAGES=0` to disable this path. Both native benchmark
reports record that environment setting. Small allocations keep the magazine
allocator. Native tests cover large-page zero initialization, resizing into the
ordinary allocation path, and the unavailable-large-page route.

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
