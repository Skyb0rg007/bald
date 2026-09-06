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

The [six-round report](results/windows-2026-09-06/README.md) for Bald `9caf62e0`
is complete, with native runtime and debugger validation for every measured
DLL/PDB. Median full-link wall times are **62.562 s for Bald**, **30.088 s for
RAD**, and **22.441 s for LLD**. Bald remains about 2.1 times slower than RAD.
The [raw JSON](results/windows-2026-09-06/chromium-9caf62e0-comparison.json)
retains paired intervals, every sample, hashes, build metadata and validation.
RAD's missing CFG/CET output and the absence of a large-pages arm are explicit
limits; these numbers do not establish a win over RAD.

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
  identified by the DLL hash. It preserves failed output and timeout evidence.
* `chromium-runtime-system-probe.ps1` runs that probe in a temporary SYSTEM
  scheduled task and propagates failures. The original Chromium build also
  fails its DPAPI initialization under this server's SSH logon; the SYSTEM
  context is a headless service-context smoke test, not interactive-user parity.
* `chromium-debug-probe.ps1` uses LLDB 22.1.8's native PDB reader and its Python
  3.11 runtime. The SDK CDB reader loads symbols and source lines but cannot
  read the complex application types even in the original LLD PDB. LLVM reads
  those types and initialized locals in all three builds. The script checks
  source location, member values, pointer equality, and stack frames, and
  associates the result with DLL and PDB hashes.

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

There is an explicit competitor capability difference: installed RAD
0.9.28-alpha accepts `/guard:cf` but emits no CFG function table, and emits no
CET compatibility metadata. The reference and Bald outputs retain both. RAD's
response removes only the unsupported `/OPT:NOLLDTAILMERGE`; environment and
timestamp settings use RAD equivalents. These runs measure usable full-debug
outputs with that recorded difference, not identical security behavior.
`--rad-large-pages` is a separate arm and fails if the current login lacks
`SeLockMemoryPrivilege`; it never silently substitutes the ordinary mode.

With `--stats`, Bald reports PDB collection, type merging, names, module
writing, symbol indexes, streams, and MSF serialization as separate phases.
This exposes the next optimization targets without changing emitted data.

## First archive-scan iteration (2026-09-05)

The first change moves eager definition names into their set instead of cloning
all of them, and skips rebuilding liveness sets when there are no directive
aliases to activate. The 5,000-object synthetic no-debug case measured a paired
baseline/candidate ratio of **1.04876**, with a 95% interval of
**[1.02520, 1.06023]**, over 60 balanced rounds. Median external wall times were
48.580 ms for baseline `77c6a6cd` and 46.672 ms for the candidate. Every generated
image executed successfully. This is a Bald-versus-Bald iteration result.

All three measured sizes (baseline/candidate paired ratios):

| Objects | Baseline median, ms | Candidate median, ms | Ratio [95% interval] | Raw data |
| --- | ---: | ---: | --- | --- |
| 200 | 13.595 | 13.425 | 1.01433 [1.00730, 1.01938] | [JSON](results/windows-2026-09-05/archive-scan-200-nodebug.json) |
| 2,000 | 27.320 | 26.820 | 1.02326 [1.01440, 1.02965] | [JSON](results/windows-2026-09-05/archive-scan-2000-nodebug.json) |
| 5,000 | 48.580 | 46.672 | 1.04876 [1.02520, 1.06023] | [JSON](results/windows-2026-09-05/archive-scan-5000-nodebug.json) |

The raw measurements include other linkers, but their original default GC settings discarded padding
that Bald retained (102,912-byte reference images versus 2,663,424-byte Bald
images). Those cross-linker ratios are **not equivalent-work comparisons**.
The harness now explicitly disables GC/ICF for all synthetic arms. This still
does not establish performance on an optimized application workload.

Validation: the PE symbol, archive/COMDAT, import, and debug-option suites passed
on Linux and Windows. Two GNU dlltool-dependent import cases skipped on Windows
and ran on Linux. The new PE trace test passed on both hosts. At this point in
the experiment, full PDB type merging and the Chrome.dll comparison were still
outstanding; these historical timings used the earlier, limited debug writer.

## Embedded PDB type merging (2026-09-05)

The writer now deduplicates types after remapping references, separates TPI
types from IPI item IDs, writes both type hash streams, and remaps retained
procedure, local, inline-site, and build-information symbols. An iterative
dependency traversal supports forward references and rejects cycles, invalid
indices, and unsupported records instead of emitting stale references. Scope
offsets and object string references are rebuilt for the final module streams.
The MSF allocator also reserves free-page-map slots beyond 16 MiB and emits
allocation maps beyond 128 MiB; a 129 MiB regression test checks both boundaries.
The DBI file table deduplicates source names and supports more than 65,535
total source references across modules, with an 80,000-reference regression test.

Native Clang 22 and MSVC 19.51 `/Z7` fixtures containing the same structure in
two objects produce PDBs readable by LLVM and CDB. CDB's `dt MODULE!Shared`
reports the correct `int` field at offset 0 and recursive pointer at offset 8
with either compiler. Optimized and unoptimized integration fixtures check
deduplication, module type references, inline records, and deterministic output.
This establishes embedded type support, not complete debugger parity.

A bounded sample of 500 completed Chromium objects supplied 67,997,180 bytes of
embedded type records and produced a 41,398,272-byte PDB. Inputs and diagnostic
output are retained in `C:\Users\Administrator\bald-results\pdb-type-corpus`.
LLVM decoded all of the sample's merged TPI/IPI records and type hash metadata.
The sample was selected at regular intervals from the sorted list of 23,093
objects available during the build. It tests real compiler records; it is not
a Chrome.dll link or a performance comparison. No RAD speedup is claimed for
this change.

Validation for this iteration: the full Rust suite completed on Linux (1,025
reported passes, 111 tool/platform skip messages, one ignored test). All 18
PDB/debug-collector unit tests passed on both Linux and Windows. The Windows
PE symbol/archive/import/debug suites completed with two GNU-dlltool-dependent
cases skipped. Both native compiler fixtures executed with the expected exit
code 42 and passed CDB type lookup. Workspace Clippy and formatting checks
passed. The `test-all.sh` wrapper's file-size guard remains blocked by two
pre-existing untracked 64 MiB recovery images; those files are not part of this
change. The Rust suite and PE benchmark harness checks were run directly.

## PDB symbol indexes and debugger lookup (2026-09-05)

The shared symbol stream now contains publics, global data, typedefs/constants,
and procedure references into each remapped module. GSI/PSI name buckets use
case-insensitive collision ordering and the required on-disk offset encoding;
PSI also includes an address map. DBI now links these streams and supplies
section contributions, a segment map, and the exact final PE section headers.
Discarded associative COMDAT debug contributions are excluded so duplicate
functions do not leave stale procedure references.

Run the native debugger regression after a release build:

```powershell
cargo build -p bald --release
.\scripts\test-pdb-windows.ps1 -OutputDirectory C:\Users\Administrator\bald-results\pdb-index-validation
```

The script requires the SDK Debugging Tools component and checks Clang `-O0` /
`-O2` and MSVC `/Od` / `/O2`, all with embedded CodeView. Each image returns 42.
LLVM reads the indexes and section metadata, and CDB resolves functions and
global data, stops at a source line, reads the initialized local value 42 and
input field 41, and resolves both stack frames with source lines. All four
cases passed on the Windows server. Fixtures, compiler objects, PDBs, debugger
commands, and logs remain under the specified output directory.

Structural regression tests follow GSI procedure references into module
records, check the PSI address order, compare PDB section headers with the
image, and verify that duplicate COMDAT functions contribute just one indexed
procedure. This completes the previously missing symbol-index/address metadata;
it does not establish a Chrome.dll performance result or support for external
type-server/PCH debug inputs.

Validation: the full Linux Rust suite completed with 1,028 reported passes,
111 tool/platform skip messages, and one ignored test. Workspace Clippy,
formatting, and the PE benchmark harness checks passed. All 20 PDB/collector
unit tests and the native Windows PE suites passed, with the same two
GNU-dlltool-dependent Windows cases skipped.

## Completed Chromium inputs and large PDB pages (2026-09-05)

The pinned Chromium build completed successfully in 2h1m59.96s. Its reference
`chrome.dll` is 459,013,120 bytes and `chrome.dll.pdb` is 6,807,158,784 bytes.
The retained 1,658,750-byte response file and generated command are copied to
`C:\Users\Administrator\bald-results\chromium-link`; the original objects,
libraries and outputs remain in the pinned build tree. This is build completion,
not a Bald-versus-RAD measurement.

That PDB exceeds the old writer's 4 KiB-page capacity. Bald now selects the
smallest supported MSF page size that fits the stream directory and file size,
including 8 KiB pages for this size of PDB. Larger page sizes use LLVM's
conservative file-size bounds; each individual stream must still fit below the
32-bit absent-stream sentinel. Tests cover page selection without multi-gigabyte
allocations and reconstruct an 8 KiB-page stream across reserved FPM slots.
The existing 129 MiB multi-FPM test and all nine PE option/debug integrations
also pass, as does PDB crate Clippy.

The real command requires `/OPT:REF`, `/OPT:ICF`, delayed imports, CFG/CET,
embedded manifests and Natvis, in addition to full debug output. Bald's PE
backend now handles `/OPT:REF` as described below. Delayed imports,
CFG/CET, resource/manifest handling, Natvis and the remaining MSVC-style
command-line options still need compatibility work. Do not strip these requirements to manufacture a result.
RAD's first exact-command probe rejects `/OPT:NOLLDTAILMERGE`; the separate
`rad-adapted-probe.log` is a diagnostic replay with that LLD-only switch removed,
explicit `/rad_env_lib:no` and matching `/rad_time_stamp`. It is not an
established equivalent-work benchmark. Audit RAD's ignored switches and validate
the resulting application/debug information before using adapted commands for
timings.

The adapted RAD diagnostic link completed (exit 0), producing a 477,643,290-byte
DLL and 6,704,381,952-byte PDB. LLVM reads the image headers/load configuration
and the PDB's 43,792-stream directory; that alone does not validate runtime or
debugger parity. [Artifact hashes and probe status](results/windows-2026-09-05/chromium-compatibility.json)
record this distinction. The large-page writer change (`f932bf92`) also passed
all 19 PDB unit tests on Windows, a release rebuild, and all four native
Clang/MSVC CDB regression configurations.

A successful isolated LLD `/reproduce` replay also preserved the full resolved
link inputs in `D:\bald-results\chrome-link-repro.tar` (19,981,495,296 bytes;
SHA-256 `120907e4b3c2ef99ad08f485c90fe9337ebc760ba9338c263e69852397deb272`).
The reproduction includes libraries resolved through input directives, rather
than only the explicit object list. Its command, log, exit status and hash are
retained alongside the other `chromium-link` artifacts.

Both reference and adapted RAD DLLs pass an isolated headless
`--dump-dom about:blank` test, with exit code zero and the expected HTML document.
The first direct-SSH attempt failed in Chromium's DPAPI initialization
(`CryptProtectData`, access denied), including with the reference LLD image.
There is no interactive Windows user session. A temporary scheduled task runs
the same test under LocalSystem, where DPAPI is available, and is removed after
completion. This tests startup/renderer execution in a service context; it does
not establish normal-user or PDB debugger parity.

Separate runtime directories contain hard links to the pinned runtime files
(including side-by-side manifests) and the respective `chrome.dll`. The harness
checks the DLL hash, uses separate test profiles, and captures numeric exit
codes and plain-text DOM output. Its
[runtime script](results/windows-2026-09-05/chromium-runtime-probe.ps1) and
[service launcher](results/windows-2026-09-05/chromium-runtime-system-probe.ps1)
are retained for reproduction. On the server these are installed as
`C:\Users\Administrator\validate-chrome-runtime.ps1` and
`C:\Users\Administrator\run-chrome-runtime-system.ps1` respectively.
Logs and per-arm JSON remain under `chromium-link`.

At this stage, the exact Bald command failed first on unsupported
`--color-diagnostics`; the broader PE feature audit above remains necessary
after presentation/command-line adaptation. No Bald application timing or
cross-linker ratio has been established.


## PE COMDAT garbage collection (2026-09-05)

`--gc-sections` now reaches the PE backend instead of being ignored. The
case-insensitive `/OPT:REF` spelling enables the same pass; `/OPT:NOREF` and
`--no-gc-sections` disable it. GC runs after COMDAT winner selection, follows
relocations and associative children, and retains non-COMDAT sections, entry
points, exports, forced `/INCLUDE` symbols and TLS/load-configuration roots.
Weak and alternate-name chains respect definition/import precedence. Debug
metadata, including associative debug sections, does not create reachability
edges that keep discarded code/data alive.

The PDB collector removes address records, nested procedure scopes and line
contributions for discarded definitions. Both Clang function-level debug
sections and MSVC's shared debug sections are covered; otherwise dead globals
would remain indexed at section zero. The fixture's live program returns 42,
discarded function/data names disappear, and its unwind-table entry count
agrees with LLD. Export/include/alias roots and a strong COMDAT definition
superseding an earlier common symbol have separate regressions.

At this stage ICF was still missing. `/OPT:ICF` and PE `--icf=all|safe` failed explicitly;
`/OPT:NOICF` is accepted. The Chromium command requires ICF, so this change alone
does not make that application comparison runnable.

Run debugger validation with GC enabled using:

```powershell
.\scripts\test-pdb-windows.ps1 -GcSections -OutputDirectory C:\Users\Administrator\bald-results\pe-gc-enabled-pdb-validation
```

All four Clang/MSVC optimization configurations pass with GC both enabled and
disabled, including function/global lookup, source breakpoints, locals, types
and stacks. The full Linux Rust suite reports 1,039 passes and one ignored test;
the targeted Windows unit/PE suites pass with two GNU-dlltool-dependent cases
skipped. Clippy and formatting checks pass. Native logs are retained at
`C:\Users\Administrator\bald-results\pe-gc-final-validation.log` and the
`pe-gc-{enabled-,}pdb-validation` directories. No application timing is claimed.

## PE identical COMDAT folding (2026-09-06)

`/OPT:ICF` and `--icf=all` now fold live identical COMDAT functions, vtables,
and compatible unwind metadata after garbage collection. Exact byte and
relocation comparisons resolve hash collisions; iterative partition refinement
handles recursive call graphs and propagates differences in referenced sections.
Associated metadata participates in equivalence. Ordinary read-only data and
writable COMDAT storage retain distinct addresses. Folded symbols and debug
records remain live while only the representative writes bytes, relocations,
and physical PDB section contributions. Safe ICF with address-significance
analysis is still rejected explicitly.

The full Linux Rust suite passed (1,043 reported passes, one ignored test).
Native Windows PE regressions passed, including Clang/MSVC images returning 42,
recursive relocation and unwind checks, with the two existing GNU-dlltool cases
skipped. `test-pdb-windows.ps1 -Icf -GcSections` passed all four compiler/
optimization configurations: CDB resolves both folded names at one address,
stops at a source line, reads locals and types, and walks the stack. Logs are in
`C:\Users\Administrator\bald-results\pe-icf-validation.log` and
`pe-icf-pdb-validation`. Relevant Clippy and formatting checks passed.
This is compatibility validation, not a Chrome.dll performance result.

## Native Chromium command compatibility (2026-09-06)

The command path now implements Windows response quoting (including UTF-16
BOM files), case-insensitive MSVC/LLD options, explicit `/MACHINE` dispatch,
bare SDK `.lib` lookup, command-line include/alternate/default-library
resolution, and lazy thin-archive extraction. PDB options cover explicit page
sizes, image-relative PDB names, source-path normalization, deterministic
image timestamps, and Natvis injected sources. DIA and LLVM both retrieve the
embedded XML. The Windows environment script now selects x64 DIA before the
x86 DLL exposed by VsDevCmd.

The writer implements x64 delayed imports (name and ordinal), argument-saving
resolver thunks and unwind records, CFG function/IAT/longjmp tables, load
configuration, and CET extended characteristics with or without a PDB.
Absolute COFF values such as CFG counts no longer acquire the image base or
base relocations. Resource inputs and embedded manifests are merged with
`cvtres.exe`/`mt.exe` on Windows and `llvm-cvtres`/`llvm-mt` elsewhere. Their
subprocess time is included in each full link. MSVC's resource converter has no
`/TIMESTAMP` option, so the generated COFF timestamp is normalized directly.

`pe_compat` validates UTF-16 response files, SDK library lookup, thin archive
laziness, Natvis content, delayed loading and argument preservation, resolver
unwinding, live CFG targets/counts/alignment, CET records, merged resources and
extracted manifests. All four integration cases pass on the Windows server.
The tiny Windows 10 fixture provides a complete CRT load configuration and
security cookie; omitting that metadata fails with INVALID_IMAGE_FORMAT for
both Bald and LLD. `test-pdb-windows.ps1 -Icf -GcSections` also passes all four
Clang/MSVC optimization configurations, including source breakpoints, locals,
types, stacks, and folded symbol lookup. Native evidence is retained in
`C:\Users\Administrator\bald-results\pe-compat-validation-complete.log`
and `pe-compat-pdb-validation`.

The full Linux workspace suite reports 1,054 passes and one ignored test.
Relevant Clippy, formatting and whitespace checks pass. Full Chromium replay
and application/debug validation are still in progress. These fixture results do not establish a Bald/RAD performance ratio.

## Microsoft CRT and SDK object variants (2026-09-06)

Full Chromium replay exposed machine-neutral CRT weak-alias objects and SDK
COMDATs whose static leaders occur after the section records. Both are now
supported without changing object-local symbol identity. Mixed `ANY` and
`LARGEST` COMDAT definitions (for example, vtables compiled with different
RTTI settings) use `LARGEST`, matching LLD in either input order. Synthetic
regressions execute successfully on Windows; the largest/any test also checks
LLD's winning bytes and associated sections in all input orders. Thin archive
members reuse their staged bytes during default-library discovery.

The [diagnostic replay script](results/windows-2026-09-05/chromium-bald-probe.ps1)
now preserves a timestamped raw log, exact command, binary hash, revision,
working-tree status, exit code, and wall time for every full-link attempt.
Diagnostic timings from failed links are not linker performance comparisons.

## Archive extraction and compiler type servers (2026-09-06)

Archive extraction now interns symbol names and caches each object's definition
and undefined-symbol summary across extraction fixpoints. A diagnostic Chromium
replay reduced `pe-parse` from about 97 seconds to 26 seconds. These failed-link
phase measurements are diagnostic evidence, not Bald/RAD full-link comparisons.
The explicit Microsoft RTTI COMDAT key also takes precedence over GNU unwind
section suffix inference; native regressions cover both object orders with
GC and ICF enabled and disabled.

The PDB writer now reads MSF compiler PDBs referenced by `LF_TYPESERVER2`, checks
stream bounds and record counts, validates the GUID and minimum age, and uses
separate TPI/IPI remapping. Resolved-path caching avoids conflating Microsoft's
sentinel CRT GUIDs and shares maps between objects. Linker-produced UDT source
records are converted from `/names` offsets to item dependencies, retaining the
source file and line. Clang 24 indirect register and definition-range records
preserve their variable locations, address ranges and gaps.

The native archive regression relocates an MSVC `/Zi` compiler PDB away from its
recorded path, links two objects with different dependency ages, runs the result
(returning 42), and checks types, locals and sources with LLVM. CDB validation
passes both `/Od` and `/O2` with GC and ICF, including source breakpoints, locals,
recursive types, globals, folded aliases and stack frames:

```powershell
.\scripts\test-pdb-windows.ps1 -TypeServer -GcSections -Icf -OutputDirectory C:\Users\Administrator\bald-results\pe-type-server-pdb-validation
```

The full Linux workspace suite after type-server support reports 1,059 passes
and one ignored test. Targeted Clippy and formatting checks pass. Chromium now
passes image construction and type merging; full application PDB output and
runtime/debug validation remain in progress.
