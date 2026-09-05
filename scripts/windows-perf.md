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

The current Bald PDB writer leaves TPI/IPI empty and emits public symbols and
line records. A successful executable and a parseable PDB do not establish
full-debug equivalence. Do not call the synthetic full-debug timing ratio a
competitive win. Full-debug application comparisons must validate types,
locals, source breakpoints, and stack walking before making that claim.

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
No Chrome.dll performance result has been established yet.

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
and ran on Linux. The new PE trace test passed on both hosts. Full PDB type
merging and the real Chrome.dll comparison remain outstanding.
