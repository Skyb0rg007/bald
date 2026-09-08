# Native Windows CPU and page-fault profiles

Use these helpers for attribution, separately from scored comparisons. Raw traces
and exports stay on the benchmark machine; commit only a compact findings note.

The profile enables sampled CPU stacks, all page faults, process/thread and image
events, with a 512 MiB memory buffer. It does not enable file-content or network
capture. The exporter emits only the selected Bald process's resolved CPU stacks,
sample times and weights, and the trace's lost-event count.

## Capture

Start from a built release executable and its matching PDB. Verify the executable's
CodeView GUID/age against `llvm-pdbutil dump -summary bald.pdb`, and retain an exact
copy of both beside the private trace directory. Use a captured response file whose
output names point to a fresh directory. Perform warmup and quiet-host checks before
recording. Hold the benchmark harness's existing exclusive locks throughout.

```powershell
wpr -status
wpr -start .\scripts\windows-cpu-stacks.wprp!BaldStacks -instancename BaldPerfStacks
if ($LASTEXITCODE) { throw "WPR start failed" }
try {
    & $bald "@$response"
    $linkExit = $LASTEXITCODE
} finally {
    wpr -stop $trace -instancename BaldPerfStacks
}
if ($linkExit) { throw "Link failed: $linkExit" }
```

Do not cancel another recording. Start must succeed before entering the link/stop
block; check native command exit codes in automation. Use a distinct instance name
if the displayed name is already in use. `finally` handles ordinary command errors;
a terminated SSH session still requires checking recorder and process state before
retrying. Validate and independently hash outputs after recording, then reclaim
only the verified artifacts using the normal benchmark harness.

## Headless export

Install the official standalone [PerfView 3.2.6 release](https://github.com/microsoft/perfview/releases/tag/v3.2.6)
in a private tools directory. The built-in `SaveCPUStacksAsCsv` and
`/Process:bald UserCommand DumpEventsAsXml` work headlessly. The built-in
`SaveCPUStacks` path failed while accessing GUI state on the tested server.
`windows-cpu-stacks.cs` avoids that path through PerfView's extension API.

Compile it as `PerfViewExtensions\BaldStacks.dll` beside `PerfView.exe`, using the
.NET Framework C# compiler. Reference `PerfView.exe`, its bundled
`Microsoft.Diagnostics.Tracing.TraceEvent.dll` and
`Microsoft.Diagnostics.FastSerialization.dll`, and the installed `netstandard.dll`
reference/facade assembly. PerfView embeds the two dependencies as resources named
`.\Microsoft.Diagnostics.Tracing.TraceEvent.dll` and
`.\Microsoft.Diagnostics.FastSerialization.dll`; extract exact copies for compilation.
Keep dependencies in the private tools directory. Native .NET assembly locations
vary, so discover the installed facade rather than hardcoding its version directory.

Set `_NT_SYMBOL_PATH` to the pinned linker PDB directory and a private Microsoft
symbol cache. The following Python example waits for each GUI-subsystem executable
and handles paths with spaces correctly. Supply the four absolute paths on the
command line; use a fresh output directory for each trace.

```python
from pathlib import Path
import subprocess, sys
perfview, trace, stacks, events = map(Path, sys.argv[1:])
commands = [
    ("SaveCPUStacksAsCsv", [str(trace), "bald", "1"]),
    ("BaldStacks.Export", [str(trace), str(stacks)]),
    ("DumpEventsAsXml", [str(trace), str(events)]),
]
for command, arguments in commands:
    log = stacks.parent / (command + ".log")
    subprocess.run([
        str(perfview), "/AcceptEula", "/NoGui", "/TrustPdbs", "/Process:bald",
        "/LogFile:" + str(log), "UserCommand", command, *arguments,
    ], check=True, timeout=600)
```

Inspect each log's symbol-resolution coverage. `TrustPdbs` is appropriate here for
the linker's own matching PDB and Microsoft's symbols; it is not a substitute for
checking identity. The built-in CSV output is named `link.perfView.csv` for an input
named `link.etl`.

The compact XML has `F` frame names, `S` stack/caller links, and `P` samples under a
`Profile` root. Stack indices are sparse: follow sampled chains rather than
iterating every integer below the index limit. Negative caller indices terminate
chains. Samples use invariant-culture numbers. `LostEvents` must be checked before
making attribution claims. CPU sample weights aggregate across threads and must
not be presented as elapsed time. Inclusive stack totals overlap; do not sum them
as independent costs. Page-fault events also overlap in time and can occur during
output mapping, so their count alone does not establish storage delay.
