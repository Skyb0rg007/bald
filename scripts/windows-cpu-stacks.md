# Native Windows CPU and page-fault profiles

Use these helpers for attribution, never for scored comparisons (see
[Windows performance targets](windows-perf.md)). Keep raw traces and exports on
the benchmark machine; commit only a compact findings note, such as
[this example](results/windows-2026-09-08/native-stacks-summary.md).

`windows-cpu-stacks.wprp` records sampled CPU stacks, all page faults, context
switches, and process/thread and image events into a 512 MiB memory buffer. It
captures no file contents or network traffic. The exporter
`windows-cpu-stacks.cs` writes only the selected Bald process's resolved CPU
stacks, sample times and weights, plus the trace's lost-event count.

## Capture

Use a release executable and its matching PDB. Verify the executable's
CodeView GUID/age against `llvm-pdbutil dump -summary bald.pdb`, and keep exact
copies of both beside the private trace directory. Point the captured response
file's outputs at a fresh directory. Warm up and check that the host is quiet
before recording, and hold the benchmark harness's exclusive locks throughout.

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

Never cancel another recording; pick a different instance name if this one is
in use. Enter the link/stop block only after `wpr -start` succeeds. `finally`
covers ordinary errors, but after a dropped SSH session, check the recorder and
process state before retrying. Afterwards, validate and hash the outputs and
reclaim them through the normal benchmark harness.

## Headless export

Install the standalone [PerfView 3.2.6 release](https://github.com/microsoft/perfview/releases/tag/v3.2.6)
in a private tools directory. `SaveCPUStacksAsCsv` and
`/Process:bald UserCommand DumpEventsAsXml` work headlessly; `SaveCPUStacks`
fails on GUI state, so `windows-cpu-stacks.cs` replaces it through PerfView's
extension API.

Compile the extension with the .NET Framework C# compiler as
`PerfViewExtensions\BaldStacks.dll` beside `PerfView.exe`. Reference:

- `PerfView.exe`;
- `Microsoft.Diagnostics.Tracing.TraceEvent.dll` and
  `Microsoft.Diagnostics.FastSerialization.dll`, extracted from PerfView's
  embedded resources `.\Microsoft.Diagnostics.Tracing.TraceEvent.dll` and
  `.\Microsoft.Diagnostics.FastSerialization.dll` into the private tools
  directory;
- the installed `netstandard.dll` facade. Its directory varies by .NET
  installation, so discover it rather than hardcoding it.

Set `_NT_SYMBOL_PATH` to the pinned linker PDB directory and a private
Microsoft symbol cache. This script takes absolute paths to PerfView, the
trace, the stack XML and the event XML, and waits for each GUI-subsystem
process. Use a fresh output directory per trace.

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

Check each log's symbol-resolution coverage. `/TrustPdbs` suits the linker's
own matching PDB and Microsoft's symbols; it does not replace the identity
check. The CSV for `link.etl` is written as `link.perfView.csv`.

## Reading the stack XML

- The root is `Profile`, with `F` frame names, `S` stack/caller links and `P`
  samples. Numbers use the invariant culture.
- Stack indices are sparse: follow sampled chains instead of iterating every
  index. A negative caller index ends a chain.
- Check `LostEvents` before claiming any attribution.
- Sample weights aggregate CPU time across threads; they are not elapsed time.
- Inclusive stack totals overlap, so do not sum them as independent costs.
- Page faults overlap in time and can occur during output mapping; a fault
  count alone does not establish storage delay.
