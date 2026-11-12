# Focused performance controls

`measure-controls.py` generates 21 controls for the production paths touched by
this repair batch. It is independent of historical 45-control evidence, whose
fixed source identities and fixture prerequisites do not describe this batch.

Use identically built optimized binaries: Rust 1.99.0, `ci-test`, opt-level 3,
codegen-units 16, LTO off, debug 0, incremental off, default features. Preserve
build receipts separately. Source `/workspace/.bald-tools/env.sh` first, then:

```sh
python3 scripts/results/newest20-2026-11-12/measure-controls.py \
  /absolute/baseline /absolute/candidate /fresh/evidence-directory \
  --baseline-source COMMIT --candidate-source COMMIT
```

Fixtures cover default GNU/LLD ELF links, 4,000 symbols and LLD partial output,
256 script outputs and `--unique` sections, a nonempty GNU INSERT beside
256 orphan sections, 1,024 AArch64 GOT loads, 1,024 PPC64
calls, 512 PE exports/symbols, a 32-member PE archive, GNU PE explicit IAT data imports beside
4,000 ordinary symbols (one and 128 import slots), a GNU PE no-import input
with 4,000 sections, WebAssembly native/LTO/archive
links, and 1,024 ELF COMMON symbols. Two further controls exercise a warmed ordinary
static null link and repeated builtin-layout links with proven positive reused-layout-group counters
but the
output deleted before each link. The original public-name auto-import fixtures failed the fixed baseline with
undefined `value0`; [the rejected preflight](perf-preflight-rejected.json)
retains those commands and failures. Before comparative counters, the two
fixtures were changed to explicit `__imp_valueN` IAT loads so both binaries can
link successful unchanged workloads. No failed baseline receives performance
credit. The GNU PE fixture is a link-only control. Selected regression suites provide
Windows runtime correctness coverage.

Each control requires three AB/BA/AB pairs and a median paired parent-process
Callgrind instruction increase strictly below 1%. The input bytes, raw output
bytes, binary hashes, exact commands, profiler traces and tool versions are
recorded. Cache reuse is disabled except those two explicit controls. Each arm has its
own cache/output, warmed three times under the identical Valgrind CPU context
with zero collection. Measured stderr proves the selected null/full path; null
links also retain the full-record cache generation. The output-deleted control
requires a positive `incremental layout: reused` group count in every measured
trace; parsed-input reuse is not separately claimed. Linking uses one thread. Native links disable
forking; Wasm's independent frontend does not fork and takes its own thread flag.
Compiler/plugin child-worker instructions and elapsed-time parity are outside
these measurements. Run the comparison after builds and other heavy jobs stop.

Unchanged outputs require identical bytes, and every result is parsed by
`llvm-readobj`. The two native minimal images must execute successfully; the exact
expected WebAssembly function-export set must exist and each function must
return its prescribed value under Node.
PE export/import names are checked independently. All three GNU PE controls (including the empty `.idata` in the no-import
image) permit only the intended `.idata` write-bit correction and the corresponding
PE checksum change, while independently recomputing each complete PE checksum
and requiring equality of every other byte. Raw output
hashes and both characteristics words remain in the report; each candidate
requires the corrected read-only `.idata`. The rejected 5cb preflight retains
the original no-import byte-equality declaration and its two-byte mismatch. The LLD partial-link
control permits only `.symtab`/`.strtab` contents to change: every other byte
must match, complete sorted symbol semantics must match, and candidate globals
must follow the exact input order (the intended repair). No instruction budget
is waived for either corrected-output control.

`--prepare-only` compiles fixtures and writes their manifest without claiming
measurement. `--only=...` is a diagnostic subset; its report lists exactly the
selected controls. An absent result, interrupted attempt or successful fixture
preparation is not a passed performance gate. Retain rejected attempts and use
a fresh directory for each comparison.

`measure-gnu-partial.py` adds a separate GNU `-r` comparison using the same
4,000-symbol object. The repaired output planner serves both GNU and LLD;
this supplemental control checks the GNU path's unchanged bytes, exact defined
global-name set and six paired traces under the same strict 1% budget. It does
not change the primary 21-control/126-trace manifest. Combined coverage is 22
controls and 132 measured traces.
