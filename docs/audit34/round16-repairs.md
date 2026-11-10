# Audit 34 round 16 repairs

This pass covers the audit reports added after `cc0cb27d49` through
`ce2cf9746d`, including the later script, non-ELF and ELF regression reports.
Initial main was `561bf7433f`; final production repairs are through
`ff0a147a75`. Production repairs were committed and pushed
in separate groups as they were verified; concurrent upstream fixes and
reports were preserved. RELROALL-01 and R34SCRIPT-01 already had repairs and
were independently verified. A final sync also preserved upstream cache-teardown
change `01ae9261a9`; the 32-test suite was rerun on that combined main.
Its teardown-marker and retained-output unit targets also pass 15 tests.

| Finding or regression | Repair |
|---|---|
| LLDINSERT-01 | Give `etext`, `_etext`, aliases and data commands the end of the last nonwritable image section in output order, including read-only non-code and excluding writable code. |
| LLDINSERT-02 | Apply existing first-TLS alignment handling to overwrite-only LLD layouts; retain full SECTIONS address control. |
| LLDINSERT-03 | Process LLD INSERT groups in document order while retaining GNU dependency ordering and cycle rejection. |
| LLDINSERT-04 | Resolve RISC-V script expressions naming `__bss_start` to `.sbss`, matching the emitted symbol. |
| LTOXARCH-01 | Let an explicitly loaded GNU LLVMgold plugin claim clang fat-object bitcode; retain LLD's default native behavior. Probe section names before parsing native archive members. |
| LTOXARCH-02 | Let initialized shared data override GNU IR COMMON symbols and report `RESOLVED_DYN` to the GCC plugin, using facts from existing DSO traversal. |
| RELROALL-01 | Verify the existing GNU `.got.plt` anchor fix under `-z norelro -z now -z noseparate-code`. |
| RELROALL-02 | Honor scripted ARM `.got.plt` placement so lazy slots stay outside RELRO; retain the default combined GOT without such a script. |
| DATARELRUN-01 | Keep read-only COPY/canonical-PLT relocation sites under `-z notext`, using existing counting and emission. |
| DATARELRUN-02 | Permit GNU PPC64 read-only REL32/REL64 loader words under `-z notext`; retain LLD's rejection. |
| FIXREGRESS13-01 | Lazily check retained data/BSS geometry when a live boundary reference is resolved. Decline unsafe re-placement while preserving safe code-only readers and bound-free edits. |
| FIXREGRESS13-02 | Clear only unused synthetic unwind-header rows, preserving following input payload bytes. |
| RISC-V weak-option case | Normalize unsupported GNU weak switches consistently for all backends outside x86/PowerPC. This also addresses the older FIXREGRESS11-01 case. |
| SysV imported IFUNC | Defer imported IFUNCs after ordinary symbols within the existing fallback reorder pass, including archive-provided definitions. |
| R34SCRIPT-01 | Verify the merged ARM/AArch64 `.bss` statement cutoff; no additional production change was needed. |
| R34SCRIPT-02 / -05 | Keep implicit assignment positions and snapshot INSERT source history before duplicate-PROVIDE pruning. |
| R34SCRIPT-03 | Publish active operand demand during readiness processing, activate later PROVIDEs in declaration order, and prevent expression-only archive reads from overriding accepted defaults. |
| R34SCRIPT-04 | Make retained DSO definitions visible to boolean DEFINED facts at every input position without changing binding. |
| R34SCRIPT-06 | Ignore stale facts on the first self-default evaluation in a pass; visit each dependency assignment once to prevent exponential recursion. |
| NONELFREGRESS-01 | Preserve generated IR weak auto-exports and their GC roots in PE without exporting ordinary native weak definitions. |
| NONELFREGRESS-02 | Preserve the later IR winner for equal COFF weak defaults through code generation. |
| NONELFREGRESS-03 | Replay cached Mach-O first-read order when lazy native and IR providers interleave, retaining the ordinary ordered fast path. |
| NONELFREGRESS-04 | Include lazy bitcode names in the Wasm provider replay prefix, preserving export rank without another scan. |
| NONELFREGRESS-05 | Retain dead weak Mach-O dylib declarations in safe incremental patches; decline reuse when the library namespace changes. |
| ELFREGRESS-01 | Apply native visibility in declaration order, and preserve DSO displacement of COMMON until a later regular weak definition replaces it. |
| ELFREGRESS-02 | Carry accepted, ready positional PROVIDEs through the plugin rescan so generated object positions cannot reopen settled archive demand. |
| ELFREGRESS-03 | Evaluate only the selected DEFINED branch when deciding arithmetic PROVIDE readiness before an as-needed DSO, preserving earlier script and DSO definitions and later-DSO chronology. |
| Address-space-limit case | Leave headroom in bump and mimalloc arena reservations under finite `RLIMIT_AS`, using initialization checks and the existing pre-Rust constructor. Unlimited reservations and allocation hot paths retain their previous behavior. |

The small-link symbol-order helpers moved into the existing records crate,
with inline annotations, to restore the 1,000-line limit without changing
their algorithms or thresholds.

## Validation

The eleven primary audit targets pass **32 tests with no skips**, including
three added neighbor tests and seven COMMON/visibility input-order variants.
They execute real programs and cross emulators.
The combined final run and raw logs
are recorded in [results](../../scripts/results/audit34-round16-fixes-2026-11-10/).

Coverage includes clang 19 genuine fat objects plus GNU/LLD constructor
order; GCC 14 AArch64 LTO printing `547`; RISC-V weak binding under preload;
ARM scriptless/scripted lazy/now calls; PPC64 ELFv2 LE/BE and ELFv1 loader
records plus a real PPC64LE run; static/static-PIE TLS across four overwrite
anchors; and data-word, alias, IFUNC callback and unwind-payload checks.

Incremental tests run on executable tmpfs (`TMPDIR=/dev/shm`). OverlayFS
would hide the original bounds bug by declining in-place reuse and doing a
full link. The tmpfs baseline really re-placed and returned the wrong value;
repaired tests assert both the correct fallback and retained safe patch routes.

PE and Mach-O full/thin LTO, native weak and garbage-collection variants,
Wasm export variants, Mach-O load commands and the three late ELF cases
also match their GNU/LLD references. A neighbor checks predicates defined by
earlier scripts and DSOs, plus a DSO moved after the PROVIDE. Six valid GCC
LTO input-order variants also match GNU; two variants whose GNU executables
segfault are excluded from those comparisons and recorded separately.
Sixteen additional Mach-O neighbor tests pass. The dead-weak incremental test confirms a real retained patch, then
checks targeted fallback when library declarations are removed or restored.

The six late script tests also pass, including the formerly hanging self-
default and archive selection from chained PROVIDEs. Archive-member order
and split-script neighbors match GNU ld; reversed declarations retain the
fallback. A unit case covers eight duplicate self-defaults and preserves
forward-input deferral.

The full process passes fifteen address limits, 640 through 1536 MiB in
64 MiB steps. Four repeated matrices (60 links) pass. Tracing confirms worker
mappings succeed and unlimited processes still reserve the original 1 GiB
mimalloc and 64 GiB bump regions.

Focused tests cover GNU/LLD group ordering, fat-object bounds and endianness,
COMMON resolution, weak-policy normalization, unwind payload bounds, IFUNC
ordering and allocator concurrency. Neighbor coverage includes the prior
INSERTRUN3 repairs and default INSERT bounds/order tests. The updated cross-
relocation contracts pass; its m68k case was rerun successfully after installing
the missing assembler. The older RISC-V weak-option regression also passes.

One older default-bounds test still fails its explicit-VMA assertion on the
exact `561bf7433f` baseline as well as the repaired binary (actual `0x600028`,
expected `0x60000b`); its baseline log is retained. Two older protected-IFUNC/alias
assertions also fail on that exact baseline;
their proof log is retained. Older findings mentioned in historical audit
coverage are not all claimed repaired by this pass.

## Performance

The fixes reuse existing scans, output order, relocation demands and layout
passes. The IFUNC rule is folded into the existing reorder loop. The bounds
geometry check runs lazily once when observed and does not add input passes
to bounds-unused patches. That geometry check declines only unsafe moved-data
patches. Mach-O preserves retained patches and declines reuse when library
namespace declarations change.

The first optimized comparison against the completed script fixes flagged
an INSERT slowdown: median paired ratio 1.062 (95% interval 1.038–1.091).
Three independent executable-copy confirmations measured INSERT ratios
1.001, 1.014 and 1.001, with all intervals including parity. The original
slower result remains recorded. These samples do not establish a repeatable
6% regression or rule out a smaller one. Phase diagnostics did not isolate
a stable INSERT algorithm cost.

The final `ff0a147a75` snapshot was rebuilt and measured separately against
`561bf7433f`: full-link paired ratio 0.968 (95% interval 0.951–1.010), INSERT
0.992 (0.961–1.014). Three preplanned executable-copy checks measured INSERT
ratios 0.989, 1.000 and 1.004; no copy set establishes a slowdown. Every one
of the 2,640 timed outputs passed its runtime check. The native COMMON and
conditional-PROVIDE smoke tests also pass in the fresh optimized binary.
These measurements found no repeatable native ELF regression, while smaller
losses remain possible within the measurement uncertainty.

Later upstream `01ae9261a9` is outside those timings; functional checks were
repeated on the combined main. The standalone qualification excludes unified
mimalloc startup, LLVM LTO
inputs, production ThinLTO and other thread counts; the finite-address-space
behavior is verified separately above. See the performance README and raw
samples in the results directory for exact source and binary identities.
