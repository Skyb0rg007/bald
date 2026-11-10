# Audit 34 round 16 repairs

This pass follows the findings added after `cc0cb27d49`, including audit
reports arriving during the work. Initial main was `561bf7433f`; source
through `555114568f` includes concurrent upstream performance changes.
RELROALL-01 already had a repair and was independently verified.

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
| Address-space-limit case | Leave headroom in bump and mimalloc arena reservations under finite `RLIMIT_AS`, using initialization checks and the existing pre-Rust constructor. Unlimited reservations and allocation hot paths retain their previous behavior. |

The small-link symbol-order helpers moved into the existing records crate,
with inline annotations, to restore the 1,000-line limit without changing
their algorithms or thresholds.

## Validation

The eight primary audit targets pass **17 tests with no skips**, including
two added neighbor tests. They execute real programs and cross emulators.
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
expected `0x60000b`); its baseline log is retained. Older findings mentioned
in historical audit coverage are not all claimed repaired by this pass.

## Performance

The fixes reuse existing scans, output order, relocation demands and layout
passes. The IFUNC rule is folded into the existing reorder loop. The bounds
geometry check runs lazily once when observed and does not add input passes
to bounds-unused patches. Only unsafe moved-data patches fall back.

The optimized comparison uses task-start main `561bf7433f` and final sources
`555114568f`, including concurrent upstream performance work. There are 100
balanced paired blocks per workload, with three checked links per arm.
All **1,200 timed outputs** exit 42. Full-link paired B/A is **1.010**
(95% interval **0.991–1.035**); INSERT is **1.019** (**0.985–1.036**).
No timing difference is established, and a small slowdown up to about 3.6%
remains within the measured uncertainty.

These standalone native ELF `ci-test` timings exclude unified mimalloc
startup, LLVM LTO inputs, production ThinLTO and other thread counts.
[Method, raw samples, reproduction scripts and source identities](../../scripts/results/audit34-round16-fixes-2026-11-10/perf/README.md)
record those limits. Finite-address-space behavior is verified separately by
the resource matrix above.
