# Post-merge functional preservation

Frozen source: `b269574c970faea1d5b8f54d6661c8581ee68618`. Optimized linker SHA-256:
`c18042208f15565932e38f557a9983d4adc37376a7a3d381d76887ac9291d7ef`. Debug linker SHA-256:
`18bbf51305f7f7ab126a969f62185c2709acb932aba21da842a2960efd107851`.

This run **passes**. It supplements the [historical f1 qualification](../../historical-f1e59/validation.md),
which remains unchanged.

| Packet | Passed | Failed |
|---|---:|---:|
| Selected 100 | 100 | 0 |
| Additional incoming methods | 35 | 0 |
| Prior 36 suites | 36 | 0 |
| FIXREGRESS6 checks | 5 | 0 |
| Runtime/header neighbours | 5 | 0 |
| Selected 100 repeated with debug CLI | 100 | 0 |

The union contains 135 distinct methods: the selected100 plus 35 additional
incoming methods. The incoming campaign overlaps the selected100 in 64
methods. Repeated coverage and neighbour completions do not enlarge the
selected repair count. The prior packet retains
**395 of 395 frozen methods** and passes
395 current methods in total; extra methods are listed separately.

CLI cases use the exact optimized candidate, with PANICHUNT using the exact
debug candidate. Package-level tests use their explicit fresh artifacts.
Independent incremental PE lifecycle cases run with four workers and the
unchanged 600-second allowance; SCALE runs alone. Libtest captures successful
output and shows it after stable PASS lines, preserving skip notices without
changing assertions. Source, both immutable linkers and every test artifact
are checked at start and end. Build receipts are retained when supplied.
The archived QEMU wrapper forwards every argument while redirecting the
default AArch64 helper sysroot to the installed QEMU/glibc runtime toolchain.
The wrapper does not modify linker output.

All four whole-linker FIXREGRESS6 methods and the existing argument05 check
receive coverage. The additional packet checks no-PLT IFUNC routing through
LOADERSEM-01/CCFLAGS-01, lazy descriptor placement through FIXREGRESS7-01,
the paired SYMRUN-04 TLS-module-base/DTPOFF completion and the upstream LLD script-header sizing repair. FIXREGRESS7-01 verifies existing TLS placement structurally; no old-glibc runtime claim is made. Unrelated LOADERSEM-02,
FIXREGRESS7-02 Thumb semantics and other new SYMRUN/PERUN findings are excluded
explicitly; none is counted as passing. Historical unselected GNU orphan-order
and PIC/reference parity gaps are not claimed repaired here.

An initial LTO suite passed via six missing-reference short-circuits. The
unchanged suite was replayed with BALD_REFERENCE_GNU_LD=/usr/bin/ld (GNU2.44),
and all13 methods then pass with no skips. The original skip-rejected attempt,
tool hash/version and environment-corrected replay remain archived.

The attached source-specific check receipt records
230 passing package unit methods across 161 packages, strict
all-targets Clippy for 161 packages, and formatting for 257
changed Rust files. The pre-existing ignored geometry component benchmark
is recorded separately. Package packets overlap the functional suites and
are not added as distinct bugs. Governance and GNU header comparisons are
retained with their exact transcripts and hashes.

[validation.json](validation.json) retains commands, results, source guards,
profile choices and scope boundaries. [functional-logs.tar.gz](functional-logs.tar.gz)
contains transcripts, the plan, explicit artifact map, executed runner and
small supplemental proofs; [functional-evidence.json](functional-evidence.json)
records every file hash.

This functional supplement makes **no merged performance acceptance claim**.
Historical f1 performance receipts apply to their own source. Any measured
acceptance for this merged revision belongs in a separate qualified report.

The separate 38-control performance run on this source was **rejected** for
two COMMON byte-equality controls and the native-archive instruction budget.
This remains a passed functional checkpoint; the joint final qualification
awaits minimal repairs and a new frozen source.
