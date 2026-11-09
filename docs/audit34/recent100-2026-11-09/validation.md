# Post-merge functional preservation

Frozen source: `15e53a1287db8943203a0333402ac1974db674c8`. Optimized linker SHA-256:
`22dcc179757322cdb555d2b3a32dcd65840c1c0982696b1ba6a5070b59804f16`. Debug linker SHA-256:
`e285fa6afcea0c0d5c3ba50c021ea9bc69b5db352257133c20fb0a8db8ff72a9`.

This run **passes**. It supplements the [historical f1 qualification](historical-f1e59/validation.md),
which remains unchanged.

The [publication check](integration/publication.json) confirms that the later
upstream merge adds only tests and documentation. All 237 qualified production
paths and their contents remain unchanged.

| Packet | Passed | Failed |
|---|---:|---:|
| Selected 100 | 100 | 0 |
| Additional incoming methods | 35 | 0 |
| Prior 36 suites | 36 | 0 |
| FIXREGRESS6 checks | 5 | 0 |
| Runtime/header neighbours | 5 | 0 |
| Selected 100 repeat (95 debug CLI; 5 static tests) | 100 | 0 |

The union contains 135 distinct methods: the selected100 plus 35 additional
incoming methods. The incoming campaign overlaps the selected100 in 64
methods. Repeated coverage and neighbour completions do not enlarge the
selected repair count. The prior packet retains
**395 of 395 frozen methods** and passes
395 current methods in total; extra methods are listed separately.

CLI cases use the exact optimized candidate, with PANICHUNT using the exact
debug candidate. The selected repeat uses that debug CLI for 95 methods;
its five PE resource methods repeat the explicit static package artifact.
Package-level tests use their explicit fresh artifacts.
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

An initial attempt lacked the pinned LLVM tools and was rejected for
missing executables and skip notices. The complete unchanged packet was
replayed with the pinned LLVM 18 environment, explicit GNU ld 2.44 and
the QEMU wrapper. Only replay results contribute to accepted counts;
all rejected raw logs and source guards remain archived under
`history/environment-rejected/`. No environment failure is attributed
to the production source.

The attached source-specific check receipt records
225 passing package unit methods across 167 packages, strict
all-targets Clippy for 167 packages, and formatting for 283
changed Rust files. The pre-existing ignored geometry component benchmark
is recorded separately. Package packets overlap the functional suites and
are not added as distinct bugs. Governance and GNU header comparisons are
retained with their exact transcripts and hashes.

Fresh final supplements also pass 27 conservative TLS bounds cases (15
GOT and nine eligible text-byte oracles), 37 i386 cases, 29 protected-alias
architecture checks plus six alias-choice checks, and 52 x86-64 paired
DTPOFF/TLSLD checks, including 22 real TLSLD runtime executions. Existing
reference limitations remain explicit in the receipts. The six late-main
preservation methods, three archive byte comparisons across one and four
threads, the static-version negative check, and the stripped-init-array
regression are retained separately; overlapping packets do not enlarge the
selected repair count. No claim covers all later audit findings.

[validation.json](validation.json) retains commands, results, source guards,
profile choices and scope boundaries. GNU ld 2.44 is required before the
run begins; no reference-unavailable short-circuit qualifies as passing.
[functional-logs.tar.gz](functional-logs.tar.gz)
contains transcripts, the plan, explicit artifact map, executed runner and
small supplemental proofs; [functional-evidence.json](functional-evidence.json)
records every file hash.

Separate [performance qualification](performance.md) accepts all 38
controls for this same frozen source: 228 instrumented links, maximum paired
median instruction increase 0.984469%, below the strict 1% limit. Historical
f1 and rejected checkpoints retain their own source boundaries.
