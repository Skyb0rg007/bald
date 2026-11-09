# Audit 34 — unusual compiler code-generation flags (CCFLAGS)

Round 10 strict criteria (run-time divergence, linker crash, broken output for
a real consumer, or a refused valid link). A small C/C++ corpus (exceptions,
TLS incl. `thread_local std::string`, local and exported IFUNCs, constructor
priorities, function-pointer tables, a shared library) was compiled with gcc
13.3 and clang 18 under unusual flags, linked by bald in both personalities
(`ld` via `gcc -B`, `ld.lld` via `-fuse-ld=lld -B` / `--ld-path`) as PIE,
non-PIE, static and against a shared library, each with and without
`--gc-sections` and `--icf=all`, and run (natively on x86-64, under
qemu-aarch64 for AArch64). References: GNU ld 2.42 (`/usr/bin/ld`; no 2.44
was available on the machine this round) and LLD 23.1.1.

Tests: `crates/bald/tests/audit34_ccflags.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-CCFLAGS-01 | Both modes: a dynamic executable with no ordinary PLT entries (gcc `-fno-plt`, clang `-mcmodel=large -no-pie`) that calls a local IFUNC through its GOT/`.igot` slot gets an `R_X86_64_NONE` record where the `R_X86_64_IRELATIVE` belongs, so the call jumps to the resolver and returns its result (prints `4198720`; GNU ld 2.42 and LLD 23 print `201`). ld.lld mode likewise loses the IRELATIVE for a data word naming the IFUNC. PIE, `-shared`, static and static-PIE links, and AArch64 non-PIE, are unaffected | A (run time) | wrong-output | `crates/bald-output-dyn-relocs/src/lib.rs` `write_ifunc_records` / `write_iplt` vs `crates/bald-layout-dyn-got/src/lib.rs` `IfuncRouting::new` (layout routes to `.rela.dyn` when there is no PLT; the writer emits there only for `irelative_in_rela_dyn` arches or loader-less static PIE) | `a34_ccflags_01_no_plt_dynamic_exe_keeps_local_ifunc_irelative` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |

Final verification on `15e53a1287db8943203a0333402ac1974db674c8`: CCFLAGS-01 and LOADERSEM-01 pass for the same IFUNC routing repair; this overlapping coverage does not enlarge the selected 100. [Evidence](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md).

## Areas checked and found consistent (run-time or consumer-tool oracle)

Each personality matched its own reference (GNU ld 2.42 / LLD 23) at run time
for: `-fpatchable-function-entry=N,M` (entries also checked to name every
kept function, with `--gc-sections`/`--icf=all`, C++ COMDAT inlines);
`-pg`, `-pg -mfentry -mrecord-mcount` (gprof reads `gmon.out`);
`-finstrument-functions`; clang `-fxray-instrument` (runtime patching,
`llvm-xray extract`/`account`); `-fstack-protector-all
-fstack-clash-protection`; gcc retpoline/return thunks
(`-mindirect-branch=thunk[-inline]`, `-mfunction-return`), clang
`-mretpoline`, `-mspeculative-load-hardening`, `-mlvi-cfi`, `-mharden-sls`;
`-fcf-protection=full` (and IBT/SHSTK property AND-ing with non-CET objects,
`-z force-ibt`, `-z shstk`); ASan (global, static and heap overflows reported
with correct variable names, with `-fdata-sections`/`--gc-sections`), UBSan,
TSan, MSan, safe-stack, kcfi, `-fsanitize=cfi` with `-flto`/ThinLTO,
`-fsanitize-coverage=trace-pc-guard,pc-table,inline-8bit-counters` (guard,
counter and PC tables sized as each reference GCs them) and libFuzzer;
`-fprofile-instr-generate -fcoverage-mapping` (llvm-profdata/llvm-cov,
executable plus shared library, `-z start-stop-gc`); `--coverage` (gcov);
`-fbasic-block-sections=all/labels` with C++ exceptions; `-gsplit-dwarf`
(DWARF 4/5), `-fdebug-types-section`, `-gz=zstd`, `--gdb-index` (gdb
breakpoints, backtraces, `ptype`, `info scope`); `-fstack-size-section`
(`llvm-readelf --stack-sizes`); `-mtls-dialect=gnu2`, `-ftls-model=*`,
`-mno-tls-direct-seg-refs`, TLS with `-mcmodel=medium/large` and `-fno-plt`,
dlopen'ed TLS libraries under `-z lazy`/`-z now`; `-fcommon` sized commons
(final, `-r`, `-r -d`); `-fno-plt`, `-fno-semantic-interposition`,
`-fvisibility=hidden -fvisibility-inlines-hidden`, `-mno-direct-extern-access`
and mixed `-fno-pic`/`-fPIE`/`-fPIC` objects with copy relocations; `-fexceptions`
C frames with `cleanup` unwound by C++ throws; `-fsplit-stack` (GNU mode as
GNU BFD; ld.lld mode refuses as documented); every flag set above re-linked
from a bald `-r` output by GNU ld and LLD; AArch64 under qemu
(`-mbranch-protection=standard` with BTI enforced by `qemu -cpu max`, also
`-z force-bti`/`-z pac-plt`; `-mcmodel=tiny`, `-mtls-size=12/24/32/48`,
`-mtls-dialect=trad`, `-fno-plt`, HWASan); RISC-V under qemu (`-mno-relax`,
`-msave-restore`, `-mcmodel=medlow`, `-fno-plt`, `-mno-explicit-relocs`).

## Not counted

- gcc `-mcmodel=medium -mlarge-data-threshold` with `-fcommon`: ld.lld mode
  treats `SHN_X86_64_LCOMMON` as LLD 23 does (ABS, no `.lbss` space) and the
  program faults exactly as LLD 23's does; GNU mode allocates `.lbss` like GNU
  ld. Matches the reference (see ELFIN).
- Several flag sets crash or fail with *both* references and run correctly
  with bald (clang/AArch64/RISC-V `-pg` or `-finstrument-functions` PIE where
  the instrumented IFUNC resolver runs before its PLT/GOT is bound; gcc
  `-mcmodel=large` with IFUNCs, which GNU ld 2.42 refuses and LLD 23
  miscompiles; LLD 23's `--gdb-index` losing `-fdebug-types-section` types).
  Not bugs under the strict criteria.
- ld.lld mode refuses `-ftls-model=local-dynamic` against an imported TLS
  symbol (as GNU ld does); LLD 23 links it and the program reads wrong values.
