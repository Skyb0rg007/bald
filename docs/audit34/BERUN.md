# Audit 34 — run-time correctness on the big-endian targets (BERUN)

Round 13 strict criteria (only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed).

Method: generated C/C++ programs built by the Ubuntu GCC 13 cross
compilers (`gcc-13-<triple>` 13.3.0) against the glibc 2.39 cross sysroots,
linked through `gcc -B` by GNU ld 2.44 (Ubuntu cross binutils), LLD 23.1.1
(where it supports the target) and bald in both personalities, each bald
link repeated 3-4 times with the default thread count (outputs compared
byte for byte), and run under qemu-user. Program features: 12,000
`-ffunction-sections -fdata-sections` functions in 20 objects plus a
1,000-member archive, 1.1-1.2 MiB `.rodata`/`.data`/`.bss` arrays,
string literals and `.rodata.cst*` constants (merge sections), local-exec,
initial-exec and dynamic TLS with a second thread, C++ exceptions
(class, `std::runtime_error`, `int`) through deep recursion, function-pointer
tables. Output kinds: non-PIE, `--gc-sections`, PIE,
`-z pack-relative-relocs`, `-static`, `--icf=all --gc-sections`, shared
library (`--whole-archive`) plus executable, `-r` linked again by the same
linker and by GNU ld. Debug builds (`-g -gdwarf-5 -gz`) were also checked
with gdb-multiarch 15.1 against qemu's gdbstub (breakpoints, backtraces,
arguments, locals, globals, `finish` return values, line lookups; the
session transcript must match GNU ld's), binutils 2.44 `readelf -w`
and `addr2line`, and `llvm-dwarfdump --statistics`.

Tests: `crates/bald/tests/audit34_berun.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-BERUN-01 | ld.lld-mode `-r` of 256 or more merge sections in which two identically filled ones have different names (GCC `-fdata-sections` per-function `.rodata.<fn>.str1.1`, here the 12,000-function ppc64 and s390x programs; target independent, reproduced on x86-64) panics `assertion left == right` in `finish_merge_dedup` (`sec_out[si] == sec_out[rep]`); LLD 23.1.1, GNU ld 2.44 and bald's GNU mode link it | B | crash (debug-build internal-invariant panic) | crates/bald-layout-bin-merge-scan/src/lib.rs whole-section dedup (`WholeKey.name` is `output_name(..)`, not the `-r` output section) | `a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections` | failing |
