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
| A34-BERUN-01 | ld.lld-mode `-r` of 256 or more merge sections in which two identically filled ones have different names (GCC `-fdata-sections` per-function `.rodata.<fn>.str1.1`, here the 12,000-function ppc64 and s390x programs; target independent, reproduced on x86-64) panics `assertion left == right` in `finish_merge_dedup` (`sec_out[si] == sec_out[rep]`); LLD 23.1.1, GNU ld 2.44 and bald's GNU mode link it | B | crash (debug-build internal-invariant panic) | crates/bald-layout-bin-merge-scan/src/lib.rs whole-section dedup (`WholeKey.name` is `output_name(..)`, not the `-r` output section) | `a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections` | fixed (`3c817515d0`) |

Notes: A34-BERUN-01 blocked every ld.lld-mode `-r` run of the
`-fdata-sections` programs (ppc64, s390x, aarch64_be, armeb, sh4eb; the
ELFv2 run built without `-fdata-sections` links). GNU mode and ld.lld mode
without `-fdata-sections` relink their `-r` outputs correctly. Not repaired:
the right key (the `-r` output section rather than `output_name`) belongs
with the merge owners, and the whole-linker test cannot be verified from a
worktree.

## Seen, not counted

- GNU-mode m68k link of a 70,000-function object (clang's default 68000
  code, `R_68K_PLT16` to `__muldi3` from every function, so every call is
  out of range): bald reports the overflow as GNU ld 2.44 does, but takes
  283 s with the default link cache against 2.7 s with `BALD_CACHE=0`
  (GNU ld: under 1 s). Only the failing link is slow: a valid
  70,000-function m68k link takes 1.2 s with the cache. The references
  reject this input too, so it does not meet category B.
- Reference defects: LLD 23.1.1 ppc32 PIEs (glibc `Scrt1.o`, clang code) and
  LLD-relinked armeb BE8 `-r` outputs segfault; LLD's s390x `--hash-style=sysv`
  libraries crash the loader (4-byte `.hash` words); GNU ld 2.44 refuses
  relinking its own `-r --be8` output ("already in final BE8 format").
- Layout-only: GNU-mode ppc64 ELFv1 outputs have no `.foo` dot-symbols in
  `.symtab` (addr2line `-f` names the descriptor symbol; the line
  information is the same); a ppc32 `--compress-debug-sections=zlib` output
  leaves one small debug section uncompressed where GNU ld compresses it.
- qemu-sparc64 maps 8 KiB pages, so `-z max-page-size=4096` sparc64
  programs fail to load under qemu for GNU ld 2.44 and bald alike.
- A34-DYNRUNARCH-05 did not reproduce: it needs a single ppc64 object
  whose symbol or relocation table is 1 MiB or more, and these programs'
  ppc64 objects were smaller. The 70,000-section s390x, sparc64, ppc32 and
  m68k objects (1.6 MiB symbol tables, `SHN_XINDEX`) take the
  non-ppc64 path, which does not shrink its arena allocation after the swap
  and linked cleanly every time.

## Areas checked and clean

All targets were run under qemu-user and compared with GNU ld 2.44 (and
with LLD 23.1.1 where LLD supports the target). Every bald link was
repeated 2-4 times; the outputs were byte-identical every time and gave the
same results.

- ppc64 ELFv1 (GCC 13, glibc): 12,000 functions + 1,000-member archive,
  non-PIE, `--gc-sections`, PIE, `-z pack-relative-relocs`, `-static`,
  `--icf=all`, shared library + executable, `-r` relinked by GNU ld;
  `-g -gdwarf-5 -gz` gdb transcripts (non-PIE, GC, shared, `-r`, `-r`
  relinked by GNU) identical to GNU ld's; C++ library throwing
  `std::out_of_range` into a PIE or non-PIE executable, constructor
  priorities, static-object destructors, exported TLS, template statics.
- s390x (GCC 13, glibc): the same matrix with `-O2 -g -gdwarf-5 -gz`
  (4,000 functions, 300-member archive), and gdb transcripts; sysv/gnu/both
  hash styles for libraries; `-z pack-relative-relocs` +
  `--compress-debug-sections=zlib` (`llvm-dwarfdump --verify` clean);
  full and thin LTO.
- sparc64 and ppc32 (clang, glibc): RELR + compressed debug output, full and
  thin LTO, and an option sweep (`--emit-relocs`, `--build-id`, `-z now`,
  `-z norelro`, `--hash-style=sysv`, `-z [no]separate-code`,
  `--sort-section=name`, `--gc-sections`, `--no-rosegment`), non-PIE and
  PIE; ppc64 ELFv1 full and thin LTO.
- 70,000-section big-endian objects (s390x, sparc64, ppc32): non-PIE and
  PIE, `-r` by both personalities relinked by GNU ld and by bald.
- Freestanding static and static-PIE runs (`--gc-sections`, `--icf=all`,
  `-r` and `-r` relinked by GNU ld): ppc64 ELFv2 big-endian (GCC 13
  `-mabi=elfv2`), aarch64_be (GCC 13 `-mbig-endian`), armeb BE8 (GCC 13 and
  clang, ARM and Thumb-2), sh4eb (GCC 13 `-mb`, plus `-g -gdwarf-5 -gz`
  gdb transcripts identical to GNU ld's); each with 3,000-5,000 functions,
  300-500-member archives and 1.1 MiB arrays.

All 1 counted findings above were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. The [remaining Round13 report](remaining13-2026-11-10/README.md) records failing baseline reproduction, passing debug and optimized regressions, compatibility boundaries, and all 43 strict performance controls.
