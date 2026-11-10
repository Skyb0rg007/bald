# Audit 34 — EHRUN (C++ exceptions and unwinding at run time)

Repair status (2026-11-10): the round-15 findings below are repaired; see
[repair details and validation](round15-repairs.md). Table statuses describe
the discovery baseline. Earlier-round findings remain separately tracked.

Round 15 strict criteria (Round 10 rules): only (A) wrong run-time behaviour,
(B) linker crash, (C) output a real consumer rejects, (D) valid link refused.

Method: multi-file C++ programs (throw across files and through C frames,
catch by base class / `int` / `std::exception` / `...`, rethrow, destructor
order logged, `std::exception_ptr` across modules, `backtrace()`), and a
three-module variant (executable, shared library, `dlopen`ed library, throws
in both directions, callbacks, `typeid` comparison, throw from a signal
handler), linked by bald as `ld` and as `ld.lld` and by GNU ld 2.42 / LLD 23,
and run (natively or under qemu-user); every printed line compared with the
reference personality's run.

Tests: `crates/bald/tests/audit34_ehrun.rs` (need the `bald` binary and host `as`).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-EHRUN-01 | B | GNU-mode static (or non-PIE without `--eh-frame-hdr`) link with `SECTIONS { .eh_frame_hdr : { *(.eh_frame_hdr) } } INSERT AFTER .rodata;` and `.tdata` or `.data.rel.ro` fails "internal error: planned and emitted real program-header counts differ"; GNU ld 2.42 links it and it runs (exit 42). Hit by `g++ -static` programs whose script moves `.eh_frame`/`.eh_frame_hdr` | GNU-mode phnum planning for an empty INSERTed `.eh_frame_hdr` (counts a `PT_GNU_EH_FRAME` the writer does not emit; with `--eh-frame-hdr` the same link has one and works; an empty `.foo` statement in the same place links) (`crates/bald-layout-assign-sections/src/lib.rs`) vs `crates/bald-output-patch/src/lib.rs` | `audit34_ehrun.rs::a34_ehrun_01_gnu_static_insert_of_an_empty_eh_frame_hdr_links_and_runs` | failing |

Reference note: from 09:48 UTC the shared `target/reference-lld` binary was a
copy of bald; every ld.lld-mode conclusion drawn after that time (s390x
matrices, x86-64 IFUNC/LTO/script cases, AArch64/RISC-V `_Unwind_Backtrace`
counts) was re-run against the intact LLD 23.1.1 (`rust-lld`, llvm
1b9c0d5ff9). Earlier comparisons (x86-64, i386, AArch64, RISC-V, ARM,
ppc64le) ran before 09:48 against the real LLD.

## Clean under strict criteria

- x86-64 (gcc 13 / clang 18): `-O0..-O2`, `-ffunction-sections`, GCC hot/cold
  splitting, `-fPIC -fno-asynchronous-unwind-tables`; exe, PIE, non-PIE,
  static, static-PIE, `--gc-sections`, `--icf=all|safe` (GNU mode vs gold),
  `-z separate-code`, `--symbol-ordering-file`/`--section-ordering-file`
  (reversed, with `.cold` parts), GCC LTO and clang full/thin LTO, IFUNC
  functions that throw (direct and through pointers, static and PIE), and
  scripts that INSERT `.gcc_except_table`, `.eh_frame`, `.eh_frame_hdr`, hot
  and cold text, a 2 MiB-aligned code section, code before `.init` or after
  `.bss`. `-r` of the objects by each of the four linkers (plain, nested,
  `--gc-sections`) then final link by each. gdb `bt` from a breakpoint and
  from a terminate matched the references.
- Executable + shared library + `dlopen`ed library (x86-64, AArch64, RISC-V,
  ARM Thumb with clang and gcc objects, ppc64le, s390x): `-Bsymbolic`,
  `-Bsymbolic-functions`, version scripts hiding typeinfo (`_ZTI*`/`_ZTS*`) or
  everything but the API, `--gc-sections`, `-static-libstdc++
  -static-libgcc --exclude-libs,ALL`, `-z now`, `--hash-style=sysv`;
  rethrow of a captured exception across modules, throw from a signal handler.
- ARM EHABI (clang and gcc 13 objects, ARM and Thumb): static and dynamic,
  `--gc-sections`, scripts moving `.ARM.exidx`/`.ARM.extab` (GNU ld 2.42
  itself loses `__exidx_start` for a static INSERT of `.ARM.exidx`; bald
  runs), callers and throwers 144 MiB apart (veneers), `-r` pipelines.
- i386, ppc64le, s390x: the same single-program matrix and `-r` pipelines.

## Not counted

- AArch64/RISC-V static ld.lld mode: `_Unwind_Backtrace` reports one frame
  fewer than LLD 23 (LLD's output yields an extra `ip 0` frame after
  `_start`); bald matches GNU ld 2.42, and `_start` marks the return address
  undefined, so bald's walk is the ABI-correct one.
- s390x `-static-pie`: LLD 23's program crashes; bald's ld.lld mode runs like
  GNU ld.
- Reference failures shared by all linkers: `--no-eh-frame-hdr` (glibc finds
  no FDEs), LLD/GNU `-r --gc-sections` without roots for the catch paths,
  clang `-fbasic-block-sections=all` objects, throws through C without
  unwind tables on ARM.
- Not covered: ppc64 ELFv1, LoongArch, sparc64 (time).
