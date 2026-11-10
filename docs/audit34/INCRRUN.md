# Audit 34 (round 17) — INCRRUN: run-time differential of incremental relinks

Current repair status (2026-11-10): all six findings below are fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4`; see the [repair and verification report](open18-2026-11-10/README.md). The original audit observations and counts below describe their stated baseline. INCRRUN-03 retains its original loop case and adds deterministic code growth that exposes the reported boundary defect with the installed compiler.

Round 17 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Each relink of an edit sequence was run and compared, value by
value (every printed value and the exit status or signal), with a cold link
of the same objects and flags (`--incremental` with `BALD_CACHE=0`). In-place
patches were also compared byte for byte with that cold link.

Every test is in `crates/bald/tests/audit34_incrrun.rs`, runs both programs,
and fails on `/home/user/bald/target/debug/bald` built from `bb60f0066a`.

| ID | Cat | Title | Severity | File:function | Test | Status |
|----|-----|-------|----------|---------------|------|--------|
| A34-INCRRUN-01 | A | Non-PIE re-placing patch: a changed object newly defines a name an unchanged object references weakly; the unchanged code keeps its binding to 0 (`hook ? hook() : -1` gives -1, cold link calls `hook`) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` | `a34_incrrun_01_newly_defined_weak_undefined_name_rebinds_unchanged_code` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-INCRRUN-02 | A | Non-PIE `--export-dynamic`: an edit that drops an IFUNC is re-placed; the patch frees the resolver's code (`int3`) but keeps the `R_X86_64_IRELATIVE` naming it and the `.dynsym` entry. The program dies with SIGTRAP in ld.so | crash | `bald-elf-replace-old/src/lib.rs`:`from_cache` (canonical-PLT IFUNC left out of `Old::globals`), checks in `bald-elf-replace-relink/src/complete.rs` | `a34_incrrun_02_dropping_an_exported_ifunc_keeps_its_irelative_on_freed_code` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-INCRRUN-03 | A | An unchanged object reading `__etext` is not treated as a bound-symbol reader; a re-placing patch moves code above it (`etext`/`_etext` decline correctly) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` (bounds list lacks `__etext`) | `a34_incrrun_03_unchanged_reader_of_dunder_etext_sees_moved_code_outside_text` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-INCRRUN-04 | A | After a re-placing patch moves a function to another object (keeping its address), a later patch of either object frees the per-object old range it records, which holds the other object's live code, and fills it with `int3`: calls into it trap (donor and receiver variants) | crash | `bald-elf-replace-plan/src/lib.rs`:`plan` (`freed`), written by `bald-elf-replace/src/apply.rs`:`apply` | `a34_incrrun_04_repatching_an_object_traps_a_function_an_earlier_patch_moved_out_of_it` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-INCRRUN-05 | A | A changed object newly defines a name that a linked shared library also defines; the re-placing patch does not export it, so the library's calls are not interposed (cold link, GNU ld and ld.lld export it) | wrong-output | `bald-elf-replace-relink/src/complete.rs`:`transitions` (only `dsos.undefined` checked; new names skipped in the `dsos.defined` loop) | `a34_incrrun_05_new_definition_of_a_library_defined_name_does_not_interpose` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-INCRRUN-06 | A | A changed object drops its hidden undefined reference to a name that a shared library defines; the name becomes default but the re-placing patch does not export it (no interposition) | wrong-output | `bald-elf-replace-imports/src/lib.rs`:`Visibility::prove` (`eeecf5f0e6`) | `a34_incrrun_06_dropping_a_hidden_reference_does_not_export_a_library_defined_name` | fixed ([verification](open18-2026-11-10/README.md)) |

**Result: 6 distinct strict-criteria bugs, all category A (4 wrong-output,
2 crash), none fixed.** All six are in the ELF x86-64 re-placing patch
(`bald-elf-replace*`). Mach-O, PE, Wasm and the ELF in-place patch on
x86-64, AArch64 and RISC-V showed no divergence.

Notes per bug:

* 01 is GNU-personality only: in ld.lld mode bald puts the weak undefined
  name in `.dynsym`, and the patch declines ("hook is bound in unchanged
  code"). A hidden weak undefined reference in a non-PIE link fails the same
  way. PIE and static-PIE links decline.
* 02 needs a canonical PLT address for the IFUNC (non-PIE with the IFUNC
  exported). Without `--export-dynamic` the patch declines.
* 04 was found by the random differential six times (seeds 1064, 20084,
  20111, 20119, 3230, 3249), every time after a function moved between
  objects. The test has both the donor-re-patched and the
  receiver-re-patched sequences; they are one root cause (the per-object
  old ranges `plan` frees).
* 05 also reproduces in ld.lld mode (`clang -fuse-ld=lld`). 06 is the same omission in the separate check that
  `eeecf5f0e6` added for hidden references that go.

## Method and coverage

Oracle: each relink's program was run and every printed value, the exit
status and any signal compared with a cold link of the same object files
and flags (`--incremental`, `BALD_CACHE=0`; the cold output has the same
file name where the format embeds it). In-place patches (`patch-link`) were
also compared byte for byte; none differed. Which path each relink took was
read from `--stats` (`patch-link`, `replace-link`, `null-link`, or the
decline reason).

* **ELF x86-64, GNU personality, native.** A random generator of
  2–5-object C programs (global, static and weak functions, initialized,
  zero-filled and read-only data, strings, TLS arrays, constructors with
  and without priorities, function and data pointers compared across
  objects, cross-object reads of data and TLS, data/BSS bound checks) and
  edit sequences of 3–10 steps (constants, body growth, symbols added and
  removed, moved between objects, data sizes, reverts to earlier states).
  Flags: `-O0/-O1/-O2`, `-fPIE/-fno-pie`, `-ffunction-sections
  -fdata-sections --gc-sections`, `-no-pie`, `-pie`, `-static-pie`,
  `-static`, `-z now`, `-z pack-relative-relocs`, `-rdynamic`,
  `--dynamic-list-data`. About 1,400 sequences and 7,000 relinks; about
  1,000 were re-placing patches and 700 in-place patches. A second run restricted to code-only items maximised
  chains of re-placing patches; a third excluded moves once 04 was known.
* **Targeted ELF scenarios** (GNU personality; some repeated in ld.lld
  mode): every linker-defined bound an object can read (`__data_start`,
  `_edata`/`edata`, `__bss_start`, `_end`/`end`, `etext`/`_etext`/`__etext`,
  `__executable_start`, `__ehdr_start`, `__start_X`/`__stop_X`,
  `__init_array_*`, `_GLOBAL_OFFSET_TABLE_` with `-mcmodel=large`) read by
  changed and by unchanged objects; constructors added, removed and
  reprioritised; weak/strong overrides in both command-line orders, weak
  data, COMMON; weak undefined names newly defined; IFUNCs added and
  removed; TLS added, grown and accessed in every model; C++ exceptions,
  vtables, COMDAT inline and template functions owned by the edited object;
  `--gc-sections` pulling dropped unchanged sections that throw; archive
  members newly pulled (constructor, TLS, `__ehdr_start`, large data,
  `_end`); shared libraries that define, call or weakly reference names the
  edit defines; hidden references added and dropped; dynamic lists and
  `--export-dynamic-symbol` globs; rustc-style codegen-unit swaps
  (`*.rcgu.o`); imports taken by address; same-size inputs with restored
  mtimes; forked (default) links run immediately after returning; gdb
  breakpoints, backtraces and locals after re-placing; `strip` of
  re-placed outputs.
* **ELF AArch64 and RISC-V** (qemu-user with the Ubuntu cross sysroots): 250
  random sequences. Only in-place patches apply there ("only x86-64 images
  are re-placed"); all were byte-identical and ran identically.
  (`-static-pie` on RISC-V is unavailable: no `rcrt1.o` in the sysroot.)
* **ELF `-shared`** (in-place patches only; outputs loaded by an executable
  linked against them, `-Bsymbolic`, `-z defs`, `-z now`, `--gc-sections`):
  250 random sequences.
* **Mach-O** (arm64 and x86-64, semantic comparison with the MACHOSEM
  evaluator plus disassembly of every function entry): function moves with
  donor and receiver re-patched, weak imports (`-U`) newly defined,
  `section$start`/`section$end` readers, `-dead_strip`, `-dylib`. All
  patched results matched the cold link.
* **PE** (wine 9.0): lld-link personality, clang `x86_64-pc-windows-msvc`
  objects with a hand-written TLS directory, `/incremental` with and
  without `/opt:noref` and `/debug`: function moves (both variants), weak
  externals overridden and restored, data growth, TLS added. MinGW (GNU
  personality, `-m i386pep`, MinGW CRT and libraries): 80 random sequences
  with in-place patches compared byte for byte and run. No divergence.
* **Wasm** (node 22): 250 random sequences (`--export-all`,
  `--gc-sections`, `--export-dynamic`); 148 in-place patches, all
  byte-identical, every export called and compared.

## Seen, not counted

* Neighbour of A34-FIXREGRESS13-01 on the same code path, not refiled: a
  *changed* object that reads `etext` (or `_etext`/`__etext`) is re-placed
  even though the patch moves its code above `etext`. Repro: `-pie`, an
  object whose static function `g` is compared with
  `[__executable_start, etext)`; grow `g` and relink: `replace-link`, and the
  program prints `in-text=0` where the cold link prints 1. The round-16
  repair's check (`bald-elf-replace-plan/src/bounds.rs` `data_bound`, used
  by `resolve.rs` `symbol_target`) covers only the data bounds.
* `-static` (non-PIE) ELF links never re-place ("the image has no unwind
  tables for re-placement"); MinGW links never re-place. Missed
  optimisations only.
