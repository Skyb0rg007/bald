# Audit 34 — RRUN (relocatable links whose results run wrong)

Round 13 strict criteria.

Method: random multi-file C programs (TLS, IFUNC, constructors with
priorities, `__start_`/`__stop_` sections, weak definitions overridden in
other files, weak undefined references, static locals, string literals in
merge sections, commons, large arrays, function-pointer tables, `-g`) and
C++ programs (exceptions across files, RTTI/`typeid`, vtables, COMDAT
templates and inline functions with static locals, `init_priority`,
`thread_local` with dynamic init), compiled per file with a random compiler
(GCC or clang) and flags (`-O0`..`-O2`/`-Os`, `-ffunction-sections`,
`-fdata-sections`, `-fcommon`, `-g`, x86-64 `-mcmodel=medium|large` and
`-mtls-dialect=gnu2`, AArch64 `-mbranch-protection=standard` and
`-mcmodel=large`, RISC-V `-mno-relax`, ARM `-mthumb`, LoongArch
`-mrelax`/`-mno-relax`, clang `-flto`/`-flto=thin` bitcode inputs, and
x86-64 instrumented builds: `-fprofile-instr-generate`, `-fsanitize=address`,
`-fsanitize=undefined`, `-fxray-instrument`, `-fpatchable-function-entry`,
`--coverage`). The objects were split randomly into groups, each group
partially linked (`-r`) by a random linker (bald GNU and ld.lld
personalities, GNU ld 2.42 and 2.44, LLD 23), sometimes nested (`-r` of `-r`
outputs, `-r` of a single `-r` output), with random options (`--gc-sections`
with full or minimal roots, `-x`, `-X`, `--discard-all`, `--discard-locals`,
`-d`, `--unique`, `--force-group-allocation`, small `-r` linker scripts,
`--emit-relocs`, `-S`/`--strip-debug`, inputs wrapped in regular or thin
archives under `--whole-archive`), then final-linked (exe, PIE, `-shared`
plus a PIE that uses it, static; sometimes `--gc-sections`) by a random
linker and run, and compared with a direct final link of the original
objects in the same order by the same final linker. Divergences were
attributed by replacing every bald link with its reference (GNU ld for the
GNU personality, LLD 23 for ld.lld) and keeping only those the reference
pipeline does not reproduce. For `-g` programs the line attributed to each
global function (llvm-addr2line) and x86-64 `gdb info scope` output were
compared too. Targets: x86-64 (native), i386, aarch64, riscv64, arm (C and
C++), ppc64le (C and C++), loongarch64, s390x under qemu-user with glibc
cross sysroots. Also: llvm-dwarfdump `--verify` of bald vs reference `-r`
outputs on all eight targets, and edit sequences against bald's `-r` relink
cache (cached `-r` vs `BALD_CACHE=0` `-r` of the edited inputs).

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-RRUN-01 | C | GNU-mode RISC-V `-r --gc-sections`: the local symbols of a collected input section move into a surviving same-named output section (e.g. two files' `static helper` in `.text.helper`), so the collected copy's `.debug_info`/`.debug_line` describe the surviving code; addr2line, symbolizers and gdb report the wrong source (`f1.c:3` for f0's `helper`; GNU ld 2.42/2.44 and LLD 23 give no line) | `crates/bald-output-rel-plan/src/lib.rs` `plan` (local-symbol loop: `survivors.find` without the COMDAT/linkonce `twin` guard the section-symbol path has) | `crates/bald/tests/audit34_rrun.rs::gnu_riscv_partial_gc_does_not_move_collected_locals_into_a_same_named_section` | fixed (`3c817515d0`) |

Notes:

- A34-RRUN-01: candidate repair (not applied: it could not be checked
  against a rebuilt binary in this round): in the `p.out_sec == DROPPED`
  branch of the local-symbol loop, `continue` unless the dropped section has
  `SHF_GROUP` or a `.gnu.linkonce.` name, as the section-symbol path below
  already does (`twin`); a local of a collected ordinary section then gets no
  output symbol and its debug relocations are neutralized, which is what the
  unique-name case already produces. Later fuzzing found it again through a
  weak definition collected in favour of a strong one in another file
  (`wk31` described as the weak copy's line); same root cause. The branch also serves `EM_LOONGARCH`;
  a LoongArch reproduction (clang 18 assembly through GNU as 2.44) did not
  show it because those objects reference the code through section
  symbols.

Clean under strict criteria (no bald-only run-time divergence): about 2,700
random `-r` pipelines across the eight targets (C on all, C++ on x86-64,
aarch64, riscv64, arm, ppc64le), 400 dwarfdump-verify comparisons, 40
relink-cache edit sequences (byte-identical cached and fresh `-r` outputs),
plus targeted programs with string-literal pieces referenced at offsets
(narrow, `u""`, `U""`, tail substrings) through merge-string `-r` in both
personalities on all targets, `-r` linker scripts defining section-relative
and absolute symbols, `.gnu.linkonce` duplicates, and ARM `MOVW`/`MOVT`
references across concatenated `.rodata`.

Not counted (reference defects, or the reference pipeline diverges the same
way): GNU ld 2.42/2.44 riscv64 `-r --gc-sections` keeps `.rela.eh_frame`
entries past the trimmed `.eh_frame` (bald and LLD refuse the object; GNU's
final link accepts it); LLD 23 `-r` (and bald's ld.lld personality, which
matches it) concatenating a GNU `-r` output whose `.eh_frame` size is 4 mod
8 pads with four zero bytes, which every consumer reads as a terminator
(GNU warns, LLD refuses, bald's final link drops the later FDEs and C++
exceptions then terminate; a bald GNU-mode `-r` output whose last FDE keeps its 8-byte padding, where GNU ld trims it to 4, hits the same LLD padding when LLD `-r` concatenates it with more objects, while the bald object itself runs correctly with every final linker); LLD 23 `-r --discard-all` and `-r` scripts that
merge `.text.*` COMDAT members break C++ EH in the reference too; LLVMgold
18 crashes on some `-r`/`-shared` bitcode links (GNU ld segfaults, bald
reports the isolated LTO session's failure); IFUNC pointer equality and
LTO weak-definition resolution differ between linkers but not between a
linker's direct and `-r` pipelines. CREL inputs were not testable (clang 18
has no `--crel`).

All 1 counted findings above were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. The [remaining Round13 report](remaining13-2026-11-10/README.md) records failing baseline reproduction, passing debug and optimized regressions, compatibility boundaries, and all 43 strict performance controls.
