# Audit 34 — multi-library loader semantics on the other glibc targets (DYNRUNARCH)

Round 12, Round 10 strict criteria (only run-time divergences, linker
crashes, output a real consumer rejects, or refused valid links are filed).

Method: the LOADERSEM matrix, repeated on ARM (armhf), i386, RISC-V 64,
ppc64le, ppc64 (ELFv1), s390x, LoongArch64, sparc64, m68k and SH-4. Programs
are compiled by the Ubuntu GCC 13 cross compilers (GCC 14 for LoongArch64)
with glibc 2.39 / libstdc++ cross sysroots, linked through `gcc -B` by
GNU ld 2.44 (Ubuntu cross binutils), LLD 23.1.1 (where it supports the
target) and bald in both personalities, and run under qemu-user
(`qemu-<arch>-static -L <sysroot>`); bald's GNU mode is compared with
GNU ld 2.44 and its ld.lld mode with LLD 23 (with GNU ld 2.44 where LLD
cannot link the target). Each matrix runs as PIE and non-PIE, `-z lazy` and
`-z now`, and with/without `LD_BIND_NOW=1`.

Tests: `crates/bald/tests/audit34_dynrunarch.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-DYNRUNARCH-01 | GNU mode ppc64le `-shared -Bsymbolic-functions` / `--dynamic-list-data`: GCC `-fno-plt` inline-PLT calls (`R_PPC64_PLT16_HA`/`PLT16_LO_DS`/`PLTSEQ`/`PLTCALL`) to the library's own exported IFUNC get a local `R_PPC64_IRELATIVE` slot; GNU ld 2.44 writes a symbolic `R_PPC64_JMP_SLOT` (as bald does for `bl f`), so another library's `f` interposes it (program prints `12` with GNU ld 2.44, `22` with bald) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` + `GF_INTERPOSABLE` handling in crates/bald-layout-dyn-scan/src/lib.rs `scan_pre` | `a34_dynrunarch_01_ppc64le_bsymbolic_functions_inline_plt_ifunc_call_stays_preemptible` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-DYNRUNARCH-02 | GNU mode ppc64 ELFv1 `-shared -Bsymbolic-functions` / `--dynamic-list-data`: a data word naming the library's exported IFUNC that is also called gets a symbolic `R_PPC64_ADDR64 f`; GNU ld 2.44 binds the word locally (`R_PPC64_IRELATIVE`) and only the call's `JMP_SLOT` stays symbolic (as bald does on ELFv2), so the word reaches another library's `f` (`11` vs GNU's `12`; different `&f` answers in the randomized runs) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` (PLT-call exemption only for ARM and ELFv2) | `a34_dynrunarch_02_ppc64_elfv1_bsymbolic_functions_ifunc_data_word_binds_locally` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-DYNRUNARCH-03 | GNU mode LoongArch64 `-shared -Bsymbolic-functions` / `--dynamic-list-data`: GOT-slot (GCC `-fno-plt`) and data-word references to the library's own exported IFUNC are bound to a local `.iplt` entry (`R_LARCH_RELATIVE` + `R_LARCH_IRELATIVE`); GNU ld 2.44 and LLD 23 keep symbolic `R_LARCH_64 f`, so another library's `f` interposes them (`11` with GNU ld 2.44/LLD 23, `22` with bald) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-common/src/binding.rs `preemptible_export_general` (IFUNC exemption only for `EM_S390`) via crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` | `a34_dynrunarch_03_loongarch_bsymbolic_functions_got_ifunc_stays_preemptible` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-DYNRUNARCH-04 | GNU mode sparc64 and LoongArch64 `-shared`: the GOT slot of the library's protected IFUNC (sparc `%got22`/`%got10` or GCC's `%gdop` loads; LoongArch `%got_pc_hi20`/`%got_pc_lo12`) gets no dynamic relocation, so it holds the unrelocated link-time `.iplt` address (`0x700` / `0x5f0`); GNU ld 2.44 writes `R_SPARC_GLOB_DAT g` / `R_LARCH_64 g`. Calling `&g` from the library segfaults (GNU ld 2.44: prints 7), and the library's `&g` differs from the executable's | A | wrong-output (run time: crash) | GNU-mode GOT-slot record selection for a non-preemptible exported IFUNC (crates/bald-layout-dyn-got / crates/bald-output-dyn-relocs; hidden and `-Bsymbolic` get `R_*_RELATIVE`, protected nothing) | `a34_dynrunarch_04_protected_ifunc_got_slot_is_relocated` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-DYNRUNARCH-05 | Both modes: linking a big-endian ppc64 relocatable object with a section of 1 MiB or more together with other inputs parsed in parallel (e.g. GCC's `gcc -shared` of a 40,000-function ELFv1 object, which adds `-lgcc`) panics `shrink_last: not the latest allocation` in 1 of 2-4 links (nearly every link with a 1,000-member archive); GNU ld 2.44 links it. `bald_input_be64::transcode` shrinks its arena allocation after `swap_image`, whose rayon `par_chunks_mut` lets the worker run other inputs' transcodes that allocate from the same thread arena | B | crash (panic) | crates/bald-input-be64/src/lib.rs `transcode` (with crates/bald-elf-byteorder `swap_records`/`swap_words`, crates/bald-arena-core `shrink_last`) | `a34_dynrunarch_05_big_endian_ppc64_transcode_survives_parallel_swap` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Notes: A34-DYNRUNARCH-01 and -02 both sit in the GNU-mode IFUNC binding of
ppc64 libraries but need different repairs (01: the ELFv2 inline-PLT
relocations do not follow the `GF_INTERPOSABLE` call binding that
`R_PPC64_REL24` calls get; 02: ELFv1 lacks the ELFv2 exemption in
`local_ifuncs`). -03 is the LoongArch backend rule (GNU ld 2.44 keeps every
IFUNC reference symbolic, as bald already does for s390x). -04 reproduces
on sparc64 and LoongArch64 only (ARM, i386, s390x, ppc64/ppc64le, AArch64,
RISC-V and x86-64 relocate the slot). -05 is input-side and target
independent in principle, but only the ppc64 big-endian object path
shrinks its arena allocation after a parallel swap. Not repaired: the
whole-linker tests cannot be verified from a worktree, and -05's obvious
repair (return `&out[..len]` without `shrink_last`) belongs with the arena
owners.

## Seen, not counted

- GNU ld 2.44 defects where bald (both modes) gives the C-correct result:
  non-PIE cross-module address inequality of a weak-referenced or IFUNC
  function in GNU's executables (ARM, RISC-V, sparc64, LoongArch, ppc64,
  m68k, SH-4), GNU's LoongArch/m68k/SH-4 canonical PLT for a protected
  function (`prf-eq 0` with glibc's "may break pointer equality" warning),
  GNU ARM/s390x/LoongArch crashes (SIGILL, SIGSEGV) and LoongArch
  assertion failures (`elfnn-loongarch.c:2710`) with IFUNCs, GNU AArch64
  `-fno-plt` assertion failures.
- Known and not refiled: ARM/ppc64/m68k `-Bsymbolic-functions` thread-local
  binding (GNU binds exported TLS locally; TLSRUN "not filed"),
  LoongArch's equivalent (A34-TLSRUN-01), ARM IFUNCs bound like functions
  under `-Bsymbolic-functions` (bald's GNU mode matches GNU ld 2.44).
- LLD 23 defects: ppc64le segfaults with IFUNCs (bald's ld.lld mode runs),
  s390x non-PIE canonical PLT inequality, i386 protected IFUNC called from
  the executable (LLD prints 1, bald's ld.lld mode garbage: both enter a
  PIC `.iplt` stub with the caller's `%ebx`), LLD's refusal of ppc64
  `-fno-plt` (`R_PPC64_PLT16_HA`) and sparc64 GCC's `-relax`.
- ld.lld mode on targets LLD 23 does not support (m68k, SH-4, ppc64 ELFv1):
  differences from GNU ld 2.44 that follow LLD's rules (one copy for
  strong aliases, canonical PLT entries, no local binding of thread-locals
  under `-Bsymbolic-functions`).
- `-Bsymbolic` libraries combined with copy relocations or canonical PLT
  entries: which modules agree on `&f` differs between linkers, but no
  linker can keep pointer equality there.

## Areas checked and clean

Per target, PIE and non-PIE, `-z lazy` and `-z now`, with and without
`LD_BIND_NOW`, both personalities: every import called twice through the
PLT; `-z relro` (`.data.rel.ro` read-only per `/proc/self/maps`);
canonical PLT entries and function-pointer equality executable ↔ library
(data words and code); copy relocations with weak and strong aliases,
64-byte-aligned and odd-sized objects, writes seen by the library and a
second library; protected functions and data with and without
`LD_PRELOAD`; IFUNCs in executables and libraries (exported, static,
data-word and `-fno-plt` references, libraries whose only PLT entry is a
local IFUNC; A34-LOADERSEM-01 no longer reproduces); GD, TLS-descriptor
and IE thread-locals in `dlopen`ed libraries across threads;
`.preinit_array`/`.init_array`/`.fini_array`/constructor priorities and
destructor order across libraries, `atexit` and `dlclose`; `LD_PRELOAD`
interposition and `-Bsymbolic`; weak undefined functions and data
resolved by a later `--no-as-needed` library; `dlvsym` with
`VER_1`/`VER_2@@` and copied versioned data; C++ exceptions
(`std::runtime_error`, class, `int`) thrown from a library, inline
`static` locals shared across modules; 40,000-entry PLTs bound lazily and
eagerly (sparc64, ppc64, ppc64le, s390x, LoongArch64, ARM, m68k, SH-4).
Randomized runs: 40 seeds per target with the 3-library + `dlopen`
generator (random definitions, weak/protected/hidden, functions/data/
TLS/IFUNC, `-Bsymbolic*`, `-fno-plt`, link order, `LD_PRELOAD`, threads),
plus 30-40 IFUNC-free seeds on LoongArch64, sparc64, ppc64, m68k and SH-4;
no divergence beyond the items above.
