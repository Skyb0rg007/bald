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
| A34-DYNRUNARCH-01 | GNU mode ppc64le `-shared -Bsymbolic-functions` / `--dynamic-list-data`: GCC `-fno-plt` inline-PLT calls (`R_PPC64_PLT16_HA`/`PLT16_LO_DS`/`PLTSEQ`/`PLTCALL`) to the library's own exported IFUNC get a local `R_PPC64_IRELATIVE` slot; GNU ld 2.44 writes a symbolic `R_PPC64_JMP_SLOT` (as bald does for `bl f`), so another library's `f` interposes it (program prints `12` with GNU ld 2.44, `22` with bald) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` + `GF_INTERPOSABLE` handling in crates/bald-layout-dyn-scan/src/lib.rs `scan_pre` | `a34_dynrunarch_01_ppc64le_bsymbolic_functions_inline_plt_ifunc_call_stays_preemptible` | failing |
| A34-DYNRUNARCH-02 | GNU mode ppc64 ELFv1 `-shared -Bsymbolic-functions` / `--dynamic-list-data`: a data word naming the library's exported IFUNC that is also called gets a symbolic `R_PPC64_ADDR64 f`; GNU ld 2.44 binds the word locally (`R_PPC64_IRELATIVE`) and only the call's `JMP_SLOT` stays symbolic (as bald does on ELFv2), so the word reaches another library's `f` (`11` vs GNU's `12`; different `&f` answers in the randomized runs) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` (PLT-call exemption only for ARM and ELFv2) | `a34_dynrunarch_02_ppc64_elfv1_bsymbolic_functions_ifunc_data_word_binds_locally` | failing |
| A34-DYNRUNARCH-03 | GNU mode LoongArch64 `-shared -Bsymbolic-functions` / `--dynamic-list-data`: GOT-slot (GCC `-fno-plt`) and data-word references to the library's own exported IFUNC are bound to a local `.iplt` entry (`R_LARCH_RELATIVE` + `R_LARCH_IRELATIVE`); GNU ld 2.44 and LLD 23 keep symbolic `R_LARCH_64 f`, so another library's `f` interposes them (`11` with GNU ld 2.44/LLD 23, `22` with bald) | A | wrong-output (run time: wrong function bound) | crates/bald-layout-dyn-common/src/binding.rs `preemptible_export_general` (IFUNC exemption only for `EM_S390`) via crates/bald-layout-dyn-scan/src/ifunc_binding.rs `local_ifuncs` | `a34_dynrunarch_03_loongarch_bsymbolic_functions_got_ifunc_stays_preemptible` | failing |
| A34-DYNRUNARCH-04 | GNU mode sparc64 and LoongArch64 `-shared`: the GOT slot of the library's protected IFUNC (sparc `%got22`/`%got10` or GCC's `%gdop` loads; LoongArch `%got_pc_hi20`/`%got_pc_lo12`) gets no dynamic relocation, so it holds the unrelocated link-time `.iplt` address (`0x700` / `0x5f0`); GNU ld 2.44 writes `R_SPARC_GLOB_DAT g` / `R_LARCH_64 g`. Calling `&g` from the library segfaults (GNU ld 2.44: prints 7), and the library's `&g` differs from the executable's | A | wrong-output (run time: crash) | GNU-mode GOT-slot record selection for a non-preemptible exported IFUNC (crates/bald-layout-dyn-got / crates/bald-output-dyn-relocs; hidden and `-Bsymbolic` get `R_*_RELATIVE`, protected nothing) | `a34_dynrunarch_04_protected_ifunc_got_slot_is_relocated` | failing |
| A34-DYNRUNARCH-05 | Both modes: linking a big-endian ppc64 relocatable object with a section of 1 MiB or more together with other inputs parsed in parallel (e.g. GCC's `gcc -shared` of a 40,000-function ELFv1 object, which adds `-lgcc`) panics `shrink_last: not the latest allocation` in 1 of 2-4 links (nearly every link with a 1,000-member archive); GNU ld 2.44 links it. `bald_input_be64::transcode` shrinks its arena allocation after `swap_image`, whose rayon `par_chunks_mut` lets the worker run other inputs' transcodes that allocate from the same thread arena | B | crash (panic) | crates/bald-input-be64/src/lib.rs `transcode` (with crates/bald-elf-byteorder `swap_records`/`swap_words`, crates/bald-arena-core `shrink_last`) | `a34_dynrunarch_05_big_endian_ppc64_transcode_survives_parallel_swap` | failing |
