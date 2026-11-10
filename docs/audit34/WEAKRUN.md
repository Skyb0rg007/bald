# Audit 34 — weak-symbol semantics at run time (WEAKRUN)

Round 15 strict criteria (Round 10 rules): only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed. Every observed value is printed and
compared individually (one line per reference form and module).

Method: C programs run on x86-64 (native), i386, AArch64, ARM (hard-float),
RISC-V 64, ppc64le, ppc64 ELFv1, ppc32 (secure PLT), s390x, LoongArch64 and
sparc64 under qemu-user with Ubuntu glibc 2.39 cross sysroots; each case
linked by GNU ld 2.44 (Ubuntu cross builds 2.44-3ubuntu1.3), LLD 23.1.1
(where it supports the target), and bald as `ld` and `ld.lld`; each bald
personality's output lines are compared with its reference.

Tests: `crates/bald/tests/audit34_weakrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-WEAKRUN-01 | GNU mode, position-dependent ARM / ppc32 / s390x / sparc64 executable: a data word naming an undefined weak function that is in `.dynsym` (`int (*dp)(void) = wf;`, `wf` also called) gets a symbolic `R_ARM_ABS32` / `R_PPC_ADDR32` / `R_390_64` / `R_SPARC_64` record; GNU ld 2.44 writes 0 with no record (only ppc64 keeps one). With a library defining `wf` at run time (`LD_PRELOAD`, a newer library) bald's program sees `dp` set while the code's `&wf` is 0 (`dp != wf`, calls through `dp`); GNU's sees null in both | A | `crates/bald-reloc-scan/src/lib.rs` `nopie_weak_words` (ppc64's rule applied to every non-x86/RISC-V/LoongArch/AArch64 GNU target) | `a34_weakrun_01_gnu_nopie_data_word_naming_an_undefined_weak_gets_no_dynamic_record` | failing |
