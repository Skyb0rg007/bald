# Audit 34 — PPC64 (ppc64le ELFv2, big-endian ELFv1 and ELFv2)

Method: GCC 13 cross compilers (Ubuntu `gcc-13-powerpc64{,le}-linux-gnu`
with the glibc 2.39 / libstdc++ cross sysroots) building C and C++ programs
(shared libraries, PIE, non-PIE, static; exceptions across a DSO, TLS in
every model, IFUNC, threads, `-mcmodel=medium/large`, `-mlongcall`,
`-fno-plt`, `-mcpu=power10` pcrel, `--gc-sections`, `--icf=all`, `-r`
round trips, 40 MiB range thunks, 33,000 lazy PLT entries), linked by GNU ld
2.44 cross (`GNUDEFAULT/b244`), LLD 23 and bald in both personalities, run
under `qemu-ppc64le`/`qemu-ppc64` (`QEMU_CPU=power10` for pcrel); plus
hand-written relocation, TLS and call-stub objects compared byte for byte
under a fixed linker script.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-PPC64-01 | `R_PPC64_{REL,ADDR}14_BR{,N}TAKEN` on a branch-always (`bc 20,...`, BO `1z1zz`) sets/clears the `t` bit (BO `10101`, an invalid form); GNU ld 2.44 leaves it as assembled, LLD 23 never touches BO | wrong-output (low) | `crates/bald-elf-ppc64/src/field.rs` `branch14` | `crates/bald-elf-ppc64/tests/audit34_ppc64.rs::a34_ppc64_01_branch_hints_leave_branch_always_alone` | fixed |
| A34-PPC64-02 | ELFv2 executable's undefined `.symtab` entry drops the library definition's local-entry `st_other` bits (both personalities); GNU ld 2.44 and LLD 23 keep them (A34-ARCHDYN-05 fixed `.dynsym` only) | wrong-output (low, metadata) | `.symtab` record for undefined globals (visibility only) | `crates/bald/tests/audit34_ppc64.rs::a34_ppc64_02_undefined_symtab_entries_keep_the_library_local_entry_bits` | failing |
| A34-PPC64-03 | GNU mode `-shared`/`-pie` (ELFv1 and ELFv2): absolute `@ha/@l/@higher/@highest` halves in text (and `.long`/`.short` data words: `R_PPC64_ADDR32`/`ADDR16`) are refused; GNU ld 2.44 writes `R_PPC64_ADDR16_*`/`ADDR32`/`UADDR32` dynamic relocations (with `DT_TEXTREL` for text) (LLD 23 refuses, so ld.lld mode is right) | rejection | `crates/bald-reloc-scan-ppc64/src/lib.rs` `scan` (`address_form` arm, `pic && moves()` refusal) | `crates/bald/tests/audit34_ppc64.rs::a34_ppc64_03_gnu_mode_pic_absolute_halves_become_text_relocations` | failing |
| A34-PPC64-04 | ELFv1 non-PIE (both personalities): a local IFUNC whose address is taken TOC-relatively (clang's `addis/addi f@toc`) and in a data word gets two different addresses (`.igot` descriptor vs the word's `R_PPC64_IRELATIVE` result), so `f == ptr` is false at run time (qemu-ppc64 + glibc 2.39; bald's `-static` link keeps them equal; PIE and `-shared` with a hidden IFUNC likewise); GNU ld 2.44 refuses the non-PIE link (and miscalls in PIE/`-shared`) | wrong-output (run time) | `bald-output-dyn-relocs/src/lib.rs` (non-PIE IFUNC words use `r_irelative`) with `bald-reloc-scan-ppc64` accepting TOC-relative IFUNC references | `crates/bald/tests/audit34_ppc64.rs::a34_ppc64_04_elfv1_ifunc_toc_relative_address_matches_data_pointers` | failing |
