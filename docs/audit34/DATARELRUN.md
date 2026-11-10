# Audit 34 — DATARELRUN (round 16 strict criteria)

Round 16 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of pointer-word tables (`.8byte`/`.4byte`/`.2byte`, aligned
and at odd addresses, addends 0, +4, -8, +0x100, +0x12340, +0x123456789,
-0x7ffffff0) placed in `.data`, `.data.rel.ro`, `.data.rel.ro.local`,
`.rodata` (text relocations under `-z notext`), `.tdata` (pointers inside the
TLS initialiser, checked in the main thread and a second thread), custom
writable/read-only sections, ICF-candidate `.rodata.*` sections and a COMDAT
group, naming globals (default/hidden/protected), local labels (section
symbols), `.bss`/NOBITS/COMMON objects, functions (called through the word),
IFUNCs (also in `.init_array`), `__start_`/`__stop_`, merged strings and
`.rodata.cst8` constants through global and section symbols, linker-defined
symbols (`_DYNAMIC`, `__ehdr_start`, `__init_array_*`, `__GNU_EH_FRAME_HDR`,
`_GLOBAL_OFFSET_TABLE_`, `etext`/`edata`/`end`, `__rela_iplt_*` ...; checked
against the loader's program headers and dynamic tags), `--defsym` and script
symbols (`ADDR`, `PROVIDE`, `PROVIDE_HIDDEN`, INSERTed section bounds),
absolute and undefined weak symbols, a shared library's data and functions
(copy relocations, canonical PLT entries) and TLS offsets (`@dtpoff`,
`@tpoff`, `@dtprel`, `@tprel`, `.dtpreldword`, `(tlsldo)`, `%r_tls_dtpoff`),
plus PC-relative words. Each word is compared at run time with the address of
its target taken by code (and dereferenced/called). Targets: x86-64, i386,
AArch64, ARM and Thumb, RISC-V 64, ppc64le, ppc64 ELFv1, ppc32, s390x,
LoongArch64, SPARC64, m68k, SH-4 (glibc 2.39 cross sysroots, qemu-user).
Outputs: exe, PIE, static, static PIE, shared library. Variants: base,
`-z pack-relative-relocs`, `-r` then final link (same linker, reference `-r`
then bald, bald `-r` then reference), `--gc-sections` (also with
`-ffunction-sections -fdata-sections`), `-z nocombreloc`,
`--apply-dynamic-relocs`, `--icf=all`, `-z now -Bsymbolic`,
`-Bsymbolic-functions`, version script hiding everything, `-z nocopyreloc`,
an INSERT script with assignments, non-zero image base
(`-Ttext-segment`/`--image-base`), `--symbol-ordering-file`, layout flags.
References: GNU ld 2.44 (Ubuntu 25.04 cross builds) and LLD 23.1.1.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-DATARELRUN-01 | A | ld.lld mode PIE `-z notext`: a read-only absolute word naming a shared library's symbol that has a copy relocation (e.g. because `gcc -fPIE` code reads it PC-relatively) or a canonical PLT entry gets no dynamic relocation and keeps its link-time address (LLD 23 writes `R_X86_64_64 sym`; GNU mode and GNU ld are right). x86-64, AArch64, s390x, ARM | wrong-output (run time) | `crates/bald-layout-dyn/src/lib.rs` calls `bald_layout_dyn_inputs::sizes::readonly_imports` (drops read-only sites naming copies/canonical PLTs, LLD's `-z text` rule) without checking `-z notext` (from 5859016e5e) | `crates/bald/tests/audit34_datarelrun.rs::lld_pie_notext_readonly_word_naming_a_copied_import_is_relocated` | failing |
| A34-DATARELRUN-02 | D | GNU-mode ppc64 (ELFv2 and ELFv1) `-shared -z notext`: a PC-relative word (`R_PPC64_REL64`/`REL32`) in a read-only section naming a preemptible symbol is refused ("cannot bind to a preemptible symbol in a shared library"); GNU ld 2.44 writes dynamic `REL64`/`REL32` text relocations, as bald itself does for the same word in writable data, and the library runs under qemu (glibc 2.39) | rejection | `crates/bald-reloc-scan-ppc64/src/lib.rs` GNU-mode `R_PPC64_REL32 \| R_PPC64_REL64` loader-word arm gated on `SHF_WRITE` only (not `notext_words`) | `crates/bald/tests/audit34_datarelrun.rs::gnu_ppc64_shared_notext_readonly_pc_relative_word_to_a_preemptible_symbol_links` | failing |
