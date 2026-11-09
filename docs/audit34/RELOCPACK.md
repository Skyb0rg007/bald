# Audit 34 — RELOCPACK (dynamic-relocation encodings and their options)

Method: a random generator of relative/symbolic data relocations at varied
spacings (word runs, gaps of 62/63/64 words, page gaps, odd and even
misalignment, extreme addends) linked `-shared` with ld.lld 23.1.1 and with
bald as `ld.lld` under `--pack-dyn-relocs=none|android|relr|android+relr`,
`-z pack-relative-relocs`, `--use-android-relr-tags`,
`--apply-dynamic-relocs`, `-z [no]combreloc`, on x86-64, i386, AArch64,
ARM, RISC-V 32/64 and PowerPC32. An independent Python decoder reads what the
loader reads (DT_RELA/REL, DT_RELR, DT_ANDROID_REL[A] APS2, DT_JMPREL, with
implicit addends from memory) and compares the decoded
(offset, type, symbol, addend) sets, normalised to section-relative
addresses, against LLD and against bald's own unpacked link; dynamic tags
(counts, entry sizes, flags) compared too. GNU mode compared against GNU ld
2.42 (system, `ATTRS/x` cross) and 2.44 (`GNUDEFAULT/b244`). CREL input
decoding: RELA objects rewritten to `SHT_CREL` (shift, symbol/type/addend
deltas, reversed offsets) must link byte-identically. Native runs of
static/static-pie/PIE glibc programs with IFUNCs under each packing mode.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-RELOCPACK-01 | ld.lld mode: `-z pack-relative-relocs` and `--pack-dyn-relocs` share one last-wins flag; LLD 23 lets `-z pack-relative-relocs` outrank `--pack-dyn-relocs` (and ignore its android part), and `-z nopack-relative-relocs` leaves `--pack-dyn-relocs=relr` in force | wrong-output (options) | `bald-args-parse-b/src/core.rs` `pack_dyn_relocs`, `bald-args-values` `-z [no]pack-relative-relocs` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_pack_relative_relocs_outranks_pack_dyn_relocs` | failing |
| A34-RELOCPACK-02 | ld.lld mode: `--pack-dyn-relocs=relr` adds a `GLIBC_ABI_DT_RELR` version need; LLD 23 adds it only for `-z pack-relative-relocs` | wrong-output (loader requirement) | `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_pack_dyn_relocs_relr_does_not_need_glibc_abi_dt_relr` | failing |
| A34-RELOCPACK-03 | ld.lld mode `--pack-dyn-relocs=android[+relr]`: IRELATIVE records are packed into the APS2 `.rela.dyn` (applied by bionic first, before RELR and DT_JMPREL); LLD 23 puts them in `.rela.plt` | wrong-output (resolver order) | `bald-layout-dyn-got/src/lib.rs` `IfuncRouting::new` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_android_packing_keeps_irelative_in_rela_plt` | failing |
| A34-RELOCPACK-04 | GNU mode writes `.relr.dyn`/DT_RELR for emulations whose GNU ld (2.42 and 2.44) ignores `-z pack-relative-relocs` with a warning (arm, riscv, ppc32, s390x, sparc64, m68k; loongarch in 2.42) | wrong-output (emulation compat) | `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` | `crates/bald/tests/audit34_relocpack.rs::gnu_mode_pack_relative_relocs_is_ignored_where_gnu_ld_lacks_relr` | failing |
| A34-RELOCPACK-05 | Even but not word-aligned relative relocations (and any in sections aligned below the word size) stay in `.rela.dyn`; LLD 23 and GNU ld 2.42 pack every even address into RELR (larger `.rela.dyn`, different DT_RELACOUNT; loads correctly) | wrong-output (low) | `bald-reloc/src/lib.rs` `relr_packable` (+ word-aligned `bald-elf-relr` encoder) | `crates/bald/tests/audit34_relocpack.rs::even_unaligned_relative_relocations_are_packed_as_relr` | failing |
| A34-RELOCPACK-06 | ld.lld mode `--emit-relocs`: relaxed sites are retyped (x86-64 `REX_GOTPCRELX` → `PC32`/`32S`, AArch64 TLSIE → `TLSLE_MOVW_*`); LLD 23 keeps the input types | wrong-output (metadata) | `bald-layout-assign-relocs/src/lib.rs` (GOTPCREL retype not gated on `!lld`; TLSIE retype is `lld \|\| x86_relax`) | `crates/bald/tests/audit34_relocpack.rs::lld_mode_emit_relocs_keeps_input_types_of_relaxed_sites` | failing |
