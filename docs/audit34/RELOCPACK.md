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
| A34-RELOCPACK-01 | ld.lld mode: `-z pack-relative-relocs` and `--pack-dyn-relocs` share one last-wins flag; LLD 23 lets `-z pack-relative-relocs` outrank `--pack-dyn-relocs` (and ignore its android part), and `-z nopack-relative-relocs` leaves `--pack-dyn-relocs=relr` in force | wrong-output (options) | `bald-args-parse-b/src/core.rs` `pack_dyn_relocs`, `bald-args-values` `-z [no]pack-relative-relocs` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_pack_relative_relocs_outranks_pack_dyn_relocs` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-02 | ld.lld mode: `--pack-dyn-relocs=relr` adds a `GLIBC_ABI_DT_RELR` version need; LLD 23 adds it only for `-z pack-relative-relocs` | wrong-output (loader requirement) | `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_pack_dyn_relocs_relr_does_not_need_glibc_abi_dt_relr` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-03 | ld.lld mode `--pack-dyn-relocs=android[+relr]`: IRELATIVE records are packed into the APS2 `.rela.dyn` (applied by bionic first, before RELR and DT_JMPREL); LLD 23 puts them in `.rela.plt` | wrong-output (resolver order) | `bald-layout-dyn-got/src/lib.rs` `IfuncRouting::new` | `crates/bald/tests/audit34_relocpack.rs::lld_mode_android_packing_keeps_irelative_in_rela_plt` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-04 | GNU mode writes `.relr.dyn`/DT_RELR for emulations whose GNU ld (2.42 and 2.44) ignores `-z pack-relative-relocs` with a warning (arm, riscv, ppc32, s390x, sparc64, m68k; loongarch in 2.42) | wrong-output (emulation compat) | `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` | `crates/bald/tests/audit34_relocpack.rs::gnu_mode_pack_relative_relocs_is_ignored_where_gnu_ld_lacks_relr` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-05 | Even but not word-aligned relative relocations (and any in sections aligned below the word size) stay in `.rela.dyn`; LLD 23 and GNU ld 2.42 pack every even address into RELR (larger `.rela.dyn`, different DT_RELACOUNT; loads correctly) | wrong-output (low) | `bald-reloc/src/lib.rs` `relr_packable` (+ word-aligned `bald-elf-relr` encoder) | `crates/bald/tests/audit34_relocpack.rs::even_unaligned_relative_relocations_are_packed_as_relr` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-06 | ld.lld mode `--emit-relocs`: relaxed sites are retyped (x86-64 `REX_GOTPCRELX` → `PC32`/`32S`, AArch64 TLSIE → `TLSLE_MOVW_*`); LLD 23 keeps the input types | wrong-output (metadata) | `bald-layout-assign-relocs/src/lib.rs` (GOTPCREL retype not gated on `!lld`; TLSIE retype is `lld \|\| x86_relax`) | `crates/bald/tests/audit34_relocpack.rs::lld_mode_emit_relocs_keeps_input_types_of_relaxed_sites` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-07 | GNU mode: a dynamic relocation on a misaligned word keeps the aligned type (`R_SPARC_RELATIVE`/`R_SPARC_64`, `R_PPC64_RELATIVE`/`ADDR64`, `R_PPC_RELATIVE`/`ADDR32`); GNU ld 2.42 uses `R_SPARC_UA64`, `R_PPC64_UADDR64`, `R_PPC_UADDR32`. sparc64 output dies with SIGBUS in ld.so (qemu-sparc64 + glibc 2.39, packed-struct pointer in a PIE) | crash (sparc64) / wrong-output (ppc) | GNU-mode dynamic relocation typing (`bald-output-dyn-relocs`) | `crates/bald/tests/audit34_relocpack.rs::gnu_mode_misaligned_dynamic_words_use_unaligned_relocation_types` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-08 | GNU mode x86-64/i386 `-shared`: a data word naming the library's own protected object or function becomes `R_*_RELATIVE`; GNU ld 2.42/2.44 (extern-protected-data default) keep `R_X86_64_64`/`R_386_32` against the symbol (overreach of the A34-ELFDYN-04 fix, which concerns GOT loads) | wrong-output (address identity) | `bald-layout-dyn-common/src/binding.rs` `preemptible_export_general` | `crates/bald/tests/audit34_relocpack.rs::gnu_mode_x86_data_words_naming_protected_symbols_stay_symbolic` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-09 | GNU mode ppc64/ppc32 `-shared`: a data word naming the library's own protected object stays symbolic (`ADDR64`/`ADDR32`); GNU ld 2.42 binds it locally (`R_PPC64_RELATIVE`/`R_PPC_RELATIVE`; protected functions stay symbolic) | wrong-output (low) | `bald-layout-dyn-common/src/binding.rs` `preemptible_export_general` | `crates/bald/tests/audit34_relocpack.rs::gnu_mode_ppc_data_words_bind_protected_objects_locally` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-10 | ELF32 `SHT_CREL` input is refused ("ELF32 CREL relocations are not supported"); LLD 23 links riscv32/ppc32 CREL objects byte-identically to their RELA form | rejection | `bald-input-elf32/src/lib.rs` (`SHT_CREL => bail!`) | `crates/bald/tests/audit34_relocpack.rs::elf32_crel_input_links_like_rela` | fixed (verified 2026-11-09) |
| A34-RELOCPACK-11 | ld.lld mode: an input section typed `SHT_ANDROID_RELA` is parsed as the APS2 table under `--pack-dyn-relocs=android` ("internal-invariant: missing APS2 header"), and without packing gets `sh_link`=`.dynsym`, `sh_entsize`=1; LLD 23 copies it as an ordinary section | rejection (low) | `bald-android-relocs/src/lib.rs` `finalize_headers`, `bald-output-tail/src/lib.rs` (fields by `sh_type`) | `crates/bald/tests/audit34_relocpack.rs::lld_mode_android_typed_input_section_is_not_taken_for_the_packed_table` | fixed (verified 2026-11-09) |

## Clean / not filed

- APS2 encoding (single ungrouped group, offset/info/addend deltas, REL
  targets without addends, ELF32 RELA addend wrap, big-endian ppc32): the
  loader-view decode of every randomized link equals bald's unpacked link and
  LLD's, on x86-64, i386, AArch64, ARM, RISC-V 32/64 and ppc32;
  DT_ANDROID_REL[A]SZ equals the encoded length and `sh_size`. The layout
  reservation (30 bytes per record) wastes address space but is not exposed.
- RELR: 64- and 31-bit bitmaps, gaps of 62/63/64 words, page gaps, repeated
  addresses, multi-object inputs with mixed section alignment behind a script
  that puts `.relr.dyn` right before the packed data (size growth loop),
  `--use-android-relr-tags`, AArch64 AUTH RELR: all decode to the unpacked
  set. GLIBC_ABI_DT_RELR need for `-z pack-relative-relocs` matches GNU ld and
  LLD (PIE, `-shared` without relative relocations, non-PIE).
- `--apply-dynamic-relocs`: in-place words equal LLD's for RELA, RELR and
  APS2 tables. DT_REL[A]COUNT always counts leading RELATIVE records
  (combreloc and nocombreloc, both personalities). `-z notext` with RELR/APS2
  matches LLD.
- IRELATIVE: static `__rela_iplt_start/end`, static-pie and PIE glibc
  programs whose resolvers read RELR-relocated pointers and call imports run
  natively (x86-64) and under qemu (AArch64, RISC-V) in every packing mode.
  In ld.lld mode bald moves IRELATIVE to the end of `.rela.plt` when a PLT
  exists where LLD keeps it in `.rela.dyn`; not filed (deliberate, it runs
  resolvers after JUMP_SLOTs).
- CREL input (ELF64): shift > 0, symbol/type/addend deltas, reversed offsets:
  byte-identical links to the RELA form (`-shared`, `--emit-relocs`); `-r`
  writes RELA where LLD keeps CREL (valid).
- `-z rel`/`-z rela` in ld.lld mode on targets that would switch format are
  refused with an explicit unsupported-feature error (not filed); GNU mode
  ignores them with GNU's warning. `-z nocombreloc` is a documented no-op.
- Runtime under qemu with `-z pack-relative-relocs`: arm, ppc64le, ppc32,
  s390x, loongarch64 PIEs (GNU and ld.lld personalities) all run.

## Repair verification — 2026-11-09

All eleven regression methods pass on a fresh build of current main. The
repairs were already present in `dedf037007` and subsequent main commits;
this ledger had retained the discovery-time statuses. Verification used:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 \
cargo test --locked -q -p bald --test audit34_relocpack -- --nocapture
```

Result: 11 passed, 0 failed, no skipped methods. The supplied prebuilt
`target/debug/bald` predates these repairs and fails all eleven methods; it
was replaced by the source build before qualification. No production code
was changed for this status reconciliation, so it introduces no runtime
performance change.

Selected findings were also verified by the latest-hundred campaign; see
[the frozen inventory](latest100-2026-11-09.md). Concurrent campaign qualification
above remains intact.
