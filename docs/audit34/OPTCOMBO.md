# Audit 34 — option interactions (OPTCOMBO)

Method: a pairwise (covering) matrix over 24 factors — output kind
(exe/pie/static/static-pie/shared), `--gc-sections`, `--icf=all/safe`, `-r`
first then final link, `--emit-relocs`, `-z pack-relative-relocs`,
`--hash-style`, `-z now/lazy`, `-z relro/norelro`, `-z [no]separate-code`,
`--build-id`, full `SECTIONS` script / `INSERT` fragment,
`--symbol-ordering-file`, `--sort-section=name/alignment`, `-g`,
`--compress-debug-sections=zlib`, `--gdb-index`, LTO (clang full/thin, gcc),
`--[no-]as-needed`, `--exclude-libs=ALL`, `--version-script` with `local: *`,
`-Bsymbolic`, `--wrap=rand`, `--defsym`, `-z max-page-size=64K` — in both
personalities, on x86-64 (native) and AArch64 (qemu-aarch64), over one C/C++
corpus (exceptions across a DSO, RTTI, `thread_local`, IFUNC, weak/protected
symbols, constructor priorities, `__start_`/`__stop_`, a versioned DSO,
`dlopen`, cross-module function pointers, 16 MiB `.bss`). Oracles: program
output and exit status against GNU ld 2.44 / LLD 23 (whichever accepts;
GNU re-run without its unsupported options), plus same-personality
comparison of `.dynsym` exports, `DT_NEEDED`, dynamic tags, segment flags,
`readelf` warnings, `.gdb_index` names, `gdb` line lookups and link warnings.

| ID | Title | Severity | Where | Test | Status |
|---|---|---|---|---|---|
| A34-OPTCOMBO-01 | ld.lld `--symbol-ordering-file` + `--gc-sections`: a gc-discarded name gets no warning (LLD: "unable to order discarded symbol"); absolute/shared/undefined/unknown names get one generic "no section defines" text instead of LLD's classified warnings | wrong-output (diagnostics) | crates/bald-layout-bin-ordering/src/lib.rs `symbol_order_sections` | crates/bald/tests/audit34_optcombo.rs::lld_symbol_ordering_warnings_classify_discarded_absolute_shared_and_undefined_names | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-OPTCOMBO-02 | `-r` with `-e`/`ENTRY`: `e_entry` written 0 and a missing entry not reported (GNU ld 2.44 and LLD 23 write the symbol's value and warn), both personalities | wrong-output (low) | relocatable path skips entry handling (crates/bald-layout-assign-finish, crates/bald-elf-link-options) | crates/bald/tests/audit34_optcombo.rs::relocatable_link_honours_an_explicit_entry | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-OPTCOMBO-03 | ld.lld `-shared` with a script `ENTRY(_start)` that nothing defines: no "cannot find entry symbol" warning (LLD 23 warns for any explicit entry) | wrong-output (diagnostics) | crates/bald-elf-link-options/src/lib.rs `entry_warning` | crates/bald/tests/audit34_optcombo.rs::lld_shared_link_warns_about_a_missing_script_entry | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-OPTCOMBO-04 | GNU `-r` + LTO: every prevailing IR definition is answered `LDPR_PREVAILING_DEF`; GNU ld 2.44 answers `PREVAILING_DEF_IRONLY_EXP`, so LLVMgold localizes an omittable `linkonce_odr` copy (`_Z3ilfi` LOCAL); bald keeps it a WEAK global, and a later `-shared` link exports it | wrong-output (low) | crates/bald-lto-resolution/src/lib.rs `resolve_one` (`preserve_all`) | crates/bald/tests/audit34_optcombo.rs::gnu_partial_lto_link_lets_llvm_localize_an_omittable_inline_copy | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

## Coverage

914 matrix rows (11 pairwise seeds over the first corpus, 10 over a second
that adds a GNU_UNIQUE inline static shared by a DSO and the program, copy
relocations of library data and read-only tables, a 64 KiB-aligned object
and 64-byte-aligned TLS, `.preinit_array`, dynamic TLS and a C++ exception
thrown through a `dlopen`ed library, and `dlvsym` of both versions). Every
valid factor pair (2137) was covered by at least one row with a working
reference. Verdicts: 801 identical to the same-personality reference, 47
identical once GNU/LLD-specific lines were masked (start-stop GC, absolute
`--defsym` relocation in PIC, IFUNC address equality), 3 identical to the
other reference, 30 with every reference crashing or asserting (see below),
12 refused by the references. The 11 bald-only link errors are all ld.lld
mode with GCC LTO (so GNU ld was the only reference) and `--gc-sections` in a
non-PIC link: start-stop GC leaves `__stop_myset` undefined and the
`R_X86_64_32` to it overflows, which LLD 23 reports identically for the same
non-LTO link. The 10 output differences are GNU ld 2.44 reference bugs
(LTO `--defsym` aliases, RELR absolute `--defsym`) and one cross-personality
`-Bsymbolic` GNU_UNIQUE row, checked by hand to match LLD 23 and GNU ld 2.44
in each personality. Also checked by hand:
`--wrap` with `-r`/`-Bsymbolic`/`--exclude-libs`/`--gc-sections`, `-r` with
24 options, `--emit-relocs` with ICF/GC/RELR and GOTPCRELX relaxation,
`--sort-section` against `SORT_*` scripts and `--symbol-ordering-file`, ICF
in shared libraries with `-Bsymbolic[-functions]` and hidden/protected
symbols, GNU_UNIQUE under `-Bsymbolic`, `--exclude-libs` with version
scripts, `--defsym` aliases with LTO and archives, `.gdb_index` with ICF/GC
and compressed inputs, `--build-id` with debug compression, an AArch64
erratum-843419 scan with ICF/GC/static/PIE, segment flags over 90
kind/page-size/relro/separate-code combinations, and warm relinks with 1–3
flipped options against cold links (byte-identical). No run-time divergence
was found in either personality on either architecture.

## Not counted

- Known, filed elsewhere: GNU-mode spurious "type and size of dynamic symbol"
  warnings on every `-shared` link (A34-FIXREGRESS6-01 / A34-X86_64-02); IR
  COMDAT copies also defined by an `--as-needed` DSO kept global under LTO
  (audit33_gccmix); GNU-mode lazy TLSDESC tags (A34-TLSLAYOUT-02).
- Documented: `--exclude-libs` IR definitions never exported (GNU ld 2.44
  with LLVMgold exports them); `.rodata` after `.text` and separate loadable
  segments in ld.lld mode; ICF-folded symbols dropped from `.symtab`.
- Reference bugs, not bald's: GNU ld 2.44 with GCC or LLVM LTO resolves
  `--defsym alias=archive_member_fn` to 0 (or a crash in PIE/shared);
  GNU ld 2.44 relocates an absolute `--defsym` inconsistently under
  `-z pack-relative-relocs`; GNU ld 2.44 AArch64 `elfnn-aarch64.c:10072`
  assertion with INSERT/full scripts in `-shared` LTO links; LLD 23 drops
  `.eh_frame` in `-r --gc-sections` and leaves a stale `.rela.eh_frame`
  entry for an ICF-folded FDE; LLD 23 static links crash with a GNU-style
  script that `PROVIDE`s `__rela_iplt_start` (LLD names the section
  `.rela.dyn`).
- Layout/structure only, same run-time behaviour: GNU static-PIE IRELATIVE
  in `DT_JMPREL` (bald: `DT_RELA`); bald drops `.llvm_addrsig` in `-r`
  (final `--icf=safe` is conservative either way); `.gdb_index` omits an
  empty-named pubnames entry and duplicate ranges of folded functions;
  zstd debug compression ratio is lower than GNU's/LLD's, so a small
  section may stay uncompressed.
