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
| A34-OPTCOMBO-01 | ld.lld `--symbol-ordering-file` + `--gc-sections`: a gc-discarded name gets no warning (LLD: "unable to order discarded symbol"); absolute/shared/undefined/unknown names get one generic "no section defines" text instead of LLD's classified warnings | wrong-output (diagnostics) | crates/bald-layout-bin-ordering/src/lib.rs `symbol_order_sections` | crates/bald/tests/audit34_optcombo.rs::lld_symbol_ordering_warnings_classify_discarded_absolute_shared_and_undefined_names | failing |
| A34-OPTCOMBO-02 | `-r` with `-e`/`ENTRY`: `e_entry` written 0 and a missing entry not reported (GNU ld 2.44 and LLD 23 write the symbol's value and warn), both personalities | wrong-output (low) | relocatable path skips entry handling (crates/bald-layout-assign-finish, crates/bald-elf-link-options) | crates/bald/tests/audit34_optcombo.rs::relocatable_link_honours_an_explicit_entry | failing |
| A34-OPTCOMBO-03 | ld.lld `-shared` with a script `ENTRY(_start)` that nothing defines: no "cannot find entry symbol" warning (LLD 23 warns for any explicit entry) | wrong-output (diagnostics) | crates/bald-elf-link-options/src/lib.rs `entry_warning` | crates/bald/tests/audit34_optcombo.rs::lld_shared_link_warns_about_a_missing_script_entry | failing |
| A34-OPTCOMBO-04 | GNU `-r` + LTO: every prevailing IR definition is answered `LDPR_PREVAILING_DEF`; GNU ld 2.44 answers `PREVAILING_DEF_IRONLY_EXP`, so LLVMgold localizes an omittable `linkonce_odr` copy (`_Z3ilfi` LOCAL); bald keeps it a WEAK global, and a later `-shared` link exports it | wrong-output (low) | crates/bald-lto-resolution/src/lib.rs `resolve_one` (`preserve_all`) | crates/bald/tests/audit34_optcombo.rs::gnu_partial_lto_link_lets_llvm_localize_an_omittable_inline_copy | failing |
