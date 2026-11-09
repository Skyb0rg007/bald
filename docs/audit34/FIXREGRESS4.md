# Audit 34 (round 7) — FIXREGRESS4: regressions in fixes landed after round 6

Method (as FIXREGRESS / FIXREGRESS2 / FIXREGRESS3): for the source-changing
commits on main after FIXREGRESS3's shared binary (`0ab308bbc7`) up to
`a198615c9e` (`8950d6fb80`, `91d41b88a2`, `5cd1f29309`, `600dd47fc7`,
`e80881e8e8`, `2bab23994e`, `4dc926be54`, `4504391336` and the merges
`2fbe81c71c`, `352521fdd7`, `8883f999a0`, `81a93c076c`, `890068c01a`,
`b788456d48`), (1) run the round-7 audit34 files against the shared debug
binary built from `a198615c9e` (2026-11-09 15:17 UTC) to see what was
repaired, (2) try each repaired rule on neighbouring cases against GNU ld
2.44 (cross binutils 2.44), 2.42 (Ubuntu) and LLD 23.1.1, and (3) re-run
343 older suites in `crates/bald/tests` (round 4's 274-suite list, every
`audit34_*`, and the suites FIXREGRESS2/3 name), comparing with round 4's
recorded results and FIXREGRESS2/3's lists. A failure counts only when the
test passed before and the reference still agrees with it. Tests:
`crates/bald/tests/audit34_fixregress4.rs`.

First checks on `a198615c9e`: `audit34_fixregress3` 0/5 (all five still
failing; `8950d6fb80` repaired none of them), `audit34_symval` 2/12
(A34-SYMVAL-01 repaired by `8950d6fb80`; A34-SYMVAL-11 passes), 
`audit34_scriptdyn` 2/15 (A34-SCRIPTDYN-14/15 pass), `audit34_dsoin` 0/9
(the e2e file; the `bald-dynamic` unit tests for A34-DSOIN-02/03/12 pass,
repaired by `600dd47fc7` / `4dc926be54`), `audit34_libsearch` 0/5 (+0/2
unit), `audit34_relax` 0/4.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-FIXREGRESS4-01 | GNU mode drops a `/DISCARD/` statement's `:phdr` list: later sections do not inherit it (`.b` stays in `text`, GNU: `data`), and since `2bab23994e` moved the "no sections assigned to phdrs" check to "some output section names a phdr", a script whose only `:phdr` sits on `/DISCARD/` is refused (GNU ld 2.44/2.42 link, `.text` in `text`) | rejection (low) / wrong-output (low) | `bald-script-sections` `Command::Discard` (no phdrs; `Command::output` is `None`), read by `bald-elf-prepare` `prepare_link_expanded` | `gnu_discard_statement_phdrs_are_inherited` | failing |
| A34-FIXREGRESS4-02 | GNU mode `-pie --dynamic-list` / `--export-dynamic-symbol`: hidden/internal definitions they name stay `GLOBAL HIDDEN`/`INTERNAL` in `.symtab` (GNU 2.44/2.42: forced local, `LOCAL DEFAULT`); incomplete A34-ELFIN-04 repair (`2bab23994e` localizes only for `-shared` or `-E` as a link-wide flag) | wrong-output (low, `.symtab`) | `bald-layout-assign/src/lib.rs` `assign_addresses` (`localize_hidden`), `bald-layout-assign-records` `symtab_local` | `gnu_dynamic_list_localizes_the_hidden_definitions_it_names` | failing |
| A34-FIXREGRESS4-03 | ld.lld MinGW: an auto-imported `DATA` import read through `.refptr.dv` gets an extra `__imp_dv` (i686 `__imp__dv`) image symbol (LLD 23: `.refptr.dv start`); regression from `428de16e36` (A34-COFFIN-09 repair: the LLD first-occurrence walk visits the linker's `<auto-import refptr>` object); also fails `audit8_sweep_formats::lld_mingw_auto_imported_slot_keeps_the_refptr_name` (passed in rounds 4 and 5; not in FIXREGRESS3's run) | wrong-output (low, symbol table) | `bald-pe-coff-symtab/src/lib.rs` `lld_inputs` | `lld_mingw_auto_import_names_no_imp_symbol_for_a_data_import` | failing |
| A34-FIXREGRESS4-04 | GNU static non-PIE executables: a `-u` name that is also weakly referenced, or defined only in a losing COMDAT copy, is written `GLOBAL UND` to `.symtab` (GNU 2.44/2.42 omit it; PIE/`-shared` list it, as bald); over-reach of the A34-SCRIPT3-06 repair (`8950d6fb80` exempts `StrongReference::Forced` from the GNU drop rule in the `WeakUndef` arm); also fails `elf_wild_backlog::losing_comdat_weak_names_survive_only_with_live_references` (passed in rounds 4 and 5) | wrong-output (low, `.symtab`) | `bald-layout-assign-values/src/lib.rs` `resolve_general` (`Definition::WeakUndef`) | `gnu_static_forced_undefined_names_of_weak_or_discarded_symbols_stay_out_of_symtab` | failing |

## Not counted

Already-listed regressions with one more failing older test:
`audit10_kernel::text_collecting_linker_got_stays_read_only` (EDK2
`GccBase.lds` discards `.dynsym` with `.dynstr`: "discarded output section:
`.dynsym'", A34-FIXREGRESS3-01).

Still failing as in FIXREGRESS3 (unchanged): `audit6_scripts`,
`elf_gnu_backend_orphans` (-01), `elf_insert_sort` (-02), `elf_script_backlog`
(-04), `weak_definitions` (-05).

Pre-existing (same failures in round 4's run or FIXREGRESS3's list):
`audit10_baremetal`, `audit11_macho`, `audit15_rlto`, `audit32_coffto` (3),
`audit33_gccmix` (2), `elf_relocation_edge_fields::riscv64_gnu_nopie_word_naming_library_ifunc_uses_canonical_plt`.

Environment-dependent: `audit15_ifuncfuzz`, `audit31_eh` (no i386
`crti.o`), `audit9_fuzz::gnu_cxx_lto_libcall_prefers_libgcc_archive_over_unneeded_libgcc_s`.

Stale expectations (as FIXREGRESS2/3): `big_endian_variants`, `riscv32`,
`riscv64`, `elf_dynamic_relaxation` (2), `elf_relocation_edge_fields::ppc64_gnu_nopie_weak_fields_take_loader_records`,
`elf_cold_script_values`, `elf_common_plugin_controls`, `elf_cross_backlog`,
`elf_default_bounds_backlog`, `elf_dso_notype_tls`, `elf_symbol_backlog`,
`elf_wild_backlog::explicit_stack_warnings_and_default_script_rwx_policy`,
`pe_gnu_creation_flags`, `incremental_macho_reexport_discovery`,
`macho_incremental_binding_safety`.

Performance / not bisected (as FIXREGRESS2/3): `audit18_sweep` (PE
`/incremental` declines), `incremental_pe_*` (7 suites),
`audit10_incremental::replaced_function_has_one_debugger_location`.

Read, not counted: `e80881e8e8` reserves one `.eh_frame_hdr` row per FDE, so
in ld.lld mode a zero-length FDE that aliases the next function leaves a
zero-filled 8-byte tail (`fde_count` correct; LLD 23's section is 8 bytes
shorter). Size/layout only, no loader- or unwinder-visible field differs.

Seen, out of scope (not a repaired rule; pre-existing): `--exclude-libs` is
modelled as `STV_HIDDEN`, so ld.lld mode writes excluded members' symbols
`LOCAL HIDDEN` (LLD 23 keeps their own visibility: `LOCAL DEFAULT`/
`PROTECTED`) and GNU `-pie --exclude-libs` keeps them `GLOBAL HIDDEN` (GNU
2.44: `LOCAL DEFAULT`); ld.lld mode with `PHDRS` but no `:phdr` anywhere puts
every section in no segment ("not in segment"; LLD 23 assigns them to the
first `PT_LOAD`); GNU mode lists a weak-only undefined reference `WEAK UND`
in a static non-PIE `.symtab` (GNU 2.44/2.42 omit it, x86-64 and AArch64);
GNU `ONLY_IF_RW` statement whose constraint fails is the only one with a
`:phdr` links with warnings (GNU: "no sections assigned to phdrs").

Neighbours checked and clean: empty `DT_SONAME` (path, `-l`, `-l:`,
`--as-needed`; LLD keeps `[]`); `.dynsym` `sh_info` rules; `.symtab`
visibility of localized symbols in both personalities (exe, `-pie`,
`-shared`, `-r`, version-script `local:`, `-E`, static PIE,
`-Bsymbolic(-functions)`); discarded `.relr.dyn` (x86-64 and i386 RELA/REL,
AArch64; `-pie`/`-shared`; `-T` layouts and `-T` INSERT; both
personalities); i386 `GOT32X` to absolute symbols (global, hidden,
`--defsym`, script; exe, `-pie`, `-shared`; LLD keeps the GOT, as bald's
ld.lld mode); GNU `PHDRS` rule with `:NONE`, OVERLAY, empty sections, a
second SECTIONS, INSERT scripts; `--no-define-common` `OBJECT UND`.
