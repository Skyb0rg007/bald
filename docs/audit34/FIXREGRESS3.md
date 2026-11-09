# Audit 34 (round 6) — FIXREGRESS3: regressions in fixes landed after round 5

Method (as FIXREGRESS / FIXREGRESS2): for the source-changing commits on
main after FIXREGRESS2's shared binary (`8c40fd26bf`) up to `0ab308bbc7`
(the shared debug binary these results come from, built 2026-11-09 14:16
UTC), (1) try each repaired rule on neighbouring cases against GNU ld 2.44
(cross binutils 2.44), 2.42 (Ubuntu) and LLD 23.1.1, and (2) re-run the
253 older suites in `crates/bald/tests` that exercise the changed crates
(PE/COFF, Mach-O, unwind, merge/GC/ICF, weak, COMMON/LTO, TLS/GOT, NOBITS,
scripts, INSERT, dynamic tables, versions, relocation packing,
`audit34_*`), comparing with round 4's recorded results and FIXREGRESS2's
lists. A failure counts only when the test passed before and the reference
still agrees with it. Tests: `crates/bald/tests/audit34_fixregress3.rs`.

First checks: FIXREGRESS2's suspicion that `93e81843bb` reopens
A34-FIXREGRESS-11 and `0a787e2c47` reopens A34-FIXREGRESS-13 was right for
those two commits alone, but `c29368002b` (15 minutes later) restored both
(all non-TLS NOBITS orphans share one tie; ld.lld mode keeps `.got.plt` for
a named `_GLOBAL_OFFSET_TABLE_`). On `0ab308bbc7`: `audit34_fixregress`
20/20, `audit34_fixregress2` 8/8, `audit34_gnudefault` 22/22,
`audit34_scriptlayout` 12/12, `audit34_reports` 18/18 pass. Not reopened.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-FIXREGRESS3-01 | GNU mode refuses any `/DISCARD/`ed `.dynsym` ("discarded output section"); GNU ld 2.44/2.42 fail only while `.dynstr` survives, so the arm64 kernel's `*(.dynsym .dynstr .hash .gnu.hash)` (and `.dynamic`) discard links; over-reach of the A34-SCRIPT3-05 repair (`3e1eb466e3`); also fails `audit6_scripts::discarded_dynsym_leaves_rela_dyn_unlinked` and `elf_gnu_backend_orphans::kernel_pie_script_places_backend_tables_without_iplt_patterns` | rejection | `bald-layout-script-pass/src/lib.rs` `check_discarded_plt` | `gnu_discarding_all_dynamic_tables_together_still_links` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |
| A34-FIXREGRESS3-02 | GNU mode refuses every positional script with `INSERT`; GNU ld 2.44/2.42 apply positional INSERT scripts beside a `-T` layout like `-T` ones (`-T base.ld first.ld later.ld` links); over-reach of the A34-SCRIPT3-04 repair (`3e1eb466e3`); also fails `elf_insert_sort::gnu_insert_can_anchor_to_a_later_fragment` | rejection | `bald-args-script/src/lib.rs` `replace_layout` | `gnu_positional_insert_scripts_beside_a_t_script_still_link` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |
| A34-FIXREGRESS3-03 | GNU `-r` keeps zero-length FDEs; GNU ld 2.44/2.42 drop them in `-r` too (x86-64, AArch64); incomplete A34-UNWIND-01 repair (`6b5cc987a0`/`4f8f3a5cb7`, final links only) | wrong-output (low) | partial-link `.eh_frame` copy (bald-eh-frame / bald-output-rel) | `gnu_partial_link_drops_zero_length_fdes` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |
| A34-FIXREGRESS3-04 | GNU positional `NOCROSSREFS` skips local references from objects read before it; GNU ld 2.44/2.42 skip only unnoticed global-symbol references (`check_local_sym_xref` walks every input), so `.quad data_target` to a local `.data` symbol still fails; over-reach of the A34-SCRIPT3-12 repair (`3e1eb466e3`); also fails `elf_script_backlog::implicit_common_allocation_and_no_cross_refs_directives_apply` | accepts-invalid | `bald-args-implicit-directives/src/lib.rs` `apply`, `bald-elf-cross-refs` `check` (per-file minimum position) | `gnu_positional_nocrossrefs_still_checks_earlier_local_references` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |
| A34-FIXREGRESS3-05 | GNU mode AArch64 `-pie --no-dynamic-linker`: `adr`/`adrp` to an unbound undefined weak refused ("cannot refer to absolute symbol `w`"); GNU ld 2.44 and LLD 23 link (`adr x1, w+4` = `0x10000021`); regression after `8c40fd26bf`, not bisected; also fails `weak_definitions::aarch64_pc_relative_references_to_an_unbound_weak_symbol` (passed in rounds 4 and 5) | rejection | `bald-reloc-scan-aarch64/src/lib.rs` PIC PC-relative arm (`target_is_absolute`) | `gnu_aarch64_static_pie_adr_to_an_unbound_weak_symbol_links` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |

Main moved during the review (`8950d6fb80`, `352521fdd7`, `91d41b88a2`
and merges, up to `77317123d5`). By reading those diffs, -01, -02 and -04
are unchanged there (`check_discarded_plt` only gains a PHDRS check;
`replace_layout` only changes its message; `NOCROSSREFS` now records one
`no_cross_refs_from` position with the same skip), and nothing touches the
`-r` unwind copy (-03). -05's cause was not found, so whether it survives
there is unknown.

## Not counted

Regressions on `0ab308bbc7` already repaired on newer main:

- ld.lld mode `.symtab`: localized hidden/internal/protected definitions
  lose their visibility (`LOCAL DEFAULT`; LLD 23 keeps `LOCAL HIDDEN`/
  `INTERNAL`/`PROTECTED`, exe, PIE, `-shared`, version-script `local:`).
  `3e1eb466e3` (A34-ELFIN-04) clears `st_other` when `lld` is false, but
  its callers in `bald-layout-assign` pass `versions` / `false` for it.
  `8950d6fb80` moves the clearing into `symtab_visibility(symbol, $lld, …)`
  (by reading; not run).

Pre-existing (same failures in round 4's run): `audit11_macho`,
`audit15_rlto` (the GCC reference link itself fails), `audit32_coffto` (3),
`audit33_gccmix` (2), `i386` (3 of round 4's 4; the absolute-symbol test
now passes), `ifunc_order` (2 of round 4's 3).

Environment-dependent: `audit15_ifuncfuzz`, `audit31_eh` (no i386
`crti.o`/libraries).

Stale expectations (bald now matches the reference):
`elf_cold_script_values::absolute_values_in_section_bodies_do_not_acquire_relative_relocations`
(positional `INSERT AFTER .data` without `-T`: GNU ld 2.44/2.42 also fail
"`.data' not found for insert", A34-SCRIPT3-04); `elf_common_plugin_controls`,
`elf_dso_notype_tls`, `pe_gnu_creation_flags` (as FIXREGRESS2);
`incremental_macho_reexport_discovery::direct_export_precedes_private_inline_reexport`
(LLD 23 also binds `_value` to the re-exporting `root.tbd`, ordinal 1);
`macho_incremental_binding_safety::new_weak_copies_of_dead_archive_definitions_require_replanning`
(fresh link: ld64.lld 23 also keeps the archive member's weak `_foo` = 41;
the test's 99 is ld64's objects-first order, not checked against Apple ld64);
`incremental_pe_auto_import::native_records_preserve_exact_pseudo_sources_and_bound_ownership`
(i686 with an undecorated `_pei386_runtime_relocator`: LLD 23 refuses too).

Not bisected, no baseline (the incremental suites were not in round 4's
run): PE `/incremental` relinks of x86-64 MinGW objects write PDB publics
without `__IAT_start__`/`__IAT_end__` that a fresh link has
(`incremental_pe_auto_import` 2 tests, `incremental_pe_common_archives`,
`incremental_pe_common_import`, `incremental_pe_mixed_nonsection_import`);
`incremental_pe_absolute_import`, `incremental_pe_import_guid`,
`incremental_pe_ordered_blocks` still decline (performance).

Seen, out of scope (not a repaired rule; probably pre-existing): GNU
`--gc-sections` keeps the CIE of a collected function, its personality
pointer aimed at a removed section, and reports "undefined symbol:
__gxx_personality_v0" reached only through that CIE (GNU 2.44/2.42 drop the
CIE and link; `bald-eh-frame-live` says GNU keeps the diagnostic); GNU
static non-PIE executables apply a version script's `local: *` to
`.symtab` (GNU 2.44/2.42 keep `GLOBAL`); ld.lld mode prints "contains output
sections; did you forget -T?" for a positional script (LLD 23 is silent);
`-lldmingw` accepts an undecorated i386 `_pei386_runtime_relocator` (LLD 23
refuses).

Neighbours checked and clean: absolute FDE pointers (x86-64 global, local,
`.quad`; `-shared`/`-pie`; i386; both personalities); overlapping FDEs
(without `--eh-frame-hdr`, `-r`, `-shared`, across objects, ld.lld mode);
zero-length FDEs in ld.lld mode (final, `-r`, `-shared`) and AArch64 final
links; FDE GC roots (COMDAT, `-shared`, `-pie`, `-r`); non-PIE
`-z dynamic-undefined-weak` on x86-64, i386, AArch64, RISC-V, s390x,
ppc64le, ppc32, ARM, SPARC64, m68k, LoongArch; `STT_COMMON` (final, `-r`,
`-shared`, `-pie -E`, `-r -d`, both personalities); GNU `.symtab` hidden
binding (exe, `-r`, `-pie`, `-pie -E`, `-shared`, `-Bsymbolic`, `-E`,
static PIE); `/DISCARD/` of `.got.plt` with no PLT; `-T -T` INSERT.
