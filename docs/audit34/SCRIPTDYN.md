# Audit 34 (round 6) — linker scripts with dynamic outputs (SCRIPTDYN)

User linker scripts for `-pie` and `-shared` (placement and `/DISCARD/` of
linker-made dynamic sections, dynamic relocation pieces, PHDRS membership,
RELRO, TLS, script symbols) checked against GNU ld 2.44 (x86-64/AArch64 cross
builds; 2.42 where noted) and ld.lld 23, with bald run as `ld` and `ld.lld`.
Many outputs were also run (x86-64 natively, AArch64 under qemu). Tests are
in `crates/bald/tests/audit34_scriptdyn.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPTDYN-01 | GNU mode `-pie`: `/DISCARD/ : { *(.rela.plt) }` with a local IFUNC called through the PLT panics "range end index 48 out of range for slice of length 24" (IRELATIVE records written into an unsized `.rela.dyn`); GNU links | crash | crates/bald-output-dyn-relocs/src/lib.rs:write_ifunc_records | `gnu_discarded_rela_plt_with_ifunc_does_not_panic` | failing |
| A34-SCRIPTDYN-02 | ld.lld mode: `/DISCARD/ : { *(.gnu.version_r) }` keeps `.gnu.version`/DT_VERSYM with indexes no VERNEED defines (ld.so segfaults); LLD drops the version table with it | wrong-output | ld.lld-mode `.gnu.version` liveness (bald-output-dyn version tables) | `lld_discarded_verneed_drops_versym` | failing |
| A34-SCRIPTDYN-03 | GNU mode: `/DISCARD/ : { *(.rela.dyn) }` drops the RELATIVE records of sections no `.rela.*` pattern names (`.init_array`, orphans), so the PIE crashes in its constructors; no BFD input is named `.rela.dyn`, GNU keeps every record | wrong-output | crates/bald-script-relocation-inputs/src/lib.rs:placement | `gnu_discarding_rela_dyn_name_keeps_orphan_relocation_pieces` | failing |
| A34-SCRIPTDYN-04 | GNU mode: `/DISCARD/` of `.gnu.hash`, `.hash`, `.gnu.version`, `.gnu.version_d` (or a needed `.gnu.version_r`) links into broken dynamic tables; GNU fails "could not find section X" (incomplete repair of A34-SCRIPT3-05) | accepts-invalid | crates/bald-layout-script-pass/src/lib.rs:check_discarded_plt | `gnu_discarding_hash_or_version_tables_fails` | fixed (related closeout verified on c172c4a513d8; outside selected 66) |
| A34-SCRIPTDYN-05 | ld.lld mode: a linker-made `.dynsym`/`.dynstr`/`.gnu.hash`/`.hash`/`.gnu.version`/`.rela.dyn`/`.dynamic` placed in an output with PROGBITS inputs links; LLD fails "section type mismatch" | accepts-invalid (low) | ld.lld-mode output type check of linker-made sections (crates/bald-elf-section-contracts checks inputs only) | `lld_linker_made_section_type_mismatch_is_an_error` | failing |
| A34-SCRIPTDYN-06 | GNU mode PHDRS: after an orphan note whose placement anchor has no `:phdr`, the following unassigned sections leave the inherited PT_NOTE (`.note.bar :hdr :note`, orphan `.note.foo`, `.text`: GNU NOTE = `.note.bar .note.foo .text`, bald stops at `.note.foo`) | wrong-output (low) | crates/bald-layout-script-phdr-members/src/lib.rs:note_orphans | `gnu_orphan_note_keeps_phdr_inheritance_for_following_sections` | fixed separately; related orphan-note PHDR repair outside selected recent100 |
| A34-SCRIPTDYN-07 | GNU mode: when a script's `.rela.dyn` patterns select dynamic-relocation inputs (`*(.rela.data*) *(.rela.got)`, or GNU's own default script via `-T`), the records are not sorted together: RELATIVE records are not first and DT_RELACOUNT is 1 or missing (GNU: sorted, RELACOUNT = all RELATIVE) | wrong-output (low) | crates/bald-output-dyn/src/lib.rs (pool-only sort), bald_layout_dyn_claims::write::relative_prefix | `gnu_script_selected_dynamic_relocations_are_sorted_together` | failing |
| A34-SCRIPTDYN-08 | ld.lld mode PHDRS: with `:relro` assignments and `DATA_SEGMENT_RELRO_END`, PT_GNU_RELRO stops at the last RELRO section (0x1000+0x110) instead of covering LLD's `.relro_padding` to the page (0x1000+0x1000); glibc rounds both ends down, so nothing is protected | wrong-output (hardening) | ld.lld-mode declared PT_GNU_RELRO extent (crates/bald-layout-script-segments/src/relro.rs padding not applied to PHDRS) | `lld_phdrs_relro_extends_over_relro_padding` | fixed |
| A34-SCRIPTDYN-09 | ld.lld mode: a PHDRS `PT_TLS` with no section assigned and STT_TLS symbols links (empty PT_TLS, TLS data never set up); LLD fails "has an STT_TLS symbol but doesn't have a PT_TLS segment" | accepts-invalid | crates/bald-elf-diagnostics/src/lib.rs:check (checks only for a missing PT_TLS declaration) | `lld_empty_declared_pt_tls_with_tls_symbols_fails` | fixed |
| A34-SCRIPTDYN-10 | GNU mode `-pie`: `INSERT BEFORE .got.plt` against the built-in script puts the sections after the RELRO end (outside PT_GNU_RELRO, `.got.plt` a page later); GNU inserts after `.got`, ahead of `DATA_SEGMENT_RELRO_END`, inside RELRO (bald agrees when the same script is given with `-T`) | wrong-output (low) | INSERT against the built-in GNU layout (bald-layout-assign-addresses/src/insert.rs, built-in RELRO end) | `gnu_insert_before_got_plt_precedes_builtin_relro_end` | fixed |
| A34-SCRIPTDYN-11 | ld.lld mode: INSERT AFTER/BEFORE use GNU's `insert_os_after` rule (after the previous section, past symbol assignments, ahead of a `.` assignment); LLD inserts right next to the named section (`a_end` 0x1003 vs 0x1002, `.c` 0x1102 vs 0x1002) | wrong-output | crates/bald-script-inserts/src/lib.rs:insert_position | `lld_insert_goes_next_to_the_named_section` | fixed |
| A34-SCRIPTDYN-12 | Both modes `-shared`: when a script folds the `foo` inputs into another output, `__start_foo`/`__stop_foo` are defined and exported as SHN_ABS 0; LLD leaves them undefined (UND, GLOB_DAT), GNU fails "undefined reference to `__start_foo'" (AArch64; x86-64 BFD crashes) | wrong-output | crates/bald-resolve-bind-undefined/src/lib.rs (start/stop bound by input section name) | `start_symbol_of_a_renamed_output_is_not_defined_in_shared` | fixed |
| A34-SCRIPTDYN-13 | ld.lld mode: the linker-made `.note.gnu.build-id` placed ahead of PROGBITS inputs keeps the output SHT_NOTE and gets a PT_NOTE spanning the other bytes; LLD makes the output PROGBITS with no PT_NOTE (bald does so for input notes) | wrong-output (low) | ld.lld-mode output type of linker-made note hosts | `lld_build_id_merged_with_progbits_makes_progbits` | fixed |
| A34-SCRIPTDYN-14 | ld.lld mode `-z pack-relative-relocs`: `/DISCARD/ : { *(.relr.dyn) }` drops every relative relocation (no RELA, no DT_RELR: pointers never relocated); LLD writes them as R_X86_64_RELATIVE in `.rela.dyn` | wrong-output | ld.lld-mode RELR routing for a discarded `.relr.dyn` | `lld_discarded_relr_falls_back_to_rela` | verified baseline-pass; already repaired before 37a1fd8053 (excluded from recent100) |
| A34-SCRIPTDYN-15 | GNU mode `-z pack-relative-relocs`: `/DISCARD/ : { *(.relr.dyn) }` fails "error[internal-invariant]: relative prefix writer ended at 0x18, expected 0x0" (or "relative relocations overrun .rela.dyn") when the script's `.rela.dyn` selects pieces, and is ignored (`.relr.dyn`/DT_RELR kept) otherwise; GNU emits the records as RELA | internal error | GNU-mode RELR routing (bald_layout_dyn_claims relative-prefix writer) | `gnu_discarded_relr_falls_back_to_rela` | verified baseline-pass; already repaired before 37a1fd8053 (excluded from recent100) |

Notes.

- -04 extends A34-SCRIPT3-05 (same check, more section names); count it with
  that entry if repairs are tallied per function. -14 and -15 are the same
  operation (`/DISCARD/` of `.relr.dyn`) in the two personalities, with
  different failures (dropped records vs internal error / ignored discard).
- -06: GNU ld gives an orphan its placement anchor's `:phdr` list
  (`lang_insert_orphan`, `after->phdrs`); 2.42 and 2.44 pick different
  anchors for notes, so `.note.bar :hdr` + `.text :hdr :note` puts an orphan
  note in PT_NOTE with 2.44 only. The test uses the case both versions agree on.
- -10 and -11 concern INSERT, found while placing dynamic sections; GNU mode
  with an explicit `-T` command list already follows `insert_os_after`.

These agreed with the references (and the outputs ran, x86-64 natively and
AArch64 under qemu): full `-shared` and `-pie` scripts with and without PHDRS
(FILEHDR/PHDRS, PT_PHDR/INTERP/DYNAMIC/GNU_RELRO/GNU_EH_FRAME/TLS/NOTE/
GNU_STACK), GNU's own default `-pie`/`-static -pie` scripts given with `-T`,
DT_INIT_ARRAY/DT_PLTGOT/DT_SYMTAB/DT_GNU_HASH with renamed or merged hosts,
`.got`/`.got.plt` order and merging (x86-64, AArch64) with
`_GLOBAL_OFFSET_TABLE_`, RELRO with non-RELRO sections inside the run and
without `DATA_SEGMENT_RELRO_END`, `-z now/lazy/norelro`, script symbols in
`-shared` (absolute, section-relative, `ABSOLUTE(.)`, `ADDR`/`SIZEOF` of
linker-made sections, HIDDEN, `-Bsymbolic*`, version scripts, `--export-dynamic`),
`__start_`/`__stop_` visibility and `--gc-sections`/`-z start-stop-gc`, KEEP
with exports, TLS placement/order/alignment (GD, IE, TLSDESC), NOLOAD in PIE,
`.eh_frame_hdr` placement (after `.eh_frame`, in the data segment, renamed
`.eh_frame`), `.preinit_array` in `-shared`, `.dynamic` in an R+X LOAD,
DT_TEXTREL with merged text, `-z separate-code` without page steps,
`/DISCARD/` of `.interp`, `.note.gnu.build-id`, `.eh_frame*`, `.init_array`
and `.tdata`, and empty/undeclared PT_DYNAMIC/PT_TLS in GNU mode.

Seen, not filed: GNU-mode PHDRS outputs whose linker-made `.dynamic`/`.interp`
are renamed or merged into another output (GNU writes no PT_DYNAMIC/PT_INTERP
and a broken image; bald makes them work); GNU's orphan `.note.gnu.property`
joining a script PT_INTERP; ld.lld-mode `.relro_padding` absent when PHDRS
leaves PT_GNU_RELRO empty (no loader effect); bald-lld's warning for a
discarded `.note.gnu.build-id` (LLD is silent); LLD writing 0 rather than the
addend at RELATIVE sites; ld.lld-mode note order for an empty `SECTIONS {}`;
and one GNU-mode `-pie` link (gcc crt objects, `--build-id --hash-style=gnu`,
SECTIONS with no output statements) where bald reserves one more program
header than it writes (a PT_NULL, `SIZEOF_HEADERS` 0x38 larger than GNU's
converged value) — not reduced to a self-contained input.
