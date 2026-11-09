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
| A34-SCRIPTDYN-04 | GNU mode: `/DISCARD/` of `.gnu.hash`, `.hash`, `.gnu.version`, `.gnu.version_d` (or a needed `.gnu.version_r`) links into broken dynamic tables; GNU fails "could not find section X" (incomplete repair of A34-SCRIPT3-05) | accepts-invalid | crates/bald-layout-script-pass/src/lib.rs:check_discarded_plt | `gnu_discarding_hash_or_version_tables_fails` | failing |
| A34-SCRIPTDYN-05 | ld.lld mode: a linker-made `.dynsym`/`.dynstr`/`.gnu.hash`/`.hash`/`.gnu.version`/`.rela.dyn`/`.dynamic` placed in an output with PROGBITS inputs links; LLD fails "section type mismatch" | accepts-invalid (low) | ld.lld-mode output type check of linker-made sections (crates/bald-elf-section-contracts checks inputs only) | `lld_linker_made_section_type_mismatch_is_an_error` | failing |
| A34-SCRIPTDYN-06 | GNU mode PHDRS: after an orphan note whose placement anchor has no `:phdr`, the following unassigned sections leave the inherited PT_NOTE (`.note.bar :hdr :note`, orphan `.note.foo`, `.text`: GNU NOTE = `.note.bar .note.foo .text`, bald stops at `.note.foo`) | wrong-output (low) | crates/bald-layout-script-phdr-members/src/lib.rs:note_orphans | `gnu_orphan_note_keeps_phdr_inheritance_for_following_sections` | failing |
| A34-SCRIPTDYN-07 | GNU mode: when a script's `.rela.dyn` patterns select dynamic-relocation inputs (`*(.rela.data*) *(.rela.got)`, or GNU's own default script via `-T`), the records are not sorted together: RELATIVE records are not first and DT_RELACOUNT is 1 or missing (GNU: sorted, RELACOUNT = all RELATIVE) | wrong-output (low) | crates/bald-output-dyn/src/lib.rs (pool-only sort), bald_layout_dyn_claims::write::relative_prefix | `gnu_script_selected_dynamic_relocations_are_sorted_together` | failing |
