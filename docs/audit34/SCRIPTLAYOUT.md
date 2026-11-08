# Audit 34 (round 2) — linker-script layout semantics

Differential checks of SECTIONS/MEMORY/AT/OVERLAY/PROVIDE/ASSERT/orphan/segment
semantics against GNU ld 2.42 and ld.lld 23, bald run as `ld` and `ld.lld`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPTLAYOUT-01 | ld.lld mode, SECTIONS without PHDRS: kept zero-size output sections (the empty `.data` orphan, descriptions kept for `ADDR()`/symbols) are not PT_LOAD members, so a LOAD they head starts at the next section (p_vaddr/p_memsz) and takes the previous AT> offset (p_paddr); outside every LOAD the empty section's LMA is its VMA, so `objcopy -O binary` images grow | wrong-output (low) | crates/bald-layout-script-segments/src/lib.rs:layout_retained | crates/bald-layout-script-segments/tests/audit34_scriptlayout.rs::lld_kept_empty_sections_are_load_members | failing |
| A34-SCRIPTLAYOUT-02 | ld.lld mode `-z separate-code`/`-z separate-loadable-segments` with a SECTIONS script: no file padding after the last executable section, so non-code bytes share the file page mapped R+X | wrong-output | crates/bald-layout-script-segments/src/lib.rs:layout_retained; bald-layout-control script_separate_code | crates/bald/tests/audit34_scriptlayout.rs::lld_separate_code_pads_the_file_after_the_code_under_a_script | failing |
| A34-SCRIPTLAYOUT-03 | ld.lld mode `-N` with a script: a kept empty section with other permissions splits the single RWX LOAD | wrong-output (low) | crates/bald-layout-script-segments/src/lib.rs:layout_retained (zero-size branch) | crates/bald-layout-script-segments/tests/audit34_scriptlayout.rs::lld_omagic_empty_sections_do_not_split_the_load | fixed |
| A34-SCRIPTLAYOUT-04 | x86-64 static link whose only GOT-type references are TLS IE/LE: GNU mode emits a `.got.plt` + `_GLOBAL_OFFSET_TABLE_`, ld.lld mode's empty `.got` still aligns `.` (`.data` 0x10010 vs 0x1000b) | wrong-output (low) | x86-64 GOT creation for TLS relocs; bald-layout-script-state empty_backend_orphan | crates/bald/tests/audit34_scriptlayout.rs::static_tls_le_references_create_no_got | failing |
| A34-SCRIPTLAYOUT-05 | ld.lld mode OVERWRITE_SECTIONS without SECTIONS: an overwritten description sorts ahead of equal-rank orphans (`.a` before `.text`, `.b` before `.data`); LLD keeps input order (incomplete repair of F1660/F1871) | wrong-output (low) | crates/bald-layout-script-orphans/src/overwrite.rs (orphan sort key uses the command index) | crates/bald/tests/audit34_scriptlayout.rs::lld_overwrite_descriptions_keep_input_order_among_equal_rank_orphans | failing |
| A34-SCRIPTLAYOUT-06 | GNU mode: a `.` assignment reading a symbol assigned later in the script is evaluated with 0 and errors at once ("moved backwards", "runs past the end of the address space") or settles at the first-pass value; GNU ld skips it until the symbol is valid and links at the fixpoint | rejects-valid / wrong-output | crates/bald-layout-script-walk/src/walker.rs (moved_back), bald-layout-script-regions, GNU pass loop | crates/bald/tests/audit34_scriptlayout.rs::gnu_dot_assignments_reading_later_symbols_settle_like_gnu | failing |
| A34-SCRIPTLAYOUT-07 | GNU mode `SUBALIGN(n)` with n below an input's alignment lowers the output section's alignment to n (LLD's rule); GNU keeps max(n, natural), so the section and everything after it move | wrong-output | crates/bald-layout-script-walk/src/walker.rs:place_vma (`header_alignment(.., true)` ignores the personality) | crates/bald/tests/audit34_scriptlayout.rs::gnu_subalign_keeps_the_output_sections_natural_alignment | failing |
| A34-SCRIPTLAYOUT-08 | ld.lld mode: empty `.data`/`.bss` orphans between an `AT>` section and a plain `> ram` section do not reset LLD's inherited LMA offset, so `LOADADDR()`/p_paddr of the next section stay in the AT> region (incomplete repair of F2054) | wrong-output | ld.lld LMA history, crates/bald-layout-script-output/src/pass.rs / bald-layout-script-walk | crates/bald/tests/audit34_scriptlayout.rs::lld_empty_orphans_reset_the_inherited_load_offset | failing |
| A34-SCRIPTLAYOUT-09 | ld.lld mode: an `ONLY_IF_RO`/`ONLY_IF_RW` description that is dropped and contains a `.` assignment fails "invalid assignment to location counter"; LLD clears the body and links | rejects-valid | crates/bald-layout-script-walk/src/walker.rs:handle_command; crates/bald-script-rejected/src/lib.rs:walk | crates/bald/tests/audit34_scriptlayout.rs::lld_dropped_only_if_descriptions_ignore_their_dot_assignments | failing |
| A34-SCRIPTLAYOUT-10 | GNU mode: `SIZEOF`/`ADDR`/`LOADADDR`/`ALIGNOF` of a dropped ONLY_IF description evaluate to 0; GNU refuses "undefined section referenced in expression" | accepts-invalid (low) | GNU-mode section lookup for script expressions | crates/bald/tests/audit34_scriptlayout.rs::gnu_dropped_only_if_sections_are_undefined_in_expressions | failing |
| A34-SCRIPTLAYOUT-11 | GNU mode: a description with no AT/AT> after a *dropped* ONLY_IF `> ram AT> rom` description does not inherit its LMA region (GNU propagates it at parse time) | wrong-output (low) | GNU LMA-region inheritance (bald-layout-script-walk / -regions) | crates/bald/tests/audit34_scriptlayout.rs::gnu_lma_region_is_inherited_from_a_dropped_only_if_description | failing |
| A34-SCRIPTLAYOUT-12 | GNU mode: a `(READONLY)` description of writable inputs anchors read-only orphans (`.r` placed after it); GNU places them by input flags, after the following code section | wrong-output (low) | GNU orphan anchoring (bald-layout-script-flags orphans / bald-layout-script-orphans) | crates/bald/tests/audit34_scriptlayout.rs::gnu_readonly_type_does_not_anchor_read_only_orphans | failing |

Notes. A34-SCRIPTLAYOUT-07 is likely a one-argument fix (`header_alignment(.., inputs.lld)`)
and -09 likely an early return for ld.lld in `handle_command`. Neither was applied, because
neither could be checked against the whole-linker suite from this worktree.

These areas agreed with both references. MEMORY/`AT>`/`LOADADDR` chains
(including multiple LMA regions and region overflow), OVERLAY (LMA, `__load_*` symbols,
NOCROSSREFS), PROVIDE/PROVIDE_HIDDEN (DSO, `-u`, weak, chains), forward references outside
`.` assignments, ASSERT timing, `/DISCARD/` precedence and discarded-symbol diagnostics,
KEEP with `--gc-sections`, SORT_* nesting and init priority, `archive:member` patterns, data
commands and FILL on x86-64/aarch64_be/ppc64/s390x/sparcv9, NOBITS type deduction, symbol
type and size, `-r` scripts, and `--section-start`/`-Ttext` with scripts.

The following differences were not filed. Some are cosmetic: file offsets of NOBITS and
empty sections, NOP choice in code gaps, LLD's header LOAD p_filesz on AArch64, and
`sh_addralign` kept below the input alignment under an `ALIGN(8)` address. The `.dynamic`
spare tags in ld.lld mode apply to all layouts, not only to scripts. Some are GNU-internal
quirks: an orphan `.rela.dyn` inserted inside an OVERLAY, which breaks its LMA chain;
`(NOLOAD)` LMA after mixed NOBITS/PROGBITS; and flags of data-only sections that are referenced
forward. One belongs to round 1's parsing area: GNU mode accepts `ENTRY(0x1234)`, which GNU
rejects as a syntax error.
