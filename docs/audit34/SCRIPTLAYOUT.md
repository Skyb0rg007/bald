# Audit 34 (round 2) — linker-script layout semantics

Differential checks of SECTIONS/MEMORY/AT/OVERLAY/PROVIDE/ASSERT/orphan/segment
semantics against GNU ld 2.42 and ld.lld 23, bald run as `ld` and `ld.lld`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPTLAYOUT-01 | ld.lld mode, SECTIONS without PHDRS: kept zero-size output sections (the empty `.data` orphan, descriptions kept for `ADDR()`/symbols) are not PT_LOAD members, so a LOAD they head starts at the next section (p_vaddr/p_memsz) and takes the previous AT> offset (p_paddr) | wrong-output (low) | crates/bald-layout-script-segments/src/lib.rs:layout_retained | crates/bald-layout-script-segments/tests/audit34_scriptlayout.rs::lld_kept_empty_sections_are_load_members | failing |
| A34-SCRIPTLAYOUT-02 | ld.lld mode `-z separate-code`/`-z separate-loadable-segments` with a SECTIONS script: no file padding after the last executable section, so non-code bytes share the file page mapped R+X | wrong-output | crates/bald-layout-script-segments/src/lib.rs:layout_retained; bald-layout-control script_separate_code | crates/bald/tests/audit34_scriptlayout.rs::lld_separate_code_pads_the_file_after_the_code_under_a_script | failing |
| A34-SCRIPTLAYOUT-03 | ld.lld mode `-N` with a script: a kept empty section with other permissions splits the single RWX LOAD | wrong-output (low) | crates/bald-layout-script-segments/src/lib.rs:layout_retained (zero-size branch) | crates/bald-layout-script-segments/tests/audit34_scriptlayout.rs::lld_omagic_empty_sections_do_not_split_the_load | fixed |
| A34-SCRIPTLAYOUT-04 | x86-64 static link whose only GOT-type references are TLS IE/LE: GNU mode emits a `.got.plt` + `_GLOBAL_OFFSET_TABLE_`, ld.lld mode's empty `.got` still aligns `.` (`.data` 0x10010 vs 0x1000b) | wrong-output (low) | x86-64 GOT creation for TLS relocs; bald-layout-script-state empty_backend_orphan | crates/bald/tests/audit34_scriptlayout.rs::static_tls_le_references_create_no_got | failing |
