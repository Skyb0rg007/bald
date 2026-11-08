# Audit 34 — ATTRS (per-object ABI metadata merged into ELF output)

Area: ELF header `e_flags` merging, `.riscv.attributes`, `.ARM.attributes`,
PowerPC `.gnu.attributes`, GNU property notes, `.note.GNU-stack`.
References: GNU ld 2.42 (native x86, aarch64/riscv64 cross, and the Ubuntu
`binutils-{arm-linux-gnueabihf,powerpc*,s390x,sparc64,...}` 2.42 cross
linkers), pinned ld.lld 23.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-ATTRS-01 | ARM: Tag_ABI_WMMX_args mismatch linked; GNU refuses | wrong-output (incompatible objects linked) | bald-arm-attributes/src/lib.rs `merge_for` | crates/bald-arm-attributes/tests/audit34_attrs.rs::a34_attrs_01_wmmx_args_mismatch_is_refused | fixed |
| A34-ATTRS-02 | ARM: Tag_ABI_FP_16bit_format IEEE vs alternative linked; GNU refuses | wrong-output (incompatible objects linked) | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_02_fp16_format_mismatch_is_refused | fixed |
| A34-ATTRS-03 | ARM: Tag_PCS_config takes the largest value; GNU keeps the first nonzero (warns) | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_03_pcs_config_keeps_the_first_platform | fixed |
| A34-ATTRS-04 | ARM: Tag_ABI_enum_size 3 (forced wide) not replaced by a later input's size | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_04_forced_wide_enums_take_the_input_size | fixed |
| A34-ATTRS-05 | ARM: Tag_Virtualization_use 1 + 2 gives 2; GNU unions the bits (3) | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_05_virtualization_use_unions_the_bits | fixed |
| A34-ATTRS-06 | ARM: Tag_MPextension_use_legacy (70) written to the output; GNU moves it to tag 42 (and refuses a conflicting pair) | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_06_legacy_mpextension_moves_to_the_current_tag | fixed |
| A34-ATTRS-07 | ARM: Tag_DSP_extension merged as largest value; GNU's rule depends on Tag_CPU_arch/profile | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_07_dsp_extension_follows_the_architecture | failing |
| A34-ATTRS-08 | ARM: Tag_DIV_use merged as largest value; GNU uses forbid_div/accept_div over the architecture | wrong-output | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_08_div_use_follows_the_architecture | failing |
| A34-ATTRS-09 | ARM: SB-relative Tag_ABI_PCS_RW_data with R9 used as a general register linked; GNU refuses | wrong-output (incompatible objects linked) | bald-arm-attributes/src/lib.rs `merge_for` | ...::a34_attrs_09_sb_relative_data_conflicts_with_r9_use | fixed |
| A34-ATTRS-10 | ARM: an input whose attribute bytes equal the previous input's is skipped, but GNU's merge is not idempotent (HardFP_use 3 without FP_arch) | wrong-output | bald-arm-attributes/src/lib.rs `merge_attributes_for` | ...::a34_attrs_10_identical_inputs_are_still_merged | failing |
| A34-ATTRS-11 | RISC-V: merged arch strings refused for "h and zhinx" (h is the hypervisor extension) and, in GNU mode, for f + zfinx from different objects | wrong-output (valid link refused) | bald-layout-bin-attrs/src/lib.rs `merge_arch_strings` | crates/bald-layout-bin-attrs/tests/audit34_attrs.rs::a34_attrs_11_merged_arch_strings_are_not_conflict_checked_like_lld | fixed |
| A34-ATTRS-12 | RISC-V ld.lld mode: attributes written in tag order; LLD 23 writes integers first (DenseMap order), then strings | wrong-output (section bytes) | bald-layout-bin-attrs/src/lib.rs `encode_riscv_attributes` | ...::a34_attrs_12_lld_writes_integer_riscv_attributes_first | fixed |
| A34-ATTRS-13 | RISC-V ld.lld mode: only tag 16 stops the parse; LLVM stops (and drops the rest) at any unknown tag below 32 | wrong-output | bald-layout-bin-attrs/src/lib.rs `parse_riscv_attributes` | ...::a34_attrs_13_lld_stops_at_any_unknown_low_riscv_tag | fixed |
| A34-ATTRS-14 | PowerPC `.gnu.attributes`: unknown tags and undefined value bits copied to the output, struct-return 3 refused; GNU keeps only the known fields | wrong-output (and valid link refused) | bald-ppc32-attributes/src/lib.rs `merge` | crates/bald-ppc32-attributes/tests/audit34_attrs.rs::a34_attrs_14_ppc_attributes_keep_only_the_known_fields | fixed |
