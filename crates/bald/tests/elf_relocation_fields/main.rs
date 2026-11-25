//! ELF relocation field arithmetic, relaxation and the binding of relocation sites on each target.
//!
//! Each module holds the regression tests for one subject.

mod aarch64_checked_fields;
mod aarch64_tls_ie_registers;
mod cross_target_arithmetic_and_binding;
mod discarded_target_policy;
mod dynamic_record_coordinates;
mod edge_fields;
mod expressions_after_folding_and_deletion;
mod gnu_arm_tls_call_relaxes_to_mov;
mod gnu_ld_to_le_dtpoff64;
mod gnu_movw_gotpcrel;
mod i386_and_arm32_fields;
mod i386_loongarch_ppc32_fields;
mod lld_aarch64_tprel_hi12_nop;
mod m68k_s390x_sh4_sparc64_fields;
mod relative_word_addresses;
mod relaxation_with_dynamic_sites;
mod riscv_import_addresses;
mod riscv_pc_relative_binding;
mod riscv_zero_target_calls;
mod runtime_weak_gd_and_call_binding;
mod s390x_long_displacements;
mod s390x_weak_address_addends;
mod size_gotoff_and_pc_relative_binding;
mod sparc_rela_immediates;
mod weak_dispatch_tables;
mod weak_tls_instruction_forms;
