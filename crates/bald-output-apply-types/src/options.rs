//! Option-derived policy consumed by relocation application and cache proofs.
use crate::RelocationLayout;
use bald_args_elf::{ArmOptions, CallNop};

/// A single snapshot shared by both relocation-reuse proof routes. Add an
/// option here whenever applying a relocation starts consulting it.
#[derive(Clone, Copy)]
pub struct RelocationOptions<'a> {
    pub lld: bool,
    pub arm: ArmOptions,
    pub x86_relax: bool,
    pub x86_call_nop: CallNop,
    pub pie: bool,
    pub shared: bool,
    pub dead_reloc: &'a [(String, u64)],
}
impl<'a> RelocationOptions<'a> {
    pub fn of(layout: RelocationLayout<'a, '_>) -> Self {
        Self {
            lld: layout.lld,
            arm: layout.arm,
            x86_relax: layout.x86_relax,
            x86_call_nop: layout.x86_call_nop,
            pie: layout.pie,
            shared: layout.shared,
            dead_reloc: layout.dead_reloc,
        }
    }
    /// Fixed-width policy words avoid Debug formatting and allocation on
    /// every transformed section, including non-ARM sections.
    pub fn words(self) -> [u64; 2] {
        let arm = self.arm;
        [
            u64::from(self.lld)
                | u64::from(self.shared) << 1
                | u64::from(self.pie) << 2
                | u64::from(self.x86_relax) << 3
                | u64::from(self.x86_call_nop.suffix) << 4
                | u64::from(self.x86_call_nop.byte) << 8,
            u64::from(arm.target1_rel)
                | arm.target2.map_or(0, |v| v as u64 + 1) << 1
                | u64::from(arm.bare_metal) << 3
                | (arm.fix_v4bx as u64) << 4
                | u64::from(arm.long_plt) << 6
                | u64::from(arm.merge_exidx) << 7
                | u64::from(arm.fix_arm1176) << 8
                | arm.fix_cortex_a8.map_or(0, |v| u64::from(v) + 1) << 9
                | (arm.vfp11 as u64) << 11
                | (arm.stm32l4xx as u64) << 13,
        ]
    }
}
