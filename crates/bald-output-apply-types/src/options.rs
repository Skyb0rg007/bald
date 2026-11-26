use bald_args_elf::{ArmOptions, CallNop};

/// A single snapshot shared by both relocation-reuse proof routes. Add an
/// option here whenever applying a relocation starts consulting it.
#[derive(Clone, Copy)]
pub struct RelocationOptions<'a> {
    pub suppress_textrel: bool,
    pub report_errors: bool,
    pub lld: bool,
    pub noinhibit_exec: bool,
    pub arm: ArmOptions,
    pub arm_cpu_arch: u64,
    pub arm_thumb_only: bool,
    pub x86_relax: bool,
    pub x86_call_nop: CallNop,
    pub pie: bool,
    pub shared: bool,
    pub dead_reloc: &'a [(String, u64)],
}
impl<'a> RelocationOptions<'a> {
    /// Fixed-width policy words avoid Debug formatting and allocation on
    /// every transformed section, including non-ARM sections.
    pub fn words(self) -> [u64; 2] {
        let Self {
            suppress_textrel,
            report_errors,
            lld,
            noinhibit_exec,
            arm,
            arm_cpu_arch,
            arm_thumb_only,
            x86_relax,
            x86_call_nop,
            pie,
            shared,
            dead_reloc: _,
        } = self;
        let ArmOptions {
            target1_rel,
            target2,
            bare_metal,
            fix_v4bx,
            long_plt,
            pic_veneer,
            merge_exidx,
            fix_arm1176,
            fix_cortex_a8,
            vfp11,
            stm32l4xx,
        } = arm;
        let CallNop { suffix, byte } = x86_call_nop;
        [
            u64::from(lld)
                | u64::from(shared) << 1
                | u64::from(pie) << 2
                | u64::from(x86_relax) << 3
                | u64::from(suffix) << 4
                | u64::from(report_errors) << 5
                | u64::from(suppress_textrel) << 6
                | u64::from(noinhibit_exec) << 7
                | u64::from(byte) << 8,
            u64::from(target1_rel)
                | target2.map_or(0, |v| v as u64 + 1) << 1
                | u64::from(bare_metal) << 3
                | (fix_v4bx as u64) << 4
                | u64::from(long_plt) << 6
                | u64::from(merge_exidx) << 7
                | u64::from(fix_arm1176) << 8
                | fix_cortex_a8.map_or(0, |v| u64::from(v) + 1) << 9
                | (vfp11 as u64) << 11
                | (stm32l4xx as u64) << 13
                | arm_cpu_arch.min(23) << 16
                | u64::from(pic_veneer) << 21
                | u64::from(arm_thumb_only) << 22,
        ]
    }
}
