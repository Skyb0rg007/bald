//! Architecture retry policy, separate from orchestration state.
use bald_aarch64_errata_types::Errata;
use bald_elf_types::Arch;
use bald_layout_errata as errata;
use bald_layout_options::Options;

#[derive(Clone, Copy)]
pub struct RetryOptions {
    pub arch: Arch,
    pub relax: bool,
    pub loongarch: Option<bool>,
    pub pinned: bool,
    pub optimize_bb_jumps: bool,
    pub aarch64_branch_range: i64,
    /// Errata to fix, and ARM's `--[no-]fix-cortex-a8` (None: by arch).
    pub errata: Errata,
    pub cortex_a8: Option<bool>,
}

#[inline]
pub fn options(opts: &Options<'_>) -> RetryOptions {
    let (errata, cortex_a8) = errata::requested(
        opts.image.relocatable,
        opts.target.errata,
        opts.target.arm.fix_cortex_a8,
    );
    RetryOptions {
        arch: opts.target.arch,
        relax: opts.target.relax,
        loongarch: (opts.target.arch.is_loongarch() && !opts.image.relocatable)
            .then_some(opts.target.relax && !opts.sections.emit_relocs),
        pinned: opts.script.sections.is_some()
            || !opts.script.section_start.is_empty()
            || opts.image.control.rodata_segment.is_some()
            || opts.image.control.ldata_segment.is_some(),
        optimize_bb_jumps: opts.target.optimize_bb_jumps && !opts.image.relocatable,
        aarch64_branch_range: match opts.target.arch {
            Arch::Arm | Arch::ArmBe => opts
                .target
                .aarch64_branch_range
                .min(bald_elf_arm::branch::THUNK_RANGE),
            // A PowerPC `bl` reaches ±32 MiB.
            Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc64Be => {
                opts.target.aarch64_branch_range.min(1 << 25)
            }
            Arch::X86_64
            | Arch::Aarch64
            | Arch::Riscv64
            | Arch::X86
            | Arch::Riscv32
            | Arch::Sh4
            | Arch::S390x
            | Arch::LoongArch64
            | Arch::LoongArch32
            | Arch::Sparc64
            | Arch::M68k
            | Arch::Aarch64Be
            | Arch::Riscv64Be
            | Arch::Riscv32Be
            | Arch::Sh4Be => opts.target.aarch64_branch_range,
        },
        errata,
        cortex_a8,
    }
}
