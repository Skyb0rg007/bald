//! The view of a finished layout that range-extension thunk planning reads.

use bald_elf_types::Arch;
use bald_layout_types::Layout;
use bald_reloc_scan_ppc32::calls::Calls;
use bald_resolve_types::Resolution;

/// Everything `veneer::plan`, `veneer::finalize` and branch routing need from
/// `layout`: section and symbol addresses plus each target's call conventions.
pub fn of<'view, 'link>(
    layout: &'view Layout<'link>,
    resolution: &'view Resolution<'link>,
) -> bald_veneer_calls::VeneerLayout<'view, 'link> {
    let (dynamic, arch) = (layout.dynamic.info.as_ref(), layout.target.arch);
    bald_veneer_calls::VeneerLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        arm: arch.is_arm().then(|| bald_elf_arm::branch::BranchContext {
            plt: (layout.dynamic.info.as_ref())
                .and_then(|dynamic| dynamic.layout.plt.entries())
                .map(|plt| &layout.sections.outsecs[plt.code.index()])
                .map_or((0, 0), |plt| (plt.addr, plt.addr + plt.size)),
            shared: layout.dynamic.shared,
            no_blx: arm_branch(layout).0,
            pre_v7: arm_branch(layout).1,
        }),
        ppc32: (arch == Arch::Ppc32).then(|| Calls::of(resolution, layout)),
        shared_plt: bald_veneer_calls::SharedPlt::of(&resolution.file_globals, layout),
        bti: arch.is_aarch64() && layout.metadata.landing_pads,
        ppc64: arch.is_ppc64().then(|| {
            bald_ppc64_calls::Calls::new(
                resolution,
                &layout.symbols.values,
                &layout.relocations.global_flags,
                layout.dynamic.shared,
                &layout.sections.outsecs,
                dynamic.and_then(|dynamic| {
                    let plt = dynamic.layout.plt.entries()?;
                    let code = &layout.sections.outsecs[plt.code.index()];
                    Some((code.addr + plt.header_size, &dynamic.metadata.plt_map))
                }),
                layout.target.arch == Arch::Ppc64V1,
            )
        }),
    }
}

/// 32-bit ARM's (no BLX, pre-ARMv7) for the merged Tag_CPU_arch.
fn arm_branch(layout: &Layout<'_>) -> (bool, bool) {
    let target = &layout.target;
    bald_elf_arm::branch::BranchContext::for_arch(target.arm_cpu_arch, target.arm.fix_arm1176)
}
