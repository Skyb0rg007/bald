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
        ppc64_thunks: bald_elf_ppc64::ThunkPolicy {
            toc: layout.synthetic.ppc64_toc,
            save_restore: layout.synthetic.ppc64_save_restore,
            power10: layout.target.ppc64_power10_stubs,
        },
        lld: layout.target.lld,
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        symbol_flags: &layout.symbols.symbol_flags,
        lazy_locals: layout.symbols.lazy_locals.then_some(bald_layout_local_value::LocalLayout {
            placements: &layout.sections.placements,
            outsecs: &layout.sections.outsecs,
            merge: &layout.sections.merge,
            eh: &layout.synthetic.eh,
            eh_sec: layout.synthetic.eh_sec,
        }),
        resolution: Some(resolution),
        arm: arch.is_arm().then(|| bald_elf_arm::branch::BranchContext {
            plt: (layout.dynamic.info.as_ref())
                .and_then(|dynamic| dynamic.layout.plt.entries())
                .map(|plt| &layout.sections.outsecs[plt.code])
                .map_or((0, 0), |plt| (plt.addr, plt.addr + plt.size)),
            shared: layout.dynamic.shared,
            no_blx: bald_elf_arm::branch::BranchContext::no_blx(
                layout.target.arm_cpu_arch,
                layout.target.arm.fix_arm1176,
            ),
            style: arm_thunk_style(layout),
        }),
        ppc32: (arch == Arch::Ppc32).then(|| Calls::of(resolution, layout)),
        shared_plt: bald_veneer_calls::SharedPlt::of(resolution, layout),
        weak_plt: bald_veneer_calls::WeakPlt::of(resolution, layout),
        bti: arch.is_aarch64() && layout.metadata.landing_pads,
        ppc64: arch.is_ppc64().then(|| {
            bald_ppc64_calls::Calls::new(
                resolution,
                (&layout.symbols.values, &layout.symbols.symbol_flags),
                &layout.relocations.global_flags,
                layout.dynamic.shared,
                layout.synthetic.ifunc_sections.as_ref().map(|_| {
                    (layout.synthetic.iplt_addr, layout.synthetic.iplt.keys.len() as u64, layout.synthetic.igot_addr)
                }),
                dynamic.and_then(|dynamic| {
                    let plt = dynamic.layout.plt.entries()?;
                    let code = &layout.sections.outsecs[plt.code];
                    Some((code.addr + plt.header_size, &dynamic.metadata.plt_map))
                }),
                layout.target.arch == Arch::Ppc64V1,
            )
        }),
    }
}

/// 32-bit ARM's thunk code for the merged attributes and the image.
pub(crate) fn arm_thunk_style(layout: &Layout<'_>) -> bald_elf_arm::branch::ThunkStyle {
    let (target, pic) = (&layout.target, layout.image.pie || layout.dynamic.shared || layout.target.arm.pic_veneer);
    bald_elf_arm::branch::ThunkStyle::new(target.arm_cpu_arch, target.arm_m_profile, pic)
        .without_literals(layout.sections.outsecs.iter().any(|s| s.flags & 0x2000_0000 != 0))
}
