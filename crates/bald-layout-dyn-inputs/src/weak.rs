//! Settle weak references after --as-needed has chosen their providers.
use bald_input_types::GlobalId;
use bald_layout_dyn_select::DynamicSelection;
use bald_reloc_scan::GF_UNDEFINED_WEAK;
use bald_resolve_types::{Definition, Resolution};
/// GNU x86-64 resolves an undefined weak symbol globally to zero once a
/// live, direct reference requires a link-time value. Reuse scan demands so
/// neither a second relocation walk nor a dense symbol-table pass is needed.
pub fn direct_zero(
    imports: &mut Vec<GlobalId>,
    kinds: &bald_layout_dyn_select::ImportFlags,
    flags: &mut [u8],
    pie: bool,
    settle_data: bool,
) {
    imports.retain(|id| {
        let refs = kinds[id];
        if flags[id.index()] & GF_UNDEFINED_WEAK != 0
            && (if pie {
                (refs.0 & bald_layout_dyn_select::RefFlags::WEAK_CODE_ZERO != 0)
                    || (settle_data
                        && !refs.direct()
                        && !refs.got()
                        && !refs.plt_call() && !refs.tls())
            } else {
                refs.direct() || refs.0 & bald_layout_dyn_select::RefFlags::WEAK_CODE_ZERO != 0
            })
        {
            flags[id.index()] = GF_UNDEFINED_WEAK;
            false
        } else {
            true
        }
    });
}
/// Only used under -z nodynamic-undefined-weak. A discarded provider must
/// behave as if it had never defined the name: no loader records or PLT.
/// Keep already allocated GOT slots; their locally bound value will be zero.
pub fn localize(
    resolution: &Resolution<'_>,
    selection: &mut DynamicSelection,
    imports: &mut Vec<GlobalId>,
    flags: &mut [u8],
) {
    for (&id, metadata) in &selection.effective_dynamic {
        if metadata.source.dso().is_none()
            && matches!(
                resolution.globals[id.index()].def,
                Definition::Dynamic { weak: true, .. }
            )
        {
            flags[id.index()] = GF_UNDEFINED_WEAK;
        }
    }
    imports.retain(|id| flags[id.index()] != GF_UNDEFINED_WEAK);
    selection
        .participating_naked
        .retain(|id| flags[id.index()] != GF_UNDEFINED_WEAK);
}
/// Publish the final binding once parallel layout readers have joined.
/// Iterate the existing undefined candidates, not the whole symbol table.
pub fn settle(resolution: &mut Resolution<'_>, flags: &[u8]) {
    for index in resolution
        .undefined
        .iter()
        .map(|id| id.index())
        .chain(resolution.undefined_tail..resolution.globals.len())
    {
        if flags[index] == GF_UNDEFINED_WEAK
            && matches!(
                resolution.globals[index].def,
                Definition::Dynamic { weak: true, .. }
            )
        {
            resolution.globals[index].def = Definition::WeakUndef;
        }
    }
}
/// GNU chooses as-needed libraries before GC. Settle discarded weak or waived
/// definitions before parallel readers classify relocations, exactly as if
/// those libraries had never supplied the name.
pub fn settle_dropped<'link>(
    files: &[bald_input_types::FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &mut Resolution<'link>,
    mut options: bald_layout_dyn_select::SelectionOptions<'_>,
    dynamic_weak: Option<bool>,
) -> anyhow::Result<()> {
    if !dsos.iter().any(|dso| dso.as_needed) {
        return Ok(());
    }
    let waive_regular = options.unresolved.undef_action != bald_args_elf::UndefAction::Fail
        || matches!(
            options.unresolved.unresolved,
            bald_args_elf::Unresolved::IgnoreAll | bald_args_elf::Unresolved::IgnoreInObjectFiles
        );
    let candidates: Vec<GlobalId> = resolution
        .undefined
        .iter()
        .copied()
        .chain(
            (resolution.undefined_tail..resolution.globals.len())
                .map(GlobalId::from_usize_unchecked),
        )
        .filter(|id| {
            matches!(
                resolution.globals[id.index()].def,
                Definition::Dynamic { weak, .. } if weak || waive_regular
            )
        })
        .collect();
    if candidates.is_empty() {
        return Ok(());
    }
    // Report warned references before demotion hides their discarded provider.
    if options.unresolved.undef_action == bald_args_elf::UndefAction::Fail {
        options.unresolved.no_undefined = false;
        options.unresolved.unresolved = bald_args_elf::Unresolved::IgnoreAll;
        options.unresolved.allow_shlib_undefined = true;
    }
    let flags = if waive_regular {
        bald_layout_dyn_select::ImportFlags::Sparse(
            candidates
                .iter()
                .map(|&id| {
                    (
                        id,
                        bald_layout_dyn_select::RefFlags(bald_layout_dyn_select::RefFlags::DIRECT),
                    )
                })
                .collect(),
        )
    } else {
        bald_layout_dyn_select::ImportFlags::default()
    };
    let selected = bald_layout_dyn_select::select_dynamic_inputs(
        files,
        dsos,
        resolution,
        options,
        &flags,
        &candidates,
        &resolution.strong_dynamic_references,
    )?;
    for id in candidates {
        if selected
            .effective_dynamic
            .get(&id)
            .is_some_and(|metadata| metadata.source.dso().is_none())
        {
            let global = &mut resolution.globals[id.index()];
            let weak = matches!(global.def, Definition::Dynamic { weak: true, .. });
            if (!weak || options.lld || options.unresolved.shared || dynamic_weak == Some(true))
                && global.name.contains(&b'@')
            {
                continue; // A missing version still requires an undefined-version diagnostic.
            }
            global.def = if options.unresolved.shared && !(weak && dynamic_weak == Some(false)) {
                Definition::Dynamic {
                    source: bald_resolve_types::DynamicSource::UNRESOLVED,
                    sym_type: global.unresolved_type(),
                    size: 0,
                    weak,
                }
            } else {
                Definition::WeakUndef
            };
        }
    }
    Ok(())
}
