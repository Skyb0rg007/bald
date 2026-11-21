//! Kept DSO demands strengthen only live regular weak references in GNU links.
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{ElfArgs, UndefAction};
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_elf_map::MapLayout;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId, SectionId};
use bald_resolve_types::{Definition, Resolution};

pub(crate) fn candidates(resolution: &Resolution<'_>, elf: &ElfArgs) -> Vec<GlobalId> {
    resolution
        .undefined
        .iter()
        .copied()
        .chain((resolution.undefined_tail..resolution.globals.len()).map(GlobalId::from_usize_unchecked))
        .filter(|id| {
            let global = &resolution.globals[id.index()];
            global.strong_reference().is_none()
                && !elf.linking.ignore_unresolved.iter().any(|name| name.as_bytes() == global.name())
                && matches!(global.def, Definition::WeakUndef | Definition::Dynamic { weak: true, .. })
        })
        .collect()
}
pub(crate) fn check(
    diagnostics: &Diagnostics,
    elf: &ElfArgs,
    files: &[FileRef],
    resolution: &Resolution,
    kept: &[&SharedObject],
    layout: MapLayout<'_, '_>,
    candidates: &[GlobalId],
) -> anyhow::Result<()> {
    for &id in candidates {
        let name = resolution.globals[id.index()].name();
        if kept.iter().any(|dso| dso.defs.contains_key(name))
            || !kept.iter().any(|dso| {
                dso.refs.iter().any(|reference| reference.name == name && reference.kind == DsoRefKind::Strong)
            })
            || !live_reference(files, resolution, layout, id)
        {
            continue;
        }
        let error = format!(
            "undefined reference to `{}` (strongly referenced by a linked shared library)",
            String::from_utf8_lossy(name)
        );
        match elf.linking.undef_action {
            UndefAction::Fail => return Err(bald_error::implementation::message(error)),
            UndefAction::Warn => diagnostics.warn(format_args!("{error}")),
            UndefAction::ReportOnly => {
                eprintln!("bald: error: {error} (--noinhibit-exec: writing the output anyway)")
            }
        }
    }
    Ok(())
}
/// Final imports retain regular and original IR requirements after optional providers drop.
pub(crate) fn check_imports(
    diagnostics: &Diagnostics,
    elf: &ElfArgs,
    (files, resolution): (&[FileRef], &Resolution),
    (dsos, kept): (&[SharedObject], &[&SharedObject]),
    (imports, strong_ir, layout): (&[GlobalId], &[bald_script_name::Name], MapLayout<'_, '_>),
) -> anyhow::Result<()> {
    for &id in imports {
        let global = &resolution.globals[id.index()];
        let (source, required) = match global.def {
            Definition::Dynamic { source, weak, .. } => (source, !weak || global.strong_reference().is_some()),
            Definition::WeakUndef | Definition::DeferredUndef => {
                (bald_resolve_types::DynamicSource::UNRESOLVED, global.strong_reference().is_some())
            }
            Definition::Section(_)
            | Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::DiscardedCommon { .. } => continue,
        };
        if source.dso().and_then(|id| dsos.get(id.index())).is_some_and(|provider| !provider.as_needed)
            || kept.iter().any(|dso| dso.definition(global.name()).is_some())
            || elf.linking.ignore_unresolved.iter().any(|name| name.as_bytes() == global.name())
            || !required && !strong_ir.iter().any(|name| name.as_bytes() == global.name())
            || !live_reference(files, resolution, layout, id)
        {
            continue;
        }
        let error = format!(
            "undefined reference to `{}` (no retained provider for its live reference)",
            String::from_utf8_lossy(global.name())
        );
        match elf.linking.undef_action {
            UndefAction::Fail => return Err(bald_error::implementation::message(error)),
            UndefAction::Warn => diagnostics.warn(format_args!("{error}")),
            UndefAction::ReportOnly => eprintln!("bald: error: {error} (--noinhibit-exec: writing the output anyway)"),
        }
    }
    Ok(())
}

fn live_reference(files: &[FileRef], resolution: &Resolution<'_>, layout: MapLayout<'_, '_>, id: GlobalId) -> bool {
    for (file, object) in files.iter().enumerate() {
        if !resolution.file_globals[file].contains(&id) {
            continue;
        }
        for (section, placement) in layout.placements[file].iter().enumerate() {
            if placement.out_sec == bald_layout_placement::DROPPED {
                continue;
            }
            let Ok(relocations) = object.relas_for(section) else {
                continue;
            };
            let input =
                InputSectionId::new(FileId::from_usize_unchecked(file), SectionId::from_usize_unchecked(section));
            for relocation in relocations.iter() {
                let symbol = relocation.sym() as usize;
                if symbol >= object.first_global
                    && resolution.file_globals[file].get(symbol - object.first_global) == Some(&id)
                    && object.symbols[symbol].is_undef()
                    && !layout
                        .deletions
                        .and_then(|deletions| deletions.section(input))
                        .is_some_and(|deletions| deletions.erased(relocation.r_offset))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// `-z nocopyreloc`: name each import that needed a COPY relocation, as
/// GNU ld and lld name the symbol a relocation they cannot satisfy is against.
#[cold]
pub fn no_copy_relocations(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    layout: &bald_layout_types::Layout<'_>,
    resolution: &bald_resolve_types::Resolution<'_>,
) -> anyhow::Result<()> {
    let Some(info) = layout.dynamic.info.as_ref().filter(|info| !info.metadata.copies.is_empty()) else {
        return Ok(());
    };
    let names: Vec<String> = (info.metadata.copies.iter())
        .map(|copy| format!("`{}`", diagnostics.symbol(resolution.globals[copy.global.index()].name())))
        .collect();
    anyhow::bail!("-z nocopyreloc: {} would need a COPY relocation; recompile with -fPIC", names.join(", "))
}
