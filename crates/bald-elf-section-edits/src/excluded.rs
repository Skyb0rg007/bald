//! Cold provenance for excluded definitions that resolution left unresolved.
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHF_LINK_ORDER, STB_WEAK};
use bald_input_types::{FileRef, InputSymbolId};
use bald_layout_bin_names::is_eh_frame_section;
use bald_resolve_types::{Definition, DynamicSource, Resolution};
use bald_script_sections::Sections;

#[derive(Default)]
pub(super) struct Definitions {
    missing: Vec<Option<InputSymbolId>>,
    earlier_lld: Vec<InputSymbolId>,
}
impl Definitions {
    pub(super) fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.earlier_lld.is_empty()
    }
}

pub(super) fn unresolved_definitions(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    lld: bool,
) -> Definitions {
    let mut candidates = Definitions::default();
    for (file, object) in files.iter().enumerate() {
        if !object.section_features.has_excluded(lld) {
            continue;
        }
        for (offset, symbol) in object.symbols[object.first_global..].iter().enumerate() {
            let index = object.first_global + offset;
            if symbol.binding() == STB_WEAK
                || !object.sym_real_section(index).is_some_and(|section| {
                    object.sections[section.index()].sh_flags & SHF_EXCLUDE != 0
                })
            {
                continue;
            }
            let global = resolution.file_globals[file][offset].index();
            if lld
                && matches!(resolution.globals[global].def,
                Definition::Section(winner) if file < winner.file.index())
            {
                // Input order also sorts this sparse per-input provenance list.
                candidates
                    .earlier_lld
                    .push(InputSymbolId::from_usize_unchecked(file, index));
                continue;
            }
            if !matches!(
                resolution.globals[global].def,
                Definition::WeakUndef
                    | Definition::Dynamic {
                        source: DynamicSource::UNRESOLVED,
                        ..
                    }
            ) {
                continue;
            }
            if candidates.missing.is_empty() {
                candidates.missing.resize(resolution.globals.len(), None);
            }
            candidates.missing[global] = Some(InputSymbolId::from_usize_unchecked(file, index));
        }
    }
    candidates
}

/// Restore only definitions actually named by surviving allocated relocations.
/// Real regular/DSO winners, unused exclusions and dead metadata stay unchanged.
pub(super) fn restore_referenced(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    gone: &[Vec<bool>],
    script: Option<&Sections>,
    resolution: &mut Resolution<'_>,
    mut candidates: Definitions,
    (diagnostics, report_only): (&bald_args_diagnostics::Diagnostics, bool),
) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    for (file, object) in files.iter().enumerate() {
        for (section, header) in object.sections.iter().enumerate() {
            let name = object.section_name(header);
            if header.sh_flags & SHF_ALLOC == 0
                || discarded[file].as_ref().is_some_and(|mask| mask[section])
                || gone[file].get(section) == Some(&true)
                || is_eh_frame_section(name)
                || name == b".gcc_except_table"
                || (header.sh_flags & SHF_LINK_ORDER != 0
                    && gone[file].get(header.sh_link as usize) == Some(&true))
                || script.is_some_and(|script| {
                    bald_layout_script_flags::input_relocations_discarded(
                        script,
                        object.origin.source(object.name),
                        name,
                        header.sh_flags,
                    )
                })
            {
                continue;
            }
            for relocation in object.relas_for(section)? {
                if relocation.rtype() == 0 {
                    continue;
                }
                let Some(offset) = (relocation.sym() as usize).checked_sub(object.first_global)
                else {
                    continue;
                };
                let symbol = relocation.sym() as usize;
                if candidates
                    .earlier_lld
                    .binary_search_by_key(&(file, symbol), |definition| {
                        (definition.file.index(), definition.sym.index())
                    })
                    .is_ok()
                {
                    let target = object.sym_real_section(symbol).unwrap();
                    let text = format!(
                        "`{}' referenced in section `{}' of {}: defined in discarded section `{}'",
                        diagnostics.symbol(object.sym_name(&object.symbols[symbol])),
                        String::from_utf8_lossy(name),
                        object.name,
                        String::from_utf8_lossy(
                            object.section_name(&object.sections[target.index()])
                        ),
                    );
                    if !report_only {
                        return Err(bald_error::invalid_invocation(text));
                    }
                    diagnostics.warn(format_args!("{text}"));
                }
                if let Some(global) = resolution.file_globals[file].get(offset)
                    && let Some(definition) = candidates
                        .missing
                        .get_mut(global.index())
                        .and_then(Option::take)
                {
                    resolution.globals[global.index()].def = Definition::Section(definition);
                }
            }
        }
    }
    Ok(())
}
