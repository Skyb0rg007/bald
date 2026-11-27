use rayon::prelude::*;

use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};

/// Warn, as ld does, where a common symbol met another common symbol or was
/// overridden by a real definition. GNU also warns about incompatible metadata.
pub fn warn_common(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    dsos: &[bald_dynamic::SharedObject<'_>],
    lld: bool,
    requested: bool,
) {
    if !resolution.has_common || (lld && !requested) {
        return;
    }
    let mut messages = Vec::new();
    if requested {
        let mut commons: Vec<GlobalId> = files
            .par_iter()
            .enumerate()
            .flat_map_iter(|(file, object)| {
                let globals = &resolution.file_globals[file];
                object.symbols[object.first_global.min(object.symbols.len())..]
                    .iter()
                    .zip(globals.iter())
                    .filter(|(symbol, _)| symbol.is_common())
                    .map(|(_, &global)| global)
                    .collect::<Vec<_>>()
            })
            .collect();
        commons.par_sort_unstable();
        let weak_definitions: rustc_hash::FxHashSet<GlobalId> = if lld {
            files
                .iter()
                .enumerate()
                .flat_map(|(file, object)| {
                    object.symbols[object.first_global.min(object.symbols.len())..]
                        .iter()
                        .zip(resolution.file_globals[file].iter())
                        .filter(|(symbol, _)| {
                            !symbol.is_undef() && !symbol.is_common() && symbol.binding() == bald_elf_types::STB_WEAK
                        })
                        .map(|(_, &id)| id)
                })
                .collect()
        } else {
            rustc_hash::FxHashSet::default()
        };
        for run in commons.chunk_by(|a, b| a == b) {
            let global = &resolution.globals[run[0].index()];
            let name = diagnostics.symbol(global.name());
            let dynamic = (!lld)
                .then(|| dsos.iter().find_map(|dso| dso.definition(global.name()).map(|sym| (*sym, dso))))
                .flatten();
            if matches!(global.def, Definition::Section(_) | Definition::Dynamic { .. })
                || dynamic.is_some()
                || weak_definitions.contains(&run[0])
            {
                messages.push((format!("common of `{name}' overridden by definition"), None));
            } else if run.len() > 1 {
                messages.push((format!("multiple common of `{name}'"), None));
            }
        }
    }
    if !lld {
        for (file_index, object) in files.iter().enumerate() {
            for (symbol, &id) in object.symbols[object.first_global.min(object.symbols.len())..]
                .iter()
                .zip(resolution.file_globals[file_index].iter())
            {
                if !symbol.is_common() {
                    continue;
                }
                let global = &resolution.globals[id.index()];
                let name = diagnostics.symbol(global.name());
                let definition = if let Definition::Section(def) = global.def {
                    let owner = files[def.file.index()];
                    let selected = &owner.symbols[def.sym.index()];
                    let alignment = owner.sym_real_section(def.sym.index()).map_or(0, |sec| {
                        let section = &owner.sections[sec.index()];
                        let align = section.sh_addralign.max(1);
                        if selected.st_value == 0 {
                            align
                        } else {
                            align.min(1u64 << selected.st_value.trailing_zeros())
                        }
                    });
                    Some((selected.st_size, alignment, owner.name))
                } else {
                    // A strong, sized .bss-style definition in a shared object
                    // is a dynamic common to GNU ld: it merges with the
                    // object's common without size or alignment warnings.
                    dsos.iter().find_map(|dso| dso.definition(global.name()).map(|selected| (dso, selected))).and_then(
                        |(dso, selected)| {
                            let dynamic_common =
                                selected.size > 0 && dso.enlarges_common(selected) && !dso.displaces_common(selected);
                            (!dynamic_common).then(|| (selected.size, dso.copy_alignment(selected), dso.name.as_str()))
                        },
                    )
                };
                if let Some((size, alignment, owner)) = definition {
                    let common_alignment = symbol.st_value;
                    let common_size = symbol.st_size;
                    if alignment < common_alignment {
                        messages.push((format!("alignment {alignment} of normal symbol `{name}' in {owner} is smaller than {} used by the common definition in {}", common_alignment, object.name), Some(Discrepancy::Alignment)));
                    }
                    if size != 0 && size != common_size {
                        messages.push((
                            format!(
                                "size of symbol `{name}' changed from {} in {} to {size} in {owner}",
                                common_size, object.name
                            ),
                            Some(Discrepancy::Size),
                        ));
                    }
                }
            }
        }
    }
    messages.sort_unstable();
    messages.dedup();
    // Each warning, and the discrepancy it reports, if any.
    for (message, discrepancy) in messages {
        diagnostics.warn(format_args!("{message}"));
        // GNU ld 2.44 follows each size or alignment warning with a note.
        if let Some(discrepancy) = discrepancy {
            let kind = discrepancy.name();
            diagnostics
                .warn(format_args!("NOTE: {kind} discrepancies can cause real problems.  Investigation is advised."));
        }
    }
}

/// A common symbol's disagreement with the definition that overrides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Discrepancy {
    Alignment,
    Size,
}

impl Discrepancy {
    const fn name(self) -> &'static str {
        match self {
            Self::Alignment => "alignment",
            Self::Size => "size",
        }
    }
}
