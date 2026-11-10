//! Refuse a TLS reference bound to a non-TLS definition, or a non-TLS
//! reference bound to a TLS one, as GNU ld does: the code would address
//! the variable through the wrong mechanism and fault or read garbage.
//!
//! Resolution flags the candidates per global from the symbol types it
//! already reads; this module only runs when it found any, to confirm
//! them and name the files involved.

use rustc_hash::{FxHashMap, FxHashSet};

use bald_dynamic::{DsoRefKind, SharedObject};
use bald_elf_types::{SHF_TLS, SHN_ABS, STT_NOTYPE, STT_TLS};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Global, tls_mismatch};

/// The other side of a confirmed mismatch, filled from the symbol scan.
struct Mismatch {
    definition_is_tls: bool,
    reference: Option<(usize, bool)>,
    common: Option<usize>,
    plugin_defined: bool,
    ignored_lto_reference: bool,
}

/// Append one diagnostic per global in `candidates` whose definition's TLS
/// type really disagrees with a reference's.
pub fn diagnose_tls_mismatches(
    (files, dsos): (&[FileRef<'_>], &[SharedObject<'_>]),
    globals: &[Global<'_>],
    file_globals: &[&mut [GlobalId]],
    candidates: &[GlobalId],
    (lld, plugin_definitions): (bool, &[Vec<u8>]),
    diagnostics: &bald_args_diagnostics::Diagnostics,
    errors: &mut Vec<String>,
) {
    let mut pending: FxHashMap<u32, Mismatch> = FxHashMap::default();
    for &id in candidates {
        let global = &globals[id.index()];
        let definition_is_tls = match global.def {
            Definition::Section(symbol) => {
                let file = files[symbol.file.index()];
                let index = symbol.sym.index();
                let symbol = &file.symbols[index];
                if lld && symbol.sym_type() == STT_NOTYPE {
                    continue;
                }
                // An untyped label in a TLS section is a TLS definition.
                symbol.sym_type() == STT_TLS
                    || (symbol.sym_type() == STT_NOTYPE
                        && file
                            .sym_real_section(index)
                            .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0))
            }
            Definition::Dynamic { sym_type, .. } => {
                if lld && sym_type == STT_NOTYPE {
                    continue;
                }
                sym_type == STT_TLS
            }
            Definition::Absolute { sym_type, .. } if sym_type != STT_NOTYPE => sym_type == STT_TLS,
            Definition::Common { .. } => global.tls & bald_resolve_types::TLS_COMMON != 0,
            Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::DiscardedCommon { .. } => continue,
        };
        if tls_mismatch(global.tls, definition_is_tls) {
            pending.insert(
                id.get(),
                Mismatch {
                    definition_is_tls,
                    reference: None,
                    common: None,
                    plugin_defined: false,
                    ignored_lto_reference: false,
                },
            );
        }
    }
    if pending.is_empty() {
        return;
    }
    if !lld && !plugin_definitions.is_empty() {
        let queried: FxHashMap<&[u8], u32> = pending.keys().map(|&id| (globals[id as usize].name, id)).collect();
        for name in plugin_definitions {
            if let Some(&id) = queried.get(name.as_slice()) {
                pending.get_mut(&id).unwrap().plugin_defined = true;
            }
        }
    }
    // Error path only: find the first conflicting reference or definition (and a COMMON
    // definition's file) in command-line order.
    for (file_index, (file, slots)) in files.iter().zip(file_globals).enumerate() {
        let mut used = None;
        let first = file.first_global.min(file.symbols.len());
        for (offset, (symbol, id)) in file.symbols[first..].iter().zip(slots.iter()).enumerate() {
            let Some(mismatch) = pending.get_mut(&id.get()) else {
                continue;
            };
            if lld && symbol.sym_type() == STT_NOTYPE {
                continue;
            }
            // GNU knows original IR definitions before backend partitions add
            // unused NOTYPE rows. Keep that provenance, plus the generated-row
            // check for plugin outputs without original-definition facts.
            if !lld
                && mismatch.definition_is_tls
                && symbol.is_undef()
                && symbol.sym_type() == STT_NOTYPE
                && (mismatch.plugin_defined
                    || file.symbol_features.lto_generated()
                        && matches!(globals[id.index()].def, Definition::Section(definition)
                            if file_index < definition.file.index()
                                && files[definition.file.index()].symbol_features.lto_generated())
                        && unused_reference(file, first + offset, &mut used))
            {
                mismatch.ignored_lto_reference = true;
                continue;
            }
            let is_tls = symbol.sym_type() == STT_TLS
                || (!symbol.is_undef()
                    && symbol.sym_type() == STT_NOTYPE
                    && file
                        .sym_real_section(first + offset)
                        .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0));
            if mismatch.reference.is_none() && is_tls != mismatch.definition_is_tls {
                mismatch.reference = Some((file_index, !symbol.is_undef()));
            }
            // A merged COMMON is named after a copy of its own TLS-ness.
            if symbol.is_common() && mismatch.common.is_none() && is_tls == mismatch.definition_is_tls {
                mismatch.common = Some(file_index);
            }
        }
    }
    let mut ids: Vec<u32> = pending.keys().copied().collect();
    ids.sort_unstable();
    for id in ids {
        let mismatch = &pending[&id];
        let global = &globals[id as usize];
        let dynamic_reference = ((lld || mismatch.ignored_lto_reference) && mismatch.reference.is_none())
            .then(|| {
                dsos.iter().find(|dso| {
                    dso.refs.iter().any(|reference| {
                        reference.kind != DsoRefKind::Needed
                            && reference.name == global.name
                            && (!lld || reference.sym_type != STT_NOTYPE)
                            && (reference.sym_type == STT_TLS) != mismatch.definition_is_tls
                    })
                })
            })
            .flatten();
        if (lld || mismatch.ignored_lto_reference) && mismatch.reference.is_none() && dynamic_reference.is_none() {
            continue;
        }
        let file_name = |index: Option<usize>| index.map_or("<unknown>", |index| files[index].name);
        let definition = match global.def {
            Definition::Section(symbol) => {
                let file = files[symbol.file.index()];
                let index = symbol.sym.index();
                let section = match file.sym_real_section(index) {
                    Some(section) => {
                        String::from_utf8_lossy(file.section_name(&file.sections[section.index()])).into_owned()
                    }
                    None if file.symbols[index].st_shndx == SHN_ABS => "*ABS*".to_owned(),
                    None => "*UND*".to_owned(),
                };
                format!("{} section {section}", file.name)
            }
            Definition::Dynamic { source, .. } => {
                source.dso().map_or("<unknown>", |dso| dsos[dso.index()].name.as_str()).to_owned()
            }
            Definition::Absolute { .. } => "a --just-symbols file section *ABS*".to_owned(),
            Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::DiscardedCommon { .. } => {
                format!("{} section COMMON", file_name(mismatch.common))
            }
        };
        let name = diagnostics.symbol(global.name);
        let reference = dynamic_reference
            .map_or_else(|| file_name(mismatch.reference.map(|(index, _)| index)), |dso| dso.name.as_str());
        let kind = if mismatch.reference.is_some_and(|(_, defined)| defined) { "definition" } else { "reference" };
        errors.push(if mismatch.definition_is_tls {
            format!("{name}: TLS definition in {definition} mismatches non-TLS {kind} in {reference}")
        } else {
            format!("{name}: TLS {kind} in {reference} mismatches non-TLS definition in {definition}")
        });
    }
}

/// Error-path only: check all candidates against one per-file relocation set.
fn unused_reference(file: FileRef<'_>, symbol: usize, used: &mut Option<Option<FxHashSet<u32>>>) -> bool {
    used.get_or_insert_with(|| {
        let mut symbols = FxHashSet::default();
        for section in 0..file.sections.len() {
            let Ok(relocations) = file.relas_for(section) else { return None };
            symbols.extend(relocations.into_iter().map(|relocation| relocation.sym()));
        }
        Some(symbols)
    })
    .as_ref()
    .is_some_and(|symbols| !symbols.contains(&(symbol as u32)))
}

/// GNU checks conflicting shared definitions even when the later one loses.
pub fn diagnose_shared_tls(
    dsos: &[SharedObject<'_>],
    globals: &[Global<'_>],
    diagnostics: &bald_args_diagnostics::Diagnostics,
    errors: &mut Vec<String>,
    kept: Option<&rustc_hash::FxHashSet<bald_input_types::DsoId>>,
) {
    if dsos.len() < 2 {
        return;
    }
    let mut conflicts = FxHashMap::default();
    for (tls_index, tls) in dsos.iter().enumerate().filter(|(_, dso)| dso.has_tls_definitions) {
        for (&name, symbol) in &tls.defs {
            if symbol.sym_type != STT_TLS {
                continue;
            }
            for (other_index, other) in dsos.iter().enumerate() {
                if other_index == tls_index {
                    continue;
                }
                let first = tls_index.min(other_index);
                if dsos[first].as_needed
                    && kept.is_some_and(|kept| !kept.contains(&bald_input_types::DsoId::from_usize_unchecked(first)))
                {
                    continue;
                }
                if other.definition(name).is_some_and(|symbol| symbol.sym_type != STT_TLS) {
                    conflicts
                        .entry(name)
                        .and_modify(|old: &mut (usize, usize)| {
                            if old.0.min(old.1) < first {
                                *old = (tls_index, other_index);
                            }
                        })
                        .or_insert((tls_index, other_index));
                }
            }
        }
    }
    if conflicts.is_empty() {
        return;
    }
    // COMMON/regular definitions already detached from a mismatching shared
    // definition do not revive that ignored definition as a provider.
    for global in globals {
        match global.def {
            Definition::Dynamic { source, sym_type, .. } => {
                if let Some(winner) = source.dso() {
                    if conflicts.get(global.name).is_some_and(|&(tls, plain)| tls.min(plain) < winner.index()) {
                        conflicts.remove(global.name);
                    } else if let Some(pair) = conflicts.get_mut(global.name) {
                        if sym_type == STT_TLS {
                            pair.0 = winner.index();
                        } else {
                            pair.1 = winner.index();
                        }
                    }
                }
            }
            Definition::WeakUndef | Definition::DeferredUndef => {}
            Definition::Section(_)
            | Definition::Common { .. }
            | Definition::Absolute { .. }
            | Definition::LinkerDefined
            | Definition::DiscardedCommon { .. } => {
                conflicts.remove(global.name);
            }
        }
    }
    for (name, (tls, plain)) in conflicts {
        errors.push(format!(
            "{}: TLS definition in {} mismatches non-TLS definition in {}",
            diagnostics.symbol(name),
            dsos[tls].name,
            dsos[plain].name
        ));
    }
}
