//! GNU DSO nominations and native definition type compatibility.
#![forbid(clippy::pub_use)]
mod history;
use bald_dynamic::SharedObject;
use bald_elf_types::{STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, RANK_UNDEF, Resolution};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
fn incompatible(regular: u8, shared: u8) -> bool {
    (regular == STT_GNU_IFUNC) != (shared == STT_GNU_IFUNC)
        || (regular != STT_NOTYPE && shared != STT_NOTYPE && regular != shared)
}
pub fn prepare(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    needed: &[SharedObject<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    (lld, exports_all, kept): (
        bool,
        bool,
        Option<&rustc_hash::FxHashSet<bald_input_types::DsoId>>,
    ),
    discarded: &[Option<Vec<bool>>],
) -> anyhow::Result<()> {
    if lld || dsos.is_empty() {
        return Ok(());
    }
    // Shared outputs need no export nominations. Preserve that fast path when
    // neither side can supply TLS; untyped labels in TLS sections count too.
    // Inspect symbol types as well as the DSO summary so accepted unusual
    // section/type combinations retain the ordinary diagnostic path.
    if exports_all
        && !resolution
            .globals
            .iter()
            .any(|global| global.tls & bald_resolve_types::TLS_REFERENCE != 0)
        && !files.iter().any(|file| {
            file.sections
                .iter()
                .any(|section| section.sh_flags & bald_elf_types::SHF_TLS != 0)
        })
        && !dsos.iter().chain(needed).any(|dso| {
            dso.has_tls_definitions
                || dso
                    .defs
                    .values()
                    .any(|symbol| symbol.sym_type == bald_elf_types::STT_TLS)
        })
    {
        return Ok(());
    }
    let mut found: Vec<_> = bald_dynamic::export_candidate_names(dsos, needed)
        .par_iter()
        .map(|name| resolution.lookup_idx(name))
        .collect();
    let mut common_owners: Option<FxHashMap<GlobalId, usize>> = None;
    let mut history = history::NativeTypes::default();
    let native = history::Inputs {
        files,
        discarded,
        positions: file_positions,
        arrivals,
    };
    let mut cursor = 0;
    for (dso_index, dso) in dsos.iter().chain(needed).enumerate() {
        let at = position(
            dso_positions.get(dso_index).copied().unwrap_or(usize::MAX),
            arrivals,
        );
        for symbol in dso.defs.values() {
            let slot = &mut found[cursor];
            cursor += 1;
            let Some(id) = *slot else { continue };
            let global = &resolution.globals[id.index()];
            if global.rank == RANK_UNDEF {
                continue;
            }
            let (kind, before) = match global.def {
                Definition::Section(reference) => (
                    files[reference.file.index()].symbols[reference.sym.index()].sym_type(),
                    position(
                        file_positions
                            .get(reference.file.index())
                            .copied()
                            .unwrap_or(reference.file.index()),
                        arrivals,
                    ),
                ),
                Definition::Common { .. } if incompatible(STT_OBJECT, symbol.sym_type) => {
                    let owners = common_owners.get_or_insert_with(|| {
                        let mut owners: FxHashMap<GlobalId, usize> = FxHashMap::default();
                        for (index, file) in files.iter().enumerate() {
                            let at = position(
                                file_positions.get(index).copied().unwrap_or(index),
                                arrivals,
                            );
                            for (symbol, &id) in file.symbols[file.first_global..]
                                .iter()
                                .zip(resolution.file_globals[index].iter())
                            {
                                if symbol.is_common() {
                                    owners
                                        .entry(id)
                                        .and_modify(|old| *old = (*old).min(at))
                                        .or_insert(at);
                                }
                            }
                        }
                        owners
                    });
                    (STT_OBJECT, owners.get(&id).copied().unwrap_or(usize::MAX))
                }
                Definition::Common { .. } | Definition::Absolute { .. } => {
                    if history
                        .before(resolution, &native, id, at)
                        .is_some_and(|kind| incompatible(kind, symbol.sym_type))
                    {
                        *slot = None;
                    }
                    continue;
                }
                Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => continue,
            };
            if let Definition::Section(reference) = global.def
                && !(dso.as_needed
                    && kept.is_some_and(|kept| {
                        !kept.contains(&bald_input_types::DsoId::from_usize_unchecked(dso_index))
                    }))
            {
                let file = files[reference.file.index()];
                let regular_tls = kind == bald_elf_types::STT_TLS
                    || kind == STT_NOTYPE
                        && file
                            .sym_real_section(reference.sym.index())
                            .is_some_and(|section| {
                                file.sections[section.index()].sh_flags & bald_elf_types::SHF_TLS
                                    != 0
                            });
                if regular_tls != (symbol.sym_type == bald_elf_types::STT_TLS)
                    && (before >= at || kind == STT_NOTYPE)
                {
                    anyhow::bail!(
                        "{}: TLS definition in {} mismatches non-TLS definition in {}",
                        String::from_utf8_lossy(global.name),
                        if regular_tls { file.name } else { &dso.name },
                        if regular_tls { &dso.name } else { file.name }
                    );
                }
            }
            let prior = if before < at && kind != STT_NOTYPE {
                Some(kind)
            } else {
                history
                    .before(resolution, &native, id, at)
                    .or((before < at).then_some(kind))
            };
            if prior.is_some_and(|kind| incompatible(kind, symbol.sym_type)) {
                *slot = None;
            }
        }
        cursor += dso
            .refs
            .iter()
            .filter(|reference| reference.kind != bald_dynamic::DsoRefKind::Needed)
            .count();
    }
    if !exports_all {
        resolution.dso_name_globals = found;
    }
    Ok(())
}

#[inline]
pub fn position(index: usize, arrivals: Option<&[u32]>) -> usize {
    arrivals.map_or(index, |order| {
        order
            .get(index)
            .copied()
            .filter(|&p| p != 0)
            .map_or(usize::MAX, |p| p as usize)
    })
}
