//! GNU fixed executables can leave exported objects' GOT slots to lookup
//! without making their direct addresses interposable. Decide after library
//! selection and export localization, restoring AArch64 slots only for final exports.
use bald_elf_types::{Arch, STT_OBJECT};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_types::{DynamicMetadata, GlobalSet};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashSet;

pub fn bind(
    files: &[FileRef],
    resolution: &Resolution<'_>,
    got: &mut GotTable,
    metadata: &mut DynamicMetadata,
    fixed: bool,
    relaxed: Option<&Vec<GlobalId>>,
) {
    let arch = metadata.arch;
    let backend = matches!(arch, Arch::X86_64 | Arch::X86 | Arch::M68k)
        || arch.is_aarch64()
        || arch.is_riscv()
        || arch.is_loongarch()
        || arch.is_sh4();
    if !fixed || metadata.lld || metadata.shared || !backend || metadata.exports.is_empty() {
        return;
    }
    if got.entries.is_empty() && relaxed.is_none_or(Vec::is_empty) {
        return;
    }
    let aliases = object_aliases(files, resolution);
    // Existing slots are unique and retain their established order. Defer the
    // membership allocation until an exported object actually needs a record.
    let mut symbolic = None;
    for &(entry, _) in &got.entries {
        let GotEntry::Addr(GotTarget::Global(id)) = entry else { continue };
        if metadata.dynsym_map.get(id).is_some() && is_object(files, resolution, aliases.as_ref(), id) {
            record(metadata, &mut symbolic, id, resolution.globals.len());
        }
    }
    let Some(targets) = relaxed else { return };
    if targets.len() < 64 {
        for &id in targets {
            let key = GotEntry::Addr(GotTarget::Global(id));
            if got.get(&key).is_none()
                && metadata.dynsym_map.get(id).is_some()
                && is_object(files, resolution, aliases.as_ref(), id)
            {
                got.add(key);
                record(metadata, &mut symbolic, id, resolution.globals.len());
            }
        }
        return;
    }
    // Pending streams from different files can overlap or lose their sole DSO
    // nominator. Only qualifying, genuinely new unique keys justify reservation.
    let mut seen = FxHashSet::default();
    let entries: Vec<_> = targets
        .iter()
        .copied()
        .filter(|&id| {
            !seen.contains(&id)
                && got.get(&GotEntry::Addr(GotTarget::Global(id))).is_none()
                && metadata.dynsym_map.get(id).is_some()
                && is_object(files, resolution, aliases.as_ref(), id)
                && seen.insert(id)
        })
        .map(|id| GotEntry::Addr(GotTarget::Global(id)))
        .collect();
    if entries.is_empty() {
        return;
    }
    if got.has_dense_global_addresses(resolution.globals.len()) {
        got.entries.reserve(entries.len());
    } else if entries.len() >= 64 {
        got.reserve(&entries, resolution.globals.len());
    }
    if !got.extend_global_targets(entries.iter().map(global), |_| true) {
        for &entry in &entries {
            got.add(entry);
        }
    }
    metadata.glob_dat.reserve(entries.len());
    for id in entries.iter().map(global) {
        record(metadata, &mut symbolic, id, resolution.globals.len());
    }
}

/// Keep deferred relaxation bookkeeping cold when no object can be exported.
pub fn candidates(
    files: &[FileRef],
    resolution: &Resolution<'_>,
    exports: &[GlobalId],
    arch: Arch,
    fixed_gnu: bool,
) -> Option<GlobalSet> {
    if !fixed_gnu || !arch.is_aarch64() || exports.is_empty() {
        return None;
    }
    let aliases = object_aliases(files, resolution);
    let objects: Vec<_> =
        exports.iter().copied().filter(|&id| is_object(files, resolution, aliases.as_ref(), id)).collect();
    (!objects.is_empty()).then(|| GlobalSet::from_indices(objects, resolution.globals.len()))
}

fn is_object(
    files: &[FileRef],
    resolution: &Resolution<'_>,
    aliases: Option<&FxHashSet<GlobalId>>,
    id: GlobalId,
) -> bool {
    if aliases.is_some_and(|aliases| aliases.contains(&id)) {
        return true;
    }
    object_definition(files, resolution, id)
}

fn object_definition(files: &[FileRef], resolution: &Resolution<'_>, id: GlobalId) -> bool {
    let global = &resolution.globals[id.index()];
    match global.def {
        Definition::Section(origin) => files[origin.file.index()].symbols[origin.sym.index()].sym_type() == STT_OBJECT,
        Definition::Common { .. } => global.common_type(false) == STT_OBJECT,
        Definition::Absolute { sym_type, .. } => sym_type == STT_OBJECT,
        Definition::LinkerDefined
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => false,
    }
}

// CLI linker aliases are emitted in dependency order by resolve_defsym_aliases.
// Resolve their types once, rather than walking chains at every GOT reference.
fn object_aliases(files: &[FileRef], resolution: &Resolution<'_>) -> Option<FxHashSet<GlobalId>> {
    if resolution.script_symbols.is_empty() && resolution.linker_aliases.is_empty() {
        return None;
    }
    let mut objects: FxHashSet<GlobalId> = resolution
        .script_symbols
        .iter()
        .filter(|symbol| {
            symbol.sym_type == STT_OBJECT
                && matches!(resolution.globals[symbol.global.index()].def, Definition::LinkerDefined)
        })
        .map(|symbol| symbol.global)
        .collect();
    for &(alias, target) in &resolution.linker_aliases {
        let Some(target) = resolution.lookup_idx(target) else { continue };
        if (objects.contains(&target) || object_definition(files, resolution, target))
            && let Some(alias) = resolution.lookup_idx(alias)
            && matches!(resolution.globals[alias.index()].def, Definition::LinkerDefined)
        {
            objects.insert(alias);
        }
    }
    (!objects.is_empty()).then_some(objects)
}

fn global(entry: &GotEntry) -> GlobalId {
    let GotEntry::Addr(GotTarget::Global(id)) = *entry else { unreachable!("qualified global address") };
    id
}

fn record(metadata: &mut DynamicMetadata, symbolic: &mut Option<GlobalSet>, id: GlobalId, globals: usize) {
    let existing = symbolic.get_or_insert_with(|| GlobalSet::from_bounded_slice(&metadata.glob_dat, globals));
    if !existing.contains(&id) {
        metadata.glob_dat.push(id);
    }
}
